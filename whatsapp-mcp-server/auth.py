"""OAuth 2.1 authorization server for the remote MCP endpoint.

Remote MCP clients (claude.ai connectors, Claude Code, ...) register dynamically,
then send the user to /login where they enter MCP_PASSWORD. Tokens are opaque,
stored hashed in SQLite (inside the persistent store volume).
"""

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from typing import Optional

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

MCP_SCOPE = "whatsapp"

ACCESS_TOKEN_TTL = int(os.environ.get("MCP_ACCESS_TOKEN_TTL", 3600))
REFRESH_TOKEN_TTL = int(os.environ.get("MCP_REFRESH_TOKEN_TTL", 30 * 24 * 3600))
AUTHORIZATION_CODE_TTL = 300
PENDING_LOGIN_TTL = 900


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class KeyValueStore:
    """Tiny SQLite key/value store with expiry, safe across threads."""

    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at REAL)"
        )
        self._conn.commit()

    def set(self, key: str, value: dict, ttl: Optional[float] = None) -> None:
        expires_at = time.time() + ttl if ttl else None
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO kv (key, value, expires_at) VALUES (?, ?, ?)",
                (key, json.dumps(value), expires_at),
            )
            self._conn.execute("DELETE FROM kv WHERE expires_at IS NOT NULL AND expires_at < ?", (time.time(),))
            self._conn.commit()

    def get(self, key: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute("SELECT value, expires_at FROM kv WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        value, expires_at = row
        if expires_at is not None and expires_at < time.time():
            self.delete(key)
            return None
        return json.loads(value)

    def delete(self, key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM kv WHERE key = ?", (key,))
            self._conn.commit()

    def take(self, key: str) -> Optional[dict]:
        """Get and delete atomically (single-use codes and refresh tokens)."""
        with self._lock:
            row = self._conn.execute("SELECT value, expires_at FROM kv WHERE key = ?", (key,)).fetchone()
            if row:
                self._conn.execute("DELETE FROM kv WHERE key = ?", (key,))
                self._conn.commit()
        if not row:
            return None
        value, expires_at = row
        if expires_at is not None and expires_at < time.time():
            return None
        return json.loads(value)


def check_password(candidate: str) -> bool:
    expected = os.environ.get("MCP_PASSWORD", "")
    return bool(expected) and hmac.compare_digest(candidate.encode(), expected.encode())


class PasswordOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    def __init__(self, store: KeyValueStore, public_url: str):
        self.store = store
        self.public_url = public_url.rstrip("/")

    # Clients (dynamic client registration)
    async def get_client(self, client_id: str) -> Optional[OAuthClientInformationFull]:
        data = self.store.get(f"client:{client_id}")
        return OAuthClientInformationFull.model_validate(data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        self.store.set(f"client:{client_info.client_id}", client_info.model_dump(mode="json"))

    # Authorization: send the user to the password page
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        pending_id = secrets.token_urlsafe(24)
        self.store.set(
            f"pending:{pending_id}",
            {
                "client_id": client.client_id,
                "client_name": client.client_name,
                "params": params.model_dump(mode="json"),
            },
            PENDING_LOGIN_TTL,
        )
        return f"{self.public_url}/login?pending={pending_id}"

    def get_pending(self, pending_id: str) -> Optional[dict]:
        return self.store.get(f"pending:{pending_id}") if pending_id else None

    def complete_login(self, pending_id: str) -> Optional[str]:
        """Issue an authorization code for a pending login; return the client redirect URL."""
        pending = self.store.take(f"pending:{pending_id}")
        if not pending:
            return None
        params = AuthorizationParams.model_validate(pending["params"])
        code = secrets.token_urlsafe(32)
        authorization_code = AuthorizationCode(
            code=code,
            # Always grant our single scope, whatever the client asked for.
            scopes=[MCP_SCOPE],
            expires_at=time.time() + AUTHORIZATION_CODE_TTL,
            client_id=pending["client_id"],
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
            subject="owner",
        )
        self.store.set(f"code:{hash_token(code)}", authorization_code.model_dump(mode="json"), AUTHORIZATION_CODE_TTL)
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> Optional[AuthorizationCode]:
        data = self.store.get(f"code:{hash_token(authorization_code)}")
        if not data or data["client_id"] != client.client_id:
            return None
        return AuthorizationCode.model_validate(data)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        if not self.store.take(f"code:{hash_token(authorization_code.code)}"):
            raise ValueError("Authorization code already used")
        return self._issue_tokens(client.client_id, authorization_code.resource)

    # Refresh tokens (rotating, single use)
    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> Optional[RefreshToken]:
        data = self.store.get(f"refresh:{hash_token(refresh_token)}")
        if not data or data["client_id"] != client.client_id:
            return None
        return RefreshToken.model_validate({**data, "token": refresh_token})

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        if not self.store.take(f"refresh:{hash_token(refresh_token.token)}"):
            raise ValueError("Refresh token already used")
        return self._issue_tokens(client.client_id, refresh_token.resource)

    # Access tokens
    async def load_access_token(self, token: str) -> Optional[AccessToken]:
        data = self.store.get(f"access:{hash_token(token)}")
        if not data:
            return None
        return AccessToken.model_validate({**data, "token": token})

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        prefix = "access" if isinstance(token, AccessToken) else "refresh"
        self.store.delete(f"{prefix}:{hash_token(token.token)}")

    def _issue_tokens(self, client_id: str, resource: Optional[str]) -> OAuthToken:
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32)
        now = int(time.time())
        common = {"client_id": client_id, "scopes": [MCP_SCOPE], "resource": resource, "subject": "owner"}
        self.store.set(
            f"access:{hash_token(access_token)}",
            {**common, "expires_at": now + ACCESS_TOKEN_TTL},
            ACCESS_TOKEN_TTL,
        )
        self.store.set(
            f"refresh:{hash_token(refresh_token)}",
            {**common, "expires_at": now + REFRESH_TOKEN_TTL},
            REFRESH_TOKEN_TTL,
        )
        return OAuthToken(
            access_token=access_token,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL,
            refresh_token=refresh_token,
            scope=MCP_SCOPE,
        )
