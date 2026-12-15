"""HTML pages: OAuth password login (/login) and WhatsApp pairing (/pair)."""

import hashlib
import hmac
import html
import os
import secrets
import time
from collections import defaultdict, deque

import segno
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from auth import PasswordOAuthProvider, check_password
from whatsapp import bridge_request

PAIR_COOKIE = "wa_pair"
PAIR_SESSION_TTL = 15 * 60
# Signs the /pair cookie; a random secret just means a new password prompt after a restart.
SECRET = (os.environ.get("MCP_SECRET") or secrets.token_hex(32)).encode()

# Password attempts per client IP (sliding window).
MAX_FAILURES = 10
FAILURE_WINDOW = 15 * 60
_failures: dict[str, deque] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _too_many_failures(ip: str) -> bool:
    attempts = _failures[ip]
    while attempts and attempts[0] < time.time() - FAILURE_WINDOW:
        attempts.popleft()
    return len(attempts) >= MAX_FAILURES


def _verify_password(request: Request, password: str) -> str | None:
    """Return an error message, or None when the password is right."""
    ip = _client_ip(request)
    if _too_many_failures(ip):
        return "Trop de tentatives. Réessayez dans quelques minutes."
    if not check_password(password):
        _failures[ip].append(time.time())
        return "Mot de passe incorrect."
    _failures.pop(ip, None)
    return None


def _page(title: str, body: str, refresh: int | None = None, status_code: int = 200) -> HTMLResponse:
    # Only the /pair pages refresh; always reload /pair (never re-POST a form).
    meta_refresh = f'<meta http-equiv="refresh" content="{refresh};url=/pair">' if refresh else ""
    return HTMLResponse(
        f"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
{meta_refresh}
<title>{html.escape(title)}</title>
<style>
  :root {{ color-scheme: light dark; --bg: #f4f5f7; --card: #fff; --text: #1c1e21; --muted: #65676b; --accent: #128c7e; --error: #c0392b; --border: #dadde1; }}
  @media (prefers-color-scheme: dark) {{ :root {{ --bg: #111b21; --card: #1f2c33; --text: #e9edef; --muted: #8696a0; --accent: #00a884; --error: #f15c6d; --border: #2a3942; }} }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: var(--bg); color: var(--text); font: 16px/1.5 system-ui, -apple-system, sans-serif; }}
  main {{ width: 100%; max-width: 420px; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 28px 24px; }}
  h1 {{ margin: 0 0 8px; font-size: 1.3rem; }}
  p {{ margin: 0 0 16px; color: var(--muted); }}
  label {{ display: block; font-weight: 600; margin-bottom: 6px; }}
  input {{ width: 100%; padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; background: transparent; color: inherit; font: inherit; margin-bottom: 14px; }}
  button {{ width: 100%; padding: 11px; border: 0; border-radius: 8px; background: var(--accent); color: #fff; font: inherit; font-weight: 600; cursor: pointer; }}
  button.secondary {{ background: transparent; color: var(--error); border: 1px solid var(--border); margin-top: 12px; }}
  .error {{ color: var(--error); font-weight: 600; }}
  .qr {{ background: #fff; border-radius: 8px; padding: 12px; display: flex; justify-content: center; margin-bottom: 16px; }}
  .qr svg {{ width: 100%; max-width: 280px; height: auto; }}
  .code {{ font: 700 1.8rem/1.2 ui-monospace, monospace; letter-spacing: .15em; text-align: center; margin: 8px 0 16px; color: var(--text); }}
  hr {{ border: 0; border-top: 1px solid var(--border); margin: 20px 0; }}
</style>
</head>
<body><main>{body}</main></body>
</html>""",
        status_code=status_code,
        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"},
    )


def _error(message: str | None) -> str:
    return f'<p class="error">{html.escape(message)}</p>' if message else ""


def _password_form(action: str, hidden: dict[str, str], error: str | None = None) -> str:
    fields = "".join(
        f'<input type="hidden" name="{html.escape(name)}" value="{html.escape(value)}">' for name, value in hidden.items()
    )
    return f"""{_error(error)}
<form method="post" action="{html.escape(action)}">
  {fields}
  <label for="password">Mot de passe</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
  <button type="submit">Continuer</button>
</form>"""


# ---------------------------------------------------------------- OAuth login


def login_routes(provider: PasswordOAuthProvider):
    async def login(request: Request) -> Response:
        if request.method == "GET":
            pending_id = request.query_params.get("pending", "")
            password, error = None, None
        else:
            form = await request.form()
            pending_id = str(form.get("pending", ""))
            password = str(form.get("password", ""))
            error = None

        pending = provider.get_pending(pending_id)
        if not pending:
            return _page(
                "Session expirée",
                "<h1>Session de connexion expirée</h1><p>Relancez la connexion depuis votre client MCP.</p>",
                status_code=400,
            )

        if password is not None:
            error = _verify_password(request, password)
            if error is None:
                redirect_url = provider.complete_login(pending_id)
                if redirect_url:
                    return RedirectResponse(redirect_url, status_code=302)
                return _page("Session expirée", "<h1>Session de connexion expirée</h1>", status_code=400)

        client_name = pending.get("client_name") or "Un client MCP"
        body = f"""<h1>Connexion WhatsApp MCP</h1>
<p><strong>{html.escape(client_name)}</strong> demande l'accès à votre WhatsApp.</p>
{_password_form("/login", {"pending": pending_id}, error)}"""
        return _page("Connexion WhatsApp MCP", body, status_code=401 if error else 200)

    return login


# ------------------------------------------------------------ WhatsApp pairing


def _sign(expires_at: int) -> str:
    signature = hmac.new(SECRET, str(expires_at).encode(), hashlib.sha256).hexdigest()
    return f"{expires_at}.{signature}"


def _valid_pair_cookie(request: Request) -> bool:
    value = request.cookies.get(PAIR_COOKIE, "")
    expires_at, _, signature = value.partition(".")
    if not expires_at.isdigit() or int(expires_at) < time.time():
        return False
    return hmac.compare_digest(_sign(int(expires_at)), value)


def _with_pair_cookie(response: Response) -> Response:
    response.set_cookie(
        PAIR_COOKIE,
        _sign(int(time.time()) + PAIR_SESSION_TTL),
        max_age=PAIR_SESSION_TTL,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/pair",
    )
    return response


def _status_page(notice: str | None = None, error: str | None = None) -> HTMLResponse:
    try:
        _, status = bridge_request("GET", "/status")
    except Exception as exc:  # bridge down or restarting
        return _page(
            "WhatsApp",
            f"<h1>Pont WhatsApp indisponible</h1><p>{html.escape(str(exc))}</p><p>Nouvel essai automatique…</p>",
            refresh=5,
        )

    if status.get("paired"):
        state = "connecté" if status.get("connected") else "appairé, reconnexion en cours…"
        account = html.escape(f"{status.get('push_name') or ''} ({status.get('jid', '')})".strip())
        body = f"""<h1>WhatsApp {state}</h1>
<p>Compte : <strong>{account}</strong></p>
{_error(error)}
<form method="post" action="/pair/logout" onsubmit="return confirm('Délier ce serveur de WhatsApp ?')">
  <button class="secondary" type="submit">Délier l'appareil</button>
</form>"""
        return _page("WhatsApp", body, refresh=None if status.get("connected") else 5)

    qr_code = status.get("qr_code")
    if qr_code:
        svg = segno.make(qr_code, error="l").svg_inline(scale=6, border=2, dark="#000", light="#fff")
        qr_block = f'<div class="qr">{svg}</div>'
    else:
        qr_block = "<p>Génération du QR code…</p>"

    body = f"""<h1>Lier WhatsApp</h1>
<p>WhatsApp → Paramètres → Appareils connectés → Connecter un appareil, puis scannez :</p>
{qr_block}
{notice or ""}
{_error(error)}
<hr>
<form method="post" action="/pair/phone">
  <label for="phone">Ou lier avec un numéro de téléphone</label>
  <input id="phone" name="phone" inputmode="tel" placeholder="22990000000 (indicatif, sans +)" required>
  <button type="submit">Obtenir un code d'association</button>
</form>"""
    # Refresh to show new QR codes; not while a phone pairing code is displayed.
    return _page("Lier WhatsApp", body, refresh=None if notice else 5)


def pair_routes():
    async def pair(request: Request) -> Response:
        if request.method == "POST":
            form = await request.form()
            error = _verify_password(request, str(form.get("password", "")))
            if error:
                body = f"<h1>WhatsApp MCP</h1><p>Entrez le mot de passe pour gérer la liaison WhatsApp.</p>{_password_form('/pair', {}, error)}"
                return _page("WhatsApp MCP", body, status_code=401)
            return _with_pair_cookie(RedirectResponse("/pair", status_code=303))

        if not _valid_pair_cookie(request):
            body = f"<h1>WhatsApp MCP</h1><p>Entrez le mot de passe pour gérer la liaison WhatsApp.</p>{_password_form('/pair', {})}"
            return _page("WhatsApp MCP", body)

        return _status_page()

    async def pair_phone(request: Request) -> Response:
        if not _valid_pair_cookie(request):
            return RedirectResponse("/pair", status_code=303)
        form = await request.form()
        phone = "".join(ch for ch in str(form.get("phone", "")) if ch.isdigit())
        if not phone:
            return _status_page(error="Numéro invalide.")
        try:
            status_code, body = bridge_request("POST", "/pair-phone", {"phone": phone}, timeout=30)
        except Exception as exc:
            return _status_page(error=str(exc))
        if status_code != 200 or not body.get("success"):
            return _status_page(error=body.get("message") or "Échec de la demande de code.")
        notice = f"""<p>Sur le téléphone : Appareils connectés → Connecter un appareil → <em>Lier avec le numéro de téléphone</em>, puis saisissez :</p>
<div class="code">{html.escape(body["code"])}</div>
<p><a href="/pair">J'ai saisi le code</a></p>"""
        return _status_page(notice=notice)

    async def pair_logout(request: Request) -> Response:
        if not _valid_pair_cookie(request):
            return RedirectResponse("/pair", status_code=303)
        try:
            status_code, body = bridge_request("POST", "/logout", timeout=30)
        except Exception as exc:
            return _status_page(error=str(exc))
        if status_code != 200:
            return _status_page(error=body.get("message") or "Échec de la déconnexion.")
        return _page(
            "WhatsApp délié",
            "<h1>Appareil délié</h1><p>Le pont redémarre, un nouveau QR code va s'afficher.</p>",
            refresh=8,
        )

    return pair, pair_phone, pair_logout
