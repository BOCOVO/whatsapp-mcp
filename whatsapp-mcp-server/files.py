"""Getting files into and out of the shared store volume for a remote MCP client.

A remote client has no access to the server's filesystem: files to send arrive as a
public URL or base64 content, and downloaded media is returned inline.
"""

import base64
import binascii
import ipaddress
import mimetypes
import os
import socket
import time
import uuid
from urllib.parse import urljoin, urlparse

import requests

from whatsapp import STORE_DIR

UPLOADS_DIR = os.path.join(STORE_DIR, "uploads")
MAX_FILE_BYTES = int(float(os.environ.get("MAX_FILE_MB", 64)) * 1024 * 1024)
MAX_INLINE_BYTES = int(float(os.environ.get("MAX_INLINE_MB", 10)) * 1024 * 1024)
UPLOAD_RETENTION_SECONDS = 24 * 3600
MAX_REDIRECTS = 5


class FileError(Exception):
    pass


def _safe_filename(name: str, fallback: str) -> str:
    name = os.path.basename((name or "").replace("\\", "/")).strip().lstrip(".")
    cleaned = "".join(ch for ch in name if ch.isalnum() or ch in "-_. ")[:120].strip()
    return cleaned or fallback


def _cleanup_old_uploads() -> None:
    if not os.path.isdir(UPLOADS_DIR):
        return
    limit = time.time() - UPLOAD_RETENTION_SECONDS
    for entry in os.scandir(UPLOADS_DIR):
        try:
            if entry.stat().st_mtime < limit:
                if entry.is_dir():
                    for child in os.scandir(entry.path):
                        os.remove(child.path)
                    os.rmdir(entry.path)
                else:
                    os.remove(entry.path)
        except OSError:
            pass


def _save(data: bytes, filename: str) -> str:
    """Write bytes to a fresh upload folder readable by the bridge; return the path."""
    if not data:
        raise FileError("The file is empty")
    if len(data) > MAX_FILE_BYTES:
        raise FileError(f"File too large (max {MAX_FILE_BYTES // (1024 * 1024)} MB)")
    _cleanup_old_uploads()
    folder = os.path.join(UPLOADS_DIR, uuid.uuid4().hex)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, filename)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def _check_public_host(hostname: str) -> None:
    """Refuse internal addresses so prompt-injected URLs can't reach the bridge or the LAN."""
    if os.environ.get("ALLOW_PRIVATE_URLS") == "true":
        return
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise FileError(f"Cannot resolve {hostname}: {exc}") from exc
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        if not address.is_global:
            raise FileError(f"Refusing to fetch a private or internal address ({hostname})")


def _download(url: str) -> tuple[bytes, str | None, str]:
    """Fetch a public http(s) URL (manual redirects, each target re-checked)."""
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise FileError("Only public http(s) URLs are supported")
        _check_public_host(parsed.hostname)

        response = requests.get(url, stream=True, timeout=60, allow_redirects=False)
        if response.is_redirect:
            url = urljoin(url, response.headers.get("location", ""))
            response.close()
            continue
        if response.status_code >= 400:
            raise FileError(f"Download failed: HTTP {response.status_code}")

        declared = response.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_FILE_BYTES:
            raise FileError(f"File too large (max {MAX_FILE_BYTES // (1024 * 1024)} MB)")

        chunks, size = [], 0
        for chunk in response.iter_content(64 * 1024):
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise FileError(f"File too large (max {MAX_FILE_BYTES // (1024 * 1024)} MB)")
            chunks.append(chunk)
        content_type = response.headers.get("content-type", "").split(";")[0].strip() or None
        return b"".join(chunks), content_type, url
    raise FileError("Too many redirects")


def _with_extension(filename: str, content_type: str | None) -> str:
    """The bridge picks the WhatsApp media type from the extension: make sure there is one."""
    if os.path.splitext(filename)[1] or not content_type:
        return filename
    extension = mimetypes.guess_extension(content_type) or ""
    return filename + {".jpe": ".jpg"}.get(extension, extension)


def stage_file(file_url: str | None, file_base64: str | None, filename: str | None) -> str:
    """Store the file given by URL or base64 in the shared volume; return its path."""
    if bool(file_url) == bool(file_base64):
        raise FileError("Provide exactly one of file_url or file_base64")

    if file_url:
        data, content_type, final_url = _download(file_url)
        name = _safe_filename(filename or os.path.basename(urlparse(final_url).path), "file")
        return _save(data, _with_extension(name, content_type))

    payload = file_base64.strip()
    content_type = None
    if payload.startswith("data:") and "," in payload:
        header, payload = payload.split(",", 1)
        content_type = header[5:].split(";")[0] or None
    try:
        data = base64.b64decode(payload, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise FileError(f"Invalid base64 content: {exc}") from exc
    if not filename and not content_type:
        raise FileError("filename (with extension) is required with file_base64")
    return _save(data, _with_extension(_safe_filename(filename or "", "file"), content_type))


def read_media(path: str) -> tuple[bytes, str]:
    """Read a downloaded media file from the store; return (bytes, mime type)."""
    real_store = os.path.realpath(STORE_DIR)
    real_path = os.path.realpath(path)
    if not real_path.startswith(real_store + os.sep):
        raise FileError("Media path outside the store")
    size = os.path.getsize(real_path)
    if size > MAX_INLINE_BYTES:
        raise FileError(f"Media is {size // (1024 * 1024)} MB, above the inline limit of {MAX_INLINE_BYTES // (1024 * 1024)} MB")
    with open(real_path, "rb") as handle:
        data = handle.read()
    mime_type = mimetypes.guess_type(real_path)[0] or "application/octet-stream"
    return data, mime_type
