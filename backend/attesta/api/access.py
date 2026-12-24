import base64
import binascii
import os
import secrets
import time
from collections import OrderedDict, deque

from fastapi import Request
from fastapi.responses import JSONResponse

from attesta.config import settings
from attesta.private_file import read_private


READ = {
    "/api/fleet",
    "/api/malware/quarantine",
    "/api/reports/findings", "/api/overview", "/api/recovery/history", "/api/integrity/history", "/api/hardening/history", "/api/malware/history", "/api/session", "/api/findings", "/api/scans/history", "/api/evidence/verify",
    "/api/verdicts", "/api/drift/alerts", "/api/advisories",
}
ROLES = ("admin", "operator", "auditor")
_failures = OrderedDict()


def password_path(role):
    if role not in ROLES:
        raise ValueError("Invalid local role")
    path = settings.admin_password_file
    return path if role == "admin" else path.with_name(path.stem + "-" + role + ".key")


def permitted(role, method, path):
    if role == "admin":
        return True
    if method == "GET" and path in READ:
        return True
    return role == "operator" and (
        (method == "GET" and path in {"/api/assets", "/api/rules"}) or
        (method == "POST" and path in {"/api/jobs", "/api/jobs/cancel"})
    )


def admin_password() -> str:
    path = settings.admin_password_file
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w") as stream:
            stream.write(secrets.token_urlsafe(24) + "\n")
    return read_private(path).decode().strip()


async def require_access(request: Request, call_next):
    if (request.method, request.url.path) in {
        ("GET", "/ready"), ("GET", "/health"), ("POST", "/api/collector/push")
    }:
        return await call_next(request)
    origin = request.headers.get("origin")
    if origin and origin != f"{request.url.scheme}://{request.headers.get('host')}":
        return JSONResponse({"detail": "Cross-origin access denied"}, status_code=403)
    if request.headers.get("sec-fetch-site") == "cross-site":
        return JSONResponse({"detail": "Cross-site access denied"}, status_code=403)
    peer = request.client.host if request.client else "local"
    now = time.monotonic()
    failures = _failures.setdefault(peer, deque())
    _failures.move_to_end(peer)
    if len(_failures) > 2048:
        _failures.popitem(last=False)
    while failures and failures[0] <= now - 60:
        failures.popleft()
    if len(failures) >= 10:
        return JSONResponse({"detail": "Too many failures"}, status_code=429,
                            headers={"Retry-After": "60"})
    scheme, _, encoded = request.headers.get("authorization", "").partition(" ")
    try:
        supplied = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        supplied = b""
    username, _, password = supplied.partition(b":")
    role = next((name for name in ROLES if username == name.encode()), None)
    path = password_path(role) if role else None
    try:
        expected = read_private(path).strip() if path else b""
    except (OSError, ValueError):
        expected = b""
    if scheme.lower() != "basic" or not expected or not secrets.compare_digest(password, expected):
        if encoded:
            failures.append(now)
        return JSONResponse({"detail": "Authentication required"}, status_code=401,
                            headers={"WWW-Authenticate": 'Basic realm="Attesta"'})
    if not permitted(role, request.method, request.url.path):
        return JSONResponse({"detail": "Insufficient permissions"}, status_code=403)
    request.state.role = role
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response
