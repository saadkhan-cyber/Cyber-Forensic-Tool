"""Admin authentication with local sessions and stateless Vercel sessions."""

import base64
import hashlib
import hmac
import os
import secrets
import time

from . import config

SESSION_SECONDS = 8 * 3600
MAX_FAILS = 5
LOCK_SECONDS = 300

_sessions = {}
_fails = {}


def ensure_password():
    """Return (password, source)."""
    env = config.get("ADMIN_PASSWORD")

    if env:
        return env, "ADMIN_PASSWORD environment variable"

    if os.environ.get("VERCEL") == "1":
        raise RuntimeError(
            "ADMIN_PASSWORD environment variable is required on Vercel."
        )

    config.DATA_DIR.mkdir(exist_ok=True)
    f = config.DATA_DIR / "admin_password.txt"

    if not f.exists():
        f.write_text(secrets.token_urlsafe(9), encoding="utf-8")

    return f.read_text(encoding="utf-8").strip(), str(f)


def _b64encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _vercel_signing_key():
    """Derive a stable signing key; all Vercel instances use the same admin password."""
    password, _ = ensure_password()
    return hmac.new(
        b"CyberForensicTool:admin-session:v1",
        password.encode("utf-8"),
        hashlib.sha256,
    ).digest()


def _create_vercel_token(now):
    expires = int(now + SESSION_SECONDS)
    payload = _b64encode(f"{expires}.{secrets.token_urlsafe(16)}".encode("utf-8"))
    signature = _b64encode(
        hmac.new(_vercel_signing_key(), payload.encode("ascii"), hashlib.sha256).digest()
    )
    return f"{payload}.{signature}"


def _verify_vercel_token(token):
    try:
        payload, supplied_signature = (token or "").split(".", 1)
        expected_signature = _b64encode(
            hmac.new(
                _vercel_signing_key(),
                payload.encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        if not hmac.compare_digest(supplied_signature, expected_signature):
            return False
        expires_text, nonce = _b64decode(payload).decode("utf-8").split(".", 1)
        return bool(nonce) and int(expires_text) >= int(time.time())
    except (ValueError, TypeError, UnicodeError, RuntimeError):
        return False


def login(password, ip="local"):
    now = time.time()
    count, until = _fails.get(ip, (0, 0))

    if until > now:
        remaining = int(until - now)
        return None, f"Too many wrong attempts. Try again in {remaining} seconds."

    try:
        expected, _ = ensure_password()
    except RuntimeError as exc:
        return None, str(exc)

    if hmac.compare_digest(
        (password or "").encode("utf-8"),
        expected.encode("utf-8")
    ):
        _fails.pop(ip, None)
        if os.environ.get("VERCEL") == "1":
            return _create_vercel_token(now), ""
        token = secrets.token_urlsafe(32)
        _sessions[token] = now + SESSION_SECONDS
        return token, ""

    count += 1
    lock_until = now + LOCK_SECONDS if count >= MAX_FAILS else 0
    _fails[ip] = (count, lock_until)

    return None, "Wrong password."


def verify(token):
    if os.environ.get("VERCEL") == "1":
        return _verify_vercel_token(token)

    exp = _sessions.get(token or "")
    if not exp:
        return False

    if exp < time.time():
        _sessions.pop(token, None)
        return False

    return True


def logout(token):
    # Vercel tokens are stateless; clearing the browser token logs the user out there.
    # They expire automatically after SESSION_SECONDS (8 hours).
    if os.environ.get("VERCEL") != "1":
        _sessions.pop(token or "", None)
