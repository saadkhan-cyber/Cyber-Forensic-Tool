
"""Admin authentication with Vercel-compatible password configuration."""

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
        token = secrets.token_urlsafe(32)
        _sessions[token] = now + SESSION_SECONDS
        return token, ""

    count += 1
    lock_until = now + LOCK_SECONDS if count >= MAX_FAILS else 0
    _fails[ip] = (count, lock_until)

    return None, "Wrong password."


def verify(token):
    exp = _sessions.get(token or "")

    if not exp:
        return False

    if exp < time.time():
        _sessions.pop(token, None)
        return False

    return True


def logout(token):
    _sessions.pop(token or "", None)
