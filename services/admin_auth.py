"""Admin login. Password comes from ADMIN_PASSWORD (.env) or is generated once into data/admin_password.txt."""
import hmac
import secrets
import time

from . import config

SESSION_SECONDS = 8 * 3600
MAX_FAILS, LOCK_SECONDS = 5, 300
_sessions = {}
_fails = {}


def ensure_password():
    """Return (password, source). Generates a random one the first time."""
    env = config.get("ADMIN_PASSWORD")
    if env:
        return env, "the ADMIN_PASSWORD value in .env"
    config.DATA_DIR.mkdir(exist_ok=True)
    f = config.DATA_DIR / "admin_password.txt"
    if not f.exists():
        f.write_text(secrets.token_urlsafe(9), encoding="utf-8")
    return f.read_text(encoding="utf-8").strip(), str(f)


def login(password, ip="local"):
    now = time.time()
    count, until = _fails.get(ip, (0, 0))
    if until > now:
        return None, f"Too many wrong attempts. Try again in {int(until - now)} seconds."
    expected, _ = ensure_password()
    if hmac.compare_digest((password or "").encode(), expected.encode()):
        _fails.pop(ip, None)
        token = secrets.token_urlsafe(32)
        _sessions[token] = now + SESSION_SECONDS
        return token, ""
    count += 1
    _fails[ip] = (count, now + LOCK_SECONDS if count >= MAX_FAILS else 0)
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
