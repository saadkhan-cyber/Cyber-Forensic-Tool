from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
import time
import logging
from collections import defaultdict
from collectors.system_info import get_usb_history, get_network_connections
from collectors.browser_history import get_browser_history
from collectors.event_logs import fetch_security_events
from collectors.persistence import get_persistence_report
from collectors.open_ports import get_listening_ports
from analyzer.report_builder import build_full_report
from services import config, admin_auth, db
from api_extra import router as extra_router

config.load_env()

AUDIT_LOG = "security_audit.log"
logging.basicConfig(
    filename=AUDIT_LOG,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

EXPECTED_TOKEN = "BZU-SEC-2026"

RL_WINDOW = 60
RL_MAX = 10          # heavy endpoints (full scan, file scan)
RL_MAX_LIGHT = 120   # everything else (link/password checks, admin pages)
rl_store = defaultdict(list)

def _rl_key(ip: str) -> str:
    return ip

def _rate_limited(ip: str, heavy: bool = True) -> bool:
    now = time.monotonic()
    key = _rl_key(ip) + (":heavy" if heavy else ":light")
    window = rl_store[key]
    window[:] = [t for t in window if t > now - RL_WINDOW]
    if len(window) >= (RL_MAX if heavy else RL_MAX_LIGHT):
        return True
    window.append(now)
    return False

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "connect-src 'self'; "
            "img-src 'self' data:"
        )
        return response

class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        ip = request.client.host if request.client else "unknown"
        if request.url.path.startswith("/api/"):
            logging.info(f"API_ACCESS IP={ip} method={request.method} path={request.url.path}")
        response = await call_next(request)
        return response

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)
app.include_router(extra_router)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AuditMiddleware)

static_dir = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


@app.get("/sw.js")
def service_worker():
    return FileResponse(static_dir / "sw.js")


@app.middleware("http")
async def token_and_rate_limit_middleware(request: Request, call_next):
    ip = request.client.host if request.client else "unknown"

    if request.url.path.startswith("/api/"):
        token = request.headers.get("X-Forensic-Token", "")
        if token != EXPECTED_TOKEN:
            logging.warning(f"TOKEN_FAIL IP={ip} path={request.url.path}")
            return JSONResponse(status_code=403, content={"detail": "Forbidden"})

        path = request.url.path
        heavy = path.startswith("/api/scan") or path == "/api/full-report" or path.endswith("malware-scan")
        if _rate_limited(ip, heavy):
            return JSONResponse(status_code=429, content={"detail": "Too Many Requests"})

    response = await call_next(request)
    return response


@app.get("/api/scan/basic")
def scan_basic():
    usb = get_usb_history()
    net = get_network_connections()
    return {"usb_devices": usb, "network_connections": net}


@app.get("/api/scan/browser")
def scan_browser(limit: int = 30):
    return get_browser_history(limit=limit)


@app.get("/api/scan/logs")
def scan_logs(limit: int = 25):
    return fetch_security_events(max_events=limit)


@app.get("/api/scan/persistence")
def scan_persistence():
    return get_persistence_report()


@app.get("/api/scan/ports")
def scan_ports():
    return get_listening_ports()


@app.get("/api/full-report")
def full_report():
    report = build_full_report()
    try:  # keep a history of every scan (local database, mirrored to Supabase when connected)
        db.save_forensic_report(report)
    except Exception:
        logging.exception("Could not save scan to history")
    return report


@app.get("/")
def root():
    return FileResponse(static_dir / "index.html")


@app.get("/admin")
def admin_page():
    return FileResponse(static_dir / "admin.html")


def _relaunch_as_admin():
    """Windows only: if not elevated, re-run this script with a UAC prompt, then exit."""
    import ctypes
    import os
    import sys
    if os.name != "nt":
        return False
    try:
        if ctypes.windll.shell32.IsUserAnAdmin():
            return False
    except Exception:
        return False
    params = " ".join(f'"{a}"' for a in sys.argv)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, os.getcwd(), 1)
    return rc > 32  # True = elevated copy started, so this one should exit


if __name__ == "__main__":
    import sys
    if "--no-elevate" not in sys.argv and _relaunch_as_admin():
        sys.exit(0)
    import uvicorn
    _pw, _src = admin_auth.ensure_password()
    print(f"\n  Admin dashboard: http://127.0.0.1:8000/admin   (password is stored in {_src})\n")
    uvicorn.run(app, host="127.0.0.1", port=8000)
