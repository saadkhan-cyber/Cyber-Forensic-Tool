"""Tiny .env loader (no extra dependency). Real environment variables always win."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"
DATA_DIR = BASE_DIR / "data"


def load_env():
    if not ENV_FILE.exists():
        return
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def get(name, default=""):
    return os.environ.get(name, default)


def set_values(values):
    """Persist locally; on Vercel credentials must be configured as environment variables."""
    if os.environ.get("VERCEL") == "1":
        raise RuntimeError(
            "Vercel cannot save settings to .env. Add SUPABASE_URL and "
            "SUPABASE_SERVICE_KEY in Vercel Project Settings > Environment Variables, "
            "then redeploy."
        )
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    remaining = dict(values)
    out = []
    for line in lines:
        key = line.split("=", 1)[0].strip()
        if key in remaining and "=" in line and not line.strip().startswith("#"):
            out.append(f"{key}={remaining.pop(key)}")
        else:
            out.append(line)
    out += [f"{k}={v}" for k, v in remaining.items()]
    ENV_FILE.write_text("\n".join(out) + "\n", encoding="utf-8")
    for k, v in values.items():
        os.environ[k] = v
