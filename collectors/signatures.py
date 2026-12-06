"""Authenticode signature check via PowerShell (Windows only). One batch call for all paths."""
import json
import os
import re
import subprocess
import tempfile

_cache = {}
MAX_PATHS = 150

_PS = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$paths = Get-Content -Raw -LiteralPath $env:FT_PATHS | ConvertFrom-Json;"
    "$out = foreach($p in $paths){"
    "  try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop;"
    "    [pscustomobject]@{path=$p; status=$s.Status.ToString(); subject=$s.SignerCertificate.Subject} }"
    "  catch { [pscustomobject]@{path=$p; status='Error'; subject=''} } };"
    "@($out) | ConvertTo-Json -Compress"
)


def _publisher(subject):
    if not subject:
        return ""
    m = re.search(r'CN=("([^"]+)"|([^,]+))', subject)
    return (m.group(2) or m.group(3)).strip() if m else ""


def check_signatures(paths):
    """Return {lowercase_path: {"status": "Valid|NotSigned|...", "publisher": str}}.
    Empty dict (= unknown) when not on Windows or PowerShell fails."""
    wanted = []
    for p in paths:
        if p and os.path.isfile(p) and p.lower() not in _cache and p not in wanted:
            wanted.append(p)
    wanted = wanted[:MAX_PATHS]
    if wanted and os.name == "nt":
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(wanted, f)
            env = dict(os.environ, FT_PATHS=tmp)
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS],
                capture_output=True, text=True, timeout=90, env=env,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            data = json.loads(proc.stdout) if proc.stdout.strip() else []
            if isinstance(data, dict):
                data = [data]
            for item in data:
                status = item.get("status", "Error")
                if status == "Error":
                    continue
                _cache[item["path"].lower()] = {
                    "status": status, "publisher": _publisher(item.get("subject", "")),
                }
        except Exception:
            pass
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    return {p.lower(): _cache[p.lower()] for p in paths if p and p.lower() in _cache}
