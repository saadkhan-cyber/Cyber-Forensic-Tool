"""Mirror local records to Supabase through its REST API (PostgREST). Standard library only."""
import json
import re
import threading
import urllib.error
import urllib.request

from . import config, db

TABLE = "scan_records"
_sync_lock = threading.Lock()


def _creds():
    url = config.get("SUPABASE_URL").rstrip("/")
    key = config.get("SUPABASE_SERVICE_KEY")
    return url, key


def configured():
    url, key = _creds()
    return bool(url and key)


def normalize_url(url):
    url = (url or "").strip().rstrip("/")
    url = re.sub(r"/rest/v1$", "", url)
    if not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?$", url):
        raise ValueError("Supabase URL must look like https://xxxx.supabase.co")
    return url


def _request(method, path, body=None, extra=None, timeout=15):
    url, key = _creds()
    headers = {"apikey": key, "Content-Type": "application/json", "Accept": "application/json"}
    if key.startswith("eyJ"):  # legacy JWT keys are also sent as Bearer; sb_secret_ keys are not JWTs
        headers["Authorization"] = f"Bearer {key}"
    headers.update(extra or {})
    data = json.dumps(body, default=str).encode() if body is not None else None
    req = urllib.request.Request(f"{url}/rest/v1/{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"message": raw[:200]}


def status():
    """Connection test with a human-readable message."""
    if not configured():
        return {"configured": False, "connected": False, "table_ok": False,
                "message": "Not connected yet. Records are saved on this PC only."}
    try:
        code, data = _request("GET", f"{TABLE}?select=id&limit=1", timeout=8)
    except Exception as e:
        return {"configured": True, "connected": False, "table_ok": False,
                "message": f"Could not reach Supabase: {e}"}
    if code == 200:
        return {"configured": True, "connected": True, "table_ok": True, "message": "Connected. Records are being saved to Supabase."}
    msg = (data or {}).get("message", "") if isinstance(data, dict) else ""
    if code == 404 or (isinstance(data, dict) and data.get("code") in ("PGRST205", "42P01")):
        return {"configured": True, "connected": True, "table_ok": False,
                "message": "Connected, but the table 'scan_records' does not exist. Run supabase_schema.sql in the Supabase SQL Editor."}
    if code in (401, 403):
        return {"configured": True, "connected": False, "table_ok": False,
                "message": "Supabase rejected the key. Use the secret/service_role key (not the public anon key)."}
    return {"configured": True, "connected": False, "table_ok": False, "message": f"Supabase error {code}: {msg}"}


def sync_pending(limit=25):
    if not configured():
        return {"pushed": 0, "failed": 0, "message": "Supabase is not configured."}
    with _sync_lock:
        rows = db.unsynced(limit)
        if not rows:
            return {"pushed": 0, "failed": 0, "message": "Everything is already synced."}
        body = [{"id": r["id"], "kind": r["kind"], "title": r["title"], "risk_level": r["risk_level"],
                 "risk_score": r["risk_score"], "summary": r["summary"], "payload": r["payload"],
                 "hostname": r["hostname"], "created_at": r["created_at"]} for r in rows]
        ids = [r["id"] for r in rows]
        try:
            code, data = _request("POST", f"{TABLE}?on_conflict=id", body,
                                  {"Prefer": "resolution=merge-duplicates,return=minimal"}, timeout=30)
        except Exception as e:
            db.mark_synced(ids, str(e)[:200])
            return {"pushed": 0, "failed": len(ids), "message": f"Network error: {e}"}
        if code in (200, 201, 204):
            db.mark_synced(ids)
            return {"pushed": len(ids), "failed": 0, "message": f"Synced {len(ids)} record(s)."}
        msg = (data or {}).get("message", str(data)) if isinstance(data, dict) else str(data)
        db.mark_synced(ids, f"{code}: {msg}"[:200])
        return {"pushed": 0, "failed": len(ids), "message": f"Supabase error {code}: {msg}"}


def sync_async():
    if configured():
        threading.Thread(target=sync_pending, daemon=True).start()


def delete_remote(rid):
    if not configured():
        return
    try:
        _request("DELETE", f"{TABLE}?id=eq.{rid}", extra={"Prefer": "return=minimal"}, timeout=10)
    except Exception:
        pass
