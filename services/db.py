"""Local SQLite store. EVERY result (scans, link checks, password checks, malware scans)
is saved here first; services.supabase_sync mirrors it to Supabase when configured."""
import datetime
import json
import os
import socket
import sqlite3
import threading
import uuid
from contextlib import closing
from pathlib import Path

from . import config

_lock = threading.Lock()
_path = None
_ready = False

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  title TEXT,
  risk_level TEXT,
  risk_score INTEGER DEFAULT 0,
  summary TEXT,
  payload TEXT,
  hostname TEXT,
  created_at TEXT,
  synced INTEGER DEFAULT 0,
  sync_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_records_kind ON records(kind, created_at);
"""
KINDS = ("forensic_scan", "link_check", "password_check", "malware_scan")


def _db_path():
    """Use writable ephemeral storage on Vercel and the normal data folder locally."""
    global _path
    if _path is None:
        if os.environ.get("VERCEL") == "1":
            # Vercel's deployed application directory (/var/task) is read-only.
            # /tmp is writable, but ephemeral; durable records must be mirrored to Supabase.
            _path = Path("/tmp/forensic.db")
        else:
            config.DATA_DIR.mkdir(parents=True, exist_ok=True)
            _path = Path(config.get("FORENSIC_DB") or (config.DATA_DIR / "forensic.db"))
            _path.parent.mkdir(parents=True, exist_ok=True)
    return _path


def configure(path):
    """Use another database file (tests)."""
    global _path, _ready
    _path, _ready = Path(path), False


def _conn():
    global _ready
    c = sqlite3.connect(_db_path(), timeout=10)
    c.row_factory = sqlite3.Row
    if not _ready:
        c.executescript(SCHEMA)
        _ready = True
    return c


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def save_record(kind, title, risk_level, risk_score, summary, payload, sync=True):
    rid = str(uuid.uuid4())
    with _lock, closing(_conn()) as c:
        c.execute(
            "INSERT INTO records (id, kind, title, risk_level, risk_score, summary, payload, hostname, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (rid, kind, title, risk_level, int(risk_score or 0), summary,
             json.dumps(payload, default=str), socket.gethostname(), _now()),
        )
        c.commit()
    if sync:
        from . import supabase_sync
        supabase_sync.sync_async()
    return rid


def save_forensic_report(report):
    ex = report.get("executive_summary", {})
    s = report.get("summary", {})
    status = ex.get("overall_threat_status", "Clean")
    level = {"Critical": "High", "Suspicious": "High", "Needs Review": "Medium"}.get(status, "Low")
    score = s.get("high_risk_count", 0) * 10 + s.get("medium_risk_count", 0) * 3
    host = report.get("meta", {}).get("hostname", "")
    summary = (f"{status}: {s.get('high_risk_count', 0)} high, {s.get('medium_risk_count', 0)} medium "
               f"risk items out of {s.get('total_events', 0)} checked.")
    return save_record("forensic_scan", f"Full PC scan ({host})", level, score, summary, report)


def _row(r, with_payload=False):
    d = {k: r[k] for k in ("id", "kind", "title", "risk_level", "risk_score", "summary",
                           "hostname", "created_at", "synced", "sync_error")}
    if with_payload:
        d["payload"] = json.loads(r["payload"]) if r["payload"] else None
    return d


def list_records(kind=None, risk=None, q=None, limit=50, offset=0):
    where, args = [], []
    if kind:
        where.append("kind = ?"); args.append(kind)
    if risk:
        where.append("risk_level = ?"); args.append(risk)
    if q:
        where.append("(title LIKE ? OR summary LIKE ?)"); args += [f"%{q}%", f"%{q}%"]
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    with closing(_conn()) as c:
        total = c.execute(f"SELECT COUNT(*) FROM records {clause}", args).fetchone()[0]
        rows = c.execute(
            f"SELECT * FROM records {clause} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            args + [max(1, min(limit, 500)), max(0, offset)]).fetchall()
    return [_row(r) for r in rows], total


def get_record(rid):
    with closing(_conn()) as c:
        r = c.execute("SELECT * FROM records WHERE id = ?", (rid,)).fetchone()
    return _row(r, True) if r else None


def delete_record(rid):
    with _lock, closing(_conn()) as c:
        n = c.execute("DELETE FROM records WHERE id = ?", (rid,)).rowcount
        c.commit()
    return n > 0


def export_rows(kind=None):
    with closing(_conn()) as c:
        q = "SELECT * FROM records" + (" WHERE kind = ?" if kind else "") + " ORDER BY created_at DESC"
        rows = c.execute(q, (kind,) if kind else ()).fetchall()
    return [_row(r, True) for r in rows]


def unsynced(limit=25):
    with closing(_conn()) as c:
        rows = c.execute("SELECT * FROM records WHERE synced = 0 ORDER BY created_at LIMIT ?", (limit,)).fetchall()
    return [_row(r, True) for r in rows]


def mark_synced(ids, error=None):
    with _lock, closing(_conn()) as c:
        for rid in ids:
            c.execute("UPDATE records SET synced = ?, sync_error = ? WHERE id = ?",
                      (0 if error else 1, error, rid))
        c.commit()


def stats():
    with closing(_conn()) as c:
        total = c.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        by_kind = {r[0]: r[1] for r in c.execute("SELECT kind, COUNT(*) FROM records GROUP BY kind")}
        by_risk = {r[0] or "Info": r[1] for r in c.execute("SELECT risk_level, COUNT(*) FROM records GROUP BY risk_level")}
        unsynced_n = c.execute("SELECT COUNT(*) FROM records WHERE synced = 0").fetchone()[0]
        today = datetime.datetime.now(datetime.timezone.utc).date()
        days = [(today - datetime.timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
        per_day = {r[0]: r[1] for r in c.execute(
            "SELECT substr(created_at,1,10), COUNT(*) FROM records WHERE created_at >= ? GROUP BY 1", (days[0],))}
        latest = c.execute("SELECT * FROM records ORDER BY created_at DESC LIMIT 8").fetchall()
    return {
        "total": total, "by_kind": {k: by_kind.get(k, 0) for k in KINDS}, "by_risk": by_risk,
        "unsynced": unsynced_n, "today": per_day.get(today.isoformat(), 0),
        "per_day": [{"day": d, "count": per_day.get(d, 0)} for d in days],
        "latest": [_row(r) for r in latest],
    }
