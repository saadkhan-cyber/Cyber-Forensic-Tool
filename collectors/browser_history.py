import os
import shutil
import sqlite3
import tempfile
import datetime
from pathlib import Path


def _get_user_paths():
    return {
        "Chrome": os.path.expanduser("~\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History"),
        "Edge": os.path.expanduser("~\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\History"),
    }


def _safe_copy_db(src_path):
    if not os.path.isfile(src_path):
        return None
    fd, tmp_path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    try:
        shutil.copy2(src_path, tmp_path)
        return tmp_path
    except Exception:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        return None


def _extract_history(db_path, limit=30):
    result = {"visited_urls": [], "downloads": []}
    if not db_path:
        return result
    conn = None
    try:
        conn = sqlite3.connect(db_path, timeout=2)
        conn.row_factory = sqlite3.Row

        rows = conn.execute(
            """
            SELECT url, title, last_visit_time
            FROM urls
            WHERE last_visit_time > 0
            ORDER BY last_visit_time DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        for row in rows:
            ts = _chrome_time_to_iso(row["last_visit_time"])
            result["visited_urls"].append({
                "url": row["url"],
                "title": row["title"],
                "timestamp": ts,
            })

        rows = conn.execute(
            """
            SELECT target_path, url, start_time, received_bytes, total_bytes
            FROM downloads
            WHERE start_time > 0
            ORDER BY start_time DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        for row in rows:
            ts = _chrome_time_to_iso(row["start_time"])
            result["downloads"].append({
                "file_name": row["target_path"],
                "url": row["url"],
                "timestamp": ts,
                "size_bytes": row["total_bytes"],
                "received_bytes": row["received_bytes"],
            })

    except Exception:
        pass
    finally:
        if conn:
            conn.close()
    return result


def _chrome_time_to_iso(chrome_timestamp):
    if not chrome_timestamp or chrome_timestamp == 0:
        return ""
    try:
        epoch_start = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
        dt = epoch_start + datetime.timedelta(microseconds=chrome_timestamp)
        return dt.isoformat()
    except Exception:
        return ""


def get_browser_history(limit=30):
    results = {}
    for browser, src in _get_user_paths().items():
        tmp = _safe_copy_db(src)
        data = _extract_history(tmp, limit)
        if tmp:
            try:
                os.unlink(tmp)
            except Exception:
                pass
        results[browser.lower()] = data
    return results