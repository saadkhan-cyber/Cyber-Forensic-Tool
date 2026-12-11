"""Extra API: security tools (link / password / malware), history + admin dashboard.
The original forensic endpoints stay in main.py untouched."""
import csv
import io
import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from analyzer.domain_rules import sanitize_url
from services import admin_auth, config, db, supabase_sync
from tools.link_checker import check_link
from tools.malware_scanner import MAX_BYTES, scan_bytes
from tools.password_checker import analyze_password, generate_password

router = APIRouter(prefix="/api")


def admin_required(request: Request):
    if not admin_auth.verify(request.headers.get("X-Admin-Token", "")):
        raise HTTPException(401, "Please log in as admin.")


def _safe_save(*args, **kwargs):
    """Saving history must never break a tool."""
    try:
        return db.save_record(*args, **kwargs)
    except Exception:
        return None


# ------------------------------------------------------------------ status
@router.get("/status")
def status():
    return {"version": "2.0.0", "supabase_configured": supabase_sync.configured(),
            "virustotal": bool(config.get("VIRUSTOTAL_API_KEY"))}


# ------------------------------------------------------------------ tools
class LinkReq(BaseModel):
    url: str
    expand: bool = True


@router.post("/tools/link-check")
async def link_check(req: LinkReq):
    try:
        result = await run_in_threadpool(check_link, req.url, req.expand, False, 6, 8,
                                         config.get("VIRUSTOTAL_API_KEY") or None)
    except ValueError as e:
        raise HTTPException(400, str(e))
    rid = _safe_save("link_check", f"Link: {result['final_domain'] or result['url'][:60]}", result["level"], result["score"],
                     f"{result['verdict']}: {result['url'][:120]}", result)
    result["record_id"] = rid
    return result


class PasswordReq(BaseModel):
    password: str
    check_breach: bool = False
    save: bool = False


@router.post("/tools/password-check")
async def password_check(req: PasswordReq):
    try:
        result = await run_in_threadpool(analyze_password, req.password[:256], req.check_breach)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if req.save:  # only the verdict is stored, NEVER the password
        result["record_id"] = _safe_save(
            "password_check", "Password check", result["level"], 100 - result["score"] * 25,
            f"{result['label']} ({result['length']} characters)"
            + (", found in data leaks" if result["breached"] else ""),
            {k: v for k, v in result.items() if k != "record_id"})
    return result


@router.get("/tools/password-generate")
def password_generate(length: int = 16):
    return {"password": generate_password(length)}


@router.post("/tools/malware-scan")
async def malware_scan(request: Request, filename: str = "unknown"):
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BYTES:
        raise HTTPException(413, f"File too large (limit {MAX_BYTES // 1024 // 1024} MB).")
    chunks, total = [], 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BYTES:
            raise HTTPException(413, f"File too large (limit {MAX_BYTES // 1024 // 1024} MB).")
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(400, "The file is empty.")
    result = await run_in_threadpool(scan_bytes, data, filename, config.get("VIRUSTOTAL_API_KEY") or None)
    result["record_id"] = _safe_save("malware_scan", f"File: {result['filename']}", result["level"], result["score"],
                                     f"{result['verdict']} ({result['type_name']}, {result['size']:,} bytes)", result)
    return result


# ------------------------------------------------------------------ admin
class LoginReq(BaseModel):
    password: str


@router.post("/admin/login")
def admin_login(req: LoginReq, request: Request):
    ip = request.client.host if request.client else "local"
    token, err = admin_auth.login(req.password, ip)
    if not token:
        raise HTTPException(401, err)
    return {"token": token}


@router.post("/admin/logout", dependencies=[Depends(admin_required)])
def admin_logout(request: Request):
    admin_auth.logout(request.headers.get("X-Admin-Token", ""))
    return {"ok": True}


@router.get("/admin/stats", dependencies=[Depends(admin_required)])
def admin_stats():
    s = db.stats()
    s["supabase_configured"] = supabase_sync.configured()
    return s


@router.get("/admin/records", dependencies=[Depends(admin_required)])
def admin_records(kind: str = "", risk: str = "", q: str = "", limit: int = 50, offset: int = 0):
    rows, total = db.list_records(kind or None, risk or None, q or None, limit, offset)
    return {"records": rows, "total": total}


@router.get("/admin/records/{rid}", dependencies=[Depends(admin_required)])
def admin_record(rid: str):
    r = db.get_record(rid)
    if not r:
        raise HTTPException(404, "Record not found.")
    return r


@router.delete("/admin/records/{rid}", dependencies=[Depends(admin_required)])
def admin_delete(rid: str):
    if not db.delete_record(rid):
        raise HTTPException(404, "Record not found.")
    supabase_sync.delete_remote(rid)
    return {"ok": True}


@router.get("/admin/export", dependencies=[Depends(admin_required)])
def admin_export(format: str = "csv", kind: str = ""):
    rows = db.export_rows(kind or None)
    if format == "json":
        return Response(json.dumps(rows, indent=2, default=str), media_type="application/json",
                        headers={"Content-Disposition": "attachment; filename=records.json"})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "created_at", "kind", "risk_level", "risk_score", "title", "summary", "hostname", "synced"])
    for r in rows:
        w.writerow([r["id"], r["created_at"], r["kind"], r["risk_level"], r["risk_score"], r["title"],
                    r["summary"], r["hostname"], r["synced"]])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=records.csv"})


@router.get("/admin/supabase/status", dependencies=[Depends(admin_required)])
def sb_status():
    st = supabase_sync.status()
    st["unsynced"] = db.stats()["unsynced"]
    return st


@router.post("/admin/supabase/sync", dependencies=[Depends(admin_required)])
async def sb_sync():
    return await run_in_threadpool(supabase_sync.sync_pending, 200)


class SupabaseCfg(BaseModel):
    url: str
    key: str


@router.post("/admin/supabase/config", dependencies=[Depends(admin_required)])
async def sb_config(cfg: SupabaseCfg):
    try:
        url = supabase_sync.normalize_url(cfg.url)
    except ValueError as e:
        raise HTTPException(400, str(e))
    key = cfg.key.strip()
    if len(key) < 20:
        raise HTTPException(400, "That key looks too short. Copy the full secret / service_role key.")
    try:
        config.set_values({"SUPABASE_URL": url, "SUPABASE_SERVICE_KEY": key})
    except RuntimeError as e:
        raise HTTPException(400, str(e))
    st = await run_in_threadpool(supabase_sync.status)
    if st["connected"] and st["table_ok"]:
        await run_in_threadpool(supabase_sync.sync_pending, 200)
    st["unsynced"] = db.stats()["unsynced"]
    return st


@router.get("/admin/audit-log", dependencies=[Depends(admin_required)])
def audit_log(lines: int = 100):
    f = Path("security_audit.log")
    if not f.exists():
        return {"lines": []}
    text = f.read_text(encoding="utf-8", errors="replace").splitlines()
    return {"lines": text[-max(1, min(lines, 500)):][::-1]}
