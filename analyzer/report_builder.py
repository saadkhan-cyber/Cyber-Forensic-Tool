import ctypes
import datetime
import hashlib
import json
import os
import platform
import socket
import time

from analyzer import risk
from analyzer.domain_rules import is_self_url, sanitize_url, url_fingerprint
from analyzer.netintel import enrich_ips
from collectors.browser_history import get_browser_history
from collectors.event_logs import fetch_security_events
from collectors.open_ports import get_listening_ports
from collectors.persistence import get_persistence_report
from collectors.signatures import check_signatures
from collectors.system_info import get_network_connections, get_usb_history

TOOL_VERSION = "1.1.0"
_UTC = datetime.timezone.utc


# ------------------------------------------------------------------ helpers
def _is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _normalize_timestamp(raw):
    """Anything -> ISO-8601 in UTC (naive values are assumed to be local time)."""
    if not raw:
        return ""
    if isinstance(raw, datetime.datetime):
        dt = raw
    else:
        s = str(raw).strip()
        dt = None
        try:
            dt = datetime.datetime.fromisoformat(s)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
                try:
                    dt = datetime.datetime.strptime(s, fmt)
                    break
                except ValueError:
                    continue
        if dt is None:
            return s
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt.astimezone(_UTC).isoformat()


def _entry_timestamp(entry):
    return _normalize_timestamp(
        entry.get("timestamp") or entry.get("registry_last_write") or entry.get("modified") or ""
    )


def _apply(item, result):
    item["risk_level"] = result["level"]
    item["risk_score"] = result["score"]
    item["reasons"] = result["reasons"]
    return item


def _sha256(obj):
    return hashlib.sha256(json.dumps(obj, default=str, sort_keys=True).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ sections
def _build_network(net, sigs):
    groups = {}
    for c in net:
        key = (c["process_name"], c["remote_ip"], c["remote_port"])
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                "process_name": c["process_name"], "exe": c.get("exe", ""),
                "remote_ip": c["remote_ip"], "remote_port": c["remote_port"],
                "count": 0, "statuses": set(), "pids": set(),
            }
        g["count"] += 1
        g["statuses"].add(c.get("status", ""))
        if c.get("pid"):
            g["pids"].add(c["pid"])
        if not g["exe"] and c.get("exe"):
            g["exe"] = c["exe"]
    # Closed sockets (TIME_WAIT) have no owner; if the same ip:port is also held by a resolved
    # process in this snapshot, that process is the most likely owner.
    unresolved = lambda n: n == "Unknown" or n.startswith("(")
    owners = {}
    for g in groups.values():
        if not unresolved(g["process_name"]):
            owners.setdefault((g["remote_ip"], g["remote_port"]), set()).add(g["process_name"])
    for g in groups.values():
        if unresolved(g["process_name"]):
            names = owners.get((g["remote_ip"], g["remote_port"]))
            if names:
                g["attributed_to"] = ", ".join(sorted(names))
    intel = enrich_ips([g["remote_ip"] for g in groups.values()])
    out = []
    for g in groups.values():
        g["statuses"] = sorted(g["statuses"])
        g["pids"] = sorted(g["pids"])
        g.update(intel.get(g["remote_ip"], {"hostname": "", "org": ""}))
        out.append(_apply(g, risk.score_connection(g, sigs)))
    out.sort(key=lambda g: (-g["risk_score"], -g["count"], g["process_name"]))
    return out


def _build_ports(listeners, sigs):
    out = []
    for l in listeners:
        res = risk.score_listener(l, sigs)
        l["service"] = risk.COMMON_PORTS.get(l["port"]) or (
            risk.RISKY_LISTEN[l["port"]][0] if l["port"] in risk.RISKY_LISTEN else "")
        l["suggestion"] = res["suggestion"]
        out.append(_apply(l, res))
    out.sort(key=lambda r: (-r["risk_score"], not r["exposed"], r["port"]))
    return out


def _build_persistence(entries, sigs):
    out = []
    for e in entries:
        sig = sigs.get((e.get("exe") or "").lower())
        e["signature"] = sig["status"] if sig else "Unknown"
        e["publisher"] = sig["publisher"] if sig else ""
        res = risk.score_persistence(e, sigs)
        _apply(e, res)
        e["is_suspicious"] = res["level"] != "Low"
        out.append(e)
    out.sort(key=lambda e: (-e["risk_score"], e["name"].lower()))
    return out


def _build_timeline(usb, browser, logs, temp_files, sigs):
    timeline, seen = [], {}

    for tf in temp_files:
        timeline.append(_apply({
            "source": "temp_suspicious", "event_type": "Suspicious Temp File",
            "timestamp": _entry_timestamp(tf), "details": tf,
        }, risk.score_temp_file(tf, sigs)))

    for u in usb:
        ts = _entry_timestamp(u)
        if ts:
            timeline.append(_apply({
                "source": "usb_history", "event_type": "USB Device",
                "timestamp": ts, "details": u,
            }, {"score": 0, "level": "Low", "reasons": []}))

    if isinstance(browser, dict):
        for browser_name, bdata in browser.items():
            for kind, items in (("URL Visit", bdata.get("visited_urls", [])),
                                ("Download", bdata.get("downloads", []))):
                for v in items:
                    url = v.get("url", "")
                    if is_self_url(url):  # the tool's own dashboard
                        continue
                    ts = _entry_timestamp(v)
                    if not ts:
                        continue
                    key = (kind, ts, url, v.get("file_name", ""))
                    if key in seen:  # same visit stored by Chrome and Edge
                        ev = seen[key]
                        if browser_name not in ev["details"]["browsers"]:
                            ev["details"]["browsers"].append(browser_name)
                            ev["source"] = "browser_" + "+".join(ev["details"]["browsers"])
                        continue
                    v["browsers"] = [browser_name]
                    res = risk.score_download(v) if kind == "Download" else risk.score_url(url)
                    # Reports/PDFs must not leak tokens: store masked URL + hash of the original.
                    v["url_sha256"] = url_fingerprint(url)
                    v["url"] = sanitize_url(url)
                    ev = _apply({
                        "source": f"browser_{browser_name}", "event_type": kind,
                        "timestamp": ts, "details": v,
                    }, res)
                    seen[key] = ev
                    timeline.append(ev)

    if isinstance(logs, dict):
        for e in logs.get("events", []):
            ts = _entry_timestamp(e)
            if ts:
                timeline.append(_apply({
                    "source": "security_log", "event_type": f"Event ID {e.get('event_id', '')}",
                    "timestamp": ts, "details": e,
                }, risk.score_security_event(e)))

    failed = [e for e in timeline if e["details"].get("event_id") == "4625"]
    if len(failed) >= 5:  # a burst of failures is a brute-force indicator
        for e in failed:
            e["risk_score"] = 60
            e["risk_level"] = "High"
            e["reasons"] = [f"{len(failed)} failed logons in the collected window (possible brute force)"]

    timeline.sort(key=lambda x: x["timestamp"])
    return timeline


# ------------------------------------------------------------------ verdict
def _count(items, level):
    return sum(1 for i in items if i.get("risk_level") == level)


def _top_names(items, label, n=3):
    names = [label(i) for i in items[:n]]
    extra = len(items) - n
    return ", ".join(names) + (f" (+{extra} more)" if extra > 0 else "")


def _build_executive_summary(timeline, persistence, network, ports, usb, warnings):
    everything = timeline + persistence + network + ports
    high_items = [i for i in everything if i["risk_level"] == "High"]
    med_items = [i for i in everything if i["risk_level"] == "Medium"]
    high, medium = len(high_items), len(med_items)

    if high >= 3:
        status = "Critical"
    elif high >= 1:
        status = "Suspicious"
    elif medium >= 1:
        status = "Needs Review"
    else:
        status = "Clean"

    status_reasons = []
    if high:
        status_reasons.append(f"{high} High-risk item(s): " + _top_names(
            high_items, lambda i: (i["reasons"][0] if i.get("reasons") else "high risk")))
    if medium:
        status_reasons.append(f"{medium} Medium-risk item(s) need a manual look.")
    if not high and not medium:
        status_reasons.append("No item reached the Medium risk threshold.")

    findings = []
    n_conn = sum(g["count"] for g in network)
    flagged_net = [g for g in network if g["risk_level"] != "Low"]
    unresolved = sum(g["count"] for g in network if g["process_name"] == "Unknown")
    if network:
        line = f"{n_conn} external connection(s) to {len({g['remote_ip'] for g in network})} unique IP(s) across {len(network)} process/endpoint pair(s)."
        line += (f" {len(flagged_net)} flagged for review." if flagged_net
                 else " None matched C2/exfiltration indicators.")
        findings.append(line)
    if unresolved:
        findings.append(f"{unresolved} connection(s) have an unresolved owning process (run as Administrator for full detail).")

    exposed = [p for p in ports if p["exposed"]]
    flagged_ports = [p for p in ports if p["risk_level"] != "Low"]
    if ports:
        findings.append(f"{len(ports)} listening TCP port(s), {len(exposed)} reachable from the network"
                        + (f", {len(flagged_ports)} flagged." if flagged_ports else ", none flagged."))
    flagged_pers = [p for p in persistence if p["risk_level"] != "Low"]
    if persistence:
        findings.append(f"{len(persistence)} startup entries, {len(flagged_pers)} flagged."
                        if flagged_pers else f"{len(persistence)} startup entries, none suspicious.")
    risky_sites = [e for e in timeline if e["event_type"] == "URL Visit" and e["risk_level"] != "Low"]
    if risky_sites:
        cats = sorted({e["reasons"][0].split(" (")[0] for e in risky_sites})
        findings.append(f"{len(risky_sites)} visit(s) to risky sites ({', '.join(cats)}): possible adware / scam redirect exposure.")
    exe_dl = [e for e in timeline if e["event_type"] == "Download" and e["risk_level"] != "Low"]
    if exe_dl:
        findings.append(f"{len(exe_dl)} executable/script download(s) flagged.")
    if usb:
        findings.append(f"{len(usb)} USB storage device(s) in registry history.")
    failed = [e for e in timeline if e["details"].get("event_id") == "4625"]
    if failed:
        findings.append(f"{len(failed)} failed logon attempt(s) recorded.")
    temp_f = [e for e in timeline if e["source"] == "temp_suspicious"]
    if temp_f:
        findings.append(f"{len(temp_f)} executable/script file(s) in Temp folders.")
    if not findings:
        findings.append("No data collected.")

    actions = []
    if high >= 3:
        actions.append("Escalate to the security team: multiple High-risk indicators detected.")
    if high:
        actions.append("Isolate the machine from the network until the High-risk items are verified.")
    if any(p["risk_level"] == "High" for p in persistence) or flagged_pers:
        actions.append("Verify flagged startup entries and remove any you did not install.")
    if flagged_ports:
        actions.append("Review flagged open ports: close unneeded services or block them in Windows Firewall (see suggestions in the Open Ports table).")
    if flagged_net and not high:
        actions.append("Check the flagged connections' processes and destination hosts.")
    if risky_sites:
        actions.append("Run a full antivirus/adware scan and review browser extensions/notification permissions.")
    if exe_dl or temp_f:
        actions.append("Scan downloaded/Temp executables and upload unknown samples to a sandbox.")
    if failed:
        actions.append("Enable account lockout and MFA, and review who tried to log in.")
    if not actions:
        actions.append("No immediate action required. Continue routine monitoring.")

    return {
        "overall_threat_status": status,
        "status_reasons": status_reasons,
        "key_findings": findings,
        "recommended_actions": actions,
    }


# ------------------------------------------------------------------ entry point
def build_full_report():
    started = time.time()
    warnings = []

    def safe(name, fn, default):
        try:
            return fn()
        except Exception as exc:
            warnings.append(f"{name} collector failed: {type(exc).__name__}: {exc}")
            return default

    usb = safe("USB", get_usb_history, [])
    net = safe("Network", get_network_connections, [])
    ports_raw = safe("Open ports", get_listening_ports, [])
    browser = safe("Browser", lambda: get_browser_history(limit=30), {})
    logs = safe("Event log", lambda: fetch_security_events(max_events=25), {})
    persistence_raw = safe("Persistence", get_persistence_report, {})

    admin = _is_admin()
    if os.name == "nt" and not admin:
        warnings.append("Not running as Administrator: Security log is unreadable and some process names/paths may be unresolved.")
    if isinstance(logs, dict) and logs.get("error"):
        warnings.append(f"Event log: {logs['error']}")

    startup = persistence_raw.get("startup_entries", [])
    temp_files = persistence_raw.get("temp_suspicious_files", [])

    # One batch signature check for every unique executable we care about.
    paths = []
    for src in (startup, net, ports_raw):
        paths += [x.get("exe") for x in src]
    paths += [f["path"] for f in temp_files[:50]]
    sigs = check_signatures(list(dict.fromkeys(p for p in paths if p)))
    if os.name == "nt" and not sigs and paths:
        warnings.append("Digital-signature check returned no data (PowerShell unavailable?). Risk is based on location/port only.")

    persistence = _build_persistence(startup, sigs)
    network = _build_network(net, sigs)
    ports = _build_ports(ports_raw, sigs)
    timeline = _build_timeline(usb, browser, logs, temp_files, sigs)

    everything = timeline + persistence + network + ports
    undated_usb = [u for u in usb if not _entry_timestamp(u)]
    summary = {
        "total_events": len(everything) + len(undated_usb),
        "high_risk_count": _count(everything, "High"),
        "medium_risk_count": _count(everything, "Medium"),
        "low_risk_count": _count(everything, "Low"),
        "usb_count": len(usb),
        "open_ports": len(ports),
        "exposed_ports": sum(1 for p in ports if p["exposed"]),
        "raw_connection_count": len(net),
    }

    sections = {
        "timeline": timeline, "persistence": persistence, "network": network,
        "open_ports": ports, "usb_devices": usb,
    }
    for g in network:  # make JSON-hashable / serialisable
        g["statuses"], g["pids"] = list(g["statuses"]), list(g["pids"])

    report = {
        "generated_at": datetime.datetime.now(_UTC).isoformat(),
        "meta": {
            "hostname": socket.gethostname(),
            "os": platform.platform(),
            "tool_version": TOOL_VERSION,
            "run_as_admin": admin,
            "collection_seconds": round(time.time() - started, 2),
            "warnings": warnings,
        },
        "summary": summary,
        "executive_summary": _build_executive_summary(timeline, persistence, network, ports, usb, warnings),
        **sections,
        "artifact_hashes": {name: _sha256(data) for name, data in sections.items()},
    }
    report["sha256_hash"] = _sha256(report)
    return report
