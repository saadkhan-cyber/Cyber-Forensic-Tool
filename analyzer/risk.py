"""Score-based risk engine. Every function returns
{"score": int, "level": "High|Medium|Low", "reasons": [str, ...]}.
Reasons are shown in the report so an analyst can see WHY something was flagged."""
import ntpath
import re

from analyzer.domain_rules import classify_url

HIGH_AT = 60
MEDIUM_AT = 25

# remote port -> (weight, description)
SUSPICIOUS_PORTS = {
    4444: (60, "Metasploit default reverse-shell port"),
    1337: (60, "Common backdoor / C2 callback port"),
    31337: (60, "Classic 'Back Orifice' backdoor port"),
    6667: (45, "IRC port, often abused for botnet C2"),
    8080: (20, "Alternate HTTP/proxy port, sometimes used by trojans"),
}
COMMON_REMOTE_PORTS = {53, 80, 123, 443, 465, 587, 993, 995, 5228, 8443}

# listening port -> (service, weight if exposed, suggestion)
RISKY_LISTEN = {
    21: ("FTP", 40, "Plain-text protocol. Disable it or switch to SFTP."),
    23: ("Telnet", 60, "Insecure, anyone on the network can sniff logins. Disable immediately."),
    135: ("RPC", 10, "Normal on Windows, but block it from the internet/untrusted networks with the firewall."),
    139: ("NetBIOS", 15, "Disable NetBIOS over TCP/IP if you don't use old-style file sharing."),
    445: ("SMB", 15, "Common ransomware target. Block inbound 445 on public networks / disable SMBv1."),
    3389: ("RDP", 45, "Brute-force target. Disable Remote Desktop if unused, otherwise keep it behind VPN with NLA on."),
    5900: ("VNC", 45, "Often has a weak password. Disable or tunnel it through VPN/SSH."),
    4444: ("Metasploit default", 60, "Typical backdoor port. Identify the process and verify it."),
    1337: ("Common backdoor", 60, "Typical backdoor port. Identify the process and verify it."),
    31337: ("Back Orifice", 60, "Classic backdoor port. Identify the process and verify it."),
    6667: ("IRC", 40, "Rarely needed. Check what is listening, IRC is often used for botnets."),
    3306: ("MySQL", 40, "Database reachable from the network. Set bind-address=127.0.0.1 in my.ini (or block 3306 in the firewall) unless other machines need it."),
    33060: ("MySQL X", 40, "Database reachable from the network. Set mysqlx-bind-address=127.0.0.1 or block 33060 in the firewall."),
    5432: ("PostgreSQL", 40, "Database reachable from the network. Set listen_addresses='localhost' unless needed remotely."),
    1433: ("SQL Server", 40, "Database reachable from the network. Restrict it with the firewall / disable TCP/IP if only used locally."),
    27017: ("MongoDB", 45, "Exposed MongoDB is a classic ransomware target. Bind to 127.0.0.1 and enable authentication."),
    6379: ("Redis", 45, "Exposed Redis is often unauthenticated. Bind to 127.0.0.1 and set a password."),
    9200: ("Elasticsearch", 40, "Search/DB service reachable from the network. Bind to localhost or secure it."),
}

SYSTEM_SERVICES = {"system", "svchost.exe", "lsass.exe", "wininit.exe", "services.exe", "spoolsv.exe"}

COMMON_PORTS = {
    80: "HTTP", 443: "HTTPS", 135: "RPC", 139: "NetBIOS", 445: "SMB", 3389: "RDP",
    5040: "Windows (CDPSvc)", 5357: "WSDAPI", 7680: "Windows Update delivery",
    49664: "Windows RPC (dynamic)", 8000: "HTTP-alt", 8080: "HTTP-proxy",
}

# location -> risk points for an executable running from there
LOCATION_POINTS = {
    "temp": 45, "downloads": 45, "public": 40, "appdata_roaming": 25, "programdata": 15,
    "appdata_local": 10, "other": 10, "user_programs": 0, "program_files": 0,
    "system": 0, "unknown": 0,
}
LOCATION_LABEL = {
    "temp": "a Temp folder", "downloads": "the Downloads folder", "public": "the Public folder",
    "appdata_roaming": "AppData\\Roaming", "programdata": "ProgramData",
    "appdata_local": "AppData\\Local", "other": "a non-standard location",
}
STRICT_LOCATIONS = {"temp", "downloads", "public"}

# Only trusted when it ALSO runs from a normal install location (stops "chrome.exe" in Temp).
TRUSTED_NAMES = {
    "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "opera.exe", "brave.exe",
    "onedrive.exe", "onedrive.sync.service.exe", "code.exe", "svchost.exe", "searchhost.exe",
    "systemsettings.exe", "lockapp.exe", "crossdeviceservice.exe", "outlook.exe", "teams.exe",
    "wps.exe", "wpscloudsvr.exe", "system", "lsass.exe", "services.exe", "wininit.exe",
    "spoolsv.exe", "dns.exe",
}
TRUSTED_LOCATIONS = {"system", "program_files", "user_programs", "appdata_local"}

LOLBINS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
           "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe"}
SCRIPT_EXTS = (".ps1", ".vbs", ".bat", ".cmd", ".js", ".scr")
EXEC_EXTS = (".exe", ".dll", ".msi", ".bat", ".ps1", ".vbs", ".scr", ".jar", ".cmd")


def level_for(score):
    if score >= HIGH_AT:
        return "High"
    if score >= MEDIUM_AT:
        return "Medium"
    return "Low"


def _result(score, reasons):
    score = max(0, int(score))
    return {"score": score, "level": level_for(score), "reasons": reasons}


def classify_location(path):
    p = (path or "").lower().replace("/", "\\")
    if not p:
        return "unknown"
    if "\\temp\\" in p or p.endswith("\\temp"):
        return "temp"
    if "\\downloads\\" in p:
        return "downloads"
    if p.startswith("c:\\users\\public\\"):
        return "public"
    if "\\appdata\\roaming\\" in p:
        return "appdata_roaming"
    if "\\appdata\\local\\programs\\" in p:
        return "user_programs"
    if "\\appdata\\local\\" in p:
        return "appdata_local"
    if "\\programdata\\" in p:
        return "programdata"
    if "\\program files" in p:
        return "program_files"
    if "\\windows\\" in p:
        return "system"
    return "other"


def _sig_for(sigs, path):
    if not sigs or not path:
        return None
    return sigs.get(path.lower())


def _apply_location_and_signature(path, sigs, score, reasons, check_unsigned=True):
    """Shared logic: location points + signature adjustment. Returns (score, loc, sig)."""
    loc = classify_location(path)
    sig = _sig_for(sigs, path)
    points = LOCATION_POINTS.get(loc, 0)
    valid = bool(sig and sig.get("status") == "Valid")
    if valid and loc not in STRICT_LOCATIONS:
        points = min(points, 10)
    if points:
        score += points
        reasons.append(f"Runs from {LOCATION_LABEL.get(loc, loc)}")
    if sig:
        status = sig.get("status")
        if valid:
            score -= 15
            pub = sig.get("publisher") or "a trusted publisher"
            reasons.append(f"Valid digital signature ({pub})")
        elif check_unsigned and status == "NotSigned":
            score += 20
            reasons.append("File is not digitally signed")
        elif check_unsigned and status in ("HashMismatch", "NotTrusted", "Invalid"):
            score += 35
            reasons.append(f"Signature problem: {status}")
    return score, loc, sig


def _trusted_name(name, loc):
    return (name or "").lower() in TRUSTED_NAMES and (loc in TRUSTED_LOCATIONS or loc == "unknown")


# ---------------------------------------------------------------- network
def score_connection(group, sigs=None):
    score, reasons = 0, []
    name = group.get("process_name") or "Unknown"
    port = group.get("remote_port") or 0
    path = group.get("exe", "")

    if port in SUSPICIOUS_PORTS:
        w, desc = SUSPICIOUS_PORTS[port]
        score += w
        reasons.append(f"Remote port {port}: {desc}")
    elif port and port not in COMMON_REMOTE_PORTS:
        score += 10
        reasons.append(f"Uncommon remote port {port}")

    if name == "Unknown":
        score += 15
        reasons.append("Owning process could not be resolved (run as Administrator)")

    count = group.get("count", 1)
    owner = group.get("attributed_to")
    if owner and (name == "Unknown" or name.startswith("(")):
        reasons.append(f"Same endpoint is also used by {owner} in this snapshot, so it most likely belongs to that process")
    elif count >= 20 and (name == "Unknown" or name.startswith("(")):
        score += 25
        reasons.append(f"{count} repeated connections to the same endpoint and the owning process is unknown "
                       "(could be a normal updater/telemetry, or beaconing). Identify it with TCPView / Resource Monitor while it is active")

    score, loc, _ = _apply_location_and_signature(path, sigs, score, reasons)

    if _trusted_name(name, loc) and loc != "unknown":
        score -= 30
        reasons.append(f"Known application ({name}) running from its normal location")
    return _result(score, reasons)


# ---------------------------------------------------------------- open ports
def score_listener(l, sigs=None):
    """Returns result dict plus 'suggestion'."""
    score, reasons, tips = 0, [], []
    port, exposed = l["port"], l["exposed"]
    name = l.get("process_name") or "Unknown"
    path = l.get("exe", "")

    if port in RISKY_LISTEN:
        svc, weight, tip = RISKY_LISTEN[port]
        w = weight if exposed else weight // 3
        score += w
        reasons.append(f"{svc} ({port}) is {'exposed to the network' if exposed else 'bound to localhost only'}")
        tips.append(tip)

    if name == "Unknown":
        score += 15 if exposed else 5
        reasons.append("Owning process could not be resolved")
        tips.append("Run the tool as Administrator to identify the process.")

    before = score
    score, loc, sig = _apply_location_and_signature(path, sigs, 0, reasons)
    if not exposed:
        score //= 2
    score += before
    if loc in STRICT_LOCATIONS | {"appdata_roaming"} and exposed:
        tips.append(f"Process runs from {LOCATION_LABEL[loc]} and is listening on the network. Verify the file, scan it, and kill it if unknown.")

    if _trusted_name(name, loc) and loc != "unknown":
        score -= 15
    if not tips and exposed and name.lower() in SYSTEM_SERVICES and loc in ("system", "unknown"):
        if name.lower() == "spoolsv.exe":
            tips.append("Print Spooler is reachable from the network. If you do not share printers, disable the Print Spooler service (it had serious past vulnerabilities).")
        elif port >= 49152:
            tips.append("Windows RPC dynamic port used by system services. Normal; just keep Windows Firewall on.")
        else:
            tips.append("Standard Windows service port. Normal; keep Windows Firewall on and block it on public networks.")
    if not tips:
        if exposed:
            tips.append("Listening on all interfaces. If it is not needed from other machines, bind to 127.0.0.1 or block the port in Windows Firewall.")
        else:
            tips.append("Localhost only: not reachable from the network. No action needed.")
    res = _result(score, reasons)
    res["suggestion"] = " ".join(tips)
    return res


# ---------------------------------------------------------------- persistence
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "regsvr32.exe", "bitsadmin.exe", "certutil.exe"}
_STRONG_ARGS = ("-enc", "-encodedcommand", "http://", "https://", "frombase64", "downloadstring",
                "iex", "-w hidden", "-windowstyle hidden")
_CLEANUP_RX = re.compile(r'/c\s+"?\s*(del|rmdir|rd|erase)\b')


def score_persistence(entry, sigs=None):
    score, reasons = 0, []
    exe = entry.get("exe", "")
    args = (entry.get("args") or "").lower()
    base = ntpath.basename(exe).lower()

    if base in LOLBINS:
        strong = any(x in args for x in _STRONG_ARGS)
        if strong:
            score += 70
            reasons.append(f"Startup runs {base} with encoded/remote/hidden payload indicators")
        elif base == "cmd.exe" and _CLEANUP_RX.search(args):
            reasons.append("cmd.exe one-time cleanup command (deletes old installer files), usually benign")
        elif base in SCRIPT_HOSTS:
            score += 30
            reasons.append(f"Startup runs a script host ({base}); verify the script")
        else:
            score += 10
            reasons.append(f"Startup runs {base}; check its arguments")
    else:
        score, _, _ = _apply_location_and_signature(exe, sigs, score, reasons)

    if entry.get("target_exists") is False:
        score += 10
        reasons.append("Target file no longer exists (stale or removed payload)")
    return _result(score, reasons)


# ---------------------------------------------------------------- files / events
def score_temp_file(f, sigs=None):
    score, reasons = 0, []
    name = (f.get("name") or "").lower()
    if name.endswith(SCRIPT_EXTS):
        score += 50
        reasons.append("Script file in Temp")
    else:
        score += 45
        reasons.append("Executable in Temp")
        sig = _sig_for(sigs, f.get("path", ""))
        if sig:
            if sig.get("status") == "Valid":
                score -= 15
                reasons.append(f"Valid digital signature ({sig.get('publisher') or 'publisher'})")
            elif sig.get("status") == "NotSigned":
                score += 20
                reasons.append("File is not digitally signed")
    return _result(score, reasons)


def score_url(url):
    hit = classify_url(url)
    if hit:
        category, weight = hit
        return _result(weight, [f"{category} (heuristic match, often linked to adware/scam redirects)"])
    return _result(0, [])


def score_download(d):
    score, reasons = 0, []
    fname = (d.get("file_name") or "").lower()
    if fname.endswith(EXEC_EXTS):
        score += 30
        reasons.append("Executable/script file downloaded")
    hit = classify_url(d.get("url", ""))
    if hit:
        score += hit[1]
        reasons.append(f"Downloaded from a {hit[0].lower()}")
    return _result(score, reasons)


def score_security_event(e):
    eid = str(e.get("event_id", ""))
    ins = e.get("details") or []
    score, reasons = 0, []
    if eid == "4625":
        score, reasons = 25, ["Failed logon attempt"]
    elif eid == "4624":
        ltype = ins[8] if len(ins) > 8 else ""
        if ltype == "3":
            score, reasons = 25, ["Network logon (type 3)"]
        elif ltype == "10":
            score, reasons = 25, ["Remote interactive (RDP) logon"]
    elif eid == "4688":
        proc = ins[5] if len(ins) > 5 else ""
        loc = classify_location(proc)
        if loc in STRICT_LOCATIONS:
            score, reasons = 45, [f"New process started from {LOCATION_LABEL[loc]}"]
    return _result(score, reasons)
