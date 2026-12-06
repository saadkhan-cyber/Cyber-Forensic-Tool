import ipaddress
import os

import psutil


def _is_exposed(ip):
    """Reachable from other machines = bound to anything except loopback."""
    try:
        return not ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return True


def get_listening_ports():
    """TCP ports in LISTEN state, merged per (port, pid) so IPv4 + IPv6 become one row."""
    rows = {}
    cache = {}
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return []
    own_pid = os.getpid()
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        if c.pid == own_pid:  # the forensic tool's own dashboard port
            continue
        key = (c.laddr.port, c.pid)
        row = rows.get(key)
        if row is None:
            name, exe = "", ""
            if c.pid:
                try:
                    p = psutil.Process(c.pid)
                    name = p.name()
                    try:
                        exe = p.exe()
                    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                        pass
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass
            row = rows[key] = {
                "port": c.laddr.port, "protocol": "TCP", "pid": c.pid,
                "process_name": name or "Unknown", "exe": exe,
                "binds": [], "exposed": False,
            }
        if c.laddr.ip not in row["binds"]:
            row["binds"].append(c.laddr.ip)
        row["exposed"] = row["exposed"] or _is_exposed(c.laddr.ip)
    return sorted(rows.values(), key=lambda r: r["port"])
