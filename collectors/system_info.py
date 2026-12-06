import datetime
import ipaddress
import re

import psutil

try:
    import winreg
except ImportError:  # non-Windows (development / tests)
    winreg = None


def _filetime_to_iso(ft):
    """Windows FILETIME (100 ns ticks since 1601-01-01 UTC) -> ISO string."""
    if not ft:
        return ""
    try:
        epoch = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
        return (epoch + datetime.timedelta(microseconds=ft // 10)).isoformat()
    except (OverflowError, ValueError):
        return ""


def _parse_usbstor_name(name):
    # e.g. Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00
    m = re.search(r"Ven_(.*?)&Prod_(.*?)&Rev_(.*)$", name)
    if m:
        return m.group(1), m.group(2).replace("_", " "), m.group(3)
    return "", "", ""


def get_usb_history():
    usb_devices = []
    if winreg is None:
        return usb_devices
    key_path = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
    except OSError:
        return usb_devices
    try:
        i = 0
        while True:
            try:
                usb_name = winreg.EnumKey(key, i)
            except OSError:
                break
            i += 1
            try:
                sub_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{key_path}\\{usb_name}")
            except OSError:
                continue
            vendor, product, rev = _parse_usbstor_name(usb_name)
            j = 0
            while True:
                try:
                    serial = winreg.EnumKey(sub_key, j)
                except OSError:
                    break
                j += 1
                try:
                    dev_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{key_path}\\{usb_name}\\{serial}")
                except OSError:
                    continue
                friendly = ""
                try:
                    friendly = winreg.QueryValueEx(dev_key, "FriendlyName")[0]
                except OSError:
                    pass
                last_write = ""
                try:
                    # QueryInfoKey -> (subkeys, values, last_write_filetime)
                    last_write = _filetime_to_iso(winreg.QueryInfoKey(dev_key)[2])
                except Exception:
                    pass
                usb_devices.append({
                    "device_name": friendly or usb_name,
                    "serial_number": serial,
                    "vendor_id": vendor,
                    "product_id": product,
                    "revision": rev,
                    # Registry key last-write time: approximates last connect/driver install,
                    # it is NOT a guaranteed "first seen" time.
                    "registry_last_write": last_write,
                })
                winreg.CloseKey(dev_key)
            winreg.CloseKey(sub_key)
    finally:
        winreg.CloseKey(key)
    return usb_devices


def _is_external(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _proc_info(pid, cache):
    if pid in cache:
        return cache[pid]
    info = {"name": "", "exe": ""}
    if pid:
        try:
            p = psutil.Process(pid)
            info["name"] = p.name()
            try:
                info["exe"] = p.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                pass
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            pass
    cache[pid] = info
    return info


def get_network_connections():
    """External (public-IP) connections with process name + exe path."""
    connections = []
    cache = {}
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return connections
    for conn in conns:
        if not (conn.raddr and conn.raddr.ip and _is_external(conn.raddr.ip)):
            continue
        info = _proc_info(conn.pid, cache)
        name = info["name"]
        if not name:
            # TIME_WAIT etc. sockets have no owning process (pid 0), that is normal, not suspicious.
            name = "(closed socket)" if not conn.pid else "Unknown"
        connections.append({
            "process_name": name,
            "exe": info["exe"],
            "pid": conn.pid,
            "local_ip": conn.laddr.ip if conn.laddr else "",
            "local_port": conn.laddr.port if conn.laddr else 0,
            "remote_ip": conn.raddr.ip,
            "remote_port": conn.raddr.port,
            "status": conn.status,
        })
    return connections
