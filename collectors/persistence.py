import datetime
import os
import re
from pathlib import Path

try:
    import winreg
except ImportError:  # non-Windows (development / tests)
    winreg = None

_EXE_RX = re.compile(r"^(.*?\.(?:exe|bat|cmd|com|scr|vbs|js|ps1|dll|msi))(?:\s+(.*))?$", re.I)


def parse_command(value):
    """Split a Run-key command into (executable, arguments); expands %ENVVARS%."""
    v = os.path.expandvars((value or "").strip())
    if v.startswith('"'):
        end = v.find('"', 1)
        if end > 0:
            return v[1:end], v[end + 1:].strip()
        return v[1:], ""
    m = _EXE_RX.match(v)
    if m:
        return m.group(1), (m.group(2) or "")
    parts = v.split(None, 1)
    return (parts[0] if parts else ""), (parts[1] if len(parts) > 1 else "")


def _filetime_to_iso(ft):
    if not ft:
        return ""
    try:
        epoch = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
        return (epoch + datetime.timedelta(microseconds=ft // 10)).isoformat()
    except (OverflowError, ValueError):
        return ""


def _make_entry(name, value, hive, key_path, key_last_write=""):
    exe, args = parse_command(value)
    return {
        "name": name,
        "path": value,
        "exe": exe,
        "args": args,
        "hive": hive,
        "key_path": key_path,
        "target_exists": os.path.isfile(exe) if exe and os.name == "nt" else None,
        # Last write time of the whole Run key (not of this single value): approximate only.
        "key_last_write": key_last_write,
    }


def get_startup_entries():
    entries = []
    if winreg is not None:
        run = r"Software\Microsoft\Windows\CurrentVersion\Run"
        once = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
        wow = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
        locations = [
            (winreg.HKEY_CURRENT_USER, "HKCU", run),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM", run),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM", wow),
            (winreg.HKEY_CURRENT_USER, "HKCU", once),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM", once),
        ]
        for hive, hive_name, key_path in locations:
            try:
                key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ)
            except OSError:
                continue
            try:
                last_write = _filetime_to_iso(winreg.QueryInfoKey(key)[2])
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    i += 1
                    entries.append(_make_entry(name, str(value), hive_name, key_path, last_write))
            finally:
                winreg.CloseKey(key)

    # Startup folders (per-user and all-users)
    folders = [
        Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup",
        Path(os.environ.get("PROGRAMDATA", "")) / "Microsoft/Windows/Start Menu/Programs/StartUp",
    ]
    for folder in folders:
        try:
            if not folder.is_dir():
                continue
            for f in folder.iterdir():
                if f.name.lower() == "desktop.ini":
                    continue
                mtime = datetime.datetime.fromtimestamp(f.stat().st_mtime, datetime.timezone.utc).isoformat()
                e = _make_entry(f.name, str(f), "StartupFolder", str(folder), mtime)
                entries.append(e)
        except OSError:
            continue
    return entries


def get_temp_suspicious_files():
    suspicious = []
    temp_dirs = [Path(os.environ.get("TEMP", "")), Path(os.environ.get("LOCALAPPDATA", "")) / "Temp"]
    seen = set()
    for temp_dir in temp_dirs:
        if not str(temp_dir) or not temp_dir.exists() or str(temp_dir) in seen:
            continue
        seen.add(str(temp_dir))
        try:
            for f in temp_dir.iterdir():
                if f.suffix.lower() in (".exe", ".bat", ".vbs", ".ps1", ".scr"):
                    try:
                        st = f.stat()
                    except OSError:
                        continue
                    suspicious.append({
                        "path": str(f),
                        "name": f.name,
                        "size": st.st_size if f.is_file() else 0,
                        "modified": datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).isoformat(),
                    })
        except (PermissionError, OSError):
            continue
    return suspicious


def get_persistence_report():
    return {
        "startup_entries": get_startup_entries(),
        "temp_suspicious_files": get_temp_suspicious_files(),
    }
