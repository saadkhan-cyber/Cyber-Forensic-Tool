import datetime

try:
    import win32evtlog
    import win32evtlogutil
    import pywintypes
except ImportError:  # non-Windows (development / tests)
    win32evtlog = None


EVENT_IDS = {"4624": "Successful Login", "4625": "Failed Login", "4688": "Process Creation"}


def fetch_security_events(max_events=25):
    if win32evtlog is None:
        return {"error": "pywin32 not available on this system."}
    results = []
    server = None
    log_type = "Security"

    try:
        hand = win32evtlog.OpenEventLog(server, log_type)
    except pywintypes.error as e:
        if e.winerror == 5:
            return {"error": "Access denied. Run as Administrator to read Security logs."}
        return {"error": f"Failed to open event log: {e.strerror}"}

    try:
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        events = win32evtlog.ReadEventLog(hand, flags, 0)

        for event in events:
            event_id = event.EventID & 0x1FFFFFFF
            str_event_id = str(event_id)

            if str_event_id not in EVENT_IDS:
                continue

            ts = event.TimeGenerated
            if isinstance(ts, pywintypes.TimeType):
                timestamp = datetime.datetime.fromtimestamp(ts.timestamp()).isoformat()
            elif isinstance(ts, datetime.datetime):
                timestamp = ts.isoformat()
            else:
                timestamp = str(ts)

            entry = {
                "event_id": str_event_id,
                "event_name": EVENT_IDS[str_event_id],
                "timestamp": timestamp,
                "computer": event.ComputerName,
                "source": event.SourceName,
                "message": win32evtlogutil.SafeFormatMessage(event),
            }

            if event.StringInserts:
                entry["details"] = list(event.StringInserts)

            results.append(entry)

            if len(results) >= max_events:
                break
    finally:
        win32evtlog.CloseEventLog(hand)

    return {"events": results, "total": len(results)}