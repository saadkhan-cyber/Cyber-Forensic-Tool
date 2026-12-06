"""Run with:  python -m unittest discover tests   (works on any OS, uses mock data)"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FORENSIC_NO_DNS"] = "1"

from analyzer import report_builder as rb, risk  # noqa: E402
from analyzer.domain_rules import classify_url, is_self_url  # noqa: E402
from collectors.persistence import parse_command  # noqa: E402


def conn(name, ip, port, exe="", status="ESTABLISHED", pid=100):
    return {"process_name": name, "exe": exe, "pid": pid, "local_ip": "10.0.0.2", "local_port": 50000,
            "remote_ip": ip, "remote_port": port, "status": status}


NET = (
    [conn("wpscloudsvr.exe", "111.91.48.1", 443, r"C:\Program Files\Kingsoft\wps\wpscloudsvr.exe")] * 8
    + [conn("chrome.exe", "172.217.114.4", 443, r"C:\Program Files\Google\Chrome\Application\chrome.exe")]
    + [conn("(closed socket)", "4.150.223.101", 443, status="TIME_WAIT", pid=0)]
    + [conn("Unknown", "52.104.99.53", 443)]
)
LISTEN = [
    {"port": 445, "protocol": "TCP", "pid": 4, "process_name": "System", "exe": "", "binds": ["0.0.0.0", "::"], "exposed": True},
    {"port": 3389, "protocol": "TCP", "pid": 900, "process_name": "svchost.exe", "exe": r"C:\Windows\System32\svchost.exe", "binds": ["0.0.0.0"], "exposed": True},
    {"port": 4444, "protocol": "TCP", "pid": 666, "process_name": "x.exe", "exe": r"C:\Users\a\AppData\Local\Temp\x.exe", "binds": ["0.0.0.0"], "exposed": True},
    {"port": 6000, "protocol": "TCP", "pid": 700, "process_name": "code.exe", "exe": r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe", "binds": ["127.0.0.1"], "exposed": False},
]
PERSIST = {"startup_entries": [
    {"name": "OneDrive", "path": '"C:\\Users\\a\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background',
     "exe": r"C:\Users\a\AppData\Local\Microsoft\OneDrive\OneDrive.exe", "args": "/background", "hive": "HKCU",
     "key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "target_exists": True, "key_last_write": ""},
    {"name": "Updater", "path": r"C:\Users\a\AppData\Local\Temp\upd.exe", "exe": r"C:\Users\a\AppData\Local\Temp\upd.exe",
     "args": "", "hive": "HKCU", "key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "target_exists": True, "key_last_write": ""},
    {"name": "Evil", "path": "powershell.exe -enc AAAA", "exe": "powershell.exe", "args": "-enc AAAA", "hive": "HKCU",
     "key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "target_exists": None, "key_last_write": ""},
], "temp_suspicious_files": []}
BROWSER = {
    "chrome": {"visited_urls": [
        {"url": "https://luugy.com/afu.php?zoneid=1", "title": "", "timestamp": "2026-12-04T11:50:20+00:00"},
        {"url": "http://127.0.0.1:8000/", "title": "", "timestamp": "2026-12-04T15:28:01+00:00"},
        {"url": "https://example.com/", "title": "", "timestamp": "2026-12-04T12:00:00+00:00"},
    ], "downloads": []},
    "edge": {"visited_urls": [
        {"url": "https://luugy.com/afu.php?zoneid=1", "title": "", "timestamp": "2026-12-04T11:50:20+00:00"},
    ], "downloads": []},
}


def build(net=NET, listen=LISTEN, persist=PERSIST, browser=BROWSER):
    with mock.patch.object(rb, "get_usb_history", return_value=[]), \
         mock.patch.object(rb, "get_network_connections", return_value=[dict(c) for c in net]), \
         mock.patch.object(rb, "get_listening_ports", return_value=[dict(l) for l in listen]), \
         mock.patch.object(rb, "get_browser_history", return_value=browser), \
         mock.patch.object(rb, "fetch_security_events", return_value={"events": []}), \
         mock.patch.object(rb, "get_persistence_report", return_value={
             "startup_entries": [dict(e) for e in persist["startup_entries"]], "temp_suspicious_files": []}), \
         mock.patch.object(rb, "check_signatures", return_value={}):
        return rb.build_full_report()


class RiskTests(unittest.TestCase):
    def test_known_app_is_low(self):
        g = {"process_name": "chrome.exe", "remote_port": 443, "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe"}
        self.assertEqual(risk.score_connection(g)["level"], "Low")

    def test_fake_chrome_in_temp_is_not_trusted(self):
        g = {"process_name": "chrome.exe", "remote_port": 443, "exe": r"C:\Users\a\AppData\Local\Temp\chrome.exe"}
        self.assertIn(risk.score_connection(g)["level"], ("Medium", "High"))

    def test_bad_port_high(self):
        g = {"process_name": "x.exe", "remote_port": 4444, "exe": ""}
        self.assertEqual(risk.score_connection(g)["level"], "High")

    def test_closed_socket_not_penalised(self):
        g = {"process_name": "(closed socket)", "remote_port": 443, "exe": ""}
        self.assertEqual(risk.score_connection(g)["level"], "Low")

    def test_signature_lowers_and_unsigned_raises(self):
        p = r"C:\Users\a\AppData\Roaming\app\app.exe"
        e = {"exe": p, "args": ""}
        valid = risk.score_persistence(e, {p.lower(): {"status": "Valid", "publisher": "Acme"}})["score"]
        unsigned = risk.score_persistence(e, {p.lower(): {"status": "NotSigned", "publisher": ""}})["score"]
        self.assertLess(valid, unsigned)

    def test_parse_command(self):
        self.assertEqual(parse_command('"C:\\A B\\x.exe" /s'), ("C:\\A B\\x.exe", "/s"))
        self.assertEqual(parse_command(r"C:\Tools\y.exe -a -b"), (r"C:\Tools\y.exe", "-a -b"))

    def test_cmd_cleanup_runonce_is_low(self):
        e = {"exe": r"C:\WINDOWS\system32\cmd.exe", "args": '/q /c del /q "C:\\Users\\a\\old\\setup.exe"'}
        self.assertEqual(risk.score_persistence(e)["level"], "Low")

    def test_exposed_database_is_medium(self):
        l = {"port": 3306, "exposed": True, "process_name": "mysqld.exe", "exe": r"C:\Program Files\MySQL\bin\mysqld.exe"}
        r = risk.score_listener(l)
        self.assertEqual(r["level"], "Medium")
        self.assertIn("bind-address", r["suggestion"])

    def test_system_rpc_port_suggestion(self):
        l = {"port": 49664, "exposed": True, "process_name": "lsass.exe", "exe": r"C:\Windows\System32\lsass.exe"}
        r = risk.score_listener(l)
        self.assertEqual(r["level"], "Low")
        self.assertIn("Normal", r["suggestion"])

    def test_many_closed_sockets_flagged(self):
        g = {"process_name": "(closed socket)", "remote_port": 443, "exe": "", "count": 101}
        self.assertEqual(risk.score_connection(g)["level"], "Medium")

    def test_url_sanitised(self):
        from analyzer.domain_rules import sanitize_url
        u = sanitize_url("https://clerk.x.ai/v1/verify?token=SECRET123&q=hello&_v=6")
        self.assertNotIn("SECRET123", u)
        self.assertIn("q=hello", u)

    def test_closed_sockets_attributed_to_known_process(self):
        net = [conn("(closed socket)", "8.219.181.32", 443, status="TIME_WAIT", pid=0) for _ in range(30)]
        net += [conn("QHActiveDefense.exe", "8.219.181.32", 443, r"C:\\Program Files (x86)\\360\\Total Security\\x.exe")]
        r = build(net=net)
        g = [x for x in r["network"] if x["process_name"] == "(closed socket)"][0]
        self.assertEqual(g["attributed_to"], "QHActiveDefense.exe")
        self.assertEqual(g["risk_level"], "Low")

    def test_nested_redirect_url_sanitised(self):
        from analyzer.domain_rules import sanitize_url
        u = sanitize_url("https://www.google.com/url?q=https://x.com/v?token=SECRET&source=gmail")
        self.assertNotIn("SECRET", u)

    def test_domain_rules(self):
        self.assertEqual(classify_url("https://sub.luck33.co/x")[0], "Gambling site")
        self.assertIsNone(classify_url("https://example.com/"))
        self.assertTrue(is_self_url("http://127.0.0.1:8000/"))


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.r = build()

    def test_network_grouped(self):
        wps = [g for g in self.r["network"] if g["process_name"] == "wpscloudsvr.exe"]
        self.assertEqual(len(wps), 1)
        self.assertEqual(wps[0]["count"], 8)

    def test_timeline_only_timestamped_and_deduped(self):
        tl = self.r["timeline"]
        self.assertTrue(all(e["timestamp"] for e in tl))
        self.assertFalse(any("127.0.0.1" in e["details"].get("url", "") for e in tl))
        ad = [e for e in tl if "luugy" in e["details"].get("url", "")]
        self.assertEqual(len(ad), 1)
        self.assertEqual(sorted(ad[0]["details"]["browsers"]), ["chrome", "edge"])

    def test_ports_and_suggestions(self):
        by = {p["port"]: p for p in self.r["open_ports"]}
        self.assertEqual(by[4444]["risk_level"], "High")
        self.assertEqual(by[3389]["risk_level"], "Medium")
        self.assertEqual(by[6000]["risk_level"], "Low")
        self.assertIn("Block", by[445]["suggestion"])

    def test_persistence_scored(self):
        by = {e["name"]: e for e in self.r["persistence"]}
        self.assertEqual(by["OneDrive"]["risk_level"], "Low")
        self.assertEqual(by["Updater"]["risk_level"], "Medium")  # Temp path, signature unknown
        p = r"C:\Users\a\AppData\Local\Temp\upd.exe"
        unsigned = risk.score_persistence(by["Updater"], {p.lower(): {"status": "NotSigned", "publisher": ""}})
        self.assertEqual(unsigned["level"], "High")  # Temp path + unsigned
        self.assertEqual(by["Evil"]["risk_level"], "High")

    def test_verdict_matches_counts(self):
        s, ex = self.r["summary"], self.r["executive_summary"]
        self.assertGreater(s["high_risk_count"], 0)
        self.assertIn(ex["overall_threat_status"], ("Suspicious", "Critical"))
        self.assertTrue(any("Isolate" in a for a in ex["recommended_actions"]))

    def test_clean_machine_not_suspicious(self):
        clean = build(net=NET[:9], listen=LISTEN[3:], persist={"startup_entries": PERSIST["startup_entries"][:1], "temp_suspicious_files": []}, browser={})
        self.assertEqual(clean["summary"]["high_risk_count"], 0)
        self.assertIn(clean["executive_summary"]["overall_threat_status"], ("Clean", "Needs Review"))
        self.assertFalse(any("Isolate" in a for a in clean["executive_summary"]["recommended_actions"]))

    def test_meta_and_hashes(self):
        self.assertIn("hostname", self.r["meta"])
        self.assertEqual(len(self.r["sha256_hash"]), 64)
        self.assertIn("open_ports", self.r["artifact_hashes"])


if __name__ == "__main__":
    unittest.main()
