# CyberForensic Triage

A Windows forensic triage web application that collects real-time digital evidence from a live system, classifies risks, and presents a unified timeline with PDF export.

Built with **FastAPI** backend and a **Tailwind CSS** dashboard frontend.

---

## Features

- **Open Ports** — Lists every listening TCP port, maps it to its process, shows whether it is reachable from the network or localhost-only, and gives a fix suggestion per port.
- **Network Snapshot** — External connections grouped by `process → IP:port (×count)`, with reverse-DNS/owner hints. Not part of the timeline (no timestamps).
- **Persistence** — Registry Run/RunOnce (incl. WOW6432Node) and Startup folders, shown as a table (name, location, signed?, risk) with parsed command, signature check and "why flagged".
- **USB History** — Device names and serials from `USBSTOR` (registry last-write time is approximate, not "first seen").
- **Browser History** — Chrome and Edge; duplicate entries merged, the tool's own `127.0.0.1:8000` removed, risky domains flagged via `analyzer/domain_rules.json` (edit it freely).
- **Security Event Logs** — 4624 / 4625 / 4688 (needs Administrator).
- **Timeline** — Only events with a real UTC timestamp. Filter by risk, source and text; click a row to expand.
- **Explainable verdict** — Overall status is derived from the risk counts and lists the reasons. "Isolate the machine" appears only when a High item exists.
- **Case info and hashes** — Hostname, collection time, tool version, admin flag, collector warnings, and a SHA-256 per section plus the whole report.
- **PDF Export** — via `html2pdf.js`.

---

## Requirements

- Python 3.10+
- Windows (uses `pywin32` and `win32evtlog`)
- Administrator privileges (required for Security Event Log access)

### Python Dependencies

```
fastapi
uvicorn
psutil
pywin32
```

---

## Quick Start

```powershell
# 1. Clone or copy the project
cd Forensic-tool

# 2. (Recommended) Create a virtual environment
python -m venv venv
source venv/Scripts/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the server (may require Administrator)
python main.py
```

The server starts at **http://127.0.0.1:8000**.

---

## API Endpoints

All `/api/*` endpoints require the header `X-Forensic-Token: BZU-SEC-2026`.

| Route | Description |
|---|---|
| `GET /` | Serves the web dashboard |
| `GET /api/scan/basic` | USB history + active network connections |
| `GET /api/scan/browser?limit=30` | Chrome / Edge browsing history |
| `GET /api/scan/logs?limit=25` | Windows Security event log |
| `GET /api/scan/persistence` | Startup entries + suspicious temp files |
| `GET /api/scan/ports` | Listening TCP ports with process info |
| `GET /api/full-report` | Complete aggregated report with timeline & SHA-256 hash |

---

## Collectors

| Collector | Source | Data Extracted |
|---|---|---|
| `collectors/system_info.py` | Windows Registry + psutil | USB device name, serial, VID/PID; process name, remote IP/port, status |
| `collectors/browser_history.py` | Chrome / Edge SQLite DB | URL, title, visit time; download file, size, status |
| `collectors/event_logs.py` | Windows Security Log | Event ID 4624 (login), 4625 (failed login), 4688 (process creation) |
| `collectors/persistence.py` | Registry `Run`/`RunOnce`, `%TEMP%` | Startup command, suspicious file path, size, timestamp |

---

## Risk Classification

Each item gets a score; **High >= 60, Medium >= 25, Low < 25**. Reasons are stored with every item and shown in the UI.

| Signal | Points |
|---|---|
| Remote port 4444 / 1337 / 31337 | +60 |
| Remote port 6667 (IRC) | +45 |
| Remote port 8080 | +20 |
| Uncommon remote port | +10 |
| Process could not be resolved | +15 |
| Runs from Temp / Downloads | +45 |
| Runs from Public | +40 |
| Runs from AppData\Roaming | +25 |
| Runs from ProgramData | +15 |
| Not digitally signed | +20 |
| Signature invalid / hash mismatch | +35 |
| Valid digital signature | -15 |
| Known app (chrome, OneDrive, wps, ...) running from its normal install folder | -30 |
| Startup entry launches powershell/cmd/wscript/mshta/rundll32 | +40 (+30 if encoded/remote args) |
| Listening port: Telnet 60, FTP 40, RDP 45, VNC 45, SMB/NetBIOS 10-15 (full value when exposed to the network, one third when localhost-only) | see left |
| Browser visit to gambling / ad-redirect / pirated-streaming domain | +25 to +30 |
| 5 or more failed logons (4625) | High |

Verdict: **Critical** (>= 3 High), **Suspicious** (1-2 High), **Needs Review** (only Medium), **Clean**.

Notes: a whitelist match only counts when the file runs from a normal install folder (a `chrome.exe` in Temp is *not* trusted). Sockets in `TIME_WAIT` have no owning process; they are shown as `(closed socket)` and not penalised. Scoring reduces noise, it does not prove a file is safe.

---

## OWASP Top 10 Security Controls

The application implements mitigations for the following OWASP Top 10 (2021) categories:

### A01 — Broken Access Control
- CORS restricted to `["http://127.0.0.1:8000", "http://localhost:8000"]`
- All `/api/*` endpoints require `X-Forensic-Token: BZU-SEC-2026` (returns **403** on failure)
- Frontend sends the token header on every API call

### A03 — Cross-Site Scripting (XSS)
- Dynamic table rows built with `document.createElement` and `.textContent` — no `innerHTML` anywhere
- User-controlled data (URLs, device names, serials, process names) rendered as plain text
- `Content-Security-Policy` restricts script sources

### A04 — Rate Limiting
- Per-IP in-memory sliding window: **max 10 requests per 60 seconds**
- Returns **429 Too Many Requests** when exceeded

### A05 — Security Misconfiguration
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Content-Security-Policy` with `default-src 'self'`

### A09 — Security Logging & Monitoring
- Every API access logged to **`security_audit.log`** with timestamp, IP, method, and path
- Every failed token attempt logged as a warning with IP and path

---

## Project Structure

```
Forensic-tool/
├── main.py                      # FastAPI server (python main.py)
├── requirements.txt
├── collectors/
│   ├── system_info.py           # USB history + external connections
│   ├── open_ports.py            # Listening ports (new)
│   ├── signatures.py            # Authenticode check via PowerShell (new)
│   ├── browser_history.py       # Chrome / Edge history
│   ├── event_logs.py            # Windows Security event log
│   └── persistence.py           # Run keys, Startup folders, Temp scan
├── analyzer/
│   ├── risk.py                  # Score-based risk engine (new)
│   ├── domain_rules.py/.json    # Editable risky-domain rules (new)
│   ├── netintel.py              # Reverse DNS / owner hints (new)
│   └── report_builder.py        # Aggregation, verdict, hashes
├── tests/test_report.py         # python -m unittest discover tests
└── static/index.html            # Dashboard
```

---

## Notes

- The Security Event Log collector requires **Administrator** privileges. Run the server with elevated rights for full data.
- Browser history databases are copied to a temp file before reading to avoid SQLite locking conflicts.
- Rate limiting is in-memory and resets on server restart — suitable for single-instance deployments.
- Set `FORENSIC_NO_DNS=1` to disable reverse-DNS lookups (they leave the machine through your DNS resolver).
- Run the unit tests (any OS, mock data): `python -m unittest discover tests`.
- URLs in the report are masked (tokens, session IDs and redirect blobs become `…`; search terms are kept) and the SHA-256 of the original URL is stored in `url_sha256`, so shared reports/PDFs do not leak credentials.
- Exposed database ports (MySQL, PostgreSQL, SQL Server, MongoDB, Redis, Elasticsearch) are scored Medium with a bind-to-localhost suggestion.
- 20+ repeated connections to one endpoint from an unresolved process are flagged Medium (possible beaconing, or just a normal updater: identify the process with TCPView).
- "Save as PDF" uses the browser print dialog (light, paper-friendly layout); choose "Save as PDF" as the printer.
- `python main.py` asks for Administrator (UAC prompt) automatically so the Security log can be read. Use `python main.py --no-elevate` to skip that.

---

## Version 2: new UI, security tools, history and admin dashboard

The forensic scan itself is unchanged. Version 2 adds, around it:

| Page | What it does |
|---|---|
| `/` (PC Scan) | Same forensic scan, new design, plain-language explanations, animated progress, "Save as PDF" (clean white paper layout) and JSON download |
| `/` (Link Checker) | Expands short links (bit.ly, tinyurl...) hop by hop **without opening the page**, then flags phishing tricks: fake brands, IP addresses, `@` tricks, look-alike (punycode) names, risky endings, file downloads |
| `/` (Password Checker) | Strength, crack-time estimate, common-password and pattern detection, optional leak check (Have I Been Pwned, k-anonymity: only 5 characters of a SHA-1 hash leave the PC), strong password generator. **The password is never stored or logged** |
| `/` (Malware Scanner) | Static analysis of an uploaded file (max 25 MB), never executed: hashes, real file type vs name (disguised EXE, double extension, RTL trick), PE packing/suspicious APIs, PowerShell/VBS/JS script tricks, Office macros, PDF JavaScript, archives, EICAR test file, optional custom hash list `tools/known_bad_hashes.txt` |
| `/admin` | Login, overview charts, searchable records with details, CSV/JSON export, delete, Supabase setup, API activity log |

Run it the same way (`python main.py`), then open `http://127.0.0.1:8000`. If `pip.exe` is blocked on your PC use `python -m pip install -r requirements.txt`.

### Where results are saved
Every scan and tool result is saved to a local database (`data/forensic.db`) and, when Supabase is connected, mirrored there automatically (`synced` flag per record; failed uploads are retried with "Sync now").

### Connect Supabase
1. Create a project at supabase.com. In the SQL Editor run `supabase_schema.sql` (table `scan_records`, row-level security on).
2. Project Settings, API: copy the **Project URL** and the **secret / service_role** key.
3. Open `/admin`, tab **Supabase**, paste both, **Save & connect**. (Or copy `.env.example` to `.env` and fill it in.)
4. Never use the public anon key and never put the secret key in a web page. It stays in `.env` on this PC.

### Admin password
Set `ADMIN_PASSWORD` in `.env`. If empty, a random one is created in `data/admin_password.txt` and its location is printed when the server starts. 5 wrong attempts lock the login for 5 minutes.

### Optional: VirusTotal
Add a free `VIRUSTOTAL_API_KEY` to `.env` to compare links and files against 70+ antivirus engines. Without it everything still works offline.

### Safety notes
- The link checker refuses to connect to private/internal addresses (SSRF protection) and only reads response headers.
- The malware scanner is a heuristic check, not a replacement for Windows Security.
- URLs saved in history are masked (tokens/session IDs removed) and file contents are never stored, only the analysis.

### Tests
`python -m unittest discover tests` (53 tests, works on any OS with mock data).
