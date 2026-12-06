"""Short-link expander + phishing/scam heuristics. Never downloads page content."""
import base64
import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import unquote, urljoin, urlparse

from analyzer.domain_rules import classify_url, sanitize_url

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "lnkd.in", "t.ly", "v.gd", "s.id", "bl.ink", "soo.gd", "trib.al",
    "adf.ly", "bit.do", "mcaf.ee", "qr.ae", "dlvr.it", "fb.me", "wa.me", "youtu.be", "amzn.to", "ift.tt",
    "shorte.st", "clck.ru", "urlz.fr", "shorturl.com", "short.io", "tr.ee", "l.ead.me", "gg.gg",
}
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work", "country", "kim", "men", "loan",
    "party", "review", "stream", "download", "racing", "win", "bid", "icu", "cyou", "monster", "rest",
    "cam", "zip", "mov", "sbs", "cfd", "buzz", "support", "fit", "su",
}
BRANDS = {
    "paypal": ["paypal.com"], "google": ["google.com", "googleusercontent.com", "gstatic.com", "youtube.com", "goo.gl"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "windows.com", "azure.com", "sharepoint.com"],
    "apple": ["apple.com", "icloud.com"], "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"],
    "facebook": ["facebook.com", "fb.com", "fbcdn.net"], "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net", "wa.me"], "netflix": ["netflix.com"], "binance": ["binance.com"],
    "telegram": ["telegram.org", "t.me"], "dropbox": ["dropbox.com"], "linkedin": ["linkedin.com", "lnkd.in"],
    "easypaisa": ["easypaisa.com.pk"], "jazzcash": ["jazzcash.com.pk"], "hbl": ["hbl.com"], "ubl": ["ubl.com.pk"],
    "meezan": ["meezanbank.com"], "nadra": ["nadra.gov.pk"], "daraz": ["daraz.pk"], "sbp": ["sbp.org.pk"],
}
PHISH_WORDS = ("login", "signin", "sign-in", "verify", "verification", "secure", "account", "update", "confirm",
               "wallet", "password", "bank", "bonus", "gift", "prize", "claim", "otp", "suspend", "unlock", "recover")
RISKY_FILE_EXT = (".exe", ".msi", ".scr", ".bat", ".cmd", ".apk", ".jar", ".vbs", ".js", ".ps1", ".hta", ".dll", ".iso", ".lnk")
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def registrable(host):
    labels = host.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def normalize(raw):
    url = (raw or "").strip()
    if not url:
        raise ValueError("Please paste a link first.")
    if len(url) > 2048:
        raise ValueError("That link is too long (over 2048 characters).")
    if re.match(r"^(javascript|data|vbscript|file):", url, re.I):
        raise ValueError("Only web links (http/https) can be checked. This one uses a script/file scheme, which is itself a warning sign.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("That does not look like a valid web link.")
    return url


# ---------------------------------------------------------------- static checks
def analyze_url(url):
    """Return list of (weight, plain-language reason)."""
    out = []
    p = urlparse(url)
    host = (p.hostname or "").lower()
    full = unquote(url).lower()
    reg = registrable(host)

    if _is_ip(host):
        out.append((30, "The address is a raw number (IP address) instead of a normal website name. Scam sites often do this."))
    if "xn--" in host:
        out.append((25, "The website name uses special look-alike characters (punycode) that can imitate a real brand."))
    if "@" in (p.netloc or ""):
        out.append((30, "The link contains an '@' sign, a trick that makes the real destination different from what you see."))
    if p.scheme == "http":
        out.append((15, "The site does not use a secure connection (HTTPS)."))
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in ("zip", "mov"):
        out.append((25, f".{tld} looks like a file name but is actually a website address, a known trick."))
    elif tld in SUSPICIOUS_TLDS:
        out.append((15, f"The ending '.{tld}' is very popular with throw-away and scam websites."))
    if host.count(".") >= 4:
        out.append((10, "The address has many sub-parts, which is used to hide the real website name."))
    if len(host) > 40:
        out.append((10, "The website name is unusually long."))
    if p.port and p.port not in (80, 443):
        out.append((10, f"It uses an unusual port number ({p.port})."))
    if len(re.findall(r"%[0-9a-f]{2}", url, re.I)) >= 6:
        out.append((10, "The link is full of encoded characters, often used to hide its meaning."))

    words = set(re.split(r"[^a-z0-9]+", host))
    for brand, real in BRANDS.items():
        hit = brand in words or (len(brand) >= 6 and brand in host)
        if hit and reg not in real and not any(host == d or host.endswith("." + d) for d in real):
            out.append((35, f"The address mentions '{brand}' but it is NOT the real {brand} website. This is a classic impersonation trick."))
            break

    hits = [w for w in PHISH_WORDS if w in full]
    if len(hits) >= 2:
        out.append((15, f"The link contains words scammers love ({', '.join(hits[:4])})."))
    elif len(hits) == 1:
        out.append((5, f"The link contains the word '{hits[0]}', common in fake login pages."))
    if p.path.lower().endswith(RISKY_FILE_EXT):
        out.append((30, "The link points straight to a program/file that would run on your computer."))
    hit = classify_url(url)
    if hit:
        out.append((hit[1], f"The site is in our watch-list category: {hit[0]}."))
    return out


# ---------------------------------------------------------------- network
def _resolve(host):
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})


def _fetch_hop(url, timeout, allow_private):
    host = urlparse(url).hostname
    hop = {"url": url, "status": None, "location": None, "note": ""}
    try:
        ips = _resolve(host)
    except OSError:
        hop["note"] = "Could not find this website (no internet, or the site does not exist)."
        hop["unreachable"] = True
        return hop
    if not allow_private and any(not ipaddress.ip_address(i).is_global for i in ips):
        hop["note"] = "Points to a private/internal address, so we did not connect for safety."
        hop["blocked"] = True
        return hop
    verify_ctx = None
    for attempt in range(2):
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=verify_ctx))
        for method in ("HEAD", "GET"):
            headers = {"User-Agent": "Mozilla/5.0 (LinkChecker; +local)", "Accept": "*/*"}
            if method == "GET":
                headers["Range"] = "bytes=0-0"
            req = urllib.request.Request(url, method=method, headers=headers)
            try:
                resp = opener.open(req, timeout=timeout)
                hop["status"], resp_headers = resp.status, resp.headers
                resp.close()
            except urllib.error.HTTPError as e:
                hop["status"], resp_headers = e.code, e.headers
                hop["location"] = e.headers.get("Location")
                e.close()
            except ssl.SSLError:
                resp_headers = None
                break
            except (urllib.error.URLError, OSError) as e:
                if isinstance(getattr(e, "reason", None), ssl.SSLError):
                    resp_headers = None
                    break
                hop["note"] = "The site did not answer (down, blocked, or too slow)."
                hop["unreachable"] = True
                return hop
            if method == "HEAD" and hop["status"] in (400, 403, 405, 501):
                continue
            break
        if hop["status"] is not None:
            ctype = (resp_headers.get("Content-Type", "") if resp_headers else "").lower()
            disp = (resp_headers.get("Content-Disposition", "") if resp_headers else "").lower()
            if "attachment" in disp or any(x in ctype for x in ("x-msdownload", "x-msdos-program", "octet-stream", "vnd.android.package")):
                hop["downloads_file"] = True
            return hop
        if attempt == 0:  # certificate problem: look again without verification, but remember it
            hop["bad_cert"] = True
            verify_ctx = ssl._create_unverified_context()
    hop["note"] = "Could not complete a secure connection."
    return hop


def _virustotal_url(url, key):
    vid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/urls/{vid}", headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            stats = json.loads(r.read())["data"]["attributes"]["last_analysis_stats"]
            return int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    except Exception:
        return None


# ---------------------------------------------------------------- main
def check_link(raw, expand=True, allow_private=False, timeout=6, max_hops=8, vt_key=None):
    url = normalize(raw)
    host = urlparse(url).hostname.lower()
    signals, chain = [], []
    is_short = host in SHORTENERS or registrable(host) in SHORTENERS
    if is_short:
        signals.append((10, "This is a shortened link. The real destination is hidden until you open it."))
    signals += analyze_url(url)

    final_url, reached = url, False
    if expand:
        seen, current = set(), url
        for _ in range(max_hops):
            if current in seen:
                signals.append((20, "The link redirects in a loop."))
                break
            seen.add(current)
            hop = _fetch_hop(current, timeout, allow_private)
            chain.append(hop)
            if hop.get("bad_cert"):
                signals.append((15, "The website's security certificate is invalid or does not match."))
            if hop.get("downloads_file"):
                signals.append((25, "Opening this link would download a file to your computer."))
            if hop.get("status") is not None:
                reached = True
            loc = hop.get("location")
            if hop.get("status") in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(current, loc)
                try:
                    nxt = normalize(nxt)
                except ValueError:
                    signals.append((40, "The link redirects to something that is not a normal web page."))
                    break
                if registrable(urlparse(nxt).hostname or "") != registrable(urlparse(current).hostname or ""):
                    for w, t in analyze_url(nxt):
                        signals.append((w, f"After redirect: {t}"))
                current = nxt
                final_url = current
                continue
            break
        if len(chain) >= 4:
            signals.append((10, f"The link bounces through {len(chain)} addresses before arriving, which is unusual."))
        if chain and chain[-1].get("unreachable"):
            signals.append((0, chain[-1]["note"]))
        if chain and chain[0].get("blocked"):
            signals.append((10, chain[0]["note"]))

    if vt_key:
        vt = _virustotal_url(final_url, vt_key)
        if vt and vt[0] >= 3:
            signals.append((60, f"{vt[0]} security engines on VirusTotal flag this link as malicious."))
        elif vt and (vt[0] or vt[1]):
            signals.append((25, f"{vt[0] + vt[1]} security engine(s) on VirusTotal flag this link."))

    seen_text, merged = set(), []
    for w, t in signals:
        if t not in seen_text:
            seen_text.add(t)
            merged.append({"text": t, "weight": w})
    score = min(100, sum(s["weight"] for s in merged))
    level = "High" if score >= 60 else "Medium" if score >= 25 else "Low"
    verdict = {"High": "Dangerous", "Medium": "Suspicious", "Low": "No red flags"}[level]
    explanation = {
        "High": "Do not open this link. It shows several signs that scam, phishing or malware websites use.",
        "Medium": "Be careful. Only open it if you trust the person who sent it, and never type passwords or card details there.",
        "Low": "We did not find any warning signs. No tool can promise a link is 100% safe, so still look at the address before you log in anywhere.",
    }[level]
    advice = {
        "High": ["Do not click or share this link.", "If you already opened it, do not enter any details; if you did, change that password now.",
                 "Report it as phishing in your email/WhatsApp."],
        "Medium": ["Ask the sender if they really sent it.", "Type the real website address yourself instead of clicking.",
                   "Never download files from it."],
        "Low": ["Check that the address in the browser bar is the site you expect.", "Keep your browser and antivirus up to date."],
    }[level]
    return {
        "input": raw.strip(), "url": sanitize_url(url), "is_shortener": is_short, "expanded": expand,
        "chain": [{"url": sanitize_url(h["url"]), "status": h["status"], "note": h["note"]} for h in chain],
        "final_url": sanitize_url(final_url), "final_domain": urlparse(final_url).hostname,
        "reached": reached, "signals": merged, "score": score, "level": level,
        "verdict": verdict, "explanation": explanation, "advice": advice,
    }
