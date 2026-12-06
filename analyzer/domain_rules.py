import json
import re
from pathlib import Path
import hashlib
from urllib.parse import parse_qsl, urlparse

_RULES_FILE = Path(__file__).parent / "domain_rules.json"


def _load():
    try:
        return json.loads(_RULES_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


_RULES = _load()
_PATTERNS = [(re.compile(p["regex"], re.I), p["category"]) for p in _RULES.get("url_patterns", [])]
_HOST_CATEGORIES = [
    (_RULES.get("gambling", []), "Gambling site"),
    (_RULES.get("ad_redirect_hosts", []), "Ad-network redirect"),
    (_RULES.get("streaming_piracy", []), "Pirated streaming site"),
]
_WEIGHTS = _RULES.get("weights", {})


def _host_matches(host, domain):
    return host == domain or host.endswith("." + domain)


def classify_url(url):
    """Return (category, weight) for a risky URL, or None."""
    if not url:
        return None
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        host = ""
    for domains, category in _HOST_CATEGORIES:
        if any(_host_matches(host, d.lower()) for d in domains):
            return category, _WEIGHTS.get(category, 25)
    for rx, category in _PATTERNS:
        if rx.search(url):
            return category, _WEIGHTS.get(category, 25)
    return None


def is_self_url(url):
    """The tool's own dashboard (127.0.0.1:8000 / localhost:8000)."""
    try:
        p = urlparse(url)
    except ValueError:
        return False
    return (p.hostname or "").lower() in ("127.0.0.1", "localhost") and p.port == 8000


_KEEP_PARAMS = {"q", "query", "search", "v", "form"}


def sanitize_url(url):
    """Keep scheme/host/path and harmless params (search terms); mask everything else
    (tokens, session ids, redirect blobs) so reports/PDFs do not leak credentials."""
    if not url:
        return url
    try:
        p = urlparse(url)
    except ValueError:
        return url[:120]
    if p.scheme not in ("http", "https"):
        return url.split("?")[0].split("#")[0]
    parts = []
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        if k.lower() in _KEEP_PARAMS:
            if v.lower().startswith(("http://", "https://")):
                v = sanitize_url(v)  # redirector URLs can embed tokens
            parts.append(f"{k}={v[:80]}")
        else:
            parts.append(f"{k}=…")
    q = ("?" + "&".join(parts[:12]) + ("&…" if len(parts) > 12 else "")) if parts else ""
    frag = "#…" if p.fragment and len(p.fragment) > 20 else (f"#{p.fragment}" if p.fragment else "")
    return f"{p.scheme}://{p.netloc}{p.path}{q}{frag}"


def url_fingerprint(url):
    return hashlib.sha256((url or "").encode("utf-8")).hexdigest()
