"""Reverse-DNS enrichment: turns a bare IP into a hostname + organisation hint.
Set FORENSIC_NO_DNS=1 to disable (lookups go out through the machine's resolver)."""
import os
import socket
from concurrent.futures import ThreadPoolExecutor, wait

_cache = {}

ORG_SUFFIXES = {
    "microsoft.com": "Microsoft", "msedge.net": "Microsoft", "azure.com": "Microsoft Azure",
    "windows.net": "Microsoft Azure", "azurewebsites.net": "Microsoft Azure",
    "1e100.net": "Google", "googleusercontent.com": "Google", "google.com": "Google",
    "amazonaws.com": "Amazon AWS", "cloudfront.net": "Amazon CloudFront",
    "akamaitechnologies.com": "Akamai", "akamai.net": "Akamai", "akamaiedge.net": "Akamai",
    "cloudflare.com": "Cloudflare", "fbcdn.net": "Meta", "facebook.com": "Meta",
    "github.com": "GitHub", "fastly.net": "Fastly",
}


def _org_from_host(host):
    h = (host or "").lower().rstrip(".")
    for suffix, org in ORG_SUFFIXES.items():
        if h == suffix or h.endswith("." + suffix):
            return org
    return ""


def enrich_ips(ips, timeout=4.0):
    """Return {ip: {"hostname": str, "org": str}}. Never blocks longer than `timeout`."""
    ips = list(dict.fromkeys(ips))
    if os.environ.get("FORENSIC_NO_DNS") == "1":
        return {ip: {"hostname": "", "org": ""} for ip in ips}
    todo = [ip for ip in ips if ip not in _cache]
    if todo:
        ex = ThreadPoolExecutor(max_workers=16)
        futs = {ex.submit(socket.gethostbyaddr, ip): ip for ip in todo}
        done, _ = wait(futs, timeout=timeout)
        for f in done:
            host = ""
            try:
                host = f.result()[0]
            except Exception:
                pass
            _cache[futs[f]] = host
        ex.shutdown(wait=False, cancel_futures=True)
        for ip in todo:  # lookups that timed out: remember as unknown for this run
            _cache.setdefault(ip, "")
    return {ip: {"hostname": _cache.get(ip, ""), "org": _org_from_host(_cache.get(ip, ""))} for ip in ips}
