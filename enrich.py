"""Enrich scanner findings with EPSS (exploit probability) and CISA KEV (actively exploited)."""
import json
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
EPSS_API = "https://api.first.org/data/v1/epss?cve={cves}"
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _load_cache():
    with open(DATA / "threat_intel_cache.json") as f:
        cache = json.load(f)
    return cache["epss"], set(cache["kev"])


def _fetch_live(cves):
    """Pull current EPSS + KEV data. Raises on any network problem."""
    with urllib.request.urlopen(EPSS_API.format(cves=",".join(cves)), timeout=10) as r:
        epss = {row["cve"]: float(row["epss"]) for row in json.load(r)["data"]}
    with urllib.request.urlopen(KEV_FEED, timeout=15) as r:
        kev = {v["cveID"] for v in json.load(r)["vulnerabilities"]}
    return epss, kev


def enrich(findings, live=False):
    cves = [f["cve"] for f in findings]
    source = "cache"
    epss, kev = _load_cache()
    if live:
        try:
            epss, kev = _fetch_live(cves)
            source = "live"
        except Exception as exc:  # fall back so the pipeline never blocks on an API
            print(f"[enrich] live lookup failed ({exc}); using cached threat intel")
    for f in findings:
        f["epss"] = epss.get(f["cve"], 0.0)
        f["kev"] = f["cve"] in kev
    return findings, source
