"""
Vulnerability Lookup Module
Cross-references detected services/banners against the NVD (National Vulnerability
Database) CVE API to surface potentially relevant known vulnerabilities.
"""

import os
import re
import time
import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")  # optional, raises rate limit
REQUEST_TIMEOUT = 8
MAX_CVES_PER_SERVICE = 5

# A small local baseline of well-known risky services/ports, used as an
# instant offline hint even if the live NVD lookup fails or is rate-limited.
KNOWN_RISKY_SERVICES = {
    21: "FTP often transmits credentials in plaintext; consider disabling or using SFTP/FTPS.",
    23: "Telnet transmits data unencrypted; strongly recommend replacing with SSH.",
    135: "MSRPC has historically been targeted by remote exploits (e.g. Blaster worm family).",
    139: "NetBIOS/SMBv1 exposure is linked to major worms (e.g. WannaCry). Disable SMBv1.",
    445: "SMB exposure is a common ransomware/lateral-movement vector if unpatched.",
    3389: "RDP exposed to the internet is a frequent brute-force and ransomware entry point.",
    6379: "Redis with no authentication exposed publicly is a common compromise vector.",
    9200: "Elasticsearch exposed without authentication frequently leads to data exposure.",
    27017: "MongoDB exposed without authentication is a common data-breach source.",
}


def _extract_version(banner: str) -> str:
    """Try to pull a version-looking token out of a banner string."""
    match = re.search(r"(\d+\.\d+(\.\d+)?)", banner or "")
    return match.group(1) if match else ""


def _query_nvd(keyword: str) -> list[dict]:
    """Query the NVD CVE API for a keyword. Returns a list of simplified CVE dicts."""
    if not keyword:
        return []
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": MAX_CVES_PER_SERVICE
    }
    try:
        resp = requests.get(NVD_API_URL, params=params, headers=headers, timeout=REQUEST_TIMEOUT)
        if resp.status_code != 200:
            return []
        data = resp.json()
        results = []
        for item in data.get("vulnerabilities", [])[:MAX_CVES_PER_SERVICE]:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "Unknown")
            descriptions = cve.get("descriptions", [])
            desc_text = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
            metrics = cve.get("metrics", {})
            severity = "N/A"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key in metrics and metrics[key]:
                    severity = metrics[key][0].get("cvssData", {}).get("baseSeverity", "N/A")
                    break
            results.append({
                "id": cve_id,
                "severity": severity,
                "summary": (desc_text[:280] + "...") if len(desc_text) > 280 else desc_text
            })
        return results
    except requests.RequestException:
        return []


def check_service(port: int, service: str, banner: str) -> dict:
    """
    Given an open port's service name and banner, return a dict containing:
      - offline_hint: a static known-risk note (if any)
      - cves: list of CVEs found via live NVD lookup (best-effort)
    """
    offline_hint = KNOWN_RISKY_SERVICES.get(port)

    version = _extract_version(banner)
    keyword = f"{service} {version}".strip() if version else service
    cves = _query_nvd(keyword) if service and service != "unknown" else []

    # Be polite to the public NVD API (unauthenticated rate limit ~5 req/30s)
    time.sleep(0.3 if NVD_API_KEY else 1.2)

    return {
        "offline_hint": offline_hint,
        "cves": cves
    }


def enrich_scan_results(open_ports: list[dict]) -> list[dict]:
    """Attach vulnerability info to each open port entry."""
    enriched = []
    for entry in open_ports:
        vuln_info = check_service(entry["port"], entry.get("service", ""), entry.get("banner", ""))
        enriched_entry = dict(entry)
        enriched_entry["vulnerabilities"] = vuln_info
        enriched.append(enriched_entry)
    return enriched
