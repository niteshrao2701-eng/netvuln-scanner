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


<<<<<<< HEAD
# Service names that are too generic on their own to produce a meaningful,
# targeted CVE search (searching NVD for just "http" or "https" returns old,
# unrelated results for every target). We only search NVD when we can pair
# a specific software/version signal with the service.
GENERIC_SERVICE_NAMES = {
    "http", "https", "http-alt", "https-alt", "domain", "unknown",
    "tcpwrapped", "www", "ssl", "tcp"
}

# Recognize specific web-server software names inside a banner so we can
# build a targeted NVD query (e.g. "nginx 1.18.0", "Apache 2.4.49").
SOFTWARE_NAME_PATTERN = re.compile(
    r"(nginx|apache|openssh|iis|microsoft-iis|lighttpd|tomcat|jetty|"
    r"postfix|exim|proftpd|vsftpd|pure-ftpd|mysql|mariadb|postgresql|"
    r"redis|mongodb|openssl|node\.js|express|gunicorn|caddy)",
    re.IGNORECASE
)


=======
>>>>>>> 469d7f64ffa615002824d1dffcff49d997ce5e95
def _extract_version(banner: str) -> str:
    """Try to pull a version-looking token out of a banner string."""
    match = re.search(r"(\d+\.\d+(\.\d+)?)", banner or "")
    return match.group(1) if match else ""


<<<<<<< HEAD
def _extract_software_name(banner: str) -> str:
    """Try to identify a specific software name mentioned in the banner."""
    match = SOFTWARE_NAME_PATTERN.search(banner or "")
    return match.group(1) if match else ""


=======
>>>>>>> 469d7f64ffa615002824d1dffcff49d997ce5e95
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
<<<<<<< HEAD
      - note: explains why no CVE search was performed, if applicable
=======
>>>>>>> 469d7f64ffa615002824d1dffcff49d997ce5e95
    """
    offline_hint = KNOWN_RISKY_SERVICES.get(port)

    version = _extract_version(banner)
<<<<<<< HEAD
    software = _extract_software_name(banner)

    # Only build a query when we have something specific enough to be
    # meaningful. A bare generic service name like "http" with no version
    # or identifiable software would just return old, unrelated CVEs for
    # every target, so we skip it and say so explicitly instead.
    if software:
        keyword = f"{software} {version}".strip()
    elif service and service.lower() not in GENERIC_SERVICE_NAMES and version:
        keyword = f"{service} {version}".strip()
    else:
        keyword = ""

    if keyword:
        cves = _query_nvd(keyword)
        # Be polite to the public NVD API (unauthenticated rate limit ~5 req/30s)
        time.sleep(0.3 if NVD_API_KEY else 1.2)
        note = None if cves else "No matching CVEs found in NVD for this specific version."
    else:
        cves = []
        note = ("No specific software/version could be identified from the banner, "
                "so a targeted CVE search was skipped (a generic search would be "
                "misleading and unrelated to this actual target).")

    return {
        "offline_hint": offline_hint,
        "cves": cves,
        "note": note
=======
    keyword = f"{service} {version}".strip() if version else service
    cves = _query_nvd(keyword) if service and service != "unknown" else []

    # Be polite to the public NVD API (unauthenticated rate limit ~5 req/30s)
    time.sleep(0.3 if NVD_API_KEY else 1.2)

    return {
        "offline_hint": offline_hint,
        "cves": cves
>>>>>>> 469d7f64ffa615002824d1dffcff49d997ce5e95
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
