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

GENERIC_SERVICE_NAMES = {
    "http", "https", "http-alt", "https-alt", "domain", "unknown",
    "tcpwrapped", "www", "ssl", "tcp"
}

SOFTWARE_NAME_PATTERN = re.compile(
    r"(nginx|apache|openssh|iis|microsoft-iis|lighttpd|tomcat|jetty|"
    r"postfix|exim|proftpd|vsftpd|pure-ftpd|mysql|mariadb|postgresql|"
    r"redis|mongodb|openssl|node\.js|express|gunicorn|caddy)",
    re.IGNORECASE
)


def _extract_version(banner: str) -> str:
    match = re.search(r"(\d+\.\d+(\.\d+)?)", banner or "")
    return match.group(1) if match else ""


def _extract_software_name(banner: str) -> str:
    match = SOFTWARE_NAME_PATTERN.search(banner or "")
    return match.group(1) if match else ""


def _query_nvd(keyword: str) -> list[dict]:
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
    offline_hint = KNOWN_RISKY_SERVICES.get(port)

    version = _extract_version(banner)
    software = _extract_software_name(banner)

    if software:
        keyword = f"{software} {version}".strip()
    elif service and service.lower() not in GENERIC_SERVICE_NAMES and version:
        keyword = f"{service} {version}".strip()
    else:
        keyword = ""

    if keyword:
        cves = _query_nvd(keyword)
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
    }


def enrich_scan_results(open_ports: list[dict]) -> list[dict]:
    enriched = []
    for entry in open_ports:
        vuln_info = check_service(entry["port"], entry.get("service", ""), entry.get("banner", ""))
        enriched_entry = dict(entry)
        enriched_entry["vulnerabilities"] = vuln_info
        enriched.append(enriched_entry)
    return enriched
