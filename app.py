"""
NetVuln Scanner - Main Flask Application
A web-based network vulnerability scanner: port scanning, service detection,
CVE cross-referencing (via NVD), and PDF report export.

IMPORTANT: Only scan hosts you own or have explicit written authorization to test.
Unauthorized scanning may be illegal in your jurisdiction.
"""

import ipaddress
import re
import socket
from flask import Flask, render_template, request, jsonify, send_file
import io

from scanner.port_scanner import scan_target
from scanner.vuln_lookup import enrich_scan_results
from reports.report_generator import generate_report

app = Flask(__name__)

# In-memory cache of the last scan per session-less client (simple demo store).
# For a production multi-user deployment, replace with a proper session/DB store.
LAST_SCAN = {}

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

# Block scanning of obviously non-target / dangerous ranges by default.
# (Basic safety guardrail for a public demo deployment.)
BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


def is_valid_target(target: str) -> bool:
    target = target.strip()
    if not target:
        return False
    try:
        ip = ipaddress.ip_address(target)
        for net in BLOCKED_NETWORKS:
            if ip in net:
                return False
        return True
    except ValueError:
        pass
    return bool(HOSTNAME_RE.match(target))


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    port_range = (data.get("port_range") or "").strip()
    check_vulns = bool(data.get("check_vulns", True))

    if not is_valid_target(target):
        return jsonify({"error": "Invalid or disallowed target. Enter a valid IP or hostname."}), 400

    result = scan_target(target, port_range)
    if "error" in result:
        return jsonify(result), 400

    if check_vulns and result["open_ports"]:
        result["open_ports"] = enrich_scan_results(result["open_ports"])

    LAST_SCAN["data"] = result
    return jsonify(result)


@app.route("/api/report", methods=["POST"])
def api_report():
    data = request.get_json(silent=True) or {}
    scan_data = data.get("scan_data") or LAST_SCAN.get("data")

    if not scan_data:
        return jsonify({"error": "No scan data available. Run a scan first."}), 400

    try:
        pdf_bytes = generate_report(scan_data)
    except Exception as exc:
        app.logger.exception("PDF report generation failed")
        return jsonify({"error": f"Report generation failed: {exc}"}), 500

    filename = f"vuln_scan_{scan_data.get('target', 'report').replace('.', '_')}.pdf"

    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename
    )


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
