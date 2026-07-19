const form = document.getElementById("scanForm");
const scanBtn = document.getElementById("scanBtn");
const progressPanel = document.getElementById("progressPanel");
const progressText = document.getElementById("progressText");
const resultsPanel = document.getElementById("resultsPanel");
const errorPanel = document.getElementById("errorPanel");
const errorText = document.getElementById("errorText");
const portsList = document.getElementById("portsList");
const resultTarget = document.getElementById("resultTarget");
const resultMeta = document.getElementById("resultMeta");
const reportBtn = document.getElementById("reportBtn");

let lastScanData = null;

const PROGRESS_MESSAGES = [
  "resolving target...",
  "opening socket probes...",
  "grabbing service banners...",
  "cross-checking CVE database...",
  "compiling findings..."
];

function cycleProgressMessages() {
  let i = 0;
  progressText.textContent = PROGRESS_MESSAGES[0];
  return setInterval(() => {
    i = (i + 1) % PROGRESS_MESSAGES.length;
    progressText.textContent = PROGRESS_MESSAGES[i];
  }, 1400);
}

function severityClass(sev) {
  const s = (sev || "N/A").toUpperCase();
  if (s === "CRITICAL" || s === "HIGH") return "sev-HIGH";
  if (s === "MEDIUM") return "sev-MEDIUM";
  if (s === "LOW") return "sev-LOW";
  return "sev-NA";
}

function renderResults(data) {
  resultTarget.textContent = `${data.target} (${data.resolved_ip})`;
  resultMeta.textContent =
    `${data.open_ports.length} open / ${data.scanned_ports} scanned · ${data.duration_seconds}s`;

  portsList.innerHTML = "";

  if (!data.open_ports.length) {
    portsList.innerHTML = `<p class="no-ports">No open ports detected in the scanned range.</p>`;
  } else {
    data.open_ports.forEach(entry => {
      const card = document.createElement("div");
      card.className = "port-card";

      let cveHtml = "";
      const vulns = entry.vulnerabilities || {};
      if (vulns.offline_hint) {
        cveHtml += `<div class="risk-note">${escapeHtml(vulns.offline_hint)}</div>`;
      }
      if (vulns.cves && vulns.cves.length) {
        cveHtml += `<div class="cve-list">` + vulns.cves.map(c => `
          <div class="cve-item">
            <span class="cve-id">${escapeHtml(c.id)}</span>
            <span class="sev-badge ${severityClass(c.severity)}">${escapeHtml(c.severity || "N/A")}</span>
            <span class="cve-summary">${escapeHtml(c.summary || "")}</span>
          </div>
        `).join("") + `</div>`;
<<<<<<< HEAD
      } else if (vulns.note) {
        cveHtml += `<p class="no-ports" style="margin-top:8px;">${escapeHtml(vulns.note)}</p>`;
=======
>>>>>>> 469d7f64ffa615002824d1dffcff49d997ce5e95
      }

      card.innerHTML = `
        <div class="port-card-head">
          <span class="port-badge">${entry.port}/tcp</span>
          <span class="port-service">${escapeHtml(entry.service || "unknown")}</span>
        </div>
        ${entry.banner ? `<p class="port-banner">${escapeHtml(entry.banner)}</p>` : ""}
        ${cveHtml}
      `;
      portsList.appendChild(card);
    });
  }

  resultsPanel.hidden = false;
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  errorPanel.hidden = true;
  resultsPanel.hidden = true;

  const target = document.getElementById("target").value.trim();
  const portRange = document.getElementById("portRange").value.trim();
  const checkVulns = document.getElementById("checkVulns").checked;

  scanBtn.disabled = true;
  progressPanel.hidden = false;
  const interval = cycleProgressMessages();

  try {
    const resp = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, port_range: portRange, check_vulns: checkVulns })
    });
    const data = await resp.json();

    if (!resp.ok) {
      throw new Error(data.error || "Scan failed.");
    }

    lastScanData = data;
    renderResults(data);
  } catch (err) {
    errorText.textContent = err.message;
    errorPanel.hidden = false;
  } finally {
    clearInterval(interval);
    progressPanel.hidden = true;
    scanBtn.disabled = false;
  }
});

reportBtn.addEventListener("click", async () => {
  if (!lastScanData) return;
  reportBtn.disabled = true;
  reportBtn.textContent = "Generating...";
  try {
    const resp = await fetch("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_data: lastScanData })
    });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(errData.error || "Report generation failed.");
    }
    const blob = await resp.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `vuln_scan_${lastScanData.target}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  } catch (err) {
    errorText.textContent = err.message;
    errorPanel.hidden = false;
  } finally {
    reportBtn.disabled = false;
    reportBtn.textContent = "Export PDF report";
  }
});
