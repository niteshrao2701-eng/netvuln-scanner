# NetVuln Scanner

A web-based network vulnerability scanner built with Python (Flask). It performs
multithreaded TCP port scanning, service/banner detection, cross-references
findings against the live **NVD (National Vulnerability Database)** CVE feed,
and lets you export a professional PDF report of the results.

> **⚠️ Authorized use only.** Only scan systems you own or have explicit written
> permission to test. Unauthorized network scanning is illegal in many
> jurisdictions (e.g. under the US Computer Fraud and Abuse Act, UK Computer
> Misuse Act, and India's IT Act Section 43/66). This project is for
> educational and authorized security-assessment use.

## Features

- 🔍 **Multithreaded port scanning** — fast scan of top common ports or a custom range/list
- 🧬 **Service & banner detection** — identifies running services and grabs version banners
- 🛡️ **Live CVE cross-referencing** — queries the NVD API for known vulnerabilities matching detected services
- ⚠️ **Offline risk hints** — flags historically high-risk services (Telnet, unauthenticated Redis/MongoDB, exposed RDP, etc.) even without internet access to NVD
- 📄 **PDF report export** — downloadable, shareable scan report
- 🎛️ **Simple web UI** — no install needed for the end user, just open the browser
- 🐳 **Docker-ready** — one command to containerize and run anywhere
- ✅ **Input validation & safety guardrails** — blocks malformed/dangerous target input

## Project Structure

```
netvuln-scanner/
├── app.py                     # Flask application & API routes
├── scanner/
│   ├── port_scanner.py        # TCP port scanning + banner grabbing
│   └── vuln_lookup.py         # NVD CVE lookups + offline risk hints
├── reports/
│   └── report_generator.py    # PDF report generation (reportlab)
├── templates/
│   └── index.html             # Web UI
├── static/
│   ├── style.css
│   └── script.js
├── requirements.txt
├── Dockerfile
├── render.yaml                 # Render.com deploy config
├── .github/workflows/ci.yml    # Basic CI (compile + import check)
└── README.md
```

## Run Locally

Requirements: Python 3.10+

```bash
git clone <your-repo-url>
cd netvuln-scanner
pip install -r requirements.txt
python app.py
```

Open **http://localhost:5000** in your browser.

Optional: set an NVD API key (free, raises the API rate limit from ~5 to ~50
requests/30s) — get one at https://nvd.nist.gov/developers/request-an-api-key

```bash
export NVD_API_KEY="your-key-here"     # Windows PowerShell: $env:NVD_API_KEY="..."
python app.py
```

## Run with Docker

```bash
docker build -t netvuln-scanner .
docker run -p 5000:5000 -e NVD_API_KEY=your-key-here netvuln-scanner
```

Open **http://localhost:5000**.

## Deploying it for real (GitHub → live URL)

`git push` to GitHub only stores your code — GitHub Pages alone can't run a
Python backend (it only serves static files). To get a live, working link,
connect your GitHub repo to a backend host. Two easy free options:

### Option A — Render (recommended, uses the included `render.yaml`)
1. Push this project to a GitHub repository.
2. Go to https://render.com → **New +** → **Blueprint** → connect your GitHub repo.
3. Render detects `render.yaml` automatically and builds the included `Dockerfile`.
4. Add the optional `NVD_API_KEY` environment variable in the Render dashboard if you have one.
5. Deploy — Render gives you a live `https://netvuln-scanner.onrender.com`-style URL.
6. Every future `git push` to `main` auto-redeploys.

### Option B — Railway
1. Push to GitHub.
2. Go to https://railway.app → **New Project** → **Deploy from GitHub repo**.
3. Railway auto-detects the `Dockerfile` and deploys.
4. Add `NVD_API_KEY` under Variables if desired.

### Option C — Any VPS with Docker
```bash
git clone <your-repo-url>
cd netvuln-scanner
docker build -t netvuln-scanner .
docker run -d -p 80:5000 --name netvuln netvuln-scanner
```

## API Reference

| Method | Endpoint       | Description                                    |
|--------|----------------|-------------------------------------------------|
| GET    | `/`            | Web UI                                          |
| POST   | `/api/scan`    | `{target, port_range?, check_vulns?}` → scan JSON |
| POST   | `/api/report`  | `{scan_data}` → PDF file download               |
| GET    | `/healthz`     | Health check (used by hosting platforms)        |

**Example scan request:**
```bash
curl -X POST http://localhost:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "port_range": "1-1000", "check_vulns": true}'
```

`port_range` accepts formats like `"22,80,443"`, `"1-1000"`, or a mix
`"22,80,1000-2000"`. Leave empty to scan the default top ~26 common ports.
Ranges are capped at 5000 ports per request as a performance safeguard.

## Limitations & Notes

- This scanner uses raw TCP connect scanning (no SYN/stealth scan) — it's
  intentionally simple and dependency-light so it runs anywhere Python runs,
  including free-tier cloud hosts that don't allow raw sockets or `nmap` binaries.
- The NVD public API has a modest unauthenticated rate limit; scans with many
  open ports and `check_vulns` enabled will take longer due to polite
  rate-limiting delays between lookups.
- CVE matching is keyword-based (service name + detected version) — treat
  results as a starting point for investigation, not a definitive vulnerability
  assessment. Always verify manually.
- For production multi-user deployments, replace the in-memory `LAST_SCAN`
  store in `app.py` with a proper per-session store (Redis, database, or
  signed cookie) so concurrent users don't share report state.

## License

MIT — see [LICENSE](LICENSE).
