# 🔍 Authorized Web Recon Framework

A modular and consent-driven web application reconnaissance framework for **authorized penetration testing**, including crawling, parsing, vector mapping, and integrations with tools like **ZAP**, **Burp**, and **Metasploit**.

---

## 📌 Features

- ✅ **Authorization & Scope Guarding** — Enforce allowed domains and active testing windows
- 🌐 **Fast Async Crawler** — Controlled concurrency, scope rules, and proxy support (e.g., Burp)
- 🧠 **Heuristic Parser** — Extracts endpoints, forms, headers, and scripts
- 🎯 **Attack Vector Mapper** — Maps recon data to potential input injection and file upload surfaces
- 📦 **SQLite Storage** — Stores all extracted data and findings
- 🔄 **ZAP Integration** — Submit target, spider, active scan, collect findings
- 🧰 **Burp Proxy Routing** — Passive interception via proxy (manual analysis)
- 💣 **Metasploit Workspace Setup** — Prepare authorized workspaces (stub for MSFRPC)
- 🔐 **Strict Config Validation** — No scanning allowed without explicit consent flags

---

## 📦 Project Structure

src/
├── core/
│ ├── config.py # Config loader and validation
│ ├── compliance.py # AuthorizationGuard: scope & time enforcement
│ ├── crawler.py # Async crawler with scope and depth limits
│ ├── parser.py # HTML parser for forms, endpoints, scripts
│ ├── attack_mapper.py # Attack surface heuristics
│ ├── models.py # Data models
│ └── storage.py # SQLite wrapper for structured data
│
├── integrations/
│ ├── zap_client.py # ZAP API integration
│ ├── burp_proxy.py # Burp routing stub
│ └── metasploit_client.py # Metasploit workspace setup (non-exploit)

yaml
Copy code

---

## ⚙️ Setup

### Requirements

- Python 3.10+
- `aiohttp`, `PyYAML`, `requests`

Install dependencies:

```bash
pip install -r requirements.txt
Sample requirements.txt:

txt
Copy code
aiohttp
PyYAML
requests
🚀 Usage
bash
Copy code
python main.py --config configs/example.yaml --target https://example.com
Arguments
Flag	Description
--config	Path to YAML config
--target	Root target URL for recon
--dry-run	Skip real network traffic (for testing)

📘 Example Config (example.yaml)
yaml
Copy code
authorization:
  authorized: true
  window:
    start: "2024-01-01T00:00:00+00:00"
    end: "2024-12-31T23:59:59+00:00"

scope:
  include_patterns:
    - "^https://example\\.com"
  exclude_patterns:
    - "logout"

crawler:
  max_depth: 3
  request_budget: 50
  max_concurrency: 5
  rate_limit_per_host: 2
  user_agent: "ReconBot/1.0"

storage:
  dsn: "recon.db"

integrations:
  zap:
    enabled: true
    api_key: "changeme"
    api_base: "http://localhost:8080"
    proxy: null

  burp:
    enabled: true
    proxy: "http://localhost:8081"

  metasploit:
    enabled: false
    host: "127.0.0.1"
    port: 55553
    user: "msf"
    password: "msfpass"
📄 Output
✅ scan_summary.json — Final scan metadata

✅ recon.db — All recon artifacts (pages, forms, scripts, vectors, findings)

🔐 Ethical Use & Disclaimers
This tool must only be used under:

✅ Active authorization window

✅ Explicit scope declaration

❌ No unauthorized domains

❌ No real exploits executed (unless authorized modules configured separately)

Built for red teams, security auditors, and compliance-focused environments.

🛠 Dev Notes
Extend with custom vector heuristics in attack_mapper.py

Extend form parsing in parser.py for JS-heavy apps

Support additional scanners or exporters via integrations/

📄 License
MIT — for ethical, authorized testing only.

🧠 Credits
Created by security engineers with a focus on responsible, controlled offensive tooling.

yaml
Copy code

---

Let me know if you'd like:
- A GitHub repo scaffold with `src/`, `tests/`, `Dockerfile`, etc.
- Example `.eml` phishing vectors for ZAP/Burp
- CI/CD integrations or scan scheduler support

Want it wrapped into a CLI tool or PyInstaller bundle?