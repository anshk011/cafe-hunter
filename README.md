# 🔱 Omni-Bot Pro | Elite Security Assessment & Bug Bounty OS

Omni-Bot Pro is an agentic, modular Discord bot designed to assist security teams and authorized penetration testers in mapping attack surfaces, automated technology fingerprinting, and testing web applications for common security misconfigurations.

## 🛠️ Features & Command Reference

### 📡 Recon & Asset Discovery
* `/subdomains <domain> [threads]` - Deep subdomain enumeration using `subfinder` & `dnsx`.
* `/katana <url> [threads]` - Advanced web crawling and parameter discovery.
* `/tech_detect <url> [threads]` - Identify frontend/backend technologies, CMS versions, and WAF flags.
* `/nmap_scan <target> [threads]` - Fast port scanning and service versioning.
* `/dork_search <domain>` - Google Dorking link builder for common directories and logs.
* `/hunt_js <url>` - Crawl JS files and extract endpoints, APIs, and potential secrets.

### 🎯 Vulnerability Finding
* `/dork_vuln <dork> [limit] [scan]` - Automates Google Dork searches via DuckDuckGo and scans matches.
* `/shodan_vuln <query> [key] [limit] [scan]` - Searches Shodan database for specific services and triggers lightweight checks.
* `/fofa_vuln <query> [email] [key] [limit] [scan]` - Queries FOFA for target hosts and runs parallel tests.

### 💀 Web & Exploitation Tests
* `/sqlmap_deep <url> [args]` - Deep SQL injection scanning and automated database verification.
* `/hunt_cmd_inject <url> [args]` - OS Command Injection vulnerability verification using Commix.
* `/scan_xss <url>` - Automated reflected and stored XSS detection using XSStrike.
* `/wp_hunt <url>` - Dedicated WordPress scanner checking XML-RPC, plugins, and version details.
* `/wp_def <file> [deface]` - Bulk WordPress proof-of-concept shell uploader.
* `/hunt_upload <url>` - File upload validation testing extension bypasses, MIME types, and magic bytes.

### ⏱️ Logic, Race & Token Audit
* `/race_coupon <url> <data>` - Verifies race conditions / double-spend possibilities on checkout forms.
* `/race_test <url> <data> [threads]` - Generic HTTP request concurrency race validator.
* `/price_tamper <url> <data>` - Fuzzes pricing/quantity parameters to verify client-side valuation logic.
* `/jwt_attack <token>` - Audits JWTs for weak secret keys and `alg: none` parsing errors.
* `/ws_test <url> [message]` - Tests WebSockets for Cross-Site WebSocket Hijacking (CSWSH) and unauthenticated access.

---

## 🚀 Setup & Installation

### Prerequisites
Ensure the target server has Python 3.11+, Git, and your specific assessment binaries (`subfinder`, `katana`, `dnsx`, `nmap`, `sqlmap`, `commix`) installed and accessible.

### Step 1: Clone & Configure
```bash
git clone https://github.com/your-username/omnibot.git
cd omnibot
```

### Step 2: Virtual Environment Setup
Create a Python virtual environment and install the required dependencies:
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
# Install Commix direct from source inside the virtual environment
pip install git+https://github.com/commixproject/commix.git
```

### Step 3: Configure Environment Variables
Create a `.env` file in the root of the project:
```env
DISCORD_TOKEN=your_discord_bot_token_here
GUILD_ID=your_target_discord_guild_id
SHODAN_API_KEY=your_shodan_key_here
```

### Step 4: Run the Bot
To run the bot as a background service, configure standard daemon utilities or run systemd:
```bash
systemctl restart omnibot
```

---

## ⚖️ Legal Disclaimer
Usage of Omni-Bot Pro for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state, and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this utility.
