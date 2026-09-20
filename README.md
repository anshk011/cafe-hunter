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

Omni-Bot Pro relies on a combination of Python libraries, system utilities, Go-based binaries, and cloned repositories. Follow these steps to set up the entire environment.

### 📋 Prerequisites & System Utilities
First, install the necessary core packages and compilers. On Debian/Ubuntu-based systems, run:
```bash
sudo apt-get update
sudo apt-get install -y nmap dnsutils netcat-openbsd curl git zip python3-pip python3-venv golang-go
```

### 🐹 Go-based Security Tools
Set up your Go environment variables (add these to your `~/.bashrc` or `~/.zshrc`):
```bash
export GOPATH=$HOME/go
export PATH=$PATH:/usr/local/go/bin:$GOPATH/bin
```
Then install the Go security binaries:
```bash
# Project Discovery tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

# Subdomain, archive and takeover utilities
go install github.com/tomnomnom/assetfinder@latest
go install github.com/tomnomnom/anew@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/LukaSikic/subzy@latest
```

### 🐍 Python Virtual Environment & pip Tools
Clone the repository and set up a Python virtual environment to host the bot and Python-based assessment packages:
```bash
# Clone and navigate to the project
git clone https://github.com/anshk025/cafe-hunter.git
cd cafe-hunter

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install bot dependencies
pip install -r requirements.txt

# Install python-based scanning/exploitation command line tools inside the venv
pip install sqlmap
pip install git+https://github.com/commixproject/commix.git
pip install git+https://github.com/devanshbatham/ParamSpider.git
```

### 📂 Third-Party Repositories & Binary Tools
Install third-party repositories and external binary tools used by the bot:

#### 1. XSStrike (XSS Suite)
```bash
mkdir -p ~/tools
git clone https://github.com/s0md3v/XSStrike.git ~/tools/XSStrike
pip install -r ~/tools/XSStrike/requirements.txt
```

#### 2. cloud_enum (Multi-Cloud OSINT)
```bash
git clone https://github.com/initstring/cloud_enum.git ~/tools/cloud_enum
pip install -r ~/tools/cloud_enum/requirements.txt
```

#### 3. TruffleHog (Secret Scanner)
Install the TruffleHog binary:
```bash
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin
```

### 🔑 Step 3: Configure Environment Variables
Create a `.env` file in the root of the project:
```env
DISCORD_TOKEN=your_discord_bot_token_here
GUILD_ID=your_target_discord_guild_id
SHODAN_API_KEY=your_shodan_key_here
```

### 🤖 Step 4: Run the Bot
Make sure your virtual environment is active, then run:
```bash
python3 bot.py
```

---

## ⚖️ Legal Disclaimer
Usage of Omni-Bot Pro for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state, and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this utility.

