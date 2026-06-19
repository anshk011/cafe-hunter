import argparse
import asyncio
import aiohttp
import re
import urllib.parse
import json
import base64
import sys

# DuckDuckGo Scraper
async def scrape_duckduckgo(session, query, limit=20):
    urls = []
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36'
    }
    base_url = "https://html.duckduckgo.com/html/?"
    
    for page in range(3):
        if len(urls) >= limit:
            break
        params = {
            'q': query,
            's': page * 30,
            'dc': page * 30,
            'v': 'l',
            'o': 'json'
        }
        url = base_url + urllib.parse.urlencode(params)
        print(f"[~] Querying search page {page + 1}...")
        try:
            async with session.get(url, headers=headers, timeout=10) as response:
                if response.status != 200:
                    break
                html = await response.text()
            
            found = re.findall(r'href="([^"]+)"[^>]*class="result__url"', html)
            if not found:
                found = re.findall(r'class="result__url"[^>]*href="([^"]+)"', html)
                
            for f in found:
                if 'uddg=' in f:
                    parsed = urllib.parse.urlparse(f)
                    query_params = urllib.parse.parse_qs(parsed.query)
                    if 'uddg' in query_params:
                        f = query_params['uddg'][0]
                f = urllib.parse.unquote(f)
                
                if f.startswith('http') and f not in urls:
                    urls.append(f)
                    if len(urls) >= limit:
                        break
        except Exception as e:
            print(f"[-] Error scraping DuckDuckGo page {page}: {e}")
            break
            
    return urls[:limit]

# Shodan Query
async def query_shodan(session, api_key, query, limit=10):
    if not api_key:
        print("[-] Error: Shodan API Key is required but was not provided.")
        return []
        
    url = f"https://api.shodan.io/shodan/host/search?key={api_key}&query={urllib.parse.quote(query)}"
    targets = []
    print(f"[~] Querying Shodan API for: {query}")
    try:
        async with session.get(url, timeout=15) as response:
            if response.status != 200:
                print(f"[-] Shodan API returned HTTP {response.status}")
                return []
            data = await response.json()
            
        for match in data.get('matches', [])[:limit]:
            ip = match.get('ip_str')
            port = match.get('port')
            schema = 'https' if port in [443, 8443, 8444] else 'http'
            target = f"{schema}://{ip}:{port}"
            targets.append(target)
            print(f"[!] Found host on Shodan: {target} (OS: {match.get('os', 'Unknown')}, Org: {match.get('org', 'Unknown')})")
    except Exception as e:
        print(f"[-] Shodan query error: {e}")
    return targets

# FOFA Query
async def query_fofa(session, email, api_key, query, limit=10):
    if not api_key or not email:
        print("[-] Error: FOFA Email and API Key are required.")
        return []
        
    qbase64 = base64.b64encode(query.encode()).decode()
    url = f"https://fofa.info/api/v1/search/all?email={email}&key={api_key}&qbase64={qbase64}&size={limit}"
    targets = []
    print(f"[~] Querying FOFA API for: {query}")
    try:
        async with session.get(url, timeout=15) as response:
            if response.status != 200:
                print(f"[-] FOFA API returned HTTP {response.status}")
                return []
            data = await response.json()
            
        if data.get('error'):
            print(f"[-] FOFA API Error: {data.get('msg')}")
            return []
            
        for result in data.get('results', [])[:limit]:
            ip_or_host = result[0]
            port = result[1]
            if ip_or_host.startswith('http'):
                target = ip_or_host
            else:
                schema = 'https' if port in ['443', '8443'] else 'http'
                target = f"{schema}://{ip_or_host}:{port}"
            targets.append(target)
            print(f"[!] Found host on FOFA: {target}")
    except Exception as e:
        print(f"[-] FOFA query error: {e}")
    return targets

# Target Scanner
async def check_target(session, target_url):
    base_url = target_url.rstrip('/')
    vulns_found = []
    
    try:
        # Perform initial connectivity check
        async with session.get(base_url, timeout=5, allow_redirects=True) as r:
            await r.read()
    except Exception:
        print(f"[-] Target unreachable: {base_url}")
        return
        
    # Test 1: Exposed .env file
    try:
        async with session.get(f"{base_url}/.env", timeout=5, allow_redirects=False) as r:
            if r.status == 200:
                text = await r.text()
                if any(k in text for k in ['DB_', 'AWS_', 'JWT_', 'SECRET', 'PASSWORD', 'MAIL_']):
                    vulns_found.append("Exposed .env file containing credentials")
    except Exception:
        pass

    # Test 2: Exposed .git directory
    try:
        async with session.get(f"{base_url}/.git/config", timeout=5, allow_redirects=False) as r:
            if r.status == 200:
                text = await r.text()
                if '[core]' in text:
                    vulns_found.append("Exposed .git/config configuration directory")
    except Exception:
        pass

    # Test 3: Exposed WordPress config backup
    try:
        async with session.get(f"{base_url}/wp-config.php.bak", timeout=5, allow_redirects=False) as r:
            if r.status == 200:
                text = await r.text()
                if 'DB_USER' in text or 'DB_PASSWORD' in text:
                    vulns_found.append("Exposed backup file wp-config.php.bak")
    except Exception:
        pass

    # Test 4: XML-RPC pingback
    try:
        headers = {'Content-Type': 'application/xml'}
        data = '<methodCall><methodName>system.listMethods</methodName><params></params></methodCall>'
        async with session.post(f"{base_url}/xmlrpc.php", data=data, headers=headers, timeout=5) as r:
            if r.status == 200:
                text = await r.text()
                if 'system.multicall' in text:
                    vulns_found.append("Active XML-RPC pingback interface (xmlrpc.php)")
    except Exception:
        pass

    # Test 5: Basic SQLi check
    try:
        sqli_url = f"{base_url}/?id=1'"
        async with session.get(sqli_url, timeout=5) as r:
            text = await r.text()
            if re.search(r"SQL syntax|mysql_fetch|PostgreSQL|Query failed|Microsoft OLE DB Provider", text, re.IGNORECASE):
                vulns_found.append(f"Potential Error-based SQL Injection at {sqli_url}")
    except Exception:
        pass

    # Test 6: Basic Reflected XSS check
    try:
        payload = "<svg/onload=alert(1)>"
        xss_url = f"{base_url}/?q={urllib.parse.quote(payload)}"
        async with session.get(xss_url, timeout=5) as r:
            text = await r.text()
            if payload in text:
                vulns_found.append(f"Potential Reflected XSS at {xss_url}")
    except Exception:
        pass

    if vulns_found:
        print(f"[!] SUCCESS: Found vulnerable site: {base_url}")
        for v in vulns_found:
            print(f"[+] Success: {base_url} => {v}")
    else:
        print(f"[-] {base_url} - Checked (no basic findings)")

async def main():
    parser = argparse.ArgumentParser(description="Omni-Bot Pro Vulnerability Site Finder")
    parser.add_argument('--type', choices=['dork', 'shodan', 'fofa'], required=True)
    parser.add_argument('--query', required=True)
    parser.add_argument('--limit', type=int, default=15)
    parser.add_argument('--scan', action='store_true')
    parser.add_argument('--shodan-key', default='')
    parser.add_argument('--fofa-email', default='')
    parser.add_argument('--fofa-key', default='')
    
    args = parser.parse_args()
    
    connector = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        targets = []
        if args.type == 'dork':
            targets = await scrape_duckduckgo(session, args.query, args.limit)
        elif args.type == 'shodan':
            targets = await query_shodan(session, args.shodan_key, args.query, args.limit)
        elif args.type == 'fofa':
            targets = await query_fofa(session, args.fofa_email, args.fofa_key, args.query, args.limit)
            
        if not targets:
            print("[-] No targets found.")
            sys.exit(0)
            
        print(f"[*] Found {len(targets)} potential target URLs.")
        
        if args.scan:
            print("[*] Starting vulnerability scans in parallel...")
            tasks = [check_target(session, target) for target in targets]
            await asyncio.gather(*tasks)
        else:
            print("[*] Scan disabled. Listing discovered hosts:")
            for t in targets:
                print(f"[+] Success: Host found: {t}")

if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("[-] Terminated by user.")
