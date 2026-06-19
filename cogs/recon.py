import discord
from discord import app_commands
from discord.ext import commands

class Recon(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    @app_commands.command(name="subdomains", description="Run deep subdomain enumeration (subfinder + assetfinder + dnsx)")
    @app_commands.describe(domain="The target domain", threads="Number of threads (default 50, max 1000)")
    async def subdomains(self, interaction: discord.Interaction, domain: str, threads: int = 50):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        threads = min(max(threads, 1), 1000)
        # Sanitize domain for filenames and tools
        safe_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        
        # subfinder -t, dnsx -t
        cmd = f"(subfinder -d {safe_domain} -silent -t {threads}; assetfinder --subs-only {safe_domain}) | anew | dnsx -silent -t {threads}"
        stdout, _, code = await utils.run_smart_command(interaction, f"🔍 Recon ({threads} threads): {safe_domain}", cmd)

        if code == 0:
            results = stdout.strip().split('\n')
            count = len(results) if results[0] else 0
            if count > 20:
                filename = f"{safe_domain}_subs.txt"
                with open(filename, "w") as f:
                    f.write(stdout)
                await interaction.followup.send(file=discord.File(filename))
                import os
                os.remove(filename)

    @app_commands.command(name="katana", description="Crawl a target URL to find endpoints and parameters (Katana)")
    @app_commands.describe(url="The target URL to crawl", threads="Number of threads (default 20, max 1000)")
    async def katana(self, interaction: discord.Interaction, url: str, threads: int = 20):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        threads = min(max(threads, 1), 1000)
        cmd = f"katana -u \"{url}\" -silent -nc -d 2 -c {threads}"
        await utils.run_smart_command(interaction, f"🕷️ Katana Crawl ({threads} threads): {url}", cmd)

    @app_commands.command(name="tech_detect", description="Identify the technology stack (PHP, ASP.NET, etc.)")
    @app_commands.describe(url="The target URL", threads="Number of threads for HTTPx (default 50, max 1000)")
    async def tech_detect(self, interaction: discord.Interaction, url: str, threads: int = 50):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        threads = min(max(threads, 1), 1000)
        # Fingerprinting using httpx and curl
        # 1. httpx with technology detection (-td)
        # 2. curl for specific headers (X-Powered-By, Server, etc.)
        cmd = (
            f"echo '🛰️ Fingerprinting \"{url}\" with {threads} threads...' && "
            f"echo '--- [HTTPx Tech Detection] ---' && "
            f"httpx -u \"{url}\" -td -silent -nc -t {threads} && "
            f"echo '--- [Server Headers] ---' && "
            f"curl -s -I \"{url}\" | grep -iE 'Server:|X-Powered-By:|X-AspNet-Version:|X-Runtime:|Via:|X-Cache:' || echo '[-] No fingerprinting headers found'"
        )
        
        await utils.run_smart_command(interaction, f"🔍 Tech Detection ({threads} threads): {url}", cmd)

    @app_commands.command(name="nmap_scan", description="Perform a fast port scan using Nmap")
    @app_commands.describe(target="The target domain or IP", threads="Parallelism level (default 100, max 1000)")
    async def nmap_scan(self, interaction: discord.Interaction, target: str, threads: int = 100):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        threads = min(max(threads, 1), 1000)
        # Nmap fast scan: Top 1000 ports, service versioning, default scripts
        cmd = f"nmap -F --min-rate {threads} -sV \"{target}\" && echo \"[+] Success: Scan complete for $target\""
        await utils.run_smart_command(interaction, f"🛰️ Nmap Scan: {target}", cmd)

    @app_commands.command(name="dork_search", description="Generate Google Dorking links for a target domain")
    @app_commands.describe(domain="The target domain (e.g., target.com)")
    async def dork_search(self, interaction: discord.Interaction, domain: str):
        # Google Dorking URLs
        dorks = {
            "Exposed .env": f"https://www.google.com/search?q=site:{domain}+filetype:env+DB_PASSWORD",
            "Exposed .git": f"https://www.google.com/search?q=site:{domain}+inurl:/.git",
            "Backup Files": f"https://www.google.com/search?q=site:{domain}+(filetype:bak+|+filetype:sql+|+filetype:zip+|+filetype:tar)",
            "Public Docs": f"https://www.google.com/search?q=site:{domain}+(filetype:pdf+|+filetype:doc+|+filetype:docx+|+filetype:xls+|+filetype:xlsx)",
            "Login Pages": f"https://www.google.com/search?q=site:{domain}+(inurl:login+|+inurl:signin+|+inurl:auth)",
            "PHP Errors": f"https://www.google.com/search?q=site:{domain}+\"Fatal+error\"+OR+\"Warning\"+OR+\"stack+trace\""
        }

        embed = discord.Embed(title=f"🔍 Google Dorks: {domain}", color=discord.Color.blue())
        for name, link in dorks.items():
            embed.add_field(name=name, value=f"[Open Search]({link.replace(' ', '%20')})", inline=True)
        
        await interaction.response.send_message(embed=embed)

    @app_commands.command(name="hunt_js", description="Crawl for JS files and extract secrets/API keys")
    @app_commands.describe(url="The target URL", threads="Number of threads (default 20, max 1000)")
    async def hunt_js(self, interaction: discord.Interaction, url: str, threads: int = 20):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        threads = min(max(threads, 1), 1000)
        # 1. Find JS files
        # 2. Extract secrets using regex
        js_cmd = (
            f"echo '🕷️ Crawling for JS files at \"{url}\"...' && "
            f"katana -u \"{url}\" -jc -d 2 -silent -nc -c {threads} | grep '\\.js' > js_files.txt && "
            f"echo '🔍 Scanning JS files for secrets...' && "
            f"while read -r js_url; do "
            f"  echo \"[~] Scanning $js_url\"; "
            f"  curl -s -L \"$js_url\" | grep -iE \"AKIA[0-9A-Z]{{16}}|AIza[0-9A-Za-z_-]{{35}}|sk_live_[0-9a-zA-Z]{{24}}|bearer |access_token|firebaseio\\.com|s3\\.amazonaws\\.com\" && "
            f"  echo \"[!] Found endpoints in $js_url:\" && "
            f"  curl -s -L \"$js_url\" | grep -oE \"/(api|v1|v2|v3)/[a-zA-Z0-9_./-]+\" | sort -u | head -n 10; "
            f"done < js_files.txt && "
            f"rm js_files.txt"
        )
        
        await utils.run_smart_command(interaction, f"🕵️ JS Secret Hunter ({threads} threads): {url}", js_cmd)

async def setup(bot):
    await bot.add_cog(Recon(bot))
