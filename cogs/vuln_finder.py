import discord
from discord import app_commands
from discord.ext import commands
import os

class VulnFinder(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    @app_commands.command(name="dork_vuln", description="Search DuckDuckGo using Google Dorks and scan matching URLs in parallel")
    @app_commands.describe(
        dork="Google Dork query (e.g. inurl:index.php?id=)",
        limit="Max targets to find & scan (default 15, max 100)",
        scan="Enable vulnerability scanning checks (default: True)"
    )
    async def dork_vuln(self, interaction: discord.Interaction, dork: str, limit: int = 15, scan: bool = True):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        limit = min(max(limit, 1), 100)
        scan_flag = "--scan" if scan else ""
        
        safe_dork = dork.replace('"', '\\"')
        cmd = f"/home/cloudshellansh/omnibot/venv/bin/python3 /home/cloudshellansh/omnibot/utils/vuln_finder.py --type dork --query \"{safe_dork}\" --limit {limit} {scan_flag}"

        await utils.run_smart_command(interaction, f"🔍 Dork Scan: {dork}", cmd)

    @app_commands.command(name="shodan_vuln", description="Query Shodan API to discover hosts and scan them in parallel")
    @app_commands.describe(
        query="Shodan query (e.g. port:21 'vsftpd 2.3.4')",
        key="Optional Shodan API Key (falls back to SHODAN_API_KEY in .env)",
        limit="Max targets to check (default 10, max 50)",
        scan="Enable vulnerability scanning checks (default: True)"
    )
    async def shodan_vuln(self, interaction: discord.Interaction, query: str, key: str = None, limit: int = 10, scan: bool = True):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        shodan_key = key or os.getenv('SHODAN_API_KEY', '')
        if not shodan_key:
            await interaction.response.send_message("❌ Error: No Shodan API Key provided and none found in .env file.", ephemeral=True)
            return

        limit = min(max(limit, 1), 50)
        scan_flag = "--scan" if scan else ""
        
        safe_query = query.replace('"', '\\"')
        cmd = f"/home/cloudshellansh/omnibot/venv/bin/python3 /home/cloudshellansh/omnibot/utils/vuln_finder.py --type shodan --query \"{safe_query}\" --shodan-key \"{shodan_key}\" --limit {limit} {scan_flag}"

        await utils.run_smart_command(interaction, f"📡 Shodan Vuln Search: {query}", cmd)

    @app_commands.command(name="fofa_vuln", description="Query FOFA API to discover hosts and scan them in parallel")
    @app_commands.describe(
        query="FOFA query (e.g. app='WordPress')",
        email="Optional FOFA Email (falls back to FOFA_EMAIL in .env)",
        key="Optional FOFA API Key (falls back to FOFA_KEY in .env)",
        limit="Max targets to check (default 10, max 50)",
        scan="Enable vulnerability scanning checks (default: True)"
    )
    async def fofa_vuln(self, interaction: discord.Interaction, query: str, email: str = None, key: str = None, limit: int = 10, scan: bool = True):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        fofa_email = email or os.getenv('FOFA_EMAIL', '')
        fofa_key = key or os.getenv('FOFA_KEY', '') or os.getenv('FOFA_API_KEY', '')
        
        if not fofa_email or not fofa_key:
            await interaction.response.send_message("❌ Error: FOFA Email and API Key must be provided or configured in .env file.", ephemeral=True)
            return

        limit = min(max(limit, 1), 50)
        scan_flag = "--scan" if scan else ""
        
        safe_query = query.replace('"', '\\"')
        cmd = f"/home/cloudshellansh/omnibot/venv/bin/python3 /home/cloudshellansh/omnibot/utils/vuln_finder.py --type fofa --query \"{safe_query}\" --fofa-email \"{fofa_email}\" --fofa-key \"{fofa_key}\" --limit {limit} {scan_flag}"

        await utils.run_smart_command(interaction, f"🌐 FOFA Vuln Search: {query}", cmd)

async def setup(bot):
    await bot.add_cog(VulnFinder(bot))
