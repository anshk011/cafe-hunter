import discord
from discord import app_commands
from discord.ext import commands
import os

class CloudInfra(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        self.venv_python = "/home/cloudshellansh/omnibot/venv/bin/python3"
        self.cloud_enum_path = "/home/cloudshellansh/tools/cloud_enum/cloud_enum.py"

    @app_commands.command(name="mass_port_scan", description="High-speed port scanning (naabu)")
    @app_commands.describe(targets="Target domain, IP, or range", ports="Ports to scan (default top 100)")
    async def mass_port_scan(self, interaction: discord.Interaction, targets: str, ports: str = "top-100"):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        cmd = f"naabu -host \"{targets}\" -p {ports} -silent -nc"
        await utils.run_smart_command(interaction, f"🎯 Mass Port Scan: {targets}", cmd)

    @app_commands.command(name="cloud_recon", description="Multi-cloud OSINT (AWS, Azure, GCP) using cloud_enum")
    @app_commands.describe(keyword="Base keyword (e.g., companyname)")
    async def cloud_recon(self, interaction: discord.Interaction, keyword: str):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        cmd = f"{self.venv_python} {self.cloud_enum_path} -k {keyword}"
        await utils.run_smart_command(interaction, f"☁️ Cloud Recon: {keyword}", cmd)

    @app_commands.command(name="check_takeover", description="Scan for subdomain takeovers (subzy)")
    @app_commands.describe(domain="The target domain")
    async def check_takeover(self, interaction: discord.Interaction, domain: str):
        # We'll use subfinder to get subs first then subzy if subzy is installed
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        safe_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
        # subzy can take a single domain or a list. If subzy binary exists in PATH.
        # Note: subzy was missing from my Go install earlier, let me check if I can use a fallback or if it's there.
        cmd = f"subfinder -d {safe_domain} -silent | subzy run --targets stdin"
        await utils.run_smart_command(interaction, f"🚩 Takeover Hunter: {safe_domain}", cmd)

async def setup(bot):
    await bot.add_cog(CloudInfra(bot))
