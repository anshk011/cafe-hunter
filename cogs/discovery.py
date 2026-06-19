import discord
from discord import app_commands
from discord.ext import commands
import os

class Discovery(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        self.venv_python = "/home/cloudshellansh/omnibot/venv/bin/python3"

    @app_commands.command(name="historical_urls", description="Fetch all historical URLs for a domain from Web Archives (gau + waybackurls)")
    @app_commands.describe(domain="The target domain")
    async def historical_urls(self, interaction: discord.Interaction, domain: str):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        safe_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
        # Combining gau and waybackurls for maximum coverage
        cmd = f"(gau --subs {safe_domain}; waybackurls {safe_domain}) | sort -u"
        stdout, _, code = await utils.run_smart_command(interaction, f"🕰️ Historical Discovery: {safe_domain}", cmd)

        if code == 0 and stdout:
            filename = f"{safe_domain}_history.txt"
            with open(filename, "w") as f:
                f.write(stdout)
            await interaction.followup.send(file=discord.File(filename))
            os.remove(filename)

    @app_commands.command(name="dir_brute", description="Fast directory and file discovery (ffuf)")
    @app_commands.describe(url="The target URL with FUZZ keyword (e.g., https://site.com/FUZZ)", wordlist="Wordlist to use (default common.txt)")
    async def dir_brute(self, interaction: discord.Interaction, url: str, wordlist: str = "/usr/share/wordlists/common.txt"):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        # Check if wordlist exists, if not use a fallback if possible or just warn
        if not os.path.exists(wordlist):
            # Try to find a common wordlist in a known location
            alt_wordlist = "/home/cloudshellansh/wordlist.txt" # Placeholder
            if not os.path.exists(alt_wordlist):
                # Download a small wordlist for testing if none found
                await interaction.response.send_message(f"Warning: Wordlist {wordlist} not found. Using small default.")
                download_cmd = "curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt -o common_small.txt"
                os.system(download_cmd)
                wordlist = "common_small.txt"

        cmd = f"ffuf -u \"{url}\" -w {wordlist} -mc 200,301,302,403 -t 50"
        await utils.run_smart_command(interaction, f"📂 Directory Brute: {url}", cmd)

    @app_commands.command(name="find_params", description="Mine URLs and parameters from archives (ParamSpider)")
    @app_commands.describe(domain="The target domain")
    async def find_params(self, interaction: discord.Interaction, domain: str):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        safe_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
        # ParamSpider is in the venv
        param_bin = "/home/cloudshellansh/omnibot/venv/bin/paramspider"
        # ParamSpider creates a file in results/ directory usually, but we'll use --stream or similar
        cmd = f"{param_bin} -d {safe_domain} --stream"
        await utils.run_smart_command(interaction, f"🕷️ Parameter Mining: {safe_domain}", cmd)

async def setup(bot):
    await bot.add_cog(Discovery(bot))
