import discord
from discord import app_commands
from discord.ext import commands
import os

class Secrets(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    @app_commands.command(name="deep_secret_scan", description="Deep secret mining from JS, URLs, and Git repos (trufflehog)")
    @app_commands.describe(target="The target URL or Git repo")
    async def deep_secret_scan(self, interaction: discord.Interaction, target: str):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        # Determine if it's a git repo or a URL
        if target.endswith(".git") or "github.com" in target or "gitlab.com" in target:
            cmd = f"trufflehog git {target} --no-update"
        else:
            # For URLs, trufflehog has a filesystem or other modes, but usually it's for git.
            # We can use the 'filesystem' mode if we download first, but trufflehog v3 has many sources.
            # Let's try the generic 'github' or similar if it matches, otherwise assume it's a URL to probe.
            cmd = f"trufflehog github --repo={target} --no-update" if "github.com" in target else f"trufflehog filesystem {target} --no-update"

        await utils.run_smart_command(interaction, f"🕵️ Deep Secret Scan: {target}", cmd)

async def setup(bot):
    await bot.add_cog(Secrets(bot))
