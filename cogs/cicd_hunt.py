import discord
from discord import app_commands
from discord.ext import commands

class CICDHunt(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    @app_commands.command(name="check_actions", description="Scan a GitHub repo's workflows for injection flaws (GitHub Actions)")
    @app_commands.describe(repo="The owner/repo (e.g., google/gemini-cli)")
    async def check_actions(self, interaction: discord.Interaction, repo: str):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        # GitHub Actions Injection Hunter
        # 1. Fetch workflow list
        # 2. Check for unsafe patterns like ${{ github.event.issue.title }} in shell scripts
        
        cmd = (
            f"echo '🛰️ Auditing GitHub Actions for \"{repo}\"...' && "
            f"workflows=$(curl -s \"https://api.github.com/repos/{repo}/contents/.github/workflows\" | grep -oE '\"name\": \"[^\"]+\"' | cut -d'\"' -f4) && "
            f"if [ -z \"$workflows\" ]; then echo \"[-] No workflows found in {repo}\"; exit 0; fi && "
            f"for wf in $workflows; do "
            f"  echo \"[~] Scanning workflow: $wf\"; "
            f"  content=$(curl -s \"https://raw.githubusercontent.com/{repo}/master/.github/workflows/$wf\" || curl -s \"https://raw.githubusercontent.com/{repo}/main/.github/workflows/$wf\"); "
            f"  if echo \"$content\" | grep -qE 'run:.*\\$\\{{.*github\\.event\\.(issue|pull_request|comment).*\\}}'; then "
            f"    echo \"[!] Found potential Script Injection in $wf!\"; "
            f"    echo \"[+] Success: Vuln pattern found in $wf\"; "
            f"  else "
            f"    echo \"[-] No obvious injection found in $wf\"; "
            f"  fi; "
            f"done"
        )
        
        await utils.run_smart_command(interaction, f"🛰️ CI/CD Auditor: {repo}", cmd)

async def setup(bot):
    await bot.add_cog(CICDHunt(bot))
