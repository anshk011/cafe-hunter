import discord
from discord import app_commands
from discord.ext import commands
import os

class Orchestrator(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    @app_commands.command(name="full_scan", description="Run the complete pipeline: Recon -> Live Probe -> Nuclei Scan")
    @app_commands.describe(domain="The target domain to scan", threads="Number of threads (default 50, max 1000)")
    async def full_scan(self, interaction: discord.Interaction, domain: str, threads: int = 50):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        threads = min(max(threads, 1), 1000)
        # Sanitize domain for filenames
        safe_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        
        # For the full pipeline, we'll run a chain of commands
        pipeline_cmd = (
            f"echo '🛰️ Phase 1: Recon' && "
            f"(subfinder -d {safe_domain} -silent -t {threads}; assetfinder --subs-only {safe_domain}) | anew > {safe_domain}_subs.txt && "
            f"echo '🌐 Phase 2: Probing' && "
            f"httpx -l {safe_domain}_subs.txt -silent -nc -t {threads} > {safe_domain}_live.txt && "
            f"echo '🧨 Phase 3: Nuclei' && "
            f"nuclei -l {safe_domain}_live.txt -severity critical,high -silent -nc -c {threads}"
        )
        
        stdout, _, code = await utils.run_smart_command(interaction, f"🛡️ Full Pipeline ({threads} threads): {safe_domain}", pipeline_cmd)

        # Cleanup temp files
        if os.path.exists(f"{safe_domain}_subs.txt"): os.remove(f"{safe_domain}_subs.txt")
        if os.path.exists(f"{safe_domain}_live.txt"): os.remove(f"{safe_domain}_live.txt")

        if code == 0 and stdout:
            # Check for findings
            findings_lines = [line for line in stdout.split('\n') if '[' in line and ']' in line]
            
            if findings_lines:
                # 1. Standard findings file for the user
                with open(f"{safe_domain}_findings.txt", "w") as f:
                    f.write("\n".join(findings_lines))
                await interaction.followup.send(content="🔥 Critical findings extracted!", file=discord.File(f"{safe_domain}_findings.txt"))
                os.remove(f"{safe_domain}_findings.txt")

                # 2. ELITE: Gemini Handoff Markdown
                handoff_path = "gemini_handoff.md"
                with open(handoff_path, "w") as f:
                    f.write(f"# 🔱 Gemini Handoff: {safe_domain}\n\n")
                    f.write(f"**Target:** `{domain}`\n")
                    f.write(f"**Date:** 2026-06-17\n\n")
                    
                    f.write("## 🛰️ Automated Findings Summary\n")
                    f.write("```bash\n")
                    f.write("\n".join(findings_lines))
                    f.write("\n```\n\n")
                    
                    f.write("## 💀 COMB.md Activation Pointers\n")
                    f.write("Based on the findings, Gemini should activate the following skills:\n\n")
                    
                    # Heuristic mapping for COMB.md
                    if any("takeover" in l.lower() or "cname" in l.lower() for l in findings_lines):
                        f.write("- [ ] **Skill:** `hunt-subdomain` (CNAME/Takeover detected)\n")
                    if any("sqli" in l.lower() for l in findings_lines):
                        f.write("- [ ] **Skill:** `hunt-sqli` (SQL Injection signature)\n")
                    if any("xss" in l.lower() for l in findings_lines):
                        f.write("- [ ] **Skill:** `hunt-xss` (Cross-Site Scripting found)\n")
                    if any("rce" in l.lower() or "cmd" in l.lower() for l in findings_lines):
                        f.write("- [ ] **Skill:** `hunt-rce` (Execution potential)\n")
                    if any("s3" in l.lower() or "bucket" in l.lower() for l in findings_lines):
                        f.write("- [ ] **Skill:** `hunt-cloud-misconfig` (Cloud storage exposed)\n")
                    
                    f.write("\n## 🚀 Next Steps for Gemini CLI\n")
                    f.write("1. Read `COMB.md` to load relevant methodology.\n")
                    f.write("2. Perform manual validation using `Gate 0` rules.\n")
                    f.write("3. Escalate findings to Critical using chained payloads.\n")
                
                logger.info(f"Generated Gemini Handoff: {handoff_path}")

async def setup(bot):
    await bot.add_cog(Orchestrator(bot))
