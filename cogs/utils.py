import discord
from discord import ui, app_commands
from discord.ext import commands
import asyncio
import os
import signal
import logging

logger = logging.getLogger('omnibot.utils')

class StopView(ui.View):
    def __init__(self, process, timeout=1800):
        super().__init__(timeout=timeout)
        self.process = process
        self.stopped = False

    @ui.button(label="🛑 Stop Process", style=discord.ButtonStyle.danger)
    async def stop_button(self, interaction: discord.Interaction, button: ui.Button):
        if self.process and self.process.returncode is None:
            try:
                # Kill process group to ensure all child processes die
                os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
                self.stopped = True
                button.disabled = True
                button.label = "Stopped"
                await interaction.response.edit_message(view=self)
                await interaction.followup.send("Process manually stopped by user.", ephemeral=True)
            except Exception as e:
                await interaction.response.send_message(f"Error stopping process: {e}", ephemeral=True)
        else:
            await interaction.response.send_message("Process already finished.", ephemeral=True)

class StepsView(ui.View):
    def __init__(self, pages, user, timeout=180):
        super().__init__(timeout=timeout)
        self.pages = pages
        self.user = user
        self.current_page = 0

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user != self.user:
            await interaction.response.send_message("You cannot control this menu.", ephemeral=True)
            return False
        return True

    @ui.button(label="◀️ Previous", style=discord.ButtonStyle.primary)
    async def previous_button(self, interaction: discord.Interaction, button: ui.Button):
        if self.current_page > 0:
            self.current_page -= 1
            await interaction.response.edit_message(embed=self.pages[self.current_page])
        else:
            await interaction.response.send_message("You are already on the first page.", ephemeral=True)

    @ui.button(label="▶️ Next", style=discord.ButtonStyle.primary)
    async def next_button(self, interaction: discord.Interaction, button: ui.Button):
        if self.current_page < len(self.pages) - 1:
            self.current_page += 1
            await interaction.response.edit_message(embed=self.pages[self.current_page])
        else:
            await interaction.response.send_message("You are already on the last page.", ephemeral=True)

class Utils(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    @commands.hybrid_command(name="help", description="Elite guide for Omni-Bot Pro capabilities")
    async def help_command(self, ctx: commands.Context):
        embed = discord.Embed(
            title="🔱 Omni-Bot Pro | Elite Bug Bounty OS",
            description="**160+ addon arsenal** — Autonomous attack surface management and high-impact vulnerability hunting.",
            color=discord.Color.from_rgb(0, 255, 255) # Cyber Cyan
        )

        embed.add_field(
            name="📡 [RECON & ASSETS]",
            value="`/subdomains` - Deep enum (Subfinder+DNSx)\n"
                  "`/katana` - Advanced crawling & discovery\n"
                  "`/tech_detect` - Stack fingerprinting\n"
                  "`/nmap_scan` - Fast port & service scan\n"
                  "`/dork_search` - Google Dorking links\n"
                  "`/hunt_js` - Secret mining from JS\n"
                  "`/historical_urls` - Wayback/GAU discovery\n"
                  "`/find_params` - ParamSpider mining\n"
                  "`/banner_grab` - **NEW** Multi-port banner grab\n"
                  "`/http_methods` - **NEW** HTTP methods enum",
            inline=False
        )

        embed.add_field(
            name="💀 [EXPLOITATION & RCE]",
            value="`/sqlmap_deep` - Full SQLi takeover\n"
                  "`/hunt_cmd_inject` - Commix OS injection\n"
                  "`/scan_xss` - XSStrike XSS bypasser\n"
                  "`/hunt_rce` - Shell & Template prober\n"
                  "`/hunt_sqli` - Multi-engine SQLi scanner\n"
                  "`/hunt_viewstate` - ASP.NET Deserialization\n"
                  "`/hunt_upload` - 20+ upload bypasses\n"
                  "`/nosql_inject` - **NEW** MongoDB NoSQL inject\n"
                  "`/default_creds` - **NEW** Default login checker",
            inline=False
        )

        embed.add_field(
            name="🛡️ [WAF & CRYPTO]",
            value="`/waf_detect` - **NEW** WAF fingerprinting\n"
                  "`/waf_origin_bypass` - **NEW** Origin IP discovery\n"
                  "`/jwt_attack` - **NEW** JWT decode+brute+alg check\n"
                  "`/cookie_audit` - **NEW** Cookie flag audit\n"
                  "`/tls_scan` - **NEW** TLS version & cipher audit\n"
                  "`/encode` - **NEW** Payload encoder (b64/url/hex)",
            inline=False
        )

        embed.add_field(
            name="⏱️ [RACE & LOGIC]",
            value="`/race_coupon` - **NEW** Coupon double-spend race\n"
                  "`/race_test` - **NEW** Generic race condition\n"
                  "`/timing_enum` - **NEW** Timing-based user enum\n"
                  "`/price_tamper` - **NEW** Price/qty manipulation\n"
                  "`/diff_response` - **NEW** Response comparison\n"
                  "`/ws_test` - **NEW** WebSocket auth bypass\n"
                  "`/email_enum` - **NEW** Email enumeration",
            inline=False
        )

        embed.add_field(
            name="🌐 [DNS & EMAIL SEC]",
            value="`/dns_zone_transfer` - **NEW** AXFR zone transfer\n"
                  "`/dangling_cname` - **NEW** Dangling CNAME scan\n"
                  "`/email_sec` - **NEW** SPF/DKIM/DMARC audit\n"
                  "`/reset_poison` - **NEW** Password reset poisoning\n"
                  "`/db_exposed` - **NEW** Open DB scanner (Redis/Mongo/ES)\n"
                  "`/cvss_calc` - **NEW** CVSS 3.1 score calculator",
            inline=False
        )

        embed.add_field(
            name="🧪 [PAYLOADS]",
            value="`/payload_xss` - **NEW** Context-aware XSS payloads\n"
                  "`/payload_sqli` - **NEW** DB-specific SQLi payloads\n"
                  "`/payload_revshell` - **NEW** Reverse shell generator",
            inline=False
        )

        embed.add_field(
            name="📂 [DISCOVERY & FUZZING]",
            value="`/dir_brute` - FFUF directory discovery\n"
                  "`/hunt_lfi` - LFI & Path Traversal\n"
                  "`/hunt_idor` - Parameter tampering\n"
                  "`/hunt_redirect` - Open Redirect scanner",
            inline=False
        )

        embed.add_field(
            name="☁️ [CLOUD & INFRA]",
            value="`/cloud_recon` - Multi-cloud OSINT\n"
                  "`/mass_port_scan` - Naabu port scanner\n"
                  "`/check_s3` - Bucket permission scan\n"
                  "`/check_takeover` - Subdomain takeover\n"
                  "`/check_actions` - GitHub Actions auditor",
            inline=False
        )

        embed.add_field(
            name="🔐 [WP & SECRETS]",
            value="`/deep_secret_scan` - TruffleHog credential mining\n"
                  "`/hunt_cors` - CORS misconfiguration\n"
                  "`/scan_ssrf` - Cloud metadata extraction\n"
                  "`/wp_hunt` - WP version & critical files\n"
                  "`/wp_brute_list` - Mass WP credential checker\n"
                  "`/wp_def` - **ELITE** Mass WP Shell + RCE Proof",
            inline=False
        )

        embed.add_field(
            name="🎯 [VULN SITE FINDING]",
            value="`/dork_vuln` - **NEW** Search DDG dorks & scan in parallel\n"
                  "`/shodan_vuln` - **NEW** Query Shodan and scan target hosts\n"
                  "`/fofa_vuln` - **NEW** Query FOFA and scan target hosts",
            inline=False
        )

        embed.add_field(
            name="⚙️ [SYSTEM]",
            value="`/help` - Display this command guide\n"
                  "`/steps` - **NEW** Step-by-step hunting guide",
            inline=False
        )

        embed.set_thumbnail(url="https://i.imgur.com/K0pB2pG.png")
        embed.set_footer(text="Omni-Bot Pro | 30+ NEW Commands Added | Thread Support: 1-1000")
        await ctx.send(embed=embed)

    @app_commands.command(name="steps", description="Step-by-step bug bounty hunting guide with exact commands")
    async def steps_command(self, interaction: discord.Interaction):
        pages = self._build_steps_pages()
        view = StepsView(pages, interaction.user)
        await interaction.response.send_message(embed=pages[0], view=view)

    def _build_steps_pages(self):
        pages = []
        p1 = discord.Embed(
            title="🗺️ Step-by-Step Hunting Guide | Overview",
            description=(
                "Follow these **7 phases** in order to go from **zero** to **valid findings**.\n\n"
                "```\n"
                "Phase 1 → Recon & Asset Discovery\n"
                "Phase 2 → Technology Fingerprinting\n"
                "Phase 3 → Content & Parameter Discovery\n"
                "Phase 4 → Vulnerability Scanning\n"
                "Phase 5 → Manual Exploitation\n"
                "Phase 6 → Business Logic & Advanced\n"
                "Phase 7 → Validate & Report\n"
                "```\n"
                "Use **◀️ ▶️** buttons to cycle through each phase."
            ),
            color=discord.Color.from_rgb(0, 255, 255)
        )
        p1.set_footer(text="Page 1/7 • Use buttons to navigate")
        pages.append(p1)

        p2 = discord.Embed(
            title="📡 Phase 1 — Recon & Asset Discovery",
            description="**Goal:** Map the full attack surface before touching anything.",
            color=discord.Color.blue()
        )
        p2.add_field(name="Step 1.1 — Subdomain Enumeration", value="```\n/subdomains domain:target.com threads:100\n```", inline=False)
        p2.add_field(name="Step 1.2 — Port Scanning", value="```\n/nmap_scan target:target.com threads:200\n```", inline=False)
        p2.add_field(name="Step 1.3 — Google Dorking", value="```\n/dork_search domain:target.com\n```", inline=False)
        p2.add_field(name="Step 1.4 — Historical URLs", value="```\n/historical_urls domain:target.com\n```", inline=False)
        p2.add_field(name="Step 1.5 — DNS & Email Recon", value="```\n/dns_zone_transfer domain:target.com\n/email_sec domain:target.com\n/dangling_cname domain:target.com\n```", inline=False)
        p2.set_footer(text="Page 2/7 • Phase 1: Recon")
        pages.append(p2)

        p3 = discord.Embed(
            title="🔍 Phase 2 — Technology Fingerprinting",
            description="**Goal:** Know what tech stack you're attacking before sending payloads.",
            color=discord.Color.green()
        )
        p3.add_field(name="Step 2.1 — Stack Detection", value="```\n/tech_detect url:https://target.com threads:50\n```", inline=False)
        p3.add_field(name="Step 2.2 — Banner Grabbing", value="```\n/banner_grab target:target.com\n```", inline=False)
        p3.add_field(name="Step 2.3 — WAF Detection", value="```\n/waf_detect url:https://target.com\n```", inline=False)
        p3.add_field(name="Step 2.4 — TLS & Cookie Audit", value="```\n/tls_scan domain:target.com\n/cookie_audit url:https://target.com\n```", inline=False)
        p3.add_field(name="Step 2.5 — HTTP Methods", value="```\n/http_methods url:https://target.com/api/endpoint\n```", inline=False)
        p3.set_footer(text="Page 3/7 • Phase 2: Fingerprinting")
        pages.append(p3)

        p4 = discord.Embed(
            title="📂 Phase 3 — Content & Parameter Discovery",
            description="**Goal:** Find hidden endpoints, parameters, and JS secrets.",
            color=discord.Color.orange()
        )
        p4.add_field(name="Step 3.1 — Directory Fuzzing", value="```\n/dir_brute url:https://target.com/FUZZ\n```", inline=False)
        p4.add_field(name="Step 3.2 — Crawling", value="```\n/katana url:https://target.com threads:30\n```", inline=False)
        p4.add_field(name="Step 3.3 — Parameter Mining", value="```\n/find_params domain:target.com\n```", inline=False)
        p4.add_field(name="Step 3.4 — JS Secret Hunting", value="```\n/hunt_js url:https://target.com threads:20\n```", inline=False)
        p4.add_field(name="Step 3.5 — Secret Scanning", value="```\n/deep_secret_scan target:https://github.com/org/repo\n```", inline=False)
        p4.set_footer(text="Page 4/7 • Phase 3: Discovery")
        pages.append(p4)

        p5 = discord.Embed(
            title="🧨 Phase 4 — Vulnerability Scanning",
            description="**Goal:** Run automated scanners on discovered endpoints.",
            color=discord.Color.red()
        )
        p5.add_field(name="Step 4.1 — Nuclei Full Scan", value="```\n/nuclei target:https://target.com threads:100\n```", inline=False)
        p5.add_field(name="Step 4.2 — SQL Injection", value="```\n/hunt_sqli url:https://target.com/page?id=1 threads:50\n/sqlmap_deep url:https://target.com/page?id=1\n```", inline=False)
        p5.add_field(name="Step 4.3 — XSS Hunting", value="```\n/scan_xss url:https://target.com/search?q=test\n```", inline=False)
        p5.add_field(name="Step 4.4 — SSRF / LFI / Redirect", value="```\n/scan_ssrf url:https://target.com/fetch?url=PAYLOAD\n/hunt_lfi url:https://target.com/view?file=test\n/hunt_redirect url:https://target.com/login?next=/\n```", inline=False)
        p5.add_field(name="Step 4.5 — CORS & Open Databases", value="```\n/hunt_cors url:https://target.com/api/user\n/db_exposed target:target.com\n```", inline=False)
        p5.set_footer(text="Page 5/7 • Phase 4: Scanning")
        pages.append(p5)

        p6 = discord.Embed(
            title="💀 Phase 5+6 — Exploitation & Business Logic",
            description="**Goal:** Prove real impact — RCE, ATO, data theft, money bugs.",
            color=discord.Color.dark_red()
        )
        p6.add_field(name="Step 5.1 — RCE Hunting", value="```\n/hunt_rce url:https://target.com/exec?cmd=test\n/hunt_cmd_inject url:https://target.com/ping?ip=127.0.0.1\n/hunt_upload url:https://target.com/upload\n```", inline=False)
        p6.add_field(name="Step 5.2 — WordPress Specific", value="```\n/wp_hunt url:https://target.com\n/wp_brute_list file:creds.txt threads:50\n/wp_def file:targets.txt\n```", inline=False)
        p6.add_field(name="Step 5.3 — Auth & JWT Attacks", value="```\n/jwt_attack token:eyJhbG...\n/nosql_inject url:https://target.com/api/login\n/default_creds url:https://target.com/admin/login\n```", inline=False)
        p6.add_field(name="Step 5.4 — Race Conditions & Logic", value="```\n/race_coupon url:https://target.com/redeem data:code=SAVE50\n/race_test url:https://target.com/transfer data:amount=100 threads:50\n/price_tamper url:https://target.com/checkout data:price=99&qty=1\n/timing_enum url:https://target.com/login\n```", inline=False)
        p6.add_field(name="Step 5.5 — Password Reset & Email", value="```\n/reset_poison url:https://target.com/forgot-password email:test@test.com\n/email_enum url:https://target.com/register\n```", inline=False)
        p6.set_footer(text="Page 6/7 • Phase 5+6: Exploit & Logic")
        pages.append(p6)

        p7 = discord.Embed(
            title="📝 Phase 7 — Validate & Report",
            description="**Goal:** Confirm the bug is real, score it, write the report.",
            color=discord.Color.gold()
        )
        p7.add_field(name="Step 7.1 — Verify Impact", value="```\n/diff_response url1:https://target.com/api/me?id=1 url2:https://target.com/api/me?id=2\n```", inline=False)
        p7.add_field(name="Step 7.2 — Generate Payloads for PoC", value="```\n/payload_xss context:html\n/payload_sqli db:mysql\n/payload_revshell ip:YOUR_IP port:4444\n/encode payload:<script>alert(1)</script> method:url\n```", inline=False)
        p7.add_field(name="Step 7.3 — Calculate Severity", value="```\n/cvss_calc av:N ac:L pr:N ui:N scope:U conf:H integ:H avail:N\n```", inline=False)
        p7.add_field(name="Step 7.4 — Report Checklist", value="```\n✅ Title: [Vuln Type] in [Feature] allows [Impact]\n✅ Impact: What can an attacker DO? (steal data, RCE, ATO)\n✅ Steps to Reproduce: Numbered, copy-pasteable\n✅ PoC: Screenshots, curl commands, response diffs\n✅ Severity: CVSS score + justification\n✅ Fix: Suggested remediation\n```", inline=False)
        p7.set_footer(text="Page 7/7 • Phase 7: Validate & Report")
        pages.append(p7)
        return pages

    async def run_smart_command(self, interaction: discord.Interaction, title: str, command: str):
        """Runs a command with a live debug embed, positive hits, and failed attempts."""
        
        # Helper to truncate text for embed fields (Discord limit: 1024)
        def truncate(text, max_len=900): # More conservative limit
            if not text: return "..."
            if len(text) > max_len:
                return "..." + text[-(max_len-3):] # Keep the most recent output
            return text

        # Discord limit: Title 256 chars
        safe_title = (title[:250] + "...") if len(title) > 250 else title
        
        embed = discord.Embed(title=safe_title, color=discord.Color.blue())
        embed.add_field(name="Status", value="🚀 Starting...", inline=False)
        embed.add_field(name="🔱 Gemini Monitor", value="```\n👁️ Awake & Analyzing stream...\n```", inline=False)
        embed.add_field(name="✅ Positive Findings", value="```\nWaiting...\n```", inline=False)
        embed.add_field(name="❌ Failed / Negative", value="```\nWaiting...\n```", inline=False)
        embed.add_field(name="📝 Live Debug", value="```\nWaiting for output...\n```", inline=False)
        
        # ELITE: Handle Interaction Timeouts
        try:
            if not interaction.response.is_done():
                await interaction.response.defer()
        except Exception as e:
            logger.error(f"Failed to defer interaction: {e}")

        # Send initial embed
        msg = await interaction.followup.send(embed=embed)

        env = os.environ.copy()
        go_bin = os.path.expanduser("~/go/bin")
        env["PATH"] = f"{go_bin}:/usr/local/bin:{env.get('PATH', '')}"

        process = await asyncio.create_subprocess_exec(
            '/bin/bash', '-c', command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            preexec_fn=os.setsid # Create process group
        )

        view = StopView(process)
        await msg.edit(view=view)

        stdout_lines = []
        positives = []
        failures = []
        
        async def read_stream(stream):
            while True:
                try:
                    line = await stream.readline()
                except (ValueError, Exception):
                    try:
                        await stream.read(16384)
                    except:
                        pass
                    continue
                if not line:
                    break
                decoded = line.decode().strip()
                if decoded:
                    stdout_lines.append(decoded)
                    
                    low_decoded = decoded.lower()
                    
                    # Heuristic for Positive Hits
                    if any(m in low_decoded for m in ["[+]", "[!]", "[high]", "[critical]", "success", "found", "vulnerable", "wp-", "xmlrpc"]):
                        positives.append(decoded)
                    elif "[" in decoded and "]" in decoded and len(decoded) < 100: # Tech detection [php], [nginx]
                        if not any(x in low_decoded for x in ["running", "starting", "checking", "testing", "failed", "error", "[-]"]):
                            positives.append(decoded)
                    elif any(h in low_decoded for h in ["server:", "x-powered-by:", "x-aspnet-version:"]): # Headers
                        positives.append(decoded)
                    elif "." in decoded and "/" not in decoded and len(decoded) > 4: # Subdomain hit
                        if not any(x in low_decoded for x in ["running", "starting", "checking", "testing", "failed", "error", "[-]"]):
                            positives.append(decoded)
                    
                    # Heuristic for Failures
                    elif any(m in low_decoded for m in ["[-]", "failed", "error", "timeout", "404", "forbidden", "refused", "denied"]):
                        failures.append(decoded)

                    # Update embed every few lines to avoid rate limits
                    if len(stdout_lines) % 10 == 0 or len(stdout_lines) < 5:
                        # Update Positives
                        if positives:
                            pos_text = "\n".join(positives[-10:])
                            embed.set_field_at(2, name="✅ Positive Findings", value=f"```\n{truncate(pos_text)}\n```", inline=False)
                        
                        # Update Failures
                        if failures:
                            fail_text = "\n".join(failures[-10:])
                            embed.set_field_at(3, name="❌ Failed / Negative", value=f"```\n{truncate(fail_text)}\n```", inline=False)
                        
                        # Update Debug
                        debug_text = "\n".join(stdout_lines[-10:])
                        embed.set_field_at(4, name="📝 Live Debug", value=f"```\n{truncate(debug_text)}\n```", inline=False)
                        
                        # ELITE: Update Gemini Status from file if it exists
                        if os.path.exists("gemini_status.txt"):
                            with open("gemini_status.txt", "r") as sf:
                                status_text = sf.read().strip()
                                if status_text:
                                    embed.set_field_at(1, name="🔱 Gemini Monitor", value=f"```\n{truncate(status_text)}\n```", inline=False)

                        try:
                            await msg.edit(embed=embed)
                        except: pass

        await asyncio.gather(
            read_stream(process.stdout),
            read_stream(process.stderr)
        )

        await process.wait()
        view.stop_button.disabled = True
        await msg.edit(view=view)

        status = "✅ Completed" if process.returncode == 0 else "❌ Failed / Stopped"
        embed.set_field_at(0, name="Status", value=status, inline=False)
        
        # Final update
        if positives:
            pos_text = "\n".join(positives[-15:])
            embed.set_field_at(2, name="✅ Positive Findings", value=f"```\n{truncate(pos_text)}\n```", inline=False)
            
            # ELITE: Automatic Gemini Handoff update
            try:
                with open("gemini_handoff.md", "a") as f:
                    f.write(f"\n### 🎯 New Finding from: {safe_title}\n")
                    f.write("```bash\n")
                    f.write("\n".join(positives))
                    f.write("\n```\n")
                    f.write("> [!] Action Required: Gemini should review these findings against `COMB.md` immediately.\n")
            except Exception as e:
                logger.error(f"Failed to update gemini_handoff.md: {e}")
        else:
            embed.set_field_at(2, name="✅ Positive Findings", value="```\nNo positive hits found.\n```", inline=False)

        if failures:
            fail_text = "\n".join(failures[-15:])
            embed.set_field_at(3, name="❌ Failed / Negative", value=f"```\n{truncate(fail_text)}\n```", inline=False)
        else:
            embed.set_field_at(3, name="❌ Failed / Negative", value="```\nNo failures reported.\n```", inline=False)

        final_debug = "\n".join(stdout_lines[-15:]) if stdout_lines else "No output."
        embed.set_field_at(4, name="📝 Live Debug", value=f"```\n{truncate(final_debug)}\n```", inline=False)
        await msg.edit(embed=embed)

        return "\n".join(stdout_lines), "", process.returncode

async def setup(bot):
    await bot.add_cog(Utils(bot))
