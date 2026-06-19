import discord
from discord import app_commands
from discord.ext import commands
import os
import asyncio
import aiohttp
import logging

logger = logging.getLogger('omnibot.shell_finder')

class ShellFinder(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        # Elite Web Shell Wordlist - Curated from SecLists and real-world findings
        self.common_shells = [
            # PHP - Most common
            "shell.php", "cmd.php", "wSO.php", "c99.php", "r57.php", "b374k.php", "alfas.php", "index.php", "css.php", "config.php",
            "db.php", "pwn.php", "backdoor.php", "upload.php", "up.php", "simple.php", "sh.php", "exec.php", "eval.php", "system.php",
            "bypass.php", "mini.php", "tiny.php", "fm.php", "filemanager.php", "admin.php", "test.php", "old.php", "bak.php", "temp.php",
            "wp-shell.php", "plugin-update.php", "theme-editor.php", "license.php", "readme.php", "error_log.php", "access_log.php",
            "1.php", "2.php", "a.php", "s.php", "x.php", "z.php", "c.php", "d.php", "f.php", "g.php", "h.php", "l.php", "m.php",
            "con.php", "sql.php", "php.php", "php7.php", "phtml.php", "phtml", "php5", "php4", "php3", "php2", "phps", "inc.php",
            "wp-login.php", "wp-admin.php", "wp-content.php", "wp-includes.php", "xmlrpc.php", "info.php", "status.php", "version.php",
            "cmd.php7", "shell.php7", "sh.php7", "sh.phtml", "cmd.phtml", "shell.phtml", "css.phtml", "js.php", "img.php", "style.php",
            
            # ASP / ASPX / ASHX
            "cmd.aspx", "shell.aspx", "index.aspx", "access.aspx", "db.aspx", "pwn.aspx", "upload.aspx", "up.aspx", "admin.aspx",
            "cmd.asp", "shell.asp", "index.asp", "access.asp", "db.asp", "pwn.asp", "upload.asp", "up.asp", "admin.asp",
            "cmd.ashx", "shell.ashx", "index.ashx", "upload.ashx", "up.ashx", "handler.ashx", "asmx.aspx", "webservice.asmx",
            "login.aspx", "default.aspx", "test.aspx", "old.aspx", "config.aspx", "web.config", "web.config.bak",
            
            # JSP / WAR / ColdFusion
            "shell.jsp", "cmd.jsp", "index.jsp", "access.jsp", "db.jsp", "pwn.jsp", "upload.jsp", "up.jsp", "admin.jsp",
            "shell.jspx", "cmd.jspx", "index.jspx", "upload.jspx", "shell.war", "cmd.war", "index.war",
            "shell.cfm", "cmd.cfm", "index.cfm", "upload.cfm", "admin.cfm", "db.cfm",
            
            # Tools Specific (Behinder, Godzilla, Weevely)
            "be.php", "behind.php", "gd.php", "god.php", "wee.php", "weevely.php", "shell.pl", "shell.cgi", "cmd.cgi", "index.cgi",
            
            # Directory Traversal / Common Locations
            "wp-content/uploads/shell.php", "wp-content/uploads/cmd.php", "wp-content/uploads/index.php", "wp-content/uploads/1.php",
            "wp-content/plugins/shell.php", "wp-content/themes/shell.php", "wp-content/languages/shell.php",
            "images/shell.php", "images/cmd.php", "images/index.php", "images/1.php", "images/css.php",
            "assets/shell.php", "assets/cmd.php", "assets/index.php", "assets/css.php", "assets/js.php",
            "vendor/shell.php", "vendor/cmd.php", "vendor/index.php", "vendor/autoload.php",
            "tmp/shell.php", "tmp/cmd.php", "tmp/index.php", "tmp/1.php", "tmp/.shell.php",
            "cache/shell.php", "cache/cmd.php", "cache/index.php", "cache/1.php",
            "backup/shell.php", "backup/cmd.php", "backup/index.php", "backup/1.php", "backup/backup.sql",
            "upload/shell.php", "upload/cmd.php", "upload/index.php", "upload/1.php",
            "uploads/shell.php", "uploads/cmd.php", "uploads/index.php", "uploads/1.php",
            "files/shell.php", "files/cmd.php", "files/index.php", "files/1.php",
            "bin/shell.php", "bin/cmd.php", "bin/index.php", "bin/1.php",
            "include/shell.php", "include/cmd.php", "include/index.php",
            "includes/shell.php", "includes/cmd.php", "includes/index.php",
            ".well-known/shell.php", ".well-known/cmd.php", ".well-known/1.php",
            
            # CMS Specific Patterns
            "administrator/shell.php", "administrator/cmd.php", "administrator/index.php",
            "sites/default/files/shell.php", "sites/default/files/cmd.php",
            "media/shell.php", "media/cmd.php", "media/index.php",
            "pub/media/shell.php", "pub/media/cmd.php",
            
            # Hidden / Dot Files
            ".shell.php", ".cmd.php", ".sh.php", ".index.php", ".1.php", ".z.php",
            "..php", "_shell.php", "_cmd.php", "__shell.php", "__cmd.php"
        ]
        
        # Expanded Signatures for High-Confidence Detection
        self.signatures = [
            "command execution", "execute command", "uname -a", "whoami", "uid=", "gid=", "safe_mode",
            "c99shell", "r57shell", "WSO", "b374k", "Alfas", "One-Word", "File Manager",
            "input type=\"file\"", "input type=\"text\" name=\"cmd\"", "name=\"z\"",
            "Terminal", "Console", "Shell", "Backdoor", "Exploit", "Payload",
            "$_POST", "$_GET", "$_REQUEST", "eval(", "system(", "passthru(", "exec(", "shell_exec(",
            "Runtime.getRuntime().exec", "ProcessBuilder", "Request.Form", "Request.QueryString",
            "eval(base64_decode", "gzinflate(base64_decode", "str_rot13", "hex2bin",
            "Set-Cookie: PHPSESSID=", "Set-Cookie: ASPSESSIONID", "Set-Cookie: JSESSIONID"
        ]

    async def check_url(self, session, url):
        """Checks a single URL for a shell."""
        try:
            async with session.get(url, timeout=5, allow_redirects=False, ssl=False) as response:
                if response.status == 200:
                    text = await response.text()
                    # Check for signatures
                    if any(sig.lower() in text.lower() for sig in self.signatures):
                        return url, "CONFIRMED SHELL"
                    return url, "POTENTIAL SHELL (200 OK)"
                elif response.status == 403:
                    return url, "FORBIDDEN (Check for bypass)"
        except Exception:
            pass
        return None

    @app_commands.command(name="find_shells", description="Scan a target for common web shells (PHP, ASPX, JSP)")
    @app_commands.describe(target_url="The base URL to scan (e.g., https://example.com/)", threads="Scanning threads (default 20, max 100)")
    async def find_shells(self, interaction: discord.Interaction, target_url: str, threads: int = 20):
        await interaction.response.defer()
        
        # Sanitize target URL
        if not target_url.startswith(('http://', 'https://')):
            target_url = f"https://{target_url}"
        target_url = target_url.rstrip('/')
        
        threads = min(max(threads, 1), 100)
        
        embed = discord.Embed(
            title="⚡ Shell Finder V.1.0",
            description=f"Scanning `{target_url}` for shells with {threads} threads...",
            color=discord.Color.from_rgb(255, 0, 0) # Intense Red
        )
        embed.add_field(name="Status", value="🚀 Initializing scan...", inline=False)
        msg = await interaction.followup.send(embed=embed)

        found_shells = []
        semaphore = asyncio.Semaphore(threads)

        async def limited_check(session, url):
            async with semaphore:
                return await self.check_url(session, url)

        async with aiohttp.ClientSession(headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Shell-Finder/1.0"}) as session:
            tasks = []
            for shell_path in self.common_shells:
                url = f"{target_url}/{shell_path}"
                tasks.append(limited_check(session, url))
            
            # Run tasks in batches to avoid overwhelming and allow UI updates
            batch_size = 20
            for i in range(0, len(tasks), batch_size):
                batch = tasks[i:i + batch_size]
                results = await asyncio.gather(*batch)
                
                new_findings = [r for r in results if r]
                if new_findings:
                    found_shells.extend(new_findings)
                    
                    # Update embed with current findings
                    findings_text = "\n".join([f"🔥 `{url}` ({status})" for url, status in found_shells[-10:]])
                    embed.set_field_at(0, name="Findings", value=findings_text, inline=False)
                    await msg.edit(embed=embed)
                
                # Update progress
                progress = int(((i + len(batch)) / len(tasks)) * 100)
                embed.set_footer(text=f"Progress: {progress}% | Total Checked: {i + len(batch)}")
                await msg.edit(embed=embed)

        # Final Update
        if found_shells:
            embed.title = "✅ Shell Scan Completed"
            embed.color = discord.Color.green()
            findings_text = "\n".join([f"🔥 `{url}` ({status})" for url, status in found_shells])
            if len(findings_text) > 1024:
                # Save to file if too long
                filename = f"shells_{target_url.replace('https://', '').replace('http://', '').replace('.', '_')}.txt"
                with open(filename, "w") as f:
                    f.write("\n".join([f"{url} | {status}" for url, status in found_shells]))
                await interaction.followup.send(content="🔥 Critical shells found! See attached report.", file=discord.File(filename))
                os.remove(filename)
            else:
                embed.set_field_at(0, name="Status", value=f"✅ Scan complete. Found {len(found_shells)} results.", inline=False)
                embed.add_field(name="All Findings", value=findings_text, inline=False)
        else:
            embed.title = "❌ Shell Scan Completed"
            embed.color = discord.Color.greyple()
            embed.set_field_at(0, name="Status", value="No common shells found.", inline=False)
        
        await msg.edit(embed=embed)

async def setup(bot):
    await bot.add_cog(ShellFinder(bot))
