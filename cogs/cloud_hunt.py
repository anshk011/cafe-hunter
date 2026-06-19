import discord
from discord import app_commands
from discord.ext import commands

class CloudHunt(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    @app_commands.command(name="check_s3", description="Check common S3 bucket name permutations and public accessibility")
    @app_commands.describe(keyword="Base keyword (e.g., companyname)")
    async def check_s3(self, interaction: discord.Interaction, keyword: str):
        utils = self.bot.get_cog('Utils')
        if not utils:
            await interaction.response.send_message("Error: Utils cog not found.")
            return

        # S3 Bucket Enumeration Logic
        # 1. Generate permutations
        # 2. Check accessibility (Read/Write)
        
        keyword = keyword.lower().strip()
        cmd = (
            f"echo '☁️ Generating S3 permutations for: \"{keyword}\"...' && "
            f"for suffix in \"\" \"-dev\" \"-prod\" \"-staging\" \"-backup\" \"-assets\" \"-data\" \"-test\" \"-public\" \"-private\" \"-temp\" \"-old\" \"-new\"; do "
            f"  bucket=\"{keyword}$suffix\"; "
            f"  echo \"[~] Testing bucket: $bucket\"; "
            f"  code=$(curl -s -o /dev/null -w \"%%{{http_code}}\" \"https://$bucket.s3.amazonaws.com\"); "
            f"  if [ \"$code\" == \"200\" ]; then "
            f"    echo \"[!] Found Publicly Accessible Bucket: $bucket (HTTP $code)\"; "
            f"    curl -s \"https://$bucket.s3.amazonaws.com\" | grep -q \"ListBucketResult\" && echo \"[+] Success: Listable bucket: $bucket\"; "
            f"  elif [ \"$code\" == \"403\" ]; then "
            f"    echo \"[-] Private bucket (403): $bucket\"; "
            f"  fi; "
            f"done"
        )
        
        await utils.run_smart_command(interaction, f"☁️ Cloud Hunter (S3): {keyword}", cmd)

async def setup(bot):
    await bot.add_cog(CloudHunt(bot))
