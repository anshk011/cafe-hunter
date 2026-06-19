import discord
from discord.ext import commands
import os
from dotenv import load_dotenv
import logging

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger('omnibot')

load_dotenv()

TOKEN = os.getenv('DISCORD_TOKEN')
GUILD_ID = os.getenv('GUILD_ID') # Optional: For syncing commands to a specific guild faster

class OmniBot(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        # intents.message_content = True # Disabling this to avoid PrivilegedIntentsRequired error
        
        super().__init__(command_prefix='!', intents=intents, help_command=None)
        
        # We will load our cogs (modules) here
        self.initial_extensions = [
            'cogs.recon',
            'cogs.vuln_scan',
            'cogs.cicd_hunt',
            'cogs.cloud_hunt',
            'cogs.orchestrator',
            'cogs.utils',
            'cogs.shell_finder',
            'cogs.exploitation',
            'cogs.discovery',
            'cogs.cloud_infra',
            'cogs.secrets',
            'cogs.waf_bypass',
            'cogs.dns_email',
            'cogs.race_logic',
            'cogs.vuln_finder'
        ]

    async def setup_hook(self):
        logger.info("Setting up OmniBot...")
        for ext in self.initial_extensions:
            try:
                await self.load_extension(ext)
                logger.info(f"Loaded extension: {ext}")
            except Exception as e:
                logger.error(f"Failed to load extension {ext}: {e}")

        # Sync slash commands
        logger.info("Syncing slash commands...")
        try:
            all_commands = [cmd.name for cmd in self.tree.get_commands()]
            logger.info(f"Commands in tree: {all_commands}")
            
            if GUILD_ID:
                guild = discord.Object(id=int(GUILD_ID))
                self.tree.copy_global_to(guild=guild)
                await self.tree.sync(guild=guild)
                logger.info(f"Synced commands to guild {GUILD_ID}")
            else:
                await self.tree.sync()
                logger.info("Synced commands globally.")
        except discord.Forbidden:
            logger.error(f"Failed to sync commands to guild {GUILD_ID}: Missing Access. Bot might not be in the server yet or lacks 'applications.commands' scope.")
            logger.info("Falling back to global sync (may take up to an hour to propagate)...")
            await self.tree.sync()
        except Exception as e:
            logger.error(f"Failed to sync commands: {e}")

    async def on_ready(self):
        logger.info(f'Logged in as {self.user} (ID: {self.user.id})')
        logger.info('------')
        await self.change_presence(activity=discord.Activity(type=discord.ActivityType.watching, name="the attack surface"))

if __name__ == '__main__':
    if not TOKEN:
        logger.error("No DISCORD_TOKEN found in .env file. Please set it.")
        exit(1)
    
    bot = OmniBot()
    bot.run(TOKEN)
