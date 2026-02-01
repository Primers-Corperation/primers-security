"""
Primers Security CLI

Command-line interface for Primers Security tool.
"""

import click
import sys
from typing import Optional
from pathlib import Path
import logging

# Import command groups
from .device_tracking import register_commands as register_device_commands

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@click.group()
@click.version_option(version='1.0.0')
@click.option('--verbose', '-v', is_flag=True, help='Enable verbose output')
@click.option('--debug', is_flag=True, help='Enable debug output')
@click.option('--config', '-c', type=click.Path(), help='Path to config file')
@click.pass_context
def cli(ctx: click.Context, verbose: bool, debug: bool, config: Optional[str]):
    """Primers Security - Advanced OSINT and Device Tracking Tool"""
    # Set log level
    if debug:
        logging.getLogger().setLevel(logging.DEBUG)
    elif verbose:
        logging.getLogger().setLevel(logging.INFO)
    
    # Load config if specified
    ctx.ensure_object(dict)
    ctx.obj['CONFIG_PATH'] = config
    
    # Initialize context
    ctx.obj['VERBOSE'] = verbose
    ctx.obj['DEBUG'] = debug

# Register command groups
def register_commands():
    """Register all command groups."""
    register_device_commands(cli)

# Register commands
register_commands()

def main():
    """Main entry point for the CLI."""
    try:
        cli(obj={})
    except Exception as e:
        logger.error(f"An error occurred: {str(e)}", exc_info=True)
        sys.exit(1)

if __name__ == '__main__':
    main()
