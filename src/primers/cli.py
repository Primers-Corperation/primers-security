"""
Primers Security - Command Line Interface
"""

import os
import sys
import logging
import argparse
import importlib
from typing import List, Optional, Dict, Any, Type, Callable
from pathlib import Path

# Set up logger
logger = logging.getLogger(__name__)

# Import CLI modules
try:
    from .cli.device import device_group
except ImportError as e:
    logger.warning(f"Failed to import device module: {e}")
    device_group = None

class PrimersCLI:
    """Main CLI class for Primers Security."""
    
    def __init__(self):
        self.parser = self._create_parser()
        self.args = None
        self.config = None
    
    def _create_parser(self) -> argparse.ArgumentParser:
        """Create the argument parser with all commands and options."""
        parser = argparse.ArgumentParser(
            prog="primers",
            description="Primers Security - Advanced OSINT and Security Analysis Tool",
            epilog="For more information, visit https://github.com/primers/primers-security"
        )
        
        # Global arguments
        parser.add_argument(
            '-v', '--verbose',
            action='count',
            default=0,
            help='increase verbosity level (use -vv for debug)'
        )
        
        parser.add_argument(
            '-c', '--config',
            metavar='FILE',
            help='path to configuration file'
        )
        
        parser.add_argument(
            '--log-file',
            metavar='FILE',
            help='log file path (default: /var/log/primers-security/primers.log)'
        )
        
        parser.add_argument(
            '--version',
            action='version',
            version=f'%(prog)s 1.0.0'
        )
        
        # Create subparsers for commands
        subparsers = parser.add_subparsers(
            dest='command',
            title='commands',
            description='valid commands',
            help='additional help',
            required=True
        )
        
        # Phone command
        phone_parser = subparsers.add_parser(
            'phone',
            help='phone number analysis and tracking'
        )
        phone_subparsers = phone_parser.add_subparsers(dest='phone_command')
        
        # Phone lookup command
        lookup_parser = phone_subparsers.add_parser(
            'lookup',
            help='lookup information about a phone number'
        )
        lookup_parser.add_argument(
            'phone_number',
            help='phone number to look up (E.164 format)'
        )
        lookup_parser.add_argument(
            '--carrier',
            action='store_true',
            help='show carrier information'
        )
        lookup_parser.add_argument(
            '--location',
            action='store_true',
            help='show location information'
        )
        lookup_parser.add_argument(
            '--risk',
            action='store_true',
            help='show risk assessment'
        )
        
        # Device command
        device_parser = subparsers.add_parser(
            'device',
            help='device tracking and management',
            description='Device tracking and management commands'
        )
        
        # Add device subcommands
        if device_group:
            # Use the click-based device commands
            device_subparsers = device_parser.add_subparsers(dest='device_command')
            
            # Track command
            track_parser = device_subparsers.add_parser(
                'track',
                help='track a device by its identifier'
            )
            track_parser.add_argument(
                'identifier',
                help='device identifier (IMEI, IMSI, MAC, IP, or hostname)'
            )
            track_parser.add_argument(
                '--type', '-t',
                choices=['imei', 'imsi', 'mac', 'ip', 'hostname'],
                default='imei',
                help='type of identifier (default: imei)'
            )
            track_parser.add_argument(
                '--output', '-o',
                metavar='FILE',
                help='output results to file'
            )
            track_parser.add_argument(
                '--format', '-f',
                choices=['json', 'text'],
                default='text',
                help='output format (default: text)'
            )
            track_parser.add_argument(
                '--no-location',
                action='store_true',
                help='disable location tracking'
            )
            track_parser.add_argument(
                '--no-device-info',
                action='store_true',
                help='disable device information'
            )
            track_parser.add_argument(
                '--no-risk',
                action='store_true',
                help='disable risk assessment'
            )
            
            # Scan command
            scan_parser = device_subparsers.add_parser(
                'scan',
                help='scan the local network for devices'
            )
            scan_parser.add_argument(
                '--interface', '-i',
                help='network interface to use for scanning'
            )
            scan_parser.add_argument(
                '--output', '-o',
                metavar='FILE',
                help='output results to file'
            )
            scan_parser.add_argument(
                '--format', '-f',
                choices=['json', 'text'],
                default='text',
                help='output format (default: text)'
            )
        else:
            # Fallback basic device commands if module not available
            device_subparsers = device_parser.add_subparsers(dest='device_command')
            device_subparsers.add_parser(
                'scan',
                help='scan for devices on the network (device module not available)'
            )
            device_subparsers.add_parser(
                'track',
                help='track a device (device module not available)'
            )
        
        # Config command
        config_parser = subparsers.add_parser(
            'config',
            help='manage configuration'
        )
        config_subparsers = config_parser.add_subparsers(dest='config_command')
        
        # Config show command
        config_show_parser = config_subparsers.add_parser(
            'show',
            help='show current configuration'
        )
        config_show_parser.add_argument(
            '--key',
            help='show specific configuration key'
        )
        
        # Config set command
        config_set_parser = config_subparsers.add_parser(
            'set',
            help='set configuration value'
        )
        config_set_parser.add_argument(
            'key',
            help='configuration key (dot notation)'
        )
        config_set_parser.add_argument(
            'value',
            help='configuration value'
        )
        
        # Version command
        subparsers.add_parser(
            'version',
            help='show version information'
        )
        
        return parser
    
    def parse_args(self, args: Optional[List[str]] = None) -> argparse.Namespace:
        """Parse command line arguments."""
        self.args = self.parser.parse_args(args)
        return self.args
    
    def setup_logging(self) -> None:
        """Configure logging based on verbosity level."""
        log_levels = [logging.WARNING, logging.INFO, logging.DEBUG]
        log_level = log_levels[min(self.args.verbose, len(log_levels) - 1)]
        
        log_file = self.args.log_file or '/var/log/primers-security/primers.log'
        
        # Create log directory if it doesn't exist
        log_dir = os.path.dirname(log_file)
        if log_dir and not os.path.exists(log_dir):
            try:
                os.makedirs(log_dir, exist_ok=True, mode=0o755)
            except OSError as e:
                print(f"Warning: Failed to create log directory {log_dir}: {e}", file=sys.stderr)
                log_file = None
        
        # Configure logging
        logging.basicConfig(
            level=log_level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=(
                [logging.FileHandler(log_file)] if log_file else []
            ) + [logging.StreamHandler()]
        )
    
    def load_config(self) -> None:
        """Load configuration from file."""
        # This would be implemented to load from /etc/primers-security/config.yaml
        # and merge with command line arguments
        self.config = {}
        logger.debug("Configuration loaded")
    
    def run(self) -> int:
        """Run the CLI application."""
        try:
            # Set up logging
            self.setup_logging()
            
            # Load configuration
            self.load_config()
            
            # Dispatch to appropriate command handler
            if self.args.command == 'phone':
                if self.args.phone_command == 'lookup':
                    return self.handle_phone_lookup()
            elif self.args.command == 'device':
                if self.args.device_command == 'track':
                    return self.handle_device_track()
            elif self.args.command == 'config':
                if self.args.config_command == 'show':
                    return self.handle_config_show()
                elif self.args.config_command == 'set':
                    return self.handle_config_set()
            elif self.args.command == 'version':
                print("Primers Security 1.0.0")
                return 0
            
            # If we get here, the command wasn't handled
            self.parser.print_help()
            return 1
            
        except Exception as e:
            logger.error(f"Error: {e}", exc_info=self.args.verbose > 0)
            return 1
    
    def handle_phone_lookup(self) -> int:
        """Handle phone lookup command."""
        print(f"Looking up phone number: {self.args.phone_number}")
        # Implementation would go here
        return 0
    
    def handle_device_track(self) -> int:
        """Handle device track command."""
        print(f"Tracking device {self.args.type.upper()}: {self.args.identifier}")
        # Implementation would go here
        return 0
    
    def handle_config_show(self) -> int:
        """Handle config show command."""
        if self.args.key:
            print(f"{self.args.key} = {self.config.get(self.args.key, 'Not set')}")
        else:
            import yaml
            print(yaml.dump(self.config, default_flow_style=False))
        return 0
    
    def handle_config_set(self) -> int:
        """Handle config set command."""
        print(f"Setting {self.args.key} = {self.args.value}")
        # Implementation would update config and save to file
        return 0

def main(args: Optional[List[str]] = None) -> int:
    """Entry point for the CLI."""
    cli = PrimersCLI()
    cli.parse_args(args)
    return cli.run()

if __name__ == '__main__':
    sys.exit(main())
