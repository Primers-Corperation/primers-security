"""
Device Tracking Commands for Primers Security CLI

Provides command-line interface for device tracking functionality.
"""

import asyncio
import json
from typing import Dict, Optional, List, Any
from datetime import datetime
import click
from pathlib import Path
import subprocess
import shutil
import platform
import sys

from ..modules.device_tracker import DeviceTracker, DeviceInfo, Location, TrackingResult
from ..integrations.mock_services import MockCarrierAPI, MockLawEnforcementAPI, MockOfflineTracker
from ..config import load_config, get_config_path

# Check for Kali Linux tools availability
def check_tool_installed(tool_name: str) -> bool:
    """Check if a command-line tool is installed."""
    return shutil.which(tool_name) is not None

# Kali Linux tools integration
class KaliTools:
    """Wrapper for Kali Linux security tools."""
    
    @staticmethod
    def nmap_scan(target: str, options: str = "-sV -T4") -> str:
        """Run an Nmap scan on the target."""
        if not check_tool_installed('nmap'):
            return "Error: nmap is not installed. Please install it with 'sudo apt install nmap'"
            
        cmd = f"nmap {options} {target}"
        try:
            result = subprocess.run(
                cmd,
                shell=True,
                check=True,
                text=True,
                capture_output=True
            )
            return result.stdout
        except subprocess.CalledProcessError as e:
            return f"Nmap scan failed: {e.stderr}"
    
    @staticmethod
    def aircrack_handshake(capture_file: str, wordlist: str = "/usr/share/wordlists/rockyou.txt") -> str:
        """Crack WPA handshake using aircrack-ng."""
        if not check_tool_installed('aircrack-ng'):
            return "Error: aircrack-ng is not installed. Install with 'sudo apt install aircrack-ng'"
            
        cmd = f"aircrack-ng -w {wordlist} {capture_file}"
        try:
            result = subprocess.run(
                cmd,
                shell=True,
                check=True,
                text=True,
                capture_output=True
            )
            return result.stdout
        except subprocess.CalledProcessError as e:
            return f"Aircrack failed: {e.stderr}"
    
    @staticmethod
    def bettercap_sniff(interface: str = "wlan0") -> None:
        """Start Bettercap for network sniffing."""
        if not check_tool_installed('bettercap'):
            click.echo("Error: bettercap is not installed. Install with 'sudo apt install bettercap'")
            return
            
        cmd = f"sudo bettercap -iface {interface}"
        try:
            subprocess.run(cmd, shell=True, check=True)
        except subprocess.CalledProcessError as e:
            click.echo(f"Bettercap failed: {e}")
    
    @staticmethod
    def metasploit_exploit(exploit: str, payload: str, options: Dict[str, str]) -> str:
        """Run a Metasploit exploit."""
        if not check_tool_installed('msfconsole'):
            return "Error: Metasploit is not installed. Install with 'sudo apt install metasploit-framework'"
            
        # Create a temporary .rc file
        rc_commands = [
            f"use {exploit}",
            *[f"set {k} {v}" for k, v in options.items()],
            f"set payload {payload}",
            "exploit -j"
        ]
        
        rc_file = "/tmp/msf_commands.rc"
        with open(rc_file, 'w') as f:
            f.write("\n".join(rc_commands))
        
        try:
            result = subprocess.run(
                ["msfconsole", "-q", "-r", rc_file],
                capture_output=True,
                text=True
            )
            return result.stdout
        except Exception as e:
            return f"Metasploit failed: {str(e)}"
        finally:
            Path(rc_file).unlink(missing_ok=True)

# Device tracking commands
@click.group()
def device():
    """Device tracking commands."""
    pass

@device.command()
@click.argument('identifier')
@click.option('--type', '-t', 'identifier_type', 
              type=click.Choice(['imei', 'imsi', 'msisdn', 'mac'], case_sensitive=False),
              default='imei',
              help='Type of identifier (default: imei)')
@click.option('--full', is_flag=True, help='Get full device details')
@click.option('--output', '-o', type=click.Path(), help='Output file for results')
@click.option('--use-mock', is_flag=True, help='Use mock services for testing')
def track(identifier: str, identifier_type: str, full: bool, output: Optional[str], use_mock: bool):
    """Track a device by its identifier."""
    asyncio.run(track_device(identifier, identifier_type, full, output, use_mock))

@device.command()
@click.argument('target')
@click.option('--scan-type', '-s', 
              type=click.Choice(['quick', 'intense', 'vuln', 'all'], case_sensitive=False),
              default='quick',
              help='Type of scan to perform')
@click.option('--output', '-o', type=click.Path(), help='Output file for results')
def scan(target: str, scan_type: str, output: Optional[str]):
    """Scan a network or host using Nmap."""
    scan_types = {
        'quick': '-T4 -F',
        'intense': '-T4 -A -v',
        'vuln': '-T4 -A --script vuln',
        'all': '-T4 -A -p- -sV -sC'
    }
    
    click.echo(f"Starting {scan_type} scan on {target}...")
    result = KaliTools.nmap_scan(target, scan_types[scan_type])
    
    if output:
        with open(output, 'w') as f:
            f.write(result)
        click.echo(f"Scan results saved to {output}")
    else:
        click.echo(result)

@device.command()
@click.argument('capture_file')
@click.option('--wordlist', '-w', default='/usr/share/wordlists/rockyou.txt',
              help='Path to wordlist file')
def crack_wifi(capture_file: str, wordlist: str):
    """Crack WiFi handshake capture file."""
    if not Path(capture_file).exists():
        click.echo(f"Error: File {capture_file} not found", err=True)
        return
        
    if not Path(wordlist).exists():
        click.echo(f"Error: Wordlist {wordlist} not found", err=True)
        return
        
    click.echo(f"Attempting to crack {capture_file} with {wordlist}...")
    result = KaliTools.aircrack_handshake(capture_file, wordlist)
    click.echo(result)

@device.command()
@click.option('--interface', '-i', default='wlan0',
              help='Network interface to use')
def monitor(interface: str):
    """Monitor network traffic with Bettercap."""
    click.echo(f"Starting Bettercap on interface {interface} (Ctrl+C to stop)...")
    KaliTools.bettercap_sniff(interface)

# Helper functions
async def track_device(identifier: str, 
                      identifier_type: str = 'imei',
                      full: bool = False,
                      output: Optional[str] = None,
                      use_mock: bool = False) -> None:
    """Track a device and display results."""
    config = load_config()
    
    # Initialize tracker with mock or real services
    if use_mock:
        carrier_api = MockCarrierAPI()
        leo_api = MockLawEnforcementAPI()
        offline_tracker = MockOfflineTracker()
    else:
        # Initialize real APIs from config
        carrier_api = None  # Initialize real carrier API
        leo_api = None      # Initialize real law enforcement API
        offline_tracker = None  # Initialize real offline tracker
    
    # Track the device
    click.echo(f"Tracking {identifier_type.upper()}: {identifier}")
    
    async with DeviceTracker({
        'carrier_api': {'enabled': True},
        'law_enforcement': {'enabled': True},
        'offline_tracking': {'enabled': True}
    }) as tracker:
        # Set mock services if needed
        if use_mock:
            tracker.carrier_api = carrier_api
            tracker.leo_api = leo_api
            tracker.offline_tracker = offline_tracker
        
        result = await tracker.track_device(
            identifier=identifier,
            identifier_type=identifier_type,
            include_location=True,
            include_device_info=True,
            include_risk_assessment=True
        )
        
        # Format and display results
        output_data = format_tracking_result(result, full)
        
        if output:
            with open(output, 'w') as f:
                json.dump(output_data, f, indent=2)
            click.echo(f"Results saved to {output}")
        else:
            click.echo(json.dumps(output_data, indent=2))

def format_tracking_result(result: TrackingResult, full: bool = False) -> Dict[str, Any]:
    """Format tracking result for display or output."""
    output = {
        'success': result.success,
        'source': result.source,
        'methods_used': result.methods_used,
        'timestamp': result.timestamp.isoformat()
    }
    
    if result.device_info:
        output['device'] = {
            'type': result.device_info.type,
            'manufacturer': result.device_info.manufacturer,
            'model': result.device_info.model,
            'os': result.device_info.os,
            'os_version': result.device_info.os_version,
            'status': result.device_info.status,
            'risk_score': result.device_info.risk_score,
            'last_seen': result.device_info.last_seen.isoformat() if result.device_info.last_seen else None
        }
        
        if full:
            output['device'].update({
                'identifiers': result.device_info.identifiers,
                'metadata': result.device_info.metadata
            })
    
    if result.location:
        output['location'] = {
            'latitude': result.location.latitude,
            'longitude': result.location.longitude,
            'accuracy': result.location.accuracy,
            'altitude': result.location.altitude,
            'timestamp': result.location.timestamp.isoformat() if result.location.timestamp else None,
            'source': result.location.source,
            'is_approximate': result.location.is_approximate,
            'confidence': result.location.confidence,
            'address': result.location.address
        }
    
    return output

# Add commands to the main CLI
def register_commands(cli):
    """Register device tracking commands with the main CLI."""
    cli.add_command(device)

# Check for Kali Linux on import
if platform.system() == 'Linux':
    try:
        with open('/etc/os-release') as f:
            if 'kali' in f.read().lower():
                KALI_LINUX = True
            else:
                KALI_LINUX = False
    except:
        KALI_LINUX = False
else:
    KALI_LINUX = False

if __name__ == '__main__':
    device()
