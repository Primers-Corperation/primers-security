"""
Device Tracking Commands for Primers Security CLI.
"""

import click
import asyncio
import json
import logging
from typing import Dict, List, Optional, Any
from pathlib import Path
from datetime import datetime

import sys
import click
import asyncio
import json
import logging
import platform
from typing import Dict, List, Optional, Any
from pathlib import Path
from datetime import datetime

# Import device tracking components
try:
    from ..modules.device.tracker import DeviceTracker, DeviceInfo, Location, TrackingResult
    from ..integrations.device import CarrierAPI, LawEnforcementAPI, OfflineTracker
except ImportError as e:
    logger.error(f"Failed to import device tracking components: {e}")
    sys.exit(1)

from ..config import load_config

logger = logging.getLogger(__name__)

@click.group(name='device', help='Device tracking and management commands')
def device_group():
    """Device tracking command group."""
    pass

@device_group.command('track', help='Track a device by its identifier')
@click.argument('identifier')
@click.option('--type', '-t', 'identifier_type', 
             type=click.Choice(['imei', 'imsi', 'mac', 'ip', 'hostname'], case_sensitive=False),
             default='imei',
             help='Type of identifier (default: imei)')
@click.option('--output', '-o', type=click.Path(), help='Output file for results')
@click.option('--format', '-f', 'output_format', 
             type=click.Choice(['json', 'text'], case_sensitive=False),
             default='text',
             help='Output format (default: text)')
@click.option('--verbose', '-v', is_flag=True, help='Enable verbose output')
@click.option('--no-location', is_flag=True, help='Disable location tracking')
@click.option('--no-device-info', is_flag=True, help='Disable device information')
@click.option('--no-risk', is_flag=True, help='Disable risk assessment')
@click.pass_context
def track_device(ctx, identifier: str, identifier_type: str, output: Optional[str], 
                output_format: str, verbose: bool, no_location: bool, 
                no_device_info: bool, no_risk: bool):
    """Track a device by its identifier (IMEI, IMSI, MAC, IP, or hostname)."""
    # Configure logging
    log_level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=log_level, format='%(message)s')
    
    # Initialize tracker with config from context
    config = ctx.obj.get('config', {})
    
    async def run_tracking():
        async with DeviceTracker(config.get('device_tracking', {})) as tracker:
            result = await tracker.track_device(
                identifier=identifier,
                identifier_type=identifier_type,
                include_location=not no_location,
                include_device_info=not no_device_info,
                include_risk_assessment=not no_risk
            )
            
            # Format and return results
            if output_format == 'json':
                return json.dumps(result, default=str, indent=2)
            return format_tracking_result(result)
    
    try:
        # Run the async function
        result = asyncio.run(run_tracking())
        
        # Output results
        if output:
            with open(output, 'w') as f:
                f.write(result)
            click.echo(f"Results saved to {output}")
        else:
            click.echo(result)
            
    except Exception as e:
        logger.error(f"Error tracking device: {str(e)}", exc_info=verbose)
        click.echo(f"Error: {str(e)}", err=True)
        raise click.Abort()

@device_group.command('scan', help='Scan the local network for devices')
@click.option('--interface', '-i', help='Network interface to use')
@click.option('--output', '-o', type=click.Path(), help='Output file for results')
@click.option('--format', '-f', 'output_format', 
             type=click.Choice(['json', 'text'], case_sensitive=False),
             default='text',
             help='Output format (default: text)')
@click.option('--verbose', '-v', is_flag=True, help='Enable verbose output')
@click.pass_context
def scan_network(ctx, interface: Optional[str], output: Optional[str],
               output_format: str, verbose: bool):
    """Scan the local network for devices."""
    # Configure logging
    log_level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=log_level, format='%(message)s')
    
    # Initialize tracker with config from context
    config = ctx.obj.get('config', {})
    if interface:
        config['offline_tracking']['interface'] = interface
    
    async def run_scan():
        async with OfflineTracker(config.get('offline_tracking', {})) as tracker:
            devices = await tracker.scan_network()
            
            if output_format == 'json':
                return json.dumps({
                    'success': True,
                    'devices': [{
                        'mac_address': d.mac_address,
                        'ip_address': d.ip_address,
                        'hostname': d.hostname,
                        'vendor': d.vendor,
                        'first_seen': d.first_seen.isoformat(),
                        'last_seen': d.last_seen.isoformat(),
                        'is_online': d.is_online,
                        'ports': d.ports,
                        'connection_type': d.connection_type,
                        'signal_strength': d.signal_strength
                    } for d in devices]
                }, indent=2)
            
            # Format as text
            if not devices:
                return "No devices found on the network."
            
            output = [click.style("=== Network Devices ===", bold=True)]
            output.append(f"Found {len(devices)} device(s)")
            output.append("-" * 80)
            
            for i, device in enumerate(devices, 1):
                status = click.style("ONLINE", fg="green") if device.is_online else "offline"
                output.append(f"{i}. {device.ip_address or 'N/A':<15} {device.mac_address}  {device.hostname or 'Unknown'}")
                output.append(f"   Status: {status}")
                
                if device.vendor:
                    output.append(f"   Vendor: {device.vendor}")
                
                if device.ports:
                    ports = ", ".join(f"{port}/{svc}" for port, svc in device.ports.items())
                    output.append(f"   Open ports: {ports}")
                
                output.append("")
            
            return "\n".join(output)
    
    try:
        # Run the async function
        result = asyncio.run(run_scan())
        
        # Output results
        if output:
            with open(output, 'w') as f:
                f.write(result if isinstance(result, str) else json.dumps(result, indent=2))
            click.echo(f"Scan results saved to {output}")
        else:
            click.echo(result)
            
    except Exception as e:
        logger.error(f"Error scanning network: {str(e)}", exc_info=verbose)
        click.echo(f"Error: {str(e)}", err=True)
        raise click.Abort()

def format_tracking_result(result: Dict[str, Any]) -> str:
    """Format tracking results for display."""
    output = []
    
    # Basic info
    output.append(click.style("=== Device Tracking Results ===", bold=True))
    output.append(f"Identifier: {result.get('identifier', 'N/A')} ({result.get('identifier_type', 'unknown')})")
    output.append(f"Status: {click.style('Success' if result.get('success') else 'Failed', fg='green' if result.get('success') else 'red')}")
    
    if not result.get('success'):
        output.append(f"Error: {result.get('error', 'Unknown error')}")
        return "\n".join(output)
    
    # Device info
    device_info = result.get('device_info', {})
    if device_info:
        output.append("\n" + click.style("=== Device Information ===", bold=True))
        output.append(f"Type: {device_info.get('type', 'N/A')}")
        output.append(f"Manufacturer: {device_info.get('manufacturer', 'N/A')}")
        output.append(f"Model: {device_info.get('model', 'N/A')}")
        output.append(f"OS: {device_info.get('os', 'N/A')} {device_info.get('os_version', '')}".strip())
        output.append(f"Status: {device_info.get('status', 'N/A')}")
        
        # Show open ports if available
        if device_info.get('open_ports'):
            ports = ", ".join(f"{port}/{svc}" for port, svc in device_info.get('open_ports', {}).items())
            output.append(f"Open Ports: {ports}")
    
    # Location info
    location = result.get('location', {})
    if location:
        output.append("\n" + click.style("=== Location Information ===", bold=True))
        output.append(f"Coordinates: {location.get('latitude', 'N/A')}, {location.get('longitude', 'N/A')}")
        output.append(f"Accuracy: {location.get('accuracy', 'N/A')}m")
        output.append(f"Source: {location.get('source', 'N/A')}")
        output.append(f"Timestamp: {location.get('timestamp', 'N/A')}")
        
        if 'address' in location:
            output.append(f"Address: {location['address']}")
    
    # Carrier info
    carrier_info = result.get('carrier_info', {})
    if carrier_info:
        output.append("\n" + click.style("=== Carrier Information ===", bold=True))
        output.append(f"Carrier: {carrier_info.get('name', 'N/A')}")
        output.append(f"Country: {carrier_info.get('country', 'N/A')}")
        output.append(f"Network Type: {carrier_info.get('network_type', 'N/A')}")
        output.append(f"Connection Status: {carrier_info.get('status', 'N/A')}")
    
    # Threat indicators
    threats = result.get('threat_indicators', [])
    if threats:
        output.append("\n" + click.style("=== Threat Indicators ===", bold=True, fg='red'))
        for threat in threats:
            severity = threat.get('severity', 'medium').lower()
            color = {
                'high': 'red',
                'medium': 'yellow',
                'low': 'blue'
            }.get(severity, 'white')
            
            output.append(f"- {click.style(threat.get('type', 'Unknown'), fg=color)}: {threat.get('description', 'No details')} "
                         f"({click.style(f'Severity: {severity}', fg=color)})")
    
    # Risk assessment
    risk_score = result.get('risk_score', 0)
    if risk_score > 70:
        risk_color = 'red'
        risk_level = 'HIGH'
    elif risk_score > 30:
        risk_color = 'yellow'
        risk_level = 'MEDIUM'
    else:
        risk_color = 'green'
        risk_level = 'LOW'
    
    output.append("\n" + click.style("=== Risk Assessment ===", bold=True))
    output.append(f"Risk Score: {click.style(f'{risk_score}/100', fg=risk_color)}")
    output.append(f"Risk Level: {click.style(risk_level, fg=risk_color, bold=True)}")
    
    # Metadata
    metadata = result.get('metadata', {})
    if metadata:
        output.append("\n" + click.style("=== Additional Information ===", bold=True))
        for key, value in metadata.items():
            if isinstance(value, dict):
                value = json.dumps(value, indent=2)
            output.append(f"{key}: {value}")
    
    # Sources
    sources = result.get('sources', [])
    if sources:
        output.append(f"\nData sources: {', '.join(sources)}")
    
    return "\n".join(output)
