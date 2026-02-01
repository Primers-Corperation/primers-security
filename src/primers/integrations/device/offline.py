"""
Offline Device Tracking

This module provides device tracking capabilities using local network scanning
and other offline methods when internet connectivity is limited.
"""

import logging
import asyncio
import platform
import subprocess
import re
import socket
import netifaces
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

@dataclass
class NetworkDevice:
    """Represents a device discovered on the network."""
    mac_address: str
    ip_address: Optional[str] = None
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    first_seen: datetime = field(default_factory=datetime.utcnow)
    last_seen: datetime = field(default_factory=datetime.utcnow)
    ports: Dict[int, str] = field(default_factory=dict)  # port: service
    os: Optional[str] = None
    connection_type: Optional[str] = None  # wired, wifi, bluetooth
    signal_strength: Optional[int] = None  # dBm for wireless
    is_online: bool = True

class OfflineTracker:
    """Tracks devices on the local network using various offline methods."""
    
    def __init__(self, config: Dict[str, Any]):
        """Initialize the offline tracker."""
        self.config = config
        self.known_devices: Dict[str, NetworkDevice] = {}
        self.vendor_oui_db = self._load_oui_database()
        self.scan_interval = self.config.get('scan_interval', 300)  # seconds
        self.max_offline_duration = self.config.get('max_offline_duration', 86400)  # 24 hours
        self.interface = self.config.get('interface', self._get_default_interface())
        self.scan_running = False
    
    async def __aenter__(self):
        """Async context manager entry."""
        await self.start()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.stop()
    
    def _get_default_interface(self) -> Optional[str]:
        """Get the default network interface."""
        try:
            # Get the default gateway interface
            gateways = netifaces.gateways()
            default_gateway = gateways['default'][netifaces.AF_INET][1]
            return default_gateway
        except (KeyError, IndexError, OSError):
            # Fallback to first non-loopback interface
            for interface in netifaces.interfaces():
                if interface != 'lo' and netifaces.AF_INET in netifaces.ifaddresses(interface):
                    return interface
        return None
    
    def _load_oui_database(self) -> Dict[str, str]:
        """Load the OUI (Organizationally Unique Identifier) database."""
        # This is a simplified version - in production, you'd want to load a full OUI database
        # or use a package like `manuf` or `netaddr`
        return {
            '00:00:0c': 'Cisco',
            '00:16:3e': 'Xen',
            '00:1a:11': 'Google',
            '00:1e:65': 'Samsung',
            '00:23:12': 'Apple',
            '00:26:b0': 'Apple',
            '00:50:f2': 'Microsoft',
            '00:90:0f': 'Samsung',
            '00:a0:40': 'Dell',
            '00:e0:4c': 'Realtek',
            '08:00:27': 'VirtualBox',
            '0c:4d:e9': 'Apple',
            '10:9a:dd': 'Apple',
            '18:65:90': 'Apple',
            '1c:1b:0d': 'LG',
            '20:3c:ae': 'Google',
            '24:a4:3c': 'Apple',
            '28:cf:e9': 'Apple',
            '2c:54:91': 'Apple',
            '30:10:e4': 'Apple',
            '34:15:9e': 'Apple',
            '3c:07:54': 'Apple',
            '3c:15:c2': 'Apple',
            '3c:d9:2c': 'HP',
            '40:30:04': 'Apple',
            '44:2a:60': 'Apple',
            '48:60:bc': 'Apple',
            '4c:8d:79': 'Apple',
            '50:32:37': 'Ubiquiti',
            '54:26:96': 'Apple',
            '54:72:4f': 'Samsung',
            '5c:f9:dd': 'Apple',
            '60:03:08': 'Apple',
            '64:b9:e8': 'Apple',
            '68:5b:35': 'Apple',
            '6c:70:9f': 'Apple',
            '70:56:81': 'Apple',
            '78:31:c1': 'Apple',
            '78:7b:8a': 'Apple',
            '7c:6d:62': 'Apple',
            '84:38:35': 'Apple',
            '88:53:95': 'Apple',
            '8c:85:90': 'Apple',
            '90:84:0d': 'Apple',
            '98:01:a7': 'Apple',
            'a4:67:06': 'Apple',
            'a4:5e:60': 'Apple',
            'a4:b1:97': 'Apple',
            'a4:d1:d2': 'Apple',
            'ac:bc:32': 'Apple',
            'b0:34:95': 'Apple',
            'b8:09:8a': 'Apple',
            'b8:c7:5d': 'Apple',
            'c8:2a:14': 'Apple',
            'cc:20:e8': 'Apple',
            'd0:23:db': 'Apple',
            'd8:30:62': 'Apple',
            'dc:2b:2a': 'Apple',
            'dc:86:d8': 'Apple',
            'e0:ac:cb': 'Apple',
            'e4:25:e7': 'Apple',
            'e8:80:2e': 'Apple',
            'ec:35:86': 'Apple',
            'f0:18:98': 'Apple',
            'f0:79:60': 'Apple',
            'f0:cb:a1': 'Apple',
            'f4:0f:24': 'Apple',
            'f4:37:b7': 'Apple',
            'f4:f1:5a': 'Apple',
            'f8:1e:df': 'Apple',
            'fc:25:3f': 'Apple',
            'fc:d8:48': 'Apple'
        }
    
    def _get_vendor_from_mac(self, mac: str) -> Optional[str]:
        """Get vendor name from MAC address using OUI database."""
        if not mac:
            return None
            
        # Normalize MAC address
        mac = mac.lower().replace('-', ':')
        oui = ':'.join(mac.split(':')[:3])
        
        return self.vendor_oui_db.get(oui)
    
    async def _run_command(self, cmd: List[str]) -> Tuple[str, str, int]:
        """Run a shell command asynchronously."""
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        
        stdout, stderr = await process.communicate()
        return stdout.decode().strip(), stderr.decode().strip(), process.returncode
    
    async def _scan_network_linux(self) -> List[NetworkDevice]:
        """Scan the local network (Linux implementation)."""
        devices = []
        
        # Use arp-scan if available
        try:
            cmd = ['arp-scan', '--localnet', '--interface', self.interface, '--ignoredups']
            stdout, stderr, returncode = await self._run_command(cmd)
            
            if returncode == 0:
                # Parse arp-scan output
                for line in stdout.split('\n'):
                    # Example: 192.168.1.1    00:11:22:33:44:55   Vendor Name
                    match = re.match(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]+)\s+(.*?)\s*$', line)
                    if match:
                        ip, mac, vendor = match.groups()
                        if mac != 'ff:ff:ff:ff:ff:ff':  # Skip broadcast
                            device = NetworkDevice(
                                mac_address=mac,
                                ip_address=ip,
                                vendor=vendor if vendor and vendor != '(Unknown)' else self._get_vendor_from_mac(mac),
                                last_seen=datetime.utcnow()
                            )
                            devices.append(device)
                return devices
        except FileNotFoundError:
            logger.debug("arp-scan not found, falling back to arp command")
        
        # Fallback to arp command
        try:
            cmd = ['arp', '-a', '-n']
            stdout, stderr, returncode = await self._run_command(cmd)
            
            if returncode == 0:
                # Parse arp output
                for line in stdout.split('\n'):
                    # Example: ? (192.168.1.1) at 00:11:22:33:44:55 [ether] on eth0
                    match = re.match(r'.*\((\d+\.\d+\.\d+\.\d+)\).*at\s+([0-9a-fA-F:]+)\s+.*', line)
                    if match:
                        ip, mac = match.groups()
                        device = NetworkDevice(
                            mac_address=mac,
                            ip_address=ip,
                            vendor=self._get_vendor_from_mac(mac),
                            last_seen=datetime.utcnow()
                        )
                        devices.append(device)
        except Exception as e:
            logger.error(f"Error running arp command: {str(e)}")
        
        return devices
    
    async def _scan_network_macos(self) -> List[NetworkDevice]:
        """Scan the local network (macOS implementation)."""
        devices = []
        
        try:
            # Use arp -a on macOS
            cmd = ['arp', '-a']
            stdout, stderr, returncode = await self._run_command(cmd)
            
            if returncode == 0:
                # Parse arp output
                for line in stdout.split('\n'):
                    # Example: ? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]
                    match = re.match(r'.*\((\d+\.\d+\.\d+\.\d+)\).*at\s+([0-9a-fA-F:]+)\s+on\s+\w+', line)
                    if match:
                        ip, mac = match.groups()
                        # Convert MAC to standard format
                        mac = ':'.join(f'{int(x, 16):02x}' for x in mac.split(':'))
                        
                        device = NetworkDevice(
                            mac_address=mac,
                            ip_address=ip,
                            vendor=self._get_vendor_from_mac(mac),
                            last_seen=datetime.utcnow()
                        )
                        devices.append(device)
        except Exception as e:
            logger.error(f"Error scanning network on macOS: {str(e)}")
        
        return devices
    
    async def _scan_network_windows(self) -> List[NetworkDevice]:
        """Scan the local network (Windows implementation)."""
        devices = []
        
        try:
            # Use arp -a on Windows
            cmd = ['arp', '-a']
            stdout, stderr, returncode = await self._run_command(cmd)
            
            if returncode == 0:
                # Parse arp output
                for line in stdout.split('\n'):
                    # Example: 192.168.1.1           00-11-22-33-44-55     dynamic
                    match = re.match(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]+).*$', line)
                    if match:
                        ip, mac = match.groups()
                        # Convert MAC to standard format
                        mac = mac.replace('-', ':')
                        
                        device = NetworkDevice(
                            mac_address=mac,
                            ip_address=ip,
                            vendor=self._get_vendor_from_mac(mac),
                            last_seen=datetime.utcnow()
                        )
                        devices.append(device)
        except Exception as e:
            logger.error(f"Error scanning network on Windows: {str(e)}")
        
        return devices
    
    async def _port_scan(self, ip: str) -> Dict[int, str]:
        """Perform a simple port scan on a device."""
        if not self.config.get('port_scanning', {}).get('enabled', False):
            return {}
        
        common_ports = self.config.get('port_scanning', {}).get('common_ports', [
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080
        ])
        
        open_ports = {}
        
        async def check_port(port: int) -> Optional[Tuple[int, str]]:
            """Check if a port is open and try to determine the service."""
            try:
                # Use a short timeout
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=1.0
                )
                writer.close()
                await writer.wait_closed()
                
                # Try to determine service
                service = self._get_service_for_port(port)
                return port, service
                
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                return None
            except Exception as e:
                logger.debug(f"Error checking port {port}: {str(e)}")
                return None
        
        # Check ports in parallel
        tasks = [check_port(port) for port in common_ports]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Process results
        for result in results:
            if isinstance(result, tuple):
                port, service = result
                open_ports[port] = service
        
        return open_ports
    
    def _get_service_for_port(self, port: int) -> str:
        """Get service name for a port number."""
        service_map = {
            21: 'ftp',
            22: 'ssh',
            23: 'telnet',
            25: 'smtp',
            53: 'dns',
            80: 'http',
            110: 'pop3',
            135: 'msrpc',
            139: 'netbios-ssn',
            143: 'imap',
            443: 'https',
            445: 'microsoft-ds',
            993: 'imaps',
            995: 'pop3s',
            1723: 'pptp',
            3306: 'mysql',
            3389: 'ms-wbt-server',
            5900: 'vnc',
            8080: 'http-proxy'
        }
        return service_map.get(port, f'unknown-{port}')
    
    async def scan_network(self) -> List[NetworkDevice]:
        """
        Scan the local network for devices.
        
        Returns:
            List of discovered NetworkDevice objects
        """
        system = platform.system().lower()
        
        if system == 'linux':
            devices = await self._scan_network_linux()
        elif system == 'darwin':  # macOS
            devices = await self._scan_network_macos()
        elif system == 'windows':
            devices = await self._scan_network_windows()
        else:
            logger.warning(f"Unsupported platform: {system}")
            return []
        
        # Update known devices
        current_time = datetime.utcnow()
        
        for device in devices:
            # Check if we've seen this device before
            if device.mac_address in self.known_devices:
                # Update last seen time
                self.known_devices[device.mac_address].last_seen = current_time
                self.known_devices[device.mac_address].is_online = True
                
                # Update any new information
                if device.ip_address and (
                    not self.known_devices[device.mac_address].ip_address or
                    self.known_devices[device.mac_address].ip_address != device.ip_address
                ):
                    self.known_devices[device.mac_address].ip_address = device.ip_address
                
                if device.vendor and not self.known_devices[device.mac_address].vendor:
                    self.known_devices[device.mac_address].vendor = device.vendor
            else:
                # New device
                device.first_seen = current_time
                self.known_devices[device.mac_address] = device
                
                # Perform port scan on new devices if enabled
                if device.ip_address and self.config.get('port_scanning', {}).get('enabled', False):
                    open_ports = await self._port_scan(device.ip_address)
                    device.ports = open_ports
        
        # Mark offline devices
        offline_threshold = current_time - timedelta(seconds=self.max_offline_duration)
        for mac, device in list(self.known_devices.items()):
            if device.last_seen < offline_threshold:
                # Remove old offline devices
                del self.known_devices[mac]
            elif device.last_seen < current_time - timedelta(minutes=5):
                # Mark as offline if not seen in the last 5 minutes
                device.is_online = False
        
        return list(self.known_devices.values())
    
    async def locate_device(self, identifier: str, identifier_type: str) -> Dict[str, Any]:
        """
        Try to locate a specific device on the local network.
        
        Args:
            identifier: The device identifier (MAC, IP, or hostname)
            identifier_type: Type of identifier ('mac', 'ip', 'hostname')
            
        Returns:
            Dict with location information if found
        """
        # First, check if we already know about this device
        device = None
        
        if identifier_type == 'mac':
            # Normalize MAC address
            mac = identifier.lower().replace('-', ':').replace('.', ':')
            device = self.known_devices.get(mac)
        elif identifier_type == 'ip':
            for dev in self.known_devices.values():
                if dev.ip_address == identifier:
                    device = dev
                    break
        elif identifier_type == 'hostname':
            for dev in self.known_devices.values():
                if dev.hostname and dev.hostname.lower() == identifier.lower():
                    device = dev
                    break
        
        if not device:
            # Device not in cache, perform a new scan
            await self.scan_network()
            
            # Try to find the device again
            if identifier_type == 'mac':
                device = self.known_devices.get(identifier.lower())
            elif identifier_type == 'ip':
                for dev in self.known_devices.values():
                    if dev.ip_address == identifier:
                        device = dev
                        break
            elif identifier_type == 'hostname':
                for dev in self.known_devices.values():
                    if dev.hostname and dev.hostname.lower() == identifier.lower():
                        device = dev
                        break
        
        if not device:
            return {
                'success': False,
                'error': 'Device not found on local network',
                'sources': ['offline_tracking']
            }
        
        # If we have an IP, try to get geolocation info
        location = None
        if device.ip_address:
            try:
                # This is a simple implementation - in production, you might use a geolocation API
                # or a local database like MaxMind GeoIP
                hostname = None
                try:
                    hostname = socket.gethostbyaddr(device.ip_address)[0]
                except (socket.herror, socket.gaierror):
                    pass
                
                location = {
                    'ip_address': device.ip_address,
                    'hostname': hostname,
                    'source': 'local_network',
                    'is_approximate': True,
                    'confidence': 0.7,
                    'last_seen': device.last_seen.isoformat()
                }
            except Exception as e:
                logger.debug(f"Error getting geolocation: {str(e)}")
        
        # Prepare device info
        device_info = {
            'mac_address': device.mac_address,
            'ip_address': device.ip_address,
            'hostname': device.hostname,
            'vendor': device.vendor,
            'first_seen': device.first_seen.isoformat(),
            'last_seen': device.last_seen.isoformat(),
            'is_online': device.is_online,
            'connection_type': device.connection_type,
            'signal_strength': device.signal_strength,
            'open_ports': device.ports
        }
        
        return {
            'success': True,
            'device_info': device_info,
            'location': location,
            'sources': ['offline_tracking']
        }
    
    async def start(self) -> None:
        """Start the background scanning service."""
        if self.scan_running:
            return
        
        self.scan_running = True
        
        async def scan_loop():
            while self.scan_running:
                try:
                    await self.scan_network()
                except Exception as e:
                    logger.error(f"Error during network scan: {str(e)}")
                
                # Wait for the next scan interval
                try:
                    await asyncio.sleep(self.scan_interval)
                except asyncio.CancelledError:
                    break
        
        # Start the background task
        self.scan_task = asyncio.create_task(scan_loop())
    
    async def stop(self) -> None:
        """Stop the background scanning service."""
        if not self.scan_running:
            return
        
        self.scan_running = False
        
        # Cancel the background task
        if hasattr(self, 'scan_task') and not self.scan_task.done():
            self.scan_task.cancel()
            try:
                await self.scan_task
            except asyncio.CancelledError:
                pass
    
    def get_known_devices(self) -> List[Dict[str, Any]]:
        """Get a list of all known devices."""
        return [
            {
                'mac_address': device.mac_address,
                'ip_address': device.ip_address,
                'hostname': device.hostname,
                'vendor': device.vendor,
                'first_seen': device.first_seen.isoformat(),
                'last_seen': device.last_seen.isoformat(),
                'is_online': device.is_online,
                'connection_type': device.connection_type,
                'signal_strength': device.signal_strength,
                'open_ports': device.ports
            }
            for device in self.known_devices.values()
        ]
