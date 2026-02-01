"""
Offline Tracking Integration for Primers Security

Provides functionality to track devices when they're not connected to cellular networks
by leveraging WiFi, Bluetooth, and other offline finding technologies.
"""

import logging
import asyncio
import time
from typing import Dict, Optional, Any, List, Union, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import hashlib
import random
import json

from .base import BaseApiClient, ApiCredentials, ApiError

logger = logging.getLogger(__name__)

@dataclass
class OfflineDevice:
    """Represents a device that can be tracked offline."""
    identifier: str
    identifier_type: str
    last_seen: datetime
    last_location: Optional[Dict[str, Any]] = None
    network_type: str = "unknown"
    signal_strength: Optional[int] = None
    battery_level: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

class OfflineTracker:
    """
    Tracks devices using offline finding technologies like Bluetooth, WiFi, and
    other proximity-based methods.
    """
    
    def __init__(self, config: Dict[str, Any]):
        """Initialize the offline tracker."""
        self.config = config
        self.scan_interval = config.get('scan_interval', 300)  # 5 minutes
        self.max_offline_duration = config.get('max_offline_duration', 86400)  # 24 hours
        self.networks = config.get('networks', ['wifi', 'bluetooth'])
        self.known_devices: Dict[str, OfflineDevice] = {}
        self.scanning = False
        self._scan_task = None
        
        # Initialize network adapters
        self.adapters = {}
        
        if 'wifi' in self.networks:
            try:
                from .network_adapters import WifiAdapter
                self.adapters['wifi'] = WifiAdapter(config.get('wifi', {}))
            except ImportError:
                logger.warning("WiFi adapter not available. Install required packages.")
        
        if 'bluetooth' in self.networks:
            try:
                from .network_adapters import BluetoothAdapter
                self.adapters['bluetooth'] = BluetoothAdapter(config.get('bluetooth', {}))
            except ImportError:
                logger.warning("Bluetooth adapter not available. Install required packages.")
    
    async def start_scanning(self) -> None:
        """Start the background scanning process."""
        if self.scanning:
            logger.warning("Scanning is already in progress")
            return
            
        self.scanning = True
        self._scan_task = asyncio.create_task(self._scan_loop())
        logger.info("Started offline device scanning")
    
    async def stop_scanning(self) -> None:
        """Stop the background scanning process."""
        if not self.scanning:
            return
            
        self.scanning = False
        if self._scan_task:
            self._scan_task.cancel()
            try:
                await self._scan_task
            except asyncio.CancelledError:
                pass
            
        logger.info("Stopped offline device scanning")
    
    async def _scan_loop(self) -> None:
        """Background scanning loop."""
        while self.scanning:
            try:
                await self.scan_networks()
                await asyncio.sleep(self.scan_interval)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error during network scan: {e}", exc_info=True)
                await asyncio.sleep(60)  # Wait a bit before retrying
    
    async def scan_networks(self) -> Dict[str, List[Dict[str, Any]]]:
        """
        Scan all configured networks for nearby devices.
        
        Returns:
            Dictionary mapping network types to lists of discovered devices
        """
        results = {}
        
        for network_type, adapter in self.adapters.items():
            try:
                devices = await adapter.scan()
                results[network_type] = devices
                
                # Update known devices
                for device in devices:
                    await self._process_discovered_device(device, network_type)
                    
            except Exception as e:
                logger.error(f"Error scanning {network_type} network: {e}", exc_info=True)
                results[network_type] = []
        
        # Clean up old devices
        self._cleanup_old_devices()
        
        return results
    
    async def _process_discovered_device(self, device_data: Dict[str, Any], network_type: str) -> None:
        """Process a discovered device and update tracking information."""
        # Generate a unique ID for the device based on its MAC address or other identifier
        device_id = self._generate_device_id(device_data, network_type)
        
        # Get or create device record
        if device_id in self.known_devices:
            device = self.known_devices[device_id]
            device.last_seen = datetime.utcnow()
            device.network_type = network_type
            
            # Update signal strength if available
            if 'signal_strength' in device_data:
                device.signal_strength = device_data['signal_strength']
                
            # Update battery level if available
            if 'battery_level' in device_data:
                device.battery_level = device_data['battery_level']
                
            # Update location if available
            if 'location' in device_data:
                device.last_location = device_data['location']
                
            # Update metadata
            device.metadata.update(device_data.get('metadata', {}))
            
        else:
            # Create new device record
            device = OfflineDevice(
                identifier=device_id,
                identifier_type='mac',  # Most common for offline devices
                last_seen=datetime.utcnow(),
                network_type=network_type,
                signal_strength=device_data.get('signal_strength'),
                battery_level=device_data.get('battery_level'),
                last_location=device_data.get('location'),
                metadata=device_data.get('metadata', {})
            )
            self.known_devices[device_id] = device
            
            logger.info(f"Discovered new device: {device_id} on {network_type} network")
    
    def _generate_device_id(self, device_data: Dict[str, Any], network_type: str) -> str:
        """Generate a unique ID for a device based on its network type and identifiers."""
        # Prefer MAC address if available
        if 'mac_address' in device_data:
            return device_data['mac_address'].lower()
            
        # For BLE devices
        if network_type == 'bluetooth' and 'address' in device_data:
            return f"bt:{device_data['address'].lower()}"
            
        # For WiFi devices
        if network_type == 'wifi' and 'bssid' in device_data:
            return f"wifi:{device_data['bssid'].lower()}"
            
        # Fallback: generate a hash of available identifiers
        id_str = f"{network_type}:{json.dumps(device_data, sort_keys=True)}"
        return hashlib.sha256(id_str.encode()).hexdigest()[:12]
    
    def _cleanup_old_devices(self) -> None:
        """Remove devices that haven't been seen in a while."""
        cutoff = datetime.utcnow() - timedelta(seconds=self.max_offline_duration)
        to_remove = [
            device_id for device_id, device in self.known_devices.items()
            if device.last_seen < cutoff
        ]
        
        for device_id in to_remove:
            logger.info(f"Removing stale device: {device_id}")
            del self.known_devices[device_id]
    
    async def find_device(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """
        Try to find a device using offline tracking methods.
        
        Args:
            identifier: The device identifier (IMEI, MAC, etc.)
            identifier_type: Type of identifier ('imei', 'mac', etc.)
            
        Returns:
            Dictionary with device information if found, None otherwise
        """
        # First check if we've seen this device recently
        for device in self.known_devices.values():
            if (device.identifier == identifier and 
                (identifier_type == 'mac' or device.identifier_type == identifier_type)):
                
                # If the device was seen recently, return its info
                time_since_seen = (datetime.utcnow() - device.last_seen).total_seconds()
                if time_since_seen <= self.max_offline_duration:
                    return self._format_device_info(device)
        
        # If not found in known devices, perform a new scan
        await self.scan_networks()
        
        # Check again after scanning
        for device in self.known_devices.values():
            if (device.identifier == identifier and 
                (identifier_type == 'mac' or device.identifier_type == identifier_type)):
                return self._format_device_info(device)
        
        return None
    
    def _format_device_info(self, device: OfflineDevice) -> Dict[str, Any]:
        """Format device information for the API response."""
        return {
            'identifier': device.identifier,
            'identifier_type': device.identifier_type,
            'last_seen': device.last_seen.isoformat(),
            'network_type': device.network_type,
            'signal_strength': device.signal_strength,
            'battery_level': device.battery_level,
            'location': device.last_location,
            'status': 'online' if (datetime.utcnow() - device.last_seen).total_seconds() < 300 else 'offline',
            'metadata': device.metadata
        }
    
    async def get_nearby_devices(self, max_distance: Optional[float] = None) -> List[Dict[str, Any]]:
        """
        Get a list of all nearby devices.
        
        Args:
            max_distance: Maximum distance in meters (if location data is available)
            
        Returns:
            List of nearby devices with their information
        """
        # First update the device list with a new scan
        await self.scan_networks()
        
        # Filter and format results
        results = []
        for device in self.known_devices.values():
            device_info = self._format_device_info(device)
            
            # Apply distance filter if requested and location data is available
            if max_distance is not None and 'location' in device_info:
                # This is a simplified example - you'd need to implement actual distance calculation
                # based on your location data structure
                if 'distance' in device_info['location']:
                    if device_info['location']['distance'] > max_distance:
                        continue
            
            results.append(device_info)
        
        return results
    
    async def track_device_history(self, identifier: str, 
                                 identifier_type: str = 'mac',
                                 hours: int = 24) -> List[Dict[str, Any]]:
        """
        Get historical tracking data for a device.
        
        Args:
            identifier: The device identifier
            identifier_type: Type of identifier ('mac', 'imei', etc.)
            hours: Number of hours of history to retrieve
            
        Returns:
            List of tracking points with timestamps and locations
        """
        # In a real implementation, this would query a database of historical data
        # For now, we'll just return the current location if the device is known
        
        # Normalize the identifier
        if identifier_type == 'mac':
            identifier = identifier.lower()
        
        # Find the device
        device = None
        for dev in self.known_devices.values():
            if dev.identifier == identifier and dev.identifier_type == identifier_type:
                device = dev
                break
        
        if not device:
            return []
        
        # Return the current location if available
        if device.last_location:
            return [{
                'timestamp': device.last_seen.isoformat(),
                'location': device.last_location,
                'network_type': device.network_type,
                'signal_strength': device.signal_strength
            }]
        
        return []


# Example network adapters (would be in separate files in a real implementation)

class NetworkAdapter:
    """Base class for network adapters."""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.enabled = config.get('enabled', True)
    
    async def scan(self) -> List[Dict[str, Any]]:
        """Scan for devices on this network."""
        raise NotImplementedError()


class WifiAdapter(NetworkAdapter):
    """WiFi network adapter for scanning nearby access points and devices."""
    
    async def scan(self) -> List[Dict[str, Any]]:
        """Scan for WiFi devices."""
        if not self.enabled:
            return []
            
        try:
            # In a real implementation, this would use platform-specific tools
            # like 'iwlist' on Linux or native APIs on other platforms
            return []
        except Exception as e:
            logger.error(f"WiFi scan failed: {e}")
            return []


class BluetoothAdapter(NetworkAdapter):
    """Bluetooth adapter for scanning nearby devices."""
    
    async def scan(self) -> List[Dict[str, Any]]:
        """Scan for Bluetooth devices."""
        if not self.enabled:
            return []
            
        try:
            # In a real implementation, this would use a Bluetooth library
            # like PyBluez or a platform-specific solution
            return []
        except Exception as e:
            logger.error(f"Bluetooth scan failed: {e}")
            return []
