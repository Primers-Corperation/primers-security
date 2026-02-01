"""
Mock Services for Primers Security

Provides mock implementations of external services for testing and development.
"""

import logging
import random
import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Union
import hashlib

logger = logging.getLogger(__name__)

class MockCarrierAPI:
    """Mock carrier API for testing."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.devices = {}
        self._init_mock_data()
    
    def _init_mock_data(self) -> None:
        """Initialize mock device data."""
        manufacturers = ['Apple', 'Samsung', 'Google']
        models = {
            'Apple': ['iPhone 13', 'iPhone 12', 'iPhone SE'],
            'Samsung': ['Galaxy S21', 'Galaxy S20', 'Galaxy A52'],
            'Google': ['Pixel 6', 'Pixel 5', 'Pixel 4a']
        }
        
        for _ in range(10):
            manufacturer = random.choice(manufacturers)
            model = random.choice(models[manufacturer])
            imei = self._generate_imei()
            
            self.devices[imei] = {
                'imei': imei,
                'imsi': self._generate_imsi(),
                'msisdn': self._generate_msisdn(),
                'manufacturer': manufacturer,
                'model': model,
                'status': random.choice(['active', 'inactive']),
                'last_seen': self._random_recent_timestamp(),
                'location': self._random_location()
            }
    
    async def get_device_status(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """Get mock device status."""
        await asyncio.sleep(random.uniform(0.1, 0.5))
        device = self._find_device(identifier, identifier_type)
        if not device:
            return None
            
        return {
            'status': device['status'],
            'last_activity': device['last_seen'],
            'network_type': random.choice(['LTE', '5G', '4G']),
            'is_roaming': random.random() > 0.8,
            'has_location': 'location' in device
        }
    
    async def get_device_details(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """Get mock device details."""
        await asyncio.sleep(random.uniform(0.1, 0.5))
        device = self._find_device(identifier, identifier_type)
        if not device:
            return None
            
        return {
            'imei': device['imei'],
            'imsi': device['imsi'],
            'msisdn': device['msisdn'],
            'manufacturer': device['manufacturer'],
            'model': device['model'],
            'os': 'iOS' if device['manufacturer'] == 'Apple' else 'Android',
            'os_version': '15.0' if device['manufacturer'] == 'Apple' else '11.0',
            'status': device['status']
        }
    
    async def get_device_location(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """Get mock device location."""
        await asyncio.sleep(random.uniform(0.2, 1.0))
        device = self._find_device(identifier, identifier_type)
        if not device or 'location' not in device:
            return None
            
        return {
            'latitude': device['location']['latitude'],
            'longitude': device['location']['longitude'],
            'accuracy': random.uniform(10, 500),
            'timestamp': device['last_seen'],
            'is_approximate': random.random() > 0.7
        }
    
    def _find_device(self, identifier: str, identifier_type: str) -> Optional[Dict[str, Any]]:
        """Find a device by identifier."""
        if identifier_type == 'imei':
            return self.devices.get(identifier)
            
        for device in self.devices.values():
            if identifier_type == 'imsi' and device.get('imsi') == identifier:
                return device
            if identifier_type == 'msisdn' and device.get('msisdn') == identifier:
                return device
        return None
    
    def _generate_imei(self) -> str:
        """Generate a random IMEI."""
        imei = ''.join([str(random.randint(0, 9)) for _ in range(14)])
        total = 0
        for i in range(14):
            digit = int(imei[i])
            if i % 2 == 0:
                digit *= 2
                if digit > 9:
                    digit = (digit // 10) + (digit % 10)
            total += digit
        check_digit = (10 - (total % 10)) % 10
        return f"{imei}{check_digit}"
    
    def _generate_imsi(self) -> str:
        """Generate a random IMSI."""
        return f"00101{random.randint(100000000, 999999999)}"
    
    def _generate_msisdn(self) -> str:
        """Generate a random phone number."""
        return f"1{random.randint(200, 999)}{random.randint(200, 999)}{random.randint(1000, 9999)}"
    
    def _random_location(self) -> Dict[str, float]:
        """Generate a random location."""
        return {
            'latitude': 37.7749 + random.uniform(-0.1, 0.1),
            'longitude': -122.4194 + random.uniform(-0.1, 0.1)
        }
    
    def _random_recent_timestamp(self, max_hours: int = 48) -> str:
        """Generate a recent timestamp."""
        delta = timedelta(hours=random.uniform(0, max_hours))
        return (datetime.utcnow() - delta).isoformat()


class MockLawEnforcementAPI:
    """Mock law enforcement API for testing."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.stolen_devices = {}
        self._init_mock_data()
    
    def _init_mock_data(self) -> None:
        """Initialize mock stolen device data."""
        for _ in range(5):
            imei = MockCarrierAPI()._generate_imei()
            self.stolen_devices[imei] = {
                'imei': imei,
                'status': 'stolen',
                'report_date': self._random_past_timestamp(180),
                'reporting_agency': 'MOCK-LEA',
                'last_seen': self._random_recent_timestamp(24),
                'risk_score': random.randint(50, 100)
            }
    
    async def check_device(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """Check if a device is reported stolen."""
        await asyncio.sleep(random.uniform(0.5, 1.5))
        
        if identifier_type != 'imei':
            return None
            
        return self.stolen_devices.get(identifier)
    
    async def track_device(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """Track a stolen device."""
        await asyncio.sleep(random.uniform(0.5, 2.0))
        
        if identifier_type != 'imei' or identifier not in self.stolen_devices:
            return None
            
        device = self.stolen_devices[identifier]
        
        if random.random() > 0.3:  # 70% chance of location
            location = {
                'latitude': 37.7749 + random.uniform(-0.1, 0.1),
                'longitude': -122.4194 + random.uniform(-0.1, 0.1),
                'accuracy': random.uniform(10, 500),
                'timestamp': datetime.utcnow().isoformat()
            }
            device['last_known_location'] = location
            device['last_seen'] = datetime.utcnow().isoformat()
        else:
            location = None
        
        return {
            'device_id': f"DEV-{random.randint(100000, 999999)}",
            'status': 'online' if location else 'offline',
            'last_updated': device['last_seen'],
            'location': location,
            'battery_level': random.randint(5, 100) if random.random() > 0.3 else None
        }
    
    def _random_past_timestamp(self, max_days: int) -> str:
        """Generate a past timestamp."""
        delta = timedelta(days=random.uniform(1, max_days))
        return (datetime.utcnow() - delta).isoformat()
    
    def _random_recent_timestamp(self, max_hours: int) -> str:
        """Generate a recent timestamp."""
        delta = timedelta(hours=random.uniform(0, max_hours))
        return (datetime.utcnow() - delta).isoformat()


class MockOfflineTracker:
    """Mock offline device tracker for testing."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.devices = {}
        self._init_mock_data()
    
    def _init_mock_data(self) -> None:
        """Initialize mock offline devices."""
        for i in range(5):
            device_id = f"DEV-{random.randint(100000, 999999)}"
            self.devices[device_id] = {
                'device_id': device_id,
                'name': f"Device-{i+1}",
                'type': random.choice(['phone', 'tablet', 'laptop']),
                'last_seen': self._random_recent_timestamp(24),
                'network_type': random.choice(['bluetooth', 'wifi']),
                'signal_strength': random.randint(-90, -30),
                'battery_level': random.randint(5, 100),
                'location': self._random_location()
            }
    
    async def find_device(self, identifier: str, identifier_type: str = 'mac') -> Optional[Dict[str, Any]]:
        """Find a device by identifier."""
        await asyncio.sleep(random.uniform(0.2, 0.8))
        
        for device in self.devices.values():
            if (identifier_type == 'mac' and device['device_id'] == identifier) or \
               (identifier_type == 'name' and device['name'] == identifier):
                return device
        return None
    
    async def get_nearby_devices(self, max_distance: float = None) -> List[Dict[str, Any]]:
        """Get nearby devices."""
        await asyncio.sleep(random.uniform(0.5, 1.5))
        return list(self.devices.values())
    
    def _random_location(self) -> Dict[str, float]:
        """Generate a random location."""
        return {
            'latitude': 37.7749 + random.uniform(-0.01, 0.01),
            'longitude': -122.4194 + random.uniform(-0.01, 0.01)
        }
    
    def _random_recent_timestamp(self, max_hours: int) -> str:
        """Generate a recent timestamp."""
        delta = timedelta(hours=random.uniform(0, max_hours))
        return (datetime.utcnow() - delta).isoformat()
