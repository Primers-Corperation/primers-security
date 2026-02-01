"""
Unit tests for the DeviceTracker class.
"""

import unittest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
from pathlib import Path
from datetime import datetime, timezone, timedelta

# Import the modules to test
from primers.modules.device_tracker import DeviceTracker, DeviceInfo, Location, TrackingResult
from primers.integrations import carrier_apis, law_enforcement, offline_tracking

class TestDeviceTracker(unittest.TestCase):
    """Test cases for the DeviceTracker class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.config = {
            'carrier_api': {
                'enabled': True,
                'api_key': 'test_key',
                'api_secret': 'test_secret',
                'endpoint': 'https://api.test.com/v1'
            },
            'law_enforcement': {
                'enabled': True,
                'api_key': 'test_leo_key',
                'endpoint': 'https://leo.test.com/v1',
                'agency_id': 'test_agency'
            },
            'offline_tracking': {
                'enabled': True,
                'scan_interval': 300,
                'max_offline_duration': 86400
            }
        }
        
        # Create a test event loop
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
    
    def tearDown(self):
        """Clean up after tests."""
        self.loop.close()
    
    @patch('primers.integrations.carrier_apis.CarrierAPI', new_callable=AsyncMock)
    @patch('primers.integrations.law_enforcement.LawEnforcementAPI', new_callable=AsyncMock)
    @patch('primers.integrations.offline_tracking.OfflineTracker', new_callable=AsyncMock)
    def test_init(self, mock_offline, mock_leo, mock_carrier):
        """Test DeviceTracker initialization."""
        tracker = DeviceTracker(self.config)
        
        # Verify APIs were initialized with correct config
        mock_carrier.assert_called_once_with(self.config['carrier_api'])
        mock_leo.assert_called_once_with(self.config['law_enforcement'])
        mock_offline.assert_called_once_with(self.config['offline_tracking'])
        
        self.assertIsNotNone(tracker.carrier_api)
        self.assertIsNotNone(tracker.leo_api)
        self.assertIsNotNone(tracker.offline_tracker)
    
    @patch('primers.integrations.carrier_apis.CarrierAPI', new_callable=AsyncMock)
    @patch('primers.integrations.law_enforcement.LawEnforcementAPI', new_callable=AsyncMock)
    @patch('primers.integrations.offline_tracking.OfflineTracker', new_callable=AsyncMock)
    def test_track_device_success(self, mock_offline, mock_leo, mock_carrier):
        """Test successful device tracking."""
        # Setup mock responses
        mock_carrier.return_value = AsyncMock()
        mock_leo.return_value = AsyncMock()
        mock_offline.return_value = AsyncMock()
        
        # Setup mock coroutines for carrier API
        mock_carrier.return_value.get_device_status = AsyncMock(return_value={
            'location_available': True,
            'status': 'active'
        })
        
        mock_carrier.return_value.get_device_details = AsyncMock(return_value={
            'type': 'smartphone',
            'manufacturer': 'Test Manufacturer',
            'model': 'Test Model',
            'os': 'Android',
            'os_version': '12'
        })
        
        mock_carrier.return_value.get_device_location = AsyncMock(return_value={
            'latitude': 37.7749,
            'longitude': -122.4194,
            'accuracy': 50.0,
            'source': 'gps'
        })
        
        mock_leo.return_value.check_device = AsyncMock(return_value={
            'warrant_issued': False,
            'stolen_reported': False,
            'case_numbers': [],
            'threat_indicators': []
        })
        
        mock_offline.return_value.find_device = AsyncMock(return_value={
            'ip_address': '192.168.1.100',
            'mac_address': '00:11:22:33:44:55',
            'vendor': 'Test Vendor',
            'location': {
                'latitude': 37.7749,
                'longitude': -122.4194,
                'accuracy': 50.0,
                'source': 'gps',
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
        })
        
        # Create tracker and track device
        tracker = DeviceTracker(self.config)
        result = self.loop.run_until_complete(
            tracker.track_device(
                '123456789012345',
                'imei',
                include_device_info=True,
                include_location=True,
                include_risk_assessment=True
            )
        )
        
        # Verify results
        self.assertTrue(result.success)
        self.assertEqual(result.device_info.manufacturer, 'Test Manufacturer')
        self.assertEqual(result.location.latitude, 37.7749)
        self.assertEqual(result.location.longitude, -122.4194)
        self.assertEqual(result.risk_score, 0)  # No threats
        
        # Verify API methods were called
        mock_carrier.return_value.get_device_status.assert_called_once_with('123456789012345', 'imei')
        mock_carrier.return_value.get_device_details.assert_called_once_with('123456789012345', 'imei')
        mock_carrier.return_value.get_device_location.assert_called_once_with('123456789012345', 'imei')
        mock_leo.return_value.check_device.assert_called_once_with('123456789012345', 'imei')
        mock_offline.return_value.find_device.assert_called_once_with('123456789012345', 'imei')
    
    @patch('primers.integrations.carrier_apis.CarrierAPI', new_callable=AsyncMock)
    @patch('primers.integrations.law_enforcement.LawEnforcementAPI', new_callable=AsyncMock)
    @patch('primers.integrations.offline_tracking.OfflineTracker', new_callable=AsyncMock)
    def test_track_device_with_threats(self, mock_offline, mock_leo, mock_carrier):
        """Test device tracking with threat indicators."""
        # Setup mock responses with threats
        mock_carrier.return_value = AsyncMock()
        mock_leo.return_value = AsyncMock()
        mock_offline.return_value = AsyncMock()
        
        # Setup mock coroutines for carrier API
        mock_carrier.return_value.get_device_status = AsyncMock(return_value={
            'location_available': True,
            'status': 'active'
        })
        
        mock_carrier.return_value.get_device_details = AsyncMock(return_value={
            'type': 'smartphone',
            'manufacturer': 'Test Manufacturer',
            'model': 'Test Model',
            'os': 'Android',
            'os_version': '12',
            'risk_score': 85  # High risk from carrier
        })
        
        mock_carrier.return_value.get_device_location = AsyncMock(return_value={
            'latitude': 37.7749,
            'longitude': -122.4194,
            'accuracy': 50.0,
            'source': 'gps'
        })
        
        mock_leo.return_value.check_device = AsyncMock(return_value={
            'warrant_issued': True,
            'stolen_reported': True,
            'case_numbers': ['CASE-123'],
            'threat_indicators': [
                {
                    'type': 'warrant',
                    'severity': 'high',
                    'description': 'Active warrant for this device'
                },
                {
                    'type': 'stolen_device',
                    'severity': 'high',
                    'description': 'Reported as stolen'
                }
            ]
        })
        
        # Create tracker and track device
        tracker = DeviceTracker(self.config)
        result = self.loop.run_until_complete(
            tracker.track_device(
                '123456789012345',
                'imei',
                include_device_info=True,
                include_location=False,
                include_risk_assessment=True
            )
        )
        
        # Verify results
        self.assertTrue(result.success)
        self.assertGreater(result.device_info.risk_score, 70)  # Should be high risk
        self.assertEqual(len(result.raw_data.get('threat_indicators', [])), 2)
        self.assertTrue(any(t['type'] == 'warrant' for t in result.raw_data.get('threat_indicators', [])))
        self.assertTrue(any(t['type'] == 'stolen_device' for t in result.raw_data.get('threat_indicators', [])))
    
    @patch('primers.integrations.carrier_apis.CarrierAPI', new_callable=AsyncMock)
    @patch('primers.integrations.law_enforcement.LawEnforcementAPI', new_callable=AsyncMock)
    @patch('primers.integrations.offline_tracking.OfflineTracker', new_callable=AsyncMock)
    def test_async_context_manager(self, mock_offline, mock_leo, mock_carrier):
        """Test async context manager functionality."""
        # Setup mock context managers
        mock_carrier.return_value = AsyncMock()
        mock_leo.return_value = AsyncMock()
        mock_offline.return_value = AsyncMock()
        
        # Setup mock coroutines for carrier API
        mock_carrier.return_value.get_device_status = AsyncMock(return_value={})
        mock_carrier.return_value.get_device_details = AsyncMock(return_value={})
        mock_carrier.return_value.get_device_location = AsyncMock(return_value={})
        
        async def test_async():
            async with DeviceTracker(self.config) as tracker:
                self.assertIsNotNone(tracker)
                # Test that we can call track_device within the context
                result = await tracker.track_device('123456789012345', 'imei')
                self.assertIsNotNone(result)
                self.assertEqual(tracker.config, self.config)
        
        self.loop.run_until_complete(test_async())
        
        # Verify cleanup was called
        mock_carrier.return_value.__aexit__.assert_called_once()
        mock_leo.return_value.__aexit__.assert_called_once()
        mock_offline.return_value.__aexit__.assert_called_once()

if __name__ == '__main__':
    unittest.main()
