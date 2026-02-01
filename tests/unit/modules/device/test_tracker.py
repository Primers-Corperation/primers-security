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
    
    @patch('primers.integrations.carrier_apis.CarrierAPI')
    @patch('primers.integrations.law_enforcement.LawEnforcementAPI')
    @patch('primers.integrations.offline_tracking.OfflineTracker')
    def test_init(self, mock_offline_cls, mock_leo_cls, mock_carrier_cls):
        """Test DeviceTracker initialization."""
        # Setup mock instances
        mock_carrier = AsyncMock()
        mock_leo = AsyncMock()
        mock_offline = AsyncMock()
        
        # Configure the mock classes to return our mock instances
        mock_carrier_cls.return_value = mock_carrier
        mock_leo_cls.return_value = mock_leo
        mock_offline_cls.return_value = mock_offline
        
        # Test with all APIs enabled
        tracker = DeviceTracker(self.config)
        self.assertIsNotNone(tracker)
        self.assertEqual(tracker.config, self.config)
        
        # Verify APIs were initialized with correct config
        mock_carrier_cls.assert_called_once_with(self.config['carrier_api'])
        mock_leo_cls.assert_called_once_with(self.config['law_enforcement'])
        mock_offline_cls.assert_called_once_with(self.config['offline_tracking'])
        
        self.assertIsNotNone(tracker.carrier_api)
        self.assertIsNotNone(tracker.leo_api)
        self.assertIsNotNone(tracker.offline_tracker)
    
    @patch('primers.integrations.carrier_apis.CarrierAPI')
    @patch('primers.integrations.law_enforcement.LawEnforcementAPI')
    @patch('primers.integrations.offline_tracking.OfflineTracker')
    def test_track_device_success(self, mock_offline_cls, mock_leo_cls, mock_carrier_cls):
        """Test successful device tracking."""
        # Setup mock instances with proper async methods
        mock_carrier = AsyncMock()
        mock_leo = AsyncMock()
        mock_offline = AsyncMock()
        
        # Configure the mock classes to return our mock instances
        mock_carrier_cls.return_value = mock_carrier
        mock_leo_cls.return_value = mock_leo
        mock_offline_cls.return_value = mock_offline
        
        # Create a real DeviceInfo object for the mock to return
        device_info = DeviceInfo(
            identifiers={'imei': '123456789012345'},
            type='smartphone',
            manufacturer='Test Manufacturer',
            model='Test Device',
            os='TestOS',
            os_version='1.0',
            status='active',
            last_seen=datetime.now(timezone.utc),
            risk_score=0.0
        )
        
        # Setup mock responses with proper async behavior
        # Create a proper DeviceInfo instance for the mock
        mock_device_info = DeviceInfo(
            identifiers={'imei': '123456789012345'},
            type='smartphone',
            manufacturer='Test Manufacturer',
            model='Test Device',
            os='TestOS',
            os_version='1.0',
            status='active',
            last_seen=datetime.utcnow(),
            risk_score=0.0
        )
        
        # Create a proper return value with all required fields as a dictionary
        mock_carrier_response = {
            'success': True,
            'device_info': {
                'identifiers': {'imei': '123456789012345'},
                'type': 'smartphone',
                'manufacturer': 'Test Manufacturer',
                'model': 'Test Device',
                'os': 'TestOS',
                'os_version': '1.0',
                'status': 'active',
                'last_seen': datetime.utcnow().isoformat(),
                'risk_score': 0.0
            },
            'sources': ['carrier_network']
        }
        mock_carrier.get_device_info = AsyncMock(return_value=mock_carrier_response)
        
        # Make sure to return a proper dict with all required fields
        # Create a proper response with all required fields
        leo_response = {
            'success': True,
            'warrant_issued': False,
            'reported_stolen': False,
            'risk_score': 0.0,
            'threat_indicators': [],
            'sources': ['law_enforcement'],
            'device_info': {
                'identifiers': {'imei': '123456789012345'},
                'type': 'smartphone',
                'manufacturer': 'Test Manufacturer',
                'model': 'Test Device',
                'os': 'TestOS',
                'os_version': '1.0',
                'status': 'active',
                'last_seen': datetime.utcnow().isoformat(),
                'risk_score': 0.0
            }
        }
        mock_leo.query_device = AsyncMock(return_value=leo_response)
        
        # Ensure the offline response has all required fields
        offline_response = {
            'success': True,
            'last_seen': '2023-01-01T00:00:00Z',
            'locations': [],
            'sources': ['offline_tracking'],
            'device_info': {
                'identifiers': {'imei': '123456789012345'},
                'type': 'smartphone',
                'manufacturer': 'Test Manufacturer',
                'model': 'Test Device',
                'os': 'TestOS',
                'os_version': '1.0',
                'status': 'active',
                'last_seen': '2023-01-01T00:00:00Z',
                'risk_score': 0.0
            }
        }
        mock_offline.locate_device = AsyncMock(return_value=offline_response)
        
        # Create tracker and track device
        tracker = DeviceTracker(self.config)
        
        # Mock the async tracking methods directly
        with patch.object(tracker, '_track_via_carrier', return_value=mock_carrier_response) as mock_track_carrier, \
             patch.object(tracker, '_track_via_leo', return_value=leo_response) as mock_track_leo, \
             patch.object(tracker, '_track_via_offline', return_value=offline_response) as mock_track_offline:
            
            # Run the track_device method
            result = self.loop.run_until_complete(
                tracker.track_device(
                    '123456789012345',
                    'imei',
                    include_device_info=True,
                    include_location=False,
                    include_risk_assessment=False
                )
            )
        
        # Verify results
        self.assertIsInstance(result, dict)
        self.assertTrue(result.get('success', False))
        
        # Ensure device_info is properly set and not a coroutine
        self.assertIn('device_info', result)
        self.assertIsInstance(result['device_info'], dict)
        self.assertEqual(result['device_info'].get('model'), 'Test Device')
        self.assertEqual(result['device_info'].get('status'), 'active')
        
        # Verify APIs were called with correct parameters
        mock_carrier.get_device_info.assert_called_once_with('123456789012345', 'imei')
        mock_leo.query_device.assert_called_once_with('123456789012345', 'imei')
        mock_offline.locate_device.assert_called_once_with('123456789012345', 'imei')
        
        # Verify the result structure
        self.assertIn('risk_score', result)
        self.assertIsInstance(result['risk_score'], float)
        self.assertIn(result.get('risk_level', '').lower(), ['low', 'medium', 'high'])
        
        # Verify sources were properly merged
        self.assertIsInstance(result.get('sources', []), list)
        sources = result.get('sources', [])
        self.assertIn('carrier_network', sources)
        self.assertIn('law_enforcement', sources)
        self.assertIn('offline_tracking', sources)
    
    @patch('primers.integrations.carrier_apis.CarrierAPI')
    @patch('primers.integrations.law_enforcement.LawEnforcementAPI')
    @patch('primers.integrations.offline_tracking.OfflineTracker')
    def test_track_device_with_threats(self, mock_offline_cls, mock_leo_cls, mock_carrier_cls):
        """Test device tracking with threat indicators."""
        # Setup mock instances with proper async methods
        mock_carrier = AsyncMock()
        mock_leo = AsyncMock()
        mock_offline = AsyncMock()
        
        # Configure the mock classes to return our mock instances
        mock_carrier_cls.return_value = mock_carrier
        mock_leo_cls.return_value = mock_leo
        mock_offline_cls.return_value = mock_offline
        
        # Create test data with proper DeviceInfo instance
        device_info = DeviceInfo(
            identifiers={'imei': '123456789012345'},
            type='smartphone',
            manufacturer='Test Manufacturer',
            model='Test Device',
            os='TestOS',
            os_version='1.0',
            status='active',
            last_seen=datetime.now(timezone.utc),
            risk_score=0.0
        )
        
        # Create mock responses
        carrier_response = {
            'success': True,
            'device_info': device_info,
            'sources': ['carrier_network']
        }
        
        # Setup law enforcement response with threats
        leo_response = {
            'success': True,
            'warrant_issued': True,
            'reported_stolen': True,
            'risk_score': 85.0,  # High risk score
            'threat_indicators': [
                {'type': 'warrant', 'severity': 'high', 'description': 'Arrest warrant issued'},
                {'type': 'stolen_device', 'severity': 'critical', 'description': 'Reported stolen'}
            ],
            'sources': ['law_enforcement'],
            'device_info': device_info
        }
        
        # Setup offline response
        offline_response = {
            'success': True,
            'last_seen': '2023-01-01T00:00:00Z',
            'locations': [],
            'sources': ['offline_tracking'],
            'device_info': device_info
        }
        
        # Configure the mock methods
        mock_carrier.get_device_info = AsyncMock(return_value=carrier_response)
        mock_leo.query_device = AsyncMock(return_value=leo_response)
        mock_offline.locate_device = AsyncMock(return_value=offline_response)
        
        # Create tracker
        tracker = DeviceTracker(self.config)
        
        # Patch asyncio.gather to return our mock responses
        with patch('asyncio.gather', new_callable=AsyncMock) as mock_gather:
            mock_gather.return_value = [carrier_response, leo_response, offline_response]
            
            # Track device
            result = self.loop.run_until_complete(
                tracker.track_device(
                    '123456789012345',
                    'imei',
                    include_device_info=True,
                    include_location=True,
                    include_risk_assessment=True
                )
            )
        
        # Verify the results
        self.assertIsInstance(result, dict)
        self.assertTrue(result.get('success', False))
        
        # Check device info
        self.assertIn('device_info', result)
        self.assertIsInstance(result['device_info'], dict)
        self.assertEqual(result['device_info'].get('model'), 'Test Device')
        self.assertEqual(result['device_info'].get('status'), 'active')
        
        # Verify risk assessment
        self.assertIn('risk_score', result)
        self.assertGreaterEqual(result['risk_score'], 70.0)  # Should be high risk
        self.assertEqual(result.get('risk_level'), 'high')
        
        # Verify threat indicators
        self.assertIn('threat_indicators', result)
        self.assertIsInstance(result['threat_indicators'], list)
        self.assertEqual(len(result['threat_indicators']), 2)
        threat_types = [t.get('type') for t in result['threat_indicators']]
        self.assertIn('warrant', threat_types)
        self.assertIn('stolen_device', threat_types)
        
        # Verify all threat indicators have required fields
        for threat in result['threat_indicators']:
            self.assertIn('type', threat)
            self.assertIn('severity', threat)
            self.assertIn('description', threat)
    
    @patch('primers.integrations.carrier_apis.CarrierAPI')
    @patch('primers.integrations.law_enforcement.LawEnforcementAPI')
    @patch('primers.integrations.offline_tracking.OfflineTracker')
    @patch('asyncio.gather')
    def test_async_context_manager(self, mock_gather, mock_offline_cls, mock_leo_cls, mock_carrier_cls):
        """Test async context manager functionality."""
        # Setup mock instances with proper async methods
        mock_carrier = AsyncMock()
        mock_leo = AsyncMock()
        mock_offline = AsyncMock()
        
        # Configure the mock classes to return our mock instances
        mock_carrier_cls.return_value = mock_carrier
        mock_leo_cls.return_value = mock_leo
        mock_offline_cls.return_value = mock_offline
        
        # Create test responses
        carrier_response = {
            'success': True,
            'device_info': {
                'identifiers': {'imei': '123456789012345'},
                'type': 'smartphone',
                'manufacturer': 'Test Manufacturer',
                'model': 'Test Device',
                'os': 'TestOS',
                'os_version': '1.0',
                'status': 'active',
                'last_seen': datetime.utcnow().isoformat(),
                'risk_score': 0.0
            },
            'sources': ['carrier_network']
        }
        
        leo_response = {
            'success': True,
            'warrant_issued': False,
            'reported_stolen': False,
            'risk_score': 0.0,
            'threat_indicators': [],
            'sources': ['law_enforcement']
        }
        
        offline_response = {
            'success': True,
            'last_seen': datetime.utcnow().isoformat(),
            'locations': [],
            'sources': ['offline_tracking']
        }
        
        # Configure the mock methods
        mock_carrier.get_device_info = AsyncMock(return_value=carrier_response)
        mock_leo.query_device = AsyncMock(return_value=leo_response)
        mock_offline.locate_device = AsyncMock(return_value=offline_response)
        
        # Configure gather to return our mock responses
        mock_gather.return_value = [carrier_response, leo_response, offline_response]
        
        # Create and use tracker with async context manager
        async def test_async():
            async with DeviceTracker(self.config) as tracker:
                self.assertIsInstance(tracker, DeviceTracker)
                result = await tracker.track_device(
                    '123456789012345',
                    'imei',
                    include_device_info=True,
                    include_location=True,
                    include_risk_assessment=True
                )
                # Verify the result inside the async context
                self.assertIsInstance(result, dict)
                self.assertTrue(result.get('success', False))
                self.assertIn('device_info', result)
                self.assertIsInstance(result['device_info'], dict)
                self.assertEqual(result['device_info'].get('model'), 'Test Device')
                return result
        
        # Run the async test
        result = self.loop.run_until_complete(test_async())
        
        # Verify the result
        self.assertIsInstance(result, dict)
        self.assertTrue(result.get('success', False))
        
        # Ensure device_info is properly set and not a coroutine
        self.assertIn('device_info', result)
        self.assertIsInstance(result['device_info'], dict)
        self.assertEqual(result['device_info'].get('model'), 'Test Device')
        
        # Verify context manager methods were called
        mock_carrier_cls.return_value.__aenter__.assert_called_once()
        mock_carrier_cls.return_value.__aexit__.assert_called_once()
        mock_leo_cls.return_value.__aenter__.assert_called_once()
        mock_leo_cls.return_value.__aexit__.assert_called_once()
        mock_offline_cls.return_value.__aenter__.assert_called_once()
        mock_offline_cls.return_value.__aexit__.assert_called_once()
        
        # Verify the config was properly set
        self.assertEqual(mock_carrier_cls.call_args[0][0], self.config['carrier_api'])
        self.assertEqual(mock_leo_cls.call_args[0][0], self.config['law_enforcement'])
        self.assertEqual(mock_offline_cls.call_args[0][0], self.config['offline_tracking'])

if __name__ == '__main__':
    unittest.main()
