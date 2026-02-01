"""
Integration tests for the DeviceTracker class with real API integrations.

These tests require proper configuration and network access.
"""

import unittest
import asyncio
import os
import json
from unittest.mock import patch, MagicMock
from pathlib import Path
from datetime import datetime, timezone

# Import the modules to test
from primers.modules.device.tracker import DeviceTracker

class TestDeviceTrackerIntegration(unittest.TestCase):
    """Integration tests for the DeviceTracker class."""
    
    @classmethod
    def setUpClass(cls):
        """Set up test fixtures once before all tests."""
        # Load test configuration
        config_path = os.path.join(Path.home(), '.primers', 'config.test.yaml')
        if not os.path.exists(config_path):
            config_path = os.path.join(os.path.dirname(__file__), '..', '..', '..', 'config.test.yaml')
        
        cls.config = {
            'carrier_api': {
                'enabled': False,  # Disable real API calls by default
                'api_key': 'test_key',
                'api_secret': 'test_secret',
                'endpoint': 'https://api.test.com/v1'
            },
            'law_enforcement': {
                'enabled': False,  # Disable real API calls by default
                'api_key': 'test_leo_key',
                'endpoint': 'https://leo.test.com/v1',
                'agency_id': 'test_agency'
            },
            'offline_tracking': {
                'enabled': True,
                'scan_interval': 300,
                'max_offline_duration': 86400,
                'interface': 'lo'  # Use loopback for testing
            }
        }
        
        # Try to load from file if it exists
        try:
            with open(config_path, 'r') as f:
                file_config = json.load(f)
                cls.config.update(file_config)
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        
        # Create a test event loop
        cls.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(cls.loop)
    
    @classmethod
    def tearDownClass(cls):
        """Clean up after all tests."""
        cls.loop.close()
    
    def setUp(self):
        """Set up before each test."""
        self.tracker = DeviceTracker(self.config)
    
    def tearDown(self):
        """Clean up after each test."""
        if hasattr(self, 'tracker') and hasattr(self.tracker, 'close'):
            self.loop.run_until_complete(self.tracker.close())
    
    @patch('primers.integrations.device.carrier.CarrierAPI')
    @patch('primers.integrations.device.law_enforcement.LawEnforcementAPI')
    def test_local_network_scan(self, mock_leo, mock_carrier):
        """Test scanning the local network."""
        # Setup mock responses
        mock_carrier.return_value.get_device_info.return_value = {'success': False}
        mock_leo.return_value.query_device.return_value = {'success': False}
        
        # Test with localhost
        result = self.loop.run_until_complete(
            self.tracker.track_device(
                '127.0.0.1',
                'ip',
                include_device_info=True,
                include_location=True,
                include_risk_assessment=True
            )
        )
        
        # Basic assertions
        self.assertTrue(result.success)
        self.assertIn('device_info', result)
        self.assertIn('ip_address', result.device_info)
        
        # Should have tried to use offline tracking
        self.assertIn('offline_tracking', result.sources)
    
    @unittest.skip("Requires real API keys and network access")
    def test_real_carrier_lookup(self):
        """Test real carrier lookup (requires API key)."""
        if not self.config['carrier_api'].get('enabled', False):
            self.skipTest("Carrier API not enabled in test config")
        
        # Use a test IMEI (this is a made-up IMEI for testing)
        test_imei = '123456789012345'
        
        result = self.loop.run_until_complete(
            self.tracker.track_device(
                test_imei,
                'imei',
                include_device_info=True,
                include_location=False,
                include_risk_assessment=False
            )
        )
        
        self.assertTrue(result.success)
        self.assertIn('carrier_api', result.sources)
        self.assertIn('device_info', result)
    
    @unittest.skip("Requires real API keys and network access")
    def test_real_leo_lookup(self):
        """Test real law enforcement lookup (requires API key)."""
        if not self.config['law_enforcement'].get('enabled', False):
            self.skipTest("Law enforcement API not enabled in test config")
        
        # Use a test IMEI (this is a made-up IMEI for testing)
        test_imei = '123456789012345'
        
        result = self.loop.run_until_complete(
            self.tracker.track_device(
                test_imei,
                'imei',
                include_device_info=False,
                include_location=False,
                include_risk_assessment=True
            )
        )
        
        self.assertTrue(result.success)
        self.assertIn('law_enforcement', result.sources)
        self.assertIn('risk_score', result)
    
    def test_risk_assessment_calculation(self):
        """Test risk assessment calculation logic."""
        from primers.modules.device.tracker import calculate_risk_score
        
        # Test with no threats
        threats = []
        risk_score = calculate_risk_score(threats)
        self.assertEqual(risk_score, 0)
        
        # Test with low severity threat
        threats = [{'severity': 'low', 'type': 'suspicious_activity'}]
        risk_score = calculate_risk_score(threats)
        self.assertGreaterEqual(risk_score, 10)
        self.assertLessEqual(risk_score, 30)
        
        # Test with medium severity threat
        threats = [{'severity': 'medium', 'type': 'known_vulnerability'}]
        risk_score = calculate_risk_score(threats)
        self.assertGreaterEqual(risk_score, 30)
        self.assertLessEqual(risk_score, 70)
        
        # Test with high severity threat
        threats = [{'severity': 'high', 'type': 'warrant'}]
        risk_score = calculate_risk_score(threats)
        self.assertGreaterEqual(risk_score, 70)
        self.assertLessEqual(risk_score, 100)
        
        # Test with multiple threats
        threats = [
            {'severity': 'low', 'type': 'suspicious_activity'},
            {'severity': 'high', 'type': 'warrant'},
            {'severity': 'medium', 'type': 'known_vulnerability'}
        ]
        risk_score = calculate_risk_score(threats)
        self.assertGreaterEqual(risk_score, 70)
        self.assertLessEqual(risk_score, 100)

if __name__ == '__main__':
    unittest.main()
