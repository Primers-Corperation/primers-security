"""
Pytest configuration and fixtures for Primers Security tests.
"""

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

# Configure asyncio to use the same event loop for all tests
@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for each test case."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()

# Common test configuration
@pytest.fixture
def test_config():
    """Return a test configuration dictionary."""
    return {
        'carrier_api': {
            'enabled': False,
            'api_key': 'test_key',
            'api_secret': 'test_secret',
            'endpoint': 'https://api.test.com/v1'
        },
        'law_enforcement': {
            'enabled': False,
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

# Mock CarrierAPI fixture
@pytest.fixture
def mock_carrier_api():
    """Return a mocked CarrierAPI instance."""
    with patch('primers.integrations.device.carrier.CarrierAPI') as mock:
        mock.return_value.get_device_info.return_value = {
            'success': True,
            'device_info': {
                'type': 'smartphone',
                'manufacturer': 'Test Manufacturer',
                'model': 'Test Model',
                'os': 'Android',
                'os_version': '12',
                'status': 'active'
            },
            'carrier_info': {
                'name': 'Test Carrier',
                'country': 'US',
                'network_type': 'LTE',
                'status': 'connected'
            }
        }
        yield mock

# Mock LawEnforcementAPI fixture
@pytest.fixture
def mock_leo_api():
    """Return a mocked LawEnforcementAPI instance."""
    with patch('primers.integrations.device.law_enforcement.LawEnforcementAPI') as mock:
        mock.return_value.query_device.return_value = {
            'success': True,
            'law_enforcement_info': {
                'warrant_issued': False,
                'stolen_reported': False,
                'case_numbers': []
            },
            'threat_indicators': []
        }
        yield mock

# Mock OfflineTracker fixture
@pytest.fixture
def mock_offline_tracker():
    """Return a mocked OfflineTracker instance."""
    with patch('primers.integrations.device.offline.OfflineTracker') as mock:
        mock.return_value.locate_device.return_value = {
            'success': True,
            'location': {
                'latitude': 37.7749,
                'longitude': -122.4194,
                'accuracy': 50.0,
                'source': 'gps',
                'timestamp': '2023-01-01T00:00:00Z'
            },
            'device_info': {
                'ip_address': '192.168.1.100',
                'mac_address': '00:11:22:33:44:55',
                'vendor': 'Test Vendor'
            }
        }
        yield mock
