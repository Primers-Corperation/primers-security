"""
Carrier API Integration for Device Tracking

This module provides integration with mobile carrier networks for device tracking.
"""

import logging
import asyncio
import aiohttp
import hmac
import hashlib
import time
from typing import Dict, Any, Optional, List
from urllib.parse import urljoin

logger = logging.getLogger(__name__)

class CarrierAPI:
    """Client for interacting with carrier network APIs."""
    
    def __init__(self, config: Dict[str, Any]):
        """Initialize the Carrier API client."""
        self.config = config
        self.base_url = self.config.get('api_url', 'https://api.carrier.com/v1/')
        self.api_key = self.config.get('api_key')
        self.api_secret = self.config.get('api_secret')
        self.session = None
        self.rate_limit = 10  # Requests per second
        self.last_request = 0
    
    async def __aenter__(self):
        """Async context manager entry."""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        if self.session:
            await self.session.close()
    
    async def _make_request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        """Make an authenticated request to the carrier API."""
        if not self.session:
            raise RuntimeError("Session not initialized. Use 'async with' context manager.")
        
        # Rate limiting
        now = time.time()
        time_since_last = now - self.last_request
        if time_since_last < 1.0 / self.rate_limit:
            await asyncio.sleep((1.0 / self.rate_limit) - time_since_last)
        
        url = urljoin(self.base_url, endpoint)
        headers = kwargs.pop('headers', {})
        
        # Add authentication
        timestamp = str(int(time.time()))
        signature = self._generate_signature(method, endpoint, timestamp)
        
        headers.update({
            'X-API-Key': self.api_key,
            'X-Timestamp': timestamp,
            'X-Signature': signature,
            'Content-Type': 'application/json'
        })
        
        try:
            self.last_request = time.time()
            async with self.session.request(
                method,
                url,
                headers=headers,
                **kwargs
            ) as response:
                response.raise_for_status()
                return await response.json()
        except aiohttp.ClientError as e:
            logger.error(f"API request failed: {str(e)}")
            return {'success': False, 'error': str(e)}
    
    def _generate_signature(self, method: str, endpoint: str, timestamp: str) -> str:
        """Generate HMAC signature for API authentication."""
        message = f"{method.upper()}{endpoint}{timestamp}"
        signature = hmac.new(
            self.api_secret.encode('utf-8'),
            message.encode('utf-8'),
            hashlib.sha256
        )
        return signature.hexdigest()
    
    async def get_device_info(self, identifier: str, identifier_type: str) -> Dict[str, Any]:
        """
        Get device information from carrier network.
        
        Args:
            identifier: The device identifier (IMEI, IMSI, etc.)
            identifier_type: Type of identifier ('imei', 'imsi', 'msisdn')
            
        Returns:
            Dict containing device information
        """
        endpoint = f"devices/{identifier_type}/{identifier}"
        response = await self._make_request('GET', endpoint)
        
        if not response.get('success', False):
            return {'success': False, 'error': response.get('error', 'Unknown error')}
        
        # Map API response to our format
        device_data = response.get('data', {})
        
        result = {
            'success': True,
            'device_info': {
                'type': device_data.get('device_type', 'mobile'),
                'manufacturer': device_data.get('manufacturer'),
                'model': device_data.get('model'),
                'os': device_data.get('os'),
                'os_version': device_data.get('os_version'),
                'status': device_data.get('status', 'unknown'),
                'last_seen': device_data.get('last_seen'),
                'metadata': {
                    'carrier': device_data.get('carrier'),
                    'network_type': device_data.get('network_type'),
                    'roaming': device_data.get('roaming', False)
                }
            },
            'carrier_info': {
                'name': device_data.get('carrier'),
                'country': device_data.get('country'),
                'network_type': device_data.get('network_type'),
                'status': device_data.get('connection_status')
            },
            'threat_indicators': []
        }
        
        # Add threat indicators if any
        if device_data.get('blacklisted', False):
            result['threat_indicators'].append({
                'type': 'blacklisted',
                'severity': 'high',
                'description': 'Device is blacklisted by carrier',
                'source': 'carrier_network'
            })
        
        return result
    
    async def get_location(self, identifier: str, identifier_type: str) -> Dict[str, Any]:
        """
        Get device location from carrier network.
        
        Args:
            identifier: The device identifier (IMEI, IMSI, etc.)
            identifier_type: Type of identifier ('imei', 'imsi', 'msisdn')
            
        Returns:
            Dict containing location information
        """
        endpoint = f"devices/{identifier_type}/{identifier}/location"
        response = await self._make_request('GET', endpoint)
        
        if not response.get('success', False):
            return {'success': False, 'error': response.get('error', 'Unknown error')}
        
        location_data = response.get('data', {})
        
        return {
            'success': True,
            'location': {
                'latitude': location_data.get('latitude'),
                'longitude': location_data.get('longitude'),
                'accuracy': location_data.get('accuracy'),
                'altitude': location_data.get('altitude'),
                'timestamp': location_data.get('timestamp'),
                'source': 'carrier_network',
                'is_approximate': location_data.get('is_approximate', True),
                'confidence': location_data.get('confidence', 0.8),
                'address': location_data.get('address')
            }
        }
