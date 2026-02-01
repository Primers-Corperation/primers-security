"""
Carrier API Integration for Primers Security

Provides integration with mobile carrier networks for device tracking and information.
"""

import logging
from typing import Dict, Optional, Any, List, Union
from datetime import datetime, timedelta
import asyncio

from .base import BaseApiClient, ApiCredentials, ApiError, AuthenticationError, RateLimitExceededError

logger = logging.getLogger(__name__)

class CarrierAPI(BaseApiClient):
    """Client for interacting with carrier network APIs."""
    
    def __init__(self, config: Dict[str, Any]):
        """Initialize the Carrier API client."""
        base_url = config.get('api_url', 'https://api.carrier.example.com/v1')
        credentials = ApiCredentials(
            api_key=config.get('api_key'),
            api_secret=config.get('api_secret'),
            username=config.get('username'),
            password=config.get('password')
        )
        
        super().__init__(
            base_url=base_url,
            credentials=credentials,
            timeout=config.get('timeout', 30),
            max_retries=config.get('max_retries', 3),
            rate_limit=config.get('rate_limit', 10),
            rate_period=config.get('rate_period', 60)
        )
        
        self.carrier_name = config.get('name', 'unknown')
        self.supported_identifiers = config.get('supported_identifiers', ['imei', 'msisdn', 'imsi'])
        self.features = config.get('features', [])
    
    async def get_device_status(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """
        Get the current status of a device.
        
        Args:
            identifier: The device identifier (IMEI, MSISDN, IMSI)
            identifier_type: Type of identifier ('imei', 'msisdn', 'imsi')
            
        Returns:
            Dictionary containing device status information or None if not found
        """
        if identifier_type not in self.supported_identifiers:
            raise ValueError(f"Identifier type '{identifier_type}' not supported by this carrier")
        
        try:
            endpoint = f"devices/{identifier}/status"
            params = {'id_type': identifier_type}
            
            response = await self.get(endpoint, params=params)
            
            # Normalize response
            return {
                'status': response.get('status', 'unknown'),
                'last_seen': self._parse_timestamp(response.get('last_activity')),
                'network': {
                    'type': response.get('network_type'),
                    'name': response.get('network_name'),
                    'mcc': response.get('mcc'),
                    'mnc': response.get('mnc')
                },
                'roaming': response.get('is_roaming', False),
                'carrier': self.carrier_name,
                'location_available': response.get('has_location', False)
            }
            
        except ApiError as e:
            if e.status_code == 404:  # Not found
                return None
            raise
    
    async def get_device_details(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """
        Get detailed information about a device.
        
        Args:
            identifier: The device identifier (IMEI, MSISDN, IMSI)
            identifier_type: Type of identifier ('imei', 'msisdn', 'imsi')
            
        Returns:
            Dictionary containing device details or None if not found
        """
        if identifier_type not in self.supported_identifiers:
            raise ValueError(f"Identifier type '{identifier_type}' not supported by this carrier")
        
        try:
            endpoint = f"devices/{identifier}"
            params = {'id_type': identifier_type}
            
            response = await self.get(endpoint, params=params)
            
            # Normalize response
            return {
                'imei': response.get('imei'),
                'imsi': response.get('imsi'),
                'msisdn': response.get('msisdn'),
                'manufacturer': response.get('manufacturer'),
                'model': response.get('model_name'),
                'type': response.get('device_type', 'mobile'),
                'os': response.get('os_name'),
                'os_version': response.get('os_version'),
                'first_seen': self._parse_timestamp(response.get('activation_date')),
                'last_updated': self._parse_timestamp(response.get('last_updated')),
                'status': response.get('status', 'unknown'),
                'carrier': self.carrier_name,
                'account_id': response.get('account_id'),
                'plan': response.get('rate_plan'),
                'imei_sv': response.get('software_version'),
                'capabilities': response.get('capabilities', [])
            }
            
        except ApiError as e:
            if e.status_code == 404:  # Not found
                return None
            raise
    
    async def get_device_location(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """
        Get the current or last known location of a device.
        
        Args:
            identifier: The device identifier (IMEI, MSISDN, IMSI)
            identifier_type: Type of identifier ('imei', 'msisdn', 'imsi')
            
        Returns:
            Dictionary containing location information or None if not available
        """
        if identifier_type not in self.supported_identifiers:
            raise ValueError(f"Identifier type '{identifier_type}' not supported by this carrier")
        
        try:
            endpoint = f"devices/{identifier}/location"
            params = {'id_type': identifier_type}
            
            response = await self.get(endpoint, params=params)
            
            # Normalize response
            return {
                'latitude': response.get('latitude'),
                'longitude': response.get('longitude'),
                'accuracy': response.get('accuracy'),
                'altitude': response.get('altitude'),
                'heading': response.get('heading'),
                'speed': response.get('speed'),
                'timestamp': self._parse_timestamp(response.get('timestamp')),
                'method': response.get('location_type'),
                'is_approximate': response.get('is_estimated', True),
                'confidence': response.get('confidence', 0.7),
                'address': {
                    'street': response.get('street'),
                    'city': response.get('city'),
                    'region': response.get('region'),
                    'postal_code': response.get('postal_code'),
                    'country': response.get('country'),
                    'country_code': response.get('country_code')
                },
                'carrier': self.carrier_name,
                'source': f"{self.carrier_name}_network"
            }
            
        except ApiError as e:
            if e.status_code == 404:  # Not found
                return None
            raise
    
    async def get_sim_history(self, identifier: str, identifier_type: str = 'imei', 
                            start_time: Optional[datetime] = None, 
                            end_time: Optional[datetime] = None) -> List[Dict[str, Any]]:
        """
        Get SIM card history for a device.
        
        Args:
            identifier: The device identifier (IMEI, MSISDN, IMSI)
            identifier_type: Type of identifier ('imei', 'msisdn', 'imsi')
            start_time: Start of time range
            end_time: End of time range
            
        Returns:
            List of SIM card history entries
        """
        if identifier_type not in self.supported_identifiers:
            raise ValueError(f"Identifier type '{identifier_type}' not supported by this carrier")
        
        params = {'id_type': identifier_type}
        
        if start_time:
            params['start_time'] = start_time.isoformat()
        if end_time:
            params['end_time'] = end_time.isoformat()
        
        try:
            endpoint = f"devices/{identifier}/sim-history"
            response = await self.get(endpoint, params=params)
            
            # Normalize response
            return [
                {
                    'imsi': entry.get('imsi'),
                    'iccid': entry.get('iccid'),
                    'msisdn': entry.get('msisdn'),
                    'activation_time': self._parse_timestamp(entry.get('activation_time')),
                    'deactivation_time': self._parse_timestamp(entry.get('deactivation_time')),
                    'carrier': entry.get('carrier_name', self.carrier_name),
                    'country': entry.get('country'),
                    'is_roaming': entry.get('is_roaming', False)
                }
                for entry in response.get('history', [])
            ]
            
        except ApiError as e:
            if e.status_code == 404:  # Not found
                return []
            raise
    
    async def report_stolen(self, identifier: str, identifier_type: str = 'imei', 
                          report_data: Optional[Dict[str, Any]] = None) -> bool:
        """
        Report a device as stolen to the carrier.
        
        Args:
            identifier: The device identifier (IMEI, MSISDN, IMSI)
            identifier_type: Type of identifier ('imei', 'msisdn', 'imsi')
            report_data: Additional report data (police report number, etc.)
            
        Returns:
            True if the report was successful, False otherwise
        """
        if identifier_type not in self.supported_identifiers:
            raise ValueError(f"Identifier type '{identifier_type}' not supported by this carrier")
        
        data = report_data or {}
        data.update({
            'id_type': identifier_type,
            'timestamp': datetime.utcnow().isoformat()
        })
        
        try:
            endpoint = f"devices/{identifier}/report-stolen"
            response = await self.post(endpoint, data=data)
            return response.get('success', False)
            
        except ApiError as e:
            logger.error(f"Failed to report device as stolen: {e}")
            return False
    
    def _parse_timestamp(self, timestamp: Optional[Union[str, int, float]]) -> Optional[datetime]:
        """Parse a timestamp from various formats to a datetime object."""
        if not timestamp:
            return None
            
        if isinstance(timestamp, (int, float)):
            # Assume Unix timestamp (seconds or milliseconds)
            if timestamp > 1e12:  # Likely milliseconds
                timestamp = timestamp / 1000
            return datetime.utcfromtimestamp(timestamp)
            
        if isinstance(timestamp, str):
            # Try ISO 8601 format
            try:
                return datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            except (ValueError, AttributeError):
                pass
                
            # Try common date formats
            for fmt in [
                '%Y-%m-%dT%H:%M:%S.%f',
                '%Y-%m-%d %H:%M:%S',
                '%Y-%m-%d',
                '%d/%m/%Y %H:%M:%S',
                '%m/%d/%Y %H:%M:%S'
            ]:
                try:
                    return datetime.strptime(timestamp, fmt)
                except ValueError:
                    continue
        
        return None
