"""
Law Enforcement API Integration for Device Tracking

This module provides integration with law enforcement databases for device tracking.
"""

import logging
import asyncio
import aiohttp
import json
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

class LawEnforcementAPI:
    """Client for interacting with law enforcement databases."""
    
    def __init__(self, config: Dict[str, Any]):
        """Initialize the Law Enforcement API client."""
        self.config = config
        self.base_url = self.config.get('api_url', 'https://api.leo.gov/v1/')
        self.api_key = self.config.get('api_key')
        self.agency_id = self.config.get('agency_id')
        self.session = None
        self.rate_limit = 5  # Conservative rate limit for LE APIs
        self.last_request = 0
        self.audit_log = []
    
    async def __aenter__(self):
        """Async context manager entry."""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        if self.session:
            await self.session.close()
    
    async def _make_request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        """Make an authenticated request to the LE API."""
        if not self.session:
            raise RuntimeError("Session not initialized. Use 'async with' context manager.")
        
        # Rate limiting
        now = time.time()
        time_since_last = now - self.last_request
        if time_since_last < 1.0 / self.rate_limit:
            await asyncio.sleep((1.0 / self.rate_limit) - time_since_last)
        
        url = self.base_url.rstrip('/') + '/' + endpoint.lstrip('/')
        headers = kwargs.pop('headers', {})
        
        # Add authentication
        headers.update({
            'Authorization': f'Bearer {self.api_key}',
            'X-Agency-ID': self.agency_id,
            'Content-Type': 'application/json'
        })
        
        # Log the request for auditing
        audit_entry = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'endpoint': endpoint,
            'method': method,
            'status': 'pending'
        }
        
        try:
            self.last_request = time.time()
            async with self.session.request(
                method,
                url,
                headers=headers,
                **kwargs
            ) as response:
                response.raise_for_status()
                result = await response.json()
                
                # Update audit log
                audit_entry.update({
                    'status': 'success',
                    'status_code': response.status,
                    'response_size': len(json.dumps(result))
                })
                
                return result
                
        except aiohttp.ClientError as e:
            status = getattr(e, 'status', 500)
            error_msg = str(e)
            
            # Update audit log with error
            audit_entry.update({
                'status': 'error',
                'status_code': status,
                'error': error_msg
            })
            
            logger.error(f"LE API request failed: {error_msg}")
            return {
                'success': False, 
                'error': error_msg,
                'status_code': status
            }
            
        finally:
            self.audit_log.append(audit_entry)
    
    async def query_device(self, identifier: str, identifier_type: str) -> Dict[str, Any]:
        """
        Query law enforcement databases for device information.
        
        Args:
            identifier: The device identifier (IMEI, serial number, etc.)
            identifier_type: Type of identifier ('imei', 'serial', 'mac')
            
        Returns:
            Dict containing law enforcement information about the device
        """
        endpoint = f"devices/{identifier_type}/{identifier}"
        response = await self._make_request('GET', endpoint)
        
        if not response.get('success', False):
            return {
                'success': False, 
                'error': response.get('error', 'Unknown error')
            }
        
        leo_data = response.get('data', {})
        
        # Check for warrants or stolen reports
        threat_indicators = []
        
        if leo_data.get('warrant_issued', False):
            threat_indicators.append({
                'type': 'warrant',
                'severity': 'high',
                'description': 'Active warrant associated with device',
                'source': 'law_enforcement',
                'case_number': leo_data.get('case_number')
            })
            
        if leo_data.get('stolen_reported', False):
            threat_indicators.append({
                'type': 'stolen_device',
                'severity': 'high',
                'description': 'Device reported as stolen',
                'source': 'law_enforcement',
                'report_date': leo_data.get('report_date')
            })
        
        # Check for other flags
        for flag in leo_data.get('flags', []):
            threat_indicators.append({
                'type': 'law_enforcement_flag',
                'severity': flag.get('severity', 'medium'),
                'description': flag.get('description', 'Law enforcement flag'),
                'source': 'law_enforcement',
                'flag_type': flag.get('type')
            })
        
        # Prepare law enforcement info
        leo_info = {
            'warrant_issued': leo_data.get('warrant_issued', False),
            'stolen_reported': leo_data.get('stolen_reported', False),
            'case_numbers': leo_data.get('case_numbers', []),
            'agency': leo_data.get('reporting_agency'),
            'last_updated': leo_data.get('last_updated'),
            'jurisdiction': leo_data.get('jurisdiction')
        }
        
        # If we have location data from LE
        location = None
        if 'last_known_location' in leo_data:
            loc = leo_data['last_known_location']
            location = {
                'latitude': loc.get('latitude'),
                'longitude': loc.get('longitude'),
                'timestamp': loc.get('timestamp'),
                'source': 'law_enforcement',
                'confidence': loc.get('confidence', 0.9),
                'address': loc.get('address')
            }
        
        return {
            'success': True,
            'law_enforcement_info': leo_info,
            'threat_indicators': threat_indicators,
            'location': location,
            'sources': ['law_enforcement']
        }
    
    async def get_audit_log(self) -> List[Dict[str, Any]]:
        """
        Get the audit log of all API requests made by this client.
        
        Returns:
            List of audit log entries
        """
        return self.audit_log.copy()
    
    async def emergency_tracking(self, identifier: str, identifier_type: str) -> Dict[str, Any]:
        """
        Request emergency tracking of a device (higher priority).
        
        Args:
            identifier: The device identifier
            identifier_type: Type of identifier ('imei', 'serial', 'mac')
            
        Returns:
            Dict with tracking request status
        """
        endpoint = "emergency/tracking"
        payload = {
            'identifier': identifier,
            'identifier_type': identifier_type,
            'agency_id': self.agency_id,
            'priority': 'high',
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
        
        response = await self._make_request('POST', endpoint, json=payload)
        
        if not response.get('success', False):
            return {
                'success': False,
                'error': response.get('error', 'Failed to initiate emergency tracking')
            }
        
        return {
            'success': True,
            'tracking_id': response.get('tracking_id'),
            'status': response.get('status'),
            'estimated_time': response.get('estimated_time')
        }
