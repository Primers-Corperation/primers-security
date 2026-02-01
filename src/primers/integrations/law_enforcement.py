"""
Law Enforcement Integration for Primers Security

Provides secure access to law enforcement databases and services for device tracking
and information verification.
"""

import logging
from typing import Dict, Optional, Any, List, Union
from datetime import datetime, timedelta
import asyncio
import hashlib
import hmac
import base64

from .base import BaseApiClient, ApiCredentials, ApiError, AuthenticationError, RateLimitExceededError

logger = logging.getLogger(__name__)

class LawEnforcementAPI(BaseApiClient):
    """Client for interacting with law enforcement databases and services."""
    
    def __init__(self, config: Dict[str, Any]):
        """Initialize the Law Enforcement API client."""
        base_url = config.get('api_url', 'https://api.leo.example.com/v1')
        credentials = ApiCredentials(
            api_key=config.get('api_key'),
            api_secret=config.get('api_secret'),
            username=config.get('username'),
            password=config.get('password')
        )
        
        super().__init__(
            base_url=base_url,
            credentials=credentials,
            timeout=config.get('timeout', 45),  # Longer timeout for LEO systems
            max_retries=config.get('max_retries', 2),  # Fewer retries for LEO systems
            rate_limit=config.get('rate_limit', 5),  # Stricter rate limits
            rate_period=config.get('rate_period', 60)
        )
        
        self.agency_id = config.get('agency_id')
        self.officer_id = config.get('officer_id')
        self.case_number = config.get('case_number')
        self.audit_log_path = config.get('audit_log_path')
        self.require_warrant = config.get('require_warrant', True)
        
        # Initialize audit log
        self._audit_log = []
    
    async def verify_credentials(self, badge_id: str, auth_token: str) -> bool:
        """
        Verify law enforcement credentials.
        
        Args:
            badge_id: Officer's badge ID
            auth_token: Authentication token or one-time code
            
        Returns:
            True if credentials are valid, False otherwise
        """
        try:
            endpoint = "auth/verify"
            data = {
                'badge_id': badge_id,
                'auth_token': auth_token,
                'agency_id': self.agency_id
            }
            
            response = await self.post(endpoint, data=data, authenticated=False)
            
            if response.get('valid'):
                # Store the session token
                self.credentials.token = response.get('token')
                self.credentials.token_expires = datetime.utcnow() + timedelta(seconds=response.get('expires_in', 3600))
                self.officer_id = badge_id  # Update officer ID if verified
                
                # Log the authentication
                self._log_audit_event(
                    event_type='authentication',
                    status='success',
                    details={'badge_id': badge_id, 'agency': self.agency_id}
                )
                
                return True
                
        except ApiError as e:
            # Log failed authentication attempts
            self._log_audit_event(
                event_type='authentication',
                status='failed',
                details={
                    'badge_id': badge_id,
                    'agency': self.agency_id,
                    'error': str(e)
                }
            )
            
        return False
    
    async def check_warrant(self, target_type: str, target_id: str) -> Dict[str, Any]:
        """
        Check if there's an active warrant or legal authorization for the target.
        
        Args:
            target_type: Type of target ('imei', 'msisdn', 'person', 'vehicle')
            target_id: The target identifier
            
        Returns:
            Dictionary containing warrant information or None if no warrant found
        """
        if not self.require_warrant:
            return {'authorized': True, 'reason': 'Warrant not required'}
            
        try:
            endpoint = "warrants/check"
            data = {
                'target_type': target_type,
                'target_id': target_id,
                'officer_id': self.officer_id,
                'agency_id': self.agency_id,
                'case_number': self.case_number,
                'timestamp': datetime.utcnow().isoformat()
            }
            
            response = await self.post(endpoint, data=data)
            
            # Log the warrant check
            self._log_audit_event(
                event_type='warrant_check',
                status='success' if response.get('authorized') else 'denied',
                details={
                    'target_type': target_type,
                    'target_id': self._anonymize_id(target_id),
                    'officer_id': self.officer_id,
                    'case_number': self.case_number,
                    'warrant_id': response.get('warrant_id')
                }
            )
            
            return response
            
        except ApiError as e:
            self._log_audit_event(
                event_type='warrant_check',
                status='error',
                details={
                    'target_type': target_type,
                    'target_id': self._anonymize_id(target_id),
                    'officer_id': self.officer_id,
                    'error': str(e)
                }
            )
            raise
    
    async def check_device(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """
        Check device information in law enforcement databases.
        
        Args:
            identifier: The device identifier (IMEI, MEID, serial number, etc.)
            identifier_type: Type of identifier ('imei', 'meid', 'serial')
            
        Returns:
            Dictionary containing device information or None if not found
        """
        # Check warrant if required
        if self.require_warrant:
            warrant = await self.check_warrant(identifier_type, identifier)
            if not warrant.get('authorized'):
                return None
        
        try:
            endpoint = f"devices/{identifier_type}/{identifier}"
            params = {
                'officer_id': self.officer_id,
                'agency_id': self.agency_id,
                'case_number': self.case_number
            }
            
            response = await self.get(endpoint, params=params)
            
            # Log the device check
            self._log_audit_event(
                event_type='device_check',
                status='found' if response else 'not_found',
                details={
                    'identifier_type': identifier_type,
                    'identifier': self._anonymize_id(identifier),
                    'officer_id': self.officer_id,
                    'case_number': self.case_number
                }
            )
            
            return self._normalize_device_response(response) if response else None
            
        except ApiError as e:
            self._log_audit_event(
                event_type='device_check',
                status='error',
                details={
                    'identifier_type': identifier_type,
                    'identifier': self._anonymize_id(identifier),
                    'officer_id': self.officer_id,
                    'error': str(e)
                }
            )
            
            if e.status_code == 404:  # Not found
                return None
            raise
    
    async def report_stolen_device(self, device_info: Dict[str, Any]) -> bool:
        """
        Report a device as stolen to law enforcement databases.
        
        Args:
            device_info: Dictionary containing device information
            
        Returns:
            True if the report was successful, False otherwise
        """
        try:
            endpoint = "devices/report-stolen"
            
            # Prepare report data
            report_data = {
                'officer_id': self.officer_id,
                'agency_id': self.agency_id,
                'case_number': self.case_number or f"AUTO-{int(datetime.utcnow().timestamp())}",
                'timestamp': datetime.utcnow().isoformat(),
                'device': {
                    'type': device_info.get('type'),
                    'manufacturer': device_info.get('manufacturer'),
                    'model': device_info.get('model'),
                    'imei': device_info.get('imei'),
                    'meid': device_info.get('meid'),
                    'serial_number': device_info.get('serial_number'),
                    'color': device_info.get('color'),
                    'description': device_info.get('description')
                },
                'incident': {
                    'date': device_info.get('incident_date', datetime.utcnow().isoformat()),
                    'location': device_info.get('incident_location'),
                    'report_number': device_info.get('report_number'),
                    'description': device_info.get('incident_description')
                },
                'owner': {
                    'name': device_info.get('owner_name'),
                    'contact': device_info.get('owner_contact'),
                    'email': device_info.get('owner_email'),
                    'phone': device_info.get('owner_phone')
                }
            }
            
            response = await self.post(endpoint, data=report_data)
            
            # Log the report
            self._log_audit_event(
                event_type='stolen_device_report',
                status='success' if response.get('success') else 'failed',
                details={
                    'case_number': report_data['case_number'],
                    'officer_id': self.officer_id,
                    'device_type': report_data['device']['type'],
                    'device_identifiers': {
                        k: self._anonymize_id(v) 
                        for k, v in report_data['device'].items() 
                        if k in ['imei', 'meid', 'serial_number'] and v
                    },
                    'incident_date': report_data['incident']['date']
                }
            )
            
            return response.get('success', False)
            
        except Exception as e:
            self._log_audit_event(
                event_type='stolen_device_report',
                status='error',
                details={
                    'error': str(e),
                    'officer_id': self.officer_id,
                    'case_number': self.case_number
                }
            )
            raise
    
    async def track_device(self, identifier: str, identifier_type: str = 'imei') -> Optional[Dict[str, Any]]:
        """
        Track a device's current or last known location.
        
        Args:
            identifier: The device identifier (IMEI, MEID, serial number, etc.)
            identifier_type: Type of identifier ('imei', 'meid', 'serial')
            
        Returns:
            Dictionary containing tracking information or None if not available
        """
        # Check warrant if required
        if self.require_warrant:
            warrant = await self.check_warrant(identifier_type, identifier)
            if not warrant.get('authorized'):
                return None
        
        try:
            endpoint = f"tracking/{identifier_type}/{identifier}"
            params = {
                'officer_id': self.officer_id,
                'agency_id': self.agency_id,
                'case_number': self.case_number
            }
            
            response = await self.get(endpoint, params=params)
            
            if not response:
                return None
            
            # Log the tracking request
            self._log_audit_event(
                event_type='device_tracking',
                status='success',
                details={
                    'identifier_type': identifier_type,
                    'identifier': self._anonymize_id(identifier),
                    'officer_id': self.officer_id,
                    'case_number': self.case_number,
                    'has_location': 'location' in response
                }
            )
            
            return self._normalize_tracking_response(response)
            
        except ApiError as e:
            self._log_audit_event(
                event_type='device_tracking',
                status='error',
                details={
                    'identifier_type': identifier_type,
                    'identifier': self._anonymize_id(identifier),
                    'officer_id': self.officer_id,
                    'error': str(e)
                }
            )
            
            if e.status_code == 404:  # Not found
                return None
            raise
    
    def _normalize_device_response(self, response: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize the device information response."""
        return {
            'device_id': response.get('device_id'),
            'type': response.get('device_type', 'unknown'),
            'manufacturer': response.get('manufacturer'),
            'model': response.get('model'),
            'imei': response.get('imei'),
            'meid': response.get('meid'),
            'serial_number': response.get('serial_number'),
            'reported_stolen': response.get('is_stolen', False),
            'report_date': self._parse_timestamp(response.get('report_date')),
            'reporting_agency': response.get('reporting_agency'),
            'report_id': response.get('report_id'),
            'last_seen': self._parse_timestamp(response.get('last_seen')),
            'last_known_location': response.get('last_known_location'),
            'status': response.get('status', 'unknown'),
            'risk_score': response.get('risk_score', 0),
            'warnings': response.get('warnings', []),
            'metadata': response.get('metadata', {})
        }
    
    def _normalize_tracking_response(self, response: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize the tracking response."""
        return {
            'device_id': response.get('device_id'),
            'status': response.get('status', 'unknown'),
            'last_updated': self._parse_timestamp(response.get('timestamp')),
            'location': response.get('location'),
            'accuracy': response.get('accuracy'),
            'source': response.get('source'),
            'carrier': response.get('carrier'),
            'network': response.get('network'),
            'battery_level': response.get('battery_level'),
            'battery_status': response.get('battery_status'),
            'is_roaming': response.get('is_roaming'),
            'metadata': response.get('metadata', {})
        }
    
    def _anonymize_id(self, identifier: str) -> str:
        """Anonymize sensitive identifiers for logging."""
        if not identifier:
            return ''
            
        # Keep first and last 2 characters, replace middle with *
        if len(identifier) <= 4:
            return '****'  # Too short to show anything
            
        return f"{identifier[:2]}...{identifier[-2:]}"
    
    def _log_audit_event(self, event_type: str, status: str, details: Dict[str, Any]) -> None:
        """Log an audit event."""
        event = {
            'timestamp': datetime.utcnow().isoformat(),
            'event_type': event_type,
            'status': status,
            'details': details,
            'session': {
                'officer_id': self.officer_id,
                'agency_id': self.agency_id,
                'case_number': self.case_number,
                'ip_address': '0.0.0.0'  # Would be set from request context in a web app
            }
        }
        
        # Add to in-memory log
        self._audit_log.append(event)
        
        # Optionally write to file
        if self.audit_log_path:
            try:
                import json
                with open(self.audit_log_path, 'a') as f:
                    f.write(json.dumps(event) + '\n')
            except Exception as e:
                logger.error(f"Failed to write to audit log: {e}")
        
        # Log to application logs as well
        logger.info(f"Audit: {event_type} - {status}", extra={
            'audit_event': event
        })
