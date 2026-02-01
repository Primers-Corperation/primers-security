"""
Device Tracker Implementation

Core device tracking functionality for Primers Security.
"""

import logging
import asyncio
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Any, Union

logger = logging.getLogger(__name__)

@dataclass
class DeviceInfo:
    """Container for device information."""
    identifiers: Dict[str, str] = field(default_factory=dict)
    type: str = "unknown"
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    os: Optional[str] = None
    os_version: Optional[str] = None
    status: str = "unknown"
    last_seen: Optional[datetime] = None
    risk_score: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class Location:
    """Container for location information."""
    latitude: float
    longitude: float
    accuracy: Optional[float] = None
    altitude: Optional[float] = None
    timestamp: Optional[datetime] = None
    source: Optional[str] = None
    is_approximate: bool = True
    confidence: float = 0.8
    address: Optional[Dict[str, str]] = None

@dataclass
class TrackingResult:
    """Container for device tracking results."""
    success: bool = False
    device_info: Optional[DeviceInfo] = None
    location: Optional[Location] = None
    carrier_info: Optional[Dict[str, Any]] = None
    law_enforcement_info: Optional[Dict[str, Any]] = None
    threat_indicators: List[Dict[str, Any]] = field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "low"
    metadata: Dict[str, Any] = field(default_factory=dict)
    sources: List[str] = field(default_factory=list)
    error: Optional[str] = None

class DeviceTracker:
    """Main class for device tracking functionality."""
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the device tracker."""
        self.config = config or {}
        self.carrier_api = None
        self.leo_api = None
        self.offline_tracker = None
        self.session = None
        
        # Initialize APIs if configured
        if self.config.get('carrier_api', {}).get('enabled', False):
            from primers.integrations.device.carrier import CarrierAPI
            self.carrier_api = CarrierAPI(self.config['carrier_api'])
            
        if self.config.get('law_enforcement', {}).get('enabled', False):
            from primers.integrations.device.law_enforcement import LawEnforcementAPI
            self.leo_api = LawEnforcementAPI(self.config['law_enforcement'])
            
        if self.config.get('offline_tracking', {}).get('enabled', False):
            from primers.integrations.device.offline import OfflineTracker
            self.offline_tracker = OfflineTracker(self.config['offline_tracking'])
    
    async def __aenter__(self):
        """Async context manager entry."""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        if self.session:
            await self.session.close()
    
    async def track_device(
        self,
        identifier: str,
        identifier_type: str = 'imei',
        include_location: bool = True,
        include_device_info: bool = True,
        include_risk_assessment: bool = True
    ) -> Dict[str, Any]:
        """
        Track a device using available data sources.
        
        Args:
            identifier: The device identifier (IMEI, MEID, serial number, etc.)
            identifier_type: Type of identifier ('imei', 'meid', 'serial')
            include_location: Whether to include location data in the results
            include_device_info: Whether to include device information
            include_risk_assessment: Whether to include risk assessment
            
        Returns:
            Dict containing the tracking results
        """
        result = {
            'success': False,
            'identifier': identifier,
            'identifier_type': identifier_type,
            'device_info': None,
            'location': None,
            'carrier_info': None,
            'law_enforcement_info': None,
            'threat_indicators': [],
            'risk_score': 0,
            'risk_level': 'low',
            'sources': [],
            'metadata': {}
        }
        
        try:
            # Track using all available methods in parallel
            tasks = []
            
            if self.carrier_api:
                tasks.append(self._track_via_carrier(identifier, identifier_type))
            
            if self.leo_api:
                tasks.append(self._track_via_leo(identifier, identifier_type))
            
            if self.offline_tracker:
                tasks.append(self._track_via_offline(identifier, identifier_type))
            
            # Wait for all tracking tasks to complete
            if tasks:
                results = await asyncio.gather(*tasks, return_exceptions=True)
                
                # Process results
                for r in results:
                    if isinstance(r, dict) and r.get('success'):
                        # Update device info
                        if 'device_info' in r and r['device_info']:
                            if not result['device_info']:
                                result['device_info'] = r['device_info']
                            else:
                                result['device_info'].update(r['device_info'])
                        
                        # Update location if more accurate
                        if 'location' in r and r['location']:
                            if not result['location'] or (
                                'accuracy' in r['location'] and 
                                (not result['location'].get('accuracy') or 
                                 r['location']['accuracy'] < result['location'].get('accuracy', float('inf')))
                            ):
                                result['location'] = r['location']
                        
                        # Merge other data
                        for field in ['carrier_info', 'law_enforcement_info', 'threat_indicators', 'sources']:
                            if field in r and r[field]:
                                if field == 'threat_indicators':
                                    result[field].extend(r[field])
                                elif field == 'sources':
                                    result[field] = list(set(result[field] + r[field]))
                                else:
                                    result[field] = r[field]
            
            # Calculate risk score if needed
            if include_risk_assessment:
                result['risk_score'] = self._calculate_risk_score(result)
                result['risk_level'] = self._get_risk_level(result['risk_score'])
            
            result['success'] = True
            
        except Exception as e:
            logger.error(f"Error tracking device: {str(e)}", exc_info=True)
            result['error'] = str(e)
            result['success'] = False
        
        return result
    
    async def _track_via_carrier(
        self,
        identifier: str,
        identifier_type: str
    ) -> Dict[str, Any]:
        """Track a device using carrier network data."""
        if not self.carrier_api:
            return {'success': False}
        
        try:
            result = await self.carrier_api.get_device_info(identifier, identifier_type)
            if result.get('success'):
                result['sources'] = ['carrier_network']
            return result
        except Exception as e:
            logger.error(f"Error tracking via carrier: {str(e)}", exc_info=True)
            return {'success': False, 'error': str(e)}
    
    async def _track_via_leo(
        self,
        identifier: str,
        identifier_type: str
    ) -> Dict[str, Any]:
        """Track a device using law enforcement databases."""
        if not self.leo_api:
            return {'success': False}
        
        try:
            result = await self.leo_api.query_device(identifier, identifier_type)
            if result.get('success'):
                result['sources'] = ['law_enforcement']
            return result
        except Exception as e:
            logger.error(f"Error tracking via law enforcement: {str(e)}", exc_info=True)
            return {'success': False, 'error': str(e)}
    
    async def _track_via_offline(
        self,
        identifier: str,
        identifier_type: str
    ) -> Dict[str, Any]:
        """Track a device using offline finding services."""
        if not self.offline_tracker:
            return {'success': False}
        
        try:
            result = await self.offline_tracker.locate_device(identifier, identifier_type)
            if result.get('success'):
                result['sources'] = ['offline_tracking']
            return result
        except Exception as e:
            logger.error(f"Error tracking via offline services: {str(e)}", exc_info=True)
            return {'success': False, 'error': str(e)}
    
    def _calculate_risk_score(self, result: Dict[str, Any]) -> float:
        """Calculate a risk score based on available data."""
        risk_score = 0.0
        
        # Base risk factors
        if result.get('law_enforcement_info', {}).get('warrant_issued', False):
            risk_score += 80
        if result.get('law_enforcement_info', {}).get('stolen_reported', False):
            risk_score += 60
        
        # Threat indicators
        for indicator in result.get('threat_indicators', []):
            severity = indicator.get('severity', 'medium').lower()
            risk_score += {
                'high': 30,
                'medium': 15,
                'low': 5
            }.get(severity, 0)
        
        # Cap at 100
        return min(100.0, max(0.0, risk_score))
    
    def _get_risk_level(self, score: float) -> str:
        """Convert risk score to risk level."""
        if score >= 70:
            return 'high'
        elif score >= 30:
            return 'medium'
        return 'low'
