"""
Device Tracker Module for Primers Security

Provides device tracking capabilities using multiple data sources including
carrier networks, law enforcement databases, and offline finding services.
"""

import logging
import asyncio
from typing import Dict, List, Optional, Any, Union
from dataclasses import dataclass, field
from datetime import datetime
import aiohttp
from ..integrations import carrier_apis, law_enforcement, offline_tracking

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
    source: str = "unknown"
    methods_used: List[str] = field(default_factory=list)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)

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
            self.carrier_api = carrier_apis.CarrierAPI(self.config['carrier_api'])
            
        if self.config.get('law_enforcement', {}).get('enabled', False):
            self.leo_api = law_enforcement.LawEnforcementAPI(self.config['law_enforcement'])
            
        if self.config.get('offline_tracking', {}).get('enabled', False):
            self.offline_tracker = offline_tracking.OfflineTracker(self.config['offline_tracking'])
    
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
    ) -> TrackingResult:
        """
        Track a device using available data sources.
        
        Args:
            identifier: The device identifier (IMEI, MEID, serial number, etc.)
            identifier_type: Type of identifier ('imei', 'meid', 'serial')
            include_location: Whether to include location data in the results
            include_device_info: Whether to include device information
            include_risk_assessment: Whether to include risk assessment
            
        Returns:
            TrackingResult containing the tracking results
        """
        result = TrackingResult()
        result.methods_used = []
        
        try:
            # Run all tracking methods in parallel
            tasks = []
            
            if self.carrier_api and include_device_info:
                tasks.append(self._track_via_carrier(identifier, identifier_type))
                
            if self.leo_api and include_risk_assessment:
                tasks.append(self._track_via_leo(identifier, identifier_type))
                
            if self.offline_tracker and include_location:
                tasks.append(self._track_via_offline(identifier, identifier_type))
            
            # Gather all results
            if tasks:
                results = await asyncio.gather(*tasks, return_exceptions=True)
                
                # Process results
                for res in results:
                    if isinstance(res, Exception):
                        logger.warning(f"Tracking method failed: {res}")
                        continue
                        
                    if not res or not res.success:
                        continue
                    
                    # Merge device info
                    if res.device_info and (result.device_info is None or res.device_info.last_seen > result.device_info.last_seen):
                        result.device_info = res.device_info
                    
                    # Merge location
                    if res.location and (result.location is None or res.location.timestamp > result.location.timestamp):
                        result.location = res.location
                    
                    # Update risk score
                    if res.device_info and res.device_info.risk_score > result.device_info.risk_score:
                        result.device_info.risk_score = res.device_info.risk_score
                    
                    # Update methods used
                    result.methods_used.extend(res.methods_used)
                    
                    # Merge raw data
                    result.raw_data.update(res.raw_data)
            
            # Set success flag if we have any data
            result.success = any([result.device_info, result.location])
            
        except Exception as e:
            logger.error(f"Error during device tracking: {e}", exc_info=True)
            raise
        
        return result
    
    async def _track_via_carrier(
        self,
        identifier: str,
        identifier_type: str
    ) -> TrackingResult:
        """Track a device using carrier network data."""
        result = TrackingResult(source="carrier")
        
        if not self.carrier_api:
            return result
            
        try:
            # Get device status
            status = await self.carrier_api.get_device_status(identifier, identifier_type)
            if not status:
                return result
            
            # Get device details
            details = await self.carrier_api.get_device_details(identifier, identifier_type)
            
            # Get location if available
            location_data = None
            if status.get('location_available', False):
                location_data = await self.carrier_api.get_device_location(identifier, identifier_type)
            
            # Build device info
            result.device_info = DeviceInfo(
                identifiers={
                    identifier_type: identifier,
                    'imsi': details.get('imsi'),
                    'msisdn': details.get('msisdn')
                },
                manufacturer=details.get('manufacturer'),
                model=details.get('model'),
                type=details.get('type', 'mobile'),
                os=details.get('os'),
                os_version=details.get('os_version'),
                status=status.get('status', 'unknown'),
                last_seen=status.get('last_seen'),
                metadata={
                    'carrier': status.get('carrier'),
                    'network': status.get('network', {}),
                    'roaming': status.get('roaming', False)
                }
            )
            
            # Add location if available
            if location_data:
                result.location = Location(
                    latitude=location_data['latitude'],
                    longitude=location_data['longitude'],
                    accuracy=location_data.get('accuracy'),
                    timestamp=location_data.get('timestamp'),
                    source=f"{status.get('carrier', 'carrier')}_network",
                    is_approximate=location_data.get('is_approximate', True),
                    confidence=location_data.get('confidence', 0.7)
                )
            
            result.methods_used.append('carrier_network')
            result.raw_data['carrier'] = {
                'status': status,
                'details': details,
                'location': location_data
            }
            result.success = True
            
        except Exception as e:
            logger.error(f"Carrier tracking failed: {e}", exc_info=True)
        
        return result
    
    async def _track_via_leo(
        self,
        identifier: str,
        identifier_type: str
    ) -> TrackingResult:
        """Track a device using law enforcement databases."""
        result = TrackingResult(source="law_enforcement")
        
        if not self.leo_api:
            return result
            
        try:
            # Check if device is reported stolen
            leo_data = await self.leo_api.check_device(identifier, identifier_type)
            if not leo_data:
                return result
            
            # Create device info with LEO data
            result.device_info = DeviceInfo(
                identifiers={identifier_type: identifier},
                type=leo_data.get('device_type', 'unknown'),
                manufacturer=leo_data.get('manufacturer'),
                model=leo_data.get('model'),
                status='stolen' if leo_data.get('reported_stolen') else 'active',
                last_seen=leo_data.get('last_seen'),
                risk_score=leo_data.get('risk_score', 0.0) / 100.0,
                metadata={
                    'reported_stolen': leo_data.get('reported_stolen', False),
                    'report_id': leo_data.get('report_id'),
                    'reporting_agency': leo_data.get('reporting_agency'),
                    'report_date': leo_data.get('report_date')
                }
            )
            
            # Add location if available
            if 'last_known_location' in leo_data:
                loc = leo_data['last_known_location']
                result.location = Location(
                    latitude=loc['latitude'],
                    longitude=loc['longitude'],
                    accuracy=loc.get('accuracy'),
                    timestamp=loc.get('timestamp'),
                    source=f"leo_{leo_data.get('reporting_agency', 'unknown').lower()}",
                    is_approximate=loc.get('is_approximate', False),
                    confidence=loc.get('confidence', 0.9)
                )
            
            result.methods_used.append('law_enforcement')
            result.raw_data['law_enforcement'] = leo_data
            result.success = True
            
        except Exception as e:
            logger.error(f"Law enforcement tracking failed: {e}", exc_info=True)
        
        return result
    
    async def _track_via_offline(
        self,
        identifier: str,
        identifier_type: str
    ) -> TrackingResult:
        """Track a device using offline finding services."""
        result = TrackingResult(source="offline_network")
        
        if not self.offline_tracker:
            return result
            
        try:
            # Try to find the device on offline networks
            offline_result = await self.offline_tracker.find_device(identifier, identifier_type)
            if not offline_result or not offline_result.get('success'):
                return result
            
            # Get the most recent location
            locations = offline_result.get('location_history', [])
            if not locations:
                return result
                
            # Sort by timestamp (newest first)
            locations.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
            latest_location = locations[0]
            
            # Create device info
            result.device_info = DeviceInfo(
                identifiers={identifier_type: identifier},
                type=offline_result.get('device_type', 'unknown'),
                manufacturer=offline_result.get('manufacturer'),
                model=offline_result.get('model'),
                status=offline_result.get('status', 'offline'),
                last_seen=latest_location.get('timestamp'),
                metadata={
                    'battery_level': offline_result.get('battery_level'),
                    'battery_status': offline_result.get('battery_status'),
                    'network': offline_result.get('network')
                }
            )
            
            # Add location
            result.location = Location(
                latitude=latest_location['latitude'],
                longitude=latest_location['longitude'],
                accuracy=latest_location.get('accuracy'),
                timestamp=latest_location.get('timestamp'),
                source=f"offline_{offline_result.get('network', 'unknown')}",
                is_approximate=latest_location.get('is_approximate', True),
                confidence=latest_location.get('confidence', 0.7)
            )
            
            result.methods_used.append(f"offline_{offline_result.get('network', 'unknown')}")
            result.raw_data['offline_tracking'] = offline_result
            result.success = True
            
        except Exception as e:
            logger.error(f"Offline tracking failed: {e}", exc_info=True)
        
        return result
