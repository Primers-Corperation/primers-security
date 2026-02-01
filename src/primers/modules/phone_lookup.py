"""
Phone Lookup Module for Primers Security

Provides phone number analysis and lookup capabilities, including carrier information,
location data, and risk assessment.
"""

import re
import logging
import asyncio
from typing import Dict, List, Optional, Any, Union
from dataclasses import dataclass, field
from datetime import datetime
import aiohttp
from ..integrations import carrier_apis, law_enforcement, offline_tracking

logger = logging.getLogger(__name__)

@dataclass
class PhoneLookupResult:
    """Container for phone lookup results."""
    number: str
    valid: bool = False
    carrier: Optional[Dict[str, str]] = None
    location: Optional[Dict[str, Any]] = None
    risk_score: float = 0.0
    risk_reasons: List[str] = field(default_factory=list)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)

class PhoneLookup:
    """Main class for phone number lookup and analysis."""
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the phone lookup module."""
        self.config = config or {}
        self.session = None
        self.carrier_api = None
        self.leo_api = None
        self.offline_tracker = None
        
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
    
    @staticmethod
    def normalize_phone_number(phone_number: str) -> str:
        """Normalize phone number to E.164 format."""
        # Remove all non-digit characters
        digits = re.sub(r'\D', '', phone_number)
        
        # Handle international numbers (starting with +)
        if phone_number.startswith('+'):
            return f"+{digits}"
            
        # Handle local numbers (add default country code if needed)
        if len(digits) == 10:  # US/Canada format
            return f"+1{digits}"
            
        return f"+{digits}"
    
    async def lookup(self, phone_number: str) -> PhoneLookupResult:
        ""
        Look up information about a phone number.
        
        Args:
            phone_number: The phone number to look up
            
        Returns:
            PhoneLookupResult containing the lookup results
        """
        # Normalize the phone number
        normalized = self.normalize_phone_number(phone_number)
        result = PhoneLookupResult(number=normalized)
        
        try:
            # Run all lookups in parallel
            tasks = []
            
            if self.carrier_api:
                tasks.append(self._lookup_carrier(normalized))
                
            if self.leo_api:
                tasks.append(self._lookup_leo(normalized))
                
            if self.offline_tracker:
                tasks.append(self._lookup_offline(normalized))
            
            # Gather all results
            if tasks:
                results = await asyncio.gather(*tasks, return_exceptions=True)
                
                # Process results
                for res in results:
                    if isinstance(res, Exception):
                        logger.warning(f"Lookup failed: {res}")
                        continue
                        
                    if not res:
                        continue
                        
                    # Merge results
                    if res.carrier and not result.carrier:
                        result.carrier = res.carrier
                        
                    if res.location and not result.location:
                        result.location = res.location
                        
                    result.risk_score = max(result.risk_score, res.risk_score)
                    result.risk_reasons.extend(res.risk_reasons)
                    
                    # Merge raw data
                    result.raw_data.update(res.raw_data)
            
            # Set valid flag if we have any data
            result.valid = any([result.carrier, result.location, result.risk_score > 0])
            
        except Exception as e:
            logger.error(f"Error during phone lookup: {e}", exc_info=True)
            raise
        
        return result
    
    async def _lookup_carrier(self, phone_number: str) -> PhoneLookupResult:
        """Look up carrier information for a phone number."""
        result = PhoneLookupResult(number=phone_number)
        
        if not self.carrier_api:
            return result
            
        try:
            data = await self.carrier_api.lookup(phone_number)
            if not data:
                return result
                
            result.valid = data.get('valid', False)
            result.carrier = {
                'name': data.get('carrier_name'),
                'type': data.get('line_type'),
                'country': data.get('country_name'),
                'country_code': data.get('country_code')
            }
            
            if 'location' in data:
                result.location = {
                    'country': data.get('country_name'),
                    'region': data.get('region_name'),
                    'city': data.get('city'),
                    'zip_code': data.get('zip_code'),
                    'timezone': data.get('time_zone'),
                    'coordinates': {
                        'latitude': data.get('latitude'),
                        'longitude': data.get('longitude')
                    }
                }
            
            result.raw_data['carrier'] = data
            
        except Exception as e:
            logger.error(f"Carrier lookup failed: {e}", exc_info=True)
        
        return result
    
    async def _lookup_leo(self, phone_number: str) -> PhoneLookupResult:
        """Look up law enforcement information for a phone number."""
        result = PhoneLookupResult(number=phone_number)
        
        if not self.leo_api:
            return result
            
        try:
            data = await self.leo_api.check_number(phone_number)
            if not data:
                return result
                
            result.valid = True
            
            # Add risk assessment
            if 'risk_score' in data:
                result.risk_score = max(result.risk_score, data['risk_score'] / 100.0)
                
            if 'warnings' in data:
                result.risk_reasons.extend(data['warnings'])
            
            result.raw_data['law_enforcement'] = data
            
        except Exception as e:
            logger.error(f"Law enforcement lookup failed: {e}", exc_info=True)
        
        return result
    
    async def _lookup_offline(self, phone_number: str) -> PhoneLookupResult:
        """Look up offline tracking information for a phone number."""
        result = PhoneLookupResult(number=phone_number)
        
        if not self.offline_tracker:
            return result
            
        try:
            data = await self.offline_tracker.find_device(phone_number, 'phone')
            if not data or not data.get('success'):
                return result
                
            result.valid = True
            
            # Process location data if available
            if 'location' in data:
                result.location = {
                    'coordinates': {
                        'latitude': data['location'].get('latitude'),
                        'longitude': data['location'].get('longitude')
                    },
                    'accuracy': data['location'].get('accuracy'),
                    'timestamp': data['location'].get('timestamp')
                }
            
            # Add device information
            if 'device' in data:
                result.raw_data['device'] = data['device']
            
            result.raw_data['offline_tracking'] = data
            
        except Exception as e:
            logger.error(f"Offline tracking lookup failed: {e}", exc_info=True)
        
        return result
