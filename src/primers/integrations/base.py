"""
Base classes for API integrations.

Provides common functionality and interfaces for all API integrations.
"""

import logging
import aiohttp
import json
from typing import Dict, Any, Optional, Union, List
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import hashlib
import hmac
import base64

logger = logging.getLogger(__name__)

@dataclass
class ApiCredentials:
    """Container for API credentials."""
    api_key: Optional[str] = None
    api_secret: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    token: Optional[str] = None
    token_expires: Optional[datetime] = None
    extra: Dict[str, Any] = field(default_factory=dict)

class ApiError(Exception):
    """Base exception for API errors."""
    def __init__(self, message: str, status_code: Optional[int] = None, response: Any = None):
        self.message = message
        self.status_code = status_code
        self.response = response
        super().__init__(self.message)

class RateLimitExceededError(ApiError):
    """Raised when API rate limit is exceeded."""
    def __init__(self, message: str = "API rate limit exceeded", retry_after: Optional[int] = None):
        self.retry_after = retry_after
        super().__init__(f"{message}. Retry after: {retry_after}s" if retry_after else message)

class AuthenticationError(ApiError):
    """Raised when authentication fails."""
    pass

class BaseApiClient:
    """Base class for API clients with common functionality."""
    
    def __init__(
        self,
        base_url: str,
        credentials: Optional[ApiCredentials] = None,
        timeout: int = 30,
        max_retries: int = 3,
        rate_limit: int = 10,
        rate_period: int = 60,
    ):
        """Initialize the API client.
        
        Args:
            base_url: Base URL for the API
            credentials: API credentials
            timeout: Request timeout in seconds
            max_retries: Maximum number of retries for failed requests
            rate_limit: Maximum number of requests per rate period
            rate_period: Rate limit period in seconds
        """
        self.base_url = base_url.rstrip('/')
        self.credentials = credentials or ApiCredentials()
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.max_retries = max_retries
        self.rate_limit = rate_limit
        self.rate_period = rate_period
        self._session = None
        self._rate_limiter = {}
    
    @property
    def session(self) -> aiohttp.ClientSession:
        """Get or create an aiohttp session."""
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=self.timeout,
                headers={
                    'User-Agent': 'Primers-Security/1.0',
                    'Accept': 'application/json',
                    'Content-Type': 'application/json'
                }
            )
        return self._session
    
    async def close(self):
        """Close the HTTP session."""
        if self._session and not self._session.closed:
            await self._session.close()
    
    async def __aenter__(self):
        """Async context manager entry."""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close()
    
    def _check_rate_limit(self, endpoint: str = 'default') -> bool:
        """Check if we're about to exceed the rate limit."""
        now = datetime.utcnow()
        window_start = now - timedelta(seconds=self.rate_period)
        
        # Clean up old entries
        if endpoint in self._rate_limiter:
            self._rate_limiter[endpoint] = [
                ts for ts in self._rate_limiter[endpoint]
                if ts > window_start
            ]
        else:
            self._rate_limiter[endpoint] = []
        
        # Check if we can make another request
        if len(self._rate_limiter[endpoint]) >= self.rate_limit:
            oldest_request = self._rate_limiter[endpoint][0]
            retry_after = (oldest_request - window_start).total_seconds()
            raise RateLimitExceededError(retry_after=int(retry_after) + 1)
        
        return True
    
    def _update_rate_limit(self, endpoint: str = 'default') -> None:
        """Update rate limit counters."""
        if endpoint not in self._rate_limiter:
            self._rate_limiter[endpoint] = []
        self._rate_limiter[endpoint].append(datetime.utcnow())
    
    def _sign_request(self, method: str, path: str, params: Optional[dict] = None, 
                     data: Optional[dict] = None) -> Dict[str, str]:
        """Sign a request with HMAC-SHA256."""
        if not self.credentials.api_secret:
            return {}
        
        # Sort parameters alphabetically
        params = params or {}
        data = data or {}
        
        # Create signature payload
        timestamp = str(int(datetime.utcnow().timestamp()))
        payload = f"{method.upper()}\n{path}\n{json.dumps(params, sort_keys=True)}\n{json.dumps(data, sort_keys=True)}\n{timestamp}"
        
        # Generate signature
        signature = hmac.new(
            self.credentials.api_secret.encode('utf-8'),
            payload.encode('utf-8'),
            hashlib.sha256
        ).digest()
        
        return {
            'X-API-Key': self.credentials.api_key,
            'X-Timestamp': timestamp,
            'X-Signature': base64.b64encode(signature).decode('utf-8')
        }
    
    async def _request(
        self,
        method: str,
        endpoint: str,
        params: Optional[dict] = None,
        data: Optional[dict] = None,
        headers: Optional[dict] = None,
        authenticated: bool = True,
        rate_limit_key: Optional[str] = None
    ) -> Union[dict, list, None]:
        """Make an HTTP request with error handling and retries."""
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        headers = headers or {}
        
        # Add authentication
        if authenticated and self.credentials:
            if self.credentials.token:
                headers['Authorization'] = f"Bearer {self.credentials.token}"
            elif self.credentials.api_key and self.credentials.api_secret:
                auth_headers = self._sign_request(method, f"/{endpoint.lstrip('/')}", params, data)
                headers.update(auth_headers)
        
        # Check rate limit
        self._check_rate_limit(rate_limit_key or endpoint)
        
        # Make the request with retries
        last_error = None
        for attempt in range(self.max_retries + 1):
            try:
                async with self.session.request(
                    method=method,
                    url=url,
                    params=params,
                    json=data,
                    headers=headers,
                    allow_redirects=True
                ) as response:
                    # Update rate limit counter
                    self._update_rate_limit(rate_limit_key or endpoint)
                    
                    # Handle response
                    if response.status == 200:
                        if response.content_type == 'application/json':
                            return await response.json()
                        return await response.text()
                    
                    # Handle errors
                    error_message = f"API request failed with status {response.status}"
                    
                    if response.status == 401:
                        # Try to refresh token if possible
                        if attempt == 0 and hasattr(self, 'refresh_token'):
                            await self.refresh_token()
                            continue
                        raise AuthenticationError("Authentication failed. Please check your credentials.")
                    
                    if response.status == 429:  # Rate limited
                        retry_after = int(response.headers.get('Retry-After', '60'))
                        raise RateLimitExceededError(
                            f"Rate limit exceeded for {url}",
                            retry_after=retry_after
                        )
                    
                    # Try to get error details from response
                    try:
                        error_data = await response.json()
                        error_message = error_data.get('error', error_data.get('message', error_message))
                    except:
                        error_text = await response.text()
                        if error_text:
                            error_message = f"{error_message}: {error_text}"
                    
                    raise ApiError(error_message, status_code=response.status, response=response)
            
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                last_error = e
                if attempt < self.max_retries:
                    wait_time = (2 ** attempt) * 0.5  # Exponential backoff
                    logger.warning(
                        f"Request failed (attempt {attempt + 1}/{self.max_retries}): {e}. "
                        f"Retrying in {wait_time:.1f}s..."
                    )
                    await asyncio.sleep(wait_time)
                continue
        
        # If we get here, all retries failed
        raise ApiError(f"Request failed after {self.max_retries} attempts: {last_error}")
    
    async def get(self, endpoint: str, **kwargs) -> Union[dict, list, None]:
        """Make a GET request."""
        return await self._request('GET', endpoint, **kwargs)
    
    async def post(self, endpoint: str, **kwargs) -> Union[dict, list, None]:
        """Make a POST request."""
        return await self._request('POST', endpoint, **kwargs)
    
    async def put(self, endpoint: str, **kwargs) -> Union[dict, list, None]:
        """Make a PUT request."""
        return await self._request('PUT', endpoint, **kwargs)
    
    async def delete(self, endpoint: str, **kwargs) -> Union[dict, list, None]:
        """Make a DELETE request."""
        return await self._request('DELETE', endpoint, **kwargs)
