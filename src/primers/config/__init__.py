"""
Configuration management for Primers Security.
"""

import os
import yaml
from pathlib import Path
from typing import Dict, Any, Optional

# Default configuration
DEFAULT_CONFIG = {
    'general': {
        'log_level': 'INFO',
        'max_retries': 3,
        'timeout': 30,
    },
    'carrier_api': {
        'enabled': False,
        'api_key': None,
        'api_secret': None,
        'endpoint': 'https://api.carrier.example.com/v1',
    },
    'law_enforcement': {
        'enabled': False,
        'api_key': None,
        'endpoint': 'https://api.leo.example.com/v1',
        'agency_id': None,
        'officer_id': None,
    },
    'offline_tracking': {
        'enabled': True,
        'scan_interval': 300,
        'max_offline_duration': 86400,
    },
    'kali_tools': {
        'nmap_path': '/usr/bin/nmap',
        'aircrack_path': '/usr/bin/aircrack-ng',
        'bettercap_path': '/usr/bin/bettercap',
        'metasploit_path': '/usr/bin/msfconsole',
    },
    'output': {
        'default_format': 'json',
        'save_location': str(Path.home() / '.primers' / 'output'),
    },
}

def get_config_path() -> Path:
    """Get the path to the config file."""
    config_dir = Path.home() / '.primers'
    config_dir.mkdir(exist_ok=True)
    return config_dir / 'config.yaml'

def load_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    """Load configuration from file or create default."""
    if config_path is None:
        config_path = get_config_path()
    else:
        config_path = Path(config_path)
    
    # Create default config if it doesn't exist
    if not config_path.exists():
        save_config(DEFAULT_CONFIG, config_path)
        return DEFAULT_CONFIG
    
    # Load existing config
    try:
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f) or {}
        
        # Merge with defaults
        return {**DEFAULT_CONFIG, **config}
    except Exception as e:
        print(f"Error loading config: {e}")
        return DEFAULT_CONFIG

def save_config(config: Dict[str, Any], config_path: Optional[str] = None) -> None:
    """Save configuration to file."""
    if config_path is None:
        config_path = get_config_path()
    else:
        config_path = Path(config_path)
    
    # Create parent directories if they don't exist
    config_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(config_path, 'w') as f:
        yaml.safe_dump(config, f, default_flow_style=False)

def get_config_value(key: str, default: Any = None) -> Any:
    """Get a configuration value by dot notation key."""
    config = load_config()
    keys = key.split('.')
    value = config
    
    try:
        for k in keys:
            value = value[k]
        return value
    except (KeyError, TypeError):
        return default
