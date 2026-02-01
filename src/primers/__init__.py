"""
Primers Security - Advanced OSINT and Security Analysis Tool

A comprehensive security analysis and OSINT tool with advanced tracking
and monitoring capabilities for security professionals.
"""

__version__ = "1.0.0"
__author__ = "Primers Security Team"
__email__ = "security@primers.xyz"

import os
import sys
import logging
from pathlib import Path
from typing import Dict, Any, Optional

# Configure package-level logger
logger = logging.getLogger(__name__)

# Default configuration
DEFAULT_CONFIG = {
    "general": {
        "log_level": "INFO",
        "log_file": "/var/log/primers-security/primers.log",
        "config_dir": "/etc/primers-security",
        "data_dir": "/var/lib/primers-security",
    },
    "modules": {
        "phone_lookup": {
            "enabled": True,
            "providers": ["numverify", "twilio_lookup", "abstractapi"],
        },
        "device_tracker": {
            "enabled": True,
            "providers": ["carrier", "offline_networks"],
        },
    },
}

class Config:
    """Configuration management for Primers Security."""
    
    _instance = None
    _initialized = False
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(Config, cls).__new__(cls)
        return cls._instance
    
    def __init__(self):
        if not self._initialized:
            self.config = DEFAULT_CONFIG.copy()
            self._load_config()
            self._setup_logging()
            self._initialized = True
    
    def _load_config(self) -> None:
        """Load configuration from file if it exists."""
        config_path = os.path.join(
            os.environ.get("PRIMERS_CONFIG_DIR", self.config["general"]["config_dir"]),
            "config.yaml"
        )
        
        try:
            import yaml
            if os.path.exists(config_path):
                with open(config_path, 'r') as f:
                    self._update_dict(self.config, yaml.safe_load(f) or {})
        except Exception as e:
            logger.warning(f"Failed to load config file: {e}")
    
    def _update_dict(self, d: Dict, u: Dict) -> Dict:
        """Recursively update a dictionary."""
        for k, v in u.items():
            if isinstance(v, dict):
                d[k] = self._update_dict(d.get(k, {}), v)
            else:
                d[k] = v
        return d
    
    def _setup_logging(self) -> None:
        """Configure logging based on the configuration."""
        log_level = getattr(
            logging, 
            self.config["general"].get("log_level", "INFO").upper(),
            logging.INFO
        )
        
        log_file = self.config["general"].get("log_file")
        
        # Create log directory if it doesn't exist
        if log_file:
            log_dir = os.path.dirname(log_file)
            if log_dir and not os.path.exists(log_dir):
                try:
                    os.makedirs(log_dir, exist_ok=True, mode=0o755)
                except OSError as e:
                    print(f"Warning: Failed to create log directory {log_dir}: {e}", file=sys.stderr)
                    log_file = None
        
        # Configure root logger
        logging.basicConfig(
            level=log_level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=(
                [logging.FileHandler(log_file)] if log_file else []
            ) + [logging.StreamHandler()]
        )
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get a configuration value by dot-notation key."""
        keys = key.split('.')
        val = self.config
        
        try:
            for k in keys:
                val = val[k]
            return val
        except (KeyError, TypeError):
            return default
    
    def set(self, key: str, value: Any) -> None:
        """Set a configuration value by dot-notation key."""
        keys = key.split('.')
        d = self.config
        
        for k in keys[:-1]:
            if k not in d or not isinstance(d[k], dict):
                d[k] = {}
            d = d[k]
        
        d[keys[-1]] = value
    
    def save(self) -> bool:
        """Save configuration to file."""
        config_dir = self.get("general.config_dir")
        config_path = os.path.join(config_dir, "config.yaml")
        
        try:
            # Ensure config directory exists
            os.makedirs(config_dir, exist_ok=True, mode=0o755)
            
            import yaml
            with open(config_path, 'w') as f:
                yaml.safe_dump(self.config, f, default_flow_style=False, sort_keys=False)
            
            # Set secure permissions
            os.chmod(config_path, 0o600)
            return True
        except Exception as e:
            logger.error(f"Failed to save configuration: {e}")
            return False

# Initialize configuration when module is imported
config = Config()

# Import core components after configuration is set up
from .cli import main  # noqa: E402
