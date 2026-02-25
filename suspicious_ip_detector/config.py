"""
Configuration Module

This module handles configuration management for the suspicious IP detector.
"""

import logging
import json
import os
from typing import Dict, Optional

class DetectorConfig:
    """
    Configuration manager for the suspicious IP detector.
    
    Attributes:
        config: Configuration dictionary
        logger: Logging instance
        config_file: Path to configuration file
    """
    
    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize the configuration manager.
        
        Args:
            config_file: Path to configuration file
        """
        self.logger = logging.getLogger(__name__)
        self.config_file = config_file or '/etc/suspicious_ip_detector.conf'
        self.config = self._load_default_config()
        
        # Load configuration from file if it exists
        if os.path.exists(self.config_file):
            self.load_config()
        else:
            self.save_config()
        
        self.logger.info(f"Configuration loaded from {self.config_file}")
    
    def _load_default_config(self) -> Dict:
        """Load default configuration."""
        return {
            'global': {
                'suspicion_threshold': 70,
                'log_level': 'INFO',
                'log_file': '/var/log/suspicious_ip_detector.log'
            },
            'threat_intel': {
                'local_db': '/var/lib/threat_intel.db',
                'external_sources': [
                    {
                        'name': 'AbuseIPDB',
                        'url': 'https://api.abuseipdb.com/api/v2/check',
                        'type': 'abuseipdb',
                        'headers': {
                            'Key': 'YOUR_API_KEY',
                            'Accept': 'application/json'
                        }
                    },
                    {
                        'name': 'AlienVault OTX',
                        'url': 'https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}',
                        'type': 'alienvault'
                    }
                ]
            },
            'behavior_analysis': {
                'db_path': '/var/log/ip_monitor.db',
                'port_scan_time_window': 5,
                'port_scan_threshold': 15,
                'exfiltration_time_window': 60,
                'exfiltration_size_threshold': 1048576,
                'exfiltration_duration_threshold': 300,
                'ddos_time_window': 1,
                'ddos_connection_threshold': 100,
                'c2_time_window': 60,
                'c2_interval_threshold': 0.8,
                'behavior_time_window': 60
            },
            'connection_patterns': {
                'db_path': '/var/log/ip_monitor.db',
                'connection_rate_window': 60,
                'connection_rate_threshold': 3.0,
                'port_distribution_window': 60,
                'port_distribution_threshold': 0.3,
                'time_pattern_window': 7,
                'time_pattern_entropy_threshold': 2.5,
                'protocol_usage_window': 60,
                'protocol_divergence_threshold': 0.25,
                'new_protocol_threshold': 5
            },
            'geo_analysis': {
                'geo_services': [
                    'http://ip-api.com/json/{ip}',
                    'http://ipinfo.io/{ip}/json'
                ],
                'asn_services': [
                    'https://api.bgpview.io/ip/{ip}',
                    'https://stat.ripe.net/data/ris-asn/data.json?resource={ip}'
                ],
                'tor_services': [
                    'https://check.torproject.org/exit-addresses',
                    'https://onionoo.torproject.org/summary'
                ],
                'high_risk_countries': ['RU', 'CN', 'KP', 'IR', 'SY', 'CU', 'SD', 'VE'],
                'high_risk_asns': ['AS4837', 'AS16276', 'AS20473', 'AS13335', 'AS14061']
            },
            'dns_analysis': {
                'new_domain_threshold': 30
            },
            'scoring': {
                'weights': {
                    'threat_intel': 0.4,
                    'behavior_analysis': 0.3,
                    'connection_patterns': 0.2,
                    'geo_analysis': 0.1,
                    'dns_analysis': 0.1
                },
                'suspicion_threshold': 70
            }
        }
    
    def load_config(self) -> Dict:
        """Load configuration from file."""
        try:
            with open(self.config_file, 'r') as f:
                file_config = json.load(f)
                
            # Merge with default config
            self._deep_merge(self.config, file_config)
            
            self.logger.info(f"Configuration loaded from {self.config_file}")
            return self.config
            
        except Exception as e:
            self.logger.error(f"Failed to load configuration: {e}")
            return self.config
    
    def save_config(self) -> bool:
        """Save configuration to file."""
        try:
            # Ensure directory exists
            os.makedirs(os.path.dirname(self.config_file), exist_ok=True)
            
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=2)
            
            self.logger.info(f"Configuration saved to {self.config_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to save configuration: {e}")
            return False
    
    def get_config(self) -> Dict:
        """Get current configuration."""
        return self.config
    
    def set_config(self, config: Dict) -> bool:
        """Update configuration."""
        try:
            self._deep_merge(self.config, config)
            self.save_config()
            return True
        except Exception as e:
            self.logger.error(f"Failed to update configuration: {e}")
            return False
    
    def _deep_merge(self, target: Dict, source: Dict):
        """Deep merge two dictionaries."""
        for key, value in source.items():
            if key in target and isinstance(target[key], dict) and isinstance(value, dict):
                self._deep_merge(target[key], value)
            else:
                target[key] = value
    
    def get_module_config(self, module_name: str) -> Dict:
        """Get configuration for a specific module."""
        return self.config.get(module_name, {})
    
    def validate_config(self) -> bool:
        """Validate configuration."""
        # Check required fields
        required_sections = ['threat_intel', 'behavior_analysis', 'connection_patterns', 
                           'geo_analysis', 'dns_analysis', 'scoring']
        
        for section in required_sections:
            if section not in self.config:
                self.logger.error(f"Missing required configuration section: {section}")
                return False
        
        # Validate scoring weights
        weights = self.config['scoring'].get('weights', {})
        weight_sum = sum(weights.values())
        if not (0.99 <= weight_sum <= 1.01):
            self.logger.error(f"Scoring weights don't sum to 1.0 (sum={weight_sum})")
            return False
        
        self.logger.info("Configuration validation passed")
        return True