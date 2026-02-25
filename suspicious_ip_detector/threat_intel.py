"""
Threat Intelligence Module

This module handles threat intelligence lookups from various sources.
"""

import logging
import requests
from typing import Dict, Optional
import sqlite3
import os

class ThreatIntelligence:
    """
    Threat intelligence module for checking IP reputation.
    
    Attributes:
        config: Configuration dictionary
        logger: Logging instance
        local_db: Path to local threat intelligence database
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the threat intelligence module.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.local_db = self.config.get('local_db', '/var/lib/threat_intel.db')
        
        # Initialize local database
        self._init_database()
        
        self.logger.info("Threat Intelligence module initialized")
    
    def _init_database(self):
        """Initialize local threat intelligence database."""
        try:
            os.makedirs(os.path.dirname(self.local_db), exist_ok=True)
            
            conn = sqlite3.connect(self.local_db)
            cursor = conn.cursor()
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS threats (
                    ip_address TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    threat_type TEXT,
                    threat_score INTEGER,
                    description TEXT,
                    first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
                    references TEXT
                )
            ''')
            
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threats_source ON threats(source)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threats_score ON threats(threat_score)')
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.logger.error(f"Failed to initialize threat intelligence database: {e}")
    
    def check(self, ip_address: str) -> Dict:
        """
        Check IP against threat intelligence sources.
        
        Args:
            ip_address: IP address to check
            
        Returns:
            Dictionary containing threat intelligence results
        """
        result = {
            'ip_address': ip_address,
            'is_threat': False,
            'source': None,
            'threat_type': None,
            'threat_score': 0,
            'description': None,
            'sources_checked': []
        }
        
        try:
            # Check local database first
            local_result = self._check_local_db(ip_address)
            if local_result:
                result.update(local_result)
                result['is_threat'] = True
                result['sources_checked'].append('local_db')
                return result
            
            # Check external APIs
            external_sources = self.config.get('external_sources', [])
            for source in external_sources:
                try:
                    api_result = self._check_external_api(ip_address, source)
                    if api_result and api_result.get('is_threat'):
                        result.update(api_result)
                        result['is_threat'] = True
                        result['sources_checked'].append(source['name'])
                        
                        # Cache result locally
                        self._cache_result(ip_address, api_result)
                        break
                    
                    result['sources_checked'].append(source['name'])
                    
                except Exception as e:
                    self.logger.warning(f"Failed to check {source['name']} for {ip_address}: {e}")
                    result['sources_checked'].append(f"{source['name']}_failed")
            
        except Exception as e:
            self.logger.error(f"Threat intelligence check failed for {ip_address}: {e}")
            result['error'] = str(e)
        
        return result
    
    def _check_local_db(self, ip_address: str) -> Optional[Dict]:
        """Check local threat intelligence database."""
        try:
            conn = sqlite3.connect(self.local_db)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT source, threat_type, threat_score, description, last_seen
                FROM threats 
                WHERE ip_address = ?
                ORDER BY threat_score DESC
                LIMIT 1
            ''', (ip_address,))
            
            result = cursor.fetchone()
            conn.close()
            
            if result:
                return {
                    'is_threat': True,
                    'source': result[0],
                    'threat_type': result[1],
                    'threat_score': result[2],
                    'description': result[3],
                    'last_seen': result[4]
                }
            
            return None
            
        except Exception as e:
            self.logger.error(f"Local DB check failed: {e}")
            return None
    
    def _check_external_api(self, ip_address: str, source_config: Dict) -> Optional[Dict]:
        """Check external threat intelligence API."""
        try:
            url = source_config['url']
            method = source_config.get('method', 'GET')
            params = source_config.get('params', {})
            headers = source_config.get('headers', {})
            auth = source_config.get('auth')
            
            # Add IP to params
            params['ip'] = ip_address
            
            if method.upper() == 'GET':
                response = requests.get(url, params=params, headers=headers, auth=auth, timeout=10)
            elif method.upper() == 'POST':
                response = requests.post(url, json=params, headers=headers, auth=auth, timeout=10)
            else:
                self.logger.warning(f"Unsupported HTTP method: {method}")
                return None
            
            if response.status_code == 200:
                data = response.json()
                
                # Parse response based on source type
                if source_config['type'] == 'abuseipdb':
                    return self._parse_abuseipdb_response(data)
                elif source_config['type'] == 'alienvault':
                    return self._parse_alienvault_response(data)
                elif source_config['type'] == 'generic':
                    return self._parse_generic_response(data)
                else:
                    self.logger.warning(f"Unknown source type: {source_config['type']}")
                    return None
            else:
                self.logger.warning(f"API request failed with status {response.status_code}")
                return None
                
        except Exception as e:
            self.logger.error(f"External API check failed: {e}")
            return None
    
    def _parse_abuseipdb_response(self, data: Dict) -> Dict:
        """Parse AbuseIPDB API response."""
        if data.get('data', {}).get('abuseConfidenceScore', 0) > 0:
            return {
                'is_threat': True,
                'source': 'AbuseIPDB',
                'threat_type': 'malicious',
                'threat_score': data['data']['abuseConfidenceScore'],
                'description': data['data']['countryName'],
                'last_seen': data['data']['lastReportedAt']
            }
        return {'is_threat': False}
    
    def _parse_alienvault_response(self, data: Dict) -> Dict:
        """Parse AlienVault OTX API response."""
        if data.get('pulse_info', {}).get('count', 0) > 0:
            return {
                'is_threat': True,
                'source': 'AlienVault OTX',
                'threat_type': 'malicious',
                'threat_score': min(data['pulse_info']['count'] * 10, 100),
                'description': f"Found in {data['pulse_info']['count']} pulses"
            }
        return {'is_threat': False}
    
    def _parse_generic_response(self, data: Dict) -> Dict:
        """Parse generic threat intelligence API response."""
        if data.get('is_malicious', False):
            return {
                'is_threat': True,
                'source': data.get('source', 'Generic'),
                'threat_type': data.get('threat_type', 'malicious'),
                'threat_score': data.get('threat_score', 80),
                'description': data.get('description', 'Malicious IP detected')
            }
        return {'is_threat': False}
    
    def _cache_result(self, ip_address: str, result: Dict):
        """Cache threat intelligence result in local database."""
        try:
            conn = sqlite3.connect(self.local_db)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO threats 
                (ip_address, source, threat_type, threat_score, description, last_seen)
                VALUES (?, ?, ?, ?, ?, datetime('now'))
            ''', (
                ip_address,
                result.get('source', 'unknown'),
                result.get('threat_type', 'malicious'),
                result.get('threat_score', 80),
                result.get('description', 'Malicious IP')
            ))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.logger.error(f"Failed to cache threat intelligence result: {e}")
    
    def update_local_db(self, threats: List[Dict]):
        """
        Update local threat intelligence database with new entries.
        
        Args:
            threats: List of threat dictionaries to add
        """
        try:
            conn = sqlite3.connect(self.local_db)
            cursor = conn.cursor()
            
            for threat in threats:
                cursor.execute('''
                    INSERT OR REPLACE INTO threats 
                    (ip_address, source, threat_type, threat_score, description, last_seen)
                    VALUES (?, ?, ?, ?, ?, datetime('now'))
                ''', (
                    threat['ip_address'],
                    threat.get('source', 'manual'),
                    threat.get('threat_type', 'malicious'),
                    threat.get('threat_score', 80),
                    threat.get('description', 'Malicious IP')
                ))
            
            conn.commit()
            conn.close()
            self.logger.info(f"Added {len(threats)} threats to local database")
            
        except Exception as e:
            self.logger.error(f"Failed to update local threat database: {e}")