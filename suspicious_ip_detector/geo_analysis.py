"""
Geographic Analysis Module

This module performs geographic and ASN analysis of IP addresses.
"""

import logging
import requests
from typing import Dict, Optional
import socket

class GeoAnalyzer:
    """
    Geographic analysis module for IP addresses.
    
    Attributes:
        config: Configuration dictionary
        logger: Logging instance
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the geographic analyzer.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # High risk countries
        self.high_risk_countries = self.config.get('high_risk_countries', [
            'RU', 'CN', 'KP', 'IR', 'SY', 'CU', 'SD', 'VE'
        ])
        
        # High risk ASNs (anonymous proxies, VPNs, hosting providers)
        self.high_risk_asns = self.config.get('high_risk_asns', [
            'AS4837', 'AS16276', 'AS20473', 'AS13335', 'AS14061'
        ])
        
        self.logger.info("Geographic Analysis module initialized")
    
    def analyze(self, ip_address: str) -> Dict:
        """
        Perform geographic analysis of an IP address.
        
        Args:
            ip_address: IP address to analyze
            
        Returns:
            Dictionary containing geographic analysis results
        """
        result = {
            'ip_address': ip_address,
            'country': None,
            'country_code': None,
            'city': None,
            'region': None,
            'isp': None,
            'organization': None,
            'asn': None,
            'asn_organization': None,
            'is_proxy': False,
            'is_vpn': False,
            'is_tor_exit': False,
            'high_risk_country': False,
            'anonymous_proxy': False,
            'tor_exit_node': False,
            'geo_data_source': None
        }
        
        try:
            # Get geographic information
            geo_info = self._get_geo_info(ip_address)
            if geo_info:
                result.update(geo_info)
                result['geo_data_source'] = 'ip-api'
            
            # Get ASN information
            asn_info = self._get_asn_info(ip_address)
            if asn_info:
                result.update(asn_info)
            
            # Check if Tor exit node
            result['tor_exit_node'] = self._is_tor_exit_node(ip_address)
            
            # Determine risk factors
            result['high_risk_country'] = result['country_code'] in self.high_risk_countries
            result['anonymous_proxy'] = result['asn'] in self.high_risk_asns
            
        except Exception as e:
            self.logger.error(f"Geographic analysis failed for {ip_address}: {e}")
            result['error'] = str(e)
        
        return result
    
    def _get_geo_info(self, ip_address: str) -> Optional[Dict]:
        """Get geographic information for an IP address."""
        try:
            # Try multiple geo IP services
            services = self.config.get('geo_services', [
                'http://ip-api.com/json/{ip}',
                'http://ipinfo.io/{ip}/json'
            ])
            
            for service in services:
                try:
                    url = service.format(ip=ip_address)
                    response = requests.get(url, timeout=10)
                    
                    if response.status_code == 200:
                        data = response.json()
                        
                        if 'countryCode' in data:  # ip-api.com format
                            return {
                                'country': data.get('country'),
                                'country_code': data.get('countryCode'),
                                'city': data.get('city'),
                                'region': data.get('regionName'),
                                'isp': data.get('isp'),
                                'organization': data.get('org'),
                                'is_proxy': data.get('proxy', False),
                                'is_vpn': 'ASN' in data.get('org', '') and 'VPN' in data.get('org', '')
                            }
                        elif 'country' in data:  # ipinfo.io format
                            return {
                                'country': data.get('country'),
                                'country_code': data.get('country'),
                                'city': data.get('city'),
                                'region': data.get('region'),
                                'isp': data.get('org', '').split(' ', 1)[0] if data.get('org') else None,
                                'organization': data.get('org'),
                                'is_proxy': 'proxy' in data.get('org', '').lower(),
                                'is_vpn': 'vpn' in data.get('org', '').lower()
                            }
                    
                except Exception as e:
                    self.logger.debug(f"Geo service {service} failed: {e}")
                    continue
            
            return None
            
        except Exception as e:
            self.logger.error(f"Geo information lookup failed: {e}")
            return None
    
    def _get_asn_info(self, ip_address: str) -> Optional[Dict]:
        """Get ASN information for an IP address."""
        try:
            # Try multiple ASN lookup services
            services = self.config.get('asn_services', [
                'https://api.bgpview.io/ip/{ip}',
                'https://stat.ripe.net/data/ris-asn/data.json?resource={ip}'
            ])
            
            for service in services:
                try:
                    url = service.format(ip=ip_address)
                    response = requests.get(url, timeout=10)
                    
                    if response.status_code == 200:
                        data = response.json()
                        
                        if 'data' in data and 'prefixes' in data['data']:  # bgpview.io format
                            prefix = data['data']['prefixes'][0]
                            return {
                                'asn': prefix.get('asn'),
                                'asn_organization': prefix.get('description')
                            }
                        elif 'data' in data and 'asns' in data['data']:  # RIPE format
                            asn = data['data']['asns'][0]
                            return {
                                'asn': asn.get('asn'),
                                'asn_organization': asn.get('holder')
                            }
                    
                except Exception as e:
                    self.logger.debug(f"ASN service {service} failed: {e}")
                    continue
            
            return None
            
        except Exception as e:
            self.logger.error(f"ASN lookup failed: {e}")
            return None
    
    def _is_tor_exit_node(self, ip_address: str) -> bool:
        """Check if IP is a Tor exit node."""
        try:
            # Check Tor exit node list
            tor_services = self.config.get('tor_services', [
                'https://check.torproject.org/exit-addresses',
                'https://onionoo.torproject.org/summary'
            ])
            
            for service in tor_services:
                try:
                    if 'onionoo' in service:
                        response = requests.get(service, timeout=10)
                        if response.status_code == 200:
                            data = response.json()
                            exit_nodes = []
                            for relay in data.get('relays', []):
                                if relay.get('exit_addresses'):
                                    exit_nodes.extend(relay['exit_addresses'])
                            return ip_address in exit_nodes
                    else:
                        response = requests.get(service, timeout=10)
                        if response.status_code == 200:
                            return ip_address in response.text
                    
                except Exception as e:
                    self.logger.debug(f"Tor service {service} failed: {e}")
                    continue
            
            return False
            
        except Exception as e:
            self.logger.error(f"Tor exit node check failed: {e}")
            return False
    
    def update_high_risk_lists(self, countries: List[str] = None, asns: List[str] = None):
        """
        Update high risk country and ASN lists.
        
        Args:
            countries: List of high risk country codes
            asns: List of high risk ASNs
        """
        if countries:
            self.high_risk_countries = countries
        if asns:
            self.high_risk_asns = asns
        
        self.logger.info("High risk lists updated")