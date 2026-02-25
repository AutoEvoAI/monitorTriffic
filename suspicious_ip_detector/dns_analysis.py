"""
DNS Analysis Module

This module performs DNS and WHOIS analysis of IP addresses.
"""

import logging
import subprocess
import requests
from typing import Dict, Optional
from datetime import datetime

class DNSAnalyzer:
    """
    DNS analysis module for IP addresses.
    
    Attributes:
        config: Configuration dictionary
        logger: Logging instance
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the DNS analyzer.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # New domain threshold (days)
        self.new_domain_threshold = self.config.get('new_domain_threshold', 30)
        
        self.logger.info("DNS Analysis module initialized")
    
    def analyze(self, ip_address: str) -> Dict:
        """
        Perform DNS analysis of an IP address.
        
        Args:
            ip_address: IP address to analyze
            
        Returns:
            Dictionary containing DNS analysis results
        """
        result = {
            'ip_address': ip_address,
            'hostname': None,
            'domain': None,
            'domain_age_days': None,
            'registrar': None,
            'creation_date': None,
            'updated_date': None,
            'organization': None,
            'privacy_protected': False,
            'newly_registered_domain': False,
            'fast_flux_dns': False,
            'dns_records': [],
            'whois_info': None
        }
        
        try:
            # Perform reverse DNS lookup
            hostname = self._reverse_dns_lookup(ip_address)
            if hostname:
                result['hostname'] = hostname
                result['domain'] = self._extract_domain(hostname)
                
                # Analyze domain if found
                if result['domain']:
                    domain_info = self._analyze_domain(result['domain'])
                    result.update(domain_info)
            
            # Get WHOIS information
            whois_info = self._get_whois_info(ip_address)
            if whois_info:
                result['whois_info'] = whois_info
                
                # Check for privacy protection
                result['privacy_protected'] = self._is_privacy_protected(whois_info)
                
                # Extract creation date
                if 'creation_date' in whois_info:
                    result['creation_date'] = whois_info['creation_date']
                    if isinstance(result['creation_date'], str):
                        try:
                            creation_date = datetime.strptime(result['creation_date'], '%Y-%m-%d')
                            age = (datetime.now() - creation_date).days
                            result['domain_age_days'] = age
                            result['newly_registered_domain'] = age <= self.new_domain_threshold
                        except:
                            pass
            
            # Check for fast flux DNS
            result['fast_flux_dns'] = self._check_fast_flux(ip_address)
            
        except Exception as e:
            self.logger.error(f"DNS analysis failed for {ip_address}: {e}")
            result['error'] = str(e)
        
        return result
    
    def _reverse_dns_lookup(self, ip_address: str) -> Optional[str]:
        """Perform reverse DNS lookup."""
        try:
            hostname, _, _ = socket.gethostbyaddr(ip_address)
            return hostname
        except (socket.herror, socket.gaierror):
            return None
        except Exception as e:
            self.logger.error(f"Reverse DNS lookup failed: {e}")
            return None
    
    def _extract_domain(self, hostname: str) -> Optional[str]:
        """Extract domain from hostname."""
        try:
            parts = hostname.split('.')
            if len(parts) >= 2:
                return '.'.join(parts[-2:])
            return None
        except Exception as e:
            self.logger.error(f"Domain extraction failed: {e}")
            return None
    
    def _analyze_domain(self, domain: str) -> Dict:
        """Analyze domain characteristics."""
        result = {
            'dns_records': [],
            'fast_flux_dns': False
        }
        
        try:
            # Get DNS records
            dns_records = self._get_dns_records(domain)
            result['dns_records'] = dns_records
            
            # Check for fast flux (multiple IPs for same domain)
            a_records = [r for r in dns_records if r['type'] == 'A']
            if len(a_records) > 3:
                # Check if IPs are from different networks
                networks = set()
                for record in a_records:
                    ip_parts = record['value'].split('.')
                    network = '.'.join(ip_parts[:3]) + '.0/24'
                    networks.add(network)
                
                if len(networks) > 2:
                    result['fast_flux_dns'] = True
            
            return result
            
        except Exception as e:
            self.logger.error(f"Domain analysis failed: {e}")
            return result
    
    def _get_dns_records(self, domain: str) -> List[Dict]:
        """Get DNS records for a domain."""
        records = []
        
        try:
            # Use dig command to get DNS records
            record_types = ['A', 'MX', 'NS', 'TXT', 'SOA']
            
            for record_type in record_types:
                try:
                    result = subprocess.run(
                        ['dig', '+short', record_type, domain],
                        capture_output=True, text=True, timeout=10
                    )
                    
                    if result.returncode == 0 and result.stdout.strip():
                        for line in result.stdout.strip().split('\n'):
                            if line and not line.startswith(';'):
                                records.append({
                                    'type': record_type,
                                    'value': line.strip()
                                })
                except Exception as e:
                    self.logger.debug(f"DNS {record_type} lookup failed: {e}")
                    continue
            
            return records
            
        except Exception as e:
            self.logger.error(f"DNS record lookup failed: {e}")
            return records
    
    def _get_whois_info(self, ip_address: str) -> Optional[Dict]:
        """Get WHOIS information for an IP address or domain."""
        try:
            result = subprocess.run(
                ['whois', ip_address],
                capture_output=True, text=True, timeout=30
            )
            
            if result.returncode == 0:
                return self._parse_whois_result(result.stdout)
            
            return None
            
        except Exception as e:
            self.logger.error(f"WHOIS lookup failed: {e}")
            return None
    
    def _parse_whois_result(self, whois_text: str) -> Dict:
        """Parse WHOIS result text."""
        parsed = {
            'raw': whois_text,
            'registrar': None,
            'creation_date': None,
            'updated_date': None,
            'expiration_date': None,
            'organization': None,
            'country': None,
            'name_servers': []
        }
        
        try:
            for line in whois_text.split('\n'):
                line = line.strip()
                
                if line.startswith('Registrar:'):
                    parsed['registrar'] = line.split(':', 1)[1].strip()
                elif line.startswith('Creation Date:') or line.startswith('Created:'):
                    parsed['creation_date'] = line.split(':', 1)[1].strip()
                elif line.startswith('Updated Date:') or line.startswith('Updated:'):
                    parsed['updated_date'] = line.split(':', 1)[1].strip()
                elif line.startswith('Registry Expiry Date:') or line.startswith('Expiration Date:'):
                    parsed['expiration_date'] = line.split(':', 1)[1].strip()
                elif line.startswith('Organization:') or line.startswith('OrgName:'):
                    parsed['organization'] = line.split(':', 1)[1].strip()
                elif line.startswith('Country:') or line.startswith('Registrant Country:'):
                    parsed['country'] = line.split(':', 1)[1].strip()
                elif line.startswith('Name Server:') or line.startswith('nserver:'):
                    parsed['name_servers'].append(line.split(':', 1)[1].strip())
            
            return parsed
            
        except Exception as e:
            self.logger.error(f"WHOIS parsing failed: {e}")
            return parsed
    
    def _is_privacy_protected(self, whois_info: Dict) -> bool:
        """Check if WHOIS information is privacy protected."""
        privacy_indicators = [
            'privacy', 'protect', 'redacted', 'whoisguard',
            'domainsbyproxy', 'contactprivacy', 'privacyprotect'
        ]
        
        search_text = whois_info.get('raw', '').lower()
        for indicator in privacy_indicators:
            if indicator in search_text:
                return True
        
        # Check for generic registrar info
        if whois_info.get('organization', '').lower() in [
            'privacy protect, llc', 'domains by proxy, llc',
            'whoisguard, inc.', 'contact privacy inc.'
        ]:
            return True
        
        return False
    
    def _check_fast_flux(self, ip_address: str) -> bool:
        """Check if IP is associated with fast flux DNS."""
        try:
            # Check known fast flux indicators
            fast_flux_indicators = [
                'fastflux', 'bulletproof', 'hosting'
            ]
            
            # Check reverse DNS
            hostname = self._reverse_dns_lookup(ip_address)
            if hostname:
                for indicator in fast_flux_indicators:
                    if indicator in hostname.lower():
                        return True
            
            # Check multiple DNS lookups over time
            # (This would require historical data)
            
            return False
            
        except Exception as e:
            self.logger.error(f"Fast flux check failed: {e}")
            return False