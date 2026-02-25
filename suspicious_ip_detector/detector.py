"""
Main Detector Module

This module orchestrates all detection methods and provides the main interface
for suspicious IP detection.
"""

import logging
from typing import Dict, Optional, List
from .threat_intel import ThreatIntelligence
from .behavior_analysis import BehaviorAnalyzer
from .connection_patterns import ConnectionPatternAnalyzer
from .geo_analysis import GeoAnalyzer
from .dns_analysis import DNSAnalyzer
from .scoring import SuspicionScorer

class SuspiciousIPDetector:
    """
    Main detector class that coordinates all detection modules.
    
    Attributes:
        threat_intel: Threat intelligence module
        behavior_analyzer: Behavior analysis module
        pattern_analyzer: Connection pattern analysis module
        geo_analyzer: Geographic analysis module
        dns_analyzer: DNS analysis module
        scorer: Suspicion scoring module
        logger: Logging instance
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the detector with optional configuration.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Initialize all detection modules
        self.threat_intel = ThreatIntelligence(self.config.get('threat_intel', {}))
        self.behavior_analyzer = BehaviorAnalyzer(self.config.get('behavior_analysis', {}))
        self.pattern_analyzer = ConnectionPatternAnalyzer(self.config.get('pattern_analysis', {}))
        self.geo_analyzer = GeoAnalyzer(self.config.get('geo_analysis', {}))
        self.dns_analyzer = DNSAnalyzer(self.config.get('dns_analysis', {}))
        self.scorer = SuspicionScorer(self.config.get('scoring', {}))
        
        self.logger.info("Suspicious IP Detector initialized")
    
    def detect(self, ip_address: str) -> Dict:
        """
        Main detection method that runs all analysis modules.
        
        Args:
            ip_address: IP address to analyze
            
        Returns:
            Dictionary containing analysis results and suspicion score
        """
        self.logger.info(f"Analyzing IP: {ip_address}")
        
        results = {
            'ip_address': ip_address,
            'threat_intel': None,
            'behavior_analysis': None,
            'connection_patterns': None,
            'geo_analysis': None,
            'dns_analysis': None,
            'suspicion_score': 0,
            'is_suspicious': False,
            'reasons': []
        }
        
        try:
            # Run all analysis modules
            results['threat_intel'] = self.threat_intel.check(ip_address)
            results['behavior_analysis'] = self.behavior_analyzer.analyze(ip_address)
            results['connection_patterns'] = self.pattern_analyzer.analyze(ip_address)
            results['geo_analysis'] = self.geo_analyzer.analyze(ip_address)
            results['dns_analysis'] = self.dns_analyzer.analyze(ip_address)
            
            # Calculate suspicion score
            results['suspicion_score'] = self.scorer.calculate_score(results)
            results['is_suspicious'] = results['suspicion_score'] >= self.config.get('suspicion_threshold', 70)
            
            # Generate reasons for suspicion
            results['reasons'] = self._generate_reasons(results)
            
            self.logger.info(f"Analysis complete for {ip_address}. Score: {results['suspicion_score']}")
            
        except Exception as e:
            self.logger.error(f"Analysis failed for {ip_address}: {e}")
            results['error'] = str(e)
        
        return results
    
    def _generate_reasons(self, results: Dict) -> List[str]:
        """
        Generate human-readable reasons for suspicion.
        
        Args:
            results: Analysis results dictionary
            
        Returns:
            List of suspicion reasons
        """
        reasons = []
        
        # Threat intelligence reasons
        if results['threat_intel'] and results['threat_intel']['is_threat']:
            reasons.append(f"Known threat from {results['threat_intel']['source']} (score: {results['threat_intel']['threat_score']})")
        
        # Behavior analysis reasons
        if results['behavior_analysis']:
            if results['behavior_analysis']['port_scan_detected']:
                reasons.append("Port scanning activity detected")
            if results['behavior_analysis']['data_exfiltration_detected']:
                reasons.append("Potential data exfiltration detected")
            if results['behavior_analysis']['ddos_detected']:
                reasons.append("DDoS attack patterns detected")
            if results['behavior_analysis']['c2_communication_detected']:
                reasons.append("Command and Control communication detected")
        
        # Connection pattern reasons
        if results['connection_patterns']:
            if results['connection_patterns']['high_connection_rate']:
                reasons.append("Abnormally high connection rate")
            if results['connection_patterns']['unusual_port_distribution']:
                reasons.append("Unusual port distribution pattern")
            if results['connection_patterns']['unusual_time_pattern']:
                reasons.append("Unusual time pattern detected")
            if results['connection_patterns']['unusual_protocol_usage']:
                reasons.append("Unusual protocol usage detected")
        
        # Geo analysis reasons
        if results['geo_analysis']:
            if results['geo_analysis']['high_risk_country']:
                reasons.append(f"High-risk country: {results['geo_analysis']['country']}")
            if results['geo_analysis']['anonymous_proxy']:
                reasons.append("Anonymous proxy/VPN detected")
            if results['geo_analysis']['tor_exit_node']:
                reasons.append("Tor exit node detected")
        
        # DNS analysis reasons
        if results['dns_analysis']:
            if results['dns_analysis']['newly_registered_domain']:
                reasons.append("Newly registered domain (<30 days)")
            if results['dns_analysis']['privacy_protected']:
                reasons.append("Privacy-protected domain registration")
            if results['dns_analysis']['fast_flux_dns']:
                reasons.append("Fast-flux DNS pattern detected")
        
        return reasons
    
    def batch_detect(self, ip_addresses: List[str]) -> Dict[str, Dict]:
        """
        Batch detection for multiple IP addresses.
        
        Args:
            ip_addresses: List of IP addresses to analyze
            
        Returns:
            Dictionary mapping IP addresses to their analysis results
        """
        results = {}
        for ip in ip_addresses:
            results[ip] = self.detect(ip)
        return results
    
    def set_config(self, config: Dict):
        """
        Update detector configuration.
        
        Args:
            config: New configuration dictionary
        """
        self.config = config
        # Update all module configurations
        self.threat_intel.config = config.get('threat_intel', {})
        self.behavior_analyzer.config = config.get('behavior_analysis', {})
        self.pattern_analyzer.config = config.get('pattern_analysis', {})
        self.geo_analyzer.config = config.get('geo_analysis', {})
        self.dns_analyzer.config = config.get('dns_analysis', {})
        self.scorer.config = config.get('scoring', {})
        
        self.logger.info("Detector configuration updated")