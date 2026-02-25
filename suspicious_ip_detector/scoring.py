"""
Scoring Module

This module calculates suspicion scores based on analysis results.
"""

import logging
from typing import Dict, Optional

class SuspicionScorer:
    """
    Suspicion scoring module.
    
    Attributes:
        config: Configuration dictionary
        logger: Logging instance
        default_weights: Default scoring weights
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the suspicion scorer.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Default scoring weights
        self.default_weights = {
            'threat_intel': 0.4,
            'behavior_analysis': 0.3,
            'connection_patterns': 0.2,
            'geo_analysis': 0.1,
            'dns_analysis': 0.1
        }
        
        # Custom weights from config
        self.weights = self.config.get('weights', self.default_weights)
        
        # Score thresholds
        self.suspicion_threshold = self.config.get('suspicion_threshold', 70)
        
        self.logger.info("Suspicion Scorer initialized")
    
    def calculate_score(self, analysis_results: Dict) -> float:
        """
        Calculate suspicion score based on analysis results.
        
        Args:
            analysis_results: Dictionary containing all analysis results
            
        Returns:
            Suspicion score (0-100)
        """
        try:
            score = 0.0
            
            # 1. Threat Intelligence Score (40% weight)
            if analysis_results.get('threat_intel', {}).get('is_threat'):
                threat_score = min(analysis_results['threat_intel']['threat_score'], 100)
                score += threat_score * self.weights['threat_intel']
            
            # 2. Behavior Analysis Score (30% weight)
            behavior_score = self._calculate_behavior_score(analysis_results.get('behavior_analysis', {}))
            score += behavior_score * self.weights['behavior_analysis']
            
            # 3. Connection Patterns Score (20% weight)
            pattern_score = self._calculate_pattern_score(analysis_results.get('connection_patterns', {}))
            score += pattern_score * self.weights['connection_patterns']
            
            # 4. Geographic Analysis Score (10% weight)
            geo_score = self._calculate_geo_score(analysis_results.get('geo_analysis', {}))
            score += geo_score * self.weights['geo_analysis']
            
            # 5. DNS Analysis Score (10% weight)
            dns_score = self._calculate_dns_score(analysis_results.get('dns_analysis', {}))
            score += dns_score * self.weights['dns_analysis']
            
            # Ensure score is between 0 and 100
            return min(max(round(score), 0), 100)
            
        except Exception as e:
            self.logger.error(f"Score calculation failed: {e}")
            return 0.0
    
    def _calculate_behavior_score(self, behavior_results: Dict) -> float:
        """Calculate behavior analysis score."""
        score = 0.0
        
        # Port scanning (25 points)
        if behavior_results.get('port_scan_detected'):
            score += 25
        
        # Data exfiltration (30 points)
        if behavior_results.get('data_exfiltration_detected'):
            score += 30
        
        # DDoS patterns (35 points)
        if behavior_results.get('ddos_detected'):
            score += 35
        
        # C2 communication (40 points)
        if behavior_results.get('c2_communication_detected'):
            score += 40
        
        # Behavior deviation (0-30 points based on severity)
        deviation = behavior_results.get('behavior_deviation_score', 0)
        score += min(deviation * 30, 30)
        
        return min(score, 100)
    
    def _calculate_pattern_score(self, pattern_results: Dict) -> float:
        """Calculate connection pattern score."""
        score = 0.0
        
        # High connection rate (20 points)
        if pattern_results.get('high_connection_rate'):
            score += 20
        
        # Unusual port distribution (15 points)
        if pattern_results.get('unusual_port_distribution'):
            score += 15
        
        # Unusual time pattern (15 points)
        if pattern_results.get('unusual_time_pattern'):
            score += 15
        
        # Unusual protocol usage (10 points)
        if pattern_results.get('unusual_protocol_usage'):
            score += 10
        
        return min(score, 100)
    
    def _calculate_geo_score(self, geo_results: Dict) -> float:
        """Calculate geographic analysis score."""
        score = 0.0
        
        # High risk country (20 points)
        if geo_results.get('high_risk_country'):
            score += 20
        
        # Anonymous proxy/VPN (25 points)
        if geo_results.get('anonymous_proxy'):
            score += 25
        
        # Tor exit node (30 points)
        if geo_results.get('tor_exit_node'):
            score += 30
        
        return min(score, 100)
    
    def _calculate_dns_score(self, dns_results: Dict) -> float:
        """Calculate DNS analysis score."""
        score = 0.0
        
        # Newly registered domain (15 points)
        if dns_results.get('newly_registered_domain'):
            score += 15
        
        # Privacy protected (10 points)
        if dns_results.get('privacy_protected'):
            score += 10
        
        # Fast flux DNS (25 points)
        if dns_results.get('fast_flux_dns'):
            score += 25
        
        return min(score, 100)
    
    def is_suspicious(self, score: float) -> bool:
        """
        Determine if a score indicates suspicious activity.
        
        Args:
            score: Suspicion score
            
        Returns:
            True if suspicious, False otherwise
        """
        return score >= self.suspicion_threshold
    
    def get_severity_level(self, score: float) -> str:
        """
        Get severity level based on score.
        
        Args:
            score: Suspicion score
            
        Returns:
            Severity level string
        """
        if score >= 90:
            return 'CRITICAL'
        elif score >= 75:
            return 'HIGH'
        elif score >= 60:
            return 'MEDIUM'
        elif score >= 40:
            return 'LOW'
        else:
            return 'INFO'
    
    def set_weights(self, weights: Dict):
        """
        Update scoring weights.
        
        Args:
            weights: New weights dictionary
        """
        # Validate weights sum to 1.0
        weight_sum = sum(weights.values())
        if not (0.99 <= weight_sum <= 1.01):
            self.logger.warning(f"Weights don't sum to 1.0 (sum={weight_sum}), normalizing")
            total = sum(weights.values())
            weights = {k: v/total for k, v in weights.items()}
        
        self.weights = weights
        self.logger.info("Scoring weights updated")