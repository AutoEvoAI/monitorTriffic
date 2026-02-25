"""
Connection Patterns Analysis Module

This module analyzes connection patterns to detect anomalies.
"""

import logging
from typing import Dict, Optional, List
from datetime import datetime, timedelta
import sqlite3
import statistics

class ConnectionPatternAnalyzer:
    """
    Connection pattern analyzer for detecting anomalous connection patterns.
    
    Attributes:
        config: Configuration dictionary
        logger: Logging instance
        db_path: Path to database
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the connection pattern analyzer.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.db_path = self.config.get('db_path', '/var/log/ip_monitor.db')
        
        self.logger.info("Connection Pattern Analysis module initialized")
    
    def analyze(self, ip_address: str) -> Dict:
        """
        Analyze connection patterns for an IP address.
        
        Args:
            ip_address: IP address to analyze
            
        Returns:
            Dictionary containing connection pattern analysis results
        """
        result = {
            'ip_address': ip_address,
            'high_connection_rate': False,
            'unusual_port_distribution': False,
            'unusual_time_pattern': False,
            'unusual_protocol_usage': False,
            'pattern_analysis_details': {}
        }
        
        try:
            # Analyze connection rate
            result['high_connection_rate'] = self._analyze_connection_rate(ip_address)
            
            # Analyze port distribution
            result['unusual_port_distribution'] = self._analyze_port_distribution(ip_address)
            
            # Analyze time patterns
            result['unusual_time_pattern'] = self._analyze_time_patterns(ip_address)
            
            # Analyze protocol usage
            result['unusual_protocol_usage'] = self._analyze_protocol_usage(ip_address)
            
        except Exception as e:
            self.logger.error(f"Connection pattern analysis failed for {ip_address}: {e}")
            result['error'] = str(e)
        
        return result
    
    def _analyze_connection_rate(self, ip_address: str) -> bool:
        """Analyze connection rate patterns."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Get connection rate over time
            time_window = self.config.get('connection_rate_window', 60)  # minutes
            threshold_multiplier = self.config.get('connection_rate_threshold', 3.0)
            
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            # Get current connection rate
            cursor.execute('''
                SELECT COUNT(*) 
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
            ''', (ip_address, time_ago))
            
            current_rate = cursor.fetchone()[0]
            
            # Get historical average rate
            cursor.execute('''
                SELECT AVG(connection_count) 
                FROM (
                    SELECT COUNT(*) as connection_count
                    FROM ip_connections 
                    WHERE source_ip = ? 
                    GROUP BY strftime('%Y-%m-%d %H:00:00', timestamp)
                )
            ''', (ip_address,))
            
            historical_avg = cursor.fetchone()[0] or 1
            conn.close()
            
            # Check if current rate is significantly higher than historical average
            if historical_avg > 0:
                ratio = current_rate / historical_avg
                return ratio > threshold_multiplier
            
            return False
            
        except Exception as e:
            self.logger.error(f"Connection rate analysis failed: {e}")
            return False
    
    def _analyze_port_distribution(self, ip_address: str) -> bool:
        """Analyze port distribution patterns."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            time_window = self.config.get('port_distribution_window', 60)  # minutes
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            # Get current port distribution
            cursor.execute('''
                SELECT destination_port, COUNT(*) as count
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
                GROUP BY destination_port
                ORDER BY count DESC
            ''', (ip_address, time_ago))
            
            current_ports = cursor.fetchall()
            
            # Get historical port distribution
            cursor.execute('''
                SELECT destination_port, COUNT(*) as count
                FROM ip_connections 
                WHERE source_ip = ? 
                AND timestamp > datetime('now', '-7 days')
                GROUP BY destination_port
                ORDER BY count DESC
            ''', (ip_address,))
            
            historical_ports = cursor.fetchall()
            conn.close()
            
            if not historical_ports:
                return False
            
            # Calculate Jensen-Shannon divergence between distributions
            current_dist = self._normalize_distribution([p[1] for p in current_ports])
            historical_dist = self._normalize_distribution([p[1] for p in historical_ports])
            
            js_divergence = self._jensen_shannon_divergence(current_dist, historical_dist)
            
            # Threshold for significant divergence
            threshold = self.config.get('port_distribution_threshold', 0.3)
            return js_divergence > threshold
            
        except Exception as e:
            self.logger.error(f"Port distribution analysis failed: {e}")
            return False
    
    def _analyze_time_patterns(self, ip_address: str) -> bool:
        """Analyze time-based connection patterns."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            time_window = self.config.get('time_pattern_window', 7)  # days
            time_ago = (datetime.now() - timedelta(days=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            # Get connection times by hour
            cursor.execute('''
                SELECT strftime('%H', timestamp) as hour, COUNT(*) as count
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
                GROUP BY hour
                ORDER BY hour
            ''', (ip_address, time_ago))
            
            time_pattern = cursor.fetchall()
            conn.close()
            
            if len(time_pattern) < 5:
                return False
            
            # Calculate entropy of time distribution
            counts = [tp[1] for tp in time_pattern]
            total = sum(counts)
            if total == 0:
                return False
            
            probabilities = [count / total for count in counts]
            entropy = -sum(p * (p * math.log(p, 2) if p > 0 else 0) for p in probabilities)
            
            # Low entropy indicates unusual concentration in specific hours
            entropy_threshold = self.config.get('time_pattern_entropy_threshold', 2.5)
            return entropy < entropy_threshold
            
        except Exception as e:
            self.logger.error(f"Time pattern analysis failed: {e}")
            return False
    
    def _analyze_protocol_usage(self, ip_address: str) -> bool:
        """Analyze protocol usage patterns."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            time_window = self.config.get('protocol_usage_window', 60)  # minutes
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            # Get current protocol distribution
            cursor.execute('''
                SELECT protocol, COUNT(*) as count
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
                GROUP BY protocol
            ''', (ip_address, time_ago))
            
            current_protocols = cursor.fetchall()
            
            # Get historical protocol distribution
            cursor.execute('''
                SELECT protocol, COUNT(*) as count
                FROM ip_connections 
                WHERE source_ip = ? 
                AND timestamp > datetime('now', '-7 days')
                GROUP BY protocol
            ''', (ip_address,))
            
            historical_protocols = cursor.fetchall()
            conn.close()
            
            if not historical_protocols:
                return False
            
            # Check for new protocols not seen historically
            current_protocols_set = {p[0] for p in current_protocols}
            historical_protocols_set = {p[0] for p in historical_protocols}
            
            new_protocols = current_protocols_set - historical_protocols_set
            
            # Check if new protocols have significant traffic
            if new_protocols:
                for protocol in new_protocols:
                    for p in current_protocols:
                        if p[0] == protocol and p[1] > self.config.get('new_protocol_threshold', 5):
                            return True
            
            # Check for significant changes in protocol ratios
            current_dist = self._normalize_distribution([p[1] for p in current_protocols])
            historical_dist = self._normalize_distribution([p[1] for p in historical_protocols])
            
            protocol_divergence = self._jensen_shannon_divergence(current_dist, historical_dist)
            divergence_threshold = self.config.get('protocol_divergence_threshold', 0.25)
            
            return protocol_divergence > divergence_threshold
            
        except Exception as e:
            self.logger.error(f"Protocol usage analysis failed: {e}")
            return False
    
    def _normalize_distribution(self, values: List[float]) -> List[float]:
        """Normalize a list of values to sum to 1."""
        total = sum(values)
        if total == 0:
            return [0.0] * len(values)
        return [v / total for v in values]
    
    def _jensen_shannon_divergence(self, p: List[float], q: List[float]) -> float:
        """Calculate Jensen-Shannon divergence between two distributions."""
        # Ensure distributions are the same length
        if len(p) < len(q):
            p += [0.0] * (len(q) - len(p))
        elif len(q) < len(p):
            q += [0.0] * (len(p) - len(q))
        
        # Calculate average distribution
        m = [(p[i] + q[i]) / 2 for i in range(len(p))]
        
        # Calculate KL divergences
        def kl_div(a, b):
            return sum(a[i] * (math.log(a[i]) - math.log(b[i])) if a[i] > 0 and b[i] > 0 else 0 
                   for i in range(len(a)))
        
        return 0.5 * (kl_div(p, m) + kl_div(q, m))