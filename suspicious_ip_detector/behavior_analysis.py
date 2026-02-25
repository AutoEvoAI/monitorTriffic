"""
Behavior Analysis Module

This module analyzes IP behavior patterns to detect anomalies.
"""

import logging
import time
from typing import Dict, Optional, List
from datetime import datetime, timedelta
import sqlite3

class BehaviorAnalyzer:
    """
    Behavior analysis module for detecting anomalous IP behavior.
    
    Attributes:
        config: Configuration dictionary
        logger: Logging instance
        db_path: Path to database
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the behavior analyzer.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        self.db_path = self.config.get('db_path', '/var/log/ip_monitor.db')
        
        self.logger.info("Behavior Analysis module initialized")
    
    def analyze(self, ip_address: str) -> Dict:
        """
        Analyze IP behavior patterns.
        
        Args:
            ip_address: IP address to analyze
            
        Returns:
            Dictionary containing behavior analysis results
        """
        result = {
            'ip_address': ip_address,
            'port_scan_detected': False,
            'data_exfiltration_detected': False,
            'ddos_detected': False,
            'c2_communication_detected': False,
            'behavior_deviation_score': 0.0,
            'analysis_details': {}
        }
        
        try:
            # Check for port scanning
            result['port_scan_detected'] = self._detect_port_scanning(ip_address)
            
            # Check for data exfiltration
            result['data_exfiltration_detected'] = self._detect_data_exfiltration(ip_address)
            
            # Check for DDoS patterns
            result['ddos_detected'] = self._detect_ddos_patterns(ip_address)
            
            # Check for C2 communication
            result['c2_communication_detected'] = self._detect_c2_communication(ip_address)
            
            # Calculate behavior deviation
            result['behavior_deviation_score'] = self._calculate_behavior_deviation(ip_address)
            
        except Exception as e:
            self.logger.error(f"Behavior analysis failed for {ip_address}: {e}")
            result['error'] = str(e)
        
        return result
    
    def _detect_port_scanning(self, ip_address: str) -> bool:
        """Detect port scanning activity."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Check for connections to multiple ports in short time
            time_window = self.config.get('port_scan_time_window', 5)  # minutes
            port_threshold = self.config.get('port_scan_threshold', 15)  # ports
            
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                SELECT COUNT(DISTINCT destination_port) 
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
            ''', (ip_address, time_ago))
            
            port_count = cursor.fetchone()[0]
            conn.close()
            
            return port_count >= port_threshold
            
        except Exception as e:
            self.logger.error(f"Port scan detection failed: {e}")
            return False
    
    def _detect_data_exfiltration(self, ip_address: str) -> bool:
        """Detect potential data exfiltration patterns."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Look for large data transfers to uncommon ports
            time_window = self.config.get('exfiltration_time_window', 60)  # minutes
            size_threshold = self.config.get('exfiltration_size_threshold', 1048576)  # 1MB
            duration_threshold = self.config.get('exfiltration_duration_threshold', 300)  # 5 minutes
            
            common_ports = [80, 443, 22, 25, 53, 3389, 8080]
            
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                SELECT destination_port, bytes_transferred, session_duration
                FROM ip_connections 
                WHERE source_ip = ? 
                AND timestamp > ? 
                AND bytes_transferred > ?
                AND session_duration > ?
            ''', (ip_address, time_ago, size_threshold, duration_threshold))
            
            results = cursor.fetchall()
            conn.close()
            
            # Check if any transfers to uncommon ports
            for port, bytes_trans, duration in results:
                if port not in common_ports:
                    return True
            
            return False
            
        except Exception as e:
            self.logger.error(f"Data exfiltration detection failed: {e}")
            return False
    
    def _detect_ddos_patterns(self, ip_address: str) -> bool:
        """Detect DDoS attack patterns."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Check for high connection rate
            time_window = self.config.get('ddos_time_window', 1)  # minute
            connection_threshold = self.config.get('ddos_connection_threshold', 100)  # connections
            
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                SELECT COUNT(*) 
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
            ''', (ip_address, time_ago))
            
            connection_count = cursor.fetchone()[0]
            conn.close()
            
            return connection_count >= connection_threshold
            
        except Exception as e:
            self.logger.error(f"DDoS detection failed: {e}")
            return False
    
    def _detect_c2_communication(self, ip_address: str) -> bool:
        """Detect command and control communication patterns."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Look for beaconing patterns (regular intervals)
            time_window = self.config.get('c2_time_window', 60)  # minutes
            interval_threshold = self.config.get('c2_interval_threshold', 0.8)  # correlation
            
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                SELECT timestamp, destination_ip, destination_port
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
                ORDER BY timestamp
            ''', (ip_address, time_ago))
            
            connections = cursor.fetchall()
            conn.close()
            
            if len(connections) < 3:
                return False
            
            # Calculate time intervals between connections
            intervals = []
            for i in range(1, len(connections)):
                prev_time = datetime.strptime(connections[i-1][0], '%Y-%m-%d %H:%M:%S')
                curr_time = datetime.strptime(connections[i][0], '%Y-%m-%d %H:%M:%S')
                intervals.append((curr_time - prev_time).total_seconds())
            
            # Check if intervals are consistent (beaconing pattern)
            if len(intervals) > 0:
                avg_interval = sum(intervals) / len(intervals)
                std_dev = (sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)) ** 0.5
                
                # Low standard deviation indicates regular intervals
                if std_dev < avg_interval * (1 - interval_threshold):
                    # Check if same destination (C2 server)
                    same_dest = all(conn[1] == connections[0][1] and conn[2] == connections[0][2] 
                                  for conn in connections)
                    return same_dest
            
            return False
            
        except Exception as e:
            self.logger.error(f"C2 communication detection failed: {e}")
            return False
    
    def _calculate_behavior_deviation(self, ip_address: str) -> float:
        """Calculate deviation from normal behavior."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Get current behavior
            time_window = self.config.get('behavior_time_window', 60)  # minutes
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                SELECT 
                    COUNT(*) as connection_count,
                    AVG(bytes_transferred) as avg_bytes,
                    AVG(session_duration) as avg_duration
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
            ''', (ip_address, time_ago))
            
            current = cursor.fetchone()
            if not current or current[0] == 0:
                return 0.0
            
            # Get baseline behavior
            cursor.execute('''
                SELECT 
                    avg_connections_per_hour,
                    avg_bytes_per_hour,
                    avg_duration
                FROM behavior_baseline 
                WHERE ip_address = ?
            ''', (ip_address,))
            
            baseline = cursor.fetchone()
            conn.close()
            
            if not baseline:
                return 0.0  # No baseline available
            
            # Calculate deviation scores (0-1)
            conn_deviation = abs(current[0] - baseline[0]) / max(baseline[0], 1)
            bytes_deviation = abs(current[1] - baseline[1]) / max(baseline[1], 1)
            duration_deviation = abs(current[2] - baseline[2]) / max(baseline[2], 1)
            
            # Weighted average deviation (0-1)
            deviation_score = (
                conn_deviation * 0.4 +
                bytes_deviation * 0.4 +
                duration_deviation * 0.2
            )
            
            return min(deviation_score, 1.0)
            
        except Exception as e:
            self.logger.error(f"Behavior deviation calculation failed: {e}")
            return 0.0