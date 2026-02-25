#!/usr/bin/env python3

"""
Integrated IP Monitoring and Suspicious IP Detection System

This system integrates packet capture, suspicious IP detection, reverse tracing,
and statistical analysis into a comprehensive security monitoring solution.
"""

import logging
import time
import json
import sqlite3
import subprocess
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from suspicious_ip_detector import SuspiciousIPDetector, DetectorConfig

class IntegratedIPMonitor:
    """
    Integrated IP monitoring system that combines packet capture,
    suspicious IP detection, and reverse tracing.
    
    Attributes:
        config: System configuration
        detector: Suspicious IP detector instance
        logger: Logging instance
        db_path: Database path
        stats: Statistics collector
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize the integrated monitoring system.
        
        Args:
            config: Configuration dictionary
        """
        # Load configuration
        self.config = config or self._load_default_config()
        self.logger = self._setup_logging()
        self.db_path = self.config['database']['path']
        
        # Initialize database
        self._init_database()
        
        # Initialize suspicious IP detector
        detector_config = DetectorConfig(self.config['suspicious_ip_detector']['config_file'])
        self.detector = SuspiciousIPDetector(detector_config.get_config())
        
        # Initialize statistics
        self.stats = {
            'total_packets': 0,
            'total_connections': 0,
            'suspicious_ips': 0,
            'reverse_traces': 0,
            'alerts_generated': 0,
            'start_time': datetime.now().isoformat()
        }
        
        self.logger.info("Integrated IP Monitor initialized")
    
    def _load_default_config(self) -> Dict:
        """Load default configuration."""
        return {
            'database': {
                'path': '/var/log/integrated_ip_monitor.db'
            },
            'packet_capture': {
                'interface': 'eth0',
                'capture_duration': 60,  # seconds
                'max_packets': 5000,
                'pcap_file': '/tmp/capture.pcap'
            },
            'suspicious_ip_detector': {
                'config_file': '/etc/suspicious_ip_detector.conf'
            },
            'reverse_tracing': {
                'enabled': True,
                'min_score': 75,  # Minimum suspicion score to trigger reverse trace
                'max_daily_traces': 100
            },
            'alerting': {
                'enabled': True,
                'min_score': 70,
                'email_recipient': 'admin@example.com',
                'smtp_server': 'localhost'
            },
            'statistics': {
                'retention_days': 30
            }
        }
    
    def _setup_logging(self) -> logging.Logger:
        """Setup logging configuration."""
        logger = logging.getLogger('IntegratedIPMonitor')
        logger.setLevel(logging.INFO)
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        
        # File handler
        file_handler = logging.FileHandler(self.config['database']['path'].replace('.db', '.log'))
        file_handler.setLevel(logging.DEBUG)
        
        # Formatter
        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        console_handler.setFormatter(formatter)
        file_handler.setFormatter(formatter)
        
        # Add handlers
        logger.addHandler(console_handler)
        logger.addHandler(file_handler)
        
        return logger
    
    def _init_database(self):
        """Initialize database schema."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # IP connections table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS ip_connections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    destination_port INTEGER,
                    protocol TEXT,
                    bytes_transferred INTEGER,
                    packets_transferred INTEGER,
                    session_duration REAL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Suspicious IPs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS suspicious_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL UNIQUE,
                    first_detected DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_detected DATETIME,
                    detection_count INTEGER DEFAULT 1,
                    highest_score INTEGER DEFAULT 0,
                    last_score INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'active',
                    notes TEXT
                )
            ''')
            
            # Reverse trace results
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS reverse_traces (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL,
                    trace_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                    whois_info TEXT,
                    geo_info TEXT,
                    dns_info TEXT,
                    asn_info TEXT,
                    connection_history TEXT,
                    threat_intel TEXT,
                    analysis_results TEXT
                )
            ''')
            
            # Alerts
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL,
                    alert_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                    suspicion_score INTEGER,
                    severity TEXT,
                    reasons TEXT,
                    status TEXT DEFAULT 'new',
                    acknowledged_by TEXT,
                    acknowledged_time DATETIME
                )
            ''')
            
            # Statistics
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    metric_name TEXT NOT NULL,
                    metric_value REAL NOT NULL,
                    UNIQUE(timestamp, metric_name)
                )
            ''')
            
            # Create indexes
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_connections_source ON ip_connections(source_ip)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_connections_timestamp ON ip_connections(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_suspicious_ip ON suspicious_ips(ip_address)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(alert_time)')
            
            conn.commit()
            conn.close()
            
            self.logger.info("Database initialized successfully")
            
        except Exception as e:
            self.logger.error(f"Database initialization failed: {e}")
            raise
    
    def _capture_packets(self) -> bool:
        """Capture network packets using tcpdump."""
        try:
            config = self.config['packet_capture']
            pcap_file = config['pcap_file']
            
            # Build tcpdump command
            cmd = [
                'tcpdump',
                '-i', config['interface'],
                '-n',  # Don't resolve hostnames
                '-c', str(config['max_packets']),
                '-w', pcap_file,
                '-s', '0',  # Full packet capture
                'not', 'port', '22'  # Exclude SSH
            ]
            
            self.logger.info(f"Starting packet capture for {config['capture_duration']} seconds...")
            
            # Start tcpdump process
            process = subprocess.Popen(cmd)
            
            # Wait for specified duration or until process completes
            try:
                process.wait(timeout=config['capture_duration'])
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait()
            
            # Check if capture was successful
            if process.returncode == 0 and subprocess.run(['ls', '-l', pcap_file], capture_output=True).returncode == 0:
                self.logger.info(f"Packet capture completed. File: {pcap_file}")
                return True
            else:
                self.logger.error("Packet capture failed")
                return False
                
        except Exception as e:
            self.logger.error(f"Packet capture error: {e}")
            return False
    
    def _analyze_packets(self) -> Dict:
        """Analyze captured packets using tshark."""
        try:
            config = self.config['packet_capture']
            pcap_file = config['pcap_file']
            
            self.logger.info("Analyzing captured packets...")
            
            # Use tshark to analyze sessions
            cmd = [
                'tshark',
                '-r', pcap_file,
                '-q', '-z', 'conv,ip',
                '-T', 'fields',
                '-e', 'ip.src', '-e', 'ip.dst',
                '-e', 'tcp.srcport', '-e', 'tcp.dstport',
                '-e', 'udp.srcport', '-e', 'udp.dstport',
                '-e', 'frame.len', '-e', 'frame.time'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode != 0:
                self.logger.error(f"Packet analysis failed: {result.stderr}")
                return {'error': result.stderr}
            
            # Parse tshark output
            sessions = self._parse_tshark_output(result.stdout)
            
            # Store sessions in database
            self._store_sessions(sessions)
            
            self.logger.info(f"Packet analysis completed. Found {len(sessions)} sessions.")
            return {'success': True, 'sessions': len(sessions)}
            
        except Exception as e:
            self.logger.error(f"Packet analysis error: {e}")
            return {'error': str(e)}
    
    def _parse_tshark_output(self, output: str) -> Dict:
        """Parse tshark output into sessions."""
        sessions = {}
        
        for line in output.split('\n'):
            if not line.strip():
                continue
            
            parts = line.split('\t')
            if len(parts) < 8:
                continue
            
            try:
                src_ip, dst_ip = parts[0], parts[1]
                tcp_sport, tcp_dport = parts[2], parts[3]
                udp_sport, udp_dport = parts[4], parts[5]
                packet_len, timestamp = parts[6], parts[7]
                
                # Determine protocol and ports
                if tcp_sport and tcp_dport:
                    protocol = 'TCP'
                    sport, dport = tcp_sport, tcp_dport
                elif udp_sport and udp_dport:
                    protocol = 'UDP'
                    sport, dport = udp_sport, udp_dport
                else:
                    continue
                
                # Create session key
                session_key = f"{src_ip}:{sport}->{dst_ip}:{dport}:{protocol}"
                
                # Update session
                if session_key not in sessions:
                    sessions[session_key] = {
                        'source_ip': src_ip,
                        'destination_ip': dst_ip,
                        'destination_port': int(dport),
                        'protocol': protocol,
                        'bytes': 0,
                        'packets': 0,
                        'start_time': timestamp,
                        'end_time': timestamp
                    }
                
                session = sessions[session_key]
                session['bytes'] += int(packet_len)
                session['packets'] += 1
                session['end_time'] = timestamp
                
            except Exception as e:
                self.logger.debug(f"Failed to parse line: {line}. Error: {e}")
                continue
        
        # Calculate session durations
        for session in sessions.values():
            start = datetime.strptime(session['start_time'], '%Y-%m-%d %H:%M:%S.%f')
            end = datetime.strptime(session['end_time'], '%Y-%m-%d %H:%M:%S.%f')
            session['duration'] = (end - start).total_seconds()
        
        return sessions
    
    def _store_sessions(self, sessions: Dict):
        """Store analyzed sessions in database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            for session in sessions.values():
                cursor.execute('''
                    INSERT INTO ip_connections 
                    (source_ip, destination_ip, destination_port, protocol,
                     bytes_transferred, packets_transferred, session_duration, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
                ''', (
                    session['source_ip'],
                    session['destination_ip'],
                    session['destination_port'],
                    session['protocol'],
                    session['bytes'],
                    session['packets'],
                    session['duration']
                ))
            
            conn.commit()
            conn.close()
            
            # Update statistics
            self.stats['total_connections'] += len(sessions)
            
        except Exception as e:
            self.logger.error(f"Failed to store sessions: {e}")
    
    def _detect_suspicious_ips(self) -> List[Dict]:
        """Detect suspicious IPs from recent connections."""
        try:
            self.logger.info("Detecting suspicious IPs...")
            
            # Get unique source IPs from recent connections
            time_window = self.config.get('analysis_window_minutes', 60)
            time_ago = (datetime.now() - timedelta(minutes=time_window)).strftime('%Y-%m-%d %H:%M:%S')
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT DISTINCT source_ip 
                FROM ip_connections 
                WHERE timestamp > ?
            ''', (time_ago,))
            
            ip_addresses = [row[0] for row in cursor.fetchall()]
            conn.close()
            
            if not ip_addresses:
                self.logger.info("No recent connections found for analysis")
                return []
            
            # Analyze each IP
            results = self.detector.batch_detect(ip_addresses)
            
            # Filter suspicious IPs
            suspicious_ips = []
            for ip, result in results.items():
                if result['is_suspicious']:
                    suspicious_ips.append({
                        'ip_address': ip,
                        'score': result['suspicion_score'],
                        'severity': self.detector.scorer.get_severity_level(result['suspicion_score']),
                        'reasons': result['reasons'],
                        'analysis': result
                    })
                    
                    # Store in database
                    self._store_suspicious_ip(ip, result)
            
            self.stats['suspicious_ips'] += len(suspicious_ips)
            self.logger.info(f"Found {len(suspicious_ips)} suspicious IPs")
            
            return suspicious_ips
            
        except Exception as e:
            self.logger.error(f"Suspicious IP detection failed: {e}")
            return []
    
    def _store_suspicious_ip(self, ip_address: str, analysis: Dict):
        """Store suspicious IP information in database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Check if IP already exists
            cursor.execute('''
                SELECT id, detection_count, highest_score 
                FROM suspicious_ips 
                WHERE ip_address = ?
            ''', (ip_address,))
            
            existing = cursor.fetchone()
            
            if existing:
                # Update existing record
                cursor.execute('''
                    UPDATE suspicious_ips 
                    SET last_detected = datetime('now'),
                        detection_count = detection_count + 1,
                        last_score = ?,
                        highest_score = MAX(highest_score, ?),
                        status = 'active'
                    WHERE id = ?
                ''', (analysis['suspicion_score'], analysis['suspicion_score'], existing[0]))
            else:
                # Insert new record
                cursor.execute('''
                    INSERT INTO suspicious_ips 
                    (ip_address, first_detected, last_detected, detection_count,
                     highest_score, last_score, status)
                    VALUES (?, datetime('now'), datetime('now'), 1, ?, ?, 'active')
                ''', (ip_address, analysis['suspicion_score'], analysis['suspicion_score']))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.logger.error(f"Failed to store suspicious IP {ip_address}: {e}")
    
    def _perform_reverse_tracing(self, suspicious_ips: List[Dict]):
        """Perform reverse tracing on high-score suspicious IPs."""
        if not self.config['reverse_tracing']['enabled']:
            return
        
        try:
            min_score = self.config['reverse_tracing']['min_score']
            max_daily = self.config['reverse_tracing']['max_daily_traces']
            
            # Get today's trace count
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            today = datetime.now().strftime('%Y-%m-%d')
            cursor.execute('''
                SELECT COUNT(*) 
                FROM reverse_traces 
                WHERE date(trace_time) = date('now')
            ''')
            
            daily_count = cursor.fetchone()[0]
            conn.close()
            
            # Perform tracing for high-score IPs
            trace_count = 0
            for ip_info in suspicious_ips:
                if (ip_info['score'] >= min_score and 
                    daily_count + trace_count < max_daily):
                    
                    self.logger.info(f"Performing reverse trace for {ip_info['ip_address']}")
                    trace_result = self._reverse_trace_ip(ip_info['ip_address'])
                    
                    if trace_result:
                        self._store_reverse_trace(ip_info['ip_address'], trace_result)
                        trace_count += 1
            
            self.stats['reverse_traces'] += trace_count
            self.logger.info(f"Performed {trace_count} reverse traces")
            
        except Exception as e:
            self.logger.error(f"Reverse tracing failed: {e}")
    
    def _reverse_trace_ip(self, ip_address: str) -> Optional[Dict]:
        """Perform comprehensive reverse tracing of an IP."""
        try:
            result = {
                'ip_address': ip_address,
                'timestamp': datetime.now().isoformat(),
                'whois': None,
                'geo': None,
                'dns': None,
                'asn': None,
                'threat_intel': None,
                'connection_history': []
            }
            
            # Get WHOIS information
            try:
                whois_result = subprocess.run(
                    ['whois', ip_address],
                    capture_output=True, text=True, timeout=30
                )
                if whois_result.returncode == 0:
                    result['whois'] = whois_result.stdout
            except Exception as e:
                self.logger.debug(f"WHOIS lookup failed: {e}")
            
            # Get geographic information
            try:
                geo_response = requests.get(f'http://ip-api.com/json/{ip_address}', timeout=10)
                if geo_response.status_code == 200:
                    result['geo'] = geo_response.json()
            except Exception as e:
                self.logger.debug(f"Geo lookup failed: {e}")
            
            # Get DNS information
            try:
                hostname = socket.gethostbyaddr(ip_address)[0]
                result['dns'] = {
                    'hostname': hostname,
                    'dns_records': self._get_dns_records(hostname)
                }
            except Exception as e:
                self.logger.debug(f"DNS lookup failed: {e}")
            
            # Get ASN information
            try:
                asn_response = requests.get(f'https://api.bgpview.io/ip/{ip_address}', timeout=10)
                if asn_response.status_code == 200:
                    result['asn'] = asn_response.json()
            except Exception as e:
                self.logger.debug(f"ASN lookup failed: {e}")
            
            # Get connection history
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute('''
                    SELECT destination_ip, destination_port, protocol, 
                           bytes_transferred, timestamp
                    FROM ip_connections 
                    WHERE source_ip = ? 
                    ORDER BY timestamp DESC 
                    LIMIT 20
                ''', (ip_address,))
                
                result['connection_history'] = cursor.fetchall()
                conn.close()
            except Exception as e:
                self.logger.debug(f"Connection history lookup failed: {e}")
            
            # Get threat intelligence
            try:
                ti_result = self.detector.threat_intel.check(ip_address)
                result['threat_intel'] = ti_result
            except Exception as e:
                self.logger.debug(f"Threat intelligence lookup failed: {e}")
            
            return result
            
        except Exception as e:
            self.logger.error(f"Reverse trace failed for {ip_address}: {e}")
            return None
    
    def _store_reverse_trace(self, ip_address: str, trace_result: Dict):
        """Store reverse trace results in database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO reverse_traces 
                (ip_address, trace_time, whois_info, geo_info, dns_info, 
                 asn_info, connection_history, threat_intel, analysis_results)
                VALUES (?, datetime('now'), ?, ?, ?, ?, ?, ?, ?)
            ''', (
                ip_address,
                json.dumps(trace_result.get('whois')),
                json.dumps(trace_result.get('geo')),
                json.dumps(trace_result.get('dns')),
                json.dumps(trace_result.get('asn')),
                json.dumps(trace_result.get('connection_history')),
                json.dumps(trace_result.get('threat_intel')),
                json.dumps(trace_result)
            ))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.logger.error(f"Failed to store reverse trace for {ip_address}: {e}")
    
    def _generate_alerts(self, suspicious_ips: List[Dict]):
        """Generate alerts for suspicious IPs."""
        if not self.config['alerting']['enabled']:
            return
        
        try:
            min_score = self.config['alerting']['min_score']
            
            for ip_info in suspicious_ips:
                if ip_info['score'] >= min_score:
                    alert = {
                        'ip_address': ip_info['ip_address'],
                        'score': ip_info['score'],
                        'severity': ip_info['severity'],
                        'reasons': '\n'.join(ip_info['reasons']),
                        'timestamp': datetime.now().isoformat()
                    }
                    
                    # Store in database
                    self._store_alert(alert)
                    
                    # Send email alert
                    if self.config['alerting'].get('send_email', True):
                        self._send_email_alert(alert)
                    
                    self.stats['alerts_generated'] += 1
            
            self.logger.info(f"Generated {len([ip for ip in suspicious_ips if ip['score'] >= min_score])} alerts")
            
        except Exception as e:
            self.logger.error(f"Alert generation failed: {e}")
    
    def _store_alert(self, alert: Dict):
        """Store alert in database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO alerts 
                (ip_address, alert_time, suspicion_score, severity, reasons)
                VALUES (?, datetime('now'), ?, ?, ?)
            ''', (
                alert['ip_address'],
                alert['score'],
                alert['severity'],
                alert['reasons']
            ))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.logger.error(f"Failed to store alert: {e}")
    
    def _send_email_alert(self, alert: Dict):
        """Send email alert."""
        try:
            import smtplib
            from email.mime.text import MIMEText
            
            subject = f"[IP Monitor Alert] {alert['severity']} - {alert['ip_address']}"
            body = f"""
Suspicious IP Detected

IP Address: {alert['ip_address']}
Severity: {alert['severity']}
Suspicion Score: {alert['score']}

Reasons for Suspicion:
{alert['reasons']}

Timestamp: {alert['timestamp']}

This is an automated alert from the Integrated IP Monitoring System.
"""
            
            msg = MIMEText(body)
            msg['Subject'] = subject
            msg['From'] = 'ip-monitor@example.com'
            msg['To'] = self.config['alerting']['email_recipient']
            
            with smtplib.SMTP(self.config['alerting']['smtp_server']) as server:
                server.send_message(msg)
            
            self.logger.info(f"Alert email sent for {alert['ip_address']}")
            
        except Exception as e:
            self.logger.error(f"Failed to send email alert: {e}")
    
    def _update_statistics(self):
        """Update system statistics in database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            timestamp = datetime.now().isoformat()
            
            # Update each statistic
            for metric, value in self.stats.items():
                if metric != 'start_time':
                    cursor.execute('''
                        INSERT OR REPLACE INTO statistics 
                        (timestamp, metric_name, metric_value)
                        VALUES (?, ?, ?)
                    ''', (timestamp, metric, value))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.logger.error(f"Failed to update statistics: {e}")
    
    def _cleanup_old_data(self):
        """Clean up old data based on retention policy."""
        try:
            retention_days = self.config['statistics']['retention_days']
            cutoff_date = (datetime.now() - timedelta(days=retention_days)).strftime('%Y-%m-%d')
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Clean up old connections
            cursor.execute('''
                DELETE FROM ip_connections 
                WHERE timestamp < datetime(?)
            ''', (cutoff_date,))
            
            # Clean up old alerts
            cursor.execute('''
                DELETE FROM alerts 
                WHERE alert_time < datetime(?)
            ''', (cutoff_date,))
            
            # Clean up old statistics
            cursor.execute('''
                DELETE FROM statistics 
                WHERE timestamp < datetime(?)
            ''', (cutoff_date,))
            
            conn.commit()
            conn.close()
            
            self.logger.info(f"Cleaned up data older than {retention_days} days")
            
        except Exception as e:
            self.logger.error(f"Data cleanup failed: {e}")
    
    def run_monitoring_cycle(self):
        """Run a complete monitoring cycle."""
        try:
            self.logger.info("Starting monitoring cycle...")
            
            # 1. Capture network packets
            if not self._capture_packets():
                self.logger.warning("Packet capture failed, skipping analysis")
                return False
            
            # 2. Analyze captured packets
            analysis_result = self._analyze_packets()
            if not analysis_result.get('success'):
                self.logger.warning("Packet analysis failed")
                return False
            
            # 3. Detect suspicious IPs
            suspicious_ips = self._detect_suspicious_ips()
            
            # 4. Perform reverse tracing on high-risk IPs
            if suspicious_ips:
                self._perform_reverse_tracing(suspicious_ips)
                
                # 5. Generate alerts
                self._generate_alerts(suspicious_ips)
            
            # 6. Update statistics
            self._update_statistics()
            
            # 7. Cleanup old data (daily)
            if datetime.now().hour == 0:  # Run at midnight
                self._cleanup_old_data()
            
            self.logger.info("Monitoring cycle completed successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Monitoring cycle failed: {e}")
            return False
    
    def run_continuous(self, interval: int = 300):
        """Run continuous monitoring."""
        try:
            self.logger.info(f"Starting continuous monitoring with {interval} second intervals")
            
            while True:
                start_time = time.time()
                
                # Run monitoring cycle
                success = self.run_monitoring_cycle()
                
                # Calculate sleep time
                elapsed = time.time() - start_time
                sleep_time = max(0, interval - elapsed)
                
                if sleep_time > 0:
                    self.logger.info(f"Sleeping for {sleep_time:.1f} seconds...")
                    time.sleep(sleep_time)
                
        except KeyboardInterrupt:
            self.logger.info("Monitoring stopped by user")
        except Exception as e:
            self.logger.error(f"Continuous monitoring failed: {e}")
    
    def get_statistics(self) -> Dict:
        """Get current statistics."""
        return self.stats
    
    def get_suspicious_ips(self, limit: int = 100) -> List[Dict]:
        """Get recent suspicious IPs."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT ip_address, first_detected, last_detected, 
                       detection_count, highest_score, last_score, status
                FROM suspicious_ips 
                ORDER BY last_detected DESC 
                LIMIT ?
            ''', (limit,))
            
            results = []
            for row in cursor.fetchall():
                results.append({
                    'ip_address': row[0],
                    'first_detected': row[1],
                    'last_detected': row[2],
                    'detection_count': row[3],
                    'highest_score': row[4],
                    'last_score': row[5],
                    'status': row[6]
                })
            
            conn.close()
            return results
            
        except Exception as e:
            self.logger.error(f"Failed to get suspicious IPs: {e}")
            return []
    
    def get_recent_alerts(self, limit: int = 50) -> List[Dict]:
        """Get recent alerts."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT ip_address, alert_time, suspicion_score, severity, reasons, status
                FROM alerts 
                ORDER BY alert_time DESC 
                LIMIT ?
            ''', (limit,))
            
            results = []
            for row in cursor.fetchall():
                results.append({
                    'ip_address': row[0],
                    'alert_time': row[1],
                    'score': row[2],
                    'severity': row[3],
                    'reasons': row[4],
                    'status': row[5]
                })
            
            conn.close()
            return results
            
        except Exception as e:
            self.logger.error(f"Failed to get recent alerts: {e}")
            return []

if __name__ == '__main__':
    # Initialize and run the integrated monitor
    monitor = IntegratedIPMonitor()
    
    # Run continuous monitoring (5 minute intervals)
    monitor.run_continuous(300)