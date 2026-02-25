#!/usr/bin/env python3

import sqlite3
import subprocess
import time
import smtplib
from email.mime.text import MIMEText
from datetime import datetime, timedelta
import socket
import json
import threading
import signal
import sys
import os
import re
import hashlib
from collections import defaultdict
import requests
from ipaddress import ip_address, ip_network

class AdvancedIPMonitor:
    def __init__(self, config_file='/etc/advanced_ip_monitor.conf'):
        self.config_file = config_file
        self.config = self.load_config()
        self.db_file = self.config.get('database_file', '/var/log/advanced_ip_monitor.db')
        self.log_file = self.config.get('log_file', '/var/log/advanced_ip_monitor.log')
        self.alert_threshold = int(self.config.get('alert_threshold', 104857600))  # 100MB
        self.alert_email = self.config.get('alert_email', 'admin@example.com')
        self.monitor_interface = self.config.get('monitor_interface', 'eth0')
        self.threat_intel_api = self.config.get('threat_intel_api', '')
        self.running = False
        self.suspicious_ips = set()
        self.connection_patterns = defaultdict(list)
        self.behavior_baseline = {}
        
        # Initialize components
        self.init_database()
        self.setup_iptables()
        self.load_threat_intelligence()
        self.establish_behavior_baseline()
    
    def load_config(self):
        """Load configuration with enhanced settings"""
        config = {
            'database_file': '/var/log/advanced_ip_monitor.db',
            'log_file': '/var/log/advanced_ip_monitor.log',
            'alert_threshold': '104857600',
            'alert_email': 'admin@example.com',
            'monitor_interface': 'eth0',
            'threat_intel_api': '',
            'dns_resolution': 'true',
            'geo_lookup': 'true',
            'asn_lookup': 'true',
            'behavior_analysis': 'true',
            'anomaly_detection': 'true'
        }
        
        if os.path.exists(self.config_file):
            with open(self.config_file, 'r') as f:
                for line in f:
                    if line.strip() and not line.startswith('#'):
                        key, value = line.strip().split('=', 1)
                        config[key.strip()] = value.strip()
        
        return config
    
    def init_database(self):
        """Initialize enhanced database schema"""
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        # Basic tables
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ip_traffic (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                bytes_sent INTEGER NOT NULL,
                packets_sent INTEGER NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                protocol TEXT,
                UNIQUE(ip_address, timestamp)
            )
        ''')
        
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
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ip_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL UNIQUE,
                hostname TEXT,
                country TEXT,
                city TEXT,
                asn TEXT,
                asn_org TEXT,
                is_threat BOOLEAN DEFAULT FALSE,
                threat_type TEXT,
                threat_score INTEGER,
                last_seen DATETIME,
                first_seen DATETIME
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity INTEGER DEFAULT 1,
                message TEXT,
                context TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS behavior_baseline (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                avg_bytes_per_hour REAL,
                avg_connections_per_hour REAL,
                common_ports TEXT,
                active_hours TEXT,
                last_updated DATETIME,
                UNIQUE(ip_address)
            )
        ''')
        
        # Create indexes for performance
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_ip_traffic_ip ON ip_traffic(ip_address)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_ip_connections_source ON ip_connections(source_ip)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_ip_intel_ip ON ip_intel(ip_address)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(ip_address)')
        
        conn.commit()
        conn.close()
    
    def load_threat_intelligence(self):
        """Load threat intelligence data"""
        if not self.threat_intel_api:
            return
        
        try:
            response = requests.get(self.threat_intel_api, timeout=30)
            if response.status_code == 200:
                threat_data = response.json()
                conn = sqlite3.connect(self.db_file)
                cursor = conn.cursor()
                
                for ip, data in threat_data.items():
                    cursor.execute('''
                        INSERT OR REPLACE INTO ip_intel 
                        (ip_address, is_threat, threat_type, threat_score, last_seen)
                        VALUES (?, ?, ?, ?, datetime('now'))
                    ''', (ip, True, data.get('type', 'unknown'), data.get('score', 5)))
                
                conn.commit()
                conn.close()
                self.log_message(f"Loaded {len(threat_data)} threat intelligence entries")
        except Exception as e:
            self.log_message(f"Threat intelligence load failed: {e}")
    
    def establish_behavior_baseline(self):
        """Establish normal behavior baseline for known IPs"""
        if self.config.get('behavior_analysis') != 'true':
            return
        
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            # Analyze historical data to establish baseline
            cursor.execute('''
                SELECT ip_address, 
                       AVG(bytes_sent) as avg_bytes,
                       COUNT(*) as connection_count,
                       GROUP_CONCAT(DISTINCT destination_port) as ports
                FROM ip_connections 
                WHERE timestamp > datetime('now', '-7 days')
                GROUP BY ip_address
            ''')
            
            baselines = cursor.fetchall()
            for ip, avg_bytes, conn_count, ports in baselines:
                cursor.execute('''
                    INSERT OR REPLACE INTO behavior_baseline 
                    (ip_address, avg_bytes_per_hour, avg_connections_per_hour, 
                     common_ports, last_updated)
                    VALUES (?, ?, ?, ?, datetime('now'))
                ''', (ip, avg_bytes, conn_count / 7 / 24, ports))  # Approximate per hour
            
            conn.commit()
            conn.close()
            self.log_message(f"Established baseline for {len(baselines)} IPs")
        except Exception as e:
            self.log_message(f"Baseline establishment failed: {e}")
    
    def setup_iptables(self):
        """Enhanced iptables setup with connection tracking"""
        try:
            # Clear existing rules
            subprocess.run(['iptables', '-F'], check=True)
            subprocess.run(['iptables', '-X'], check=True)
            
            # Create tracking chain
            subprocess.run(['iptables', '-N', 'ADV_IP_TRACKING'], check=True)
            
            # Track outbound connections with state
            subprocess.run(['iptables', '-A', 'OUTPUT', '-j', 'ADV_IP_TRACKING'], check=True)
            subprocess.run(['iptables', '-A', 'ADV_IP_TRACKING', '-m', 'state', '--state', 'NEW', '-j', 'LOG', 
                          '--log-prefix', 'NEW_CONN: ', '--log-level', '4'], check=True)
            subprocess.run(['iptables', '-A', 'ADV_IP_TRACKING', '-m', 'state', '--state', 'ESTABLISHED', '-j', 'LOG',
                          '--log-prefix', 'EST_CONN: ', '--log-level', '4'], check=True)
            subprocess.run(['iptables', '-A', 'ADV_IP_TRACKING', '-j', 'ACCEPT'], check=True)
            
            # Track inbound connections for correlation
            subprocess.run(['iptables', '-A', 'INPUT', '-j', 'ADV_IP_TRACKING'], check=True)
            
            self.log_message("Enhanced iptables rules configured")
        except subprocess.CalledProcessError as e:
            self.log_message(f"iptables configuration failed: {e}")
    
    def log_message(self, message, level='INFO'):
        """Enhanced logging with levels"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        log_entry = f"[{timestamp}] [{level}] {message}\n"
        
        with open(self.log_file, 'a') as f:
            f.write(log_entry)
        
        print(log_entry.strip())
    
    def monitor_traffic(self):
        """Advanced traffic monitoring with session tracking"""
        self.log_message("Starting advanced traffic monitoring...")
        
        try:
            # Use tcpdump with enhanced filtering
            capture_file = '/tmp/advanced_traffic.pcap'
            tcpdump_cmd = [
                'tcpdump', '-i', self.monitor_interface, 
                '-n', '-c', '2000', '-w', capture_file,
                '-s', '0',  # Full packet capture
                'not', 'port', '22'  # Exclude SSH to reduce noise
            ]
            
            process = subprocess.Popen(tcpdump_cmd)
            time.sleep(15)  # Longer capture window
            process.terminate()
            process.wait()
            
            # Analyze with enhanced session tracking
            self.analyze_traffic_with_sessions(capture_file)
            
        except Exception as e:
            self.log_message(f"Traffic monitoring error: {e}", 'ERROR')
    
    def analyze_traffic_with_sessions(self, pcap_file):
        """Advanced traffic analysis with session reconstruction"""
        try:
            # Use tshark for detailed session analysis
            tshark_cmd = [
                'tshark', '-r', pcap_file, 
                '-q', '-z', 'conv,ip',  # Conversation analysis
                '-T', 'fields', 
                '-e', 'ip.src', '-e', 'ip.dst', 
                '-e', 'tcp.srcport', '-e', 'tcp.dstport',
                '-e', 'udp.srcport', '-e', 'udp.dstport',
                '-e', 'frame.len', '-e', 'frame.time'
            ]
            
            result = subprocess.run(tshark_cmd, capture_output=True, text=True)
            sessions = {}
            
            for line in result.stdout.split('\n'):
                if not line.strip():
                    continue
                
                parts = line.split('\t')
                if len(parts) < 8:
                    continue
                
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
                
                # Session key (source:port -> dest:port, protocol)
                session_key = f"{src_ip}:{sport}->{dst_ip}:{dport}:{protocol}"
                
                # Track session
                if session_key not in sessions:
                    sessions[session_key] = {
                        'start_time': timestamp,
                        'end_time': timestamp,
                        'bytes': 0,
                        'packets': 0,
                        'source_ip': src_ip,
                        'dest_ip': dst_ip,
                        'dest_port': dport,
                        'protocol': protocol
                    }
                
                session = sessions[session_key]
                session['bytes'] += int(packet_len)
                session['packets'] += 1
                session['end_time'] = timestamp
            
            # Process completed sessions
            for session in sessions.values():
                self.process_session(session)
                
        except Exception as e:
            self.log_message(f"Session analysis error: {e}", 'ERROR')
    
    def process_session(self, session):
        """Process individual network session"""
        try:
            # Calculate session duration
            start = datetime.strptime(session['start_time'], '%Y-%m-%d %H:%M:%S.%f')
            end = datetime.strptime(session['end_time'], '%Y-%m-%d %H:%M:%S.%f')
            duration = (end - start).total_seconds()
            
            # Record session
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO ip_connections 
                (source_ip, destination_ip, destination_port, protocol,
                 bytes_transferred, packets_transferred, session_duration, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
            ''', (
                session['source_ip'], session['dest_ip'], session['dest_port'],
                session['protocol'], session['bytes'], session['packets'], duration
            ))
            
            # Update traffic stats
            cursor.execute('''
                INSERT INTO ip_traffic 
                (ip_address, bytes_sent, packets_sent, timestamp, protocol)
                VALUES (?, ?, ?, datetime('now'), ?)
            ''', (session['source_ip'], session['bytes'], session['packets'], session['protocol']))
            
            conn.commit()
            conn.close()
            
            # Perform advanced analysis
            self.analyze_ip_behavior(session['source_ip'])
            self.check_anomalies(session['source_ip'], session)
            
        except Exception as e:
            self.log_message(f"Session processing error: {e}", 'ERROR')
    
    def analyze_ip_behavior(self, ip_address):
        """Analyze IP behavior patterns"""
        if self.config.get('behavior_analysis') != 'true':
            return
        
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            # Get recent activity
            one_hour_ago = (datetime.now() - timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute('''
                SELECT COUNT(*), SUM(bytes_sent), AVG(bytes_sent),
                       GROUP_CONCAT(DISTINCT destination_port)
                FROM ip_traffic 
                WHERE ip_address = ? AND timestamp > ?
            ''', (ip_address, one_hour_ago))
            
            result = cursor.fetchone()
            if not result or not result[0]:
                return
            
            conn_count, total_bytes, avg_bytes, ports = result
            
            # Update behavior patterns
            self.connection_patterns[ip_address].append({
                'timestamp': datetime.now(),
                'connections': conn_count,
                'bytes': total_bytes,
                'ports': ports.split(',') if ports else []
            })
            
            # Keep only recent patterns
            if len(self.connection_patterns[ip_address]) > 10:
                self.connection_patterns[ip_address].pop(0)
            
            conn.close()
            
        except Exception as e:
            self.log_message(f"Behavior analysis error for {ip_address}: {e}", 'WARNING')
    
    def check_anomalies(self, ip_address, session=None):
        """Advanced anomaly detection"""
        if self.config.get('anomaly_detection') != 'true':
            return
        
        anomalies = []
        
        # 1. Threat intelligence check
        if self.is_known_threat(ip_address):
            anomalies.append({
                'type': 'KNOWN_THREAT',
                'severity': 5,
                'message': f'IP {ip_address} is in threat intelligence database'
            })
        
        # 2. Port scanning detection
        if self.detect_port_scanning(ip_address):
            anomalies.append({
                'type': 'PORT_SCAN',
                'severity': 4,
                'message': f'Port scanning detected from {ip_address}'
            })
        
        # 3. Behavior deviation
        if session and self.detect_behavior_deviation(ip_address, session):
            anomalies.append({
                'type': 'BEHAVIOR_ANOMALY',
                'severity': 3,
                'message': f'Unusual behavior pattern detected from {ip_address}'
            })
        
        # 4. Data exfiltration patterns
        if session and self.detect_data_exfiltration(session):
            anomalies.append({
                'type': 'DATA_EXFILTRATION',
                'severity': 5,
                'message': f'Potential data exfiltration from {ip_address}'
            })
        
        # Process anomalies
        for anomaly in anomalies:
            self.handle_anomaly(ip_address, anomaly, session)
    
    def is_known_threat(self, ip_address):
        """Check if IP is in threat intelligence database"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT is_threat, threat_type, threat_score 
                FROM ip_intel 
                WHERE ip_address = ?
            ''', (ip_address,))
            
            result = cursor.fetchone()
            conn.close()
            
            if result and result[0]:
                return True
            
            return False
        except Exception as e:
            self.log_message(f"Threat check error: {e}", 'WARNING')
            return False
    
    def detect_port_scanning(self, ip_address):
        """Detect port scanning activity"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            # Check for connections to multiple ports in short time
            five_min_ago = (datetime.now() - timedelta(minutes=5)).strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute('''
                SELECT COUNT(DISTINCT destination_port) 
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
            ''', (ip_address, five_min_ago))
            
            port_count = cursor.fetchone()[0]
            conn.close()
            
            # Threshold: more than 10 different ports in 5 minutes
            return port_count > 10
            
        except Exception as e:
            self.log_message(f"Port scan detection error: {e}", 'WARNING')
            return False
    
    def detect_behavior_deviation(self, ip_address, session):
        """Detect deviations from normal behavior"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT avg_bytes_per_hour, avg_connections_per_hour, common_ports
                FROM behavior_baseline 
                WHERE ip_address = ?
            ''', (ip_address,))
            
            baseline = cursor.fetchone()
            if not baseline:
                return False
            
            avg_bytes, avg_conns, common_ports = baseline
            common_ports_list = common_ports.split(',') if common_ports else []
            
            # Calculate current hour metrics
            one_hour_ago = (datetime.now() - timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute('''
                SELECT SUM(bytes_transferred), COUNT(*)
                FROM ip_connections 
                WHERE source_ip = ? AND timestamp > ?
            ''', (ip_address, one_hour_ago))
            
            current_bytes, current_conns = cursor.fetchone()
            current_bytes = current_bytes or 0
            current_conns = current_conns or 0
            
            conn.close()
            
            # Check for significant deviations
            bytes_deviation = abs(current_bytes - avg_bytes) / max(avg_bytes, 1) if avg_bytes else 0
            conn_deviation = abs(current_conns - avg_conns) / max(avg_conns, 1) if avg_conns else 0
            
            # Check if using uncommon ports
            uncommon_port = str(session['dest_port']) not in common_ports_list if session else False
            
            return (bytes_deviation > 2 or  # 200% deviation
                    conn_deviation > 2 or  # 200% deviation
                    uncommon_port)
                    
        except Exception as e:
            self.log_message(f"Behavior deviation detection error: {e}", 'WARNING')
            return False
    
    def detect_data_exfiltration(self, session):
        """Detect potential data exfiltration patterns"""
        # Large data transfers to uncommon ports
        large_transfer = session['bytes'] > 1048576  # 1MB
        uncommon_port = session['dest_port'] not in [80, 443, 22, 25, 53]
        long_duration = session['session_duration'] > 300  # 5 minutes
        
        return large_transfer and uncommon_port and long_duration
    
    def handle_anomaly(self, ip_address, anomaly, session=None):
        """Handle detected anomalies"""
        context = {}
        if session:
            context = {
                'destination': session['dest_ip'],
                'port': session['dest_port'],
                'protocol': session['protocol'],
                'bytes': session['bytes'],
                'duration': session['session_duration']
            }
        
        # Generate detailed alert
        alert_msg = f"{anomaly['type']} detected from {ip_address}: {anomaly['message']}"
        context_str = json.dumps(context)
        
        # Record in database
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO alerts 
            (ip_address, alert_type, severity, message, context, timestamp)
            VALUES (?, ?, ?, ?, ?, datetime('now'))
        ''', (ip_address, anomaly['type'], anomaly['severity'], alert_msg, context_str))
        
        conn.commit()
        conn.close()
        
        # Perform reverse tracing for high severity alerts
        if anomaly['severity'] >= 4:
            self.suspicious_ips.add(ip_address)
            self.reverse_trace_ip(ip_address)
        
        # Send alert
        self.send_alert(ip_address, anomaly['type'], alert_msg, anomaly['severity'])
        
        self.log_message(f"ALERT: {alert_msg}", 'ALERT')
    
    def reverse_trace_ip(self, ip_address):
        """Enhanced reverse IP tracing"""
        self.log_message(f"Performing enhanced reverse trace for IP: {ip_address}")
        
        trace_result = {
            'ip': ip_address,
            'whois': None,
            'geo': None,
            'dns': None,
            'asn': None,
            'threat_intel': None,
            'connection_history': []
        }
        
        try:
            # 1. WHOIS lookup
            try:
                whois_result = subprocess.run(['whois', ip_address], 
                                             capture_output=True, text=True, timeout=30)
                trace_result['whois'] = self.parse_whois(whois_result.stdout)
            except Exception as e:
                self.log_message(f"WHOIS lookup failed: {e}", 'WARNING')
            
            # 2. GeoIP lookup
            try:
                geo_response = requests.get(f'http://ip-api.com/json/{ip_address}', timeout=10)
                if geo_response.status_code == 200:
                    trace_result['geo'] = geo_response.json()
            except Exception as e:
                self.log_message(f"GeoIP lookup failed: {e}", 'WARNING')
            
            # 3. DNS reverse lookup
            try:
                hostname = socket.gethostbyaddr(ip_address)[0]
                trace_result['dns'] = hostname
            except Exception:
                trace_result['dns'] = None
            
            # 4. ASN lookup
            try:
                asn_response = requests.get(f'https://api.bgpview.io/ip/{ip_address}', timeout=10)
                if asn_response.status_code == 200:
                    asn_data = asn_response.json()
                    trace_result['asn'] = {
                        'asn': asn_data.get('data', {}).get('prefixes', [{}])[0].get('asn'),
                        'description': asn_data.get('data', {}).get('prefixes', [{}])[0].get('description')
                    }
            except Exception as e:
                self.log_message(f"ASN lookup failed: {e}", 'WARNING')
            
            # 5. Threat intelligence check
            trace_result['threat_intel'] = self.get_threat_intel(ip_address)
            
            # 6. Connection history
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT destination_ip, destination_port, protocol, 
                       bytes_transferred, timestamp
                FROM ip_connections 
                WHERE source_ip = ? 
                ORDER BY timestamp DESC 
                LIMIT 20
            ''', (ip_address,))
            
            trace_result['connection_history'] = cursor.fetchall()
            conn.close()
            
            # Generate comprehensive report
            report = self.generate_trace_report(trace_result)
            self.log_message(report, 'TRACE')
            
            # Store in database
            self.store_trace_result(ip_address, trace_result)
            
        except Exception as e:
            self.log_message(f"Reverse trace error for {ip_address}: {e}", 'ERROR')
    
    def parse_whois(self, whois_text):
        """Parse WHOIS information"""
        parsed = {
            'raw': whois_text,
            'registrar': None,
            'created': None,
            'updated': None,
            'org': None,
            'country': None
        }
        
        # Simple parsing - can be enhanced with proper WHOIS parser
        for line in whois_text.split('\n'):
            if 'Registrar:' in line:
                parsed['registrar'] = line.split(':', 1)[1].strip()
            elif 'Creation Date:' in line or 'Created:' in line:
                parsed['created'] = line.split(':', 1)[1].strip()
            elif 'Updated Date:' in line or 'Updated:' in line:
                parsed['updated'] = line.split(':', 1)[1].strip()
            elif 'OrgName:' in line or 'Organization:' in line:
                parsed['org'] = line.split(':', 1)[1].strip()
            elif 'Country:' in line:
                parsed['country'] = line.split(':', 1)[1].strip()
        
        return parsed
    
    def get_threat_intel(self, ip_address):
        """Get threat intelligence for IP"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT is_threat, threat_type, threat_score, last_seen
                FROM ip_intel 
                WHERE ip_address = ?
            ''', (ip_address,))
            
            result = cursor.fetchone()
            conn.close()
            
            if result:
                return {
                    'is_threat': bool(result[0]),
                    'type': result[1],
                    'score': result[2],
                    'last_seen': result[3]
                }
            
            return {'is_threat': False}
            
        except Exception as e:
            self.log_message(f"Threat intel lookup error: {e}", 'WARNING')
            return {'is_threat': False}
    
    def generate_trace_report(self, trace_result):
        """Generate comprehensive trace report"""
        report = f"=== REVERSE TRACE REPORT for {trace_result['ip']} ===\n\n"
        
        # WHOIS
        if trace_result['whois']:
            report += "=== WHOIS Information ===\n"
            for key, value in trace_result['whois'].items():
                if value:
                    report += f"{key}: {value}\n"
            report += "\n"
        
        # Geo
        if trace_result['geo']:
            report += "=== Geographic Information ===\n"
            report += f"Country: {trace_result['geo'].get('country', 'Unknown')}\n"
            report += f"City: {trace_result['geo'].get('city', 'Unknown')}\n"
            report += f"ISP: {trace_result['geo'].get('isp', 'Unknown')}\n"
            report += f"Organization: {trace_result['geo'].get('org', 'Unknown')}\n\n"
        
        # DNS
        if trace_result['dns']:
            report += f"=== DNS Reverse Lookup ===\nHostname: {trace_result['dns']}\n\n"
        
        # ASN
        if trace_result['asn']:
            report += f"=== ASN Information ===\nASN: {trace_result['asn'].get('asn', 'Unknown')}\n"
            report += f"Description: {trace_result['asn'].get('description', 'Unknown')}\n\n"
        
        # Threat Intel
        if trace_result['threat_intel']:
            report += f"=== Threat Intelligence ===\n"
            report += f"Known Threat: {'Yes' if trace_result['threat_intel']['is_threat'] else 'No'}\n"
            if trace_result['threat_intel']['is_threat']:
                report += f"Threat Type: {trace_result['threat_intel'].get('type', 'Unknown')}\n"
                report += f"Threat Score: {trace_result['threat_intel'].get('score', 'Unknown')}\n"
            report += "\n"
        
        # Connection History
        if trace_result['connection_history']:
            report += "=== Recent Connection History ===\n"
            for conn in trace_result['connection_history']:
                report += f"{conn[0]}:{conn[1]} ({conn[2]}) - {conn[3]} bytes at {conn[4]}\n"
        
        return report
    
    def store_trace_result(self, ip_address, trace_result):
        """Store trace result in database"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            # Update IP intel table
            country = trace_result['geo'].get('country') if trace_result['geo'] else None
            city = trace_result['geo'].get('city') if trace_result['geo'] else None
            asn = trace_result['asn'].get('asn') if trace_result['asn'] else None
            asn_org = trace_result['asn'].get('description') if trace_result['asn'] else None
            hostname = trace_result['dns']
            
            is_threat = trace_result['threat_intel']['is_threat'] if trace_result['threat_intel'] else False
            threat_type = trace_result['threat_intel'].get('type') if trace_result['threat_intel'] else None
            threat_score = trace_result['threat_intel'].get('score') if trace_result['threat_intel'] else 0
            
            cursor.execute('''
                INSERT OR REPLACE INTO ip_intel 
                (ip_address, hostname, country, city, asn, asn_org, 
                 is_threat, threat_type, threat_score, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            ''', (ip_address, hostname, country, city, asn, asn_org, 
                  is_threat, threat_type, threat_score))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            self.log_message(f"Trace result storage error: {e}", 'ERROR')
    
    def send_alert(self, ip_address, alert_type, message, severity=1):
        """Enhanced alert sending with severity levels"""
        try:
            # Record in database
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO alerts 
                (ip_address, alert_type, severity, message, timestamp)
                VALUES (?, ?, ?, ?, datetime('now'))
            ''', (ip_address, alert_type, severity, message))
            
            conn.commit()
            conn.close()
            
            # Send email alert
            severity_labels = {1: 'LOW', 2: 'MEDIUM', 3: 'HIGH', 4: 'CRITICAL', 5: 'EMERGENCY'}
            subject = f"[{severity_labels.get(severity, 'INFO')}] IP Monitor Alert: {alert_type}"
            
            body = f"IP Monitor Alert\n\n"
            body += f"Severity: {severity_labels.get(severity, 'INFO')}\n"
            body += f"IP Address: {ip_address}\n"
            body += f"Alert Type: {alert_type}\n"
            body += f"Message: {message}\n"
            body += f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            
            msg = MIMEText(body)
            msg['Subject'] = subject
            msg['From'] = 'ip-monitor@example.com'
            msg['To'] = self.alert_email
            
            with smtplib.SMTP('localhost') as server:
                server.send_message(msg)
            
            self.log_message(f"Alert sent: {subject}", 'ALERT')
            
        except Exception as e:
            self.log_message(f"Alert sending failed: {e}", 'ERROR')
    
    def start(self):
        """Start the advanced monitoring service"""
        self.running = True
        self.log_message("Advanced IP Monitor Service started")
        
        try:
            while self.running:
                self.monitor_traffic()
                
                # Periodic tasks
                if datetime.now().minute % 15 == 0:  # Every 15 minutes
                    self.establish_behavior_baseline()
                    self.load_threat_intelligence()
                
                time.sleep(60)  # Main loop sleep
                
        except KeyboardInterrupt:
            self.log_message("Service stopped by user")
        except Exception as e:
            self.log_message(f"Service error: {e}", 'ERROR')
        finally:
            self.running = False
    
    def stop(self):
        """Stop the monitoring service"""
        self.running = False
        self.log_message("Advanced IP Monitor Service stopped")

if __name__ == '__main__':
    service = AdvancedIPMonitor()
    
    def signal_handler(sig, frame):
        service.stop()
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    service.start()