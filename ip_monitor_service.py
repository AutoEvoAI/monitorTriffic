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

class IPMonitorService:
    def __init__(self, config_file='/etc/ip_monitor.conf'):
        self.config_file = config_file
        self.config = self.load_config()
        self.db_file = self.config.get('database_file', '/var/log/ip_monitor.db')
        self.log_file = self.config.get('log_file', '/var/log/ip_monitor.log')
        self.alert_threshold = self.config.get('alert_threshold', 104857600)  # 100MB
        self.alert_email = self.config.get('alert_email', 'admin@example.com')
        self.monitor_interface = self.config.get('monitor_interface', 'eth0')
        self.running = False
        
        self.init_database()
        self.setup_iptables()
    
    def load_config(self):
        """加载配置文件"""
        config = {
            'database_file': '/var/log/ip_monitor.db',
            'log_file': '/var/log/ip_monitor.log',
            'alert_threshold': 104857600,
            'alert_email': 'admin@example.com',
            'monitor_interface': 'eth0'
        }
        
        if os.path.exists(self.config_file):
            with open(self.config_file, 'r') as f:
                for line in f:
                    if line.strip() and not line.startswith('#'):
                        key, value = line.strip().split('=', 1)
                        config[key.strip()] = value.strip()
        
        return config
    
    def init_database(self):
        """初始化数据库"""
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ip_traffic (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                bytes_sent INTEGER NOT NULL,
                packets_sent INTEGER NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ip_tracking (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                destination_ip TEXT,
                destination_port INTEGER,
                protocol TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                message TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def setup_iptables(self):
        """设置iptables规则"""
        try:
            # 清除现有规则
            subprocess.run(['iptables', '-F'], check=True)
            subprocess.run(['iptables', '-X'], check=True)
            
            # 创建新链
            subprocess.run(['iptables', '-N', 'IP_TRACKING'], check=True)
            
            # 跟踪出站流量
            subprocess.run(['iptables', '-A', 'OUTPUT', '-j', 'IP_TRACKING'], check=True)
            subprocess.run(['iptables', '-A', 'IP_TRACKING', '-m', 'state', '--state', 'NEW,ESTABLISHED', '-j', 'ACCEPT'], check=True)
            
            # 记录所有出站连接
            subprocess.run(['iptables', '-A', 'IP_TRACKING', '-j', 'LOG', '--log-prefix', 'IP_TRACK: ', '--log-level', '4'], check=True)
            subprocess.run(['iptables', '-A', 'IP_TRACKING', '-j', 'ACCEPT'], check=True)
            
            self.log_message("iptables rules configured successfully")
        except subprocess.CalledProcessError as e:
            self.log_message(f"Failed to configure iptables: {e}")
    
    def log_message(self, message):
        """记录日志消息"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        log_entry = f"[{timestamp}] {message}\n"
        
        with open(self.log_file, 'a') as f:
            f.write(log_entry)
        
        print(log_entry.strip())
    
    def monitor_traffic(self):
        """监控网络流量"""
        self.log_message("Starting traffic monitoring...")
        
        try:
            # 使用tcpdump捕获流量
            capture_file = '/tmp/traffic.pcap'
            tcpdump_cmd = ['tcpdump', '-i', self.monitor_interface, '-n', '-c', '1000', '-w', capture_file]
            
            process = subprocess.Popen(tcpdump_cmd)
            time.sleep(10)  # 捕获10秒流量
            process.terminate()
            process.wait()
            
            # 分析捕获的流量
            self.analyze_traffic(capture_file)
            
        except Exception as e:
            self.log_message(f"Traffic monitoring error: {e}")
    
    def analyze_traffic(self, pcap_file):
        """分析PCAP文件"""
        try:
            # 使用tshark分析流量
            tshark_cmd = [
                'tshark', '-r', pcap_file, 
                '-T', 'fields', 
                '-e', 'ip.src', 
                '-e', 'ip.dst', 
                '-e', 'tcp.dstport', 
                '-e', 'udp.dstport', 
                '-e', 'frame.len'
            ]
            
            result = subprocess.run(tshark_cmd, capture_output=True, text=True)
            
            for line in result.stdout.split('\n'):
                if line.strip():
                    parts = line.split('\t')
                    src_ip = parts[0] if len(parts) > 0 else ''
                    dst_ip = parts[1] if len(parts) > 1 else ''
                    tcp_port = parts[2] if len(parts) > 2 else ''
                    udp_port = parts[3] if len(parts) > 3 else ''
                    packet_len = parts[4] if len(parts) > 4 else '0'
                    
                    if src_ip and packet_len:
                        dst_port = tcp_port if tcp_port else udp_port
                        protocol = 'TCP' if tcp_port else 'UDP' if udp_port else 'UNKNOWN'
                        
                        self.record_traffic(src_ip, dst_ip, dst_port, protocol, int(packet_len))
                        self.check_traffic_alert(src_ip)
            
        except Exception as e:
            self.log_message(f"Traffic analysis error: {e}")
    
    def record_traffic(self, src_ip, dst_ip, dst_port, protocol, packet_len):
        """记录流量数据"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            # 记录流量统计
            cursor.execute('''
                INSERT INTO ip_traffic (ip_address, bytes_sent, packets_sent, timestamp)
                VALUES (?, ?, ?, datetime('now'))
            ''', (src_ip, packet_len, 1))
            
            # 记录跟踪信息
            cursor.execute('''
                INSERT INTO ip_tracking (ip_address, destination_ip, destination_port, protocol, timestamp)
                VALUES (?, ?, ?, ?, datetime('now'))
            ''', (src_ip, dst_ip, dst_port, protocol))
            
            conn.commit()
            conn.close()
        except Exception as e:
            self.log_message(f"Database error: {e}")
    
    def check_traffic_alert(self, ip_address):
        """检查流量是否超过阈值"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            # 获取最近1小时的流量
            one_hour_ago = (datetime.now() - timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute('''
                SELECT SUM(bytes_sent) FROM ip_traffic 
                WHERE ip_address = ? AND timestamp > ?
            ''', (ip_address, one_hour_ago))
            
            result = cursor.fetchone()
            total_bytes = result[0] if result[0] else 0
            
            conn.close()
            
            if total_bytes > self.alert_threshold:
                alert_msg = f"High traffic detected: {total_bytes} bytes in last hour"
                self.send_alert(ip_address, 'TRAFFIC_THRESHOLD', alert_msg)
                self.reverse_trace_ip(ip_address)
                
        except Exception as e:
            self.log_message(f"Alert check error: {e}")
    
    def send_alert(self, ip_address, alert_type, message):
        """发送警报"""
        try:
            # 记录到数据库
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO alerts (ip_address, alert_type, message, timestamp)
                VALUES (?, ?, ?, datetime('now'))
            ''', (ip_address, alert_type, message))
            
            conn.commit()
            conn.close()
            
            # 发送邮件
            msg = MIMEText(f"IP Alert: {ip_address}\n\n{message}")
            msg['Subject'] = f'IP Monitor Alert: {alert_type}'
            msg['From'] = 'ip-monitor@example.com'
            msg['To'] = self.alert_email
            
            with smtplib.SMTP('localhost') as server:
                server.send_message(msg)
            
            self.log_message(f"Alert sent for {ip_address}: {message}")
            
        except Exception as e:
            self.log_message(f"Failed to send alert: {e}")
    
    def reverse_trace_ip(self, ip_address):
        """反向追踪IP"""
        self.log_message(f"Performing reverse trace for IP: {ip_address}")
        
        try:
            # WHOIS查询
            whois_result = subprocess.run(['whois', ip_address], capture_output=True, text=True)
            
            # 地理位置查询
            geo_result = subprocess.run(
                ['curl', '-s', f'http://ip-api.com/json/{ip_address}'],
                capture_output=True, text=True
            )
            
            # 连接历史
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT destination_ip, destination_port, protocol, timestamp 
                FROM ip_tracking 
                WHERE ip_address = ? 
                ORDER BY timestamp DESC 
                LIMIT 10
            ''', (ip_address,))
            
            history = cursor.fetchall()
            conn.close()
            
            # 记录反向追踪结果
            trace_result = f"Reverse Trace for {ip_address}\n"
            trace_result += f"=== WHOIS ===\n{whois_result.stdout}\n"
            trace_result += f"=== Geo Info ===\n{geo_result.stdout}\n"
            trace_result += "=== Connection History ===\n"
            
            for record in history:
                trace_result += f"{record[0]}:{record[1]} ({record[2]}) at {record[3]}\n"
            
            self.log_message(trace_result)
            
        except Exception as e:
            self.log_message(f"Reverse trace error for {ip_address}: {e}")
    
    def start(self):
        """启动监控服务"""
        self.running = True
        self.log_message("IP Monitor Service started")
        
        try:
            while self.running:
                self.monitor_traffic()
                time.sleep(60)  # 每分钟检查一次
                
        except KeyboardInterrupt:
            self.log_message("Service stopped by user")
        except Exception as e:
            self.log_message(f"Service error: {e}")
        finally:
            self.running = False
    
    def stop(self):
        """停止监控服务"""
        self.running = False
        self.log_message("IP Monitor Service stopped")

if __name__ == '__main__':
    service = IPMonitorService()
    
    def signal_handler(sig, frame):
        service.stop()
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    service.start()