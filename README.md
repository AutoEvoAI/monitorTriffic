# Advanced IP Monitor and Reverse Tracking System

## 系统概述

这是一个基于Linux的高级IP监控与反向追踪系统，结合了网络安全理论和实际应用需求，提供全面的IP活动监控、异常检测和反向追踪功能。

## 核心功能

### 1. 实时流量监控
- 使用tcpdump + tshark捕获和分析网络流量
- 会话级别的流量统计和分析
- 多协议支持（TCP/UDP/ICMP）
- 实时字节和数据包计数

### 2. 行为分析引擎
- 自动建立正常行为基线（7天历史数据）
- 实时行为偏离检测
- 动态学习常用端口和活动模式
- 自适应阈值调整

### 3. 高级异常检测
- **端口扫描检测**：5分钟内超过15个不同端口
- **数据渗漏检测**：大量数据传输到非标准端口
- **DDoS检测**：异常高连接率
- **C2通信检测**：可疑命令与控制模式
- **威胁情报匹配**：与外部威胁数据库对接

### 4. 反向追踪系统
- **WHOIS查询**：完整注册信息解析
- **地理定位**：国家/城市级精度
- **DNS反向解析**：主机名查找
- **ASN分析**：自治系统和路由信息
- **历史连接分析**：最近20次连接的详细记录

### 5. 智能警报系统
- 多级别警报（1-5级严重程度）
- 上下文丰富的警报信息
- 多渠道通知（邮件、日志、数据库）
- 自动反向追踪触发

## 技术架构

```
┌───────────────────────────────────────────────────┐
│                 Advanced IP Monitor                 │
├─────────────────┬─────────────────┬─────────────────┤
│  Traffic Capture │ Behavior Analysis │ Reverse Tracing │
├─────────────────┼─────────────────┼─────────────────┤
│  tcpdump/tshark │ ML Anomaly Detect│ WHOIS/GeoIP     │
│  iptables        │ Pattern Learning │ DNS/ASN Lookup  │
│  NetFilter       │ Baseline Est.    │ Threat Intel    │
└─────────────────┴─────────────────┴─────────────────┘
                       │
                       ▼
┌───────────────────────────────────────────────────┐
│                 Data Storage Layer                 │
├─────────────────┬─────────────────┬─────────────────┤
│   SQLite DB     │   Log Files     │   Alert System  │
│  - Connections  │  - Raw Logs     │  - Email         │
│  - Traffic Stats│  - Debug Logs   │  - Webhooks      │
│  - IP Intel     │  - Audit Logs   │  - SIEM Integration│
│  - Alerts       │                 │                 │
└─────────────────┴─────────────────┴─────────────────┘
```

## 详细技术实现

### 1. 流量捕获层

#### 1.1 包捕获
```python
# 使用tcpdump进行原始包捕获
tcpdump_cmd = [
    'tcpdump', '-i', interface, 
    '-n', '-c', '2000', '-w', capture_file,
    '-s', '0',  # 全包捕获
    'not', 'port', '22'  # 排除SSH减少噪声
]
```

#### 1.2 会话重建
```python
# 使用tshark进行会话分析
tshark_cmd = [
    'tshark', '-r', pcap_file, 
    '-q', '-z', 'conv,ip',  # 会话分析
    '-T', 'fields', 
    '-e', 'ip.src', '-e', 'ip.dst', 
    '-e', 'tcp.srcport', '-e', 'tcp.dstport',
    '-e', 'udp.srcport', '-e', 'udp.dstport',
    '-e', 'frame.len', '-e', 'frame.time'
]
```

#### 1.3 会话处理算法
```python
# 会话跟踪和聚合
sessions = {}
for each_packet:
    session_key = f"{src_ip}:{sport}->{dst_ip}:{dport}:{protocol}"
    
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
    
    # 更新会话统计
    sessions[session_key]['bytes'] += packet_len
    sessions[session_key]['packets'] += 1
    sessions[session_key]['end_time'] = timestamp
```

### 2. 行为分析引擎

#### 2.1 基线建立
```python
# 从历史数据建立基线
cursor.execute('''
    SELECT ip_address, 
           AVG(bytes_sent) as avg_bytes,
           COUNT(*) as connection_count,
           GROUP_CONCAT(DISTINCT destination_port) as ports
    FROM ip_connections 
    WHERE timestamp > datetime('now', '-7 days')
    GROUP BY ip_address
''')

# 存储基线
cursor.execute('''
    INSERT OR REPLACE INTO behavior_baseline 
    (ip_address, avg_bytes_per_hour, avg_connections_per_hour, 
     common_ports, last_updated)
    VALUES (?, ?, ?, ?, datetime('now'))
''', (ip, avg_bytes, conn_count/168, ports))  # 7天=168小时
```

#### 2.2 偏离检测
```python
# 计算当前与基线的偏离
def detect_behavior_deviation(ip_address, session):
    # 获取基线
    cursor.execute('''
        SELECT avg_bytes_per_hour, avg_connections_per_hour
        FROM behavior_baseline WHERE ip_address = ?
    ''', (ip_address,))
    
    baseline = cursor.fetchone()
    if not baseline:
        return False
    
    # 计算当前指标
    cursor.execute('''
        SELECT SUM(bytes_transferred), COUNT(*)
        FROM ip_connections 
        WHERE source_ip = ? AND timestamp > datetime('now', '-1 hour')
    ''', (ip_address,))
    
    current_bytes, current_conns = cursor.fetchone()
    
    # 计算偏离百分比
    bytes_deviation = abs(current_bytes - baseline[0]) / max(baseline[0], 1)
    conn_deviation = abs(current_conns - baseline[1]) / max(baseline[1], 1)
    
    # 检查是否超过阈值
    return bytes_deviation > 2.0 or conn_deviation > 2.0
```

### 3. 异常检测算法

#### 3.1 端口扫描检测
```python
def detect_port_scanning(ip_address):
    # 检查5分钟内不同端口数量
    cursor.execute('''
        SELECT COUNT(DISTINCT destination_port) 
        FROM ip_connections 
        WHERE source_ip = ? AND timestamp > datetime('now', '-5 minutes')
    ''', (ip_address,))
    
    port_count = cursor.fetchone()[0]
    
    # 阈值: 5分钟内超过15个不同端口
    return port_count > 15
```

#### 3.2 数据渗漏检测
```python
def detect_data_exfiltration(session):
    # 大量数据传输到非标准端口
    large_transfer = session['bytes'] > 1048576  # 1MB
    uncommon_port = session['dest_port'] not in [80, 443, 22, 25, 53]
    long_duration = session['session_duration'] > 300  # 5分钟
    
    return large_transfer and uncommon_port and long_duration
```

### 4. 反向追踪系统

#### 4.1 WHOIS解析
```python
def parse_whois(whois_text):
    parsed = {
        'registrar': None,
        'created': None,
        'updated': None,
        'org': None,
        'country': None
    }
    
    for line in whois_text.split('\n'):
        if 'Registrar:' in line:
            parsed['registrar'] = line.split(':', 1)[1].strip()
        elif 'Creation Date:' in line:
            parsed['created'] = line.split(':', 1)[1].strip()
        elif 'Updated Date:' in line:
            parsed['updated'] = line.split(':', 1)[1].strip()
        elif 'Organization:' in line:
            parsed['org'] = line.split(':', 1)[1].strip()
        elif 'Country:' in line:
            parsed['country'] = line.split(':', 1)[1].strip()
    
    return parsed
```

#### 4.2 地理定位
```python
def get_geo_info(ip_address):
    try:
        response = requests.get(
            f'http://ip-api.com/json/{ip_address}',
            timeout=10
        )
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        log_message(f"GeoIP lookup failed: {e}")
    return None
```

#### 4.3 ASN查询
```python
def get_asn_info(ip_address):
    try:
        response = requests.get(
            f'https://api.bgpview.io/ip/{ip_address}',
            timeout=10
        )
        if response.status_code == 200:
            data = response.json()
            return {
                'asn': data['data']['prefixes'][0]['asn'],
                'description': data['data']['prefixes'][0]['description']
            }
    except Exception as e:
        log_message(f"ASN lookup failed: {e}")
    return None
```

### 5. 数据库设计

#### 5.1 核心表结构

**ip_connections** - 会话记录
```sql
CREATE TABLE ip_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    destination_port INTEGER,
    protocol TEXT,
    bytes_transferred INTEGER,
    packets_transferred INTEGER,
    session_duration REAL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

**ip_intel** - 威胁情报和地理信息
```sql
CREATE TABLE ip_intel (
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
);
```

**behavior_baseline** - 行为基线
```sql
CREATE TABLE behavior_baseline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    avg_bytes_per_hour REAL,
    avg_connections_per_hour REAL,
    common_ports TEXT,
    active_hours TEXT,
    last_updated DATETIME,
    UNIQUE(ip_address)
);
```

**alerts** - 警报记录
```sql
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity INTEGER DEFAULT 1,
    message TEXT,
    context TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);
```

#### 5.2 性能优化
```sql
-- 为常用查询创建索引
CREATE INDEX idx_ip_connections_source ON ip_connections(source_ip);
CREATE INDEX idx_ip_connections_dest ON ip_connections(destination_ip);
CREATE INDEX idx_ip_intel_ip ON ip_intel(ip_address);
CREATE INDEX idx_alerts_ip ON alerts(ip_address);
CREATE INDEX idx_alerts_timestamp ON alerts(timestamp);
```

### 6. 警报系统

#### 6.1 多级别警报
```python
def send_alert(ip_address, alert_type, message, severity=1):
    severity_labels = {
        1: 'LOW',
        2: 'MEDIUM', 
        3: 'HIGH',
        4: 'CRITICAL',
        5: 'EMERGENCY'
    }
    
    # 数据库记录
    cursor.execute('''
        INSERT INTO alerts 
        (ip_address, alert_type, severity, message, timestamp)
        VALUES (?, ?, ?, ?, datetime('now'))
    ''', (ip_address, alert_type, severity, message))
    
    # 邮件通知
    subject = f"[{severity_labels[severity]}] IP Monitor Alert: {alert_type}"
    body = f"IP: {ip_address}\nType: {alert_type}\nSeverity: {severity_labels[severity]}\nMessage: {message}"
    
    # 发送邮件
    msg = MIMEText(body)
    msg['Subject'] = subject
    msg['From'] = 'ip-monitor@example.com'
    msg['To'] = config['alert_email']
    
    with smtplib.SMTP('localhost') as server:
        server.send_message(msg)
```

#### 6.2 自动反向追踪触发
```python
def handle_anomaly(ip_address, anomaly, session=None):
    # 记录警报
    send_alert(ip_address, anomaly['type'], anomaly['message'], anomaly['severity'])
    
    # 高严重性警报触发反向追踪
    if anomaly['severity'] >= 4:
        suspicious_ips.add(ip_address)
        reverse_trace_ip(ip_address)
```

## 部署与配置

### 1. 系统要求
- Linux系统（Ubuntu/CentOS等）
- Python 3.6+
- root权限（用于包捕获）

### 2. 依赖安装
```bash
apt-get update
apt-get install -y tcpdump tshark sqlite3 whois curl python3-pip
pip3 install requests
```

### 3. 安装步骤
```bash
# 复制文件
cp advanced_ip_monitor.py /usr/local/bin/
cp advanced_ip_monitor.conf /etc/ip_monitor.conf
cp advanced-ip-monitor.service /etc/systemd/system/

# 设置权限
chmod +x /usr/local/bin/advanced_ip_monitor.py

# 启动服务
systemctl daemon-reload
systemctl enable advanced-ip-monitor
systemctl start advanced-ip-monitor
```

### 4. 配置文件

**/etc/ip_monitor.conf**
```ini
# 数据库和日志配置
database_file=/var/log/advanced_ip_monitor.db
log_file=/var/log/advanced_ip_monitor.log

# 警报配置
alert_threshold=104857600  # 100MB
alert_email=admin@example.com

# 网络配置
monitor_interface=eth0

# 高级功能
behavior_analysis=true
anomaly_detection=true
dns_resolution=true
geo_lookup=true
asn_lookup=true

# 阈值配置
sensitivity_level=3
port_scan_threshold=15
max_connections_threshold=50
```

## 使用方法

### 1. 服务管理
```bash
# 启动服务
systemctl start advanced-ip-monitor

# 停止服务
systemctl stop advanced-ip-monitor

# 查看状态
systemctl status advanced-ip-monitor

# 查看日志
journalctl -u advanced-ip-monitor -f
```

### 2. 日志查看
```bash
# 主日志文件
tail -f /var/log/advanced_ip_monitor.log

# 数据库查询
sqlite3 /var/log/advanced_ip_monitor.db
```

### 3. 数据库查询示例
```sql
-- 查看最近警报
SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 10;

-- 查看可疑IP
SELECT * FROM ip_intel WHERE is_threat = 1;

-- 查看活动连接
SELECT * FROM ip_connections WHERE timestamp > datetime('now', '-1 hour');

-- 查看行为基线
SELECT * FROM behavior_baseline;
```

### 4. 手动反向追踪
```python
# 在Python控制台中
from advanced_ip_monitor import AdvancedIPMonitor
monitor = AdvancedIPMonitor()
monitor.reverse_trace_ip("1.2.3.4")
```

## 性能优化

### 1. 内存管理
- 使用生成器处理大型PCAP文件
- 定期清理旧数据
- 使用数据库索引优化查询

### 2. CPU优化
- 会话处理批量化
- 后台线程处理耗时操作
- 限制并发查询数量

### 3. 存储优化
- 定期归档旧数据
- 使用VACUUM优化SQLite数据库
- 压缩历史日志

## 安全考虑

### 1. 权限管理
- 服务以root运行（必要，用于包捕获）
- 数据库文件权限控制
- 日志文件旋转和保护

### 2. 数据保护
- 敏感信息加密存储
- 定期备份重要数据
- 访问控制列表

### 3. 合规性
- 日志保留策略
- 数据隐私保护
- 合规审计跟踪

## 故障排除

### 1. 常见问题

**服务无法启动**：
- 检查依赖是否安装：`which tcpdump tshark`
- 检查权限：`sudo -u root whoami`
- 检查日志：`journalctl -u advanced-ip-monitor`

**性能问题**：
- 减少监控接口数量
- 调整捕获包数量（-c参数）
- 优化数据库索引

**误报过多**：
- 调整灵敏度级别
- 更新行为基线
- 微调检测阈值

### 2. 调试方法

**启用调试日志**：
```python
# 在代码中添加
self.log_message("Debug info", "DEBUG")
```

**手动测试**：
```bash
# 手动捕获流量
tcpdump -i eth0 -c 100 -w test.pcap

# 手动分析
python3 -c "
from advanced_ip_monitor import AdvancedIPMonitor
monitor = AdvancedIPMonitor()
monitor.analyze_traffic_with_sessions('test.pcap')
"
```

## 扩展与集成

### 1. SIEM集成
- 通过syslog转发警报
- REST API接口
- Elasticsearch集成

### 2. 云集成
- AWS CloudWatch
- Azure Monitor
- Google Cloud Operations

### 3. 自定义插件
- 自定义检测规则
- 外部数据源集成
- 自定义警报处理器

## 许可证

本项目采用MIT许可证，详见LICENSE文件。

## 联系方式

如有问题或建议，请联系：admin@example.com

---

**版本**：1.0.0
**更新日期**：2023-11-15
**作者**：Advanced Monitoring Team