#!/bin/bash

# IP反向追踪与流量监控系统
# 实时统计IP出流量并进行反向追踪

# 配置参数
CONFIG_FILE="/etc/ip_monitor.conf"
DATABASE_FILE="/var/log/ip_monitor.db"
LOG_FILE="/var/log/ip_monitor.log"
ALERT_THRESHOLD=104857600  # 100MB阈值
ALERT_EMAIL="admin@example.com"

# 创建配置文件
create_config() {
    cat > "$CONFIG_FILE" << EOF
# IP Monitor Configuration
ALERT_THRESHOLD=$ALERT_THRESHOLD
ALERT_EMAIL="$ALERT_EMAIL"
MONITOR_INTERFACE="eth0"
TRACKING_ENABLED=true
EOF
}

# 初始化数据库
init_database() {
    sqlite3 "$DATABASE_FILE" <<EOF
CREATE TABLE IF NOT EXISTS ip_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    bytes_sent INTEGER NOT NULL,
    packets_sent INTEGER NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(ip_address, timestamp)
);

CREATE TABLE IF NOT EXISTS ip_tracking (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    destination_ip TEXT,
    destination_port INTEGER,
    protocol TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    message TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);
EOF
}

# 设置iptables规则
setup_iptables() {
    # 清除现有规则
    iptables -F
    iptables -X
    
    # 创建新链
    iptables -N IP_TRACKING
    
    # 跟踪出站流量
    iptables -A OUTPUT -j IP_TRACKING
    iptables -A IP_TRACKING -m state --state NEW,ESTABLISHED -j ACCEPT
    
    # 记录所有出站连接
    iptables -A IP_TRACKING -j LOG --log-prefix "IP_TRACK: " --log-level 4
    iptables -A IP_TRACKING -j ACCEPT
}

# 实时流量监控
monitor_traffic() {
    echo "Starting real-time traffic monitoring..."
    
    # 使用tcpdump捕获流量并分析
    tcpdump -i eth0 -n -c 1000 -w /tmp/traffic.pcap &
    TCPDUMP_PID=$!
    
    # 分析捕获的流量
    sleep 5
    kill $TCPDUMP_PID
    
    # 使用tshark分析流量
    tshark -r /tmp/traffic.pcap -T fields -e ip.src -e ip.dst -e tcp.dstport -e udp.dstport -e frame.len | 
    while read -r src_ip dst_ip dst_port1 dst_port2 packet_len; do
        # 确定目标端口
        dst_port=${dst_port1:-$dst_port2}
        protocol="TCP"
        if [ -z "$dst_port1" ] && [ -n "$dst_port2" ]; then
            protocol="UDP"
        fi
        
        # 更新数据库
        sqlite3 "$DATABASE_FILE" <<EOF
INSERT OR IGNORE INTO ip_traffic (ip_address, bytes_sent, packets_sent, timestamp)
VALUES ('$src_ip', $packet_len, 1, datetime('now'));

INSERT INTO ip_tracking (ip_address, destination_ip, destination_port, protocol, timestamp)
VALUES ('$src_ip', '$dst_ip', $dst_port, '$protocol', datetime('now'));
EOF
        
        # 检查流量阈值
        check_alert_threshold "$src_ip" $packet_len
    done
}

# 检查流量阈值
check_alert_threshold() {
    local ip=$1
    local bytes=$2
    
    # 获取当前总流量
    total_bytes=$(sqlite3 "$DATABASE_FILE" "SELECT SUM(bytes_sent) FROM ip_traffic WHERE ip_address='$ip' AND timestamp > datetime('now', '-1 hour');")
    
    if [ -z "$total_bytes" ]; then
        total_bytes=0
    fi
    
    # 检查是否超过阈值
    if [ $total_bytes -gt $ALERT_THRESHOLD ]; then
        send_alert "$ip" "High traffic detected: $total_bytes bytes in last hour"
    fi
}

# 发送警报
send_alert() {
    local ip=$1
    local message=$2
    
    echo "ALERT: $ip - $message" >> "$LOG_FILE"
    
    # 记录到数据库
    sqlite3 "$DATABASE_FILE" <<EOF
INSERT INTO alerts (ip_address, alert_type, message, timestamp)
VALUES ('$ip', 'TRAFFIC_THRESHOLD', '$message', datetime('now'));
EOF
    
    # 发送邮件警报
    echo "IP Alert: $ip" | mail -s "High Traffic Alert" "$ALERT_EMAIL"
}

# IP反向追踪
reverse_trace_ip() {
    local ip=$1
    
    echo "Performing reverse trace for IP: $ip"
    
    # 查询whois信息
    whois_info=$(whois $ip 2>/dev/null)
    
    # 查询地理位置
    geo_info=$(curl -s "http://ip-api.com/json/$ip")
    
    # 查询历史连接
    history=$(sqlite3 "$DATABASE_FILE" "SELECT destination_ip, destination_port, protocol, timestamp FROM ip_tracking WHERE ip_address='$ip' ORDER BY timestamp DESC LIMIT 10;")
    
    echo "Reverse Trace Results for $ip:"
    echo "=== WHOIS Info ==="
    echo "$whois_info"
    echo "=== Geo Info ==="
    echo "$geo_info"
    echo "=== Connection History ==="
    echo "$history"
}

# 主监控循环
main_monitor() {
    echo "Starting IP Monitor Service..."
    
    # 初始化
    create_config
    init_database
    setup_iptables
    
    # 无限循环监控
    while true; do
        echo "$(date) - Monitoring cycle started" >> "$LOG_FILE"
        monitor_traffic
        
        # 检查所有IP的流量
        sqlite3 "$DATABASE_FILE" "SELECT ip_address, SUM(bytes_sent) as total_bytes FROM ip_traffic WHERE timestamp > datetime('now', '-1 hour') GROUP BY ip_address;" | 
        while read -r ip total_bytes; do
            if [ $total_bytes -gt $ALERT_THRESHOLD ]; then
                send_alert "$ip" "High traffic detected: $total_bytes bytes in last hour"
                reverse_trace_ip "$ip"
            fi
        done
        
        sleep 60
    done
}

# 启动监控
main_monitor