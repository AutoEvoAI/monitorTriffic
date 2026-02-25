#!/bin/bash

# Advanced IP Monitor Installation Script

echo "Installing Advanced IP Monitor Service..."

# Create directories
mkdir -p /var/log/ip_monitor
mkdir -p /etc/ip_monitor

# Copy configuration files
cp /workspace/project/advanced_ip_monitor.conf /etc/ip_monitor.conf
cp /workspace/project/advanced_ip_monitor.py /usr/local/bin/advanced_ip_monitor.py
chmod +x /usr/local/bin/advanced_ip_monitor.py

# Create systemd service file
cat > /etc/systemd/system/advanced-ip-monitor.service << 'EOF'
[Unit]
Description=Advanced IP Monitor and Tracking Service
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /usr/local/bin/advanced_ip_monitor.py
Restart=on-failure
RestartSec=30s
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF

# Install dependencies
echo "Installing dependencies..."
apt-get update
apt-get install -y tcpdump tshark sqlite3 whois curl python3-pip python3-requests
pip3 install --upgrade pip

# Reload systemd
echo "Reloading systemd..."
systemctl daemon-reload

# Enable and start service
echo "Starting Advanced IP Monitor service..."
systemctl enable advanced-ip-monitor.service
systemctl start advanced-ip-monitor.service

# Check status
echo "Service status:"
systemctl status advanced-ip-monitor.service --no-pager

echo "Installation completed!"
echo "Configuration file: /etc/ip_monitor.conf"
echo "Logs: /var/log/advanced_ip_monitor.log"
echo "Database: /var/log/advanced_ip_monitor.db"
echo "Service management: systemctl start/stop/status advanced-ip-monitor"