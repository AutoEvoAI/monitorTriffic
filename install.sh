#!/bin/bash

# IP Monitor Installation Script

echo "Installing IP Monitor Service..."

# Create log directory
mkdir -p /var/log/ip_monitor

# Copy configuration file
cp /workspace/project/ip_monitor.conf /etc/ip_monitor.conf

# Copy service file
cp /workspace/project/ip-monitor.service /etc/systemd/system/ip-monitor.service

# Copy main script
cp /workspace/project/ip_monitor_service.py /usr/local/bin/ip_monitor_service.py
chmod +x /usr/local/bin/ip_monitor_service.py

# Install dependencies
echo "Installing dependencies..."
apt-get update
apt-get install -y tcpdump tshark sqlite3 whois curl python3-pip
pip3 install --upgrade pip

# Reload systemd
echo "Reloading systemd..."
systemctl daemon-reload

# Enable and start service
echo "Starting IP Monitor service..."
systemctl enable ip-monitor.service
systemctl start ip-monitor.service

# Check status
echo "Service status:"
systemctl status ip-monitor.service --no-pager

echo "Installation completed!"
echo "Logs will be available at: /var/log/ip_monitor.log"
echo "Database will be stored at: /var/log/ip_monitor.db"