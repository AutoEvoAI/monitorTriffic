#!/bin/bash

# Install dependencies for Integrated IP Monitor

echo "Installing dependencies for Integrated IP Monitor..."

# Update package list
apt-get update

# Install required packages
apt-get install -y \
    python3 \
    python3-pip \
    sqlite3 \
    tcpdump \
    tshark \
    whois \
    curl \
    wget \
    net-tools \
    iputils-ping \
    dnsutils

# Install Python dependencies
pip3 install --upgrade pip
pip3 install requests

# Create necessary directories
mkdir -p /var/log/ip_monitor
mkdir -p /etc/ip_monitor

# Set permissions
chmod -R 755 /var/log/ip_monitor

# Install Node.js for frontend (optional)
echo "Installing Node.js for frontend development..."
curl -fsSL https://deb.nodesource.com/setup_18.x | bash -
apt-get install -y nodejs

# Install frontend dependencies
cd /workspace/project/ip-monitor-frontend
npm install

# Build frontend
npm run build

echo "Dependencies installed successfully!"
echo "You can now start the monitor with: scripts/start_monitor.sh"