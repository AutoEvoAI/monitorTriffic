#!/bin/bash

# Integrated IP Monitor Setup Script

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Install dependencies
echo "Installing dependencies..."
$SCRIPT_DIR/install_dependencies.sh

# Copy configuration files
echo "Setting up configuration..."
cp "$PROJECT_DIR/suspicious_ip_detector/config.py" "/etc/ip_monitor/suspicious_ip_detector_config.py"

# Create log directory
mkdir -p /var/log/ip_monitor
chmod 755 /var/log/ip_monitor

# Initialize database
echo "Initializing database..."
python3 "$PROJECT_DIR/integrated_monitor.py" --init-db

# Build frontend
echo "Building frontend..."
cd "$PROJECT_DIR/ip-monitor-frontend"
npm run build

# Create systemd service (for systems that support it)
if [ -d /etc/systemd/system ]; then
    echo "Creating systemd service..."
    cp "$PROJECT_DIR/integrated_monitor.service" /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable integrated_monitor.service
    echo "Systemd service created. You can start it with: systemctl start integrated_monitor"
else
    echo "Systemd not available. Using script-based startup."
fi

echo ""
echo "Setup completed successfully!"
echo ""
echo "To start the monitor:"
echo "  $SCRIPT_DIR/start_monitor.sh"
echo ""
echo "To stop the monitor:"
echo "  $SCRIPT_DIR/stop_monitor.sh"
echo ""
echo "To check status:"
echo "  $SCRIPT_DIR/status_monitor.sh"
echo ""
echo "Configuration file: /etc/ip_monitor/suspicious_ip_detector_config.py"
echo "Logs: /var/log/ip_monitor/integrated_monitor.log"
echo "Database: /var/log/integrated_ip_monitor.db"