#!/bin/bash

# Integrated IP Monitor Start Script

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
LOG_DIR="/var/log/ip_monitor"
LOG_FILE="$LOG_DIR/integrated_monitor.log"
PID_FILE="$LOG_DIR/integrated_monitor.pid"

# Create log directory if it doesn't exist
mkdir -p "$LOG_DIR"

# Check if already running
if [ -f "$PID_FILE" ]; then
    PID=$(cat "$PID_FILE")
    if ps -p $PID > /dev/null; then
        echo "Integrated IP Monitor is already running (PID: $PID)"
        exit 1
    else
        # Remove stale PID file
        rm -f "$PID_FILE"
    fi
fi

# Start the monitor
echo "Starting Integrated IP Monitor..."
cd "$PROJECT_DIR"

# Run in background and redirect output
nohup python3 integrated_monitor.py > "$LOG_FILE" 2>&1 &

# Save PID
PID=$!
echo $PID > "$PID_FILE"

echo "Integrated IP Monitor started successfully (PID: $PID)"
echo "Logs are being written to: $LOG_FILE"
echo "To stop the monitor, run: scripts/stop_monitor.sh"