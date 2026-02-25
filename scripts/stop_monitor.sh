#!/bin/bash

# Integrated IP Monitor Stop Script

LOG_DIR="/var/log/ip_monitor"
PID_FILE="$LOG_DIR/integrated_monitor.pid"

# Check if PID file exists
if [ ! -f "$PID_FILE" ]; then
    echo "No PID file found. Integrated IP Monitor may not be running."
    exit 1
fi

# Read PID
PID=$(cat "$PID_FILE")

# Check if process is running
if ! ps -p $PID > /dev/null; then
    echo "Process with PID $PID is not running. Removing stale PID file."
    rm -f "$PID_FILE"
    exit 1
fi

# Stop the process
echo "Stopping Integrated IP Monitor (PID: $PID)..."
kill $PID

# Wait for process to stop
COUNT=0
while ps -p $PID > /dev/null; do
    if [ $COUNT -ge 10 ]; then
        echo "Process did not stop gracefully, forcing kill..."
        kill -9 $PID
        break
    fi
    sleep 1
    COUNT=$((COUNT + 1))
done

# Remove PID file
rm -f "$PID_FILE"

echo "Integrated IP Monitor stopped successfully."