#!/bin/bash

# Integrated IP Monitor Status Script

LOG_DIR="/var/log/ip_monitor"
PID_FILE="$LOG_DIR/integrated_monitor.pid"
LOG_FILE="$LOG_DIR/integrated_monitor.log"

# Check if PID file exists
if [ ! -f "$PID_FILE" ]; then
    echo "Integrated IP Monitor is not running (no PID file found)."
    exit 1
fi

# Read PID
PID=$(cat "$PID_FILE")

# Check if process is running
if ps -p $PID > /dev/null; then
    echo "Integrated IP Monitor is running (PID: $PID)"
    echo "Uptime: $(ps -p $PID -o etime=)"
    echo "Log file: $LOG_FILE"
    echo ""
    echo "Recent log entries:"
    if [ -f "$LOG_FILE" ]; then
        tail -n 10 "$LOG_FILE"
    else
        echo "No log file found."
    fi
else
    echo "Integrated IP Monitor is not running (stale PID file)."
    echo "To clean up, run: rm -f $PID_FILE"
    exit 1
fi