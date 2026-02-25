#!/bin/bash

# Integrated IP Monitor Restart Script

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Stop the monitor
$SCRIPT_DIR/stop_monitor.sh

# Start the monitor
$SCRIPT_DIR/start_monitor.sh