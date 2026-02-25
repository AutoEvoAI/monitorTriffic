# Integrated IP Monitor Scripts

This directory contains scripts for managing the Integrated IP Monitor system.

## Available Scripts

### 1. `start_monitor.sh`
Starts the Integrated IP Monitor service in the background.

**Usage:**
```bash
./scripts/start_monitor.sh
```

### 2. `stop_monitor.sh`
Stops the running Integrated IP Monitor service.

**Usage:**
```bash
./scripts/stop_monitor.sh
```

### 3. `status_monitor.sh`
Checks the status of the running Integrated IP Monitor service.

**Usage:**
```bash
./scripts/status_monitor.sh
```

### 4. `restart_monitor.sh`
Restarts the Integrated IP Monitor service.

**Usage:**
```bash
./scripts/restart_monitor.sh
```

### 5. `install_dependencies.sh`
Installs all required dependencies for the system.

**Usage:**
```bash
./scripts/install_dependencies.sh
```

### 6. `setup_monitor.sh`
Complete setup script that installs dependencies, configures the system, and prepares for first run.

**Usage:**
```bash
./scripts/setup_monitor.sh
```

## Quick Start

1. **Install dependencies:**
   ```bash
   ./scripts/install_dependencies.sh
   ```

2. **Set up the system:**
   ```bash
   ./scripts/setup_monitor.sh
   ```

3. **Start the monitor:**
   ```bash
   ./scripts/start_monitor.sh
   ```

4. **Check status:**
   ```bash
   ./scripts/status_monitor.sh
   ```

## Configuration

The main configuration file is located at `/etc/ip_monitor/suspicious_ip_detector_config.py`.

## Logs

Logs are written to `/var/log/ip_monitor/integrated_monitor.log`.

## Database

The SQLite database is located at `/var/log/integrated_ip_monitor.db`.

## Notes

- All scripts should be run with appropriate permissions (typically as root or with sudo).
- The system uses PID files to manage the running process.
- Log rotation should be configured separately for production use.
- For systems with systemd, you can optionally use the systemd service file.