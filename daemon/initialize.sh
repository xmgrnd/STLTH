#!/usr/bin/env bash
set -euo pipefail

# Use www-data if present (Debian/RPi OS), otherwise fall back to the invoking user
WEB_USER="www-data"
if ! id -u "$WEB_USER" >/dev/null 2>&1; then
    WEB_USER="${SUDO_USER:-$USER}"
fi

# Create the shared IPC group idempotently and assign the web application user
sudo groupadd --system --force stlth
sudo usermod -aG stlth "$WEB_USER"

# Deploy daemon script with root-only write permissions (requirement 1.4.1.7)
sudo mkdir -p /opt/stlth/daemon
sudo cp stlth_daemon.py /opt/stlth/daemon/stlth_daemon.py
sudo chmod 750 /opt/stlth/daemon/stlth_daemon.py
sudo chown -R root:root /opt/stlth

# Install the systemd unit file and reload the service manager
sudo cp stlth-daemon.service /etc/systemd/system/stlth-daemon.service
sudo systemctl daemon-reload
sudo systemctl enable --now stlth-daemon.service

# Verify service state, socket permissions (srw-rw---- root:stlth), and listening socket
sudo systemctl status stlth-daemon.service --no-pager
sudo ls -la /run/stlth/daemon.sock
sudo ss -xl | grep stlth