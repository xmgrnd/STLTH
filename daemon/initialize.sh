#!/usr/bin/env bash
set -euo pipefail

#fresh setup
sudo apt update && sudo apt install -y wireguard-tools iptables dnsmasq
sudo systemctl disable --now dnsmasq
sudo nmcli dev set eth1 managed no 2>/dev/null || true

# Create the shared IPC group idempotently
sudo groupadd --system --force stlth

# Assign www-data (production web server) if present
if id -u www-data >/dev/null 2>&1; then
    sudo usermod -aG stlth www-data
fi

# Also assign the invoking non-root user for local Flask development
INVOKING_USER="${SUDO_USER:-$USER}"
if [ -n "$INVOKING_USER" ] && [ "$INVOKING_USER" != "root" ]; then
    sudo usermod -aG stlth "$INVOKING_USER"
fi

# Deploy daemon script with root-only write permissions (requirement 1.4.1.7)
sudo mkdir -p /opt/stlth/daemon
sudo cp stlth_daemon.py /opt/stlth/daemon/stlth_daemon.py
sudo chmod 750 /opt/stlth/daemon/stlth_daemon.py
sudo chown -R root:root /opt/stlth

# Install the systemd unit file, reload systemd, and force restart to load updated code
sudo cp stlth-daemon.service /etc/systemd/system/stlth-daemon.service
sudo systemctl daemon-reload
sudo systemctl enable stlth-daemon.service
sudo systemctl restart stlth-daemon.service

# Wait up to 3 seconds for the Python daemon to initialize and bind the Unix Domain Socket
for _ in {1..30}; do
    if [ -S /run/stlth/daemon.sock ]; then
        break
    fi
    sleep 0.1
done

# Verify service state, socket permissions (srw-rw---- root:stlth), or print logs on failure
sudo systemctl status stlth-daemon.service --no-pager
if [ -S /run/stlth/daemon.sock ]; then
    sudo ls -la /run/stlth/daemon.sock
    sudo ss -xl | grep stlth
else
    echo "[ERROR] Socket /run/stlth/daemon.sock was not created within 3 seconds. Recent daemon logs:" >&2
    sudo journalctl -u stlth-daemon.service -n 20 --no-pager >&2
    exit 1
fi