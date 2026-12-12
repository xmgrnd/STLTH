#!/usr/bin/env bash
# Deploy and start the STLTH privileged system daemon as a systemd service.
set -euo pipefail

cd "$(dirname "$0")"

# 1. Install system-level networking dependencies and disable conflicting global dnsmasq
sudo apt update && sudo apt install -y wireguard-tools iptables dnsmasq
sudo systemctl disable --now dnsmasq
sudo nmcli dev set eth1 managed no 2>/dev/null || true

# 2. Create the shared IPC group and grant socket access to web server users
sudo groupadd --system --force stlth

if id -u www-data >/dev/null 2>&1; then
    sudo usermod -aG stlth www-data
fi

INVOKING_USER="${SUDO_USER:-$USER}"
if [ -n "$INVOKING_USER" ] && [ "$INVOKING_USER" != "root" ]; then
    sudo usermod -aG stlth "$INVOKING_USER"
fi

# 3. Install daemon executable with root-only write permissions
sudo mkdir -p /opt/stlth/daemon
sudo cp stlth_daemon.py /opt/stlth/daemon/stlth_daemon.py
sudo chmod 750 /opt/stlth/daemon/stlth_daemon.py
sudo chown -R root:root /opt/stlth

# 4. Register and restart the systemd unit
sudo cp stlth-daemon.service /etc/systemd/system/stlth-daemon.service
sudo systemctl daemon-reload
sudo systemctl enable stlth-daemon.service
sudo systemctl restart stlth-daemon.service

# 5. Wait up to 3 seconds for the Unix Domain Socket to become ready
for _ in {1..30}; do
    if [ -S /run/stlth/daemon.sock ]; then
        break
    fi
    sleep 0.1
done

sudo systemctl status stlth-daemon.service --no-pager
if [ -S /run/stlth/daemon.sock ]; then
    sudo ls -la /run/stlth/daemon.sock
    sudo ss -xl | grep stlth
else
    echo "[ERROR] Socket /run/stlth/daemon.sock was not created within 3 seconds. Recent daemon logs:" >&2
    sudo journalctl -u stlth-daemon.service -n 20 --no-pager >&2
    exit 1
fi