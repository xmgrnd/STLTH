# STLTH — WireGuard Hardware Network Bridge

[![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%20CM5%20%7C%20ARM64-C51A4A?logo=raspberrypi&logoColor=white)](https://www.raspberrypi.com/)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![WireGuard](https://img.shields.io/badge/VPN-WireGuard-88171A?logo=wireguard&logoColor=white)](https://www.wireguard.com/)

**STLTH** (from *stealth*) is a dedicated, OS-agnostic hardware network bridge built on **Raspberry Pi Compute Module 5** and **WireGuard**. Placed inline between a router (WAN) and a workstation (LAN), it transparently encrypts egress traffic, enforces a kernel-level Kill Switch, filters ads and custom domains via a local DNS sinkhole, spoofs hardware MAC addresses, and exposes an offline-capable web management dashboard — without requiring any VPN client software or administrative privileges on the protected workstation.

Developed as a B.Eng. Software Engineering thesis project (*"Design and implementation of a dedicated network bridge based on the WireGuard protocol with a custom configuration management system"*).

---

## Table of Contents

- [Key Features](#key-features)
- [Architecture & Security Model](#architecture--security-model)
- [Hardware & Software Stack](#hardware--software-stack)
- [Performance Benchmarks](#performance-benchmarks)
- [Repository Structure](#repository-structure)
- [Installation & Deployment](#installation--deployment)
  - [1. Bridge Deployment (Raspberry Pi)](#1-bridge-deployment-raspberry-pi)
  - [2. Automated VPN Server Setup (VPS)](#2-automated-vpn-server-setup-vps)
  - [3. Initial Configuration & Peer Pairing](#3-initial-configuration--peer-pairing)


---

## Key Features

- **Dynamic Routing Modes:** Switch seamlessly between `No Connection` (default transit block), `Passthrough` (direct NAT forwarding), and `VPN Tunnel` (WireGuard policy-based routing) while always keeping the local management UI reachable at `http://stlth.local:8085` or `http://192.168.50.1:8085`.
- **Kernel-Level Kill Switch:** Combines `iptables` `FORWARD DROP` rules with a fallback `blackhole` route in routing table `51820` to guarantee zero unencrypted leaks if the WireGuard tunnel drops or is misconfigured.
- **DNS Sinkhole & Ad Blocking:** Runs an isolated `dnsmasq` instance on the workstation interface (`192.168.50.1/24`), supporting one-click updates of the [StevenBlack hosts](https://github.com/StevenBlack/hosts) blocklist (~92k rules) alongside manual per-domain blocking (`Blocked Domains`).
- **DNS & IPv6 Leak Prevention:** Transparently intercepts hardcoded workstation DNS requests (UDP/TCP port `53` `DNAT`), blocks browser DNS-over-HTTPS canary domains (`use-application-dns.net`, `mask.icloud.com`), strips `AAAA` records (`filter-AAAA`), and drops all transit IPv6 packets via `ip6tables`.
- **IEEE 802 MAC Address Spoofing:** Overrides hardware MAC addresses on WAN or LAN interfaces with unicast validation, while persisting factory addresses in `/var/lib/stlth/factory_macs.json` for one-click restoration.
- **Real-Time Tunnel Telemetry:** Polls `/sys/class/net/wg0/statistics/*` and `wg show wg0 latest-handshakes` every 2 seconds to display live download/upload throughput (Mbps) and packet loss (%) without sending ping probes.
- **Zero-CDN Offline Web UI:** Built with Flask, Jinja2, CSS3 Grid/Flexbox, and locally bundled Alpine.js — fully functional even when disconnected from the internet or with Kill Switch engaged.
- **Automated VPS Provisioning:** Includes an interactive Bash script (`vpn_autoconfig.sh`) supporting Ubuntu 24.04+, Debian 12+, and Rocky Linux 10+ that configures WireGuard and exports `wg0_server_info.json` for drag-and-drop import into the dashboard.

---

## Architecture & Security Model

STLTH strictly follows the **principle of privilege separation**. The web frontend runs as an unprivileged WSGI process and never touches kernel networking directly; all privileged operations are delegated to a hardened root daemon over a local Unix Domain Socket (`/run/stlth/daemon.sock`, mode `0660`, `root:stlth`).

```text
  +--------------------+          HTTP :8085          +------------------------------+
  |    Workstation     | <--------------------------> |   STLTH Web UI (Unprivileged)|
  |  (Any OS, no VPN   |       LAN 192.168.50.0/24    |   Gunicorn + Flask + Alpine  |
  |  client required)  |                              +--------------+---------------+
  +---------+----------+                                             |
            | Ethernet (Output IF, e.g. eth1)                        | JSON-RPC (8 KB max)
            v                                                        | /run/stlth/daemon.sock
  +---------+--------------------------------------------------------v---------------+
  |                    stlth-daemon (UID 0, systemd managed)                         |
  |  - Isolated dnsmasq (DHCP + DNS Sinkhole + filter-AAAA + DoH canary block)       |
  |  - Policy Routing Table 51820 + Blackhole Kill Switch + TCP MSS Clamping         |
  |  - Stateful iptables / ip6tables (conntrack + port 53 DNAT + MASQUERADE)         |
  |  - sysfs Interface Enumeration, MAC Spoofing & WireGuard (wg0) Telemetry         |
  +---------+------------------------------------------------------------------------+
            | Ethernet (Input IF, e.g. eth0) -> Encrypted WireGuard UDP Tunnel
            v
  +--------------------+
  |  Remote VPN Server |  (VPS: Ubuntu 24.04+ / Debian 12+ / Rocky Linux 10+)
  +--------------------+
```

**Defense-in-Depth Highlights:**
- **Authentication & Sessions:** Mandatory first-boot password setup (min. 8 chars, 1 uppercase, 1 special char), Werkzeug cryptographic password hashes, 256-bit randomly generated session signing key (`0600`), `HttpOnly` + `SameSite=Lax` cookies, 10-minute inactivity timeout, and session rotation on login/password change.
- **No Shell Interpolation:** All daemon system commands (`ip`, `iptables`, `ip6tables`, `wg`, `sysctl`, `dnsmasq`) execute via `subprocess.run` with explicit argument lists, preventing command injection.
- **Ephemeral Key Handling:** WireGuard private keys are never passed on the command line; they are written to a temporary `0600` file inside `/run/stlth` and deleted immediately in a `finally` block.
- **Power-Loss Resilient Storage:** Configuration files (`auth.json`, `bridge_config.json`) and blocklists are written atomically (`mkstemp` → `fsync` → `chmod` → `os.replace`).

---

## Hardware & Software Stack

| Component | Tested Target / Specification | Minimum Requirement |
| :--- | :--- | :--- |
| **Compute Module** | Raspberry Pi Compute Module 5 (Cortex-A76 2.4 GHz, 4 GB RAM, 32 GB eMMC) | ARM64 4-core ≥ 1 GHz, ≥ 2 GB RAM, ≥ 16 GB Flash |
| **Carrier Board** | Waveshare `CM5-DUAL-ETH-BOX-B` (1 Gbps + 2.5 Gbps Ethernet, passive aluminum case) | Dual 1 Gbps Ethernet, active or passive cooling |
| **Bridge OS** | Raspberry Pi OS Lite 64-bit (Debian 13 Trixie) | ARM64 headless Linux (Raspberry Pi OS Lite / Armbian) |
| **VPS Server** | Hetzner CX23 (2 vCPU, 4 GB RAM, 40 GB NVMe, Falkenstein) | 2 vCPU, 2 GB RAM, 20 GB disk, 1 Gbps NIC, Linux kernel ≥ 5.6 |
| **Backend & Daemon** | Python 3, Flask 3.1, Gunicorn 26, Werkzeug, Jinja2 | Python 3.10+, `wireguard-tools`, `iptables`, `dnsmasq` |
| **Frontend** | HTML5, CSS3 (Grid/Flexbox), Alpine.js (bundled locally) | Chrome/Edge 80+, Firefox 75+, Safari 13+ |

---

## Performance Benchmarks

Measured on the target **Raspberry Pi CM5** hardware using *Speedtest by Ookla* (3-run averages against the same test server) with a Hetzner CX23 WireGuard peer in Germany:

| Scenario / Configuration | Download [Mbps] | Upload [Mbps] | Ping [ms] |
| :--- | :---: | :---: | :---: |
| Direct connection (baseline, no bridge) | 917.67 | 60.00 | 14.00 |
| Bridge: `Passthrough` (modules off) | 971.00 | 59.00 | 25.00 |
| Bridge: `Passthrough` + `Ad Blocking` + `Blocked Domains` | 993.33 | 59.00 | 27.33 |
| Bridge: `VPN Tunnel` (modules off) | 912.67 | 56.00 | 28.33 |
| Bridge: `VPN Tunnel` + `Kill Switch` + `Ad Blocking` + `Blocked Domains` | 837.00 | 60.00 | 32.67 |

---

## Repository Structure

```text
STLTH/
├── daemon/
│   ├── initialize.sh           # Automated daemon installation, group setup & systemd deployment
│   ├── stlth_daemon.py         # Privileged networking, WireGuard, firewall & dnsmasq daemon
│   └── stlth-daemon.service    # Systemd unit for the privileged daemon (root:stlth)
├── front_end/
│   ├── app/
│   │   ├── __init__.py         # Flask Application Factory (create_app) & session security
│   │   ├── auth.py             # Authentication blueprint (register, login, password, reset)
│   │   ├── dashboard.py        # Dashboard blueprint, REST API & Unix socket IPC client
│   │   ├── static/             # Local CSS, SVG assets & bundled alpine.min.js (zero CDN)
│   │   └── templates/          # Jinja2 HTML views (base, login, register, dashboard, etc.)
│   ├── instance/               # Runtime state (auth.json, bridge_config.json, secret.key)
│   ├── requirements.txt        # Pinned Python dependencies
│   ├── start.sh                # Gunicorn production launcher (0.0.0.0:8085)
│   ├── stlth-web.service       # Systemd unit for the web dashboard
│   └── wsgi.py                 # WSGI entry point
├── Scripts/
│   ├── Vagrantfile             # Multi-OS VirtualBox test environment (Ubuntu, Debian, Rocky)
│   └── vpn_autoconfig.sh       # Automated WireGuard VPS setup & JSON exporter
└── README.md
```

---

## Installation & Deployment

### 1. Bridge Deployment (Raspberry Pi)

1. **Clone the repository on your Raspberry Pi:**
   ```bash
   git clone [https://github.com/xmgrnd/STLTH.git](https://github.com/xmgrnd/STLTH.git)
   cd STLTH
   ```

2. **Adjust user paths in the `systemd` unit files:**
   - In `daemon/stlth-daemon.service`, update `Environment=STLTH_BRIDGE_CONFIG=...` to match your repository path.
   - In `front_end/stlth-web.service`, update `User=`, `WorkingDirectory=`, and `ExecStart=` to match your user and repository path.

3. **Deploy the privileged system daemon:**
   ```bash
   cd daemon
   chmod +x initialize.sh
   ./initialize.sh
   ```
   `initialize.sh` installs `wireguard-tools`, `iptables`, and `dnsmasq`, disables the default global `dnsmasq` service, unmanages `eth1` in NetworkManager, creates the `stlth` group, installs `stlth_daemon.py` to `/opt/stlth/daemon/`, and verifies `/run/stlth/daemon.sock` creation.

   > **Note:** Log out and back in (or run `newgrp stlth`) so your user picks up the new `stlth` group membership if running the frontend manually.

4. **Set up the web management interface:**
   ```bash
   cd ../front_end
   python3 -m venv venv
   ./venv/bin/pip install -r requirements.txt
   chmod +x start.sh
   ```

5. **Register and start the web interface as a `systemd` service:**
   ```bash
   sudo cp stlth-web.service /etc/systemd/system/stlth-web.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now stlth-web.service
   ```
   *(Alternatively, run `./start.sh` directly to launch Gunicorn in the foreground.)*

6. **Service management:**
   ```bash
   # Check service status
   sudo systemctl status stlth-daemon.service stlth-web.service

   # Stop both services
   sudo systemctl stop stlth-web.service stlth-daemon.service
   ```

---

### 2. Automated VPN Server Setup (VPS)

Supported distributions: **Ubuntu 24.04+**, **Debian 12+**, **Rocky Linux 10+** (kernel ≥ 5.6).

1. Copy `Scripts/vpn_autoconfig.sh` to your VPS and run it as `root`:
   ```bash
   sudo bash vpn_autoconfig.sh
   ```
2. Follow the interactive prompts to confirm or customize:
   - Private tunnel IPv4 address in CIDR notation (default: `10.0.0.253/30`)
   - WireGuard UDP listen port (default: `51820`)
3. The script installs WireGuard, generates server keys, enables persistent IPv4 forwarding, activates `wg0` with NAT masquerading, and exports **`wg0_server_info.json`** in the current directory.


### 3. Initial Configuration & Peer Pairing

1. Connect the router (WAN) to **Input IF** (e.g., `eth0`) and your workstation to **Output IF** (e.g., `eth1`).
2. Open the management dashboard in a browser:
   - `http://stlth.local:8085` or `http://192.168.50.1:8085` (from the workstation)
   - `http://<bridge-wan-ip>:8085` (from the upstream network)
3. Set your administrator password on the initial **Setup Password** screen.
4. Select **Input IF** and **Output IF** on the topology diagram and assign your physical Ethernet interfaces.
5. Click the **VPN Server** node:
   - Drag and drop `wg0_server_info.json` (from your VPS) to auto-fill Server Public Key, IP, and Port.
   - Set **Bridge Tunnel IP (CIDR)** (e.g., `10.0.0.254/30` matching the VPS `/30` subnet) and click **Generate** to create a Curve25519 keypair.
   - Copy the **Bridge Public Key** and register the bridge as a peer on your VPS:
     ```bash
     sudo wg set wg0 peer <BRIDGE_PUBLIC_KEY> allowed-ips 10.0.0.254/32
     ```
6. Click the **STLTH Bridge** node, switch **Routing Mode** to **VPN Tunnel**, and optionally enable **Kill Switch**, **Ad Blocking**, and **Blocked Domains**.

