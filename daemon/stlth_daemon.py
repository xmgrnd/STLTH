#!/usr/bin/env python3
"""
STLTH Privileged System Daemon.

Exposes a newline-delimited JSON-RPC interface over a Unix Domain Socket
(/run/stlth/daemon.sock) to perform privileged Linux networking operations:
- Network interface enumeration and IEEE 802 MAC address spoofing
- WireGuard tunnel (wg0) lifecycle, keypair generation, and sysfs telemetry
- Policy-based routing (table 51820), NAT masquerading, and Kill Switch enforcement
- Isolated DHCP and DNS sinkhole management via dnsmasq
"""

import base64
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import socketserver
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

# ==============================================================================
# 1. Constants & Runtime Configuration
# ==============================================================================

SOCKET_DIR = '/run/stlth'
SOCKET_PATH = os.path.join(SOCKET_DIR, 'daemon.sock')
STATE_DIR = '/var/lib/stlth'

FACTORY_MAC_STORE = os.path.join(STATE_DIR, 'factory_macs.json')
ADBLOCK_LIST_PATH = os.path.join(STATE_DIR, 'adblock.hosts')
BRIDGE_CONFIG_PATH = os.environ.get(
    'STLTH_BRIDGE_CONFIG',
    '/home/xmgrnd/repos/STLTH/front_end/instance/bridge_config.json'
)

# Dedicated Linux policy routing table for workstation egress via WireGuard
WG_ROUTING_TABLE = '51820'

# Management & workstation LAN subnet served on Output IF
BRIDGE_LAN_IP = '192.168.50.1'
BRIDGE_LAN_CIDR = '192.168.50.1/24'
BRIDGE_LOCAL_HOSTNAME = 'stlth.local'
BRIDGE_DHCP_RANGE = '192.168.50.10,192.168.50.100,255.255.255.0,12h'

DNSMASQ_CONF_PATH = os.path.join(SOCKET_DIR, 'dnsmasq.conf')
DNSMASQ_PID_PATH = os.path.join(SOCKET_DIR, 'dnsmasq.pid')
DNSMASQ_LEASE_PATH = os.path.join(SOCKET_DIR, 'dnsmasq.leases')

ADBLOCK_SOURCE_URL = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'

# Strict input validation patterns
MAC_REGEX = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
IFACE_REGEX = re.compile(r'^[a-zA-Z0-9._-]{1,15}$')
DOMAIN_REGEX = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')

# Seed blocklist used when offline before the first upstream blocklist update
DEFAULT_ADBLOCK_DOMAINS = (
    'doubleclick.net',
    'googlesyndication.com',
    'googleadservices.com',
    'google-analytics.com',
    'adservice.google.com',
    'pagead2.googlesyndication.com',
    'ads.youtube.com',
    'connect.facebook.net',
    'pixel.facebook.com',
    'an.facebook.com',
    'ads.tiktok.com',
    'analytics.tiktok.com',
    'adnxs.com',
    'criteo.com',
    'taboola.com',
    'outbrain.com',
    'scorecardresearch.com',
    'zedo.com',
    'pubmatic.com',
    'rubiconproject.com'
)

# Canary domains signaling browsers/OS to disable automatic DNS-over-HTTPS bypass
DOH_CANARY_DOMAINS = (
    'use-application-dns.net',
    'mask.icloud.com',
    'mask-h2.icloud.com'
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] stlth-daemon: %(message)s'
)
logger = logging.getLogger('stlth-daemon')


# ==============================================================================
# 2. Low-Level System & Sysfs Helpers
# ==============================================================================

def _run_cmd(cmd: list, check: bool = True, input_data: str = None, timeout: float = None) -> subprocess.CompletedProcess:
    """Execute a system command safely without shell interpolation."""
    return subprocess.run(
        cmd,
        input=input_data,
        check=check,
        capture_output=True,
        text=True,
        timeout=timeout
    )


def _ensure_state_dir() -> None:
    """
    Ensure STATE_DIR exists with mode 0711 so unprivileged dnsmasq (nobody)
    can traverse it to read adblock.hosts without being able to list the directory.
    """
    os.makedirs(STATE_DIR, mode=0o711, exist_ok=True)
    os.chmod(STATE_DIR, 0o711)


def read_sysfs_attr(iface: str, attr: str) -> str:
    """Read a single network interface attribute from /sys/class/net/<iface>/<attr>."""
    path = os.path.join('/sys/class/net', iface, attr)
    with open(path, 'r', encoding='utf-8') as f:
        return f.read().strip()


def get_system_interfaces() -> list:
    """Enumerate physical/virtual network interfaces via sysfs, excluding lo and wg*."""
    net_dir = '/sys/class/net'
    if not os.path.isdir(net_dir):
        return []

    interfaces = []
    for entry in sorted(os.listdir(net_dir)):
        if entry == 'lo' or entry.startswith('wg'):
            continue
        if not os.path.isdir(os.path.join(net_dir, entry)):
            continue
        try:
            interfaces.append({
                'name': entry,
                'mac': read_sysfs_attr(entry, 'address'),
                'state': read_sysfs_attr(entry, 'operstate')
            })
        except OSError as exc:
            logger.warning('Skipping interface %s due to sysfs read error: %s', entry, exc)

    return interfaces


# ==============================================================================
# 3. MAC Address Spoofing & Factory Hardware Persistence
# ==============================================================================

def load_factory_macs() -> dict:
    """Load original hardware MAC addresses persisted prior to spoofing."""
    if not os.path.exists(FACTORY_MAC_STORE):
        return {}
    try:
        with open(FACTORY_MAC_STORE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def save_factory_mac(iface: str, mac: str) -> None:
    """Record an interface's original hardware MAC address if not already stored."""
    _ensure_state_dir()
    store = load_factory_macs()
    if iface not in store:
        store[iface] = mac.lower()
        with open(FACTORY_MAC_STORE, 'w', encoding='utf-8') as f:
            json.dump(store, f, indent=4)
        os.chmod(FACTORY_MAC_STORE, 0o600)


def is_valid_unicast_mac(mac: str) -> bool:
    """
    Validate IEEE 802 MAC-48 format and verify the unicast bit (LSB of first octet == 0).
    """
    if not MAC_REGEX.match(mac):
        return False
    first_octet = int(mac.split(':')[0], 16)
    return (first_octet & 1) == 0 and mac.lower() != '00:00:00:00:00:00'


def apply_interface_mac(iface: str, new_mac: str) -> dict:
    """
    Set a spoofed MAC address on an interface, or restore its factory MAC when new_mac is empty.
    """
    if not IFACE_REGEX.match(iface):
        return {'status': 'error', 'message': 'Invalid interface identifier.'}

    if iface == 'lo' or not os.path.isdir(os.path.join('/sys/class/net', iface)):
        return {'status': 'error', 'message': f'Network interface {iface} does not exist.'}

    current_mac = read_sysfs_attr(iface, 'address').lower()
    save_factory_mac(iface, current_mac)

    if new_mac == '':
        target_mac = load_factory_macs().get(iface, current_mac)
    else:
        target_mac = new_mac.strip().lower()
        if not is_valid_unicast_mac(target_mac):
            return {
                'status': 'error',
                'message': 'Invalid unicast MAC address (first octet must be even).'
            }

    if target_mac == current_mac:
        return {
            'status': 'ok',
            'interface': iface,
            'mac': current_mac,
            'message': 'MAC address already matches target value.'
        }

    try:
        _run_cmd(['ip', 'link', 'set', 'dev', iface, 'down'])
        _run_cmd(['ip', 'link', 'set', 'dev', iface, 'address', target_mac])
        _run_cmd(['ip', 'link', 'set', 'dev', iface, 'up'])
    except subprocess.CalledProcessError as exc:
        logger.error('Failed to set MAC %s on %s: %s', target_mac, iface, exc.stderr.strip())
        _run_cmd(['ip', 'link', 'set', 'dev', iface, 'up'], check=False)
        return {'status': 'error', 'message': f'Kernel rejected MAC change: {exc.stderr.strip()}'}

    logger.info('Updated MAC address on %s: %s -> %s', iface, current_mac, target_mac)
    return {'status': 'ok', 'interface': iface, 'mac': target_mac}


# ==============================================================================
# 4. WireGuard Key Management & Tunnel Telemetry
# ==============================================================================

def generate_wireguard_keypair() -> dict:
    """Generate a Curve25519 WireGuard keypair using wg CLI or Python cryptography fallback."""
    wg_bin = shutil.which('wg')
    if wg_bin:
        try:
            private_key = _run_cmd([wg_bin, 'genkey']).stdout.strip()
            public_key = _run_cmd([wg_bin, 'pubkey'], input_data=private_key + '\n').stdout.strip()
            return {'status': 'ok', 'private_key': private_key, 'public_key': public_key}
        except subprocess.CalledProcessError as exc:
            return {'status': 'error', 'message': f'WireGuard key generation failed: {exc.stderr.strip()}'}

    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        priv_obj = X25519PrivateKey.generate()
        priv_bytes = priv_obj.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        pub_bytes = priv_obj.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        return {
            'status': 'ok',
            'private_key': base64.b64encode(priv_bytes).decode('ascii'),
            'public_key': base64.b64encode(pub_bytes).decode('ascii')
        }
    except Exception as exc:
        return {'status': 'error', 'message': f'Unable to generate WireGuard keys: {exc}'}


def derive_wireguard_pubkey(private_key: str) -> dict:
    """Derive a Curve25519 public key from a Base64-encoded WireGuard private key."""
    try:
        raw_priv = base64.b64decode(private_key.strip(), validate=True)
        if len(raw_priv) != 32:
            return {'status': 'error', 'message': 'Invalid WireGuard private key length.'}
    except Exception:
        return {'status': 'error', 'message': 'Invalid Base64 WireGuard private key.'}

    wg_bin = shutil.which('wg')
    if wg_bin:
        try:
            public_key = _run_cmd([wg_bin, 'pubkey'], input_data=private_key.strip() + '\n').stdout.strip()
            return {'status': 'ok', 'public_key': public_key}
        except subprocess.CalledProcessError as exc:
            return {'status': 'error', 'message': f'Failed to derive public key: {exc.stderr.strip()}'}

    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        priv_obj = X25519PrivateKey.from_private_bytes(raw_priv)
        pub_bytes = priv_obj.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        return {'status': 'ok', 'public_key': base64.b64encode(pub_bytes).decode('ascii')}
    except Exception as exc:
        return {'status': 'error', 'message': f'Failed to derive public key: {exc}'}


def get_vpn_tunnel_stats() -> dict:
    """
    Read real-time byte/packet counters from /sys/class/net/wg0 and check WireGuard
    handshake freshness (marking link as stalled at 100% loss if handshake > 180s).
    """
    if not os.path.isdir('/sys/class/net/wg0'):
        return {
            'status': 'ok',
            'tunnel_up': False,
            'rx_bytes': 0,
            'tx_bytes': 0,
            'packet_loss': 100.0,
            'timestamp': time.monotonic()
        }

    try:
        rx_bytes = int(read_sysfs_attr('wg0', 'statistics/rx_bytes'))
        tx_bytes = int(read_sysfs_attr('wg0', 'statistics/tx_bytes'))
        rx_pkts = int(read_sysfs_attr('wg0', 'statistics/rx_packets'))
        tx_pkts = int(read_sysfs_attr('wg0', 'statistics/tx_packets'))
        rx_drop = int(read_sysfs_attr('wg0', 'statistics/rx_dropped'))
        tx_drop = int(read_sysfs_attr('wg0', 'statistics/tx_dropped'))
        rx_err = int(read_sysfs_attr('wg0', 'statistics/rx_errors'))
        tx_err = int(read_sysfs_attr('wg0', 'statistics/tx_errors'))
    except (OSError, ValueError):
        rx_bytes = tx_bytes = 0
        rx_pkts = tx_pkts = rx_drop = tx_drop = rx_err = tx_err = 0

    lost_pkts = rx_drop + tx_drop + rx_err + tx_err
    total_pkts = rx_pkts + tx_pkts + lost_pkts
    packet_loss = round((lost_pkts / total_pkts) * 100.0, 1) if total_pkts > 0 else 0.0

    wg_bin = shutil.which('wg')
    if wg_bin:
        try:
            hs_proc = _run_cmd([wg_bin, 'show', 'wg0', 'latest-handshakes'], check=False, timeout=1.0)
            lines = [ln.strip() for ln in hs_proc.stdout.splitlines() if ln.strip()]
            if lines:
                parts = lines[0].split()
                if len(parts) == 2 and parts[1].isdigit():
                    last_hs = int(parts[1])
                    if last_hs == 0 or (int(time.time()) - last_hs) > 180:
                        packet_loss = 100.0
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass

    return {
        'status': 'ok',
        'tunnel_up': True,
        'rx_bytes': rx_bytes,
        'tx_bytes': tx_bytes,
        'packet_loss': packet_loss,
        'timestamp': time.monotonic()
    }


# ==============================================================================
# 5. DNS Sinkhole & Ad-Blocking (dnsmasq)
# ==============================================================================

def ensure_adblock_list() -> str:
    """Ensure a valid, world-readable hosts-format blocklist exists for dnsmasq addn-hosts."""
    _ensure_state_dir()
    if not os.path.exists(ADBLOCK_LIST_PATH) or os.path.getsize(ADBLOCK_LIST_PATH) == 0:
        with open(ADBLOCK_LIST_PATH, 'w', encoding='utf-8') as af:
            for domain in DEFAULT_ADBLOCK_DOMAINS:
                af.write(f'0.0.0.0 {domain}\n')
    os.chmod(ADBLOCK_LIST_PATH, 0o644)
    return ADBLOCK_LIST_PATH


def reload_bridge_dnsmasq() -> None:
    """Send SIGHUP to the active dnsmasq process so it reloads addn-hosts in place."""
    if not os.path.exists(DNSMASQ_PID_PATH):
        return
    try:
        with open(DNSMASQ_PID_PATH, 'r', encoding='utf-8') as pf:
            pid = int(pf.read().strip())
        os.kill(pid, signal.SIGHUP)
    except (OSError, ValueError):
        pass


def update_adblock_blocklist() -> dict:
    """
    Download StevenBlack's unified hosts blocklist, validate every domain against
    DOMAIN_REGEX, atomically replace adblock.hosts, and reload dnsmasq.
    """
    _ensure_state_dir()
    req = urllib.request.Request(
        ADBLOCK_SOURCE_URL,
        headers={'User-Agent': 'STLTH-Bridge-DNS-Sinkhole/1.0'}
    )
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            raw_lines = resp.read().decode('utf-8', errors='ignore').splitlines()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.warning('Failed to download upstream adblock list: %s', exc)
        ensure_adblock_list()
        return {'status': 'error', 'message': f'Failed to fetch upstream blocklist: {exc}'}

    compiled_rules = set()
    for raw_line in raw_lines:
        line = raw_line.split('#', 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ('0.0.0.0', '127.0.0.1'):
            candidate = parts[1].strip().lower()
            if candidate in ('localhost', 'localhost.localdomain', 'local', 'broadcasthost'):
                continue
            if DOMAIN_REGEX.match(candidate):
                compiled_rules.add(f'0.0.0.0 {candidate}\n')

    if len(compiled_rules) < 100:
        return {
            'status': 'error',
            'message': 'Downloaded blocklist contained too few valid rules; keeping existing list.'
        }

    fd, temp_path = tempfile.mkstemp(dir=STATE_DIR, prefix='.adblock_', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as tf:
            tf.writelines(sorted(compiled_rules))
            tf.flush()
            os.fsync(tf.fileno())
        os.chmod(temp_path, 0o644)
        os.replace(temp_path, ADBLOCK_LIST_PATH)
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise

    reload_bridge_dnsmasq()
    logger.info('Updated DNS sinkhole hosts list with %d rules.', len(compiled_rules))
    return {'status': 'ok', 'rules_count': len(compiled_rules)}


def stop_bridge_dhcp_dns() -> None:
    """Stop the bridge-managed dnsmasq daemon and wait briefly for port 53 release."""
    if os.path.exists(DNSMASQ_PID_PATH):
        pid = None
        try:
            with open(DNSMASQ_PID_PATH, 'r', encoding='utf-8') as pf:
                pid = int(pf.read().strip())
            os.kill(pid, signal.SIGTERM)
        except (OSError, ValueError):
            pid = None

        if pid is not None:
            for _ in range(20):
                try:
                    os.kill(pid, 0)
                    time.sleep(0.05)
                except OSError:
                    break

        if os.path.exists(DNSMASQ_PID_PATH):
            try:
                os.remove(DNSMASQ_PID_PATH)
            except OSError:
                pass


def start_bridge_dhcp_dns(
    output_if: str,
    upstream_iface: str = '',
    modules: dict = None,
    allow_upstream_dns: bool = True
) -> None:
    """
    Start an isolated dnsmasq instance bound exclusively to output_if.
    Always serves DHCP and resolves stlth.local -> 192.168.50.1 so the management UI
    remains accessible even when external DNS forwarding is disabled.
    """
    stop_bridge_dhcp_dns()

    if not shutil.which('dnsmasq'):
        raise RuntimeError('dnsmasq is not installed. Run: sudo apt install -y dnsmasq')

    modules = modules or {}
    ad_blocking = bool(modules.get('ad_blocking', False))
    raw_domains = modules.get('blocked_domains', [])
    has_custom_domains = isinstance(raw_domains, list) and len(raw_domains) > 0

    conf_lines = [
        'port=53',
        f'interface={output_if}',
        'except-interface=lo',
        'bind-interfaces',
        'domain-needed',
        'bogus-priv',
        'no-resolv',
        # Drop AAAA (IPv6) records since IPv6 forwarding is blocked on the bridge
        'filter-AAAA',
        'cache-size=2048',
        f'address=/{BRIDGE_LOCAL_HOSTNAME}/{BRIDGE_LAN_IP}',
        f'dhcp-range={BRIDGE_DHCP_RANGE}',
        f'dhcp-option=option:router,{BRIDGE_LAN_IP}',
        f'dhcp-option=option:dns-server,{BRIDGE_LAN_IP}',
        f'dhcp-leasefile={DNSMASQ_LEASE_PATH}',
        f'pid-file={DNSMASQ_PID_PATH}'
    ]

    if allow_upstream_dns and upstream_iface:
        conf_lines.append(f'server=1.1.1.1@{upstream_iface}')
        conf_lines.append(f'server=9.9.9.9@{upstream_iface}')

        if ad_blocking or has_custom_domains:
            for canary in DOH_CANARY_DOMAINS:
                conf_lines.append(f'address=/{canary}/')

        if has_custom_domains:
            for item in raw_domains:
                if isinstance(item, str):
                    clean_domain = item.strip().lower()
                    if DOMAIN_REGEX.match(clean_domain):
                        conf_lines.append(f'address=/{clean_domain}/')

        if ad_blocking:
            conf_lines.append(f'addn-hosts={ensure_adblock_list()}')

    with open(DNSMASQ_CONF_PATH, 'w', encoding='utf-8') as cf:
        cf.write('\n'.join(conf_lines) + '\n')
    os.chmod(DNSMASQ_CONF_PATH, 0o644)

    _run_cmd(['dnsmasq', f'--conf-file={DNSMASQ_CONF_PATH}'])


def apply_dns_sinkhole_redirect(output_if: str, enabled: bool) -> None:
    """
    Transparently redirect plaintext DNS (UDP/TCP 53) from output_if to local dnsmasq
    so workstations with hardcoded DNS resolvers cannot bypass domain filtering.
    """
    _run_cmd(['iptables', '-t', 'nat', '-F', 'PREROUTING'], check=False)
    if enabled and output_if and IFACE_REGEX.match(output_if):
        for proto in ('udp', 'tcp'):
            _run_cmd([
                'iptables', '-t', 'nat', '-A', 'PREROUTING',
                '-i', output_if, '-p', proto, '--dport', '53',
                '-j', 'DNAT', '--to-destination', f'{BRIDGE_LAN_IP}:53'
            ])


# ==============================================================================
# 6. Kernel Routing, Firewall & Policy Tables
# ==============================================================================

def teardown_wireguard() -> None:
    """Shut down and delete the wg0 kernel interface if present."""
    _run_cmd(['ip', 'link', 'set', 'dev', 'wg0', 'down'], check=False)
    _run_cmd(['ip', 'link', 'del', 'dev', 'wg0'], check=False)


def flush_bridge_forwarding(output_if: str = '', preserve_output_lan: bool = False) -> None:
    """Reset IP forwarding, dnsmasq, policy routing rules, and netfilter tables."""
    stop_bridge_dhcp_dns()
    _run_cmd(['sysctl', '-qw', 'net.ipv4.ip_forward=0'], check=False)
    _run_cmd(['sysctl', '-qw', 'net.ipv6.conf.all.forwarding=0'], check=False)

    for table_args in (
        ['iptables', '-F', 'FORWARD'],
        ['iptables', '-P', 'FORWARD', 'ACCEPT'],
        ['iptables', '-t', 'nat', '-F', 'PREROUTING'],
        ['iptables', '-t', 'nat', '-F', 'POSTROUTING'],
        ['iptables', '-t', 'mangle', '-F', 'FORWARD'],
        ['ip6tables', '-F', 'FORWARD'],
        ['ip6tables', '-P', 'FORWARD', 'ACCEPT'],
    ):
        _run_cmd(table_args, check=False)

    while _run_cmd(['ip', 'rule', 'del', 'table', WG_ROUTING_TABLE], check=False).returncode == 0:
        pass

    if output_if and IFACE_REGEX.match(output_if):
        _run_cmd(['ip', 'rule', 'del', 'iif', output_if, 'table', WG_ROUTING_TABLE], check=False)

    for iface_info in get_system_interfaces():
        if preserve_output_lan and iface_info['name'] == output_if:
            continue
        _run_cmd(['ip', 'address', 'del', BRIDGE_LAN_CIDR, 'dev', iface_info['name']], check=False)

    _run_cmd(['ip', 'route', 'flush', 'table', WG_ROUTING_TABLE], check=False)


def factory_reset_system() -> dict:
    """
    Revert all kernel networking state, WireGuard interfaces, routing tables,
    firewall rules, and spoofed MAC addresses back to factory defaults.
    """
    flush_bridge_forwarding(preserve_output_lan=False)
    teardown_wireguard()

    for iface, orig_mac in load_factory_macs().items():
        if os.path.isdir(os.path.join('/sys/class/net', iface)):
            try:
                apply_interface_mac(iface, orig_mac)
            except Exception as exc:
                logger.warning('Failed to restore factory MAC on %s during reset: %s', iface, exc)

    for state_file in (FACTORY_MAC_STORE, ADBLOCK_LIST_PATH, DNSMASQ_CONF_PATH, DNSMASQ_LEASE_PATH):
        if os.path.exists(state_file):
            try:
                os.remove(state_file)
            except OSError as exc:
                logger.warning('Failed to remove state file %s: %s', state_file, exc)

    logger.info('Completed full system factory reset (WireGuard removed, routing & firewall flushed).')
    return {'status': 'ok'}


def apply_bridge_routing(config: dict) -> dict:
    """
    Apply bridge packet forwarding, NAT, DNS sinkhole, Kill Switch, and WireGuard
    tunnel configuration while preserving management UI reachability.
    """
    mode = config.get('routing_mode', 'no_connection')
    input_if = config.get('input_if', {}).get('interface', '').strip()
    output_if = config.get('output_if', {}).get('interface', '').strip()
    vpn = config.get('vpn', {})
    modules = config.get('modules', {})
    kill_switch = bool(modules.get('kill_switch', False))
    dns_filtering_active = bool(modules.get('ad_blocking', False)) or bool(modules.get('blocked_domains'))

    has_valid_output = bool(
        output_if and IFACE_REGEX.match(output_if) and os.path.isdir(os.path.join('/sys/class/net', output_if))
    )
    has_valid_input = bool(
        input_if and IFACE_REGEX.match(input_if) and os.path.isdir(os.path.join('/sys/class/net', input_if))
    )

    flush_bridge_forwarding(output_if, preserve_output_lan=has_valid_output)
    teardown_wireguard()

    # Drop all IPv6 transit traffic unconditionally to prevent IPv6 leaks
    _run_cmd(['ip6tables', '-A', 'FORWARD', '-j', 'DROP'], check=False)

    if mode == 'no_connection':
        if has_valid_input:
            _run_cmd(['ip', 'link', 'set', 'dev', input_if, 'up'], check=False)

        if has_valid_output:
            try:
                _run_cmd(['ip', 'link', 'set', 'dev', output_if, 'up'])
                _run_cmd(['ip', 'address', 'replace', BRIDGE_LAN_CIDR, 'dev', output_if])
                start_bridge_dhcp_dns(output_if, allow_upstream_dns=False)
                _run_cmd(['iptables', '-A', 'FORWARD', '-i', output_if, '-j', 'DROP'], check=False)
                _run_cmd(['iptables', '-A', 'FORWARD', '-o', output_if, '-j', 'DROP'], check=False)
            except (subprocess.CalledProcessError, RuntimeError) as exc:
                logger.warning('Failed to keep management LAN active on %s in no_connection mode: %s', output_if, exc)

        logger.info('Bridge set to NO_CONNECTION mode; transit forwarding blocked (management UI active).')
        return {'status': 'ok', 'mode': mode}

    if not input_if or not output_if:
        return {
            'status': 'error',
            'message': 'Both Input IF (WAN) and Output IF (Workstation) must be assigned.'
        }

    if not has_valid_input:
        return {'status': 'error', 'message': f'Interface {input_if} does not exist.'}
    if not has_valid_output:
        return {'status': 'error', 'message': f'Interface {output_if} does not exist.'}

    try:
        _run_cmd(['ip', 'link', 'set', 'dev', input_if, 'up'])
        _run_cmd(['ip', 'link', 'set', 'dev', output_if, 'up'])
        _run_cmd(['ip', 'address', 'replace', BRIDGE_LAN_CIDR, 'dev', output_if])
    except subprocess.CalledProcessError as exc:
        return {'status': 'error', 'message': f'Failed to configure bridge interfaces: {exc.stderr.strip()}'}

    if mode == 'passthrough':
        try:
            start_bridge_dhcp_dns(output_if, upstream_iface=input_if, modules=modules, allow_upstream_dns=True)
            apply_dns_sinkhole_redirect(output_if, enabled=dns_filtering_active)

            if kill_switch:
                _run_cmd(['sysctl', '-qw', 'net.ipv4.ip_forward=0'])
                _run_cmd(['iptables', '-A', 'FORWARD', '-i', output_if, '-j', 'DROP'])
                logger.info('Kill Switch active in PASSTHROUGH mode: blocking unencrypted egress from %s.', output_if)
                return {'status': 'ok', 'mode': mode, 'kill_switch_blocked': True}

            _run_cmd(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
            _run_cmd(['iptables', '-A', 'FORWARD', '-i', output_if, '-o', input_if, '-j', 'ACCEPT'])
            _run_cmd([
                'iptables', '-A', 'FORWARD', '-i', input_if, '-o', output_if,
                '-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED', '-j', 'ACCEPT'
            ])
            _run_cmd(['iptables', '-t', 'nat', '-A', 'POSTROUTING', '-o', input_if, '-j', 'MASQUERADE'])
        except (subprocess.CalledProcessError, RuntimeError) as exc:
            flush_bridge_forwarding(output_if, preserve_output_lan=True)
            return {'status': 'error', 'message': f'Failed to configure passthrough forwarding: {exc}'}

        logger.info('Bridge active in PASSTHROUGH mode (%s <-> %s).', output_if, input_if)
        return {'status': 'ok', 'mode': mode}

    if mode == 'vpn_tunnel':
        if not shutil.which('wg'):
            flush_bridge_forwarding(output_if, preserve_output_lan=True)
            return {
                'status': 'error',
                'message': 'WireGuard CLI (wg) is not installed. Install package wireguard-tools.'
            }

        required_keys = ('server_pubkey', 'server_ip', 'server_port', 'tunnel_ip', 'private_key')
        if any(not str(vpn.get(k, '')).strip() for k in required_keys):
            flush_bridge_forwarding(output_if, preserve_output_lan=True)
            return {
                'status': 'error',
                'message': 'Incomplete WireGuard configuration. Fill all VPN Server fields first.'
            }

        try:
            ipaddress.ip_interface(vpn['tunnel_ip'].strip())
        except ValueError:
            flush_bridge_forwarding(output_if, preserve_output_lan=True)
            return {'status': 'error', 'message': 'Invalid Bridge Tunnel IP CIDR.'}

        allowed_ips = vpn.get('allowed_ips', '0.0.0.0/0').strip() or '0.0.0.0/0'
        endpoint = f"{vpn['server_ip'].strip()}:{vpn['server_port'].strip()}"

        fd, key_path = tempfile.mkstemp(dir=SOCKET_DIR, prefix='.wg_priv_', suffix='.key')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as kf:
                kf.write(vpn['private_key'].strip() + '\n')
            os.chmod(key_path, 0o600)

            # 1. Create and bring up the kernel WireGuard interface
            _run_cmd(['ip', 'link', 'add', 'dev', 'wg0', 'type', 'wireguard'])
            _run_cmd(['ip', 'address', 'add', 'dev', 'wg0', vpn['tunnel_ip'].strip()])
            _run_cmd([
                'wg', 'set', 'wg0',
                'private-key', key_path,
                'peer', vpn['server_pubkey'].strip(),
                'endpoint', endpoint,
                'allowed-ips', allowed_ips,
                'persistent-keepalive', '25'
            ])
            _run_cmd(['ip', 'link', 'set', 'mtu', '1420', 'up', 'dev', 'wg0'])

            # 2. Relax rp_filter so asymmetric return traffic on wg0 is accepted
            for rp_key in ('all', 'default', 'wg0'):
                _run_cmd(['sysctl', '-qw', f'net.ipv4.conf.{rp_key}.rp_filter=2'], check=False)

            # 3. Start DHCP/DNS sinkhole on Output IF with upstream DNS bound to wg0
            start_bridge_dhcp_dns(output_if, upstream_iface='wg0', modules=modules, allow_upstream_dns=True)
            apply_dns_sinkhole_redirect(output_if, enabled=dns_filtering_active)

            # 4. Route workstation transit packets into wg0 via routing table 51820
            _run_cmd(['ip', 'route', 'add', 'default', 'dev', 'wg0', 'table', WG_ROUTING_TABLE])
            _run_cmd(['ip', 'rule', 'add', 'iif', output_if, 'table', WG_ROUTING_TABLE, 'priority', '100'])

            if kill_switch:
                _run_cmd([
                    'ip', 'route', 'add', 'blackhole', 'default',
                    'metric', '1000', 'table', WG_ROUTING_TABLE
                ])

            # 5. Enable IPv4 forwarding, clamp TCP MSS to wg0 PMTU, and enforce firewall rules
            _run_cmd(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
            _run_cmd([
                'iptables', '-t', 'mangle', '-A', 'FORWARD',
                '-o', 'wg0', '-p', 'tcp', '--tcp-flags', 'SYN,RST', 'SYN',
                '-j', 'TCPMSS', '--clamp-mss-to-pmtu'
            ])
            _run_cmd(['iptables', '-A', 'FORWARD', '-i', output_if, '-o', 'wg0', '-j', 'ACCEPT'])
            _run_cmd([
                'iptables', '-A', 'FORWARD', '-i', 'wg0', '-o', output_if,
                '-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED', '-j', 'ACCEPT'
            ])

            if kill_switch:
                _run_cmd(['iptables', '-A', 'FORWARD', '-i', output_if, '-o', input_if, '-j', 'DROP'])
                _run_cmd(['iptables', '-A', 'FORWARD', '-i', output_if, '-j', 'DROP'])

            _run_cmd(['iptables', '-t', 'nat', '-A', 'POSTROUTING', '-o', 'wg0', '-j', 'MASQUERADE'])

        except (subprocess.CalledProcessError, RuntimeError) as exc:
            err_detail = exc.stderr.strip() if getattr(exc, 'stderr', None) else str(exc)
            logger.error('Failed to establish WireGuard tunnel: %s', err_detail)
            teardown_wireguard()
            flush_bridge_forwarding(output_if, preserve_output_lan=True)
            if kill_switch and input_if and output_if:
                _run_cmd(['iptables', '-A', 'FORWARD', '-i', output_if, '-j', 'DROP'], check=False)
            return {'status': 'error', 'message': f'Failed to bring up WireGuard tunnel: {err_detail}'}
        finally:
            if os.path.exists(key_path):
                os.remove(key_path)

        logger.info(
            'WireGuard tunnel wg0 established to %s (kill_switch=%s, ad_blocking=%s).',
            endpoint, kill_switch, modules.get('ad_blocking')
        )
        return {'status': 'ok', 'mode': mode, 'endpoint': endpoint}

    return {'status': 'error', 'message': f'Unsupported routing mode: {mode}'}


# ==============================================================================
# 7. Unix Domain Socket IPC Server
# ==============================================================================

class DaemonRequestHandler(socketserver.StreamRequestHandler):
    """Process single-line JSON-RPC commands received over the Unix Domain Socket."""

    def handle(self) -> None:
        raw_line = self.rfile.readline(8192)
        if not raw_line:
            return

        try:
            request_data = json.loads(raw_line.decode('utf-8'))
            action = request_data.get('action')
            params = request_data.get('params', {})

            if action == 'get_interfaces':
                response = {'status': 'ok', 'interfaces': get_system_interfaces()}
            elif action == 'set_mac':
                iface = params.get('interface', '')
                mac = params.get('mac', '')
                if not isinstance(iface, str) or not isinstance(mac, str):
                    response = {'status': 'error', 'message': 'Parameters must be strings.'}
                else:
                    response = apply_interface_mac(iface, mac)
            elif action == 'generate_wg_keys':
                response = generate_wireguard_keypair()
            elif action == 'derive_wg_pubkey':
                priv_key = params.get('private_key', '')
                if not isinstance(priv_key, str):
                    response = {'status': 'error', 'message': 'private_key must be a string.'}
                else:
                    response = derive_wireguard_pubkey(priv_key)
            elif action == 'apply_routing':
                cfg = params.get('config')
                if not isinstance(cfg, dict):
                    response = {'status': 'error', 'message': 'Configuration object required.'}
                else:
                    response = apply_bridge_routing(cfg)
            elif action == 'factory_reset':
                response = factory_reset_system()
            elif action == 'update_adblock_list':
                response = update_adblock_blocklist()
            elif action == 'get_vpn_stats':
                response = get_vpn_tunnel_stats()
            else:
                response = {'status': 'error', 'message': f'Unsupported daemon action: {action}'}

        except (json.JSONDecodeError, UnicodeDecodeError):
            response = {'status': 'error', 'message': 'Malformed JSON request.'}
        except Exception as exc:
            logger.exception('Unhandled exception while processing daemon request')
            response = {'status': 'error', 'message': str(exc)}

        self.wfile.write((json.dumps(response) + '\n').encode('utf-8'))
        self.wfile.flush()


class ThreadedUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Multi-threaded Unix Domain Socket server for concurrent web UI requests."""
    daemon_threads = True


def main() -> None:
    if os.geteuid() != 0:
        logger.critical('stlth-daemon must be executed with root privileges (UID 0).')
        sys.exit(1)

    os.makedirs(SOCKET_DIR, mode=0o750, exist_ok=True)
    ensure_adblock_list()

    if os.path.exists(SOCKET_PATH):
        os.remove(SOCKET_PATH)

    server = ThreadedUnixServer(SOCKET_PATH, DaemonRequestHandler)
    os.chmod(SOCKET_PATH, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP)

    def shutdown_handler(signum, frame):
        logger.info('Received signal %s, shutting down stlth-daemon...', signum)
        server.shutdown()

    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)

    # Restore saved bridge routing and interface state automatically on boot
    if os.path.exists(BRIDGE_CONFIG_PATH):
        try:
            with open(BRIDGE_CONFIG_PATH, 'r', encoding='utf-8') as cfg_f:
                saved_cfg = json.load(cfg_f)
            apply_bridge_routing(saved_cfg)
            logger.info('Restored saved bridge routing configuration on startup.')
        except Exception as exc:
            logger.error('Failed to restore bridge configuration on startup: %s', exc)

    logger.info('Listening on Unix Domain Socket %s', SOCKET_PATH)
    try:
        server.serve_forever()
    finally:
        stop_bridge_dhcp_dns()
        server.server_close()
        if os.path.exists(SOCKET_PATH):
            os.remove(SOCKET_PATH)


if __name__ == '__main__':
    main()