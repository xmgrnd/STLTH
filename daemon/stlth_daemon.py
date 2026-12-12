#!/usr/bin/env python3
"""
STLTH Privileged System Daemon.
Listens on a Unix Domain Socket and executes validated network configuration commands.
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

SOCKET_DIR = '/run/stlth'
SOCKET_PATH = os.path.join(SOCKET_DIR, 'daemon.sock')
STATE_DIR = '/var/lib/stlth'
FACTORY_MAC_STORE = os.path.join(STATE_DIR, 'factory_macs.json')
ADBLOCK_LIST_PATH = os.path.join(STATE_DIR, 'adblock.hosts')
BRIDGE_CONFIG_PATH = '/home/xmgrnd/repos/STLTH/front_end/instance/bridge_config.json'
WG_ROUTING_TABLE = '51820'

# Dedicated LAN subnet and local hostname served on Output IF (workstation port)
BRIDGE_LAN_IP = '192.168.50.1'
BRIDGE_LAN_CIDR = '192.168.50.1/24'
BRIDGE_LOCAL_HOSTNAME = 'stlth.local'
BRIDGE_DHCP_RANGE = '192.168.50.10,192.168.50.100,255.255.255.0,12h'
DNSMASQ_CONF_PATH = os.path.join(SOCKET_DIR, 'dnsmasq.conf')
DNSMASQ_PID_PATH = os.path.join(SOCKET_DIR, 'dnsmasq.pid')
DNSMASQ_LEASE_PATH = os.path.join(SOCKET_DIR, 'dnsmasq.leases')

# Upstream community hosts blocklist (StevenBlack Unified Hosts)
ADBLOCK_SOURCE_URL = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'

# Standard IEEE 802 MAC-48 colon-separated hexadecimal format
MAC_REGEX = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
# Strict Linux network interface name pattern (IFNAMSIZ limit is 15 chars)
IFACE_REGEX = re.compile(r'^[a-zA-Z0-9._-]{1,15}$')
# RFC 1035 / RFC 1123 domain pattern
DOMAIN_REGEX = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')

# Fallback advertising/telemetry domains used before the first online list sync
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

# Canary domains used by browsers/OS to disable automatic DNS-over-HTTPS bypass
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


def get_adblock_stats() -> dict:
    """Return metadata about the locally stored DNS sinkhole hosts file."""
    if not os.path.exists(ADBLOCK_LIST_PATH):
        return {'rules_count': 0, 'exists': False}
    count = 0
    try:
        with open(ADBLOCK_LIST_PATH, 'r', encoding='utf-8') as f:
            for line in f:
                if line.startswith('0.0.0.0 '):
                    count += 1
    except OSError:
        return {'rules_count': 0, 'exists': False}
    return {'rules_count': count, 'exists': True}


def ensure_adblock_list() -> str:
    """Ensure a valid hosts-format blocklist file exists on disk for dnsmasq addn-hosts."""
    os.makedirs(STATE_DIR, exist_ok=True)
    if not os.path.exists(ADBLOCK_LIST_PATH) or os.path.getsize(ADBLOCK_LIST_PATH) == 0:
        with open(ADBLOCK_LIST_PATH, 'w', encoding='utf-8') as af:
            for domain in DEFAULT_ADBLOCK_DOMAINS:
                af.write(f'0.0.0.0 {domain}\n')
        os.chmod(ADBLOCK_LIST_PATH, 0o644)
    return ADBLOCK_LIST_PATH


def update_adblock_blocklist() -> dict:
    """
    Download an external hosts-format ad blocklist, sanitize entries against DOMAIN_REGEX,
    and save them in native hosts format (0.0.0.0 domain) for O(1) hash lookup in dnsmasq.
    """
    os.makedirs(STATE_DIR, exist_ok=True)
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
        return {
            'status': 'error',
            'message': f'Failed to fetch upstream blocklist: {exc}'
        }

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

    logger.info('Updated DNS sinkhole hosts list with %d rules.', len(compiled_rules))
    return {
        'status': 'ok',
        'rules_count': len(compiled_rules)
    }


def stop_bridge_dhcp_dns() -> None:
    """Terminate the bridge-managed dnsmasq instance if running."""
    if os.path.exists(DNSMASQ_PID_PATH):
        try:
            with open(DNSMASQ_PID_PATH, 'r', encoding='utf-8') as pf:
                pid = int(pf.read().strip())
            os.kill(pid, signal.SIGTERM)
        except (OSError, ValueError):
            pass
        if os.path.exists(DNSMASQ_PID_PATH):
            os.remove(DNSMASQ_PID_PATH)


def start_bridge_dhcp_dns(
    output_if: str,
    upstream_iface: str = '',
    modules: dict = None,
    allow_upstream_dns: bool = True
) -> None:
    """
    Launch an isolated dnsmasq instance bound strictly to output_if for DHCP and local DNS.
    When allow_upstream_dns is False (e.g. no_connection mode), DHCP and stlth.local resolution
    remain active for management UI access while all external DNS forwarding is disabled.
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

    if allow_upstream_dns and (ad_blocking or has_custom_domains):
        for canary in DOH_CANARY_DOMAINS:
            conf_lines.append(f'address=/{canary}/')

    if allow_upstream_dns and has_custom_domains:
        for item in raw_domains:
            if isinstance(item, str):
                clean_domain = item.strip().lower()
                if DOMAIN_REGEX.match(clean_domain):
                    conf_lines.append(f'address=/{clean_domain}/')

    if allow_upstream_dns and ad_blocking:
        adblock_file = ensure_adblock_list()
        conf_lines.append(f'addn-hosts={adblock_file}')

    with open(DNSMASQ_CONF_PATH, 'w', encoding='utf-8') as cf:
        cf.write('\n'.join(conf_lines) + '\n')
    os.chmod(DNSMASQ_CONF_PATH, 0o644)

    subprocess.run(
        ['dnsmasq', f'--conf-file={DNSMASQ_CONF_PATH}'],
        check=True,
        capture_output=True,
        text=True
    )


def apply_dns_sinkhole_redirect(output_if: str, enabled: bool) -> None:
    """
    Force all plain DNS traffic (UDP/TCP port 53) from output_if into the local
    dnsmasq sinkhole so clients with hardcoded DNS servers cannot bypass filtering.
    """
    subprocess.run(['iptables', '-t', 'nat', '-F', 'PREROUTING'], check=False)
    if enabled and output_if and IFACE_REGEX.match(output_if):
        for proto in ('udp', 'tcp'):
            subprocess.run(
                [
                    'iptables', '-t', 'nat', '-A', 'PREROUTING',
                    '-i', output_if, '-p', proto, '--dport', '53',
                    '-j', 'DNAT', '--to-destination', f'{BRIDGE_LAN_IP}:53'
                ],
                check=True
            )


def teardown_wireguard() -> None:
    """Bring down and remove the wg0 virtual interface if it currently exists."""
    subprocess.run(['ip', 'link', 'set', 'dev', 'wg0', 'down'], check=False, capture_output=True)
    subprocess.run(['ip', 'link', 'del', 'dev', 'wg0'], check=False, capture_output=True)


def flush_bridge_forwarding(output_if: str = '', preserve_output_lan: bool = False) -> None:
    """Reset IPv4/IPv6 forwarding, DHCP/DNS service, policy routing rules, and iptables rules."""
    stop_bridge_dhcp_dns()
    subprocess.run(['sysctl', '-qw', 'net.ipv4.ip_forward=0'], check=False)
    subprocess.run(['sysctl', '-qw', 'net.ipv6.conf.all.forwarding=0'], check=False)
    subprocess.run(['iptables', '-F', 'FORWARD'], check=False)
    subprocess.run(['iptables', '-P', 'FORWARD', 'ACCEPT'], check=False)
    subprocess.run(['iptables', '-t', 'nat', '-F', 'PREROUTING'], check=False)
    subprocess.run(['iptables', '-t', 'nat', '-F', 'POSTROUTING'], check=False)
    subprocess.run(['iptables', '-t', 'mangle', '-F', 'FORWARD'], check=False)
    subprocess.run(['ip6tables', '-F', 'FORWARD'], check=False)
    subprocess.run(['ip6tables', '-P', 'FORWARD', 'ACCEPT'], check=False)

    while True:
        res = subprocess.run(
            ['ip', 'rule', 'del', 'table', WG_ROUTING_TABLE],
            check=False,
            capture_output=True
        )
        if res.returncode != 0:
            break

    if output_if and IFACE_REGEX.match(output_if):
        subprocess.run(
            ['ip', 'rule', 'del', 'iif', output_if, 'table', WG_ROUTING_TABLE],
            check=False,
            capture_output=True
        )

    for iface_info in get_system_interfaces():
        if preserve_output_lan and iface_info['name'] == output_if:
            continue
        subprocess.run(
            ['ip', 'address', 'del', BRIDGE_LAN_CIDR, 'dev', iface_info['name']],
            check=False,
            capture_output=True
        )

    subprocess.run(['ip', 'route', 'flush', 'table', WG_ROUTING_TABLE], check=False, capture_output=True)


def factory_reset_system() -> dict:
    """
    Revert all kernel networking state, WireGuard interfaces, routing tables,
    firewall rules, and overridden MAC addresses back to factory defaults.
    """
    flush_bridge_forwarding(preserve_output_lan=False)
    teardown_wireguard()

    # Restore original hardware MAC addresses if any interface was spoofed
    factory_macs = load_factory_macs()
    for iface, orig_mac in factory_macs.items():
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
    Configure kernel packet forwarding, NAT, DHCP/DNS sinkhole filtering, Kill Switch,
    and WireGuard tunnel (wg0) according to bridge_config while keeping the web UI
    reachable on Output IF (192.168.50.1) and Input IF.
    """
    mode = config.get('routing_mode', 'no_connection')
    input_if = config.get('input_if', {}).get('interface', '').strip()
    output_if = config.get('output_if', {}).get('interface', '').strip()
    vpn = config.get('vpn', {})
    modules = config.get('modules', {})
    kill_switch = bool(modules.get('kill_switch', False))
    dns_filtering_active = bool(modules.get('ad_blocking', False)) or bool(modules.get('blocked_domains'))

    has_valid_output = bool(output_if and IFACE_REGEX.match(output_if) and os.path.isdir(os.path.join('/sys/class/net', output_if)))
    has_valid_input = bool(input_if and IFACE_REGEX.match(input_if) and os.path.isdir(os.path.join('/sys/class/net', input_if)))

    flush_bridge_forwarding(output_if, preserve_output_lan=has_valid_output)
    teardown_wireguard()

    # Block IPv6 transit forwarding unconditionally to prevent IPv6 leaks
    subprocess.run(['ip6tables', '-A', 'FORWARD', '-j', 'DROP'], check=False)

    if mode == 'no_connection':
        if has_valid_input:
            subprocess.run(['ip', 'link', 'set', 'dev', input_if, 'up'], check=False, capture_output=True)

        # Keep management subnet (192.168.50.1/24) and local DHCP active on Output IF so the web UI stays reachable
        if has_valid_output:
            try:
                subprocess.run(['ip', 'link', 'set', 'dev', output_if, 'up'], check=True, capture_output=True, text=True)
                subprocess.run(['ip', 'address', 'replace', BRIDGE_LAN_CIDR, 'dev', output_if], check=True, capture_output=True, text=True)
                start_bridge_dhcp_dns(output_if, allow_upstream_dns=False)
                subprocess.run(['iptables', '-A', 'FORWARD', '-i', output_if, '-j', 'DROP'], check=False)
                subprocess.run(['iptables', '-A', 'FORWARD', '-o', output_if, '-j', 'DROP'], check=False)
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
        subprocess.run(['ip', 'link', 'set', 'dev', input_if, 'up'], check=True, capture_output=True, text=True)
        subprocess.run(['ip', 'link', 'set', 'dev', output_if, 'up'], check=True, capture_output=True, text=True)
        subprocess.run(['ip', 'address', 'replace', BRIDGE_LAN_CIDR, 'dev', output_if], check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        return {'status': 'error', 'message': f'Failed to configure bridge interfaces: {exc.stderr.strip()}'}

    if mode == 'passthrough':
        try:
            start_bridge_dhcp_dns(output_if, upstream_iface=input_if, modules=modules, allow_upstream_dns=True)
            apply_dns_sinkhole_redirect(output_if, enabled=dns_filtering_active)

            if kill_switch:
                subprocess.run(['sysctl', '-qw', 'net.ipv4.ip_forward=0'], check=True)
                subprocess.run(['iptables', '-A', 'FORWARD', '-i', output_if, '-j', 'DROP'], check=True)
                logger.info('Kill Switch active in PASSTHROUGH mode: blocking unencrypted egress from %s.', output_if)
                return {'status': 'ok', 'mode': mode, 'kill_switch_blocked': True}

            subprocess.run(['sysctl', '-qw', 'net.ipv4.ip_forward=1'], check=True)
            subprocess.run(
                ['iptables', '-A', 'FORWARD', '-i', output_if, '-o', input_if, '-j', 'ACCEPT'],
                check=True
            )
            subprocess.run(
                [
                    'iptables', '-A', 'FORWARD', '-i', input_if, '-o', output_if,
                    '-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED', '-j', 'ACCEPT'
                ],
                check=True
            )
            subprocess.run(
                ['iptables', '-t', 'nat', '-A', 'POSTROUTING', '-o', input_if, '-j', 'MASQUERADE'],
                check=True
            )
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

            # 1. Create and configure the kernel WireGuard interface
            subprocess.run(['ip', 'link', 'add', 'dev', 'wg0', 'type', 'wireguard'], check=True, capture_output=True, text=True)
            subprocess.run(['ip', 'address', 'add', 'dev', 'wg0', vpn['tunnel_ip'].strip()], check=True, capture_output=True, text=True)
            subprocess.run(
                [
                    'wg', 'set', 'wg0',
                    'private-key', key_path,
                    'peer', vpn['server_pubkey'].strip(),
                    'endpoint', endpoint,
                    'allowed-ips', allowed_ips,
                    'persistent-keepalive', '25'
                ],
                check=True,
                capture_output=True,
                text=True
            )
            subprocess.run(['ip', 'link', 'set', 'mtu', '1420', 'up', 'dev', 'wg0'], check=True, capture_output=True, text=True)

            # 2. Set loose reverse-path filtering so return packets on wg0 are not dropped
            subprocess.run(['sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=2'], check=False)
            subprocess.run(['sysctl', '-qw', 'net.ipv4.conf.default.rp_filter=2'], check=False)
            subprocess.run(['sysctl', '-qw', 'net.ipv4.conf.wg0.rp_filter=2'], check=False)

            # 3. Start DHCP/DNS sinkhole on Output IF with upstream DNS bound to wg0
            start_bridge_dhcp_dns(output_if, upstream_iface='wg0', modules=modules, allow_upstream_dns=True)
            apply_dns_sinkhole_redirect(output_if, enabled=dns_filtering_active)

            # 4. Route all workstation (output_if) transit traffic into wg0 via dedicated routing table 51820
            #    (local traffic destined for 192.168.50.1 hits the kernel 'local' table at priority 0 first)
            subprocess.run(['ip', 'route', 'add', 'default', 'dev', 'wg0', 'table', WG_ROUTING_TABLE], check=True, capture_output=True, text=True)
            subprocess.run(['ip', 'rule', 'add', 'iif', output_if, 'table', WG_ROUTING_TABLE, 'priority', '100'], check=True, capture_output=True, text=True)

            if kill_switch:
                subprocess.run(
                    ['ip', 'route', 'add', 'blackhole', 'default', 'metric', '1000', 'table', WG_ROUTING_TABLE],
                    check=True,
                    capture_output=True,
                    text=True
                )

            # 5. Enable IPv4 forwarding, clamp TCP MSS to wg0 PMTU, and enforce firewall policy
            subprocess.run(['sysctl', '-qw', 'net.ipv4.ip_forward=1'], check=True)
            subprocess.run(
                [
                    'iptables', '-t', 'mangle', '-A', 'FORWARD',
                    '-o', 'wg0', '-p', 'tcp', '--tcp-flags', 'SYN,RST', 'SYN',
                    '-j', 'TCPMSS', '--clamp-mss-to-pmtu'
                ],
                check=True
            )
            subprocess.run(['iptables', '-A', 'FORWARD', '-i', output_if, '-o', 'wg0', '-j', 'ACCEPT'], check=True)
            subprocess.run(
                [
                    'iptables', '-A', 'FORWARD', '-i', 'wg0', '-o', output_if,
                    '-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED', '-j', 'ACCEPT'
                ],
                check=True
            )

            if kill_switch:
                subprocess.run(['iptables', '-A', 'FORWARD', '-i', output_if, '-o', input_if, '-j', 'DROP'], check=True)
                subprocess.run(['iptables', '-A', 'FORWARD', '-i', output_if, '-j', 'DROP'], check=True)

            subprocess.run(['iptables', '-t', 'nat', '-A', 'POSTROUTING', '-o', 'wg0', '-j', 'MASQUERADE'], check=True)

        except (subprocess.CalledProcessError, RuntimeError) as exc:
            err_detail = exc.stderr.strip() if getattr(exc, 'stderr', None) else str(exc)
            logger.error('Failed to establish WireGuard tunnel: %s', err_detail)
            teardown_wireguard()
            flush_bridge_forwarding(output_if, preserve_output_lan=True)
            if kill_switch and input_if and output_if:
                subprocess.run(['iptables', '-A', 'FORWARD', '-i', output_if, '-j', 'DROP'], check=False)
            return {
                'status': 'error',
                'message': f'Failed to bring up WireGuard tunnel: {err_detail}'
            }
        finally:
            if os.path.exists(key_path):
                os.remove(key_path)

        logger.info('WireGuard tunnel wg0 established to %s (kill_switch=%s, ad_blocking=%s).', endpoint, kill_switch, modules.get('ad_blocking'))
        return {'status': 'ok', 'mode': mode, 'endpoint': endpoint}

    return {'status': 'error', 'message': f'Unsupported routing mode: {mode}'}


def get_vpn_tunnel_stats(tunnel_ip_cidr: str = '') -> dict:
    """
    Collect real-time rx_bytes, tx_bytes, and packet loss percentage directly from
    kernel sysfs counters and WireGuard handshake state without blocking on ICMP ping.
    """
    wg_sysfs = '/sys/class/net/wg0'
    if not os.path.isdir(wg_sysfs):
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

    # Verify WireGuard handshake freshness (if handshake is older than 180s, link is stalled)
    wg_bin = shutil.which('wg')
    if wg_bin:
        try:
            hs_proc = subprocess.run(
                [wg_bin, 'show', 'wg0', 'latest-handshakes'],
                capture_output=True,
                text=True,
                timeout=1.0
            )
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


def load_factory_macs() -> dict:
    """Load persisted factory MAC addresses from disk."""
    if not os.path.exists(FACTORY_MAC_STORE):
        return {}
    try:
        with open(FACTORY_MAC_STORE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def save_factory_mac(iface: str, mac: str) -> None:
    """Persist the original hardware MAC address before the first override."""
    os.makedirs(STATE_DIR, exist_ok=True)
    store = load_factory_macs()
    if iface not in store:
        store[iface] = mac.lower()
        with open(FACTORY_MAC_STORE, 'w', encoding='utf-8') as f:
            json.dump(store, f, indent=4)
        os.chmod(FACTORY_MAC_STORE, 0o600)


def read_sysfs_attr(iface: str, attr: str) -> str:
    """Read a single attribute file from /sys/class/net/<iface>/<attr>."""
    path = os.path.join('/sys/class/net', iface, attr)
    with open(path, 'r', encoding='utf-8') as f:
        return f.read().strip()


def is_valid_unicast_mac(mac: str) -> bool:
    """
    Validate MAC-48 syntax and ensure the least significant bit of the first octet is 0
    (IEEE 802 unicast requirement; Linux kernel rejects multicast MACs on interfaces).
    """
    if not MAC_REGEX.match(mac):
        return False
    first_octet = int(mac.split(':')[0], 16)
    return (first_octet & 1) == 0 and mac.lower() != '00:00:00:00:00:00'


def get_system_interfaces() -> list:
    """Enumerate manageable network interfaces via sysfs, excluding loopback and WireGuard."""
    net_dir = '/sys/class/net'
    interfaces = []

    if not os.path.isdir(net_dir):
        return interfaces

    for entry in sorted(os.listdir(net_dir)):
        if entry == 'lo' or entry.startswith('wg'):
            continue
        iface_path = os.path.join(net_dir, entry)
        if not os.path.isdir(iface_path):
            continue
        try:
            current_mac = read_sysfs_attr(entry, 'address')
            operstate = read_sysfs_attr(entry, 'operstate')
            interfaces.append({
                'name': entry,
                'mac': current_mac,
                'state': operstate
            })
        except OSError as exc:
            logger.warning('Skipping interface %s due to sysfs read error: %s', entry, exc)

    return interfaces


def apply_interface_mac(iface: str, new_mac: str) -> dict:
    """
    Override an interface MAC address or restore its factory MAC when new_mac is empty.
    Performs independent server-side validation as required by specification 1.4.1.8.
    """
    if not IFACE_REGEX.match(iface):
        return {'status': 'error', 'message': 'Invalid interface identifier.'}

    sysfs_iface_path = os.path.join('/sys/class/net', iface)
    if iface == 'lo' or not os.path.isdir(sysfs_iface_path):
        return {'status': 'error', 'message': f'Network interface {iface} does not exist.'}

    current_mac = read_sysfs_attr(iface, 'address').lower()
    save_factory_mac(iface, current_mac)

    if new_mac == '':
        factory_store = load_factory_macs()
        target_mac = factory_store.get(iface, current_mac)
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
        subprocess.run(['ip', 'link', 'set', 'dev', iface, 'down'], check=True, capture_output=True, text=True)
        subprocess.run(['ip', 'link', 'set', 'dev', iface, 'address', target_mac], check=True, capture_output=True, text=True)
        subprocess.run(['ip', 'link', 'set', 'dev', iface, 'up'], check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        logger.error('Failed to set MAC %s on %s: %s', target_mac, iface, exc.stderr.strip())
        subprocess.run(['ip', 'link', 'set', 'dev', iface, 'up'], check=False)
        return {'status': 'error', 'message': f'Kernel rejected MAC change: {exc.stderr.strip()}'}

    logger.info('Updated MAC address on %s: %s -> %s', iface, current_mac, target_mac)
    return {'status': 'ok', 'interface': iface, 'mac': target_mac}


def generate_wireguard_keypair() -> dict:
    """Generate a Curve25519 WireGuard keypair using wg CLI or cryptography fallback."""
    wg_bin = shutil.which('wg')
    if wg_bin:
        try:
            priv_proc = subprocess.run([wg_bin, 'genkey'], check=True, capture_output=True, text=True)
            private_key = priv_proc.stdout.strip()
            pub_proc = subprocess.run(
                [wg_bin, 'pubkey'],
                input=private_key + '\n',
                check=True,
                capture_output=True,
                text=True
            )
            public_key = pub_proc.stdout.strip()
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
            pub_proc = subprocess.run(
                [wg_bin, 'pubkey'],
                input=private_key.strip() + '\n',
                check=True,
                capture_output=True,
                text=True
            )
            return {'status': 'ok', 'public_key': pub_proc.stdout.strip()}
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


class DaemonRequestHandler(socketserver.StreamRequestHandler):
    """Handle newline-delimited JSON RPC requests arriving over the Unix Domain Socket."""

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
            elif action == 'get_adblock_stats':
                response = {'status': 'ok', **get_adblock_stats()}
            elif action == 'get_vpn_stats':
                tunnel_ip = params.get('tunnel_ip', '')
                if not isinstance(tunnel_ip, str):
                    response = {'status': 'error', 'message': 'tunnel_ip must be a string.'}
                else:
                    response = get_vpn_tunnel_stats(tunnel_ip)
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
    """Multi-threaded Unix Domain Socket server."""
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