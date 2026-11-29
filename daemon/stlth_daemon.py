#!/usr/bin/env python3
"""
STLTH Privileged System Daemon.
Listens on a Unix Domain Socket and executes validated network configuration commands.
"""

import base64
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

SOCKET_DIR = '/run/stlth'
SOCKET_PATH = os.path.join(SOCKET_DIR, 'daemon.sock')
STATE_DIR = '/var/lib/stlth'
FACTORY_MAC_STORE = os.path.join(STATE_DIR, 'factory_macs.json')

# Standard IEEE 802 MAC-48 colon-separated hexadecimal format
MAC_REGEX = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
# Strict Linux network interface name pattern (IFNAMSIZ limit is 15 chars)
IFACE_REGEX = re.compile(r'^[a-zA-Z0-9._-]{1,15}$')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] stlth-daemon: %(message)s'
)
logger = logging.getLogger('stlth-daemon')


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

    # Empty string triggers restoration of the original factory MAC address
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

    # Bring interface down, modify link-layer address via iproute2, and bring interface back up
    try:
        subprocess.run(['ip', 'link', 'set', 'dev', iface, 'down'], check=True, capture_output=True, text=True)
        subprocess.run(['ip', 'link', 'set', 'dev', iface, 'address', target_mac], check=True, capture_output=True, text=True)
        subprocess.run(['ip', 'link', 'set', 'dev', iface, 'up'], check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        logger.error('Failed to set MAC %s on %s: %s', target_mac, iface, exc.stderr.strip())
        # Attempt to bring interface back up to avoid leaving link disabled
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

    # Fallback using X25519 when wireguard-tools is not yet installed in the dev VM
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
        raw_line = self.rfile.readline(4096)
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
    if os.path.exists(SOCKET_PATH):
        os.remove(SOCKET_PATH)

    server = ThreadedUnixServer(SOCKET_PATH, DaemonRequestHandler)
    # Allow root and members of the web application group to read/write the socket
    os.chmod(SOCKET_PATH, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP)

    def shutdown_handler(signum, frame):
        logger.info('Received signal %s, shutting down stlth-daemon...', signum)
        server.shutdown()

    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)

    logger.info('Listening on Unix Domain Socket %s', SOCKET_PATH)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if os.path.exists(SOCKET_PATH):
            os.remove(SOCKET_PATH)


if __name__ == '__main__':
    main()