import base64
import copy
import ipaddress
import json
import os
import re
import socket
import tempfile
from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for

dashboard_bp = Blueprint('dashboard', __name__)

DAEMON_SOCKET_PATH = '/run/stlth/daemon.sock'

# Regex matching standard IEEE 802 MAC-48 colon-separated hexadecimal format
MAC_ADDRESS_REGEX = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')

# Regex validating standard RFC 1035 / RFC 1123 domain names
DOMAIN_REGEX = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
)

# Allowed packet routing modes on the bridge
ALLOWED_ROUTING_MODES = {'no_connection', 'passthrough', 'vpn_tunnel'}

# In-memory previous byte sample used to calculate instantaneous Mbps throughput
_LAST_VPN_SAMPLE = None

# Default bridge configuration structure created on first access
DEFAULT_BRIDGE_CONFIG = {
    'routing_mode': 'no_connection',
    'input_if': {
        'interface': '',
        'mac_override': ''
    },
    'output_if': {
        'interface': '',
        'mac_override': ''
    },
    'vpn': {
        'server_pubkey': '',
        'server_ip': '',
        'server_port': '',
        'tunnel_ip': '',
        'private_key': '',
        'client_pubkey': '',
        'allowed_ips': '0.0.0.0/0'
    },
    'modules': {
        'kill_switch': False,
        'ad_blocking': False,
        'blocked_domains': []
    }
}


def send_daemon_command(action: str, params: dict = None) -> dict:
    """Send a JSON command to the privileged system daemon via Unix Domain Socket."""
    payload = {'action': action, 'params': params or {}}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5.0)
        sock.connect(DAEMON_SOCKET_PATH)
        sock.sendall((json.dumps(payload) + '\n').encode('utf-8'))

        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            if b'\n' in chunk:
                break

    raw_response = b''.join(chunks).decode('utf-8').strip()
    return json.loads(raw_response)


def apply_routing_via_daemon(config: dict) -> tuple:
    """
    Instruct the privileged daemon to apply the current routing configuration.
    Returns (success: bool, error_message: str, http_status: int).
    """
    try:
        daemon_resp = send_daemon_command('apply_routing', {'config': config})
    except OSError as exc:
        return False, f'System daemon unreachable: {exc}', 503

    if daemon_resp.get('status') != 'ok':
        return False, daemon_resp.get('message', 'Daemon failed to apply routing configuration.'), 400

    return True, '', 200


def get_available_interfaces() -> list:
    """Fetch available network interfaces from the privileged daemon."""
    try:
        resp = send_daemon_command('get_interfaces')
        if resp.get('status') == 'ok':
            return [item['name'] for item in resp.get('interfaces', [])]
    except OSError as exc:
        current_app.logger.warning('Daemon socket unavailable (%s); falling back to dummy interfaces.', exc)
    return ['eth0', 'eth1', 'eth2', 'wlan0']


def get_bridge_config_path() -> str:
    """Return the absolute path to the bridge configuration JSON file inside instance/."""
    os.makedirs(current_app.instance_path, exist_ok=True)
    return os.path.join(current_app.instance_path, 'bridge_config.json')


def write_json_atomic(filepath: str, data: dict) -> None:
    """Atomically write JSON data to disk to prevent corruption on unexpected power loss."""
    directory = os.path.dirname(filepath)
    fd, temp_path = tempfile.mkstemp(dir=directory, prefix='.bridge_cfg_', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as tmp_file:
            json.dump(data, tmp_file, indent=4)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, filepath)
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def load_or_create_bridge_config() -> dict:
    """Load bridge_config.json or initialize it with defaults if it does not exist yet."""
    config_path = get_bridge_config_path()
    if not os.path.exists(config_path):
        default_data = copy.deepcopy(DEFAULT_BRIDGE_CONFIG)
        write_json_atomic(config_path, default_data)
        return default_data

    with open(config_path, 'r', encoding='utf-8') as cfg_file:
        loaded = json.load(cfg_file)

    updated = False
    for key, default_val in DEFAULT_BRIDGE_CONFIG.items():
        if key not in loaded:
            loaded[key] = copy.deepcopy(default_val)
            updated = True
        elif isinstance(default_val, dict) and isinstance(loaded[key], dict):
            for sub_key, sub_default in default_val.items():
                if sub_key not in loaded[key]:
                    loaded[key][sub_key] = copy.deepcopy(sub_default)
                    updated = True

    if updated:
        write_json_atomic(config_path, loaded)

    return loaded


def is_valid_wg_key(value: str) -> bool:
    """Validate a 44-character Base64-encoded 32-byte Curve25519 WireGuard key."""
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        decoded = base64.b64decode(value, validate=True)
        return len(decoded) == 32
    except Exception:
        return False


def is_valid_host_or_ip(value: str) -> bool:
    """Validate an IPv4/IPv6 address or RFC 1123 hostname."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(DOMAIN_REGEX.match(value))


def is_valid_cidr_interface(value: str) -> bool:
    """Validate an IPv4/IPv6 interface address with CIDR prefix (e.g. 10.0.0.254/30)."""
    if '/' not in value:
        return False
    try:
        iface = ipaddress.ip_interface(value)
        return 1 <= iface.network.prefixlen <= iface.max_prefixlen
    except ValueError:
        return False


def is_valid_allowed_ips(value: str) -> bool:
    """Validate a comma-separated list of IPv4/IPv6 CIDR networks."""
    parts = [item.strip() for item in value.split(',') if item.strip()]
    if not parts:
        return False
    try:
        for part in parts:
            ipaddress.ip_network(part, strict=False)
        return True
    except ValueError:
        return False


def parse_server_info_json(raw_text: str) -> dict:
    """
    Parse wg0_server_info.json produced by vpn_autoconfig.sh.
    Strips optional trailing commas for backward compatibility with older script output.
    """
    sanitized = re.sub(r',\s*([}\]])', r'\1', raw_text.strip())
    data = json.loads(sanitized)
    if not isinstance(data, dict):
        raise ValueError('JSON root must be an object.')

    server_pubkey = str(data.get('server_public_key', '')).strip()
    server_address = str(data.get('server_address', '')).strip()
    listen_port = str(data.get('listen_port', '')).strip()

    if not server_pubkey or not server_address or not listen_port:
        raise ValueError('Missing required keys: server_public_key, server_address, or listen_port.')

    if not is_valid_wg_key(server_pubkey):
        raise ValueError('Invalid WireGuard server_public_key in JSON file.')

    if not is_valid_host_or_ip(server_address):
        raise ValueError('Invalid server_address in JSON file.')

    if not listen_port.isdigit() or not (1 <= int(listen_port) <= 65535):
        raise ValueError('Invalid listen_port in JSON file (must be 1-65535).')

    return {
        'server_pubkey': server_pubkey,
        'server_ip': server_address,
        'server_port': listen_port
    }


@dashboard_bp.route('/')
def index():
    if not session.get('is_authenticated'):
        return redirect(url_for('auth.login'))

    bridge_config = load_or_create_bridge_config()
    available_interfaces = get_available_interfaces()

    return render_template(
        'dashboard.html',
        bridge_config=bridge_config,
        available_interfaces=available_interfaces
    )


@dashboard_bp.route('/api/stats', methods=['GET'])
def get_network_stats():
    """Return real-time Download (Mbps), Upload (Mbps), and Packet Loss (%) for VPN Tunnel mode."""
    global _LAST_VPN_SAMPLE

    if not session.get('is_authenticated'):
        return jsonify({'status': 'unauthorized', 'redirect': url_for('auth.login')}), 401

    config = load_or_create_bridge_config()
    routing_mode = config.get('routing_mode', 'no_connection')

    if routing_mode != 'vpn_tunnel':
        _LAST_VPN_SAMPLE = None
        return jsonify({
            'status': 'ok',
            'available': False,
            'routing_mode': routing_mode,
            'message': 'Connection statistics are available only in VPN Tunnel mode.'
        }), 200

    tunnel_ip = config.get('vpn', {}).get('tunnel_ip', '')
    try:
        daemon_resp = send_daemon_command('get_vpn_stats', {'tunnel_ip': tunnel_ip})
    except OSError as exc:
        _LAST_VPN_SAMPLE = None
        return jsonify({
            'status': 'error',
            'available': False,
            'message': f'System daemon unreachable: {exc}'
        }), 503

    if daemon_resp.get('status') != 'ok' or not daemon_resp.get('tunnel_up'):
        _LAST_VPN_SAMPLE = None
        return jsonify({
            'status': 'ok',
            'available': True,
            'tunnel_up': False,
            'download_mbps': 0.0,
            'upload_mbps': 0.0,
            'packet_loss': 100.0
        }), 200

    now_ts = float(daemon_resp.get('timestamp', 0.0))
    rx_bytes = int(daemon_resp.get('rx_bytes', 0))
    tx_bytes = int(daemon_resp.get('tx_bytes', 0))
    packet_loss = round(float(daemon_resp.get('packet_loss', 0.0)), 1)

    download_mbps = 0.0
    upload_mbps = 0.0

    if _LAST_VPN_SAMPLE is not None:
        dt = now_ts - _LAST_VPN_SAMPLE['timestamp']
        if dt > 0.05 and rx_bytes >= _LAST_VPN_SAMPLE['rx_bytes'] and tx_bytes >= _LAST_VPN_SAMPLE['tx_bytes']:
            delta_rx = rx_bytes - _LAST_VPN_SAMPLE['rx_bytes']
            delta_tx = tx_bytes - _LAST_VPN_SAMPLE['tx_bytes']
            download_mbps = round((delta_rx * 8.0) / (dt * 1_000_000.0), 2)
            upload_mbps = round((delta_tx * 8.0) / (dt * 1_000_000.0), 2)

    _LAST_VPN_SAMPLE = {
        'timestamp': now_ts,
        'rx_bytes': rx_bytes,
        'tx_bytes': tx_bytes
    }

    return jsonify({
        'status': 'ok',
        'available': True,
        'tunnel_up': True,
        'download_mbps': download_mbps,
        'upload_mbps': upload_mbps,
        'packet_loss': packet_loss
    }), 200


@dashboard_bp.route('/api/config', methods=['POST'])
def update_config():
    global _LAST_VPN_SAMPLE

    if not session.get('is_authenticated'):
        return jsonify({'status': 'unauthorized', 'redirect': url_for('auth.login')}), 401

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'status': 'error', 'message': 'Invalid JSON payload.'}), 400

    section = payload.get('section')
    field = payload.get('field')
    value = payload.get('value')

    config = load_or_create_bridge_config()
    available_interfaces = get_available_interfaces()

    # Validate and apply Bridge Core settings (routing mode and security modules)
    if section == 'bridge':
        if field == 'routing_mode':
            if not isinstance(value, str) or value.strip() not in ALLOWED_ROUTING_MODES:
                return jsonify({'status': 'error', 'message': 'Invalid routing mode selected.'}), 400
            config['routing_mode'] = value.strip()
            _LAST_VPN_SAMPLE = None

            ok, err_msg, status_code = apply_routing_via_daemon(config)
            if not ok:
                return jsonify({'status': 'error', 'message': err_msg}), status_code

        elif field in ('kill_switch', 'ad_blocking'):
            if not isinstance(value, bool):
                return jsonify({'status': 'error', 'message': 'Toggle value must be a boolean.'}), 400
            config['modules'][field] = value

            ok, err_msg, status_code = apply_routing_via_daemon(config)
            if not ok:
                return jsonify({'status': 'error', 'message': err_msg}), status_code

        elif field == 'blocked_domains':
            if not isinstance(value, str):
                return jsonify({'status': 'error', 'message': 'Blocked domains must be a comma-separated string.'}), 400

            raw_items = [item.strip().lower() for item in value.split(',') if item.strip()]
            validated_domains = []
            for domain in raw_items:
                if not DOMAIN_REGEX.match(domain):
                    return jsonify({
                        'status': 'error',
                        'message': f'Invalid domain format: {domain}'
                    }), 400
                if domain not in validated_domains:
                    validated_domains.append(domain)

            config['modules']['blocked_domains'] = validated_domains

            ok, err_msg, status_code = apply_routing_via_daemon(config)
            if not ok:
                return jsonify({'status': 'error', 'message': err_msg}), status_code

        else:
            return jsonify({'status': 'error', 'message': 'Unknown bridge configuration field.'}), 400

    # Validate and apply Input / Output interface settings
    elif section in ('input_if', 'output_if'):
        if not isinstance(value, str):
            return jsonify({'status': 'error', 'message': 'Field value must be a string.'}), 400

        value = value.strip()
        other_section = 'output_if' if section == 'input_if' else 'input_if'

        if field == 'interface':
            if value != '' and value not in available_interfaces:
                return jsonify({'status': 'error', 'message': 'Selected interface is unavailable.'}), 400
            if value != '' and config.get(other_section, {}).get('interface') == value:
                return jsonify({
                    'status': 'error',
                    'message': 'Interface is already assigned to the opposite bridge port.'
                }), 400
            config[section]['interface'] = value

            if config.get('routing_mode') != 'no_connection':
                if value == '':
                    config['routing_mode'] = 'no_connection'
                ok, err_msg, status_code = apply_routing_via_daemon(config)
                if not ok:
                    return jsonify({'status': 'error', 'message': err_msg}), status_code

        elif field == 'mac_override':
            assigned_iface = config.get(section, {}).get('interface', '')
            if not assigned_iface:
                return jsonify({
                    'status': 'error',
                    'message': 'Assign a network interface before modifying its MAC address.'
                }), 400

            if value != '' and not MAC_ADDRESS_REGEX.match(value):
                return jsonify({
                    'status': 'error',
                    'message': 'Invalid MAC address format. Expected XX:XX:XX:XX:XX:XX.'
                }), 400

            try:
                daemon_resp = send_daemon_command(
                    'set_mac',
                    {'interface': assigned_iface, 'mac': value.lower()}
                )
            except OSError as exc:
                return jsonify({
                    'status': 'error',
                    'message': f'System daemon unreachable: {exc}'
                }), 503

            if daemon_resp.get('status') != 'ok':
                return jsonify({
                    'status': 'error',
                    'message': daemon_resp.get('message', 'Daemon failed to apply MAC address.')
                }), 400

            config[section]['mac_override'] = value.lower()

        else:
            return jsonify({'status': 'error', 'message': 'Unknown interface field.'}), 400

    # Validate and apply VPN tunnel settings
    elif section == 'vpn':
        if not isinstance(value, str):
            return jsonify({'status': 'error', 'message': 'Field value must be a string.'}), 400

        value = value.strip()
        allowed_vpn_fields = {
            'server_pubkey',
            'server_ip',
            'server_port',
            'tunnel_ip',
            'private_key',
            'allowed_ips'
        }
        if field not in allowed_vpn_fields:
            return jsonify({'status': 'error', 'message': 'Unknown VPN configuration field.'}), 400

        if field == 'server_pubkey' and value != '' and not is_valid_wg_key(value):
            return jsonify({'status': 'error', 'message': 'Invalid WireGuard public key (expected 44-char Base64).'}), 400

        if field == 'server_ip' and value != '' and not is_valid_host_or_ip(value):
            return jsonify({'status': 'error', 'message': 'Invalid server IPv4/IPv6 address or hostname.'}), 400

        if field == 'server_port' and value != '':
            if not value.isdigit() or not (1 <= int(value) <= 65535):
                return jsonify({'status': 'error', 'message': 'Port must be between 1 and 65535.'}), 400

        if field == 'tunnel_ip' and value != '' and not is_valid_cidr_interface(value):
            return jsonify({'status': 'error', 'message': 'Invalid tunnel IPv4 CIDR (e.g. 10.0.0.254/30).'}), 400

        if field == 'allowed_ips' and value != '':
            if not is_valid_allowed_ips(value):
                return jsonify({'status': 'error', 'message': 'Invalid AllowedIPs CIDR list (e.g. 0.0.0.0/0).'}), 400
            value = ', '.join(item.strip() for item in value.split(',') if item.strip())

        if field == 'private_key':
            if value == '':
                config['vpn']['private_key'] = ''
                config['vpn']['client_pubkey'] = ''
            else:
                if not is_valid_wg_key(value):
                    return jsonify({'status': 'error', 'message': 'Invalid WireGuard private key (expected 44-char Base64).'}), 400
                try:
                    daemon_resp = send_daemon_command('derive_wg_pubkey', {'private_key': value})
                except OSError as exc:
                    return jsonify({'status': 'error', 'message': f'System daemon unreachable: {exc}'}), 503
                if daemon_resp.get('status') != 'ok':
                    return jsonify({'status': 'error', 'message': daemon_resp.get('message', 'Invalid private key.')}), 400
                config['vpn']['private_key'] = value
                config['vpn']['client_pubkey'] = daemon_resp['public_key']
        else:
            config['vpn'][field] = value

        if config.get('routing_mode') == 'vpn_tunnel':
            ok, err_msg, status_code = apply_routing_via_daemon(config)
            if not ok:
                return jsonify({'status': 'error', 'message': err_msg}), status_code

    else:
        return jsonify({'status': 'error', 'message': 'Unsupported configuration section.'}), 400

    write_json_atomic(get_bridge_config_path(), config)
    return jsonify({'status': 'ok', 'config': config}), 200


import base64
import copy
import ipaddress
import json
import os
import re
import socket
import tempfile
from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for

dashboard_bp = Blueprint('dashboard', __name__)

DAEMON_SOCKET_PATH = '/run/stlth/daemon.sock'

# Regex matching standard IEEE 802 MAC-48 colon-separated hexadecimal format
MAC_ADDRESS_REGEX = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')

# Regex validating standard RFC 1035 / RFC 1123 domain names
DOMAIN_REGEX = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
)

# Allowed packet routing modes on the bridge
ALLOWED_ROUTING_MODES = {'no_connection', 'passthrough', 'vpn_tunnel'}

# In-memory previous byte sample used to calculate instantaneous Mbps throughput
_LAST_VPN_SAMPLE = None

# Default bridge configuration structure created on first access
DEFAULT_BRIDGE_CONFIG = {
    'routing_mode': 'no_connection',
    'input_if': {
        'interface': '',
        'mac_override': ''
    },
    'output_if': {
        'interface': '',
        'mac_override': ''
    },
    'vpn': {
        'server_pubkey': '',
        'server_ip': '',
        'server_port': '',
        'tunnel_ip': '',
        'private_key': '',
        'client_pubkey': '',
        'allowed_ips': '0.0.0.0/0'
    },
    'modules': {
        'kill_switch': False,
        'ad_blocking': False,
        'blocked_domains': []
    }
}


def send_daemon_command(action: str, params: dict = None) -> dict:
    """Send a JSON command to the privileged system daemon via Unix Domain Socket."""
    payload = {'action': action, 'params': params or {}}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5.0)
        sock.connect(DAEMON_SOCKET_PATH)
        sock.sendall((json.dumps(payload) + '\n').encode('utf-8'))

        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            if b'\n' in chunk:
                break

    raw_response = b''.join(chunks).decode('utf-8').strip()
    return json.loads(raw_response)


def apply_routing_via_daemon(config: dict) -> tuple:
    """
    Instruct the privileged daemon to apply the current routing configuration.
    Returns (success: bool, error_message: str, http_status: int).
    """
    try:
        daemon_resp = send_daemon_command('apply_routing', {'config': config})
    except OSError as exc:
        return False, f'System daemon unreachable: {exc}', 503

    if daemon_resp.get('status') != 'ok':
        return False, daemon_resp.get('message', 'Daemon failed to apply routing configuration.'), 400

    return True, '', 200


def get_available_interfaces() -> list:
    """Fetch available network interfaces from the privileged daemon."""
    try:
        resp = send_daemon_command('get_interfaces')
        if resp.get('status') == 'ok':
            return [item['name'] for item in resp.get('interfaces', [])]
    except OSError as exc:
        current_app.logger.warning('Daemon socket unavailable (%s); falling back to dummy interfaces.', exc)
    return ['eth0', 'eth1', 'eth2', 'wlan0']


def get_bridge_config_path() -> str:
    """Return the absolute path to the bridge configuration JSON file inside instance/."""
    os.makedirs(current_app.instance_path, exist_ok=True)
    return os.path.join(current_app.instance_path, 'bridge_config.json')


def write_json_atomic(filepath: str, data: dict) -> None:
    """Atomically write JSON data to disk to prevent corruption on unexpected power loss."""
    directory = os.path.dirname(filepath)
    fd, temp_path = tempfile.mkstemp(dir=directory, prefix='.bridge_cfg_', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as tmp_file:
            json.dump(data, tmp_file, indent=4)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, filepath)
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def load_or_create_bridge_config() -> dict:
    """Load bridge_config.json or initialize it with defaults if it does not exist yet."""
    config_path = get_bridge_config_path()
    if not os.path.exists(config_path):
        default_data = copy.deepcopy(DEFAULT_BRIDGE_CONFIG)
        write_json_atomic(config_path, default_data)
        return default_data

    with open(config_path, 'r', encoding='utf-8') as cfg_file:
        loaded = json.load(cfg_file)

    updated = False
    for key, default_val in DEFAULT_BRIDGE_CONFIG.items():
        if key not in loaded:
            loaded[key] = copy.deepcopy(default_val)
            updated = True
        elif isinstance(default_val, dict) and isinstance(loaded[key], dict):
            for sub_key, sub_default in default_val.items():
                if sub_key not in loaded[key]:
                    loaded[key][sub_key] = copy.deepcopy(sub_default)
                    updated = True

    if updated:
        write_json_atomic(config_path, loaded)

    return loaded


def is_valid_wg_key(value: str) -> bool:
    """Validate a 44-character Base64-encoded 32-byte Curve25519 WireGuard key."""
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        decoded = base64.b64decode(value, validate=True)
        return len(decoded) == 32
    except Exception:
        return False


def is_valid_host_or_ip(value: str) -> bool:
    """Validate an IPv4/IPv6 address or RFC 1123 hostname."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(DOMAIN_REGEX.match(value))


def is_valid_cidr_interface(value: str) -> bool:
    """Validate an IPv4/IPv6 interface address with CIDR prefix (e.g. 10.0.0.254/30)."""
    if '/' not in value:
        return False
    try:
        iface = ipaddress.ip_interface(value)
        return 1 <= iface.network.prefixlen <= iface.max_prefixlen
    except ValueError:
        return False


def is_valid_allowed_ips(value: str) -> bool:
    """Validate a comma-separated list of IPv4/IPv6 CIDR networks."""
    parts = [item.strip() for item in value.split(',') if item.strip()]
    if not parts:
        return False
    try:
        for part in parts:
            ipaddress.ip_network(part, strict=False)
        return True
    except ValueError:
        return False


def parse_server_info_json(raw_text: str) -> dict:
    """
    Parse wg0_server_info.json produced by vpn_autoconfig.sh.
    Strips optional trailing commas for backward compatibility with older script output.
    """
    sanitized = re.sub(r',\s*([}\]])', r'\1', raw_text.strip())
    data = json.loads(sanitized)
    if not isinstance(data, dict):
        raise ValueError('JSON root must be an object.')

    server_pubkey = str(data.get('server_public_key', '')).strip()
    server_address = str(data.get('server_address', '')).strip()
    listen_port = str(data.get('listen_port', '')).strip()

    if not server_pubkey or not server_address or not listen_port:
        raise ValueError('Missing required keys: server_public_key, server_address, or listen_port.')

    if not is_valid_wg_key(server_pubkey):
        raise ValueError('Invalid WireGuard server_public_key in JSON file.')

    if not is_valid_host_or_ip(server_address):
        raise ValueError('Invalid server_address in JSON file.')

    if not listen_port.isdigit() or not (1 <= int(listen_port) <= 65535):
        raise ValueError('Invalid listen_port in JSON file (must be 1-65535).')

    return {
        'server_pubkey': server_pubkey,
        'server_ip': server_address,
        'server_port': listen_port
    }


@dashboard_bp.route('/')
def index():
    if not session.get('is_authenticated'):
        return redirect(url_for('auth.login'))

    bridge_config = load_or_create_bridge_config()
    available_interfaces = get_available_interfaces()

    return render_template(
        'dashboard.html',
        bridge_config=bridge_config,
        available_interfaces=available_interfaces
    )


@dashboard_bp.route('/api/stats', methods=['GET'])
def get_network_stats():
    """Return real-time Download (Mbps), Upload (Mbps), and Packet Loss (%) for VPN Tunnel mode."""
    global _LAST_VPN_SAMPLE

    if not session.get('is_authenticated'):
        return jsonify({'status': 'unauthorized', 'redirect': url_for('auth.login')}), 401

    config = load_or_create_bridge_config()
    routing_mode = config.get('routing_mode', 'no_connection')

    if routing_mode != 'vpn_tunnel':
        _LAST_VPN_SAMPLE = None
        return jsonify({
            'status': 'ok',
            'available': False,
            'routing_mode': routing_mode,
            'message': 'Connection statistics are available only in VPN Tunnel mode.'
        }), 200

    tunnel_ip = config.get('vpn', {}).get('tunnel_ip', '')
    try:
        daemon_resp = send_daemon_command('get_vpn_stats', {'tunnel_ip': tunnel_ip})
    except OSError as exc:
        _LAST_VPN_SAMPLE = None
        return jsonify({
            'status': 'error',
            'available': False,
            'message': f'System daemon unreachable: {exc}'
        }), 503

    if daemon_resp.get('status') != 'ok' or not daemon_resp.get('tunnel_up'):
        _LAST_VPN_SAMPLE = None
        return jsonify({
            'status': 'ok',
            'available': True,
            'tunnel_up': False,
            'download_mbps': 0.0,
            'upload_mbps': 0.0,
            'packet_loss': 100.0
        }), 200

    now_ts = float(daemon_resp.get('timestamp', 0.0))
    rx_bytes = int(daemon_resp.get('rx_bytes', 0))
    tx_bytes = int(daemon_resp.get('tx_bytes', 0))
    packet_loss = round(float(daemon_resp.get('packet_loss', 0.0)), 1)

    download_mbps = 0.0
    upload_mbps = 0.0

    if _LAST_VPN_SAMPLE is not None:
        dt = now_ts - _LAST_VPN_SAMPLE['timestamp']
        if dt > 0.05 and rx_bytes >= _LAST_VPN_SAMPLE['rx_bytes'] and tx_bytes >= _LAST_VPN_SAMPLE['tx_bytes']:
            delta_rx = rx_bytes - _LAST_VPN_SAMPLE['rx_bytes']
            delta_tx = tx_bytes - _LAST_VPN_SAMPLE['tx_bytes']
            download_mbps = round((delta_rx * 8.0) / (dt * 1_000_000.0), 2)
            upload_mbps = round((delta_tx * 8.0) / (dt * 1_000_000.0), 2)

    _LAST_VPN_SAMPLE = {
        'timestamp': now_ts,
        'rx_bytes': rx_bytes,
        'tx_bytes': tx_bytes
    }

    return jsonify({
        'status': 'ok',
        'available': True,
        'tunnel_up': True,
        'download_mbps': download_mbps,
        'upload_mbps': upload_mbps,
        'packet_loss': packet_loss
    }), 200


@dashboard_bp.route('/api/config', methods=['POST'])
def update_config():
    global _LAST_VPN_SAMPLE

    if not session.get('is_authenticated'):
        return jsonify({'status': 'unauthorized', 'redirect': url_for('auth.login')}), 401

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'status': 'error', 'message': 'Invalid JSON payload.'}), 400

    section = payload.get('section')
    field = payload.get('field')
    value = payload.get('value')

    config = load_or_create_bridge_config()
    available_interfaces = get_available_interfaces()

    # Validate and apply Bridge Core settings (routing mode and security modules)
    if section == 'bridge':
        if field == 'routing_mode':
            if not isinstance(value, str) or value.strip() not in ALLOWED_ROUTING_MODES:
                return jsonify({'status': 'error', 'message': 'Invalid routing mode selected.'}), 400
            config['routing_mode'] = value.strip()
            _LAST_VPN_SAMPLE = None

            ok, err_msg, status_code = apply_routing_via_daemon(config)
            if not ok:
                return jsonify({'status': 'error', 'message': err_msg}), status_code

        elif field in ('kill_switch', 'ad_blocking'):
            if not isinstance(value, bool):
                return jsonify({'status': 'error', 'message': 'Toggle value must be a boolean.'}), 400
            config['modules'][field] = value

            ok, err_msg, status_code = apply_routing_via_daemon(config)
            if not ok:
                return jsonify({'status': 'error', 'message': err_msg}), status_code

        elif field == 'blocked_domains':
            if not isinstance(value, str):
                return jsonify({'status': 'error', 'message': 'Blocked domains must be a comma-separated string.'}), 400

            raw_items = [item.strip().lower() for item in value.split(',') if item.strip()]
            validated_domains = []
            for domain in raw_items:
                if not DOMAIN_REGEX.match(domain):
                    return jsonify({
                        'status': 'error',
                        'message': f'Invalid domain format: {domain}'
                    }), 400
                if domain not in validated_domains:
                    validated_domains.append(domain)

            config['modules']['blocked_domains'] = validated_domains

            ok, err_msg, status_code = apply_routing_via_daemon(config)
            if not ok:
                return jsonify({'status': 'error', 'message': err_msg}), status_code

        else:
            return jsonify({'status': 'error', 'message': 'Unknown bridge configuration field.'}), 400

    # Validate and apply Input / Output interface settings
    elif section in ('input_if', 'output_if'):
        if not isinstance(value, str):
            return jsonify({'status': 'error', 'message': 'Field value must be a string.'}), 400

        value = value.strip()
        other_section = 'output_if' if section == 'input_if' else 'input_if'

        if field == 'interface':
            if value != '' and value not in available_interfaces:
                return jsonify({'status': 'error', 'message': 'Selected interface is unavailable.'}), 400
            if value != '' and config.get(other_section, {}).get('interface') == value:
                return jsonify({
                    'status': 'error',
                    'message': 'Interface is already assigned to the opposite bridge port.'
                }), 400
            config[section]['interface'] = value

            if config.get('routing_mode') != 'no_connection':
                if value == '':
                    config['routing_mode'] = 'no_connection'
                ok, err_msg, status_code = apply_routing_via_daemon(config)
                if not ok:
                    return jsonify({'status': 'error', 'message': err_msg}), status_code

        elif field == 'mac_override':
            assigned_iface = config.get(section, {}).get('interface', '')
            if not assigned_iface:
                return jsonify({
                    'status': 'error',
                    'message': 'Assign a network interface before modifying its MAC address.'
                }), 400

            if value != '' and not MAC_ADDRESS_REGEX.match(value):
                return jsonify({
                    'status': 'error',
                    'message': 'Invalid MAC address format. Expected XX:XX:XX:XX:XX:XX.'
                }), 400

            try:
                daemon_resp = send_daemon_command(
                    'set_mac',
                    {'interface': assigned_iface, 'mac': value.lower()}
                )
            except OSError as exc:
                return jsonify({
                    'status': 'error',
                    'message': f'System daemon unreachable: {exc}'
                }), 503

            if daemon_resp.get('status') != 'ok':
                return jsonify({
                    'status': 'error',
                    'message': daemon_resp.get('message', 'Daemon failed to apply MAC address.')
                }), 400

            config[section]['mac_override'] = value.lower()

        else:
            return jsonify({'status': 'error', 'message': 'Unknown interface field.'}), 400

    # Validate and apply VPN tunnel settings
    elif section == 'vpn':
        if not isinstance(value, str):
            return jsonify({'status': 'error', 'message': 'Field value must be a string.'}), 400

        value = value.strip()
        allowed_vpn_fields = {
            'server_pubkey',
            'server_ip',
            'server_port',
            'tunnel_ip',
            'private_key',
            'allowed_ips'
        }
        if field not in allowed_vpn_fields:
            return jsonify({'status': 'error', 'message': 'Unknown VPN configuration field.'}), 400

        if field == 'server_pubkey' and value != '' and not is_valid_wg_key(value):
            return jsonify({'status': 'error', 'message': 'Invalid WireGuard public key (expected 44-char Base64).'}), 400

        if field == 'server_ip' and value != '' and not is_valid_host_or_ip(value):
            return jsonify({'status': 'error', 'message': 'Invalid server IPv4/IPv6 address or hostname.'}), 400

        if field == 'server_port' and value != '':
            if not value.isdigit() or not (1 <= int(value) <= 65535):
                return jsonify({'status': 'error', 'message': 'Port must be between 1 and 65535.'}), 400

        if field == 'tunnel_ip' and value != '' and not is_valid_cidr_interface(value):
            return jsonify({'status': 'error', 'message': 'Invalid tunnel IPv4 CIDR (e.g. 10.0.0.254/30).'}), 400

        if field == 'allowed_ips' and value != '':
            if not is_valid_allowed_ips(value):
                return jsonify({'status': 'error', 'message': 'Invalid AllowedIPs CIDR list (e.g. 0.0.0.0/0).'}), 400
            value = ', '.join(item.strip() for item in value.split(',') if item.strip())

        if field == 'private_key':
            if value == '':
                config['vpn']['private_key'] = ''
                config['vpn']['client_pubkey'] = ''
            else:
                if not is_valid_wg_key(value):
                    return jsonify({'status': 'error', 'message': 'Invalid WireGuard private key (expected 44-char Base64).'}), 400
                try:
                    daemon_resp = send_daemon_command('derive_wg_pubkey', {'private_key': value})
                except OSError as exc:
                    return jsonify({'status': 'error', 'message': f'System daemon unreachable: {exc}'}), 503
                if daemon_resp.get('status') != 'ok':
                    return jsonify({'status': 'error', 'message': daemon_resp.get('message', 'Invalid private key.')}), 400
                config['vpn']['private_key'] = value
                config['vpn']['client_pubkey'] = daemon_resp['public_key']
        else:
            config['vpn'][field] = value

        if config.get('routing_mode') == 'vpn_tunnel':
            ok, err_msg, status_code = apply_routing_via_daemon(config)
            if not ok:
                return jsonify({'status': 'error', 'message': err_msg}), status_code

    else:
        return jsonify({'status': 'error', 'message': 'Unsupported configuration section.'}), 400

    write_json_atomic(get_bridge_config_path(), config)
    return jsonify({'status': 'ok', 'config': config}), 200


@dashboard_bp.route('/api/modules/update-adblock', methods=['POST'])
def update_adblock_list():
    """Download the latest community ad-blocking hosts list and reload dnsmasq sinkhole."""
    if not session.get('is_authenticated'):
        return jsonify({'status': 'unauthorized', 'redirect': url_for('auth.login')}), 401

    try:
        daemon_resp = send_daemon_command('update_adblock_list')
    except OSError as exc:
        return jsonify({'status': 'error', 'message': f'System daemon unreachable: {exc}'}), 503

    if daemon_resp.get('status') != 'ok':
        return jsonify({
            'status': 'error',
            'message': daemon_resp.get('message', 'Failed to update ad-blocking list.')
        }), 502

    config = load_or_create_bridge_config()
    if config.get('modules', {}).get('ad_blocking'):
        ok, err_msg, status_code = apply_routing_via_daemon(config)
        if not ok:
            return jsonify({'status': 'error', 'message': err_msg}), status_code

    rules_count = daemon_resp.get('rules_count', 0)
    return jsonify({
        'status': 'ok',
        'message': f'Ad-blocking list updated ({rules_count} domains loaded).'
    }), 200


@dashboard_bp.route('/api/vpn/import', methods=['POST'])
def import_vpn_server_info():
    """Import server_public_key, server_address, and listen_port from wg0_server_info.json."""
    if not session.get('is_authenticated'):
        return jsonify({'status': 'unauthorized', 'redirect': url_for('auth.login')}), 401

    raw_content = ''
    if 'file' in request.files:
        uploaded = request.files['file']
        if uploaded.filename == '':
            return jsonify({'status': 'error', 'message': 'No file selected.'}), 400
        raw_bytes = uploaded.read(16384)
        try:
            raw_content = raw_bytes.decode('utf-8')
        except UnicodeDecodeError:
            return jsonify({'status': 'error', 'message': 'Uploaded file must be UTF-8 encoded JSON.'}), 400
    else:
        body = request.get_json(silent=True)
        if isinstance(body, dict) and 'raw_json' in body and isinstance(body['raw_json'], str):
            raw_content = body['raw_json']
        elif isinstance(body, dict):
            raw_content = json.dumps(body)
        else:
            return jsonify({'status': 'error', 'message': 'Expected wg0_server_info.json file or JSON payload.'}), 400

    try:
        parsed_vpn = parse_server_info_json(raw_content)
    except (json.JSONDecodeError, ValueError) as exc:
        return jsonify({'status': 'error', 'message': f'Invalid wg0_server_info.json: {exc}'}), 400

    config = load_or_create_bridge_config()
    config['vpn'].update(parsed_vpn)

    if config.get('routing_mode') == 'vpn_tunnel':
        ok, err_msg, status_code = apply_routing_via_daemon(config)
        if not ok:
            return jsonify({'status': 'error', 'message': err_msg}), status_code

    write_json_atomic(get_bridge_config_path(), config)

    return jsonify({
        'status': 'ok',
        'message': 'Imported VPS WireGuard configuration from JSON.',
        'config': config
    }), 200


@dashboard_bp.route('/api/vpn/generate-keys', methods=['POST'])
def generate_vpn_keys():
    """Request a newly generated Curve25519 keypair from the privileged daemon."""
    if not session.get('is_authenticated'):
        return jsonify({'status': 'unauthorized', 'redirect': url_for('auth.login')}), 401

    try:
        daemon_resp = send_daemon_command('generate_wg_keys')
    except OSError as exc:
        return jsonify({'status': 'error', 'message': f'System daemon unreachable: {exc}'}), 503

    if daemon_resp.get('status') != 'ok':
        return jsonify({'status': 'error', 'message': daemon_resp.get('message', 'Key generation failed.')}), 500

    config = load_or_create_bridge_config()
    config['vpn']['private_key'] = daemon_resp['private_key']
    config['vpn']['client_pubkey'] = daemon_resp['public_key']

    if config.get('routing_mode') == 'vpn_tunnel':
        ok, err_msg, status_code = apply_routing_via_daemon(config)
        if not ok:
            return jsonify({'status': 'error', 'message': err_msg}), status_code

    write_json_atomic(get_bridge_config_path(), config)

    return jsonify({
        'status': 'ok',
        'message': 'Generated new WireGuard client keypair.',
        'config': config
    }), 200