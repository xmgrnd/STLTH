import copy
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

    if updated:
        write_json_atomic(config_path, loaded)

    return loaded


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


@dashboard_bp.route('/api/config', methods=['POST'])
def update_config():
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

        elif field in ('kill_switch', 'ad_blocking'):
            if not isinstance(value, bool):
                return jsonify({'status': 'error', 'message': 'Toggle value must be a boolean.'}), 400
            config['modules'][field] = value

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

            # Instruct the root daemon to apply or restore the MAC address at the OS level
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
        if field == 'server_port' and value != '':
            if not value.isdigit() or not (1 <= int(value) <= 65535):
                return jsonify({'status': 'error', 'message': 'Port must be between 1 and 65535.'}), 400
        config['vpn'][field] = value

    else:
        return jsonify({'status': 'error', 'message': 'Unsupported configuration section.'}), 400

    write_json_atomic(get_bridge_config_path(), config)
    return jsonify({'status': 'ok', 'config': config}), 200