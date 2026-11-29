from datetime import timedelta
import copy
import json
import os
import tempfile
from flask import Blueprint, current_app, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

# Create authentication blueprint
auth_bp = Blueprint('auth', __name__)


def get_config_path() -> str:
    """Return the absolute path to the JSON credentials file inside Flask's instance folder."""
    os.makedirs(current_app.instance_path, exist_ok=True)
    return os.path.join(current_app.instance_path, 'auth.json')


def get_stored_password_hash():
    """Retrieve the stored password hash from auth.json, or return None if missing/corrupted."""
    config_path = get_config_path()
    if not os.path.exists(config_path):
        return None
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data.get('password_hash')
    except (OSError, json.JSONDecodeError, AttributeError):
        return None


def is_registered() -> bool:
    """Check whether the bridge administrator password hash has already been configured."""
    return bool(get_stored_password_hash())


def save_password_hash(password_hash: str) -> None:
    """Atomically persist the hashed password to auth.json with restricted file permissions."""
    config_path = get_config_path()
    directory = os.path.dirname(config_path)
    fd, temp_path = tempfile.mkstemp(dir=directory, prefix='.auth_cfg_', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as tmp_file:
            json.dump({'password_hash': password_hash}, tmp_file, indent=4)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, config_path)
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


@auth_bp.before_app_request
def enforce_auth_state():
    """Global request hook enforcing registration and active session state across all routes."""
    if request.endpoint == 'static' or request.endpoint is None:
        return None

    registered = is_registered()
    authenticated = session.get('is_authenticated', False)

    # First-boot state: force redirection to initial password setup
    if not registered:
        if request.endpoint != 'auth.register':
            return redirect(url_for('auth.register'))
        return None

    # Registered state without an active session: force redirection to login view
    if not authenticated:
        if request.endpoint != 'auth.login':
            return redirect(url_for('auth.login'))
        return None

    # Authenticated state: prevent accessing registration or login forms again
    if request.endpoint in ('auth.register', 'auth.login'):
        return redirect(url_for('dashboard.index'))

    return None


def is_password_complex_enough(password: str) -> bool:
    """
    Validate whether the password satisfies complexity requirements:
    - At least 8 characters long
    - Contains at least one uppercase letter
    - Contains at least one special (non-alphanumeric) character
    """
    if len(password) < 8:
        return False
    if not any(char.isupper() for char in password):
        return False
    if not any(not char.isalnum() for char in password):
        return False
    return True


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    """Handle first-boot bridge setup by validating and storing the administrator password hash."""
    error = None

    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not password or not confirm_password:
            error = "Fill in both password fields."
        elif password != confirm_password:
            error = "Passwords are not identical."
        elif not is_password_complex_enough(password):
            error = "Password complexity does not meet the requirements."
        else:
            save_password_hash(generate_password_hash(password))

            # Initialize an authenticated session with a 10-minute inactivity timeout
            session.clear()
            session['is_authenticated'] = True
            session.permanent = True
            current_app.permanent_session_lifetime = timedelta(minutes=10)

            return redirect(url_for('dashboard.index'))

    return render_template('register.html', error=error)


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Authenticate user against the stored password hash and establish a 10-minute session."""
    error = None

    if request.method == 'POST':
        password = request.form.get('password', '')
        stored_hash = get_stored_password_hash()

        if password and stored_hash and check_password_hash(stored_hash, password):
            session.clear()
            session['is_authenticated'] = True
            session.permanent = True
            current_app.permanent_session_lifetime = timedelta(minutes=10)
            return redirect(url_for('dashboard.index'))

        error = "Invalid password."

    return render_template('login.html', error=error)


@auth_bp.route('/logout', methods=['POST'])
def logout():
    """Terminate active session immediately and redirect to the login page."""
    session.clear()
    return redirect(url_for('auth.login'))


@auth_bp.route('/change-password', methods=['GET', 'POST'])
def change_password():
    """Handle password modification for an already configured bridge."""
    error = None
    success = None

    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        stored_hash = get_stored_password_hash()

        if not current_password or not new_password or not confirm_password:
            error = "All password fields are required."
        elif not stored_hash or not check_password_hash(stored_hash, current_password):
            error = "Current password is incorrect."
        elif new_password != confirm_password:
            error = "New passwords are not identical."
        elif not is_password_complex_enough(new_password):
            error = "New password complexity does not meet the requirements."
        elif check_password_hash(stored_hash, new_password):
            error = "New password must differ from the current password."
        else:
            save_password_hash(generate_password_hash(new_password))

            # Refresh session identifier after credential change while preserving login state
            session.clear()
            session['is_authenticated'] = True
            session.permanent = True
            current_app.permanent_session_lifetime = timedelta(minutes=10)

            success = "Password updated successfully."

    return render_template('change_password.html', error=error, success=success)


@auth_bp.route('/factory-reset', methods=['POST'])
def factory_reset():
    """Revert bridge settings, network rules, WireGuard state, and credentials to factory defaults."""
    if not session.get('is_authenticated'):
        return redirect(url_for('auth.login'))

    from app.dashboard import DEFAULT_BRIDGE_CONFIG, send_daemon_command, write_json_atomic

    try:
        daemon_resp = send_daemon_command('factory_reset')
        if daemon_resp.get('status') != 'ok':
            current_app.logger.error('Daemon factory_reset returned error: %s', daemon_resp.get('message'))
    except OSError as exc:
        current_app.logger.error('Daemon unreachable during factory reset: %s', exc)

    auth_path = get_config_path()
    bridge_cfg_path = os.path.join(current_app.instance_path, 'bridge_config.json')

    if os.path.exists(auth_path):
        os.remove(auth_path)

    # Overwrite configuration file with clean default structure
    write_json_atomic(bridge_cfg_path, copy.deepcopy(DEFAULT_BRIDGE_CONFIG))

    session.clear()
    return redirect(url_for('auth.register'))