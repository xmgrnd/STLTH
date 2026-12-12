"""
STLTH Bridge Authentication & Lifecycle Blueprint.

Handles initial first-boot password setup (/register), administrator login (/login),
session termination (/logout), password updates (/change-password), and full
factory reset (/factory-reset) coordinated with the privileged system daemon.
"""

import copy
import json
import os
import tempfile
from flask import Blueprint, current_app, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

auth_bp = Blueprint('auth', __name__)


# ==============================================================================
# 1. Credential Storage & Session Helpers
# ==============================================================================

def get_config_path() -> str:
    """Return the absolute path to auth.json inside Flask's instance directory."""
    os.makedirs(current_app.instance_path, exist_ok=True)
    return os.path.join(current_app.instance_path, 'auth.json')


def get_stored_password_hash():
    """Retrieve the stored Werkzeug password hash from auth.json, or None if absent/invalid."""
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
    """Return True if an administrator password hash has already been configured."""
    return bool(get_stored_password_hash())


def save_password_hash(password_hash: str) -> None:
    """Atomically write the password hash to auth.json with owner-only (0600) permissions."""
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


def _establish_authenticated_session() -> None:
    """Reset the session identifier and mark the current session as authenticated."""
    session.clear()
    session['is_authenticated'] = True
    session.permanent = True


def is_password_complex_enough(password: str) -> bool:
    """
    Verify password policy compliance:
    - Minimum length of 8 characters
    - At least one uppercase letter
    - At least one non-alphanumeric special character
    """
    return (
        len(password) >= 8
        and any(char.isupper() for char in password)
        and any(not char.isalnum() for char in password)
    )


# ==============================================================================
# 2. Global Access Control Hook
# ==============================================================================

@auth_bp.before_app_request
def enforce_auth_state():
    """Enforce first-boot setup and authentication across all non-static routes."""
    if request.endpoint == 'static' or request.endpoint is None:
        return None

    # Pre-registration state: force redirection to initial password creation
    if not is_registered():
        if request.endpoint != 'auth.register':
            return redirect(url_for('auth.register'))
        return None

    # Unauthenticated state: force redirection to login form
    if not session.get('is_authenticated', False):
        if request.endpoint != 'auth.login':
            return redirect(url_for('auth.login'))
        return None

    # Authenticated state: prevent returning to login or registration pages
    if request.endpoint in ('auth.register', 'auth.login'):
        return redirect(url_for('dashboard.index'))

    return None


# ==============================================================================
# 3. Authentication & Bridge Reset Routes
# ==============================================================================

@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    """Configure the initial administrator password on first boot."""
    error = None

    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not password or not confirm_password:
            error = 'Fill in both password fields.'
        elif password != confirm_password:
            error = 'Passwords are not identical.'
        elif not is_password_complex_enough(password):
            error = 'Password complexity does not meet the requirements.'
        else:
            save_password_hash(generate_password_hash(password))
            _establish_authenticated_session()
            return redirect(url_for('dashboard.index'))

    return render_template('register.html', error=error)


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Verify the administrator password and start an authenticated session."""
    error = None

    if request.method == 'POST':
        password = request.form.get('password', '')
        stored_hash = get_stored_password_hash()

        if password and stored_hash and check_password_hash(stored_hash, password):
            _establish_authenticated_session()
            return redirect(url_for('dashboard.index'))

        error = 'Invalid password.'

    return render_template('login.html', error=error)


@auth_bp.route('/logout', methods=['POST'])
def logout():
    """Clear the active user session and redirect to the login screen."""
    session.clear()
    return redirect(url_for('auth.login'))


@auth_bp.route('/change-password', methods=['GET', 'POST'])
def change_password():
    """Validate current credentials and update the stored administrator password hash."""
    error = None
    success = None

    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        stored_hash = get_stored_password_hash()

        if not current_password or not new_password or not confirm_password:
            error = 'All password fields are required.'
        elif not stored_hash or not check_password_hash(stored_hash, current_password):
            error = 'Current password is incorrect.'
        elif new_password != confirm_password:
            error = 'New passwords are not identical.'
        elif not is_password_complex_enough(new_password):
            error = 'New password complexity does not meet the requirements.'
        elif check_password_hash(stored_hash, new_password):
            error = 'New password must differ from the current password.'
        else:
            save_password_hash(generate_password_hash(new_password))
            _establish_authenticated_session()
            success = 'Password updated successfully.'

    return render_template('change_password.html', error=error, success=success)


@auth_bp.route('/factory-reset', methods=['POST'])
def factory_reset():
    """
    Revert kernel networking, WireGuard interfaces, bridge configuration, and
    administrator credentials back to their clean pre-first-boot defaults.
    """
    if not session.get('is_authenticated'):
        return redirect(url_for('auth.login'))

    from app.dashboard import DEFAULT_BRIDGE_CONFIG, send_daemon_command, write_json_atomic

    try:
        daemon_resp = send_daemon_command('factory_reset')
        if daemon_resp.get('status') != 'ok':
            current_app.logger.error('Daemon factory_reset failed: %s', daemon_resp.get('message'))
    except OSError as exc:
        current_app.logger.error('Daemon unreachable during factory reset: %s', exc)

    auth_path = get_config_path()
    bridge_cfg_path = os.path.join(current_app.instance_path, 'bridge_config.json')

    if os.path.exists(auth_path):
        os.remove(auth_path)

    write_json_atomic(bridge_cfg_path, copy.deepcopy(DEFAULT_BRIDGE_CONFIG))
    session.clear()
    return redirect(url_for('auth.register'))