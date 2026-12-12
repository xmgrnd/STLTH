"""
STLTH Web Management Interface Application Factory.

Initializes the Flask instance, manages the persistent cryptographic session key,
enforces session security defaults, and registers the authentication and dashboard blueprints.
"""

from datetime import timedelta
import os
import secrets
from flask import Flask
from app.auth import auth_bp
from app.dashboard import dashboard_bp


def _load_or_create_secret_key(instance_path: str) -> str:
    """Load the persisted 64-char hex secret key from instance/secret.key or generate one."""
    key_path = os.path.join(instance_path, 'secret.key')
    if os.path.exists(key_path):
        try:
            with open(key_path, 'r', encoding='utf-8') as f:
                existing = f.read().strip()
            if len(existing) >= 32:
                return existing
        except OSError:
            pass

    generated_key = secrets.token_hex(32)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(generated_key)
    return generated_key


def create_app() -> Flask:
    """Create and configure the STLTH Flask WSGI application."""
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    app.config.update(
        SECRET_KEY=_load_or_create_secret_key(app.instance_path),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=10),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
    )

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    return app