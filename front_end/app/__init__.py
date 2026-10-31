import os
from flask import Flask
from app.dashboard import dashboard_bp
from app.auth import auth_bp

def create_app():
    app = Flask(__name__, instance_relative_config=True)
    app.config['SECRET_KEY'] = 'dev-dummy-secret-key'
    os.makedirs(app.instance_path, exist_ok=True)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    return app