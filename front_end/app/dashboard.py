from flask import Blueprint

dashboard_bp = Blueprint('dashboard', __name__) 

@dashboard_bp.route('/')
def index():
    return "<h1>Welcome to the Dashboard</h1>"