from flask import Blueprint, render_template

dashboard_bp = Blueprint('dashboard', __name__) 

@dashboard_bp.route('/')
def index():
    context = {
        'title': 'Dashboard',
        'heading': 'Welcome to the Dashboard',
        'message': 'This is the dashboard page.'
    }
    return render_template('index.html', **context)