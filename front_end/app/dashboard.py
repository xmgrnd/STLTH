from flask import Blueprint, render_template

dashboard_bp = Blueprint('dashboard', __name__) 

@dashboard_bp.route('/')
def index():
    return render_template('index.html')

@dashboard_bp.route('/register')
def register():
    return render_template('register.html')