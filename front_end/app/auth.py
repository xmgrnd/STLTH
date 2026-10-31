import os 
import json
from flask import Blueprint, request, render_template, redirect, url_for, flash, session, current_app
from werkzeug.security import generate_password_hash

#Creaing new blueprint 
auth_bp = Blueprint('auth', __name__)

def get_config_path():
    """Returns path to the JSON config file from within the Flask app's instance folder."""
    return os.path.join(current_app.instance_path, 'auth.json')

def is_registered():
    """Checks if the user is already registered by looking for the JSON config file."""
    return os.path.exists(get_config_path())

@auth_bp.before_app_request
def require_registration_or_session():
    """Allows acces to registration page without session and redirects to registration page if user is not registered."""
    if request.endpoint in ('auth.register', 'static'):
        return None #Allow access to the registration page

    if not session.get('is_authenticated') or not is_registered():
        return redirect(url_for('auth.register'))

def is_password_complex_enough(password: str) -> bool:
    """
    Vlidates whether the password:
    - Is ta least 8 characters long
    - Contains at least one uppercase letter
    - Contains at least one special character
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
    """Handles user first app boot/registration. Saves hashed password to a JSON config file in the instance folder."""
    error = None

    if request.method == 'POST':
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if not password or not confirm_password:
            error = "Fill in both password fields."
        elif password != confirm_password:
            error = "Passwords are not identical."
        elif not is_password_complex_enough(password):
            error = "Password complexity does not meet the requirements."
        else:
            #Generated hashed password and save it to config file
            password_hash = generate_password_hash(password)
            with open(get_config_path(), 'w') as f:
                json.dump({'password_hash': password_hash}, f)

            #Crete an active session
            session.clear()
            session['is_authenticated'] = True
            return redirect(url_for('dashboard.index'))

            #Enforce 10-minute session lifetime
            session.permanent = True
            current_app.permanent_session_lifetime = 600 

    return render_template('register.html', error=error)

  