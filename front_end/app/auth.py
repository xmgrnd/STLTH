import os 
import json
from flask import Blueprint, request, render_template, redirect, url_for, flash, session, current_app
from werkzeug.security import generate_password_hash, check_password_hash

#Creaing new blueprint 
auth_bp = Blueprint('auth', __name__)

def get_config_path():
    """Returns path to the JSON config file from within the Flask app's instance folder."""
    return os.path.join(current_app.instance_path, 'auth.json')

def is_registered():
    """Checks if the user is already registered by looking for the JSON config file."""
    return os.path.exists(get_config_path())

def get_stored_password_hash():
    """Retrieves the stored hashed password from the JSON config file."""
    with open(get_config_path(), 'r') as f:
        data = json.load(f)
    return data.get('password_hash')

@auth_bp.before_app_request
def enforce_auth_state():
    """Hook controling access to the app based on authentication and registration state."""
    if request.endpoint == 'static':
        return  None # Allow access to static files without authentication

    registered = is_registered()
    authenticated = session.get('is_authenticated', False)

    #Not registered yet
    if not registered :
        if request.endpoint != 'auth.register':
            return redirect(url_for('auth.register'))
        return None  # Allow access to the registration page

    #Registered but not logged in
    if not authenticated:
        if request.endpoint != 'auth.login':
            return redirect(url_for('auth.login'))
        return None  # Allow access to the login page

    # Logged in 
    if request.endpoint in ['auth.register', 'auth.login']:
        return redirect(url_for('dashboard.index'))  # Redirect logged-in users away from auth pages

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

            #Enforce 10-minute session lifetime
            session.permanent = True
            current_app.permanent_session_lifetime = 600 

            return redirect(url_for('dashboard.index'))

    return render_template('register.html', error=error)

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Handles user login. Validates password against the stored hashed password in the JSON config file."""
    error = None

    if request.method == 'POST':
        password = request.form.get('password')
        stored_password = get_stored_password_hash()

        #Verification 
        if password and check_password_hash(stored_password, password):
            session.clear()
            session['is_authenticated'] = True
            session.permanent = True
            current_app.permanent_session_lifetime = 600  # 10 minutes
            return redirect(url_for('dashboard.index'))
        else:
            error = "Invalid password."

    return render_template('login.html', error=error)

@auth_bp.route('/logout', methods=['POST'])
def logout():
    """Clear session and redirect to login page."""
    session.clear()
    return redirect(url_for('auth.login'))


@auth_bp.route('/change-password', methods=['GET', 'POST'])
def change_password():
    """Handles password modification for an already registered bridge."""
    # Placeholder view for password update form
    return render_template('index.html')


@auth_bp.route('/factory-reset', methods=['POST'])
def factory_reset():
    """Reverts bridge settings to pre-first-boot state and clears session."""
    config_path = get_config_path()
    
    # Remove stored password hash file if it exists
    if os.path.exists(config_path):
        os.remove(config_path)

    # Clear active session and redirect to initial registration screen
    session.clear()
    return redirect(url_for('auth.register'))