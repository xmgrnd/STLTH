# Activate the virtual environment
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run the application
gunicorn --reload --reload-extra-file app/templates/ --reload-extra-file app/static/ --bind 127.0.0.1:8082 wsgi:app