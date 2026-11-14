#initialize venv
python3 -m venv venv
# Activate the virtual environment
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run the application
python3 ./dev_server.py