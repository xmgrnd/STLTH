#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# Initialize virtual environment only if it does not exist yet
if [ ! -d "venv" ]; then
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
else
    source venv/bin/activate
fi

# Bind Gunicorn to all interfaces so the management UI is reachable from Output IF and Input IF
exec gunicorn --workers 2 --threads 4 --timeout 30 --bind 0.0.0.0:8085 "wsgi:app"