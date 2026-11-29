#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -d "venv" ]; then
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
else
    source venv/bin/activate
fi

exec gunicorn --workers 2 --threads 4 --timeout 30 --bind 127.0.0.1:8085 "app:create_app()"