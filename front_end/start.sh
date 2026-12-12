#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -d "venv" ]; then
    echo "[ERROR] Virtual environment 'venv' not found. Run setup/initialize first." >&2
    exit 1
fi

source venv/bin/activate

exec gunicorn \
    --workers 2 \
    --threads 4 \
    --timeout 30 \
    --access-logfile - \
    --error-logfile - \
    --bind 0.0.0.0:8085 \
    "wsgi:app"