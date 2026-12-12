#!/usr/bin/env bash
# Production launcher for the STLTH web interface using Gunicorn.
set -euo pipefail

cd "$(dirname "$0")"

GUNICORN_BIN="./venv/bin/gunicorn"

if [ ! -x "$GUNICORN_BIN" ]; then
    echo "[ERROR] Gunicorn executable not found at $GUNICORN_BIN. Initialize the virtual environment first." >&2
    exit 1
fi

# Replace shell process with Gunicorn (2 workers x 4 threads = 8 concurrent requests)
# Bound to 0.0.0.0:8085 so the UI is accessible from both Output IF and Input IF
exec "$GUNICORN_BIN" \
    --workers 2 \
    --threads 4 \
    --timeout 30 \
    --access-logfile - \
    --error-logfile - \
    --bind 0.0.0.0:8085 \
    "wsgi:app"