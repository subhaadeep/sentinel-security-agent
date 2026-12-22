#!/usr/bin/env bash
# Lightweight startup script for an Altare.gg Free-Tier Linux sandbox instance.
set -euo pipefail

export SENTINEL_HOST="0.0.0.0"
export SENTINEL_PORT="${PORT:-8080}"

if [ -f ".env" ]; then
  set -a
  source .env
  set +a
fi

echo "[Sentinel] Verifying database connectivity..."
python3 -m sentinel db-check

echo "[Sentinel] Launching Command Center on ${SENTINEL_HOST}:${SENTINEL_PORT}..."
exec uvicorn sentinel.app.api:app --host "${SENTINEL_HOST}" --port "${SENTINEL_PORT}" --workers 1
