#!/usr/bin/env sh
set -eu
cd /app/backend
MODE="${1:-web}"
if [ "$MODE" = "web" ]; then
  alembic upgrade head
  exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-10000}" --proxy-headers --forwarded-allow-ips="*"
elif [ "$MODE" = "worker" ]; then
  exec celery -A app.celery_app.celery_app worker --loglevel="${CELERY_LOG_LEVEL:-INFO}" --concurrency="${CELERY_CONCURRENCY:-2}"
else
  exec "$@"
fi
