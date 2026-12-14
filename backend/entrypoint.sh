#!/usr/bin/env sh
set -eu
cd /app/backend
MODE="${1:-web}"

# Emit safe startup checkpoints. Never print connection strings or secret values.
echo "[AuthWeave] entrypoint reached; mode=$MODE; APP_ENV=${APP_ENV:-unset}; PORT=${PORT:-unset}"
if [ -n "${DATABASE_URL:-}" ]; then
  case "$DATABASE_URL" in
    postgres://*|postgresql://*|postgresql+psycopg://*)
      echo "[AuthWeave] DATABASE_URL is set and uses a PostgreSQL scheme."
      ;;
    *)
      echo "[AuthWeave] DATABASE_URL is set but does not use a recognized PostgreSQL scheme."
      ;;
  esac
else
  echo "[AuthWeave] DATABASE_URL is NOT set."
fi
[ -n "${SECRET_KEY:-}" ] && echo "[AuthWeave] SECRET_KEY is set." || echo "[AuthWeave] SECRET_KEY is NOT set."
[ -n "${EVIDENCE_SIGNING_SECRET:-}" ] && echo "[AuthWeave] EVIDENCE_SIGNING_SECRET is set." || echo "[AuthWeave] EVIDENCE_SIGNING_SECRET is NOT set."
[ -n "${BOOTSTRAP_ADMIN_EMAIL:-}" ] && echo "[AuthWeave] BOOTSTRAP_ADMIN_EMAIL is set." || echo "[AuthWeave] BOOTSTRAP_ADMIN_EMAIL is NOT set."
[ -n "${BOOTSTRAP_ADMIN_PASSWORD:-}" ] && echo "[AuthWeave] BOOTSTRAP_ADMIN_PASSWORD is set." || echo "[AuthWeave] BOOTSTRAP_ADMIN_PASSWORD is NOT set."

if [ "$MODE" = "web" ]; then
  echo "[AuthWeave] starting Alembic database migrations..."
  if alembic upgrade head; then
    echo "[AuthWeave] database migrations completed."
  else
    echo "[AuthWeave] ERROR: Alembic database migrations failed; web server will not start." >&2
    exit 1
  fi
  echo "[AuthWeave] starting Uvicorn on 0.0.0.0:${PORT:-10000}..."
  exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-10000}" --proxy-headers --forwarded-allow-ips="*"
elif [ "$MODE" = "worker" ]; then
  echo "[AuthWeave] starting Celery worker..."
  exec celery -A app.celery_app.celery_app worker --loglevel="${CELERY_LOG_LEVEL:-INFO}" --concurrency="${CELERY_CONCURRENCY:-2}"
else
  exec "$@"
fi
