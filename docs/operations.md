# Operations runbook

## Startup

- Web container applies `alembic upgrade head` then starts Uvicorn.
- Worker container starts Celery and waits for the configured Redis broker.
- `GET /healthz` is a public liveness check.
- `GET /api/v1/system/health` requires a bearer token and performs a DB check.

## Evidence verification and report exports

- Use the Evidence & Audit page to download an uploaded artifact or recompute its SHA-256 digest against the retained database bytes.
- Exported investigation reports include an HMAC-SHA256 manifest. Verify it locally with `EVIDENCE_SIGNING_SECRET` and `python scripts/verify_report.py <report.json>`.
- Preserve the signing secret used for existing exports. Rotating the secret means old reports need the old secret for verification.

## Backups

Use managed PostgreSQL backups or regular encrypted logical exports. Evidence files are stored as PostgreSQL binary data, so include them in the backup plan. Test restoration rather than assuming a successful backup job is sufficient.

## Secret rotation

- Rotate `SECRET_KEY` with a planned reauthentication window; existing access tokens will become invalid.
- Rotate `EVIDENCE_SIGNING_SECRET` only after preserving the verification secret for reports already exported. Old reports cannot be checked with a new HMAC key.
- Never store `.env` files or production secrets in source control, screenshots or issue trackers.

## Queue mode

When `CELERY_BROKER_URL` is set, the upload API queues detection processing. Run at least one worker with `celery -A app.celery_app.celery_app worker`. The detection service fingerprints findings so repeat runs are idempotent. Monitor worker failures and broker availability; the queue is not a permanent evidence store.

## Incident response

If application credentials or signing secrets are exposed, disable affected accounts, rotate secrets, preserve database backups and audit records, review recent user and investigation audit entries, and redeploy from a reviewed commit. Do not rely solely on the in-app audit chain if a privileged database compromise is suspected.


## Logs and tracing

- Application log records are emitted as JSON with UTC timestamp, severity, logger name, message and exception data where available. Send stdout/stderr to the hosting platform's log collector.
- OpenTelemetry FastAPI tracing is opt-in. Set `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` to an OTLP/HTTP collector URL, and optionally set `OTEL_SERVICE_NAME`. Do not enable tracing without reviewing the destination, retention policy and any sensitive attributes captured by instrumentation.
- No vendor-specific collector credentials or endpoint are bundled in the repository. Use the hosting platform's secret/environment-variable manager.
