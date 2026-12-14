# AuthWeave

**Identity Threat Intelligence & Attack-Chain Reconstruction**  
*Connect the evidence. Uncover the attack.*

AuthWeave is a defensive security investigation platform. It ingests Windows Security Event data and structured JSON/CSV records, normalizes them into a common event model, correlates identity activity, constructs an interactive relationship graph, and presents explainable findings with references to the underlying evidence.

> **Scope statement:** AuthWeave is an investigation and detection-engineering portfolio product. It is not an endpoint agent, a full SIEM, an automated response system, a managed SOC service, or a certified forensic evidence vault. Detections are investigation leads; they do not prove compromise.

## Product capabilities

### Stage 01 — Security engine

- **Evidence ingestion:** JSON, JSONL, CSV and Windows `.evtx` files. Original uploaded bytes are retained in PostgreSQL and hashed with SHA-256.
- **Normalization:** common event schema for timestamp, event code, category, outcome, actor, target identity, source IP, hostname, logon/session ID, group and original payload.
- **Deduplication:** stable event fingerprints and a unique database constraint prevent repeat ingestion of the same normalized record.
- **Detection engineering:** deterministic rules with explicit matched conditions, severity, false-positive notes and MITRE ATT&CK technique references.
- **Relationship reconstruction:** NetworkX graph nodes for identities, source IPs, devices, logon sessions and groups; graph edges retain event IDs as evidence references.
- **Integrity:** SHA-256 source-artifact digests, report HMAC manifests and a hash-linked application audit log.

### Stage 02 — Investigation application

- React + TypeScript analyst workspace.
- Dashboard with ingestion and detection metrics.
- Interactive Cytoscape.js identity graph.
- Searchable normalized event explorer and evidence import.
- Detection triage with analyst status transitions.
- Investigation cases with linked detections, event timeline and analyst notes.
- JSON investigation report export with an HMAC-SHA256 integrity manifest and a local verifier script.
- Evidence download and on-demand verification of retained bytes against their recorded SHA-256 digest.
- JWT authentication and role-based access (`admin`, `analyst`, `viewer`).

### Stage 03 — Delivery and operations

- Multi-stage Docker build; non-root runtime user.
- Docker Compose with PostgreSQL, Redis, API/web process and Celery worker.
- Optional asynchronous detection execution using Celery + Redis. If no broker is configured, detection runs synchronously so a single-service deployment still works.
- Alembic schema baseline and migration entrypoint.
- Pytest coverage for core normalization, hashing and detection behaviour.
- Secure response headers, upload limits, validation, JSON-structured application logs and a health endpoint.
- Optional OpenTelemetry FastAPI tracing through an OTLP/HTTP collector; tracing stays disabled unless an exporter endpoint is configured.
- Render Blueprint for a Docker web service and persistent PostgreSQL database.

## Detection rules included

| Rule | Finding | Logic | ATT&CK |
|---|---|---|---|
| AUTH-001 | Password-spraying pattern | Failed authentication from one source across at least five distinct identities within the configured 10-minute window | T1110.003 |
| AUTH-002 | Repeated failures followed by successful access | Three or more failures for the same identity and source followed by a success within 15 minutes | T1110.001, T1078 |
| ID-001 | Security-group membership changed | Windows group membership change events 4728, 4732 or 4756 | T1098 |
| ID-002 | New account received group membership | Event 4720 followed by a group membership event for the new identity within one hour | T1136.001, T1098 |
| ID-003 | Explicit credentials used | Windows event 4648 is surfaced as a low-severity investigation pivot | T1078 |

Thresholds are configurable through environment variables. Detection logic is intentionally deterministic and explainable. Shared NAT, legitimate IT administration, onboarding automation, service accounts and noisy test systems can produce false positives. Analysts must validate context before drawing conclusions.

## Quick start — Windows, macOS or Linux

### Prerequisites

- Docker Desktop (or Docker Engine) with Docker Compose v2.
- Git.
- A modern browser.

### 1. Extract and enter the repository

```bash
git init
git add .
git commit -m "Initial AuthWeave release"
```

### 2. Configure local credentials

The Compose file has development-only defaults to make the first local run straightforward. Change these before any shared deployment. For local overrides:

```bash
cp .env.example .env
```

Set unique random values for `POSTGRES_PASSWORD`, `SECRET_KEY`, `EVIDENCE_SIGNING_SECRET`, and `BOOTSTRAP_ADMIN_PASSWORD`. Use URL-safe characters for the local Compose database password because it is embedded in a connection URL. Keep `.env` out of Git; it is ignored. The checked-in `.env.example` values are development placeholders only.

The development-only default administrator credentials (when you do not create `.env`) are:

```text
Email:    admin@authweave.local
Password: ChangeThisLocalPassword!2026
```

Do not reuse these values outside a local machine.

### 3. Start all services

```bash
docker compose up --build -d
```

Open **http://localhost:8000**. The first startup applies the Alembic schema migration and bootstraps the administrator from the configured environment variables. The frontend and API are served from the same origin.

### 4. Load the synthetic investigation scenario

Sign in and choose **Load demo scenario** on the Overview page. The dataset contains synthetic events and reserved documentation IP addresses (`198.51.100.0/24`, `203.0.113.0/24`). It demonstrates failed authentication patterns, a successful logon, privileged activity, account creation and group membership changes.

Then inspect:

1. **Detections** — read the rule explanation and false-positive caveat.
2. **Identity graph** — select nodes and edges to inspect relationship metadata.
3. **Event explorer** — inspect normalized records and the original payload.
4. **Investigations** — create a case from a finding, add an analyst note and export a report.
5. **Evidence & audit** — view retained file hashes and verify the application audit hash chain.

### 5. Stop services

```bash
docker compose down
```

To delete the local PostgreSQL and Redis volumes as well (destructive):

```bash
docker compose down -v
```

## Local development without Docker

Use Python 3.13 and Node.js 22 or newer.

### Backend

```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
$env:APP_ENV="development"  # PowerShell; use export APP_ENV=development on macOS/Linux
$env:BOOTSTRAP_ADMIN_EMAIL="admin@authweave.local"
$env:BOOTSTRAP_ADMIN_PASSWORD="ChangeThisLocalPassword!2026"
uvicorn app.main:app --reload --port 8000
```

For a local SQLite-only backend, omit `DATABASE_URL`. To run Celery locally, also start Redis and set `CELERY_BROKER_URL=redis://localhost:6379/0`, then run:

```bash
celery -A app.celery_app.celery_app worker --loglevel=INFO
```

### Frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173**. Vite proxies `/api` and `/healthz` to the backend at port 8000.

## Import formats

### AuthWeave JSON

```json
[
  {
    "event_id": "4625",
    "timestamp": "2026-12-14T08:10:00Z",
    "actor_user": "analyst01",
    "target_user": "analyst01",
    "source_ip": "198.51.100.25",
    "hostname": "WS-01",
    "logon_id": "0x0",
    "outcome": "failure"
  }
]
```

### Windows Event JSON

The normalizer accepts typical Windows event export fields including `EventID`, `TimeCreated`, `Computer`, and an `EventData` object containing fields such as `TargetUserName`, `SubjectUserName`, `IpAddress`, `TargetLogonId`, `MemberName`, and `TargetSid`.

### CSV

Use `sample-data/windows-security-template.csv` as a field template. The parser also accepts common aliases such as `event_id`, `timestamp`, `TargetUserName`, `IpAddress`, and `Computer`.

### EVTX

Upload a Windows `.evtx` file. The app uses `python-evtx` to read records and extracts the event system header and named event-data fields. Export or copy real logs only in an environment where you are authorized to handle them. Do not upload personal or employer logs to the public portfolio demo.

## API overview

Interactive OpenAPI docs: `/api/docs` (after deployment).

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/auth/login` | Obtain a short-lived access token |
| GET | `/api/v1/auth/me` | Current account |
| POST | `/api/v1/users` | Create user (admin only) |
| GET | `/api/v1/dashboard` | Workspace metrics |
| POST | `/api/v1/demo/load` | Load synthetic sample scenario |
| POST | `/api/v1/ingestion/upload` | Import JSON/JSONL/CSV/EVTX evidence |
| GET | `/api/v1/ingestion/batches` | Ingestion history |
| GET | `/api/v1/events` | Search normalized events |
| GET | `/api/v1/events/{id}` | Event detail and raw payload |
| GET | `/api/v1/graph` | Identity graph elements and statistics |
| GET | `/api/v1/detections` | Detection queue |
| PATCH | `/api/v1/detections/{id}` | Update detection status |
| GET/POST | `/api/v1/investigations` | List or create cases |
| GET/PATCH | `/api/v1/investigations/{id}` | Case detail or update/annotate |
| GET | `/api/v1/investigations/{id}/report` | Export HMAC-manifest JSON report |
| GET | `/api/v1/evidence` | Evidence artifact register |
| GET | `/api/v1/evidence/{id}/verify` | Recompute the SHA-256 digest of retained bytes |
| GET | `/api/v1/evidence/{id}/download` | Download retained source bytes (analyst/admin) |
| GET | `/api/v1/audit/verify` | Verify application audit hash chain |
| GET | `/healthz` | Container health check (no authentication) |

All `/api/v1` endpoints other than login require a bearer access token. `viewer` accounts are read-only; `analyst` and `admin` can ingest evidence and manage cases; only `admin` can create accounts.

## Environment variables

| Variable | Required in production | Description |
|---|---:|---|
| `APP_ENV` | Yes | Set to `production` |
| `DATABASE_URL` | Yes | PostgreSQL connection string |
| `SECRET_KEY` | Yes | JWT signing secret; use a unique random value |
| `EVIDENCE_SIGNING_SECRET` | Yes | HMAC report-manifest secret; use a different unique random value |
| `BOOTSTRAP_ADMIN_EMAIL` | Initial setup | Email for the first administrator |
| `BOOTSTRAP_ADMIN_PASSWORD` | Initial setup | Initial administrator password (12+ chars) |
| `CELERY_BROKER_URL` | No | Redis URL; when absent, detections run synchronously |
| `MAX_UPLOAD_BYTES` | No | Upload cap; defaults to 10 MiB |
| `ACCESS_TOKEN_MINUTES` | No | JWT lifetime; defaults to 30 minutes |
| `PASSWORD_SPRAY_THRESHOLD` | No | Distinct identities threshold; defaults to 5 |
| `PASSWORD_SPRAY_WINDOW_MINUTES` | No | Password-spray time window; defaults to 10 minutes |
| `LOG_LEVEL` | No | Python log level; application output is JSON structured |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | No | Optional OTLP/HTTP collector base URL; enables request tracing when configured |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | No | Optional trace-specific OTLP/HTTP endpoint |
| `OTEL_SERVICE_NAME` | No | OpenTelemetry service name; defaults to `authweave` |

## Publish to GitHub

Create an empty GitHub repository named `authweave-identity-investigation` (do not initialize it with a README or license), then run these commands from the extracted `AuthWeave` folder:

```bash
git init
git add .
git commit -m "Initial AuthWeave release"
git branch -M main
git remote add origin https://github.com/<YOUR_GITHUB_USERNAME>/authweave-identity-investigation.git
git push -u origin main
```

Replace `<YOUR_GITHUB_USERNAME>` with your GitHub username. The `.env` file is ignored by Git; never force-add it.

## Deployment to Render

1. Push this repository to your own GitHub account.
2. In Render, create a **New + → Blueprint** and connect the repository.
3. Render reads `render.yaml`. It provisions a free web service and a small persistent PostgreSQL instance (`0.1c-256mb`).
4. Enter `BOOTSTRAP_ADMIN_EMAIL` and a unique `BOOTSTRAP_ADMIN_PASSWORD` when prompted. The Blueprint generates `SECRET_KEY` and `EVIDENCE_SIGNING_SECRET` values.
5. Deploy. The container entrypoint runs `alembic upgrade head`, then starts Uvicorn. The frontend is already built into the image.
6. Open the generated `onrender.com` URL and sign in with the bootstrap administrator credentials.

**Cost and free-tier caveat:** The Blueprint uses a free web service, but the PostgreSQL plan is a paid small plan to avoid the Render free database's 30-day expiry. Render currently documents the free Postgres database as expiring after 30 days. The small paid database plan is listed as `0.1c-256mb`; verify current pricing in the Render Dashboard before provisioning. A free web instance may spin down when idle. See [Render free-instance limitations](https://render.com/docs/free) and [Render compute plans](https://render.com/docs/compute-plans).

For a fully free temporary preview, change the database plan to `free`, understanding that the database expires after 30 days and is not suitable for persistent project data.

### Enabling cloud background workers

The default Render Blueprint intentionally uses synchronous detection processing so deployment does not require additional paid infrastructure. For a larger workload, provision Render Key Value/Redis and a background worker, set `CELERY_BROKER_URL` on both web and worker services, and use the included `worker` container command. Docker Compose already runs this architecture locally. See `docs/operations.md` before enabling it in a multi-instance deployment.

## Tests

```bash
cd backend
python -m pytest
```

The test suite covers password hashing, Windows event normalization, group membership field mapping, JSONL/CSV parsing, detection rule evaluation, idempotent demo loading and detection persistence, audit-chain tamper detection, authenticated API workflows, role restrictions, evidence download/hash verification, and report HMAC validation.

A reproducible in-memory microbenchmark is included:

```bash
python scripts/benchmark_detection.py --events 10000
```

It measures normalization plus in-memory rule evaluation only. It excludes file parsing, PostgreSQL writes, graph building, HTTP and deployment/network latency. Record the machine, Python version, event count and test conditions before using any measured result in a resume. Do not copy example numbers from another machine.

Run the frontend build with:

```bash
cd frontend
npm install
npm run build
```

The GitHub Actions workflow runs backend compile/tests, frontend build and a Docker image build on pushes and pull requests. Optional tracing exports FastAPI spans to an OTLP/HTTP collector when one of the endpoint variables above is configured; no telemetry vendor or endpoint is hard-coded.

## Security and operational boundaries

- Local Compose credentials and secrets are for development only. Configure unique deployment secrets.
- Access tokens are short-lived bearer JWTs. There is no refresh-token flow in this version; sign in again after expiry.
- The browser holds the access token in application memory, not localStorage.
- Uploaded evidence is stored as database binary data. Use PostgreSQL storage monitoring and backups; do not treat this as unlimited archival storage.
- The application audit log is hash-linked. PostgreSQL appends are serialized with a transaction-level advisory lock, but a privileged database operator could rewrite the entire chain. External immutable log retention would be required for stronger assurance.
- Report manifests use HMAC-SHA256. Run `python scripts/verify_report.py exported-report.json` with `EVIDENCE_SIGNING_SECRET` set, or pass `--secret`. The verifier needs the shared secret; this is not a public-key signature and does not provide non-repudiation.
- No automated blocking, account disabling, host isolation or remote command execution is implemented.
- The graph connects only fields available in imported event records. It does not infer missing identity links.
- Production use requires an organization-specific threat model, rate limiting at the edge, TLS, secrets governance, database backups, alert tuning, access reviews and security testing.

## Technology references

- [FastAPI release notes](https://fastapi.tiangolo.com/release-notes/)
- [SQLAlchemy 2.1 documentation](https://docs.sqlalchemy.org/en/21/)
- [React version history](https://react.dev/versions)
- [Vite supported versions](https://vite.dev/releases)
- [Cytoscape.js](https://js.cytoscape.org/)
- [Render Blueprint specification](https://render.com/docs/blueprint-spec)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Windows Security Auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/)

## License

MIT. Review third-party dependency licenses before redistributing a packaged deployment.
