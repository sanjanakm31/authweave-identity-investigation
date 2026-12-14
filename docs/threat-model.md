# AuthWeave threat model

## Assets

- Uploaded source evidence and raw event payloads.
- User credentials and bearer access tokens.
- Investigation notes, detection status and reports.
- Database connection strings and signing secrets.
- Application audit trail.

## Trust boundaries

1. Browser to application API.
2. Uploaded file to parser/normalizer.
3. API service to PostgreSQL.
4. API service to optional Redis/Celery broker.
5. Deployment environment to application secrets.

## Principal threats and controls

| Threat | Controls in this release | Remaining work for higher assurance |
|---|---|---|
| Unauthorized API access | JWT authentication, role checks, short token lifetime | SSO, refresh-token rotation, MFA and external identity provider |
| Password disclosure | Scrypt password hashing; no plaintext storage | Credential stuffing controls and organization password policy |
| Malformed or oversized file | Extension allowlist, 10 MiB default cap, parser validation | Malware scanning, content disarm/reconstruction, sandboxed EVTX parsing |
| Duplicate event injection | Event fingerprint and unique DB constraint | Source-level sequence tracking and stronger idempotency under concurrent uploads |
| Database query injection | SQLAlchemy bound expressions | External DAST and code review |
| Evidence alteration | SHA-256 artifact digest, HMAC report manifest | External immutable/WORM storage, signed export keys in KMS/HSM |
| Audit-log modification | Hash-linked audit entries and verification endpoint | External append-only log sink; protect against privileged full-chain rewrite |
| Queue loss or delay | Idempotent detection processing; synchronous fallback | Durable Redis plan, retry monitoring and dead-letter handling |
| Cross-site scripting | React escaping, restrictive CSP, no raw HTML rendering | CSP nonce strategy and regular frontend dependency audit |
| Clickjacking and MIME confusion | `X-Frame-Options`, CSP frame-ancestors, `nosniff` | Periodic security header review |

## Assumptions and limitations

- The operator is authorized to collect and inspect the uploaded logs.
- Source event data can be incomplete, delayed, duplicated or manipulated before ingestion.
- Hashing an uploaded file proves consistency of the bytes retained by AuthWeave; it does not prove the source host was trustworthy or the logs were complete.
- The demo does not execute response actions and does not connect to production identity directories.
- The portfolio deployment uses a Render web service and external Neon PostgreSQL. The public preview uses a separate in-memory database seeded solely with the bundled synthetic scenario.
