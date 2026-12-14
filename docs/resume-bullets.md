# AuthWeave — resume entry (use after you can explain and reproduce the build)

**AuthWeave — Identity Threat Intelligence & Attack-Chain Reconstruction**  
*Python, FastAPI, PostgreSQL, SQLAlchemy, NetworkX, React, TypeScript, Cytoscape.js, Docker, Celery, Redis, GitHub Actions*

- Engineered a defensive event-ingestion pipeline for Windows Security Event data (EVTX, JSON, JSONL and CSV), normalizing authentication and account-management activity into a canonical schema with SHA-256 source-artifact retention and fingerprint-based deduplication.
- Built an explainable temporal detection engine and NetworkX identity multigraph to correlate users, source IPs, devices, logon sessions and privileged-group changes, mapping investigation findings to MITRE ATT&CK and retaining event-level evidence references.
- Implemented an analyst workflow with JWT authentication, role-based access control, investigation cases, audit-trail verification and HMAC-SHA256 report manifests; packaged the application with Docker, PostgreSQL migrations, optional Celery/Redis processing and GitHub Actions CI.

## Before adding it to a resume

1. Run the project locally and demonstrate the end-to-end workflow without relying on prepared screenshots.
2. Be able to explain every listed technology and the design trade-offs in `architecture.md` and `threat-model.md`.
3. Re-run `scripts/benchmark_detection.py` on your own machine. Add a throughput or latency figure only with the event count, machine/runtime conditions and benchmark scope. The script excludes file parsing, database persistence, graph construction, HTTP and deployment/network latency.
4. Replace this technology list if your final deployed commit differs from this release.
5. Do not describe AuthWeave as a full SIEM, EDR, automated response platform, certified evidence vault or enterprise production deployment. The current build is a defensive investigation portfolio product with deterministic detection rules and documented limitations.
