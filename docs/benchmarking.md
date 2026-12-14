# AuthWeave benchmarking

## Reproducible microbenchmark

Run from the repository root:

```bash
python scripts/benchmark_detection.py --events 10000
```

The script generates deterministic synthetic failed-authentication records, normalizes them, and evaluates the in-memory detection rules. It reports normalization time, rule-evaluation time, findings and combined events per second.

## What the number does and does not mean

The result is a local microbenchmark, not an end-to-end ingestion rate. It excludes HTTP request handling, authentication, disk/network file parsing, PostgreSQL inserts and indexes, evidence blob storage, graph construction, Celery queueing, frontend rendering and deployment latency. It also uses synthetic events with predictable field completeness.

For a defensible engineering result, record:

- CPU model, available memory and operating system.
- Python version and installed dependency versions.
- Event count, event mix and proportion of malformed/duplicate events.
- Whether the database and queue were enabled.
- Warm-up and repetition strategy; report median and p95 where appropriate.
- Detection counts and correctness checks alongside throughput.

Do not put a throughput, latency, precision or recall figure on a resume unless it was measured under documented conditions and can be reproduced. Detection quality needs labelled test data and rule-specific confusion matrices; throughput alone does not establish security effectiveness.

## Build-container baseline (reference only)

A release validation run in the build environment processed 10,000 synthetic events through normalization plus in-memory rule evaluation at approximately 37,843 events/second (Python 3.13.5, Linux x86_64 environment reporting 3 CPUs). This is not an end-to-end ingestion or production throughput figure. It excludes parsing, database writes, graph construction, HTTP, and network latency. Re-run on the target machine and report its specifications before using any number in a resume.
