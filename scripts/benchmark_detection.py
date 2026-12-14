#!/usr/bin/env python3
"""Reproducible microbenchmark for AuthWeave normalization and in-memory detection."""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.services.detection import evaluate_events  # noqa: E402
from app.services.normalization import normalize_event  # noqa: E402


def generate_records(count: int) -> list[dict]:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    records = []
    # Five distinct identities per documentation IP create deterministic spray patterns.
    for index in range(count):
        cluster = index // 5
        octet3, octet4 = divmod(cluster, 250)
        ip = f"10.10.{octet3 % 256}.{octet4 + 1}"
        identity = f"synthetic-user-{index % 5:03d}"
        records.append({
            "event_id": "4625",
            "timestamp": (start + timedelta(seconds=index)).isoformat(),
            "actor_user": identity,
            "target_user": identity,
            "source_ip": ip,
            "hostname": "BENCHMARK-WORKSTATION",
            "outcome": "failure",
        })
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=10_000, help="Synthetic event count (1..50000)")
    args = parser.parse_args()
    if not 1 <= args.events <= 50_000:
        parser.error("--events must be between 1 and 50000")

    source = generate_records(args.events)
    started = time.perf_counter()
    normalized = [normalize_event(row, source_type="benchmark") for row in source]
    for index, event in enumerate(normalized):
        event["id"] = f"benchmark-{index}"
    normalization_seconds = time.perf_counter() - started
    started = time.perf_counter()
    findings = evaluate_events(normalized)
    detection_seconds = time.perf_counter() - started
    total_seconds = normalization_seconds + detection_seconds
    output = {
        "benchmark": "AuthWeave normalization + in-memory detection microbenchmark",
        "event_count": args.events,
        "findings": len(findings),
        "normalization_seconds": round(normalization_seconds, 6),
        "detection_seconds": round(detection_seconds, 6),
        "combined_events_per_second": round(args.events / total_seconds, 2) if total_seconds else None,
        "scope_note": "Excludes HTTP, PostgreSQL persistence, graph construction, file parsing and network latency. Run on the target machine and retain hardware/runtime details before using measurements in a resume.",
    }
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
