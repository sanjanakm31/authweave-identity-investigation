#!/usr/bin/env python3
"""Verify an AuthWeave JSON investigation report's HMAC-SHA256 manifest."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path


def verify_report(path: Path, secret: str) -> tuple[bool, str]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"Unable to read report: {exc}"
    integrity = report.pop("integrity", None)
    if not isinstance(integrity, dict) or integrity.get("algorithm") != "HMAC-SHA256":
        return False, "Report has no supported HMAC-SHA256 integrity manifest."
    expected = str(integrity.get("value", ""))
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    actual = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(actual, expected):
        return False, "Integrity verification failed: report bytes or signing secret do not match."
    return True, f"Integrity verified: HMAC-SHA256 ({hashlib.sha256(canonical).hexdigest()} report-payload SHA-256)."


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="Path to an exported AuthWeave report JSON")
    parser.add_argument("--secret", default=os.getenv("EVIDENCE_SIGNING_SECRET"), help="Signing secret; defaults to EVIDENCE_SIGNING_SECRET")
    args = parser.parse_args()
    if not args.secret:
        parser.error("Provide --secret or set EVIDENCE_SIGNING_SECRET.")
    valid, message = verify_report(args.report, args.secret)
    print(message)
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
