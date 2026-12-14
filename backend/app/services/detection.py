from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from bisect import bisect_left, bisect_right
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Detection, SecurityEvent


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _event_dict(event: SecurityEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "event_code": event.event_code,
        "category": event.category,
        "outcome": event.outcome,
        "occurred_at": _aware(event.occurred_at),
        "actor_user": event.actor_user,
        "target_user": event.target_user,
        "source_ip": event.source_ip,
        "hostname": event.hostname,
        "logon_id": event.logon_id,
        "group_name": event.group_name,
    }


def _finding(
    rule_id: str,
    title: str,
    severity: str,
    summary: str,
    events: list[dict[str, Any]],
    entities: dict[str, Any],
    explanation: dict[str, Any],
    techniques: list[str],
) -> dict[str, Any]:
    event_ids = sorted({event["id"] for event in events})
    fingerprint = hashlib.sha256((rule_id + "|" + "|".join(event_ids)).encode()).hexdigest()
    times = [_aware(event["occurred_at"]) for event in events]
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "summary": summary,
        "events": events,
        "event_ids": event_ids,
        "entities": entities,
        "explanation": explanation,
        "mitre_techniques": techniques,
        "fingerprint": fingerprint,
        "first_seen": min(times),
        "last_seen": max(times),
    }


def evaluate_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Evaluate deterministic, explainable identity detections over normalized events."""
    findings: list[dict[str, Any]] = []
    ordered = sorted(events, key=lambda item: _aware(item["occurred_at"]))
    failed = [e for e in ordered if e["event_code"] == "4625" or (e["category"] == "authentication" and e["outcome"] == "failure")]
    successful = [e for e in ordered if e["event_code"] == "4624" or (e["category"] == "authentication" and e["outcome"] == "success")]

    # AUTH-001: one source attempting multiple identities in a bounded time window.
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in failed:
        if event.get("source_ip"):
            by_ip[event["source_ip"]].append(event)
    threshold = settings.password_spray_threshold
    window = timedelta(minutes=settings.password_spray_window_minutes)
    for ip, group in by_ip.items():
        left = 0
        identity_counts: Counter[str] = Counter()
        for right, current in enumerate(group):
            identity = current.get("target_user") or current.get("actor_user")
            if identity:
                identity_counts[str(identity).casefold()] += 1
            while _aware(current["occurred_at"]) - _aware(group[left]["occurred_at"]) > window:
                expired_identity = group[left].get("target_user") or group[left].get("actor_user")
                if expired_identity:
                    identity_counts[str(expired_identity).casefold()] -= 1
                    if identity_counts[str(expired_identity).casefold()] <= 0:
                        del identity_counts[str(expired_identity).casefold()]
                left += 1
            if len(identity_counts) >= threshold:
                window_events = group[left : right + 1]
                accounts = sorted({e.get("target_user") or e.get("actor_user") for e in window_events if e.get("target_user") or e.get("actor_user")})
                findings.append(_finding(
                    "AUTH-001", "Password-spraying pattern", "high",
                    f"{len(accounts)} distinct identities received failed authentication attempts from {ip} within {settings.password_spray_window_minutes} minutes.",
                    window_events,
                    {"source_ip": ip, "identities": accounts},
                    {"matched_condition": f"At least {threshold} distinct identities had failed authentication from one source within the configured time window.", "window_minutes": settings.password_spray_window_minutes, "distinct_identity_count": len(accounts), "false_positive_notes": "Shared NAT gateways, vulnerability scanners and misconfigured clients can produce similar patterns."},
                    ["T1110.003"],
                ))
                break

    # AUTH-002: repeated failures followed by a successful authentication for the same identity/source.
    failures_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in failed:
        user = event.get("target_user") or event.get("actor_user")
        ip = event.get("source_ip")
        if user and ip:
            failures_by_pair[(user.lower(), ip)].append(event)
    failure_indexes: dict[tuple[str, str], tuple[list[dict[str, Any]], list[datetime]]] = {}
    for key, group in failures_by_pair.items():
        failure_indexes[key] = (group, [_aware(event["occurred_at"]) for event in group])
    fifteen_minutes = timedelta(minutes=15)
    for success in successful:
        user = success.get("target_user") or success.get("actor_user")
        ip = success.get("source_ip")
        if not user or not ip:
            continue
        group, times = failure_indexes.get((user.casefold(), ip), ([], []))
        success_time = _aware(success["occurred_at"])
        start = bisect_left(times, success_time - fifteen_minutes)
        end = bisect_right(times, success_time)
        prior = group[start:end]
        if len(prior) >= 3:
            evidence = prior[-10:] + [success]
            findings.append(_finding(
                "AUTH-002", "Repeated failures followed by successful access", "high",
                f"{user} had {len(prior)} failed attempts followed by a successful authentication from {ip}.",
                evidence,
                {"identity": user, "source_ip": ip},
                {"matched_condition": "At least three failed logons for the same identity and source preceded a successful logon within 15 minutes.", "failure_count": len(prior), "window_minutes": 15, "false_positive_notes": "A user correcting a mistyped password can trigger this rule; inspect device and session context."},
                ["T1110.001", "T1078"],
            ))

    # ID-001: account added to a security group. The rule flags the operation, not malicious intent.
    for event in ordered:
        if event["event_code"] in {"4728", "4732", "4756"}:
            subject = event.get("target_user") or "Unknown target identity"
            group_name = event.get("group_name") or "Unresolved group"
            findings.append(_finding(
                "ID-001", "Security-group membership changed", "medium",
                f"{subject} was added to {group_name}; verify whether the change was authorized.",
                [event],
                {"actor": event.get("actor_user"), "identity": subject, "group": group_name, "host": event.get("hostname")},
                {"matched_condition": f"Windows security event {event['event_code']} records a group membership change.", "false_positive_notes": "Administrative provisioning commonly generates these events. Validate change tickets and expected role assignments."},
                ["T1098"],
            ))

    # ID-002: account creation followed by group membership change for the same target.
    creations = [e for e in ordered if e["event_code"] == "4720"]
    memberships = [e for e in ordered if e["event_code"] in {"4728", "4732", "4756"}]
    memberships_by_identity: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in memberships:
        identity = event.get("target_user")
        if identity:
            memberships_by_identity[identity.casefold()].append(event)
    membership_indexes = {
        identity: (group, [_aware(event["occurred_at"]) for event in group])
        for identity, group in memberships_by_identity.items()
    }
    for creation in creations:
        target = creation.get("target_user")
        if not target:
            continue
        group, times = membership_indexes.get(target.casefold(), ([], []))
        created_at = _aware(creation["occurred_at"])
        start = bisect_left(times, created_at)
        end = bisect_right(times, created_at + timedelta(hours=1))
        later = group[start:end]
        if later:
            evidence = [creation] + later
            findings.append(_finding(
                "ID-002", "New account received group membership", "high",
                f"New identity {target} received a security-group membership within one hour of creation.",
                evidence,
                {"identity": target, "groups": sorted({e.get("group_name") or "Unresolved group" for e in later}), "creator": creation.get("actor_user")},
                {"matched_condition": "A 4720 user-creation event was followed by a 4728, 4732 or 4756 group-membership event for the same identity within one hour.", "false_positive_notes": "Automated onboarding can legitimately create accounts and assign groups in quick succession."},
                ["T1136.001", "T1098"],
            ))

    # ID-003: explicit credentials event; informational signal for analyst pivoting.
    for event in ordered:
        if event["event_code"] == "4648":
            findings.append(_finding(
                "ID-003", "Explicit credentials used", "low",
                f"Explicit credentials were used by {event.get('actor_user') or 'an unresolved identity'}.",
                [event],
                {"identity": event.get("actor_user"), "source_ip": event.get("source_ip"), "host": event.get("hostname")},
                {"matched_condition": "Windows security event 4648 records an attempt to log on using explicit credentials.", "false_positive_notes": "This event is not malicious by itself. Correlate with source, target service, logon type and nearby events."},
                ["T1078"],
            ))

    # Deduplicate multiple overlapping windows and repeated source records.
    unique: dict[str, dict[str, Any]] = {}
    for finding in findings:
        unique.setdefault(finding["fingerprint"], finding)
    return sorted(unique.values(), key=lambda item: (item["severity"] != "critical", item["severity"] != "high", item["first_seen"]))


def run_detection(db: Session, limit: int = 20000) -> dict[str, int]:
    rows = list(db.scalars(select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc()).limit(limit)).all())
    findings = evaluate_events([_event_dict(row) for row in rows])
    created = 0
    for item in findings:
        existing = db.scalar(select(Detection).where(Detection.fingerprint == item["fingerprint"]))
        if existing:
            continue
        try:
            # The unique fingerprint constraint is the final guard when concurrent workers
            # evaluate the same event window at nearly the same time.
            with db.begin_nested():
                db.add(Detection(
                    rule_id=item["rule_id"], title=item["title"], severity=item["severity"], status="new",
                    summary=item["summary"], explanation=item["explanation"], entities=item["entities"],
                    event_ids=item["event_ids"], mitre_techniques=item["mitre_techniques"], fingerprint=item["fingerprint"],
                    first_seen=item["first_seen"], last_seen=item["last_seen"],
                ))
                db.flush()
            created += 1
        except IntegrityError:
            # Another request or worker inserted the same idempotent finding first.
            continue
    db.flush()
    return {"events_evaluated": len(rows), "findings_evaluated": len(findings), "new_detections": created}
