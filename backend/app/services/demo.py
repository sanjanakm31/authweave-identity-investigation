from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit
from app.models import IngestionBatch, SecurityEvent, User
from app.services.normalization import normalize_event


def demo_records() -> list[dict]:
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    records: list[dict] = []
    source = "198.51.100.77"  # RFC 5737 documentation address; not a real attacker indicator.
    names = ["ava.rao", "ben.kapoor", "chloe.iyer", "dylan.shah", "emma.nair"]
    # A compact password-spraying simulation across identities.
    for index, name in enumerate(names):
        records.append({
            "event_uid": f"demo-fail-{index}", "event_id": "4625",
            "timestamp": (now - timedelta(minutes=36 - index)).isoformat(),
            "actor_user": name, "target_user": name, "source_ip": source,
            "hostname": "FINANCE-WS-04", "logon_id": "0x0", "outcome": "failure",
            "category": "authentication", "message": "Simulated failed network logon",
        })
    # Additional failures for Ava followed by a successful logon from the same source.
    for index in range(3):
        records.append({
            "event_uid": f"demo-ava-repeat-{index}", "event_id": "4625",
            "timestamp": (now - timedelta(minutes=18 - index * 2)).isoformat(),
            "actor_user": "ava.rao", "target_user": "ava.rao", "source_ip": source,
            "hostname": "FINANCE-WS-04", "logon_id": "0x0", "outcome": "failure",
            "category": "authentication",
        })
    records.extend([
        {
            "event_uid": "demo-ava-success", "event_id": "4624", "timestamp": (now - timedelta(minutes=10)).isoformat(),
            "actor_user": "ava.rao", "target_user": "ava.rao", "source_ip": source,
            "hostname": "FINANCE-WS-04", "logon_id": "0xA91F", "outcome": "success", "category": "authentication",
        },
        {
            "event_uid": "demo-ava-priv", "event_id": "4672", "timestamp": (now - timedelta(minutes=9)).isoformat(),
            "actor_user": "ava.rao", "target_user": "ava.rao", "source_ip": source,
            "hostname": "FINANCE-WS-04", "logon_id": "0xA91F", "outcome": "success", "category": "privilege",
        },
        {
            "event_uid": "demo-create-service", "event_id": "4720", "timestamp": (now - timedelta(minutes=7)).isoformat(),
            "actor_user": "ava.rao", "target_user": "svc_backup", "hostname": "DC-01", "outcome": "success",
            "category": "account_management", "message": "Simulated account creation",
        },
        {
            "event_uid": "demo-add-admin", "event_id": "4728", "timestamp": (now - timedelta(minutes=5)).isoformat(),
            "actor_user": "ava.rao", "target_user": "svc_backup", "group_name": "Domain Admins",
            "hostname": "DC-01", "outcome": "success", "category": "group_management",
        },
        {
            "event_uid": "demo-normal-login", "event_id": "4624", "timestamp": (now - timedelta(hours=2)).isoformat(),
            "actor_user": "maya.singh", "target_user": "maya.singh", "source_ip": "203.0.113.20",
            "hostname": "HR-LAPTOP-02", "logon_id": "0xB771", "outcome": "success", "category": "authentication",
        },
        {
            "event_uid": "demo-explicit-creds", "event_id": "4648", "timestamp": (now - timedelta(hours=1)).isoformat(),
            "actor_user": "ops.admin", "target_user": "ops.admin", "source_ip": "203.0.113.44",
            "hostname": "OPS-JUMP-01", "logon_id": "0xC101", "outcome": "attempt", "category": "authentication",
        },
        {
            "event_uid": "demo-normal-fail", "event_id": "4625", "timestamp": (now - timedelta(hours=3)).isoformat(),
            "actor_user": "jules.patel", "target_user": "jules.patel", "source_ip": "203.0.113.82",
            "hostname": "ENG-WS-03", "logon_id": "0x0", "outcome": "failure", "category": "authentication",
        },
    ])
    return records


def load_demo_data(db: Session, user: User) -> dict[str, int | str]:
    # Use the stable batch marker, not event timestamps: the demo dataset is intentionally
    # generated relative to the current time, so event fingerprints change on each request.
    existing_batch = db.scalar(
        select(IngestionBatch.id).where(
            IngestionBatch.filename == "authweave-demo-scenario.json",
            IngestionBatch.source_type == "demo",
        ).limit(1)
    )
    if existing_batch:
        return {"status": "already_loaded", "events_added": 0}
    records = demo_records()
    import hashlib
    import json
    payload = json.dumps(records, sort_keys=True, default=str).encode()
    digest = hashlib.sha256(payload).hexdigest()
    batch = IngestionBatch(filename="authweave-demo-scenario.json", source_type="demo", sha256=digest,
                           status="completed", event_count=0, duplicate_count=0, error_count=0, uploaded_by=user.id)
    db.add(batch)
    db.flush()
    added = 0
    for raw in records:
        normalized = normalize_event(raw, source_type="demo", source_file_hash=digest)
        if db.scalar(select(SecurityEvent.id).where(SecurityEvent.event_uid == normalized["event_uid"])):
            continue
        db.add(SecurityEvent(batch_id=batch.id, **normalized))
        added += 1
    batch.event_count = added
    append_audit(db, actor_id=user.id, action="demo_dataset_loaded", object_type="ingestion_batch",
                 object_id=batch.id, details={"events_added": added, "dataset": "identity-attack-chain-v1"})
    db.flush()
    return {"status": "loaded", "events_added": added}
