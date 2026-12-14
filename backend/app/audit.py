from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditLog

GENESIS = "0" * 64


def append_audit(
    db: Session,
    *,
    actor_id: str | None,
    action: str,
    object_type: str,
    object_id: str | None = None,
    details: dict | None = None,
) -> AuditLog:
    # Serialize append operations across API workers on PostgreSQL. The transaction-level
    # advisory lock is released automatically on commit/rollback.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": 731904281})
    previous = db.scalar(select(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(1))
    previous_hash = previous.entry_hash if previous else GENESIS
    now = datetime.now(timezone.utc)
    if previous and previous.created_at:
        previous_time = previous.created_at.replace(tzinfo=timezone.utc) if previous.created_at.tzinfo is None else previous.created_at.astimezone(timezone.utc)
        if now <= previous_time:
            now = previous_time + timedelta(microseconds=1)
    timestamp = now.isoformat()
    payload = {
        "actor_id": actor_id,
        "action": action,
        "object_type": object_type,
        "object_id": object_id,
        "details": details or {},
        "previous_hash": previous_hash,
        "created_at": timestamp,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    entry_hash = hashlib.sha256(canonical).hexdigest()
    row = AuditLog(
        actor_id=actor_id,
        action=action,
        object_type=object_type,
        object_id=object_id,
        details=details or {},
        previous_hash=previous_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    db.add(row)
    db.flush()
    return row


def verify_audit_chain(rows: list[AuditLog]) -> tuple[bool, int | None]:
    previous = GENESIS
    for index, row in enumerate(rows):
        payload = {
            "actor_id": row.actor_id,
            "action": row.action,
            "object_type": row.object_type,
            "object_id": row.object_id,
            "details": row.details or {},
            "previous_hash": previous,
            "created_at": (row.created_at.replace(tzinfo=timezone.utc) if row.created_at.tzinfo is None else row.created_at.astimezone(timezone.utc)).isoformat(),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
        expected = hashlib.sha256(canonical).hexdigest()
        if row.previous_hash != previous or row.entry_hash != expected:
            return False, index
        previous = row.entry_hash
    return True, None
