from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

EVENT_META = {
    "4624": ("authentication", "success"),
    "4625": ("authentication", "failure"),
    "4648": ("authentication", "attempt"),
    "4672": ("privilege", "success"),
    "4720": ("account_management", "success"),
    "4722": ("account_management", "success"),
    "4728": ("group_management", "success"),
    "4732": ("group_management", "success"),
    "4756": ("group_management", "success"),
    "4726": ("account_management", "success"),
}


def _pick(source: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in source and source[key] not in (None, "", "-", "N/A"):
            return source[key]
    return None


def _identity_from_member(value: Any) -> str | None:
    if value in (None, "", "-", "N/A"):
        return None
    text = str(value).strip()
    # Windows event 4728/4732/4756 may encode the member as a distinguished name.
    if text.upper().startswith("CN="):
        text = text[3:].split(",", 1)[0].replace("\\,", ",")
    if "\\" in text and not text.startswith("S-"):
        text = text.rsplit("\\", 1)[-1]
    return text or None


def _parse_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        # Unix seconds or milliseconds.
        dt = datetime.fromtimestamp(value / 1000 if value > 10_000_000_000 else value, tz=timezone.utc)
    else:
        text = str(value or "").strip()
        if not text:
            raise ValueError("Event timestamp is required for reliable correlation.")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            # Windows Event XML commonly uses ISO-8601; reject unparseable time to avoid false ordering.
            raise ValueError(f"Unsupported event timestamp: {value}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_event(raw: dict[str, Any], source_type: str = "json", source_file_hash: str | None = None) -> dict[str, Any]:
    data = raw.get("event_data") or raw.get("EventData") or raw.get("data") or {}
    if not isinstance(data, dict):
        data = {}
    merged = {**raw, **data}
    event_code = str(_pick(merged, "event_code", "event_id", "EventID", "Id", "id", "EventId") or "0")
    meta = EVENT_META.get(event_code, ("other", "unknown"))
    outcome = str(_pick(merged, "outcome", "status", "result") or meta[1]).lower()
    if outcome in {"0", "success", "succeeded", "successful"}:
        outcome = "success"
    elif outcome in {"failure", "failed", "fail", "0xc000006d", "0xc000006a"}:
        outcome = "failure"
    elif outcome not in {"success", "failure", "attempt"}:
        outcome = "unknown"

    # For account-management events, SubjectUserName is the actor and TargetUserName the changed account.
    target = _pick(merged, "target_user", "TargetUserName", "TargetAccount", "AccountName", "user", "username")
    actor = _pick(merged, "actor_user", "SubjectUserName", "SubjectAccount", "CallerUserName", "InitiatingProcessAccountName")
    if event_code in {"4624", "4625"}:
        # For Windows logon events, TargetUserName is the account whose logon
        # succeeded/failed. SubjectUserName is often SYSTEM and is not the identity
        # being authenticated, so use the target account for identity correlation.
        actor = target or actor
    elif event_code in {"4648", "4672"}:
        actor = actor or target
        if event_code == "4672" and not target:
            target = actor
    group_name = _pick(merged, "group_name", "TargetGroupName", "GroupName")
    if event_code in {"4728", "4732", "4756"}:
        # In these Windows events TargetUserName is commonly the group; MemberName is the added identity.
        target = _identity_from_member(_pick(merged, "MemberName", "MemberSid", "target_user", "TargetAccount", "AccountName")) or target
        group_name = _pick(merged, "TargetUserName", "TargetGroupName", "GroupName", "TargetSid") or group_name
    elif event_code in {"4720", "4722", "4726"}:
        target = _pick(merged, "TargetUserName", "target_user", "TargetAccount", "AccountName") or target
    if not group_name:
        group_name = _pick(merged, "TargetSid")
    timestamp = _pick(merged, "occurred_at", "timestamp", "TimeCreated", "time", "UtcTime", "SystemTime")
    occurred_at = _parse_time(timestamp)

    raw_canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str)
    explicit_uid = _pick(merged, "event_uid", "EventRecordID", "record_id")
    identity_material = "|".join(
        [str(explicit_uid or ""), str(event_code), occurred_at.isoformat(), str(_pick(merged, "Computer", "hostname", "computer") or ""), raw_canonical]
    )
    event_uid = hashlib.sha256(identity_material.encode("utf-8")).hexdigest()

    return {
        "event_uid": event_uid,
        "source_type": source_type,
        "source_file_hash": source_file_hash,
        "event_code": event_code,
        "category": str(_pick(merged, "category") or meta[0]),
        "outcome": outcome,
        "occurred_at": occurred_at,
        "actor_user": str(actor).strip() if actor else None,
        "target_user": str(target).strip() if target else None,
        "source_ip": str(_pick(merged, "source_ip", "IpAddress", "SourceNetworkAddress", "ClientAddress", "ip") or "").strip() or None,
        "hostname": str(_pick(merged, "hostname", "Computer", "computer", "WorkstationName") or "").strip() or None,
        "logon_id": str(_pick(merged, "logon_id", "TargetLogonId", "SubjectLogonId", "LogonId") or "").strip() or None,
        "group_name": str(group_name or "").strip() or None,
        "raw_payload": raw,
    }
