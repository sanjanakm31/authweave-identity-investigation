from datetime import datetime, timedelta, timezone

from app.security import hash_password, verify_password
from app.services.detection import evaluate_events
from app.services.normalization import normalize_event
from app.services.ingestion import parse_upload


def test_password_hash_roundtrip_and_rejects_wrong_password():
    encoded = hash_password("Correct-Horse-Battery-42!")
    assert verify_password("Correct-Horse-Battery-42!", encoded)
    assert not verify_password("incorrect-password", encoded)


def test_windows_event_normalization():
    event = normalize_event({
        "EventID": 4625,
        "TimeCreated": "2026-12-14T08:10:00Z",
        "Computer": "WS-01",
        "EventData": {"SubjectUserName": "SYSTEM", "TargetUserName": "analyst", "IpAddress": "198.51.100.14", "TargetLogonId": "0x1"},
    }, source_type="json")
    assert event["event_code"] == "4625"
    assert event["outcome"] == "failure"
    assert event["actor_user"] == "analyst"
    assert event["target_user"] == "analyst"
    assert event["source_ip"] == "198.51.100.14"
    assert event["occurred_at"].tzinfo is not None


def test_password_spraying_detection_is_explainable():
    start = datetime(2026, 12, 14, 8, 0, tzinfo=timezone.utc)
    events = []
    for index, user in enumerate(["u1", "u2", "u3", "u4", "u5"]):
        events.append({
            "id": str(index), "event_code": "4625", "category": "authentication", "outcome": "failure",
            "occurred_at": start + timedelta(minutes=index), "actor_user": user, "target_user": user,
            "source_ip": "198.51.100.10", "hostname": "WS-01", "logon_id": None, "group_name": None,
        })
    findings = evaluate_events(events)
    item = next(f for f in findings if f["rule_id"] == "AUTH-001")
    assert item["severity"] == "high"
    assert item["entities"]["source_ip"] == "198.51.100.10"
    assert "matched_condition" in item["explanation"]


def test_failed_then_success_detection():
    start = datetime(2026, 12, 14, 8, 0, tzinfo=timezone.utc)
    events = []
    for index in range(3):
        events.append({"id": f"f{index}", "event_code": "4625", "category": "authentication", "outcome": "failure",
                       "occurred_at": start + timedelta(minutes=index), "actor_user": "alice", "target_user": "alice",
                       "source_ip": "203.0.113.10", "hostname": "WS-1", "logon_id": None, "group_name": None})
    events.append({"id": "s1", "event_code": "4624", "category": "authentication", "outcome": "success",
                   "occurred_at": start + timedelta(minutes=5), "actor_user": "alice", "target_user": "alice",
                   "source_ip": "203.0.113.10", "hostname": "WS-1", "logon_id": "0x42", "group_name": None})
    findings = evaluate_events(events)
    assert any(f["rule_id"] == "AUTH-002" for f in findings)


def test_windows_group_event_maps_member_and_group_correctly():
    event = normalize_event({
        "EventID": 4728,
        "TimeCreated": "2026-12-14T08:10:00Z",
        "Computer": "DC-01",
        "EventData": {"SubjectUserName": "admin01", "MemberName": "CN=svc-backup,OU=Svc,DC=example,DC=local", "TargetUserName": "Domain Admins"},
    })
    assert event["actor_user"] == "admin01"
    assert event["target_user"] == "svc-backup"
    assert event["group_name"] == "Domain Admins"


def test_jsonl_and_csv_upload_parsing():
    jsonl = b'{"event_id":"4625","timestamp":"2026-12-14T08:10:00Z","target_user":"user-a"}\n'
    source_type, records = parse_upload("events.jsonl", jsonl)
    assert source_type == "jsonl"
    assert len(records) == 1
    csv_data = b"event_id,timestamp,target_user\n4624,2026-12-14T08:12:00Z,user-b\n"
    source_type, records = parse_upload("events.csv", csv_data)
    assert source_type == "csv"
    assert records[0]["target_user"] == "user-b"
