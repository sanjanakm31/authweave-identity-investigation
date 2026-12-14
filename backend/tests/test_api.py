import hashlib
import hmac
import json

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.db import Base, get_db
from app.main import app
from app.models import User
from app.security import hash_password


def test_authenticated_api_workflow():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    TestSession = sessionmaker(bind=engine, expire_on_commit=False)
    db = TestSession()
    db.add_all([
        User(email="api@example.com", display_name="API Analyst", role="admin", password_hash=hash_password("Secure-Api-Password-123!")),
        User(email="viewer@example.com", display_name="Read Only", role="viewer", password_hash=hash_password("Viewer-Password-123!")),
    ])
    db.commit()
    db.close()

    def override_db():
        session = TestSession()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            login = client.post("/api/v1/auth/login", json={"email": "api@example.com", "password": "Secure-Api-Password-123!"})
            assert login.status_code == 200
            token = login.json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}
            demo = client.post("/api/v1/demo/load", headers=headers)
            assert demo.status_code == 200
            assert demo.json()["events_added"] >= 10
            repeat_demo = client.post("/api/v1/demo/load", headers=headers)
            assert repeat_demo.status_code == 200
            assert repeat_demo.json()["status"] == "already_loaded"
            assert repeat_demo.json()["events_added"] == 0
            dashboard = client.get("/api/v1/dashboard", headers=headers)
            assert dashboard.status_code == 200
            assert dashboard.json()["metrics"]["total_events"] >= 10
            graph = client.get("/api/v1/graph", headers=headers)
            assert graph.status_code == 200
            assert graph.json()["stats"]["nodes"] > 0
            detections = client.get("/api/v1/detections", headers=headers)
            assert detections.status_code == 200
            assert len(detections.json()) >= 5
            case = client.post("/api/v1/investigations", headers=headers, json={
                "title": "Suspicious identity access review", "description": "Synthetic investigation",
                "priority": "high", "detection_ids": [detections.json()[0]["id"]],
            })
            assert case.status_code == 201
            report_response = client.get(f"/api/v1/investigations/{case.json()['id']}/report", headers=headers)
            assert report_response.status_code == 200
            report = report_response.json()
            integrity = report.pop("integrity")
            canonical = json.dumps(report, sort_keys=True, separators=(",", ":"), default=str).encode()
            expected = hmac.new(settings.evidence_signing_secret.encode(), canonical, hashlib.sha256).hexdigest()
            assert integrity["algorithm"] == "HMAC-SHA256"
            assert hmac.compare_digest(integrity["value"], expected)
            upload = client.post(
                "/api/v1/ingestion/upload",
                headers=headers,
                files={"file": ("one-event.json", '[{"event_id":"4624","timestamp":"2026-12-14T09:30:00Z","target_user":"sam","source_ip":"203.0.113.55","hostname":"WS-88"}]', "application/json")},
            )
            assert upload.status_code == 201
            assert upload.json()["accepted_events"] == 1
            evidence = client.get("/api/v1/evidence", headers=headers)
            assert evidence.status_code == 200
            artifact = next(row for row in evidence.json() if row["filename"] == "one-event.json")
            verification = client.get(f"/api/v1/evidence/{artifact['id']}/verify", headers=headers)
            assert verification.status_code == 200
            assert verification.json()["valid"] is True
            download = client.get(f"/api/v1/evidence/{artifact['id']}/download", headers=headers)
            assert download.status_code == 200
            assert download.content.startswith(b"[")
            duplicate = client.post(
                "/api/v1/ingestion/upload",
                headers=headers,
                files={"file": ("one-event-again.json", '[{"event_id":"4624","timestamp":"2026-12-14T09:30:00Z","target_user":"sam","source_ip":"203.0.113.55","hostname":"WS-88"}]', "application/json")},
            )
            assert duplicate.status_code == 201
            assert duplicate.json()["accepted_events"] == 0
            assert duplicate.json()["duplicates"] == 1
            viewer_login = client.post("/api/v1/auth/login", json={"email": "viewer@example.com", "password": "Viewer-Password-123!"})
            viewer_headers = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}
            assert client.post("/api/v1/demo/load", headers=viewer_headers).status_code == 403
            assert client.get(f"/api/v1/evidence/{artifact['id']}/download", headers=viewer_headers).status_code == 403
            audit = client.get("/api/v1/audit/verify", headers=headers)
            assert audit.status_code == 200
            assert audit.json()["valid"] is True
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_public_preview_uses_only_synthetic_events_and_correct_graph_labels():
    def block_workspace_database():
        raise AssertionError("The public preview must not open the workspace database.")

    app.dependency_overrides[get_db] = block_workspace_database
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/preview")
            assert response.status_code == 200, response.text
            assert client.post("/api/v1/preview").status_code == 405
    finally:
        app.dependency_overrides.clear()

    preview = response.json()
    events = {event["id"]: event for event in preview["events"]}
    assert len(events) == preview["dashboard"]["metrics"]["total_events"] == 15
    assert all(event["source_type"] == "demo" for event in events.values())
    assert preview["case"]["events"]
    assert set(preview["case"]["event_ids"]).issubset(events)
    edges = [item["data"] for item in preview["graph"]["elements"]["edges"]]
    successful_relations = {"AUTHENTICATED_TO", "ACCESSED_DEVICE", "ESTABLISHED_SESSION"}
    assert any(edge["relation"] == "FAILED_LOGON" for edge in edges)
    assert any(edge["relation"] == "ESTABLISHED_SESSION" for edge in edges)
    for edge in edges:
        if edge["relation"] in successful_relations:
            assert all(events[item]["event_code"] == "4624" and events[item]["outcome"] == "success"
                       for item in edge["event_ids"])
    assert not any(node["data"]["label"] == "Session 0x0"
                   for node in preview["graph"]["elements"]["nodes"])
