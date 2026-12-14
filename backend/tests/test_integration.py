from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.audit import append_audit, verify_audit_chain
from app.db import Base
from app.models import AuditLog, Detection, SecurityEvent, User
from app.security import hash_password
from app.services.demo import load_demo_data
from app.services.detection import run_detection
from app.services.graph import build_identity_graph


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


def test_demo_scenario_detects_and_graphs_identity_chain_idempotently():
    db = make_db()
    user = User(email="analyst@example.test", display_name="Analyst", role="admin", password_hash=hash_password("A-strong-password-123!"))
    db.add(user)
    db.flush()
    loaded = load_demo_data(db, user)
    assert loaded["events_added"] >= 10
    loaded_again = load_demo_data(db, user)
    assert loaded_again["status"] == "already_loaded"
    assert loaded_again["events_added"] == 0
    first = run_detection(db)
    second = run_detection(db)
    db.commit()

    rule_ids = set(db.scalars(select(Detection.rule_id)).all())
    assert {"AUTH-001", "AUTH-002", "ID-001", "ID-002", "ID-003"}.issubset(rule_ids)
    assert first["new_detections"] >= 5
    assert second["new_detections"] == 0
    assert db.query(SecurityEvent).count() == loaded["events_added"]

    graph = build_identity_graph(db)
    assert graph["stats"]["nodes"] > 10
    assert graph["stats"]["edges"] > 10
    assert any(edge["data"]["relation"] == "MEMBER_OF" for edge in graph["elements"]["edges"])
    db.close()


def test_audit_chain_verifies_and_detects_mutation():
    db = make_db()
    user = User(email="audit@example.test", display_name="Auditor", role="admin", password_hash=hash_password("A-strong-password-123!"))
    db.add(user)
    db.flush()
    append_audit(db, actor_id=user.id, action="case_opened", object_type="investigation", object_id="case-1", details={"priority": "high"})
    append_audit(db, actor_id=user.id, action="case_note_added", object_type="investigation", object_id="case-1", details={"note_length": 12})
    db.commit()
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.created_at.asc(), AuditLog.id.asc())).all())
    assert verify_audit_chain(rows) == (True, None)
    rows[0].details = {"priority": "low"}
    assert verify_audit_chain(rows) == (False, 0)
    db.close()
