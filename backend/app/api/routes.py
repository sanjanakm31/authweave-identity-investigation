from __future__ import annotations

from functools import lru_cache

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from typing import Any
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import append_audit, verify_audit_chain
from app.config import settings
from app.db import get_db
from app.models import AuditLog, Detection, EvidenceArtifact, IngestionBatch, Investigation, LoginAttempt, SecurityEvent, User
from app.security import create_access_token, get_current_user, hash_password, require_roles, verify_password
from app.services.detection import run_detection
from app.services.demo import load_demo_data
from app.services.graph import build_identity_graph
from app.services.ingestion import ingest_upload

router = APIRouter(prefix="/api/v1")


class LoginBody(BaseModel):
    # Local demo addresses use the reserved .local suffix, which EmailStr rejects.
    # Validate email syntax here while allowing the documented local administrator.
    email: str = Field(min_length=3, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=1, max_length=256)


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=4, max_length=180)
    description: str = Field(default="", max_length=5000)
    priority: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    detection_ids: list[str] = Field(default_factory=list, max_length=100)


class InvestigationUpdate(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|in_progress|closed)$")
    priority: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    note: str | None = Field(default=None, max_length=4000)
    title: str | None = Field(default=None, min_length=4, max_length=180)
    description: str | None = Field(default=None, max_length=5000)


class DetectionUpdate(BaseModel):
    status: str = Field(pattern="^(new|investigating|resolved|dismissed)$")


class UserCreate(BaseModel):
    email: EmailStr
    display_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=128)
    role: str = Field(default="analyst", pattern="^(admin|analyst|viewer)$")


def serialize_event(event: SecurityEvent) -> dict[str, Any]:
    return {
        "id": event.id, "event_code": event.event_code, "category": event.category,
        "outcome": event.outcome, "occurred_at": event.occurred_at, "actor_user": event.actor_user,
        "target_user": event.target_user, "source_ip": event.source_ip, "hostname": event.hostname,
        "logon_id": event.logon_id, "group_name": event.group_name, "source_type": event.source_type,
        "source_file_hash": event.source_file_hash, "raw_payload": event.raw_payload,
    }


def serialize_detection(item: Detection) -> dict[str, Any]:
    return {
        "id": item.id, "rule_id": item.rule_id, "title": item.title, "severity": item.severity,
        "status": item.status, "summary": item.summary, "explanation": item.explanation,
        "entities": item.entities, "event_ids": item.event_ids, "mitre_techniques": item.mitre_techniques,
        "first_seen": item.first_seen, "last_seen": item.last_seen, "created_at": item.created_at,
    }


def serialize_investigation(item: Investigation) -> dict[str, Any]:
    return {
        "id": item.id, "title": item.title, "description": item.description,
        "status": item.status, "priority": item.priority, "detection_ids": item.detection_ids,
        "event_ids": item.event_ids, "notes": item.notes, "created_at": item.created_at,
        "updated_at": item.updated_at,
    }


@router.post("/auth/login")
def login(body: LoginBody, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)
    failed_attempts = db.scalar(select(func.count(LoginAttempt.id)).where(
        LoginAttempt.client_ip == client_ip, LoginAttempt.succeeded.is_(False), LoginAttempt.attempted_at >= cutoff
    )) or 0
    if failed_attempts >= 10:
        raise HTTPException(status_code=429, detail="Too many failed sign-in attempts from this network. Try again later.")
    user = db.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    valid = bool(user and user.is_active and verify_password(body.password, user.password_hash))
    if not valid:
        db.add(LoginAttempt(email=body.email.lower(), client_ip=client_ip, succeeded=False))
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    db.add(LoginAttempt(email=body.email.lower(), client_ip=client_ip, succeeded=True))
    append_audit(db, actor_id=user.id, action="user_login", object_type="user", object_id=user.id,
                 details={"client_ip": client_ip})
    db.commit()
    return {"access_token": create_access_token(user), "token_type": "bearer", "expires_in": settings.access_token_minutes * 60,
            "user": {"id": user.id, "email": user.email, "display_name": user.display_name, "role": user.role}}


@router.get("/auth/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "email": user.email, "display_name": user.display_name, "role": user.role}


@router.post("/users", status_code=201)
def create_user(body: UserCreate, db: Session = Depends(get_db), actor: User = Depends(require_roles("admin"))):
    existing = db.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    if existing:
        raise HTTPException(409, "A user with this email already exists.")
    user = User(email=body.email.lower(), display_name=body.display_name, password_hash=hash_password(body.password), role=body.role)
    db.add(user)
    db.flush()
    append_audit(db, actor_id=actor.id, action="user_created", object_type="user", object_id=user.id,
                 details={"role": user.role})
    db.commit()
    return {"id": user.id, "email": user.email, "display_name": user.display_name, "role": user.role}


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    total_events = db.scalar(select(func.count(SecurityEvent.id))) or 0
    failed = db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.outcome == "failure")) or 0
    open_detections = db.scalar(select(func.count(Detection.id)).where(Detection.status.in_(["new", "investigating"]))) or 0
    critical = db.scalar(select(func.count(Detection.id)).where(Detection.severity == "critical", Detection.status != "dismissed")) or 0
    open_cases = db.scalar(select(func.count(Investigation.id)).where(Investigation.status != "closed")) or 0
    batch_count = db.scalar(select(func.count(IngestionBatch.id))) or 0
    severity_rows = db.execute(select(Detection.severity, func.count(Detection.id)).group_by(Detection.severity)).all()
    severity = {name: count for name, count in severity_rows}
    now = datetime.now(timezone.utc)
    trend = []
    for offset in range(6, -1, -1):
        day_start = (now - timedelta(days=offset)).replace(hour=0, minute=0, second=0, microsecond=0)
        day_end = day_start + timedelta(days=1)
        count = db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.occurred_at >= day_start, SecurityEvent.occurred_at < day_end)) or 0
        trend.append({"day": day_start.strftime("%a"), "events": count})
    latest_detections = list(db.scalars(select(Detection).order_by(Detection.created_at.desc()).limit(6)).all())
    return {
        "metrics": {"total_events": total_events, "failed_authentications": failed,
                    "open_detections": open_detections, "critical_detections": critical,
                    "open_investigations": open_cases, "ingestion_batches": batch_count},
        "severity": severity, "trend": trend,
        "recent_detections": [serialize_detection(item) for item in latest_detections],
    }


@router.get("/preview")
@lru_cache(maxsize=1)
def portfolio_preview():
    """Build a public snapshot from the bundled scenario in an isolated database."""
    from sqlalchemy import create_engine

    from app.db import Base

    engine = create_engine("sqlite://")
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as db:
            reviewer = User(email="preview@authweave.local", display_name="Portfolio visitor",
                            role="viewer", password_hash="preview-only")
            db.add(reviewer)
            db.flush()
            load_demo_data(db, reviewer)
            run_detection(db)
            findings = list(db.scalars(select(Detection).order_by(Detection.rule_id)).all())
            event_rows = list(db.scalars(select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc())).all())
            scenario_findings = [item for item in findings if item.rule_id in {"AUTH-001", "AUTH-002", "ID-002"}]
            source_ids = {item for finding in scenario_findings for item in finding.event_ids}
            case = Investigation(
                title="Suspicious sign-in and privilege change",
                description="Review repeated failed logons, a confirmed sign-in and a later group membership change in the synthetic timeline.",
                priority="high", detection_ids=[item.id for item in scenario_findings],
                event_ids=sorted(source_ids), created_by=reviewer.id,
                notes=[{"author": "Sample analyst", "body": "Verify the successful logon and the authorization for the group change before drawing a conclusion.",
                        "created_at": datetime.now(timezone.utc).isoformat()}],
            )
            db.add(case)
            db.flush()
            return {
                "dashboard": dashboard(db, reviewer),
                "graph": build_identity_graph(db),
                "detections": [serialize_detection(item) for item in findings],
                "events": [serialize_event(item) for item in event_rows],
                "case": investigation_detail(case.id, db, reviewer),
            }
    finally:
        engine.dispose()


@router.post("/demo/load")
def seed_demo(db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    result = load_demo_data(db, user)
    detections = run_detection(db)
    append_audit(db, actor_id=user.id, action="detection_run", object_type="security_events", details=detections)
    db.commit()
    return {**result, "detection": detections}


@router.post("/ingestion/upload", status_code=201)
async def upload_events(file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    batch, accepted = await ingest_upload(db, file, user)
    append_audit(db, actor_id=user.id, action="evidence_ingested", object_type="ingestion_batch",
                 object_id=batch.id, details={"filename": batch.filename, "sha256": batch.sha256,
                                              "accepted_events": accepted, "duplicates": batch.duplicate_count,
                                              "errors": batch.error_count})
    db.commit()
    queue_status = "completed_synchronously"
    if settings.celery_broker_url:
        try:
            from app.tasks import run_detection_task
            run_detection_task.delay()
            queue_status = "queued"
        except Exception:
            import logging
            logging.getLogger("authweave.ingestion").exception("Detection queue unavailable; running synchronously.")
            run_detection(db)
            db.commit()
            queue_status = "completed_synchronously_queue_unavailable"
    else:
        run_detection(db)
        db.commit()
    return {"batch_id": batch.id, "filename": batch.filename, "sha256": batch.sha256,
            "accepted_events": accepted, "duplicates": batch.duplicate_count, "errors": batch.error_count,
            "detection_processing": queue_status}


@router.get("/ingestion/batches")
def batches(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = list(db.scalars(select(IngestionBatch).order_by(IngestionBatch.created_at.desc()).limit(100)).all())
    return [{"id": row.id, "filename": row.filename, "source_type": row.source_type, "sha256": row.sha256,
             "status": row.status, "event_count": row.event_count, "duplicate_count": row.duplicate_count,
             "error_count": row.error_count, "created_at": row.created_at} for row in rows]


@router.get("/events")
def events(
    search: str | None = None,
    event_code: str | None = None,
    outcome: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db), user: User = Depends(get_current_user),
):
    query = select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc())
    if event_code:
        query = query.where(SecurityEvent.event_code == event_code)
    if outcome:
        query = query.where(SecurityEvent.outcome == outcome)
    if search:
        pattern = f"%{search[:120]}%"
        query = query.where(
            SecurityEvent.actor_user.ilike(pattern) | SecurityEvent.target_user.ilike(pattern) |
            SecurityEvent.source_ip.ilike(pattern) | SecurityEvent.hostname.ilike(pattern) |
            SecurityEvent.group_name.ilike(pattern)
        )
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = list(db.scalars(query.offset(offset).limit(limit)).all())
    return {"items": [serialize_event(row) for row in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/events/{event_id}")
def event_detail(event_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    row = db.get(SecurityEvent, event_id)
    if not row:
        raise HTTPException(404, "Event not found.")
    return serialize_event(row)


@router.get("/graph")
def graph(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return build_identity_graph(db)


@router.get("/detections")
def detections(status: str | None = None, severity: str | None = None, limit: int = Query(default=100, ge=1, le=500),
              db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = select(Detection).order_by(Detection.created_at.desc())
    if status:
        query = query.where(Detection.status == status)
    if severity:
        query = query.where(Detection.severity == severity)
    return [serialize_detection(item) for item in db.scalars(query.limit(limit)).all()]


@router.patch("/detections/{detection_id}")
def update_detection(detection_id: str, body: DetectionUpdate, db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    item = db.get(Detection, detection_id)
    if not item:
        raise HTTPException(404, "Detection not found.")
    previous = item.status
    item.status = body.status
    append_audit(db, actor_id=user.id, action="detection_status_changed", object_type="detection", object_id=item.id,
                 details={"from": previous, "to": item.status})
    db.commit()
    return serialize_detection(item)


@router.get("/investigations")
def investigations(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = list(db.scalars(select(Investigation).order_by(Investigation.updated_at.desc())).all())
    return [serialize_investigation(row) for row in rows]


@router.post("/investigations", status_code=201)
def create_investigation(body: InvestigationCreate, db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    detections_found = list(db.scalars(select(Detection).where(Detection.id.in_(body.detection_ids))).all()) if body.detection_ids else []
    if len(detections_found) != len(set(body.detection_ids)):
        raise HTTPException(422, "One or more detection IDs are invalid.")
    event_ids = sorted({event_id for item in detections_found for event_id in (item.event_ids or [])})
    row = Investigation(title=body.title, description=body.description, priority=body.priority,
                        detection_ids=body.detection_ids, event_ids=event_ids, created_by=user.id)
    db.add(row)
    db.flush()
    append_audit(db, actor_id=user.id, action="investigation_created", object_type="investigation", object_id=row.id,
                 details={"detection_count": len(body.detection_ids)})
    db.commit()
    return serialize_investigation(row)


@router.get("/investigations/{investigation_id}")
def investigation_detail(investigation_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    row = db.get(Investigation, investigation_id)
    if not row:
        raise HTTPException(404, "Investigation not found.")
    detection_rows = list(db.scalars(select(Detection).where(Detection.id.in_(row.detection_ids or []))).all()) if row.detection_ids else []
    event_rows = list(db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(row.event_ids or [])).order_by(SecurityEvent.occurred_at.asc())).all()) if row.event_ids else []
    return {**serialize_investigation(row), "detections": [serialize_detection(item) for item in detection_rows],
            "events": [serialize_event(item) for item in event_rows]}


@router.patch("/investigations/{investigation_id}")
def update_investigation(investigation_id: str, body: InvestigationUpdate, db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    row = db.get(Investigation, investigation_id)
    if not row:
        raise HTTPException(404, "Investigation not found.")
    changes = body.model_dump(exclude_unset=True)
    note = changes.pop("note", None)
    for key, value in changes.items():
        setattr(row, key, value)
    if note:
        notes = list(row.notes or [])
        notes.append({"author": user.display_name, "author_id": user.id, "body": note,
                      "created_at": datetime.now(timezone.utc).isoformat()})
        row.notes = notes
    row.updated_at = datetime.now(timezone.utc)
    append_audit(db, actor_id=user.id, action="investigation_updated", object_type="investigation", object_id=row.id,
                 details={"fields": sorted(changes.keys()), "note_added": bool(note)})
    db.commit()
    return serialize_investigation(row)


@router.get("/investigations/{investigation_id}/report")
def investigation_report(investigation_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    row = db.get(Investigation, investigation_id)
    if not row:
        raise HTTPException(404, "Investigation not found.")
    detections_found = list(db.scalars(select(Detection).where(Detection.id.in_(row.detection_ids or []))).all()) if row.detection_ids else []
    events_found = list(db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(row.event_ids or [])).order_by(SecurityEvent.occurred_at.asc())).all()) if row.event_ids else []
    artifacts = list(db.scalars(select(EvidenceArtifact).where(EvidenceArtifact.batch_id.in_([e.batch_id for e in events_found if e.batch_id]))).all()) if events_found else []
    report = {
        "product": "AuthWeave", "report_version": "1.0", "generated_at": datetime.now(timezone.utc).isoformat(),
        "investigation": serialize_investigation(row),
        "detections": [serialize_detection(item) for item in detections_found],
        "events": [{k: v for k, v in serialize_event(item).items() if k != "raw_payload"} for item in events_found],
        "evidence_artifacts": [{"filename": item.filename, "sha256": item.sha256, "size_bytes": item.size_bytes, "created_at": item.created_at} for item in artifacts],
        "integrity_note": "This HMAC attests to the exported report bytes using the deployment's configured secret. It is not a public-key signature or a legal chain-of-custody certification.",
    }
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":"), default=str).encode()
    report["integrity"] = {"algorithm": "HMAC-SHA256", "value": hmac.new(settings.evidence_signing_secret.encode(), canonical, hashlib.sha256).hexdigest()}
    append_audit(db, actor_id=user.id, action="investigation_report_exported", object_type="investigation", object_id=row.id)
    db.commit()
    return JSONResponse(content=json.loads(json.dumps(report, default=str)), headers={"Content-Disposition": f'attachment; filename="authweave-{row.id[:8]}-report.json"'})


@router.get("/evidence")
def evidence(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = list(db.scalars(select(EvidenceArtifact).order_by(EvidenceArtifact.created_at.desc()).limit(100)).all())
    return [{"id": row.id, "batch_id": row.batch_id, "filename": row.filename, "media_type": row.media_type,
             "sha256": row.sha256, "size_bytes": row.size_bytes, "created_at": row.created_at} for row in rows]




@router.get("/evidence/{artifact_id}/verify")
def verify_evidence_artifact(artifact_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    artifact = db.get(EvidenceArtifact, artifact_id)
    if not artifact:
        raise HTTPException(404, "Evidence artifact not found.")
    actual = hashlib.sha256(artifact.content).hexdigest()
    valid = hmac.compare_digest(actual, artifact.sha256)
    append_audit(db, actor_id=user.id, action="evidence_integrity_checked", object_type="evidence_artifact",
                 object_id=artifact.id, details={"valid": valid, "sha256": artifact.sha256})
    db.commit()
    return {"artifact_id": artifact.id, "valid": valid, "expected_sha256": artifact.sha256,
            "actual_sha256": actual, "size_bytes": artifact.size_bytes,
            "scope": "Compares retained database bytes with the digest recorded at ingestion."}


@router.get("/evidence/{artifact_id}/download")
def download_evidence_artifact(artifact_id: str, db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    artifact = db.get(EvidenceArtifact, artifact_id)
    if not artifact:
        raise HTTPException(404, "Evidence artifact not found.")
    safe_name = Path(artifact.filename).name or "evidence.bin"
    disposition = f"attachment; filename=\"evidence.bin\"; filename*=UTF-8''{quote(safe_name)}"
    return Response(content=artifact.content, media_type="application/octet-stream",
                    headers={"Content-Disposition": disposition, "X-Content-Type-Options": "nosniff",
                             "X-Evidence-SHA256": artifact.sha256})


@router.get("/audit/verify")
def verify_audit(db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.created_at.asc(), AuditLog.id.asc())).all())
    valid, failed_index = verify_audit_chain(rows)
    return {"valid": valid, "entries_checked": len(rows), "first_invalid_index": failed_index,
            "scope": "Application audit log hash chain; this does not prove the source system's logs were complete or authentic."}


@router.get("/system/health")
def system_health(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    db.execute(select(1))
    return {"status": "ok", "database": "connected", "queue": "configured" if settings.celery_broker_url else "synchronous-fallback",
            "environment": settings.environment}
