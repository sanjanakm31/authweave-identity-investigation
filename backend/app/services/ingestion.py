from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from fastapi import HTTPException, UploadFile
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.models import EvidenceArtifact, IngestionBatch, SecurityEvent, User
from app.services.normalization import normalize_event

ALLOWED_EXTENSIONS = {".json", ".jsonl", ".csv", ".evtx"}


def _event_data_from_windows_xml(xml_text: str) -> dict[str, Any]:
    root = ET.fromstring(xml_text)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    system = root.find("e:System", ns)
    event_id = system.findtext("e:EventID", default="0", namespaces=ns) if system is not None else "0"
    time_node = system.find("e:TimeCreated", ns) if system is not None else None
    provider = system.find("e:Provider", ns) if system is not None else None
    computer = system.findtext("e:Computer", default="", namespaces=ns) if system is not None else ""
    record_id = system.findtext("e:EventRecordID", default="", namespaces=ns) if system is not None else ""
    fields: dict[str, Any] = {}
    event_data = root.find("e:EventData", ns)
    if event_data is not None:
        for item in event_data.findall("e:Data", ns):
            name = item.attrib.get("Name")
            if name:
                fields[name] = item.text or ""
    return {
        "EventID": event_id,
        "EventRecordID": record_id,
        "TimeCreated": time_node.attrib.get("SystemTime") if time_node is not None else None,
        "Computer": computer,
        "Provider": provider.attrib.get("Name") if provider is not None else None,
        "EventData": fields,
    }


def parse_upload(filename: str, content: bytes) -> tuple[str, list[dict[str, Any]]]:
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise HTTPException(415, "Supported formats: JSON, JSONL, CSV and EVTX.")
    if suffix == ".json":
        try:
            payload = json.loads(content.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(400, f"Invalid JSON file: {exc}")
        if isinstance(payload, dict):
            payload = payload.get("events", [payload])
        if not isinstance(payload, list):
            raise HTTPException(400, "JSON must contain an array of events or an 'events' array.")
        records = payload
        source_type = "json"
    elif suffix == ".jsonl":
        records = []
        try:
            for line_no, line in enumerate(content.decode("utf-8-sig").splitlines(), 1):
                if line.strip():
                    value = json.loads(line)
                    if not isinstance(value, dict):
                        raise ValueError(f"Line {line_no} is not a JSON object")
                    records.append(value)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(400, f"Invalid JSONL file: {exc}")
        source_type = "jsonl"
    elif suffix == ".csv":
        try:
            text = content.decode("utf-8-sig")
            records = list(csv.DictReader(io.StringIO(text)))
        except UnicodeDecodeError as exc:
            raise HTTPException(400, f"CSV must be UTF-8 encoded: {exc}")
        if not records:
            raise HTTPException(400, "CSV contains no data rows.")
        source_type = "csv"
    else:
        records = []
        try:
            from Evtx.Evtx import Evtx
        except ImportError as exc:
            raise HTTPException(501, "EVTX parsing dependency is unavailable in this deployment.") from exc
        with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
            tmp.write(content)
            temp_path = tmp.name
        try:
            with Evtx(temp_path) as log:
                for record in log.records():
                    records.append(_event_data_from_windows_xml(record.xml()))
        except Exception as exc:
            raise HTTPException(400, f"Unable to parse EVTX file: {exc}")
        finally:
            os.unlink(temp_path)
        source_type = "evtx"
    if not records:
        raise HTTPException(400, "No security events were found in the uploaded file.")
    if len(records) > 50000:
        raise HTTPException(413, "A single upload is limited to 50,000 records. Split larger exports into batches.")
    if any(not isinstance(item, dict) for item in records):
        raise HTTPException(400, "Every event must be a JSON object or structured row.")
    return source_type, records


def ingest_content(
    db: Session,
    *,
    filename: str,
    content: bytes,
    media_type: str,
    user: User,
) -> tuple[IngestionBatch, int]:
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(413, f"File exceeds the {settings.max_upload_bytes // (1024 * 1024)} MB upload limit.")
    source_type, records = parse_upload(filename, content)
    source_hash = hashlib.sha256(content).hexdigest()
    batch = IngestionBatch(
        filename=Path(filename).name[:255],
        source_type=source_type,
        sha256=source_hash,
        status="processing",
        uploaded_by=user.id,
    )
    db.add(batch)
    db.flush()
    artifact = EvidenceArtifact(
        batch_id=batch.id,
        filename=Path(filename).name[:255],
        media_type=(media_type or "application/octet-stream")[:120],
        sha256=source_hash,
        size_bytes=len(content),
        content=content,
        uploaded_by=user.id,
    )
    db.add(artifact)
    accepted = 0
    duplicates = 0
    errors = 0
    # Save each normalized event in a nested transaction so one malformed duplicate does not abort the batch.
    for raw in records:
        try:
            item = normalize_event(raw, source_type=source_type, source_file_hash=source_hash)
            event = SecurityEvent(batch_id=batch.id, **item)
            try:
                with db.begin_nested():
                    db.add(event)
                    db.flush()
                accepted += 1
            except IntegrityError:
                # The savepoint rolls back only this row; continue ingesting the batch.
                duplicates += 1
        except (ValueError, TypeError, KeyError):
            errors += 1
    batch.event_count = accepted
    batch.duplicate_count = duplicates
    batch.error_count = errors
    batch.status = "completed" if accepted else "completed_with_errors"
    db.flush()
    return batch, accepted


async def ingest_upload(db: Session, file: UploadFile, user: User) -> tuple[IngestionBatch, int]:
    content = await file.read(settings.max_upload_bytes + 1)
    return ingest_content(
        db,
        filename=file.filename or "upload.json",
        content=content,
        media_type=file.content_type or "application/octet-stream",
        user=user,
    )
