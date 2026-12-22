"""Security Events, Log Upload & Alerts API Routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import AuditLog, SecurityAlert, SecurityEvent, User
from app.security.auth import require_permission
from app.services.log_service import ingest_and_correlate_logs, parse_uploaded_logs

router = APIRouter(tags=["Security Events & Alerts"])
settings = get_settings()

ALLOWED_LOG_EXTENSIONS = {"json", "csv", "txt", "log"}


@router.post("/events/upload")
async def upload_security_logs(
    file: UploadFile = File(...),
    event_source: str = Form(default="server"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("events:upload")),
):
    filename = file.filename or "uploaded.log"
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if ext not in ALLOWED_LOG_EXTENSIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported log file type '.{ext}'. Allowed: json, csv, txt, log")

    raw_bytes = await file.read()
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds {settings.MAX_UPLOAD_SIZE_MB} MB limit")

    text = raw_bytes.decode("utf-8", errors="ignore")
    parsed = parse_uploaded_logs(text, filename, default_source=event_source)
    if not parsed:
        raise HTTPException(status_code=400, detail="No valid log entries found in uploaded file")

    summary = ingest_and_correlate_logs(db, parsed, is_simulated=False)
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action="LOG_UPLOAD",
            resource_type="SecurityEvent",
            details=f"Uploaded {filename}: {summary['inserted_count']} inserted, {summary['incidents_created']} incidents correlated",
        )
    )
    db.commit()
    return summary


@router.get("/events")
def list_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: Optional[str] = None,
    event_source: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("events:read")),
):
    query = db.query(SecurityEvent)
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if event_source:
        query = query.filter(SecurityEvent.event_source == event_source)
    if search:
        like_pat = f"%{search}%"
        query = query.filter(
            (SecurityEvent.description.ilike(like_pat))
            | (SecurityEvent.source_identifier.ilike(like_pat))
            | (SecurityEvent.event_category.ilike(like_pat))
        )

    total = query.count()
    items = (
        query.order_by(SecurityEvent.timestamp.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": e.id,
                "event_id": e.event_id,
                "timestamp": e.timestamp.isoformat(),
                "event_source": e.event_source,
                "event_category": e.event_category,
                "severity": e.severity,
                "source_identifier": e.source_identifier,
                "destination_identifier": e.destination_identifier,
                "description": e.description,
                "detection_method": e.detection_method,
                "confidence_score": e.confidence_score,
                "incident_id": e.incident_id,
                "is_simulated": e.is_simulated,
            }
            for e in items
        ],
    }


@router.get("/events/{event_id}")
def get_event_detail(
    event_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("events:read")),
):
    ev = db.query(SecurityEvent).filter((SecurityEvent.id == event_id) | (SecurityEvent.event_id == event_id)).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Security event not found")
    return {
        "id": ev.id,
        "event_id": ev.event_id,
        "timestamp": ev.timestamp.isoformat(),
        "event_source": ev.event_source,
        "event_category": ev.event_category,
        "severity": ev.severity,
        "source_identifier": ev.source_identifier,
        "destination_identifier": ev.destination_identifier,
        "description": ev.description,
        "detection_method": ev.detection_method,
        "confidence_score": ev.confidence_score,
        "incident_id": ev.incident_id,
        "is_simulated": ev.is_simulated,
        "extra_metadata": ev.extra_metadata,
    }


@router.get("/alerts")
def list_alerts(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts:read")),
):
    q = db.query(SecurityAlert)
    if status_filter:
        q = q.filter(SecurityAlert.status == status_filter)
    if severity:
        q = q.filter(SecurityAlert.severity == severity)
    alerts = q.order_by(SecurityAlert.created_at.desc()).limit(limit).all()
    return {
        "items": [
            {
                "id": a.id,
                "title": a.title,
                "category": a.category,
                "severity": a.severity,
                "status": a.status,
                "confidence_score": a.confidence_score,
                "source_identifier": a.source_identifier,
                "detection_method": a.detection_method,
                "description": a.description,
                "incident_id": a.incident_id,
                "is_simulated": a.is_simulated,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ]
    }


@router.patch("/alerts/{alert_id}")
def update_alert_status(
    alert_id: str,
    status_val: str = Query(..., alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:update")),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = status_val
    db.commit()
    return {"id": alert.id, "status": alert.status}
