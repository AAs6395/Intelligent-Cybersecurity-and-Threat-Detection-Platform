"""Incident Management & Human Approval Workflow API Routes."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.agents.workflow import run_multi_agent_investigation
from app.database.session import get_db
from app.models.entities import (
    ApprovalRequest,
    AuditLog,
    Incident,
    IncidentComment,
    IncidentTimeline,
    SecurityEvent,
    User,
)
from app.schemas.api_schemas import (
    ApprovalDecisionRequest,
    IncidentCommentRequest,
    IncidentCreateRequest,
    IncidentUpdateRequest,
)
from app.security.auth import require_permission

router = APIRouter(prefix="/incidents", tags=["Incidents"])

VALID_STATUSES = {
    "Detected",
    "Under investigation",
    "Awaiting approval",
    "Contained",
    "Resolved",
    "Closed",
    "False positive",
}


def _serialize_incident(inc: Incident, include_details: bool = False) -> dict:
    data = {
        "id": inc.id,
        "incident_code": inc.incident_code,
        "title": inc.title,
        "description": inc.description,
        "category": inc.category,
        "severity": inc.severity,
        "status": inc.status,
        "detection_confidence": inc.detection_confidence,
        "detection_method": inc.detection_method,
        "affected_assets": inc.affected_assets or [],
        "supporting_evidence": inc.supporting_evidence or [],
        "ai_recommendations": inc.ai_recommendations or [],
        "mitre_techniques": inc.mitre_techniques or [],
        "assigned_analyst_id": inc.assigned_analyst_id,
        "detected_at": inc.detected_at.isoformat(),
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
        "updated_at": inc.updated_at.isoformat(),
    }
    if include_details:
        data["comments"] = [
            {
                "id": c.id,
                "author_name": c.author_name,
                "comment": c.comment,
                "created_at": c.created_at.isoformat(),
            }
            for c in sorted(inc.comments, key=lambda x: x.created_at)
        ]
        data["timeline"] = [
            {
                "id": t.id,
                "actor": t.actor,
                "action": t.action,
                "details": t.details,
                "created_at": t.created_at.isoformat(),
            }
            for t in sorted(inc.timelines, key=lambda x: x.created_at)
        ]
    return data


@router.post("", status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:create")),
):
    code = f"INC-{datetime.now(timezone.utc).year}-{uuid.uuid4().hex[:4].upper()}"
    inc = Incident(
        incident_code=code,
        title=payload.title,
        description=payload.description,
        category=payload.category,
        severity=payload.severity,
        status="Detected",
        detection_confidence=payload.detection_confidence,
        affected_assets=payload.affected_assets,
        supporting_evidence=payload.supporting_evidence,
        assigned_analyst_id=current_user.id,
    )
    db.add(inc)
    db.flush()
    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=current_user.username,
            action="Incident Created",
            details=f"Created incident {code} with severity {payload.severity}.",
        )
    )
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action="INCIDENT_CREATE",
            resource_type="Incident",
            resource_id=inc.id,
            details=f"Created {code}",
        )
    )
    db.commit()
    db.refresh(inc)
    return _serialize_incident(inc, include_details=True)


@router.get("")
def list_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = None,
    search: Optional[str] = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:read")),
):
    q = db.query(Incident)
    if status_filter:
        q = q.filter(Incident.status == status_filter)
    if severity:
        q = q.filter(Incident.severity == severity)
    if search:
        pat = f"%{search}%"
        q = q.filter((Incident.title.ilike(pat)) | (Incident.incident_code.ilike(pat)) | (Incident.category.ilike(pat)))
    total = q.count()
    items = q.order_by(Incident.detected_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "page": page, "page_size": page_size, "items": [_serialize_incident(i) for i in items]}


@router.get("/approvals/pending")
def list_pending_approvals(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:read")),
):
    approvals = db.query(ApprovalRequest).order_by(ApprovalRequest.created_at.desc()).limit(50).all()
    return {
        "items": [
            {
                "id": a.id,
                "incident_id": a.incident_id,
                "proposed_action": a.proposed_action,
                "justification": a.justification,
                "requested_by": a.requested_by,
                "status": a.status,
                "review_note": a.review_note,
                "created_at": a.created_at.isoformat(),
                "reviewed_at": a.reviewed_at.isoformat() if a.reviewed_at else None,
            }
            for a in approvals
        ]
    }


@router.get("/{incident_id}")
def get_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:read")),
):
    inc = db.query(Incident).filter((Incident.id == incident_id) | (Incident.incident_code == incident_id)).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    data = _serialize_incident(inc, include_details=True)
    events = db.query(SecurityEvent).filter(SecurityEvent.incident_id == inc.id).all()
    data["related_events"] = [
        {
            "id": e.id,
            "event_id": e.event_id,
            "timestamp": e.timestamp.isoformat(),
            "event_source": e.event_source,
            "severity": e.severity,
            "description": e.description,
        }
        for e in events
    ]
    approvals = db.query(ApprovalRequest).filter(ApprovalRequest.incident_id == inc.id).all()
    data["approvals"] = [
        {
            "id": a.id,
            "proposed_action": a.proposed_action,
            "justification": a.justification,
            "status": a.status,
            "requested_by": a.requested_by,
            "review_note": a.review_note,
            "created_at": a.created_at.isoformat(),
        }
        for a in approvals
    ]
    return data


@router.patch("/{incident_id}")
def update_incident(
    incident_id: str,
    payload: IncidentUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:update")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    changes = []
    if payload.status:
        if payload.status not in VALID_STATUSES:
            raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of {sorted(VALID_STATUSES)}")
        inc.status = payload.status
        changes.append(f"status->{payload.status}")
        if payload.status in {"Resolved", "Closed"} and not inc.resolved_at:
            inc.resolved_at = datetime.now(timezone.utc)
    if payload.severity:
        inc.severity = payload.severity
        changes.append(f"severity->{payload.severity}")
    if payload.assigned_analyst_id:
        inc.assigned_analyst_id = payload.assigned_analyst_id
        changes.append("reassigned")

    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=current_user.username,
            action="Incident Updated",
            details=f"{', '.join(changes) or 'Updated'}. {payload.note or ''}".strip(),
        )
    )
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action="INCIDENT_UPDATE",
            resource_type="Incident",
            resource_id=inc.id,
            details=f"Updated {inc.incident_code}: {', '.join(changes)}",
        )
    )
    db.commit()
    db.refresh(inc)
    return _serialize_incident(inc, include_details=True)


@router.post("/{incident_id}/investigate")
def investigate_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:investigate")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    result = run_multi_agent_investigation(
        db=db,
        incident_id=inc.id,
        event_description=f"{inc.title}. {inc.description}",
        requested_by=current_user.full_name,
    )
    inc.status = "Awaiting approval" if inc.severity in {"High", "Critical"} else "Under investigation"
    recs = result.get("final_report", {}).get("recommendations", [])
    if recs:
        inc.ai_recommendations = recs
    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor="Multi-Agent Supervisor",
            action="AI Investigation Completed",
            details=f"Executed {result['steps_executed']} agent steps (run {result['workflow_run_id'][:8]}).",
        )
    )
    db.commit()
    return {"incident": _serialize_incident(inc, include_details=True), "agent_workflow": result}


@router.post("/{incident_id}/approve")
def approve_incident_action(
    incident_id: str,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:approve")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    req = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.incident_id == inc.id, ApprovalRequest.status == "Pending")
        .order_by(ApprovalRequest.created_at.desc())
        .first()
    )
    if not req:
        req = ApprovalRequest(
            incident_id=inc.id,
            proposed_action=payload.proposed_action or "Defensive containment review",
            justification=payload.justification or "Administrator manual review",
            requested_by=current_user.full_name,
            status="Pending",
        )
        db.add(req)
        db.flush()

    req.status = payload.decision
    req.reviewed_by = current_user.id
    req.review_note = payload.review_note
    req.reviewed_at = datetime.now(timezone.utc)

    if payload.decision == "Approved":
        inc.status = "Contained"

    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=current_user.username,
            action=f"Response {payload.decision}",
            details=f"Action '{req.proposed_action}' {payload.decision.lower()}. Note: {payload.review_note}",
        )
    )
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action=f"RESPONSE_{payload.decision.upper()}",
            resource_type="ApprovalRequest",
            resource_id=req.id,
            details=f"{inc.incident_code}: {req.proposed_action}",
        )
    )
    db.commit()
    return {"incident_id": inc.id, "incident_status": inc.status, "approval_status": req.status}


@router.post("/{incident_id}/comments", status_code=status.HTTP_201_CREATED)
def add_comment(
    incident_id: str,
    payload: IncidentCommentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:comment")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    c = IncidentComment(
        incident_id=inc.id,
        author_id=current_user.id,
        author_name=current_user.full_name,
        comment=payload.comment,
    )
    db.add(c)
    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=current_user.username,
            action="Comment Added",
            details=payload.comment[:160],
        )
    )
    db.commit()
    db.refresh(c)
    return {
        "id": c.id,
        "author_name": c.author_name,
        "comment": c.comment,
        "created_at": c.created_at.isoformat(),
    }
