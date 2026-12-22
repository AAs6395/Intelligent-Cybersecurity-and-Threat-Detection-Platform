"""Analytics, Reports, Administration, Audit Logs & Simulator API Routes."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import (
    AuditLog,
    EmailAnalysisRecord,
    Incident,
    LoginEvent,
    ModelPrediction,
    NetworkTrafficRecord,
    Role,
    SecurityAlert,
    SecurityEvent,
    SecurityReport,
    User,
)
from app.schemas.api_schemas import ReportGenerateRequest, ThresholdConfigRequest, UserRoleUpdateRequest
from app.security.auth import require_permission
from app.services.ml_service import ml_service
from app.services.report_service import (
    create_and_save_report,
    render_events_csv,
    render_report_pdf_bytes,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from simulator.event_simulator import simulator_controller  # noqa: E402

router = APIRouter(tags=["Analytics, Reports & Admin"])
settings = get_settings()


@router.get("/analytics/overview")
def analytics_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("analytics:read")),
):
    total_events = db.query(SecurityEvent).count()
    active_alerts = db.query(SecurityAlert).filter(SecurityAlert.status.in_(["Open", "Escalated"])).count()
    critical_incidents = db.query(Incident).filter(Incident.severity == "Critical", ~Incident.status.in_(["Resolved", "Closed", "False positive"])).count()
    resolved_incidents = db.query(Incident).filter(Incident.status.in_(["Resolved", "Closed"])).count()
    false_pos = db.query(Incident).filter(Incident.status == "False positive").count()
    total_incidents = db.query(Incident).count()

    suspicious_network = db.query(NetworkTrafficRecord).filter(NetworkTrafficRecord.is_anomaly.is_(True)).count()
    phishing_emails = db.query(EmailAnalysisRecord).filter(EmailAnalysisRecord.prediction != "Legitimate").count()
    failed_logins = db.query(LoginEvent).filter(LoginEvent.risk_verdict != "Normal").count() + db.query(SecurityEvent).filter(SecurityEvent.event_category.ilike("%Brute-force%")).count()

    resolved_rows = db.query(Incident).filter(Incident.resolved_at.isnot(None)).all()
    if resolved_rows:
        avg_hours = sum(
            max(0.1, (r.resolved_at - r.detected_at).total_seconds() / 3600.0) for r in resolved_rows
        ) / len(resolved_rows)
    else:
        avg_hours = 0.0

    sev_rows = db.query(SecurityEvent.severity, func.count(SecurityEvent.id)).group_by(SecurityEvent.severity).all()
    severity_distribution = {sev: cnt for sev, cnt in sev_rows}

    cat_rows = db.query(Incident.category, func.count(Incident.id)).group_by(Incident.category).all()
    category_distribution = [{"category": c, "count": cnt} for c, cnt in cat_rows]

    recent_incidents = db.query(Incident).order_by(Incident.detected_at.desc()).limit(6).all()

    return {
        "kpis": {
            "total_security_events": total_events,
            "active_security_alerts": active_alerts,
            "critical_incidents": critical_incidents,
            "resolved_incidents": resolved_incidents,
            "suspicious_network_connections": suspicious_network,
            "potential_phishing_emails": phishing_emails,
            "failed_or_anomalous_logins": failed_logins,
            "avg_response_time_hours": round(avg_hours, 2),
            "false_positive_rate": round(false_pos / max(total_incidents, 1), 4),
        },
        "severity_distribution": [
            {"severity": k, "count": severity_distribution.get(k, 0)}
            for k in ["Critical", "High", "Medium", "Low", "Informational"]
        ],
        "category_distribution": category_distribution,
        "recent_incidents": [
            {
                "id": i.id,
                "incident_code": i.incident_code,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "category": i.category,
                "detection_confidence": i.detection_confidence,
                "detected_at": i.detected_at.isoformat(),
            }
            for i in recent_incidents
        ],
        "data_label": "Actual stored database metrics + clearly labelled [DEMO]/[SIMULATED] baseline telemetry",
    }


@router.get("/analytics/threats")
def analytics_threats(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("analytics:read")),
):
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc()).limit(300).all()
    preds = db.query(ModelPrediction).order_by(ModelPrediction.created_at.desc()).limit(200).all()

    buckets: Dict[str, Dict[str, int]] = {}
    for e in events:
        day = e.timestamp.strftime("%Y-%m-%d %H:00")
        b = buckets.setdefault(day, {"time": day, "total": 0, "high_critical": 0})
        b["total"] += 1
        if e.severity in {"High", "Critical"}:
            b["high_critical"] += 1

    conf_bins = {"0.0-0.4": 0, "0.4-0.6": 0, "0.6-0.8": 0, "0.8-1.0": 0}
    for p in preds:
        c = p.confidence
        if c < 0.4:
            conf_bins["0.0-0.4"] += 1
        elif c < 0.6:
            conf_bins["0.4-0.6"] += 1
        elif c < 0.8:
            conf_bins["0.6-0.8"] += 1
        else:
            conf_bins["0.8-1.0"] += 1

    return {
        "event_trends": list(buckets.values())[-24:],
        "confidence_distribution": [{"range": k, "count": v} for k, v in conf_bins.items()],
    }


@router.get("/analytics/models")
def analytics_models(
    current_user: User = Depends(require_permission("analytics:read")),
):
    ml_service.ensure_loaded()
    return ml_service.metadata


@router.post("/reports/generate")
def generate_report(
    payload: ReportGenerateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("reports:generate")),
):
    try:
        rep = create_and_save_report(
            db=db,
            report_type=payload.report_type,
            incident_id=payload.incident_id,
            title=payload.title,
            user_id=current_user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action="REPORT_GENERATE",
            resource_type="SecurityReport",
            resource_id=rep.id,
            details=f"Generated {payload.report_type} report '{rep.title}'",
        )
    )
    db.commit()
    return {
        "id": rep.id,
        "title": rep.title,
        "report_type": rep.report_type,
        "incident_id": rep.incident_id,
        "created_at": rep.created_at.isoformat(),
        "content_json": rep.content_json,
    }


@router.get("/reports")
def list_reports(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("reports:read")),
):
    reps = db.query(SecurityReport).order_by(SecurityReport.created_at.desc()).limit(50).all()
    return {
        "items": [
            {
                "id": r.id,
                "title": r.title,
                "report_type": r.report_type,
                "incident_id": r.incident_id,
                "created_at": r.created_at.isoformat(),
            }
            for r in reps
        ]
    }


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    fmt: str = Query(default="pdf", pattern="^(pdf|markdown|json|csv)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("reports:read")),
):
    rep = db.query(SecurityReport).filter(SecurityReport.id == report_id).first()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")

    if fmt == "markdown":
        return Response(
            content=rep.content_markdown,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="report_{rep.id[:8]}.md"'},
        )
    if fmt == "json":
        return Response(
            content=json.dumps(rep.content_json, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="report_{rep.id[:8]}.json"'},
        )
    if fmt == "csv":
        csv_text = render_events_csv(db, incident_id=rep.incident_id)
        return Response(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="events_{rep.id[:8]}.csv"'},
        )
    pdf_bytes = render_report_pdf_bytes(rep.title, rep.content_json)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="report_{rep.id[:8]}.pdf"'},
    )


# --- Admin, Audit & Settings ---
@router.get("/admin/users")
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("users:manage")),
):
    users = db.query(User).order_by(User.created_at.desc()).all()
    return {
        "items": [
            {
                "id": u.id,
                "email": u.email,
                "username": u.username,
                "full_name": u.full_name,
                "role": u.role.name if u.role else "Unknown",
                "is_active": u.is_active,
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            }
            for u in users
        ]
    }


@router.patch("/admin/users/{user_id}")
def update_user_role(
    user_id: str,
    payload: UserRoleUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("users:manage")),
):
    usr = db.query(User).filter(User.id == user_id).first()
    if not usr:
        raise HTTPException(status_code=404, detail="User not found")
    role = db.query(Role).filter(Role.name == payload.role_name).first()
    if not role:
        raise HTTPException(status_code=400, detail="Role not found")
    usr.role_id = role.id
    if payload.is_active is not None:
        usr.is_active = payload.is_active
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action="USER_ROLE_UPDATE",
            resource_type="User",
            resource_id=usr.id,
            details=f"Updated {usr.username} to role={role.name}, active={usr.is_active}",
        )
    )
    db.commit()
    return {"id": usr.id, "role": role.name, "is_active": usr.is_active}


@router.get("/admin/audit-logs")
def get_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("audit:read")),
):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    return {
        "items": [
            {
                "id": l.id,
                "actor_username": l.actor_username,
                "actor_role": l.actor_role,
                "action": l.action,
                "resource_type": l.resource_type,
                "resource_id": l.resource_id,
                "status": l.status,
                "details": l.details,
                "created_at": l.created_at.isoformat(),
            }
            for l in logs
        ]
    }


@router.get("/admin/settings")
def get_detection_settings(
    current_user: User = Depends(require_permission("events:read")),
):
    return {
        **ml_service.thresholds,
        "llm_provider": settings.LLM_PROVIDER,
    }


@router.put("/admin/settings")
def update_detection_settings(
    payload: ThresholdConfigRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("settings:manage")),
):
    ml_service.thresholds["anomaly_threshold"] = payload.anomaly_threshold
    ml_service.thresholds["phishing_threshold"] = payload.phishing_threshold
    ml_service.thresholds["failed_login_threshold"] = payload.failed_login_threshold
    ml_service.thresholds["enable_deep_learning"] = payload.enable_deep_learning
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action="SETTINGS_UPDATE",
            resource_type="DetectionThresholds",
            details=f"Updated thresholds: anomaly={payload.anomaly_threshold}, phishing={payload.phishing_threshold}",
        )
    )
    db.commit()
    return ml_service.thresholds


# --- Controlled Simulator Endpoints ---
@router.get("/simulator/status")
def simulator_status(current_user: User = Depends(require_permission("events:read"))):
    return simulator_controller.status()


@router.post("/simulator/start")
async def simulator_start(current_user: User = Depends(require_permission("events:read"))):
    return simulator_controller.start()


@router.post("/simulator/pause")
async def simulator_pause(current_user: User = Depends(require_permission("events:read"))):
    return simulator_controller.pause()


@router.post("/simulator/stop")
async def simulator_stop(current_user: User = Depends(require_permission("events:read"))):
    return simulator_controller.stop()


@router.post("/simulator/step")
async def simulator_step(current_user: User = Depends(require_permission("events:read"))):
    from app.services.ws_manager import ws_manager

    msg = simulator_controller.generate_single_event()
    await ws_manager.broadcast(msg)
    return msg
