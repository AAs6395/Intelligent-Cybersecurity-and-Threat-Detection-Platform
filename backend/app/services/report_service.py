"""
CyberShield AI - Automated Security Report Generator.
Supports Individual Incident Reports & Periodic Summary Reports exported as PDF, Markdown, JSON, and CSV.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from sqlalchemy.orm import Session

from app.models.entities import Incident, IncidentTimeline, ModelPrediction, SecurityEvent, SecurityReport
from app.rag.rag_service import rag_service


def build_incident_report_payload(db: Session, incident: Incident) -> Dict[str, Any]:
    timelines = (
        db.query(IncidentTimeline)
        .filter(IncidentTimeline.incident_id == incident.id)
        .order_by(IncidentTimeline.created_at.asc())
        .all()
    )
    events = db.query(SecurityEvent).filter(SecurityEvent.incident_id == incident.id).all()
    rag_res = rag_service.search(db, f"{incident.category} {incident.title}", top_k=3, use_hybrid=True)

    timeline_entries = [
        f"{t.created_at.isoformat()} | {t.actor} | {t.action}: {t.details}" for t in timelines
    ] or [f"{incident.detected_at.isoformat()} | System | Detected: {incident.description}"]

    citations = [
        {"title": r["title"], "category": r["category"], "excerpt": r["compressed_excerpt"]}
        for r in rag_res.get("results", [])
    ]

    payload = {
        "report_metadata": {
            "incident_code": incident.incident_code,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "status": incident.status,
        },
        "1_executive_summary": (
            f"Incident {incident.incident_code} ({incident.severity} severity) was detected in category "
            f"'{incident.category}' with {incident.detection_confidence*100:.1f}% model/correlation confidence. "
            f"Current status: {incident.status}."
        ),
        "2_incident_description": incident.description,
        "3_detection_method": incident.detection_method,
        "4_incident_timeline": timeline_entries,
        "5_affected_assets": incident.affected_assets or ["Unspecified Asset"],
        "6_supporting_evidence": incident.supporting_evidence or [e.description for e in events],
        "7_ml_prediction_results": {
            "category": incident.category,
            "confidence": incident.detection_confidence,
            "related_event_count": len(events),
        },
        "8_risk_assessment": {
            "severity": incident.severity,
            "human_approval_required": incident.severity in {"High", "Critical"},
            "impact_note": "Potential service disruption or credential exposure if unmitigated; verify with raw logs.",
        },
        "9_recommended_defensive_actions": incident.ai_recommendations or [
            "Validate telemetry indicators against authorized change windows.",
            "Apply containment controls only after Security Administrator approval.",
        ],
        "10_security_framework_references": incident.mitre_techniques or ["NIST CSF DE.AE / RS.MI", "MITRE ATT&CK"],
        "11_source_citations": citations,
        "12_incident_status": incident.status,
        "13_conclusion": (
            "Investigation should continue following NIST SP 800-61 containment and recovery procedures "
            "with documented human oversight for high-impact changes."
        ),
    }
    return payload


def build_periodic_summary_payload(db: Session) -> Dict[str, Any]:
    total_events = db.query(SecurityEvent).count()
    incidents = db.query(Incident).order_by(Incident.detected_at.desc()).limit(25).all()
    preds = db.query(ModelPrediction).count()

    sev_counts: Dict[str, int] = {}
    status_counts: Dict[str, int] = {}
    for inc in incidents:
        sev_counts[inc.severity] = sev_counts.get(inc.severity, 0) + 1
        status_counts[inc.status] = status_counts.get(inc.status, 0) + 1

    return {
        "report_metadata": {
            "report_type": "periodic_summary",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
        "1_executive_summary": f"Periodic SOC summary covering {total_events} stored security events, {len(incidents)} recent incidents, and {preds} ML predictions.",
        "2_incident_description": "Aggregated defensive posture and incident resolution summary.",
        "3_detection_method": "Multi-layer ML Anomaly Detection, Intrusion Classification, Phishing NLP, Login Anomaly, and Log Correlation.",
        "4_incident_timeline": [f"{i.detected_at.isoformat()} | {i.incident_code} ({i.severity}) - {i.title}" for i in incidents[:10]],
        "5_affected_assets": sorted({a for i in incidents for a in (i.affected_assets or [])}),
        "6_supporting_evidence": [f"Severity breakdown: {sev_counts}", f"Status breakdown: {status_counts}"],
        "7_ml_prediction_results": {"total_logged_predictions": preds},
        "8_risk_assessment": {"severity_distribution": sev_counts},
        "9_recommended_defensive_actions": [
            "Prioritize open Critical and High incidents awaiting administrator approval.",
            "Review false-positive incidents to tune detection thresholds.",
        ],
        "10_security_framework_references": ["NIST CSF 2.0 (GV, ID, PR, DE, RS, RC)", "MITRE ATT&CK", "OWASP Top 10"],
        "11_source_citations": [],
        "12_incident_status": status_counts,
        "13_conclusion": "Continue continuous monitoring and periodic model & RAG evaluation.",
    }


def render_report_markdown(title: str, payload: Dict[str, Any]) -> str:
    lines = [f"# {title}", ""]
    for key, val in payload.items():
        heading = key.replace("_", " ").title()
        lines.append(f"## {heading}")
        if isinstance(val, list):
            for item in val:
                lines.append(f"- {json.dumps(item) if isinstance(item, dict) else item}")
        elif isinstance(val, dict):
            lines.append("```json")
            lines.append(json.dumps(val, indent=2))
            lines.append("```")
        else:
            lines.append(str(val))
        lines.append("")
    return "\n".join(lines)


def render_report_pdf_bytes(title: str, payload: Dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter)
    styles = getSampleStyleSheet()
    story = [Paragraph(f"<b>CyberShield AI - {title}</b>", styles["Title"]), Spacer(1, 12)]

    for key, val in payload.items():
        heading = key.replace("_", " ").title()
        story.append(Paragraph(f"<b>{heading}</b>", styles["Heading3"]))
        if isinstance(val, list):
            for item in val:
                txt = json.dumps(item) if isinstance(item, dict) else str(item)
                story.append(Paragraph(f"• {txt.replace('<', '&lt;').replace('>', '&gt;')}", styles["BodyText"]))
        elif isinstance(val, dict):
            for dk, dv in val.items():
                story.append(Paragraph(f"<b>{dk}:</b> {str(dv).replace('<', '&lt;').replace('>', '&gt;')}", styles["BodyText"]))
        else:
            story.append(Paragraph(str(val).replace("<", "&lt;").replace(">", "&gt;"), styles["BodyText"]))
        story.append(Spacer(1, 8))

    doc.build(story)
    return buf.getvalue()


def render_events_csv(db: Session, incident_id: Optional[str] = None) -> str:
    query = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc())
    if incident_id:
        query = query.filter(SecurityEvent.incident_id == incident_id)
    events = query.limit(500).all()

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        ["event_id", "timestamp", "event_source", "event_category", "severity", "source_identifier", "destination_identifier", "detection_method", "confidence_score", "incident_id", "description"]
    )
    for e in events:
        writer.writerow(
            [e.event_id, e.timestamp.isoformat(), e.event_source, e.event_category, e.severity, e.source_identifier, e.destination_identifier, e.detection_method, e.confidence_score, e.incident_id or "", e.description]
        )
    return out.getvalue()


def create_and_save_report(
    db: Session,
    report_type: str,
    incident_id: Optional[str],
    title: Optional[str],
    user_id: Optional[str],
) -> SecurityReport:
    if report_type == "incident":
        if not incident_id:
            raise ValueError("incident_id is required for incident reports")
        inc = db.query(Incident).filter(Incident.id == incident_id).first()
        if not inc:
            raise ValueError("Incident not found")
        payload = build_incident_report_payload(db, inc)
        rep_title = title or f"Incident Report - {inc.incident_code}: {inc.title}"
    else:
        payload = build_periodic_summary_payload(db)
        rep_title = title or f"CyberShield AI Periodic Security Summary ({datetime.now(timezone.utc).strftime('%Y-%m-%d')})"

    md_text = render_report_markdown(rep_title, payload)
    rep = SecurityReport(
        title=rep_title,
        report_type=report_type,
        incident_id=incident_id,
        content_markdown=md_text,
        content_json=payload,
        generated_by=user_id,
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)
    return rep
