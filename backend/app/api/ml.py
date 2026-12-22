"""Machine Learning, Deep Learning & Explainable AI API Routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import (
    EmailAnalysisRecord,
    LoginEvent,
    ModelEvaluationResult,
    ModelPrediction,
    ModelVersion,
    NetworkTrafficRecord,
    SecurityAlert,
    User,
)
from app.schemas.api_schemas import LoginAnomalyRequest, NetworkFlowRequest, PhishingEmailRequest
from app.security.auth import require_permission
from app.services.ml_service import ml_service

router = APIRouter(prefix="/ml", tags=["Machine Learning"])
settings = get_settings()


@router.post("/network-anomaly")
def detect_network_anomaly(
    payload: NetworkFlowRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ml:predict")),
):
    data = payload.model_dump()
    result = ml_service.predict_network_anomaly(data)

    db.add(
        NetworkTrafficRecord(
            source_ip=payload.source_ip,
            destination_ip=payload.destination_ip,
            duration=payload.duration,
            protocol_type=payload.protocol_type,
            src_port=payload.src_port,
            dst_port=payload.dst_port,
            packet_count=payload.packet_count,
            packet_size=payload.packet_size,
            bytes_transferred=payload.bytes_transferred,
            connection_frequency=payload.connection_frequency,
            failed_connection_count=payload.failed_connection_count,
            traffic_rate=payload.traffic_rate,
            anomaly_score=result["anomaly_score"],
            is_anomaly=result["is_anomaly"],
            explanation=result["top_contributing_features"],
            created_by=current_user.id,
        )
    )
    db.add(
        ModelPrediction(
            module_name="network_anomaly",
            model_name=result["detection_method"],
            predicted_label="Anomaly" if result["is_anomaly"] else "Normal",
            confidence=result["anomaly_score"],
            explanation=result["top_contributing_features"],
            user_id=current_user.id,
        )
    )
    if result["is_anomaly"]:
        db.add(
            SecurityAlert(
                title=f"Network Anomaly Detected from {payload.source_ip}",
                category="Network Anomaly",
                severity=result["severity_assessment"]["severity"],
                status="Open",
                confidence_score=result["anomaly_score"],
                source_identifier=payload.source_ip,
                detection_method=result["detection_method"],
                description="; ".join(result["reasons"]),
            )
        )
    db.commit()
    return result


@router.post("/intrusion-detection")
def classify_intrusion(
    payload: NetworkFlowRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ml:predict")),
):
    data = payload.model_dump()
    result = ml_service.predict_intrusion(data)

    db.add(
        NetworkTrafficRecord(
            source_ip=payload.source_ip,
            destination_ip=payload.destination_ip,
            duration=payload.duration,
            protocol_type=payload.protocol_type,
            src_port=payload.src_port,
            dst_port=payload.dst_port,
            packet_count=payload.packet_count,
            packet_size=payload.packet_size,
            bytes_transferred=payload.bytes_transferred,
            connection_frequency=payload.connection_frequency,
            failed_connection_count=payload.failed_connection_count,
            traffic_rate=payload.traffic_rate,
            predicted_category=result["predicted_category"],
            confidence=result["confidence"],
            is_anomaly=result["predicted_category"] != "Normal traffic",
            explanation=result["top_contributing_features"],
            created_by=current_user.id,
        )
    )
    db.add(
        ModelPrediction(
            module_name="intrusion_classification",
            model_name=result["model_name"],
            predicted_label=result["predicted_category"],
            confidence=result["confidence"],
            explanation=result["top_contributing_features"],
            user_id=current_user.id,
        )
    )
    db.commit()
    return result


@router.post("/phishing-detection")
def detect_phishing(
    payload: PhishingEmailRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ml:predict")),
):
    result = ml_service.predict_phishing(payload.model_dump())
    db.add(
        EmailAnalysisRecord(
            sender=payload.sender,
            reply_to_domain=payload.reply_to_domain,
            subject=payload.subject,
            body_excerpt=payload.body[:1000],
            attachment_ext=payload.attachment_ext,
            prediction=result["prediction"],
            phishing_probability=result["phishing_probability"],
            indicators=result["indicators"],
            analyzed_by=current_user.id,
        )
    )
    db.add(
        ModelPrediction(
            module_name="phishing_detection",
            model_name=result["model_name"],
            predicted_label=result["prediction"],
            confidence=result["phishing_probability"],
            explanation=result["indicators"],
            user_id=current_user.id,
        )
    )
    if result["prediction"] != "Legitimate":
        db.add(
            SecurityAlert(
                title=f"{result['prediction']}: {payload.subject[:80]}",
                category="Phishing",
                severity="Critical" if result["prediction"] == "Potential phishing" else "Medium",
                status="Open",
                confidence_score=result["phishing_probability"],
                source_identifier=payload.sender,
                detection_method=result["model_name"],
                description="; ".join(result["indicators"]),
            )
        )
    db.commit()
    return result


@router.post("/login-anomaly")
def detect_login_anomaly(
    payload: LoginAnomalyRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ml:predict")),
):
    result = ml_service.predict_login_anomaly(payload.model_dump())
    db.add(
        LoginEvent(
            username_target=payload.username_target,
            source_ip=payload.source_ip,
            failed_attempts_10m=payload.failed_attempts_10m,
            login_hour=payload.login_hour,
            is_new_device=payload.is_new_device,
            geo_distance_km=payload.geo_distance_km,
            session_duration_min=payload.session_duration_min,
            login_frequency_24h=payload.login_frequency_24h,
            is_vpn_known=payload.is_vpn_known,
            anomaly_score=result["anomaly_score"],
            risk_verdict=result["risk_verdict"],
            reasons=result["reasons"],
        )
    )
    db.add(
        ModelPrediction(
            module_name="login_anomaly",
            model_name=result["detection_method"],
            predicted_label=result["risk_verdict"],
            confidence=result["anomaly_score"],
            explanation=result["reasons"],
            user_id=current_user.id,
        )
    )
    db.commit()
    return result


@router.get("/models")
def list_models(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("analytics:read")),
):
    versions = db.query(ModelVersion).all()
    return {
        "models": [
            {
                "id": v.id,
                "module_name": v.module_name,
                "algorithm": v.algorithm,
                "version": v.version,
                "dataset_source": v.dataset_source,
                "is_active": v.is_active,
                "artifact_path": v.artifact_path,
                "created_at": v.created_at.isoformat(),
            }
            for v in versions
        ]
    }


@router.get("/metrics")
def get_ml_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("analytics:read")),
):
    ml_service.ensure_loaded()
    rows = (
        db.query(ModelVersion, ModelEvaluationResult)
        .join(ModelEvaluationResult, ModelEvaluationResult.model_version_id == ModelVersion.id)
        .all()
    )
    records = [
        {
            "module_name": mv.module_name,
            "algorithm": mv.algorithm,
            "version": mv.version,
            "is_active": mv.is_active,
            "dataset_source": mv.dataset_source,
            "accuracy": ev.accuracy,
            "precision": ev.precision,
            "recall": ev.recall,
            "f1_score": ev.f1_score,
            "macro_f1": ev.macro_f1,
            "roc_auc": ev.roc_auc,
            "pr_auc": ev.pr_auc,
            "false_positive_rate": ev.false_positive_rate,
            "false_negative_rate": ev.false_negative_rate,
            "latency_ms": ev.latency_ms,
            "confusion_matrix": ev.confusion_matrix,
        }
        for mv, ev in rows
    ]
    return {"metadata": ml_service.metadata, "evaluations": records}


@router.get("/charts/{filename}")
def get_evaluation_chart(filename: str):
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(status_code=400, detail="Invalid filename")
    path = settings.charts_dir / filename
    if not path.exists():
        raise HTTPException(status_code=404, detail="Chart not found")
    return FileResponse(path)
