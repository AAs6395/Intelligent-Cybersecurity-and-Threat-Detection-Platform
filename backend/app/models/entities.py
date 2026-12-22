"""
CyberShield AI - Complete Relational Database Schema (26 Tables).
Compatible with PostgreSQL (Docker/Prod) and SQLite (Local Dev/Test).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.database.session import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


role_permissions_table = Table(
    "role_permissions",
    Base.metadata,
    Column("role_id", String(36), ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
    Column("permission_id", String(36), ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True),
)


class Role(Base):
    __tablename__ = "roles"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(64), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    users = relationship("User", back_populates="role")
    permissions = relationship("Permission", secondary=role_permissions_table, back_populates="roles")


class Permission(Base):
    __tablename__ = "permissions"

    id = Column(String(36), primary_key=True, default=_uuid)
    code = Column(String(80), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    roles = relationship("Role", secondary=role_permissions_table, back_populates="permissions")


class User(Base):
    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=_uuid)
    email = Column(String(255), unique=True, nullable=False, index=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    password_hash = Column(String(255), nullable=False)
    role_id = Column(String(36), ForeignKey("roles.id"), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    role = relationship("Role", back_populates="users")


class Asset(Base):
    __tablename__ = "assets"

    id = Column(String(36), primary_key=True, default=_uuid)
    hostname = Column(String(120), unique=True, nullable=False, index=True)
    ip_address = Column(String(64), nullable=False, index=True)
    asset_type = Column(String(50), nullable=False)  # server, workstation, firewall, database, gateway
    criticality = Column(String(20), nullable=False, default="Medium")  # Low, Medium, High, Critical
    owner_team = Column(String(80), nullable=True)
    environment = Column(String(40), nullable=False, default="production")
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(String(36), primary_key=True, default=_uuid)
    event_id = Column(String(64), unique=True, nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    event_source = Column(String(64), nullable=False, index=True)  # auth, app, firewall, server, network, cloud
    event_category = Column(String(80), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="Informational", index=True)
    source_identifier = Column(String(128), nullable=False, index=True)
    destination_identifier = Column(String(128), nullable=False, default="internal-soc")
    description = Column(Text, nullable=False)
    detection_method = Column(String(80), nullable=False, default="Log Parser")
    confidence_score = Column(Float, nullable=False, default=0.5)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    raw_hash = Column(String(64), nullable=True, index=True)
    is_simulated = Column(Boolean, default=False, nullable=False)
    extra_metadata = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    incident = relationship("Incident", back_populates="events")


class NetworkTrafficRecord(Base):
    __tablename__ = "network_traffic_records"

    id = Column(String(36), primary_key=True, default=_uuid)
    timestamp = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    source_ip = Column(String(64), nullable=False, index=True)
    destination_ip = Column(String(64), nullable=False, index=True)
    duration = Column(Float, nullable=False)
    protocol_type = Column(String(16), nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    packet_count = Column(Integer, nullable=False)
    packet_size = Column(Float, nullable=False)
    bytes_transferred = Column(Float, nullable=False)
    connection_frequency = Column(Float, nullable=False)
    failed_connection_count = Column(Integer, nullable=False)
    traffic_rate = Column(Float, nullable=False)
    anomaly_score = Column(Float, nullable=True)
    is_anomaly = Column(Boolean, default=False, nullable=False)
    predicted_category = Column(String(80), nullable=True)
    confidence = Column(Float, nullable=True)
    explanation = Column(JSON, nullable=True)
    created_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(String(36), primary_key=True, default=_uuid)
    title = Column(String(200), nullable=False)
    category = Column(String(80), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="Open", index=True)  # Open, Acknowledged, Escalated, Dismissed
    confidence_score = Column(Float, nullable=False, default=0.75)
    source_identifier = Column(String(128), nullable=False)
    detection_method = Column(String(80), nullable=False)
    description = Column(Text, nullable=False)
    event_id = Column(String(36), ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    is_simulated = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class EmailAnalysisRecord(Base):
    __tablename__ = "email_analysis_records"

    id = Column(String(36), primary_key=True, default=_uuid)
    sender = Column(String(255), nullable=False)
    reply_to_domain = Column(String(255), nullable=True)
    subject = Column(String(300), nullable=False)
    body_excerpt = Column(Text, nullable=False)
    attachment_ext = Column(String(32), nullable=True)
    prediction = Column(String(40), nullable=False, index=True)  # Legitimate, Suspicious, Potential phishing
    phishing_probability = Column(Float, nullable=False)
    indicators = Column(JSON, nullable=False)
    analyzed_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class LoginEvent(Base):
    __tablename__ = "login_events"

    id = Column(String(36), primary_key=True, default=_uuid)
    username_target = Column(String(120), nullable=False, index=True)
    source_ip = Column(String(64), nullable=False)
    failed_attempts_10m = Column(Integer, nullable=False, default=0)
    login_hour = Column(Integer, nullable=False)
    is_new_device = Column(Boolean, nullable=False, default=False)
    geo_distance_km = Column(Float, nullable=False, default=0.0)
    session_duration_min = Column(Float, nullable=False, default=30.0)
    login_frequency_24h = Column(Integer, nullable=False, default=1)
    is_vpn_known = Column(Boolean, nullable=False, default=False)
    anomaly_score = Column(Float, nullable=False)
    risk_verdict = Column(String(40), nullable=False)  # Normal, Needs Review, High-Risk Anomaly
    reasons = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String(36), primary_key=True, default=_uuid)
    incident_code = Column(String(32), unique=True, nullable=False, index=True)
    title = Column(String(220), nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String(80), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="Detected", index=True)
    detection_confidence = Column(Float, nullable=False, default=0.8)
    detection_method = Column(String(80), nullable=False, default="ML + Rule Correlation")
    affected_assets = Column(JSON, nullable=False, default=list)
    supporting_evidence = Column(JSON, nullable=False, default=list)
    ai_recommendations = Column(JSON, nullable=False, default=list)
    mitre_techniques = Column(JSON, nullable=False, default=list)
    assigned_analyst_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    detected_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    events = relationship("SecurityEvent", back_populates="incident")
    comments = relationship("IncidentComment", back_populates="incident", cascade="all, delete-orphan")
    timelines = relationship("IncidentTimeline", back_populates="incident", cascade="all, delete-orphan")
    assignments = relationship("IncidentAssignment", back_populates="incident", cascade="all, delete-orphan")


class IncidentComment(Base):
    __tablename__ = "incident_comments"

    id = Column(String(36), primary_key=True, default=_uuid)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_name = Column(String(120), nullable=False)
    comment = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    incident = relationship("Incident", back_populates="comments")


class IncidentTimeline(Base):
    __tablename__ = "incident_timelines"

    id = Column(String(36), primary_key=True, default=_uuid)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    actor = Column(String(120), nullable=False)
    action = Column(String(120), nullable=False)
    details = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    incident = relationship("Incident", back_populates="timelines")


class IncidentAssignment(Base):
    __tablename__ = "incident_assignments"

    id = Column(String(36), primary_key=True, default=_uuid)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    analyst_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    assigned_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    incident = relationship("Incident", back_populates="assignments")


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(String(36), primary_key=True, default=_uuid)
    indicator_type = Column(String(40), nullable=False, index=True)  # ip, domain, url_pattern, hash, cve
    indicator_value = Column(String(255), nullable=False, index=True)
    severity = Column(String(20), nullable=False)
    source = Column(String(80), nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class KnowledgeDocument(Base):
    __tablename__ = "knowledge_documents"

    id = Column(String(36), primary_key=True, default=_uuid)
    title = Column(String(200), nullable=False)
    filename = Column(String(255), nullable=False)
    category = Column(String(80), nullable=False, index=True)  # MITRE, NIST, OWASP, CVE, Playbook, Historical
    content_hash = Column(String(64), unique=True, nullable=False)
    chunk_count = Column(Integer, nullable=False, default=0)
    uploaded_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    chunks = relationship("DocumentChunk", back_populates="document", cascade="all, delete-orphan")


class DocumentChunk(Base):
    __tablename__ = "document_chunks"

    id = Column(String(36), primary_key=True, default=_uuid)
    document_id = Column(String(36), ForeignKey("knowledge_documents.id", ondelete="CASCADE"), nullable=False, index=True)
    chunk_index = Column(Integer, nullable=False)
    qdrant_point_id = Column(String(64), nullable=False, index=True)
    content = Column(Text, nullable=False)
    metadata_json = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    document = relationship("KnowledgeDocument", back_populates="chunks")


class Conversation(Base):
    __tablename__ = "conversations"

    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(200), nullable=False, default="Security Assistant Session")
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    messages = relationship("ChatMessage", back_populates="conversation", cascade="all, delete-orphan")


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id = Column(String(36), primary_key=True, default=_uuid)
    conversation_id = Column(String(36), ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(20), nullable=False)  # user, assistant
    content = Column(Text, nullable=False)
    citations = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    conversation = relationship("Conversation", back_populates="messages")


class AgentExecutionLog(Base):
    __tablename__ = "agent_execution_logs"

    id = Column(String(36), primary_key=True, default=_uuid)
    workflow_run_id = Column(String(36), nullable=False, index=True)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    agent_name = Column(String(80), nullable=False)
    status = Column(String(32), nullable=False)  # running, completed, failed, awaiting_approval
    step_order = Column(Integer, nullable=False, default=1)
    summary = Column(Text, nullable=False)
    output_payload = Column(JSON, nullable=True)
    tokens_used = Column(Integer, nullable=False, default=0)
    duration_ms = Column(Float, nullable=False, default=0.0)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id = Column(String(36), primary_key=True, default=_uuid)
    module_name = Column(String(80), nullable=False, index=True)
    algorithm = Column(String(80), nullable=False)
    version = Column(String(32), nullable=False)
    dataset_source = Column(String(160), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    artifact_path = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("module_name", "algorithm", "version", name="uq_model_version"),)


class ModelEvaluationResult(Base):
    __tablename__ = "model_evaluation_results"

    id = Column(String(36), primary_key=True, default=_uuid)
    model_version_id = Column(String(36), ForeignKey("model_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    accuracy = Column(Float, nullable=False)
    precision = Column(Float, nullable=False)
    recall = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    macro_f1 = Column(Float, nullable=True)
    roc_auc = Column(Float, nullable=True)
    pr_auc = Column(Float, nullable=True)
    false_positive_rate = Column(Float, nullable=False)
    false_negative_rate = Column(Float, nullable=False)
    latency_ms = Column(Float, nullable=False)
    confusion_matrix = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ModelPrediction(Base):
    __tablename__ = "model_predictions"

    id = Column(String(36), primary_key=True, default=_uuid)
    module_name = Column(String(80), nullable=False, index=True)
    model_name = Column(String(80), nullable=False)
    predicted_label = Column(String(80), nullable=False)
    confidence = Column(Float, nullable=False)
    explanation = Column(JSON, nullable=True)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class SecurityReport(Base):
    __tablename__ = "security_reports"

    id = Column(String(36), primary_key=True, default=_uuid)
    title = Column(String(200), nullable=False)
    report_type = Column(String(40), nullable=False)  # incident, periodic_summary
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    content_markdown = Column(Text, nullable=False)
    content_json = Column(JSON, nullable=False)
    generated_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    title = Column(String(200), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, default="Medium")
    is_read = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id = Column(String(36), primary_key=True, default=_uuid)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    proposed_action = Column(String(200), nullable=False)
    justification = Column(Text, nullable=False)
    requested_by = Column(String(120), nullable=False)
    status = Column(String(32), nullable=False, default="Pending", index=True)  # Pending, Approved, Rejected
    reviewed_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    review_note = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=_uuid)
    actor_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_username = Column(String(80), nullable=False)
    actor_role = Column(String(64), nullable=False)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(64), nullable=True)
    status = Column(String(24), nullable=False, default="success")
    details = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


Index("ix_events_cat_sev", SecurityEvent.event_category, SecurityEvent.severity)
Index("ix_incidents_status_sev", Incident.status, Incident.severity)
