"""Pydantic Request & Response Schemas for CyberShield AI REST APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


# --- Authentication ---
class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    username: str = Field(..., min_length=3, max_length=60)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role_name: str = Field(default="Security Analyst")

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        if "@" not in v or "." not in v.split("@")[-1]:
            raise ValueError("Invalid email format")
        return v.lower().strip()


class LoginRequest(BaseModel):
    email_or_username: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: Dict[str, Any]


# --- ML Prediction Requests ---
class NetworkFlowRequest(BaseModel):
    source_ip: str = Field(default="192.0.2.50", max_length=64)
    destination_ip: str = Field(default="10.20.1.10", max_length=64)
    duration: float = Field(..., ge=0.0, le=86400.0)
    protocol_type: str = Field(default="TCP", max_length=16)
    src_port: int = Field(..., ge=0, le=65535)
    dst_port: int = Field(..., ge=0, le=65535)
    packet_count: int = Field(..., ge=0, le=10_000_000)
    packet_size: float = Field(..., ge=0.0, le=65535.0)
    bytes_transferred: float = Field(..., ge=0.0, le=1e12)
    connection_frequency: float = Field(..., ge=0.0, le=100_000.0)
    failed_connection_count: int = Field(default=0, ge=0, le=100_000)
    traffic_rate: float = Field(..., ge=0.0, le=1e12)
    asset_criticality: str = Field(default="Medium")
    model_choice: str = Field(default="best")  # best | isolation_forest | lof | ocsvm | autoencoder


class PhishingEmailRequest(BaseModel):
    sender: str = Field(..., min_length=3, max_length=255)
    reply_to_domain: str = Field(default="", max_length=255)
    subject: str = Field(..., min_length=1, max_length=300)
    body: str = Field(..., min_length=1, max_length=20000)
    attachment_ext: str = Field(default="none", max_length=32)


class LoginAnomalyRequest(BaseModel):
    username_target: str = Field(..., min_length=2, max_length=120)
    source_ip: str = Field(default="198.51.100.12", max_length=64)
    failed_attempts_10m: int = Field(..., ge=0, le=1000)
    login_hour: int = Field(..., ge=0, le=23)
    is_new_device: bool = False
    geo_distance_km: float = Field(..., ge=0.0, le=25000.0)
    session_duration_min: float = Field(..., ge=0.0, le=1440.0)
    login_frequency_24h: int = Field(..., ge=0, le=1000)
    is_vpn_known: bool = False


# --- Incidents ---
class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=4, max_length=220)
    description: str = Field(..., min_length=4, max_length=5000)
    category: str = Field(..., min_length=2, max_length=80)
    severity: str = Field(default="Medium")
    detection_confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    affected_assets: List[str] = Field(default_factory=list)
    supporting_evidence: List[str] = Field(default_factory=list)


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    assigned_analyst_id: Optional[str] = None
    note: Optional[str] = None


class IncidentCommentRequest(BaseModel):
    comment: str = Field(..., min_length=1, max_length=3000)


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(Approved|Rejected)$")
    review_note: str = Field(default="", max_length=1000)
    proposed_action: Optional[str] = None
    justification: Optional[str] = None


# --- RAG & Chat & Agents ---
class KnowledgeSearchRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=1000)
    category: Optional[str] = None
    top_k: int = Field(default=5, ge=1, le=20)
    use_hybrid: bool = True


class ChatRequest(BaseModel):
    conversation_id: Optional[str] = None
    message: str = Field(..., min_length=1, max_length=4000)
    incident_id: Optional[str] = None
    include_logs_context: bool = True


class AgentAnalyseRequest(BaseModel):
    incident_id: Optional[str] = None
    event_description: Optional[str] = None
    network_flow: Optional[NetworkFlowRequest] = None
    email: Optional[PhishingEmailRequest] = None
    login_event: Optional[LoginAnomalyRequest] = None


class ReportGenerateRequest(BaseModel):
    report_type: str = Field(default="incident", pattern="^(incident|periodic_summary)$")
    incident_id: Optional[str] = None
    title: Optional[str] = None


class UserRoleUpdateRequest(BaseModel):
    role_name: str
    is_active: Optional[bool] = None


class ThresholdConfigRequest(BaseModel):
    anomaly_threshold: float = Field(default=0.65, ge=0.1, le=0.99)
    phishing_threshold: float = Field(default=0.60, ge=0.1, le=0.99)
    failed_login_threshold: int = Field(default=5, ge=1, le=100)
    enable_deep_learning: bool = True
    llm_provider: str = "auto"
