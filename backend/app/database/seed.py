"""
CyberShield AI - Idempotent Database Seeder.
Seeds roles, permissions, demo accounts, enterprise assets, baseline incidents,
and actual measured ML model evaluation metadata.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    ApprovalRequest,
    Asset,
    AuditLog,
    Incident,
    IncidentComment,
    IncidentTimeline,
    ModelEvaluationResult,
    ModelVersion,
    Notification,
    Permission,
    Role,
    SecurityAlert,
    SecurityEvent,
    ThreatIndicator,
    User,
)
from app.security.auth import ROLE_PERMISSIONS, hash_password

settings = get_settings()


def seed_database(db: Session) -> None:
    """Create initial roles, permissions, demo users, assets, incidents, and model metrics if empty."""
    # 1. Permissions & Roles
    perm_map = {}
    all_codes = sorted({code for codes in ROLE_PERMISSIONS.values() for code in codes})
    for code in all_codes:
        perm = db.query(Permission).filter(Permission.code == code).first()
        if not perm:
            perm = Permission(code=code, description=f"Permission to {code.replace(':', ' ')}")
            db.add(perm)
            db.flush()
        perm_map[code] = perm

    role_map = {}
    for role_name, codes in ROLE_PERMISSIONS.items():
        role = db.query(Role).filter(Role.name == role_name).first()
        if not role:
            role = Role(name=role_name, description=f"CyberShield {role_name} role")
            role.permissions = [perm_map[c] for c in sorted(codes)]
            db.add(role)
            db.flush()
        role_map[role_name] = role

    # 2. Demo Users
    demo_users = [
        ("analyst@cybershield.local", "soc_analyst", "Alex Rivera", "Analyst@2026!", "Security Analyst"),
        ("admin@cybershield.local", "sec_admin", "Morgan Chen", "Admin@2026!", "Security Administrator"),
        ("manager@cybershield.local", "sec_manager", "Jordan Taylor", "Manager@2026!", "Security Manager"),
    ]
    user_map = {}
    for email, username, full_name, raw_pw, role_name in demo_users:
        usr = db.query(User).filter(User.email == email).first()
        if not usr:
            usr = User(
                email=email,
                username=username,
                full_name=full_name,
                password_hash=hash_password(raw_pw),
                role_id=role_map[role_name].id,
                is_active=True,
            )
            db.add(usr)
            db.flush()
        user_map[role_name] = usr

    # 3. Assets
    if db.query(Asset).count() == 0:
        assets = [
            Asset(hostname="web-gw-01", ip_address="10.20.1.10", asset_type="gateway", criticality="Critical", owner_team="Platform Edge"),
            Asset(hostname="auth-idp-01", ip_address="10.20.2.15", asset_type="server", criticality="Critical", owner_team="Identity & Access"),
            Asset(hostname="db-prod-01", ip_address="10.20.4.22", asset_type="database", criticality="Critical", owner_team="Data Engineering"),
            Asset(hostname="vpn-edge-01", ip_address="10.20.1.25", asset_type="firewall", criticality="High", owner_team="Network Security"),
            Asset(hostname="mail-relay-01", ip_address="10.20.3.18", asset_type="server", criticality="High", owner_team="Messaging Ops"),
        ]
        db.add_all(assets)

    # 4. Threat Indicators
    if db.query(ThreatIndicator).count() == 0:
        indicators = [
            ThreatIndicator(indicator_type="ip", indicator_value="198.51.100.44", severity="High", source="Simulated Feed", description="Repeated SSH brute-force probes in controlled test dataset"),
            ThreatIndicator(indicator_type="ip", indicator_value="203.0.113.19", severity="Critical", source="Simulated Feed", description="Simulated credential-harvesting phishing host"),
            ThreatIndicator(indicator_type="cve", indicator_value="CVE-2023-44487", severity="High", source="NVD Reference", description="HTTP/2 Rapid Reset DoS vulnerability pattern"),
            ThreatIndicator(indicator_type="cve", indicator_value="CVE-2021-44228", severity="Critical", source="NVD Reference", description="Log4j JNDI injection indicator pattern"),
        ]
        db.add_all(indicators)

    # 5. Seed Demo Incidents, Events & Alerts if empty
    if db.query(Incident).count() == 0:
        now = datetime.now(timezone.utc)
        analyst = user_map["Security Analyst"]
        admin = user_map["Security Administrator"]

        inc1 = Incident(
            incident_code="INC-2026-0001",
            title="[DEMO] High-Rate SYN/HTTP Burst Targeting web-gw-01",
            description="Simulated network telemetry showed anomalous packet burst (1,920 packets, 152 req/s) consistent with Denial-of-service indicators.",
            category="Denial-of-service indicators",
            severity="High",
            status="Awaiting approval",
            detection_confidence=0.91,
            detection_method="Isolation Forest + Intrusion Classifier",
            affected_assets=["web-gw-01 (10.20.1.10)"],
            supporting_evidence=[
                "Packet count 1,920 exceeded baseline mean (24 packets)",
                "Connection frequency 152/min vs baseline 5/min",
                "Failed connection count: 19",
            ],
            ai_recommendations=[
                "Enable connection rate-limiting on web-gw-01 WAF edge policy (Requires Admin Approval)",
                "Inspect upstream firewall logs for source IP clustering",
                "Verify no legitimate load test is scheduled",
            ],
            mitre_techniques=["TA0040 / T1498 - Network Denial of Service"],
            assigned_analyst_id=analyst.id,
            detected_at=now - timedelta(hours=3),
        )

        inc2 = Incident(
            incident_code="INC-2026-0002",
            title="[DEMO] Credential-Harvesting Phishing Email Impersonating Payroll",
            description="NLP phishing detector flagged inbound email with urgent payroll re-verification request, IP-literal URL, and Reply-To domain mismatch.",
            category="Phishing",
            severity="Critical",
            status="Under investigation",
            detection_confidence=0.94,
            detection_method="TF-IDF + Phishing Indicator Rules",
            affected_assets=["mail-relay-01 (10.20.3.18)"],
            supporting_evidence=[
                "Urgency keywords detected: 'urgent', 'verify', 'freeze'",
                "Reply-To mismatch: payroll@hr-benefits-verify.example vs external-bounce-7.example",
                "Suspicious URL without TLS pointing to IP or lookalike host",
            ],
            ai_recommendations=[
                "Quarantine matching message across user mailboxes (Requires Admin Approval)",
                "Do not click embedded URL or open .docm attachment",
                "Search proxy logs for outbound requests to indicator domain",
            ],
            mitre_techniques=["TA0001 / T1566.002 - Spearphishing Link"],
            assigned_analyst_id=analyst.id,
            detected_at=now - timedelta(hours=1, minutes=20),
        )

        inc3 = Incident(
            incident_code="INC-2026-0003",
            title="[DEMO] Repeated Failed SSH Logins on vpn-edge-01",
            description="24 failed SSH login attempts within 10 minutes followed by unusual off-hours session probe.",
            category="Brute-force indicators",
            severity="Medium",
            status="Resolved",
            detection_confidence=0.87,
            detection_method="Login Anomaly Detector + Correlation Rule",
            affected_assets=["vpn-edge-01 (10.20.1.25)"],
            supporting_evidence=["24 failed login attempts in 10m", "Login hour 02:00 UTC outside user baseline"],
            ai_recommendations=["Verify MFA challenge status", "Apply temporary source IP rate limit"],
            mitre_techniques=["TA0006 / T1110 - Brute Force"],
            assigned_analyst_id=analyst.id,
            detected_at=now - timedelta(days=1),
            resolved_at=now - timedelta(hours=18),
        )
        db.add_all([inc1, inc2, inc3])
        db.flush()

        db.add_all([
            IncidentTimeline(incident_id=inc1.id, actor="Threat Detection Agent", action="Incident Detected", details="Flagged by Network Anomaly + Intrusion ML pipeline (confidence 0.91).", created_at=now - timedelta(hours=3)),
            IncidentTimeline(incident_id=inc1.id, actor=analyst.username, action="Escalated for Approval", details="Recommended WAF rate-limiting submitted for administrator review.", created_at=now - timedelta(hours=2)),
            IncidentTimeline(incident_id=inc2.id, actor="Phishing Analysis Agent", action="Incident Detected", details="Classified as Potential phishing (probability 0.94).", created_at=now - timedelta(hours=1, minutes=20)),
            IncidentTimeline(incident_id=inc3.id, actor=admin.username, action="Resolved", details="Approved temporary IP block and verified MFA compliance.", created_at=now - timedelta(hours=18)),
        ])

        db.add(IncidentComment(
            incident_id=inc1.id,
            author_id=analyst.id,
            author_name=analyst.full_name,
            comment="Confirmed no scheduled performance test in Platform Edge calendar. Requesting rate-limit approval.",
        ))

        db.add(ApprovalRequest(
            incident_id=inc1.id,
            proposed_action="Apply perimeter rate-limit (50 req/s per IP) on web-gw-01",
            justification="Mitigate high-rate packet burst while preserving legitimate HTTPS client sessions.",
            requested_by=analyst.full_name,
            status="Pending",
        ))

        ev1 = SecurityEvent(
            event_id="EVT-DEMO-0001",
            timestamp=now - timedelta(hours=3),
            event_source="network",
            event_category="Denial-of-service indicators",
            severity="High",
            source_identifier="198.51.100.44",
            destination_identifier="10.20.1.10",
            description="[DEMO] High-rate TCP packet burst (1,920 packets, 152 conn/min) toward web-gw-01:443",
            detection_method="Isolation Forest + XGBoost",
            confidence_score=0.91,
            incident_id=inc1.id,
            is_simulated=True,
        )
        ev2 = SecurityEvent(
            event_id="EVT-DEMO-0002",
            timestamp=now - timedelta(hours=1, minutes=20),
            event_source="application",
            event_category="Phishing",
            severity="Critical",
            source_identifier="payroll@hr-benefits-verify.example",
            destination_identifier="mail-relay-01",
            description="[DEMO] Suspicious payroll credential-harvesting email blocked at gateway triage",
            detection_method="Phishing NLP Classifier",
            confidence_score=0.94,
            incident_id=inc2.id,
            is_simulated=True,
        )
        ev3 = SecurityEvent(
            event_id="EVT-DEMO-0003",
            timestamp=now - timedelta(hours=5),
            event_source="authentication",
            event_category="Brute-force indicators",
            severity="Medium",
            source_identifier="203.0.113.88",
            destination_identifier="vpn-edge-01",
            description="[DEMO] 24 failed SSH login attempts within 10 minutes against service account",
            detection_method="Login Anomaly Detector",
            confidence_score=0.87,
            incident_id=inc3.id,
            is_simulated=True,
        )
        db.add_all([ev1, ev2, ev3])
        db.flush()

        db.add_all([
            SecurityAlert(
                title="[DEMO] Anomalous Traffic Spike on web-gw-01",
                category="Denial-of-service indicators",
                severity="High",
                status="Escalated",
                confidence_score=0.91,
                source_identifier="198.51.100.44",
                detection_method="Network Anomaly ML",
                description="Packet rate exceeded 3.5x baseline threshold.",
                event_id=ev1.id,
                incident_id=inc1.id,
                is_simulated=True,
            ),
            SecurityAlert(
                title="[DEMO] Potential Phishing Email Detected",
                category="Phishing",
                severity="Critical",
                status="Open",
                confidence_score=0.94,
                source_identifier="payroll@hr-benefits-verify.example",
                detection_method="NLP Phishing Classifier",
                description="Urgent credential request + Reply-To mismatch.",
                event_id=ev2.id,
                incident_id=inc2.id,
                is_simulated=True,
            ),
        ])

        db.add(Notification(
            user_id=admin.id,
            title="Approval Required: INC-2026-0001",
            message="Security Analyst requested approval to apply rate-limiting on web-gw-01.",
            severity="High",
        ))
        db.add(AuditLog(
            actor_id=admin.id,
            actor_username=admin.username,
            actor_role="Security Administrator",
            action="SYSTEM_SEED",
            resource_type="Platform",
            resource_id="bootstrap",
            status="success",
            details="Initialized CyberShield AI baseline roles, demo accounts, and clearly labelled demo telemetry.",
        ))

    # 6. Sync Model Versions & Evaluation Results from ml/saved_models/metadata.json
    meta_file = settings.saved_models_dir / "metadata.json"
    if meta_file.exists() and db.query(ModelVersion).count() == 0:
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        version = meta.get("version", "1.0.0")

        def _store_eval(module_name: str, algo: str, dataset_src: str, artifact: str, metrics: dict, is_active: bool) -> None:
            mv = ModelVersion(
                module_name=module_name,
                algorithm=algo,
                version=version,
                dataset_source=dataset_src,
                is_active=is_active,
                artifact_path=artifact,
            )
            db.add(mv)
            db.flush()
            ev = ModelEvaluationResult(
                model_version_id=mv.id,
                accuracy=metrics.get("accuracy", 0.0),
                precision=metrics.get("precision", 0.0),
                recall=metrics.get("recall", 0.0),
                f1_score=metrics.get("f1_score", 0.0),
                macro_f1=metrics.get("macro_f1"),
                roc_auc=metrics.get("roc_auc"),
                pr_auc=metrics.get("pr_auc"),
                false_positive_rate=metrics.get("false_positive_rate", 0.0),
                false_negative_rate=metrics.get("false_negative_rate", 0.0),
                latency_ms=metrics.get("latency_ms_per_sample", 0.0),
                confusion_matrix=metrics.get("confusion_matrix"),
            )
            db.add(ev)

        net = meta.get("network", {})
        net_src = net.get("dataset_source", "Synthetic")
        anom_sel = net.get("anomaly_detection", {}).get("selected_model", "")
        for algo, m in net.get("anomaly_detection", {}).get("models", {}).items():
            _store_eval("network_anomaly", algo, net_src, "ml/saved_models/anomaly_*", m, algo == anom_sel)

        intr_sel = net.get("intrusion_classification", {}).get("selected_model", "")
        for algo, m in net.get("intrusion_classification", {}).get("models", {}).items():
            _store_eval("intrusion_classification", algo, net_src, "ml/saved_models/intrusion_best_model.joblib", m, algo == intr_sel)

        phish = meta.get("phishing", {})
        phish_src = phish.get("dataset_source", "Synthetic")
        phish_sel = phish.get("selected_model", "")
        for algo, m in phish.get("models", {}).items():
            _store_eval("phishing_detection", algo, phish_src, "ml/saved_models/phishing_best_model.joblib", m, algo == phish_sel)

        login = meta.get("login", {})
        login_src = login.get("dataset_source", "Synthetic")
        for algo, m in login.get("models", {}).items():
            _store_eval("login_anomaly", algo, login_src, "ml/saved_models/login_isolation_forest.joblib", m, algo == "Isolation Forest")

    db.commit()
