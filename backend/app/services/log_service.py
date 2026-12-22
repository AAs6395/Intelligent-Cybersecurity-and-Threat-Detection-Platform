"""
CyberShield AI - Centralized Security Log Analysis Engine.
Supports JSON, CSV, and plain-text logs (auth, application, firewall, server, network, cloud).
Performs parsing, timestamp normalization, deduplication, sensitive data redaction, and correlation.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from sqlalchemy.orm import Session

from app.core.logging_config import redact_sensitive_text
from app.models.entities import Incident, IncidentTimeline, SecurityAlert, SecurityEvent

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")


def normalize_timestamp(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, datetime):
        return raw_ts if raw_ts.tzinfo else raw_ts.replace(tzinfo=timezone.utc)
    if isinstance(raw_ts, str) and raw_ts.strip():
        candidate = raw_ts.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def classify_log_line(text: str, source_hint: str = "server") -> Tuple[str, str, float]:
    """Classify log text into (category, severity, confidence)."""
    lower = text.lower()
    if any(k in lower for k in ["failed password", "authentication failure", "invalid user", "brute force", "401"]):
        return "Brute-force indicators", "High" if "repeated" in lower or "burst" in lower else "Medium", 0.84
    if any(k in lower for k in ["sql injection", "union select", "<script", "xss", "jndi:ldap", "403 forbidden"]):
        return "Web attack indicators", "High", 0.88
    if any(k in lower for k in ["syn flood", "ddos", "rate limit exceeded", "packet flood", "denial of service"]):
        return "Denial-of-service indicators", "Critical", 0.90
    if any(k in lower for k in ["port scan", "nmap", "masscan", "connection refused burst"]):
        return "Suspicious scanning indicators", "Medium", 0.81
    if any(k in lower for k in ["phishing", "spoof", "quarantine", "malicious attachment"]):
        return "Phishing", "High", 0.86
    if any(k in lower for k in ["error", "exception", "denied", "blocked", "warning"]):
        return f"{source_hint.title()} anomaly", "Low", 0.65
    return "Normal activity", "Informational", 0.55


def parse_uploaded_logs(content: str, filename: str, default_source: str = "server") -> List[Dict[str, Any]]:
    """Parse JSON, CSV, or plain-text log content into normalized event dicts."""
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else "txt"
    records: List[Dict[str, Any]] = []

    if ext == "json":
        try:
            parsed = json.loads(content)
            items = parsed if isinstance(parsed, list) else [parsed]
        except json.JSONDecodeError:
            # NDJSON fallback
            items = [json.loads(line) for line in content.splitlines() if line.strip()]

        for item in items:
            if not isinstance(item, dict):
                continue
            desc = redact_sensitive_text(str(item.get("message") or item.get("description") or json.dumps(item)))
            src = str(item.get("source") or item.get("event_source") or default_source).lower()
            cat, sev, conf = classify_log_line(desc, src)
            records.append(
                {
                    "timestamp": normalize_timestamp(item.get("timestamp")),
                    "event_source": src,
                    "event_category": str(item.get("category") or cat),
                    "severity": str(item.get("severity") or sev),
                    "source_identifier": str(item.get("source_ip") or item.get("source_identifier") or "unknown-src"),
                    "destination_identifier": str(item.get("destination_ip") or item.get("destination_identifier") or "internal-soc"),
                    "description": desc,
                    "detection_method": "JSON Log Parser",
                    "confidence_score": float(item.get("confidence", conf)),
                }
            )
    elif ext == "csv":
        reader = csv.DictReader(io.StringIO(content))
        for row in reader:
            desc = redact_sensitive_text(str(row.get("description") or row.get("message") or " | ".join(f"{k}={v}" for k, v in row.items() if v)))
            src = str(row.get("event_source") or row.get("source") or default_source).lower()
            cat, sev, conf = classify_log_line(desc, src)
            records.append(
                {
                    "timestamp": normalize_timestamp(row.get("timestamp")),
                    "event_source": src,
                    "event_category": str(row.get("event_category") or row.get("category") or cat),
                    "severity": str(row.get("severity") or sev),
                    "source_identifier": str(row.get("source_identifier") or row.get("source_ip") or "unknown-src"),
                    "destination_identifier": str(row.get("destination_identifier") or row.get("destination_ip") or "internal-soc"),
                    "description": desc,
                    "detection_method": "CSV Log Parser",
                    "confidence_score": float(row.get("confidence_score") or conf),
                }
            )
    else:
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            redacted = redact_sensitive_text(stripped)
            ts_match = TS_RE.search(redacted)
            ips = IP_RE.findall(redacted)
            src_ip = ips[0] if len(ips) >= 1 else "log-host"
            dst_ip = ips[1] if len(ips) >= 2 else "internal-soc"
            cat, sev, conf = classify_log_line(redacted, default_source)
            records.append(
                {
                    "timestamp": normalize_timestamp(ts_match.group(0) if ts_match else None),
                    "event_source": default_source,
                    "event_category": cat,
                    "severity": sev,
                    "source_identifier": src_ip,
                    "destination_identifier": dst_ip,
                    "description": redacted,
                    "detection_method": "Text Log Parser",
                    "confidence_score": conf,
                }
            )

    return records


def ingest_and_correlate_logs(
    db: Session,
    parsed_records: List[Dict[str, Any]],
    is_simulated: bool = False,
) -> Dict[str, Any]:
    """Deduplicate, store normalized events, and correlate high-severity/repeated patterns into alerts & incidents."""
    inserted_events: List[SecurityEvent] = []
    duplicates_skipped = 0
    alerts_created = 0
    incidents_created = 0

    source_counts: Dict[str, List[SecurityEvent]] = {}

    for rec in parsed_records:
        raw_sig = f"{rec['timestamp'].isoformat()}|{rec['event_source']}|{rec['source_identifier']}|{rec['description']}"
        raw_hash = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()
        existing = db.query(SecurityEvent).filter(SecurityEvent.raw_hash == raw_hash).first()
        if existing:
            duplicates_skipped += 1
            continue

        ev = SecurityEvent(
            event_id=f"EVT-{uuid.uuid4().hex[:8].upper()}",
            timestamp=rec["timestamp"],
            event_source=rec["event_source"],
            event_category=rec["event_category"],
            severity=rec["severity"],
            source_identifier=rec["source_identifier"],
            destination_identifier=rec["destination_identifier"],
            description=rec["description"],
            detection_method=rec["detection_method"],
            confidence_score=rec["confidence_score"],
            raw_hash=raw_hash,
            is_simulated=is_simulated,
        )
        db.add(ev)
        db.flush()
        inserted_events.append(ev)

        if ev.severity in {"High", "Critical"}:
            alert = SecurityAlert(
                title=f"{ev.event_category} from {ev.source_identifier}",
                category=ev.event_category,
                severity=ev.severity,
                status="Open",
                confidence_score=ev.confidence_score,
                source_identifier=ev.source_identifier,
                detection_method=ev.detection_method,
                description=ev.description,
                event_id=ev.id,
                is_simulated=is_simulated,
            )
            db.add(alert)
            alerts_created += 1

        if ev.severity in {"Medium", "High", "Critical"}:
            source_counts.setdefault(ev.source_identifier, []).append(ev)

    # Correlate repeated suspicious events from the same source into an incident
    for src_id, evs in source_counts.items():
        if len(evs) >= 2 or any(e.severity == "Critical" for e in evs):
            top_ev = max(evs, key=lambda x: x.confidence_score)
            code = f"INC-{datetime.now(timezone.utc).year}-{uuid.uuid4().hex[:4].upper()}"
            inc = Incident(
                incident_code=code,
                title=f"Correlated {top_ev.event_category} involving {src_id}",
                description=f"Log correlation engine grouped {len(evs)} suspicious event(s) from {src_id}. Latest: {top_ev.description}",
                category=top_ev.event_category,
                severity=top_ev.severity,
                status="Detected",
                detection_confidence=top_ev.confidence_score,
                detection_method="Log Correlation Engine",
                affected_assets=[top_ev.destination_identifier],
                supporting_evidence=[e.description for e in evs[:5]],
                ai_recommendations=[
                    "Review correlated log timeline and verify source authorization",
                    "Run Multi-Agent Investigation workflow for framework mapping",
                ],
                mitre_techniques=["TA0006 / T1110" if "Brute" in top_ev.event_category else "TA0001 / T1190"],
            )
            db.add(inc)
            db.flush()
            for e in evs:
                e.incident_id = inc.id
            db.add(
                IncidentTimeline(
                    incident_id=inc.id,
                    actor="Log Correlation Engine",
                    action="Incident Correlated",
                    details=f"Grouped {len(evs)} log events from {src_id}.",
                )
            )
            incidents_created += 1

    db.commit()
    return {
        "parsed_count": len(parsed_records),
        "inserted_count": len(inserted_events),
        "duplicates_skipped": duplicates_skipped,
        "alerts_created": alerts_created,
        "incidents_created": incidents_created,
        "events": [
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
                "confidence_score": e.confidence_score,
            }
            for e in inserted_events[:50]
        ],
    }
