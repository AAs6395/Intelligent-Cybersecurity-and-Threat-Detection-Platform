"""
CyberShield AI - Controlled Security Event Simulator.
Replays clearly labelled synthetic telemetry records (network, phishing, authentication)
for live SOC dashboard demonstrations. Never sends external traffic or real attacks.
"""

from __future__ import annotations

import asyncio
import random
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.database.session import SessionLocal
from app.models.entities import SecurityAlert, SecurityEvent
from app.services.ml_service import ml_service
from app.services.ws_manager import ws_manager

SIMULATED_FLOWS = [
    {
        "label": "Normal HTTPS API Traffic",
        "source_ip": "10.20.8.41",
        "destination_ip": "10.20.1.10",
        "duration": 2.4,
        "protocol_type": "HTTPS",
        "src_port": 51204,
        "dst_port": 443,
        "packet_count": 22,
        "packet_size": 680.0,
        "bytes_transferred": 14960.0,
        "connection_frequency": 4.2,
        "failed_connection_count": 0,
        "traffic_rate": 6233.0,
    },
    {
        "label": "Simulated SYN/HTTP Flood Indicator",
        "source_ip": "198.51.100.77",
        "destination_ip": "10.20.1.10",
        "duration": 0.45,
        "protocol_type": "TCP",
        "src_port": 44120,
        "dst_port": 80,
        "packet_count": 2150,
        "packet_size": 88.0,
        "bytes_transferred": 189200.0,
        "connection_frequency": 168.0,
        "failed_connection_count": 24,
        "traffic_rate": 420444.0,
    },
    {
        "label": "Simulated SSH Brute-Force Probe",
        "source_ip": "203.0.113.45",
        "destination_ip": "10.20.1.25",
        "duration": 1.6,
        "protocol_type": "SSH",
        "src_port": 59812,
        "dst_port": 22,
        "packet_count": 48,
        "packet_size": 230.0,
        "bytes_transferred": 11040.0,
        "connection_frequency": 61.0,
        "failed_connection_count": 28,
        "traffic_rate": 6900.0,
    },
    {
        "label": "Simulated Port Scan Sweep",
        "source_ip": "192.0.2.118",
        "destination_ip": "10.20.2.15",
        "duration": 0.08,
        "protocol_type": "TCP",
        "src_port": 60120,
        "dst_port": 3306,
        "packet_count": 3,
        "packet_size": 60.0,
        "bytes_transferred": 180.0,
        "connection_frequency": 95.0,
        "failed_connection_count": 41,
        "traffic_rate": 2250.0,
    },
]


class EventSimulatorController:
    def __init__(self) -> None:
        self.state: str = "stopped"  # running | paused | stopped
        self._task: Optional[asyncio.Task] = None
        self.events_emitted: int = 0
        self.interval_seconds: float = 3.5

    def status(self) -> Dict[str, Any]:
        return {
            "state": self.state,
            "events_emitted": self.events_emitted,
            "interval_seconds": self.interval_seconds,
            "mode": "CONTROLLED_SYNTHETIC_DEMO",
        }

    def generate_single_event(self) -> Dict[str, Any]:
        flow = dict(random.choice(SIMULATED_FLOWS))
        sample_label = flow.pop("label")
        anom = ml_service.predict_network_anomaly(flow)
        intr = ml_service.predict_intrusion(flow)
        severity = anom["severity_assessment"]["severity"] if anom["is_anomaly"] else "Informational"
        category = intr["predicted_category"] if anom["is_anomaly"] else "Normal traffic"
        conf = max(anom["anomaly_score"], intr["confidence"])

        db = SessionLocal()
        try:
            ev = SecurityEvent(
                event_id=f"SIM-{uuid.uuid4().hex[:8].upper()}",
                timestamp=datetime.now(timezone.utc),
                event_source="network",
                event_category=category,
                severity=severity,
                source_identifier=flow["source_ip"],
                destination_identifier=flow["destination_ip"],
                description=f"[SIMULATED] {sample_label} ({flow['protocol_type']} :{flow['dst_port']}, {flow['packet_count']} pkts)",
                detection_method=f"{anom['detection_method']} + {intr['model_name']}",
                confidence_score=round(conf, 4),
                is_simulated=True,
                extra_metadata={"anomaly_score": anom["anomaly_score"], "reasons": anom["reasons"]},
            )
            db.add(ev)
            db.flush()

            alert_payload = None
            if severity in {"High", "Critical"} or anom["is_anomaly"]:
                alert = SecurityAlert(
                    title=f"[SIMULATED] {category} on {flow['destination_ip']}",
                    category=category,
                    severity=severity,
                    status="Open",
                    confidence_score=round(conf, 4),
                    source_identifier=flow["source_ip"],
                    detection_method=ev.detection_method,
                    description=ev.description,
                    event_id=ev.id,
                    is_simulated=True,
                )
                db.add(alert)
                alert_payload = {
                    "title": alert.title,
                    "severity": alert.severity,
                    "category": alert.category,
                }

            db.commit()
            self.events_emitted += 1
            return {
                "type": "security_event",
                "is_simulated": True,
                "event": {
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
                },
                "alert": alert_payload,
            }
        finally:
            db.close()

    async def _loop(self) -> None:
        while self.state in {"running", "paused"}:
            if self.state == "running":
                try:
                    msg = self.generate_single_event()
                    await ws_manager.broadcast(msg)
                except Exception:
                    pass
            await asyncio.sleep(self.interval_seconds)

    def start(self) -> Dict[str, Any]:
        self.state = "running"
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop())
        return self.status()

    def pause(self) -> Dict[str, Any]:
        if self.state == "running":
            self.state = "paused"
        return self.status()

    def stop(self) -> Dict[str, Any]:
        self.state = "stopped"
        if self._task and not self._task.done():
            self._task.cancel()
        return self.status()


simulator_controller = EventSimulatorController()
