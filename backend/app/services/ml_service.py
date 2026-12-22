"""
CyberShield AI - ML, Deep Learning & Explainable AI Inference Service.
Provides Network Anomaly Detection, Intrusion Classification, Phishing Email Detection,
Suspicious Login Detection, and Threat Severity Classification with SHAP / feature explanations.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from scipy.sparse import csr_matrix, hstack

from app.core.config import get_settings

settings = get_settings()
PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.pipeline import (  # noqa: E402
    engineer_network_features,
    extract_email_security_features,
)


class NetworkAutoencoder(nn.Module):
    def __init__(self, input_dim: int) -> None:
        super().__init__()
        hidden = max(8, input_dim // 2)
        latent = max(4, input_dim // 4)
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, hidden),
            nn.ReLU(),
            nn.Linear(hidden, latent),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent, hidden),
            nn.ReLU(),
            nn.Linear(hidden, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class MLInferenceService:
    def __init__(self) -> None:
        self._loaded = False
        self.metadata: Dict[str, Any] = {}
        self.net_preprocessor = None
        self.anom_models: Dict[str, Any] = {}
        self.autoencoder: Optional[NetworkAutoencoder] = None
        self.ae_threshold: float = 1.0
        self.intrusion_model = None
        self.intrusion_le = None
        self.shap_explainer = None

        self.phish_tfidf = None
        self.phish_meta_scaler = None
        self.phish_le = None
        self.phish_model = None

        self.login_scaler = None
        self.login_iso = None
        self.login_lr = None

        self.thresholds: Dict[str, Any] = {
            "anomaly_threshold": 0.60,
            "phishing_threshold": 0.55,
            "failed_login_threshold": 5,
            "enable_deep_learning": settings.ENABLE_DEEP_LEARNING,
        }

    def ensure_loaded(self) -> None:
        if self._loaded:
            return
        sdir = settings.saved_models_dir
        meta_path = sdir / "metadata.json"
        if not meta_path.exists():
            raise RuntimeError("ML models have not been trained yet. Run `python ml/training/train_all.py`.")

        self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        self.net_preprocessor = joblib.load(sdir / "network_preprocessor.joblib")
        self.anom_models = {
            "isolation_forest": joblib.load(sdir / "anomaly_isolation_forest.joblib"),
            "lof": joblib.load(sdir / "anomaly_lof.joblib"),
            "ocsvm": joblib.load(sdir / "anomaly_ocsvm.joblib"),
        }

        ae_ckpt_path = sdir / "anomaly_autoencoder.pt"
        if ae_ckpt_path.exists() and self.thresholds["enable_deep_learning"]:
            ckpt = torch.load(ae_ckpt_path, map_location="cpu", weights_only=True)
            ae = NetworkAutoencoder(int(ckpt["input_dim"]))
            ae.load_state_dict(ckpt["state_dict"])
            ae.eval()
            self.autoencoder = ae
            self.ae_threshold = float(ckpt["threshold"])

        self.intrusion_model = joblib.load(sdir / "intrusion_best_model.joblib")
        self.intrusion_le = joblib.load(sdir / "intrusion_label_encoder.joblib")

        try:
            import shap

            if hasattr(self.intrusion_model, "feature_importances_"):
                self.shap_explainer = shap.TreeExplainer(self.intrusion_model)
        except Exception:
            self.shap_explainer = None

        self.phish_tfidf = joblib.load(sdir / "phishing_tfidf.joblib")
        self.phish_meta_scaler = joblib.load(sdir / "phishing_meta_scaler.joblib")
        self.phish_le = joblib.load(sdir / "phishing_label_encoder.joblib")
        self.phish_model = joblib.load(sdir / "phishing_best_model.joblib")

        self.login_scaler = joblib.load(sdir / "login_scaler.joblib")
        self.login_iso = joblib.load(sdir / "login_isolation_forest.joblib")
        self.login_lr = joblib.load(sdir / "login_logistic_regression.joblib")
        self._loaded = True

    def classify_severity(
        self,
        confidence: float,
        asset_criticality: str = "Medium",
        category: str = "Other",
        event_frequency: int = 1,
    ) -> Dict[str, Any]:
        """Transparent rule + ML confidence threat severity classifier."""
        crit_weight = {"Low": 0.0, "Medium": 0.12, "High": 0.25, "Critical": 0.35}.get(asset_criticality, 0.12)
        freq_boost = min(0.15, max(0, event_frequency - 1) * 0.03)
        cat_lower = category.lower()
        impact_boost = 0.12 if any(k in cat_lower for k in ["denial", "phishing", "web attack", "botnet"]) else 0.05

        composite = min(1.0, confidence * 0.60 + crit_weight + freq_boost + impact_boost)
        if composite >= 0.85:
            severity = "Critical"
        elif composite >= 0.70:
            severity = "High"
        elif composite >= 0.48:
            severity = "Medium"
        elif composite >= 0.25:
            severity = "Low"
        else:
            severity = "Informational"

        return {
            "severity": severity,
            "composite_risk_score": round(composite, 4),
            "requires_human_approval": severity in {"High", "Critical"},
            "policy_factors": {
                "ml_confidence": round(confidence, 4),
                "asset_criticality": asset_criticality,
                "event_frequency": event_frequency,
                "impact_boost": impact_boost,
            },
        }

    def predict_network_anomaly(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.ensure_loaded()
        df = engineer_network_features(pd.DataFrame([payload]))
        X = self.net_preprocessor.transform(df)
        feat_names = list(self.net_preprocessor.get_feature_names_out())

        choice = (payload.get("model_choice") or "best").lower()
        if choice == "best":
            sel = self.metadata["network"]["anomaly_detection"]["selected_model"].lower()
            if "autoencoder" in sel and self.autoencoder is not None:
                choice = "autoencoder"
            elif "local" in sel:
                choice = "lof"
            elif "svm" in sel:
                choice = "ocsvm"
            else:
                choice = "isolation_forest"

        if choice == "autoencoder" and self.autoencoder is not None:
            with torch.no_grad():
                tx = torch.tensor(X, dtype=torch.float32)
                recon = self.autoencoder(tx)
                sq_err = ((recon - tx) ** 2).numpy()[0]
                mse = float(np.mean(sq_err))
            score = float(np.clip(mse / max(self.ae_threshold * 1.5, 1e-6), 0.0, 1.0))
            is_anom = mse > self.ae_threshold or score >= self.thresholds["anomaly_threshold"]
            method_label = "PyTorch Autoencoder"
            contributions = sorted(
                [{"feature": feat_names[i].replace("num__", "").replace("cat__", ""), "impact": round(float(sq_err[i]), 4)} for i in range(len(feat_names))],
                key=lambda x: x["impact"],
                reverse=True,
            )[:5]
        else:
            model = self.anom_models.get(choice, self.anom_models["isolation_forest"])
            raw_pred = int(model.predict(X)[0])
            raw_dec = float(-model.decision_function(X)[0])
            # Smooth sigmoid mapping around 0 decision boundary
            score = float(1.0 / (1.0 + np.exp(-3.0 * raw_dec)))
            is_anom = raw_pred == -1 or score >= self.thresholds["anomaly_threshold"]
            method_label = {
                "isolation_forest": "Isolation Forest",
                "lof": "Local Outlier Factor",
                "ocsvm": "One-Class SVM",
            }.get(choice, "Isolation Forest")
            # Z-score magnitude of scaled numeric features serves as transparent deviation explanation
            num_vals = np.abs(X[0][:11])
            contributions = sorted(
                [{"feature": feat_names[i].replace("num__", ""), "impact": round(float(num_vals[i]), 4)} for i in range(min(11, len(feat_names)))],
                key=lambda x: x["impact"],
                reverse=True,
            )[:5]

        reasons = []
        if payload.get("packet_count", 0) > 300:
            reasons.append(f"Elevated packet volume ({payload['packet_count']} packets)")
        if payload.get("connection_frequency", 0) > 25:
            reasons.append(f"High connection frequency ({payload['connection_frequency']}/min)")
        if payload.get("failed_connection_count", 0) >= 5:
            reasons.append(f"Repeated failed connections ({payload['failed_connection_count']})")
        if payload.get("traffic_rate", 0) > 50000:
            reasons.append(f"High traffic rate ({payload['traffic_rate']:.1f} B/s)")
        if not reasons:
            reasons.append(
                "Multivariate feature deviation from normal traffic baseline"
                if is_anom
                else "Traffic parameters remain within normal baseline thresholds"
            )

        fp_indicators = []
        if is_anom and payload.get("dst_port") in {443, 80} and payload.get("failed_connection_count", 0) == 0:
            fp_indicators.append("Zero failed connections on standard web port; verify scheduled batch/backup jobs.")

        sev = self.classify_severity(
            confidence=score,
            asset_criticality=payload.get("asset_criticality", "Medium"),
            category="Network Anomaly" if is_anom else "Normal",
        )

        return {
            "is_anomaly": bool(is_anom),
            "anomaly_score": round(score, 4),
            "detection_method": method_label,
            "reasons": reasons,
            "top_contributing_features": contributions,
            "false_positive_indicators": fp_indicators,
            "severity_assessment": sev,
            "distinction_note": "ML anomaly score indicates statistical deviation from baseline; corroborate with raw logs before containment.",
        }

    def predict_intrusion(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.ensure_loaded()
        df = engineer_network_features(pd.DataFrame([payload]))
        X = self.net_preprocessor.transform(df)
        feat_names = [f.replace("num__", "").replace("cat__", "") for f in self.net_preprocessor.get_feature_names_out()]

        probs = self.intrusion_model.predict_proba(X)[0]
        pred_idx = int(np.argmax(probs))
        pred_label = str(self.intrusion_le.inverse_transform([pred_idx])[0])
        confidence = float(probs[pred_idx])

        # Explainable AI: SHAP values if TreeExplainer available, else global feature importances * |z|
        top_features: List[Dict[str, Any]] = []
        if self.shap_explainer is not None:
            try:
                sv = self.shap_explainer.shap_values(X)
                if isinstance(sv, list):
                    vals = sv[pred_idx][0]
                elif getattr(sv, "ndim", 0) == 3:
                    vals = sv[0, :, pred_idx]
                else:
                    vals = sv[0]
                pairs = [
                    {"feature": feat_names[i], "shap_value": round(float(vals[i]), 4)}
                    for i in range(len(feat_names))
                ]
                top_features = sorted(pairs, key=lambda x: abs(x["shap_value"]), reverse=True)[:6]
            except Exception:
                top_features = []

        if not top_features and hasattr(self.intrusion_model, "feature_importances_"):
            imps = self.intrusion_model.feature_importances_
            top_features = sorted(
                [{"feature": feat_names[i], "shap_value": round(float(imps[i] * max(abs(X[0][i]), 0.1)), 4)} for i in range(len(feat_names))],
                key=lambda x: abs(x["shap_value"]),
                reverse=True,
            )[:6]

        class_probs = {
            str(self.intrusion_le.inverse_transform([i])[0]): round(float(probs[i]), 4)
            for i in range(len(probs))
        }

        sev = self.classify_severity(
            confidence=confidence,
            asset_criticality=payload.get("asset_criticality", "Medium"),
            category=pred_label,
        )

        return {
            "predicted_category": pred_label,
            "confidence": round(confidence, 4),
            "model_name": self.metadata["network"]["intrusion_classification"]["selected_model"],
            "class_probabilities": class_probs,
            "top_contributing_features": top_features,
            "severity_assessment": sev,
            "explanation_summary": f"Classified as '{pred_label}' with {confidence*100:.1f}% model confidence.",
        }

    def predict_phishing(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.ensure_loaded()
        subject = payload.get("subject", "")
        body = payload.get("body", "")
        sender = payload.get("sender", "")
        reply_to = payload.get("reply_to_domain", "")
        att_ext = payload.get("attachment_ext", "none")

        meta_dict = extract_email_security_features(subject, body, sender, reply_to, att_ext)
        X_txt = self.phish_tfidf.transform([f"{subject} {body}"])
        X_meta = self.phish_meta_scaler.transform(pd.DataFrame([meta_dict]).to_numpy(dtype=np.float32))
        X_full = hstack([X_txt, csr_matrix(X_meta)]).tocsr()

        probs = self.phish_model.predict_proba(X_full)[0]
        pred_idx = int(np.argmax(probs))
        pred_label = str(self.phish_le.inverse_transform([pred_idx])[0])
        classes = list(self.phish_le.classes_)

        # Phishing probability = P(Potential phishing) + 0.5 * P(Suspicious)
        p_phish = float(probs[classes.index("Potential phishing")]) if "Potential phishing" in classes else 0.0
        p_susp = float(probs[classes.index("Suspicious")]) if "Suspicious" in classes else 0.0
        phishing_prob = min(1.0, p_phish + 0.5 * p_susp)

        indicators: List[str] = []
        if meta_dict["has_ip_url"] > 0:
            indicators.append("Contains IP-literal URL (common credential-harvesting tactic)")
        if meta_dict["has_http_only"] > 0:
            indicators.append("Contains unencrypted HTTP link")
        if meta_dict["urgent_keywords_count"] > 0:
            indicators.append(f"Urgent or coercive language detected ({int(meta_dict['urgent_keywords_count'])} markers)")
        if meta_dict["sensitive_info_request_count"] > 0:
            indicators.append(f"Requests sensitive credentials or financial details ({int(meta_dict['sensitive_info_request_count'])} markers)")
        if meta_dict["reply_to_mismatch"] > 0:
            indicators.append("Sender domain differs from Reply-To domain")
        if meta_dict["risky_attachment"] > 0:
            indicators.append(f"High-risk attachment extension detected (.{att_ext})")
        if not indicators:
            indicators.append("No overt phishing URL, header mismatch, or credential-request indicators found")

        return {
            "prediction": pred_label,
            "phishing_probability": round(phishing_prob, 4),
            "class_probabilities": {classes[i]: round(float(probs[i]), 4) for i in range(len(classes))},
            "model_name": self.metadata["phishing"]["served_sklearn_model"],
            "indicators": indicators,
            "extracted_features": meta_dict,
            "safety_notice": "URLs and attachments were analyzed statically and never opened or executed.",
        }

    def predict_login_anomaly(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.ensure_loaded()
        cols = [
            "failed_attempts_10m",
            "login_hour",
            "is_new_device",
            "geo_distance_km",
            "session_duration_min",
            "login_frequency_24h",
            "is_vpn_known",
        ]
        row = {
            "failed_attempts_10m": int(payload.get("failed_attempts_10m", 0)),
            "login_hour": int(payload.get("login_hour", 12)),
            "is_new_device": int(bool(payload.get("is_new_device", False))),
            "geo_distance_km": float(payload.get("geo_distance_km", 0.0)),
            "session_duration_min": float(payload.get("session_duration_min", 30.0)),
            "login_frequency_24h": int(payload.get("login_frequency_24h", 1)),
            "is_vpn_known": int(bool(payload.get("is_vpn_known", False))),
        }
        X = self.login_scaler.transform(pd.DataFrame([row])[cols])
        lr_prob = float(self.login_lr.predict_proba(X)[0][1])
        iso_raw = float(-self.login_iso.decision_function(X)[0])
        iso_score = float(1.0 / (1.0 + np.exp(-3.0 * iso_raw)))

        reasons: List[str] = []
        risk_signals = 0
        if row["failed_attempts_10m"] >= self.thresholds["failed_login_threshold"]:
            risk_signals += 1
            reasons.append(f"Repeated failed login attempts ({row['failed_attempts_10m']} in 10 min)")
        if row["login_hour"] in {0, 1, 2, 3, 4, 5, 23}:
            risk_signals += 1
            reasons.append(f"Unusual login hour ({row['login_hour']:02d}:00 UTC)")
        if row["is_new_device"]:
            risk_signals += 1
            reasons.append("Unrecognized or new device fingerprint")
        if row["geo_distance_km"] > 500 and not row["is_vpn_known"]:
            risk_signals += 1
            reasons.append(f"Unexpected geolocation jump ({row['geo_distance_km']:.0f} km)")
        if row["session_duration_min"] < 2.0 or row["session_duration_min"] > 360.0:
            risk_signals += 1
            reasons.append(f"Unusual session duration ({row['session_duration_min']:.1f} min)")
        if row["login_frequency_24h"] > 10:
            risk_signals += 1
            reasons.append(f"Abnormal 24h login frequency ({row['login_frequency_24h']} logins)")

        combined_score = round(0.5 * lr_prob + 0.5 * iso_score, 4)
        # Guardrail: avoid treating a single unusual indicator as proof of malicious compromise
        if risk_signals <= 1 and row["failed_attempts_10m"] < 5:
            verdict = "Needs Review" if risk_signals == 1 else "Normal"
            combined_score = min(combined_score, 0.58)
            if risk_signals == 1:
                reasons.append("Single unusual indicator alone is NOT proof of compromise; verify MFA or user travel.")
        elif combined_score >= 0.72 or risk_signals >= 3:
            verdict = "High-Risk Anomaly"
        elif combined_score >= 0.45 or risk_signals >= 2:
            verdict = "Needs Review"
        else:
            verdict = "Normal"

        if not reasons:
            reasons.append("Authentication behavior aligns with baseline user profile.")

        return {
            "username_target": payload.get("username_target"),
            "anomaly_score": combined_score,
            "risk_verdict": verdict,
            "independent_signals_triggered": risk_signals,
            "reasons": reasons,
            "detection_method": "Isolation Forest + Logistic Regression + Policy Guardrails",
        }


ml_service = MLInferenceService()
