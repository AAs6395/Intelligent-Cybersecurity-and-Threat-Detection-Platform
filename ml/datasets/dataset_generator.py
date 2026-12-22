"""
CyberShield AI - Dataset Loader & Clearly-Labelled Synthetic Dataset Generator.

Supports loading public cybersecurity datasets (CICIDS2017, UNSW-NB15, NSL-KDD,
Enron/Phishing CSVs) from ml/datasets/raw/ when present, and generates reproducible,
clearly labelled synthetic cybersecurity telemetry for offline development and testing.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Tuple

import numpy as np
import pandas as pd

RAW_DIR = Path(__file__).resolve().parent / "raw"
PROCESSED_DIR = Path(__file__).resolve().parent / "processed"

INTRUSION_LABELS = [
    "Normal traffic",
    "Denial-of-service indicators",
    "Brute-force indicators",
    "Suspicious scanning indicators",
    "Botnet-related indicators",
    "Web attack indicators",
    "Other suspicious activity",
]

PHISHING_LABELS = [
    "Legitimate",
    "Suspicious",
    "Potential phishing",
]


def load_or_generate_network_dataset(
    n_samples: int = 4200,
    seed: int = 42,
) -> Tuple[pd.DataFrame, str]:
    """
    Load CICIDS2017/UNSW-NB15 CSV from ml/datasets/raw/ if available,
    otherwise generate clearly-labelled synthetic network flow dataset.
    """
    custom_path = RAW_DIR / "network_traffic.csv"
    if custom_path.exists():
        df = pd.read_csv(custom_path)
        return df, f"Local CSV ({custom_path.name})"

    rng = np.random.default_rng(seed)
    protocols = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "SSH", "DNS"]

    records = []
    # Proportions: ~55% normal, 45% distributed across 6 attack categories
    class_counts = {
        "Normal traffic": int(n_samples * 0.55),
        "Denial-of-service indicators": int(n_samples * 0.12),
        "Brute-force indicators": int(n_samples * 0.09),
        "Suspicious scanning indicators": int(n_samples * 0.09),
        "Botnet-related indicators": int(n_samples * 0.06),
        "Web attack indicators": int(n_samples * 0.05),
        "Other suspicious activity": n_samples
        - (
            int(n_samples * 0.55)
            + int(n_samples * 0.12)
            + int(n_samples * 0.09)
            + int(n_samples * 0.09)
            + int(n_samples * 0.06)
            + int(n_samples * 0.05)
        ),
    }

    session_counter = 0
    base_ts = pd.Timestamp("2026-11-01T00:00:00Z")

    for label, count in class_counts.items():
        # Group flows into sessions to allow leakage-free GroupShuffleSplit
        for i in range(count):
            if i % 4 == 0:
                session_counter += 1
            session_id = f"sess-{session_counter:05d}"
            ts = base_ts + pd.Timedelta(seconds=int(rng.integers(0, 86400 * 14)))

            if label == "Normal traffic":
                proto = rng.choice(["HTTPS", "HTTP", "DNS", "TCP", "UDP"], p=[0.45, 0.2, 0.15, 0.12, 0.08])
                duration = float(np.clip(rng.exponential(4.5), 0.05, 120.0))
                src_port = int(rng.integers(1024, 65535))
                dst_port = int(rng.choice([443, 80, 53, 8080, 5432, 22]))
                packet_count = int(np.clip(rng.poisson(24), 2, 250))
                packet_size = float(np.clip(rng.normal(640, 220), 64, 1500))
                conn_freq = float(np.clip(rng.normal(5.0, 3.0), 0.5, 22.0))
                failed_conn = int(rng.choice([0, 0, 0, 1], p=[0.85, 0.05, 0.05, 0.05]))
            elif label == "Denial-of-service indicators":
                proto = rng.choice(["TCP", "UDP", "ICMP", "HTTP"], p=[0.45, 0.3, 0.15, 0.1])
                duration = float(np.clip(rng.exponential(0.6), 0.01, 8.0))
                src_port = int(rng.integers(1024, 65535))
                dst_port = int(rng.choice([80, 443, 53]))
                packet_count = int(np.clip(rng.normal(1800, 550), 350, 5000))
                packet_size = float(np.clip(rng.normal(96, 35), 40, 320))
                conn_freq = float(np.clip(rng.normal(145.0, 40.0), 45.0, 350.0))
                failed_conn = int(np.clip(rng.poisson(18), 3, 80))
            elif label == "Brute-force indicators":
                proto = rng.choice(["SSH", "TCP", "HTTPS"], p=[0.6, 0.25, 0.15])
                duration = float(np.clip(rng.normal(1.8, 0.7), 0.2, 6.0))
                src_port = int(rng.integers(20000, 65535))
                dst_port = int(rng.choice([22, 3389, 443, 21]))
                packet_count = int(np.clip(rng.normal(42, 12), 12, 120))
                packet_size = float(np.clip(rng.normal(240, 65), 80, 520))
                conn_freq = float(np.clip(rng.normal(52.0, 18.0), 18.0, 140.0))
                failed_conn = int(np.clip(rng.normal(22, 8), 6, 75))
            elif label == "Suspicious scanning indicators":
                proto = rng.choice(["TCP", "UDP", "ICMP"], p=[0.7, 0.2, 0.1])
                duration = float(np.clip(rng.exponential(0.15), 0.005, 1.2))
                src_port = int(rng.integers(30000, 65535))
                dst_port = int(rng.integers(1, 10000))
                packet_count = int(np.clip(rng.poisson(3), 1, 12))
                packet_size = float(np.clip(rng.normal(64, 14), 40, 128))
                conn_freq = float(np.clip(rng.normal(88.0, 28.0), 28.0, 220.0))
                failed_conn = int(np.clip(rng.normal(35, 12), 8, 120))
            elif label == "Botnet-related indicators":
                proto = rng.choice(["HTTP", "HTTPS", "TCP", "DNS"], p=[0.35, 0.3, 0.2, 0.15])
                duration = float(np.clip(rng.normal(42.0, 15.0), 8.0, 180.0))
                src_port = int(rng.integers(1024, 65535))
                dst_port = int(rng.choice([443, 8443, 6667, 8080]))
                packet_count = int(np.clip(rng.normal(190, 60), 40, 600))
                packet_size = float(np.clip(rng.normal(380, 110), 120, 900))
                conn_freq = float(np.clip(rng.normal(28.0, 9.0), 8.0, 65.0))
                failed_conn = int(np.clip(rng.poisson(4), 0, 20))
            elif label == "Web attack indicators":
                proto = rng.choice(["HTTP", "HTTPS"], p=[0.45, 0.55])
                duration = float(np.clip(rng.normal(3.2, 1.5), 0.2, 20.0))
                src_port = int(rng.integers(1024, 65535))
                dst_port = int(rng.choice([80, 443, 8080, 8443]))
                packet_count = int(np.clip(rng.normal(85, 30), 20, 320))
                packet_size = float(np.clip(rng.normal(1180, 220), 450, 1500))
                conn_freq = float(np.clip(rng.normal(32.0, 12.0), 10.0, 85.0))
                failed_conn = int(np.clip(rng.poisson(7), 1, 30))
            else:  # Other suspicious activity (e.g., unusual large data transfer)
                proto = rng.choice(["TCP", "HTTPS", "DNS"], p=[0.4, 0.4, 0.2])
                duration = float(np.clip(rng.normal(68.0, 25.0), 10.0, 240.0))
                src_port = int(rng.integers(1024, 65535))
                dst_port = int(rng.choice([443, 21, 9001, 53]))
                packet_count = int(np.clip(rng.normal(950, 300), 250, 3000))
                packet_size = float(np.clip(rng.normal(1340, 140), 800, 1500))
                conn_freq = float(np.clip(rng.normal(18.0, 7.0), 4.0, 50.0))
                failed_conn = int(np.clip(rng.poisson(2), 0, 14))

            bytes_transferred = float(packet_count * packet_size * rng.uniform(0.88, 1.12))
            traffic_rate = float(bytes_transferred / max(duration, 0.01))
            is_anomaly = 0 if label == "Normal traffic" else 1

            records.append(
                {
                    "session_group_id": session_id,
                    "timestamp": ts.isoformat(),
                    "duration": round(duration, 4),
                    "protocol_type": str(proto),
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "packet_count": packet_count,
                    "packet_size": round(packet_size, 2),
                    "bytes_transferred": round(bytes_transferred, 2),
                    "connection_frequency": round(conn_freq, 2),
                    "failed_connection_count": failed_conn,
                    "traffic_rate": round(traffic_rate, 2),
                    "label": label,
                    "is_anomaly": is_anomaly,
                }
            )

    df = pd.DataFrame(records).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    # Inject ~1.5% realistic missing numeric values to verify cleaning/imputation pipeline
    missing_idx = rng.choice(df.index, size=max(10, int(len(df) * 0.015)), replace=False)
    df.loc[missing_idx[: len(missing_idx) // 2], "packet_size"] = np.nan
    df.loc[missing_idx[len(missing_idx) // 2 :], "traffic_rate"] = np.nan

    return df, "SYNTHETIC_DEMO_NETWORK_TELEMETRY (CICIDS2017/UNSW-NB15 schema compatible)"


def load_or_generate_phishing_dataset(
    n_samples: int = 1800,
    seed: int = 42,
) -> Tuple[pd.DataFrame, str]:
    """
    Load public phishing/Enron CSV from ml/datasets/raw/ if available,
    otherwise generate clearly-labelled synthetic email security dataset.
    """
    custom_path = RAW_DIR / "phishing_emails.csv"
    if custom_path.exists():
        df = pd.read_csv(custom_path)
        return df, f"Local CSV ({custom_path.name})"

    rng = np.random.default_rng(seed)

    legit_templates = [
        ("Weekly Engineering Sprint Review", "Hi team, please find the sprint notes and retrospective agenda attached for tomorrow's meeting at 10 AM.", "pm@company-internal.example", "company-internal.example", "https://intranet.company-internal.example/sprint", "none", 0),
        ("Q4 Infrastructure Maintenance Window", "Scheduled maintenance on cluster-east will occur Sunday 02:00 UTC. No action required from staff.", "ops@company-internal.example", "company-internal.example", "https://status.company-internal.example", "none", 0),
        ("Invoice #4082 Payment Confirmation", "Thank you for your subscription renewal. Your receipt PDF is archived in the billing portal.", "billing@trusted-vendor.example", "trusted-vendor.example", "https://billing.trusted-vendor.example/receipts", "pdf", 0),
        ("Security Awareness Monthly Digest", "Reminder: always verify sender addresses and report suspicious messages via the SOC portal.", "security@company-internal.example", "company-internal.example", "https://soc.company-internal.example/training", "none", 0),
        ("Pull Request Approved: Auth Module", "Your changes to the JWT validation middleware passed CI checks and are ready to merge.", "noreply@git-enterprise.example", "git-enterprise.example", "https://git-enterprise.example/repo/pr/88", "none", 0),
    ]

    suspicious_templates = [
        ("Action Needed: Update Your Vendor Profile", "Please review your vendor contact details before Friday to avoid delays in processing.", "support@vendor-portal-update.example", "mail-relay-99.example", "http://vendor-portal-update.example/profile", "none", 1),
        ("Unusual Login Attempt Notification", "We noticed a sign-in from a new browser. If this was not you, check your account preferences using the link.", "alert@account-notice-check.example", "account-notice-check.example", "http://198.51.100.44/check-session", "none", 1),
        ("Shared Document: Q4_Compensation_Draft", "A colleague shared a spreadsheet with you. Open the file to review updated figures.", "docs-share@cloud-files-review.example", "mailer-unknown.example", "http://cloud-files-review.example/open?id=92", "xlsx", 1),
        ("IT Helpdesk Ticket #9812 Follow-up", "Your ticket remains open. Reply with your workstation hostname and department confirmation.", "helpdesk@it-support-desk.example", "it-support-desk.example", "http://it-support-desk.example/ticket", "none", 0),
    ]

    phishing_templates = [
        ("URGENT: Password Expires in 2 Hours - Verify Now", "CRITICAL SECURITY ALERT: Your corporate password will be suspended immediately unless you verify your password, MFA code, and employee ID at our secure portal.", "security@corp-login-verify.example", "anon-mailer-x1.example", "http://192.0.2.77/corp-sso-login", "html", 1),
        ("Immediate Payroll Direct Deposit Re-Verification", "Failure to confirm your banking routing number, SSN last 4, and login credentials within 1 hour will freeze your paycheck.", "payroll@hr-benefits-verify.example", "external-bounce-7.example", "http://hr-benefits-verify.example/auth/login", "docm", 1),
        ("Wire Transfer Approval Required Today - CEO", "I am in a confidential board meeting. Process this urgent wire payment and confirm your corporate credentials immediately.", "ceo-office@executive-mail-alert.example", "spoof-relay-02.example", "http://executive-mail-alert.example/wire-auth", "zip", 1),
        ("Microsoft 365 Quarantine: 6 Blocked Messages", "Click immediately to release quarantined emails by entering your corporate username and password before deletion.", "quarantine@m365-security-release.example", "relay-untrusted.example", "http://203.0.113.19/o365-reauth", "exe", 1),
        ("Tax Refund & Account Verification Mandatory", "Submit your credit card, PIN, and portal password immediately to avoid account lock and penalty fees.", "support@tax-refund-secure.example", "bounce-node.example", "http://tax-refund-secure.example/verify", "scr", 1),
    ]

    noise_phrases = [
        " Reference ID: ",
        " Ticket #",
        " Tracking Code ",
        " Internal Ref ",
    ]

    records = []
    counts = {
        "Legitimate": int(n_samples * 0.50),
        "Suspicious": int(n_samples * 0.22),
        "Potential phishing": n_samples - int(n_samples * 0.50) - int(n_samples * 0.22),
    }

    for label, count in counts.items():
        pool = (
            legit_templates
            if label == "Legitimate"
            else suspicious_templates
            if label == "Suspicious"
            else phishing_templates
        )
        for idx in range(count):
            subj, body, sender, reply_domain, url, att_ext, reply_mismatch = pool[idx % len(pool)]
            suffix = f"{rng.choice(noise_phrases)}{int(rng.integers(1000, 99999))}"
            full_subj = f"{subj} [{int(rng.integers(10, 999))}]" if rng.random() < 0.35 else subj
            full_body = f"{body}{suffix} Link: {url}"
            if rng.random() < 0.25 and label != "Legitimate":
                full_body += " Act immediately before account suspension."
            if rng.random() < 0.2 and label == "Potential phishing":
                full_body += " Enter password and verify MFA token."

            content_hash = hashlib.sha256(f"{full_subj}|{full_body}|{sender}".encode()).hexdigest()[:16]
            records.append(
                {
                    "email_id": f"email-{content_hash}",
                    "subject": full_subj,
                    "body": full_body,
                    "sender": sender,
                    "reply_to_domain": reply_domain,
                    "reply_to_mismatch": reply_mismatch,
                    "url": url,
                    "attachment_ext": att_ext,
                    "label": label,
                }
            )

    df = pd.DataFrame(records).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df, "SYNTHETIC_DEMO_PHISHING_EMAILS (Enron/Phishing structure compatible)"


def load_or_generate_login_dataset(
    n_samples: int = 1600,
    seed: int = 42,
) -> Tuple[pd.DataFrame, str]:
    """Generate clearly-labelled authentication telemetry for suspicious login detection."""
    custom_path = RAW_DIR / "login_events.csv"
    if custom_path.exists():
        df = pd.read_csv(custom_path)
        return df, f"Local CSV ({custom_path.name})"

    rng = np.random.default_rng(seed)
    records = []
    n_normal = int(n_samples * 0.72)
    n_susp = n_samples - n_normal

    for _ in range(n_normal):
        records.append(
            {
                "failed_attempts_10m": int(rng.choice([0, 0, 0, 1, 2], p=[0.65, 0.15, 0.1, 0.07, 0.03])),
                "login_hour": int(np.clip(rng.normal(13, 3.5), 6, 22)),
                "is_new_device": int(rng.random() < 0.08),
                "geo_distance_km": float(np.clip(rng.exponential(18.0), 0.0, 250.0)),
                "session_duration_min": float(np.clip(rng.normal(55.0, 25.0), 5.0, 240.0)),
                "login_frequency_24h": int(np.clip(rng.poisson(2), 1, 8)),
                "is_vpn_known": int(rng.random() < 0.35),
                "is_suspicious": 0,
            }
        )

    for _ in range(n_susp):
        # Multi-indicator anomalous logins (not single-factor triggers)
        records.append(
            {
                "failed_attempts_10m": int(np.clip(rng.normal(11, 5), 3, 40)),
                "login_hour": int(rng.choice([0, 1, 2, 3, 4, 5, 23])),
                "is_new_device": int(rng.random() < 0.85),
                "geo_distance_km": float(np.clip(rng.normal(3200.0, 1400.0), 400.0, 12000.0)),
                "session_duration_min": float(np.clip(rng.choice([1.2, 2.5, 420.0, 510.0]), 0.5, 600.0)),
                "login_frequency_24h": int(np.clip(rng.normal(24, 9), 7, 80)),
                "is_vpn_known": int(rng.random() < 0.10),
                "is_suspicious": 1,
            }
        )

    df = pd.DataFrame(records).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df, "SYNTHETIC_DEMO_LOGIN_TELEMETRY"
