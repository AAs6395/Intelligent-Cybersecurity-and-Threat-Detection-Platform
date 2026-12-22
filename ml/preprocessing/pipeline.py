"""
CyberShield AI - Leakage-Free Data Cleaning, Feature Engineering & Splitting Pipeline.
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from imblearn.over_sampling import RandomOverSampler
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.model_selection import GroupShuffleSplit, StratifiedShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

NETWORK_NUMERIC_FEATURES: List[str] = [
    "duration",
    "src_port",
    "dst_port",
    "packet_count",
    "packet_size",
    "bytes_transferred",
    "connection_frequency",
    "failed_connection_count",
    "traffic_rate",
    "bytes_per_packet",
    "failed_ratio",
]

NETWORK_CATEGORICAL_FEATURES: List[str] = ["protocol_type"]

URGENT_KEYWORDS = [
    "urgent",
    "immediately",
    "verify",
    "suspended",
    "expire",
    "freeze",
    "mandatory",
    "action needed",
    "critical",
    "within 1 hour",
    "within 2 hours",
]

SENSITIVE_KEYWORDS = [
    "password",
    "mfa",
    "ssn",
    "routing number",
    "credit card",
    "pin",
    "credentials",
    "username",
    "token",
    "wire transfer",
]

RISKY_EXTENSIONS = {"html", "htm", "exe", "scr", "zip", "docm", "xlsm", "js", "vbs", "bat"}


def engineer_network_features(df: pd.DataFrame) -> pd.DataFrame:
    """Clean missing/duplicate network records and compute derived security features."""
    cleaned = df.copy()
    cleaned = cleaned.drop_duplicates().reset_index(drop=True)

    # Ensure numeric types safely
    base_num_cols = [
        "duration",
        "src_port",
        "dst_port",
        "packet_count",
        "packet_size",
        "bytes_transferred",
        "connection_frequency",
        "failed_connection_count",
        "traffic_rate",
    ]
    for col in base_num_cols:
        if col not in cleaned.columns:
            cleaned[col] = 0.0
        cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce")

    if "protocol_type" not in cleaned.columns:
        cleaned["protocol_type"] = "TCP"
    cleaned["protocol_type"] = cleaned["protocol_type"].fillna("TCP").astype(str).str.upper()

    # Derived features (safe division)
    pkt_safe = cleaned["packet_count"].fillna(1.0).clip(lower=1.0)
    conn_safe = cleaned["connection_frequency"].fillna(1.0).clip(lower=1.0)
    cleaned["bytes_per_packet"] = cleaned["bytes_transferred"].fillna(0.0) / pkt_safe
    cleaned["failed_ratio"] = cleaned["failed_connection_count"].fillna(0.0) / conn_safe
    return cleaned


def build_network_preprocessor() -> ColumnTransformer:
    """Build scikit-learn ColumnTransformer with median imputation, scaling, and one-hot encoding."""
    numeric_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipe, NETWORK_NUMERIC_FEATURES),
            ("cat", categorical_pipe, NETWORK_CATEGORICAL_FEATURES),
        ]
    )


def split_network_dataset_leakage_free(
    df: pd.DataFrame,
    test_size: float = 0.2,
    val_size: float = 0.15,
    seed: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Split dataset into train, validation, and test partitions using session_group_id
    when present so related flows never leak across splits.
    """
    if "session_group_id" in df.columns:
        gss_test = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
        train_val_idx, test_idx = next(gss_test.split(df, df["label"], groups=df["session_group_id"]))
        train_val_df = df.iloc[train_val_idx].reset_index(drop=True)
        test_df = df.iloc[test_idx].reset_index(drop=True)

        rel_val = val_size / (1.0 - test_size)
        gss_val = GroupShuffleSplit(n_splits=1, test_size=rel_val, random_state=seed + 1)
        train_idx, val_idx = next(
            gss_val.split(train_val_df, train_val_df["label"], groups=train_val_df["session_group_id"])
        )
        train_df = train_val_df.iloc[train_idx].reset_index(drop=True)
        val_df = train_val_df.iloc[val_idx].reset_index(drop=True)
        return train_df, val_df, test_df

    sss1 = StratifiedShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    tv_idx, test_idx = next(sss1.split(df, df["label"]))
    train_val_df = df.iloc[tv_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)

    rel_val = val_size / (1.0 - test_size)
    sss2 = StratifiedShuffleSplit(n_splits=1, test_size=rel_val, random_state=seed + 1)
    tr_idx, val_idx = next(sss2.split(train_val_df, train_val_df["label"]))
    return (
        train_val_df.iloc[tr_idx].reset_index(drop=True),
        train_val_df.iloc[val_idx].reset_index(drop=True),
        test_df,
    )


def oversample_training_only(X_train: np.ndarray, y_train: np.ndarray, seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    """Apply oversampling strictly to training data to handle class imbalance without leakage."""
    ros = RandomOverSampler(random_state=seed)
    return ros.fit_resample(X_train, y_train)


def extract_email_security_features(
    subject: str,
    body: str,
    sender: str = "",
    reply_to_domain: str = "",
    attachment_ext: str = "none",
) -> Dict[str, float]:
    """Extract deterministic defensive email indicators without opening URLs or attachments."""
    combined = f"{subject} {body}".lower()
    urls = re.findall(r"https?://[^\s<>'\"]+", f"{body}")
    has_ip_url = 1.0 if any(re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", u) for u in urls) else 0.0
    has_http_only = 1.0 if any(u.startswith("http://") for u in urls) else 0.0
    urgent_hits = sum(1 for kw in URGENT_KEYWORDS if kw in combined)
    sensitive_hits = sum(1 for kw in SENSITIVE_KEYWORDS if kw in combined)

    sender_domain = sender.split("@")[-1].lower().strip() if "@" in sender else ""
    reply_domain = reply_to_domain.lower().strip()
    reply_mismatch = 1.0 if (sender_domain and reply_domain and sender_domain != reply_domain) else 0.0

    ext_clean = (attachment_ext or "none").lower().strip().lstrip(".")
    risky_attachment = 1.0 if ext_clean in RISKY_EXTENSIONS else 0.0
    exclamation_count = float(subject.count("!") + body.count("!"))

    return {
        "url_count": float(len(urls)),
        "has_ip_url": has_ip_url,
        "has_http_only": has_http_only,
        "urgent_keywords_count": float(urgent_hits),
        "sensitive_info_request_count": float(sensitive_hits),
        "reply_to_mismatch": reply_mismatch,
        "risky_attachment": risky_attachment,
        "exclamation_count": exclamation_count,
        "body_length": float(len(body)),
        "subject_length": float(len(subject)),
    }
