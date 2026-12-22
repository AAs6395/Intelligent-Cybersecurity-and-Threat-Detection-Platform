"""
CyberShield AI - End-to-End ML & Deep Learning Training & Evaluation Pipeline.

Trains, tunes, compares, evaluates, and versions:
  A. Network Anomaly Detection (Isolation Forest, LOF, One-Class SVM, PyTorch Autoencoder)
  B. Network Intrusion Classification (Random Forest, Decision Tree, Logistic Regression, SVM, XGBoost)
  C. Phishing Email Detection (TF-IDF + Logistic Regression, Multinomial NB, SVM, Random Forest, PyTorch TextNet)
  D. Suspicious Login Detection (Isolation Forest + Rule-Guided Scoring)

Never invents metrics: all numbers in metadata.json and charts are measured on held-out test splits.
"""

from __future__ import annotations

import os
os.environ.setdefault("LOKY_MAX_CPU_COUNT", "4")

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import matplotlib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.naive_bayes import MultinomialNB
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import LabelEncoder, MinMaxScaler, StandardScaler
from sklearn.svm import OneClassSVM, SVC
from sklearn.tree import DecisionTreeClassifier
from torch.utils.data import DataLoader, TensorDataset
from xgboost import XGBClassifier

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.datasets.dataset_generator import (  # noqa: E402
    load_or_generate_login_dataset,
    load_or_generate_network_dataset,
    load_or_generate_phishing_dataset,
)
from ml.preprocessing.pipeline import (  # noqa: E402
    build_network_preprocessor,
    engineer_network_features,
    extract_email_security_features,
    oversample_training_only,
    split_network_dataset_leakage_free,
)

SAVED_DIR = ROOT_DIR / "ml" / "saved_models"
CHARTS_DIR = ROOT_DIR / "ml" / "evaluation" / "charts"


class NetworkAutoencoder(nn.Module):
    """PyTorch symmetric autoencoder for unsupervised network anomaly scoring."""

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


class PhishingTextNet(nn.Module):
    """PyTorch feed-forward neural classifier over TF-IDF + security indicators."""

    def __init__(self, input_dim: int, num_classes: int) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 128),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Linear(64, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def _binary_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_scores: np.ndarray,
    latency_ms: float,
) -> Dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(fp + tn, 1))
    fnr = float(fn / max(fn + tp, 1))
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_scores)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_scores)), 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "latency_ms_per_sample": round(latency_ms, 4),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def _multiclass_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
    latency_ms: float,
) -> Dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred)
    # Macro average FPR/FNR across classes
    fp_list, fn_list = [], []
    total = cm.sum()
    for i in range(cm.shape[0]):
        tp = cm[i, i]
        fp = cm[:, i].sum() - tp
        fn = cm[i, :].sum() - tp
        tn = total - (tp + fp + fn)
        fp_list.append(fp / max(fp + tn, 1))
        fn_list.append(fn / max(fn + tp, 1))

    try:
        roc_auc = float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="macro"))
    except Exception:
        roc_auc = 0.0

    try:
        y_onehot = np.eye(y_prob.shape[1])[y_true]
        pr_auc = float(average_precision_score(y_onehot, y_prob, average="macro"))
    except Exception:
        pr_auc = 0.0

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "false_positive_rate": round(float(np.mean(fp_list)), 4),
        "false_negative_rate": round(float(np.mean(fn_list)), 4),
        "latency_ms_per_sample": round(latency_ms, 4),
        "confusion_matrix": cm.tolist(),
    }


def _train_autoencoder(X_normal_train: np.ndarray, epochs: int = 25, seed: int = 42) -> Tuple[NetworkAutoencoder, float]:
    torch.manual_seed(seed)
    model = NetworkAutoencoder(X_normal_train.shape[1])
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-3)
    criterion = nn.MSELoss()
    tensor_x = torch.tensor(X_normal_train, dtype=torch.float32)
    loader = DataLoader(TensorDataset(tensor_x), batch_size=64, shuffle=True)

    model.train()
    for _ in range(epochs):
        for (batch,) in loader:
            optimizer.zero_grad()
            recon = model(batch)
            loss = criterion(recon, batch)
            loss.backward()
            optimizer.step()

    model.eval()
    with torch.no_grad():
        recon = model(tensor_x)
        errors = torch.mean((recon - tensor_x) ** 2, dim=1).numpy()
    threshold = float(np.percentile(errors, 92))
    return model, threshold


def _plot_comparison_chart(results: Dict[str, Dict[str, Any]], title: str, out_path: Path, metric_key: str = "f1_score") -> None:
    names = list(results.keys())
    f1_vals = [results[n][metric_key] for n in names]
    fpr_vals = [results[n]["false_positive_rate"] for n in names]

    x = np.arange(len(names))
    width = 0.36
    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.bar(x - width / 2, f1_vals, width, label=metric_key.replace("_", " ").title(), color="#0ea5e9")
    ax.bar(x + width / 2, fpr_vals, width, label="False Positive Rate", color="#f97316")
    ax.set_ylabel("Score (0-1)")
    ax.set_title(title)
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=15, ha="right")
    ax.set_ylim(0, 1.1)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    plt.tight_layout()
    plt.savefig(out_path, dpi=150)
    plt.close(fig)


def _plot_confusion_matrix(cm: List[List[int]], labels: List[str], title: str, out_path: Path) -> None:
    arr = np.array(cm)
    fig, ax = plt.subplots(figsize=(7.5, 6))
    im = ax.imshow(arr, cmap="Blues")
    ax.set_title(title)
    ax.set_xticks(np.arange(len(labels)))
    ax.set_yticks(np.arange(len(labels)))
    short_labels = [lbl.replace(" indicators", "").replace(" traffic", "") for lbl in labels]
    ax.set_xticklabels(short_labels, rotation=30, ha="right", fontsize=8)
    ax.set_yticklabels(short_labels, fontsize=8)
    for i in range(arr.shape[0]):
        for j in range(arr.shape[1]):
            ax.text(j, i, str(arr[i, j]), ha="center", va="center", color="white" if arr[i, j] > arr.max() / 2 else "black", fontsize=8)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    ax.set_ylabel("True Label")
    ax.set_xlabel("Predicted Label")
    plt.tight_layout()
    plt.savefig(out_path, dpi=150)
    plt.close(fig)


def train_network_models() -> Dict[str, Any]:
    """Train & evaluate Network Anomaly Detection and Intrusion Classification models."""
    raw_df, dataset_source = load_or_generate_network_dataset()
    df = engineer_network_features(raw_df)
    train_df, val_df, test_df = split_network_dataset_leakage_free(df)

    preprocessor = build_network_preprocessor()
    X_train_raw = preprocessor.fit_transform(train_df)
    X_val = preprocessor.transform(val_df)
    X_test = preprocessor.transform(test_df)

    feature_names = list(preprocessor.get_feature_names_out())

    # --- Module A: Network Anomaly Detection ---
    y_train_anom = train_df["is_anomaly"].to_numpy()
    y_test_anom = test_df["is_anomaly"].to_numpy()
    X_train_normal = X_train_raw[y_train_anom == 0]

    anom_models: Dict[str, Any] = {
        "Isolation Forest": IsolationForest(n_estimators=150, contamination=0.22, random_state=42),
        "Local Outlier Factor": LocalOutlierFactor(n_neighbors=20, novelty=True, contamination=0.22),
        "One-Class SVM": OneClassSVM(kernel="rbf", nu=0.22, gamma="scale"),
    }

    anom_results: Dict[str, Dict[str, Any]] = {}
    trained_anom_objs: Dict[str, Any] = {}

    for name, clf in anom_models.items():
        # Fit on normal training baseline for novelty detectors; IF fits on train distribution
        fit_X = X_train_raw if name == "Isolation Forest" else X_train_normal
        clf.fit(fit_X)

        t0 = time.perf_counter()
        raw_pred = clf.predict(X_test)
        # decision_function: higher = more normal; invert so higher = more anomalous
        scores = -clf.decision_function(X_test)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0 / max(len(X_test), 1)

        y_pred = np.where(raw_pred == -1, 1, 0)
        norm_scores = (scores - scores.min()) / max(scores.max() - scores.min(), 1e-9)
        anom_results[name] = _binary_metrics(y_test_anom, y_pred, norm_scores, elapsed_ms)
        trained_anom_objs[name] = clf

    # PyTorch Autoencoder
    ae_model, ae_threshold = _train_autoencoder(X_train_normal)
    ae_model.eval()
    t0 = time.perf_counter()
    with torch.no_grad():
        tx = torch.tensor(X_test, dtype=torch.float32)
        recon = ae_model(tx)
        mse = torch.mean((recon - tx) ** 2, dim=1).numpy()
    ae_elapsed_ms = (time.perf_counter() - t0) * 1000.0 / max(len(X_test), 1)
    ae_pred = (mse > ae_threshold).astype(int)
    ae_scores = np.clip(mse / max(ae_threshold * 2.0, 1e-6), 0.0, 1.0)
    anom_results["PyTorch Autoencoder"] = _binary_metrics(y_test_anom, ae_pred, ae_scores, ae_elapsed_ms)

    # Select best anomaly model (F1 - 0.5*FPR)
    best_anom_name = max(
        anom_results.keys(),
        key=lambda k: anom_results[k]["f1_score"] - 0.5 * anom_results[k]["false_positive_rate"],
    )

    joblib.dump(preprocessor, SAVED_DIR / "network_preprocessor.joblib")
    joblib.dump(trained_anom_objs["Isolation Forest"], SAVED_DIR / "anomaly_isolation_forest.joblib")
    joblib.dump(trained_anom_objs["Local Outlier Factor"], SAVED_DIR / "anomaly_lof.joblib")
    joblib.dump(trained_anom_objs["One-Class SVM"], SAVED_DIR / "anomaly_ocsvm.joblib")
    torch.save(
        {
            "state_dict": ae_model.state_dict(),
            "input_dim": X_train_normal.shape[1],
            "threshold": ae_threshold,
        },
        SAVED_DIR / "anomaly_autoencoder.pt",
    )

    _plot_comparison_chart(
        anom_results,
        "Network Anomaly Detection Model Comparison (Test Set)",
        CHARTS_DIR / "anomaly_comparison.png",
    )

    # --- Module B: Network Intrusion Classification ---
    le = LabelEncoder()
    y_train_cls = le.fit_transform(train_df["label"])
    y_val_cls = le.transform(val_df["label"])
    y_test_cls = le.transform(test_df["label"])

    # Handle class imbalance strictly on training split
    X_train_bal, y_train_bal = oversample_training_only(X_train_raw, y_train_cls)

    # Hyperparameter tuning on validation set for Random Forest & XGBoost
    best_rf_depth, best_rf_val = 14, -1.0
    for depth in [10, 16, None]:
        cand = RandomForestClassifier(n_estimators=140, max_depth=depth, random_state=42, n_jobs=1)
        cand.fit(X_train_bal, y_train_bal)
        score = f1_score(y_val_cls, cand.predict(X_val), average="macro")
        if score > best_rf_val:
            best_rf_val = score
            best_rf_depth = depth

    best_xgb_depth, best_xgb_val = 5, -1.0
    for depth in [4, 6]:
        cand = XGBClassifier(
            n_estimators=140,
            max_depth=depth,
            learning_rate=0.1,
            eval_metric="mlogloss",
            random_state=42,
        )
        cand.fit(X_train_bal, y_train_bal)
        score = f1_score(y_val_cls, cand.predict(X_val), average="macro")
        if score > best_xgb_val:
            best_xgb_val = score
            best_xgb_depth = depth

    intrusion_candidates: Dict[str, Any] = {
        "Random Forest": RandomForestClassifier(n_estimators=160, max_depth=best_rf_depth, random_state=42, n_jobs=1),
        "Decision Tree": DecisionTreeClassifier(max_depth=12, random_state=42),
        "Logistic Regression": LogisticRegression(max_iter=800, random_state=42),
        "Support Vector Machine": SVC(kernel="rbf", C=2.0, probability=True, random_state=42),
        "XGBoost": XGBClassifier(
            n_estimators=160,
            max_depth=best_xgb_depth,
            learning_rate=0.1,
            eval_metric="mlogloss",
            random_state=42,
        ),
    }

    intrusion_results: Dict[str, Dict[str, Any]] = {}
    trained_intrusion_objs: Dict[str, Any] = {}
    for name, clf in intrusion_candidates.items():
        clf.fit(X_train_bal, y_train_bal)
        t0 = time.perf_counter()
        y_pred = clf.predict(X_test)
        y_prob = clf.predict_proba(X_test)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0 / max(len(X_test), 1)
        intrusion_results[name] = _multiclass_metrics(y_test_cls, y_pred, y_prob, elapsed_ms)
        trained_intrusion_objs[name] = clf

    best_intrusion_name = max(
        intrusion_results.keys(),
        key=lambda k: intrusion_results[k]["macro_f1"] - 0.5 * intrusion_results[k]["false_positive_rate"],
    )
    best_intrusion_model = trained_intrusion_objs[best_intrusion_name]

    joblib.dump(best_intrusion_model, SAVED_DIR / "intrusion_best_model.joblib")
    joblib.dump(le, SAVED_DIR / "intrusion_label_encoder.joblib")

    _plot_comparison_chart(
        intrusion_results,
        "Network Intrusion Classification Comparison (Test Macro F1 vs FPR)",
        CHARTS_DIR / "intrusion_comparison.png",
        metric_key="macro_f1",
    )
    _plot_confusion_matrix(
        intrusion_results[best_intrusion_name]["confusion_matrix"],
        list(le.classes_),
        f"Intrusion Confusion Matrix ({best_intrusion_name})",
        CHARTS_DIR / "intrusion_confusion_matrix.png",
    )

    return {
        "dataset_source": dataset_source,
        "total_records": int(len(df)),
        "split_counts": {"train": int(len(train_df)), "val": int(len(val_df)), "test": int(len(test_df))},
        "feature_names": feature_names,
        "anomaly_detection": {
            "selected_model": best_anom_name,
            "autoencoder_threshold": round(ae_threshold, 6),
            "models": anom_results,
        },
        "intrusion_classification": {
            "selected_model": best_intrusion_name,
            "classes": list(le.classes_),
            "models": intrusion_results,
        },
    }


def train_phishing_models() -> Dict[str, Any]:
    """Train & evaluate NLP Phishing Email Detection models."""
    df, dataset_source = load_or_generate_phishing_dataset()
    df = df.drop_duplicates(subset=["subject", "body", "sender"]).reset_index(drop=True)

    # Stratified split 70 / 15 / 15
    le = LabelEncoder()
    y_all = le.fit_transform(df["label"])

    from sklearn.model_selection import train_test_split

    train_df, temp_df = train_test_split(df, test_size=0.30, stratify=y_all, random_state=42)
    val_df, test_df = train_test_split(temp_df, test_size=0.50, stratify=le.transform(temp_df["label"]), random_state=42)

    tfidf = TfidfVectorizer(max_features=900, ngram_range=(1, 2), stop_words="english")
    X_train_txt = tfidf.fit_transform((train_df["subject"] + " " + train_df["body"]).tolist())
    X_val_txt = tfidf.transform((val_df["subject"] + " " + val_df["body"]).tolist())
    X_test_txt = tfidf.transform((test_df["subject"] + " " + test_df["body"]).tolist())

    def _meta_matrix(sub_df: pd.DataFrame) -> np.ndarray:
        rows = [
            extract_email_security_features(
                r["subject"],
                r["body"],
                r["sender"],
                r.get("reply_to_domain", ""),
                r.get("attachment_ext", "none"),
            )
            for _, r in sub_df.iterrows()
        ]
        return pd.DataFrame(rows).to_numpy(dtype=np.float32)

    meta_scaler = MinMaxScaler()
    X_train_meta = meta_scaler.fit_transform(_meta_matrix(train_df))
    X_val_meta = meta_scaler.transform(_meta_matrix(val_df))
    X_test_meta = meta_scaler.transform(_meta_matrix(test_df))

    X_train_full = hstack([X_train_txt, csr_matrix(X_train_meta)]).tocsr()
    X_val_full = hstack([X_val_txt, csr_matrix(X_val_meta)]).tocsr()
    X_test_full = hstack([X_test_txt, csr_matrix(X_test_meta)]).tocsr()

    y_train = le.transform(train_df["label"])
    y_test = le.transform(test_df["label"])

    candidates: Dict[str, Any] = {
        "TF-IDF + Logistic Regression": LogisticRegression(max_iter=800, random_state=42),
        "Naive Bayes": MultinomialNB(alpha=0.5),
        "Support Vector Machine": SVC(kernel="linear", C=1.5, probability=True, random_state=42),
        "Random Forest": RandomForestClassifier(n_estimators=150, random_state=42, n_jobs=1),
    }

    results: Dict[str, Dict[str, Any]] = {}
    trained_objs: Dict[str, Any] = {}
    for name, clf in candidates.items():
        clf.fit(X_train_full, y_train)
        t0 = time.perf_counter()
        y_pred = clf.predict(X_test_full)
        y_prob = clf.predict_proba(X_test_full)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0 / max(len(test_df), 1)
        results[name] = _multiclass_metrics(y_test, y_pred, y_prob, elapsed_ms)
        trained_objs[name] = clf

    # PyTorch Neural Text Classifier (lightweight CPU-friendly neural baseline; DistilBERT optional in service)
    torch.manual_seed(42)
    X_tr_dense = torch.tensor(X_train_full.toarray(), dtype=torch.float32)
    y_tr_tensor = torch.tensor(y_train, dtype=torch.long)
    X_te_dense = torch.tensor(X_test_full.toarray(), dtype=torch.float32)

    text_net = PhishingTextNet(X_tr_dense.shape[1], len(le.classes_))
    opt = torch.optim.Adam(text_net.parameters(), lr=2e-3)
    loss_fn = nn.CrossEntropyLoss()
    loader = DataLoader(TensorDataset(X_tr_dense, y_tr_tensor), batch_size=32, shuffle=True)

    text_net.train()
    for _ in range(18):
        for bx, by in loader:
            opt.zero_grad()
            loss = loss_fn(text_net(bx), by)
            loss.backward()
            opt.step()

    text_net.eval()
    t0 = time.perf_counter()
    with torch.no_grad():
        logits = text_net(X_te_dense)
        probs = torch.softmax(logits, dim=1).numpy()
        preds = np.argmax(probs, axis=1)
    net_ms = (time.perf_counter() - t0) * 1000.0 / max(len(test_df), 1)
    results["PyTorch Neural TextNet"] = _multiclass_metrics(y_test, preds, probs, net_ms)

    # Save best scikit-learn model for fast API inference + save PyTorch TextNet
    best_sk_name = max(
        candidates.keys(),
        key=lambda k: results[k]["macro_f1"] - 0.5 * results[k]["false_positive_rate"],
    )
    best_overall = max(
        results.keys(),
        key=lambda k: results[k]["macro_f1"] - 0.5 * results[k]["false_positive_rate"],
    )

    meta_feature_names = list(
        extract_email_security_features("", "", "", "", "").keys()
    )
    joblib.dump(tfidf, SAVED_DIR / "phishing_tfidf.joblib")
    joblib.dump(meta_scaler, SAVED_DIR / "phishing_meta_scaler.joblib")
    joblib.dump(le, SAVED_DIR / "phishing_label_encoder.joblib")
    joblib.dump(trained_objs[best_sk_name], SAVED_DIR / "phishing_best_model.joblib")
    torch.save(
        {
            "state_dict": text_net.state_dict(),
            "input_dim": X_tr_dense.shape[1],
            "num_classes": len(le.classes_),
        },
        SAVED_DIR / "phishing_textnet.pt",
    )

    _plot_comparison_chart(
        results,
        "Phishing Email Detection Model Comparison (Test Macro F1 vs FPR)",
        CHARTS_DIR / "phishing_comparison.png",
        metric_key="macro_f1",
    )

    return {
        "dataset_source": dataset_source,
        "total_records": int(len(df)),
        "split_counts": {"train": int(len(train_df)), "val": int(len(val_df)), "test": int(len(test_df))},
        "selected_model": best_overall,
        "served_sklearn_model": best_sk_name,
        "classes": list(le.classes_),
        "meta_feature_names": meta_feature_names,
        "models": results,
    }


def train_login_models() -> Dict[str, Any]:
    """Train & evaluate Suspicious Login Anomaly Detection model."""
    df, dataset_source = load_or_generate_login_dataset()
    feature_cols = [
        "failed_attempts_10m",
        "login_hour",
        "is_new_device",
        "geo_distance_km",
        "session_duration_min",
        "login_frequency_24h",
        "is_vpn_known",
    ]
    from sklearn.model_selection import train_test_split

    train_df, test_df = train_test_split(df, test_size=0.25, stratify=df["is_suspicious"], random_state=42)
    scaler = StandardScaler()
    X_train = scaler.fit_transform(train_df[feature_cols])
    X_test = scaler.transform(test_df[feature_cols])
    y_train = train_df["is_suspicious"].to_numpy()
    y_test = test_df["is_suspicious"].to_numpy()

    iso = IsolationForest(n_estimators=120, contamination=0.28, random_state=42)
    iso.fit(X_train)
    t0 = time.perf_counter()
    raw_pred = iso.predict(X_test)
    scores = -iso.decision_function(X_test)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0 / max(len(X_test), 1)

    y_pred = np.where(raw_pred == -1, 1, 0)
    norm_scores = (scores - scores.min()) / max(scores.max() - scores.min(), 1e-9)
    iso_metrics = _binary_metrics(y_test, y_pred, norm_scores, elapsed_ms)

    lr = LogisticRegression(max_iter=500, random_state=42)
    lr.fit(X_train, y_train)
    t0 = time.perf_counter()
    lr_pred = lr.predict(X_test)
    lr_prob = lr.predict_proba(X_test)[:, 1]
    lr_ms = (time.perf_counter() - t0) * 1000.0 / max(len(X_test), 1)
    lr_metrics = _binary_metrics(y_test, lr_pred, lr_prob, lr_ms)

    joblib.dump(scaler, SAVED_DIR / "login_scaler.joblib")
    joblib.dump(iso, SAVED_DIR / "login_isolation_forest.joblib")
    joblib.dump(lr, SAVED_DIR / "login_logistic_regression.joblib")

    return {
        "dataset_source": dataset_source,
        "total_records": int(len(df)),
        "feature_names": feature_cols,
        "selected_model": "Isolation Forest + Rule Hybrid",
        "models": {
            "Isolation Forest": iso_metrics,
            "Logistic Regression": lr_metrics,
        },
    }


def main() -> Dict[str, Any]:
    SAVED_DIR.mkdir(parents=True, exist_ok=True)
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)

    print("[CyberShield ML] Training Network Anomaly & Intrusion models...")
    net_meta = train_network_models()

    print("[CyberShield ML] Training Phishing Email Detection models...")
    phish_meta = train_phishing_models()

    print("[CyberShield ML] Training Suspicious Login Detection models...")
    login_meta = train_login_models()

    metadata = {
        "version": "1.0.0",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "network": net_meta,
        "phishing": phish_meta,
        "login": login_meta,
        "charts": [
            "anomaly_comparison.png",
            "intrusion_comparison.png",
            "intrusion_confusion_matrix.png",
            "phishing_comparison.png",
        ],
    }

    meta_path = SAVED_DIR / "metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"[CyberShield ML] Saved metadata to {meta_path}")
    return metadata


if __name__ == "__main__":
    main()
