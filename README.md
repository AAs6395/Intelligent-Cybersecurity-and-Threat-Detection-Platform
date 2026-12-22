# CyberShield AI – Intelligent Cybersecurity and Threat Detection Platform

An enterprise-grade, defensive AI-powered **Security Operations Center (SOC)** platform uniting **Machine Learning**, **Deep Learning (PyTorch Autoencoder & Neural TextNet)**, **Explainable AI (SHAP)**, **Centralized Security Log Analysis**, **Hybrid RAG (Qdrant + BM25)**, and a **10-Agent LangGraph Investigation Workflow** with strict **Human-in-the-Loop Approval Gates**.

> **Defensive Focus Only**: CyberShield AI is strictly built for authorized monitoring, defensive threat detection, and controlled synthetic or public-dataset testing. It never executes real attacks, external scans, or automated destructive infrastructure changes.

---

## Key Features

- **Role-Based Access Control (RBAC)**: Argon2 password hashing, JWT access/refresh tokens, and granular permissions for `Security Analyst`, `Security Administrator`, and `Security Manager`.
- **Machine Learning & Deep Learning Threat Detection**:
  - **Network Anomaly Detection**: Compares Isolation Forest, Local Outlier Factor, One-Class SVM, and PyTorch Autoencoder with anomaly scores and feature deviation explanations.
  - **Network Intrusion Classification**: Compares Random Forest, Decision Tree, Logistic Regression, SVM, and XGBoost across 7 traffic categories with SHAP feature attributions.
  - **Phishing Email Detection**: Static NLP & metadata classifier (TF-IDF + Logistic Regression, Naive Bayes, SVM, Random Forest, PyTorch Neural TextNet) analyzing headers, URLs, urgency cues, and risky attachments without opening links or files.
  - **Suspicious Login Detection**: Isolation Forest + Logistic Regression + multi-signal policy guardrails (prevents treating a single unusual event as proof of compromise).
  - **Threat Severity Classification**: Combines ML confidence with asset criticality, event frequency, and impact rules (`Informational` to `Critical`).
- **Centralized Security Log Analysis Engine**: Ingests JSON, CSV, and plain-text logs with timestamp normalization, SHA-256 deduplication, automatic credential/PII redaction, and multi-event incident correlation.
- **Advanced Hybrid RAG Security Knowledge Base**: Ingests PDF, DOCX, TXT, Markdown, and JSON documents (MITRE ATT&CK, NIST CSF 2.0, OWASP, CVEs, SOC Playbooks, Historical Incidents) into Qdrant + BM25 with Reciprocal Rank Fusion, query rewriting, context compression, source citations, and prompt-injection neutralization.
- **10-Agent LangGraph Investigation Pipeline**: Supervisor, Security Monitoring, Threat Detection, Phishing Analysis, Log Analysis, Knowledge Retrieval, Risk Assessment, Incident Response, Verification, and Report Generation agents.
- **Real-Time Monitoring & Controlled Simulator**: WebSocket live SOC feed (`/api/ws/monitoring`) paired with a clearly labelled synthetic telemetry simulator (`Start` / `Pause` / `Stop` / `Emit Single Event`).
- **Automated Reporting**: Generates 13-section incident and periodic summary reports exported as **PDF**, **Markdown**, **JSON**, and **CSV**.
- **21-Page React + TypeScript SOC UI**: Dark-mode-first enterprise console with optional light theme, Recharts visualizations, searchable tables, and full Swagger API docs (`/api/docs`).

---

## Project Structure

```text
├── frontend/                  # React 18, TypeScript, Vite, Tailwind CSS, Recharts, Vitest, Playwright
├── backend/                   # FastAPI, SQLAlchemy (26 tables), Alembic, Argon2/JWT, LangGraph, RAG
│   ├── app/                   # api/, agents/, core/, database/, models/, rag/, schemas/, security/, services/
│   ├── migrations/            # Alembic migrations
│   ├── tests/                 # Pytest integration, ML, RAG, RBAC & security tests
│   └── Dockerfile
├── ml/                        # Dataset generators, leakage-free preprocessing, training & charts
├── knowledge_base/            # Curated MITRE ATT&CK, NIST, OWASP, CVE, Playbook & Historical docs
├── simulator/                 # Controlled synthetic telemetry simulator
├── evaluation/                # RAG evaluation benchmark script & measured results
├── docs/                      # Architecture Mermaid diagrams, AWS guide & 40 Interview Q&As
├── .github/workflows/ci.yml   # GitHub Actions CI pipeline
└── docker-compose.yml         # PostgreSQL 16, Qdrant, Redis, Backend, Frontend
```

---

## Measured Evaluation Results

All metrics below were measured directly in this repository on held-out test splits (`ml/saved_models/metadata.json` and `evaluation/rag_eval_results.json`) using clearly labelled synthetic telemetry (`SYNTHETIC_DEMO_*`) compatible with CICIDS2017/UNSW-NB15 and Enron/Phishing schemas.

### 1. Network Anomaly Detection (844 held-out test flows)
| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC | FPR | Latency (ms/sample) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **PyTorch Autoencoder (Selected)** | **0.9491** | **0.9031** | **0.9920** | **0.9455** | 0.9867 | 0.9707 | 0.0855 | **0.0018** |
| Local Outlier Factor | 0.8957 | 0.8103 | 1.0000 | 0.8952 | 0.9959 | 0.9949 | 0.1880 | 0.0310 |
| One-Class SVM | 0.8815 | 0.7936 | 0.9920 | 0.8818 | 0.9909 | 0.9884 | 0.2073 | 0.1129 |
| Isolation Forest | 0.7536 | 0.9667 | 0.4628 | 0.6259 | 0.9682 | 0.9606 | 0.0128 | 0.0620 |

### 2. Network Intrusion Classification (844 held-out test flows, 7 classes)
| Model | Accuracy | Macro F1 | ROC-AUC (OvR) | PR-AUC | FPR |
|---|---:|---:|---:|---:|---:|
| **Random Forest (Selected)** | **1.0000** | **1.0000** | 1.0000 | 1.0000 | 0.0000 |
| XGBoost | 0.9988 | 0.9969 | 1.0000 | 1.0000 | 0.0002 |
| Decision Tree | 0.9976 | 0.9952 | 0.9974 | 0.9909 | 0.0004 |
| Logistic Regression | 0.9964 | 0.9951 | 1.0000 | 0.9996 | 0.0008 |
| Support Vector Machine | 0.9964 | 0.9951 | 1.0000 | 0.9999 | 0.0008 |

### 3. Suspicious Login Detection (400 held-out test events)
| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR |
|---|---:|---:|---:|---:|---:|---:|
| Isolation Forest | 0.9100 | 0.8519 | 0.8214 | 0.8364 | 0.9724 | 0.0556 |
| Logistic Regression | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

### 4. Phishing Email Detection (270 held-out test emails, 3 classes)
All 5 trained models (`TF-IDF + Logistic Regression`, `Naive Bayes`, `Support Vector Machine`, `Random Forest`, and `PyTorch Neural TextNet`) achieved `1.0000` Macro F1 on the synthetic benchmark split; `TF-IDF + Logistic Regression` was selected for lowest latency (`0.0035 ms/sample`).

### 5. RAG Evaluation (`evaluation/rag_eval_results.json`, 6 curated queries)
| Retrieval Mode | Context Precision | Context Recall | Citation Correctness | Faithfulness | Answer Relevance | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Baseline Semantic Vector | 0.5000 | 0.7500 | 0.8333 | 0.7500 | 1.0000 | 185.84 |
| Hybrid (BM25 + Qdrant Vector + Rerank) | 0.5000 | 0.7500 | 0.8333 | 0.7500 | 1.0000 | 3.98 |

---

## Local Installation & Execution (Windows PowerShell)

1. **Install Python dependencies**:
   ```powershell
   pip install -r backend/requirements.txt
   ```
2. **Train & evaluate ML/DL models**:
   ```powershell
   python ml/training/train_all.py
   ```
3. **Start the FastAPI backend** (uses local SQLite & embedded Qdrant automatically if Docker services are not running):
   ```powershell
   Set-Location backend
   uvicorn app.main:app --reload --port 8000
   ```
   Swagger API documentation is available at `http://localhost:8000/api/docs`.
4. **Install & start the React frontend** (in a second terminal):
   ```powershell
   Set-Location frontend
   npm install
   npm run dev
   ```
   Open `http://localhost:5173`.
5. **Demo Accounts** (seeded automatically on startup):
   - **Security Analyst**: `analyst@cybershield.local` / `Analyst@2026!`
   - **Security Administrator**: `admin@cybershield.local` / `Admin@2026!`
   - **Security Manager**: `manager@cybershield.local` / `Manager@2026!`

---

## Docker Compose Deployment (PostgreSQL + Qdrant + Redis)

```powershell
Copy-Item .env.example .env
docker compose up --build -d
```

- Frontend: `http://localhost:3000`
- Backend Swagger: `http://localhost:8000/api/docs`
- Alembic Migrations (when targeting PostgreSQL):
  ```powershell
  Set-Location backend
  alembic upgrade head
  ```

---

## Running Tests

```powershell
# Backend integration, ML, RAG, RBAC & security tests
python -m pytest backend/tests/test_cybershield.py -v

# RAG retrieval benchmark
python evaluation/rag_benchmark.py

# Frontend component tests & production build
Set-Location frontend
npm test
npm run build
```

---

## Limitations & Future Improvements

- **Synthetic vs Real Datasets**: Default training runs against clearly labelled synthetic telemetry when raw public CSVs (`network_traffic.csv`, `phishing_emails.csv`, `login_events.csv`) are absent from `ml/datasets/raw/`. Drop authorized CICIDS2017/UNSW-NB15/Enron CSVs into `ml/datasets/raw/` and re-run `ml/training/train_all.py` for real-world retraining.
- **Offline Embeddings & LLM**: When offline without API keys or cached HuggingFace weights, the RAG pipeline uses deterministic 384-d hashing embeddings and an extractive grounded synthesizer. Set `GEMINI_API_KEY`, `OPENAI_API_KEY`, or run local Ollama for generative synthesis.
- **Future Work**: Kafka/Kinesis streaming ingestion, live STIX/TAXII threat feed connectors, and automated SIEM SOAR playbook webhooks behind RBAC approval tokens.

---

## Additional Documentation

- [Architecture, Mermaid Diagrams, Security & AWS Deployment](docs/ARCHITECTURE_AND_DEPLOYMENT.md)
- [Resume Description & 40 Technical Interview Q&As](docs/INTERVIEW_QA_AND_RESUME.md)
