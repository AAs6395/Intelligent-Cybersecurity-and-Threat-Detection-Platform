# CyberShield AI – System Architecture, Diagrams & Deployment Guide

## 1. System Architecture Diagram

```mermaid
flowchart LR
    UI["React + TypeScript SOC UI (Vite, Tailwind, Recharts)"] -->|REST + JWT + WebSocket| API["FastAPI Backend (Auth, RBAC, Rate Limit)"]
    API --> ML["ML & DL Engine (Scikit-Learn, XGBoost, PyTorch Autoencoder, SHAP)"]
    API --> LOG["Log Analysis Engine (JSON, CSV, Text, Redaction, Correlation)"]
    API --> RAG["Hybrid RAG Pipeline (Qdrant + BM25 + Rerank + Compression)"]
    API --> LG["LangGraph 10-Agent Orchestrator"]
    LG --> ML
    LG --> RAG
    LG --> PG[("PostgreSQL / SQLite")]
    API --> PG
    RAG --> QD[("Qdrant Vector DB")]
    API --> RD[("Redis Cache / Rate Limiter")]
    SIM["Controlled Synthetic Event Simulator"] --> API
```

## 2. Machine Learning Pipeline Diagram

```mermaid
flowchart TD
    D["Dataset Loader (Public CSVs / Clearly Labelled Synthetic Telemetry)"] --> C["Data Cleaning & Deduplication"]
    C --> FE["Feature Engineering (bytes_per_packet, failed_ratio, email URL/header indicators)"]
    FE --> SP["Group/Stratified Train-Val-Test Split (Leakage-Free)"]
    SP -->|Train Only| OS["RandomOverSampler Class Balancing"]
    SP --> PR["ColumnTransformer (Median Imputer, StandardScaler, OneHotEncoder)"]
    OS --> TR["Model Training & Validation Tuning"]
    TR --> EV["Held-Out Test Evaluation (Macro F1, ROC-AUC, PR-AUC, FPR, Latency)"]
    EV --> SV["Versioned Artifacts (.joblib, .pt, metadata.json, Charts)"]
```

## 3. Hybrid RAG Architecture Diagram

```mermaid
flowchart LR
    DOC["Documents (PDF, DOCX, TXT, MD, JSON)"] --> SAN["Prompt Injection & XSS Sanitizer"]
    SAN --> CHK["Recursive Semantic Chunking + SHA-256 Dedup"]
    CHK --> EMB["384-d Dense Embeddings"]
    EMB --> QD["Qdrant Vector Index"]
    CHK --> BM["BM25 Lexical Index"]
    Q["Analyst Query"] --> RW["Cybersecurity Synonym Query Rewriter"]
    RW --> QD
    RW --> BM
    QD --> RRF["Reciprocal Rank Fusion + Lexical Reranking"]
    BM --> RRF
    RRF --> CMP["Context Compression & Source Citations"]
    CMP --> LLM["Gemini / OpenAI / Ollama / Grounded Offline Synthesizer"]
```

## 4. Multi-Agent LangGraph Workflow Diagram

```mermaid
flowchart TD
    SUP["1. Supervisor Agent (Permissions & Loop Guard)"] --> MON["2. Security Monitoring Agent"]
    MON --> THR["3. Threat Detection Agent"]
    THR --> PHI["4. Phishing Analysis Agent"]
    PHI --> LOG["5. Log Analysis Agent"]
    LOG --> KNW["6. Knowledge Retrieval Agent"]
    KNW --> RSK["7. Risk Assessment Agent"]
    RSK --> RES["8. Incident Response Agent (No Auto-Execution)"]
    RES --> VER["9. Verification Agent (Citation & Fact Separation)"]
    VER --> REP["10. Report Generation Agent"]
    RES -->|High/Critical| HUM["Mandatory Human Admin Approval Gate"]
```

## 5. Database ER Diagram (Core Tables)

```mermaid
erDiagram
    ROLES ||--o{ USERS : assigns
    ROLES ||--o{ ROLE_PERMISSIONS : has
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : granted
    INCIDENTS ||--o{ SECURITY_EVENTS : groups
    INCIDENTS ||--o{ INCIDENT_COMMENTS : has
    INCIDENTS ||--o{ INCIDENT_TIMELINES : tracks
    INCIDENTS ||--o{ APPROVAL_REQUESTS : requires
    INCIDENTS ||--o{ AGENT_EXECUTION_LOGS : logs
    KNOWLEDGE_DOCUMENTS ||--o{ DOCUMENT_CHUNKS : contains
    CONVERSATIONS ||--o{ CHAT_MESSAGES : stores
    MODEL_VERSIONS ||--o{ MODEL_EVALUATION_RESULTS : records
```

## 6. Incident Response Lifecycle Diagram

```mermaid
stateDiagram-v2
    [*] --> Detected
    Detected --> Under_Investigation : Analyst / AI Triage
    Under_Investigation --> Awaiting_Approval : High/Critical Containment Proposed
    Awaiting_Approval --> Contained : Security Admin Approves
    Awaiting_Approval --> Under_Investigation : Rejected / Further Review
    Under_Investigation --> False_Positive : Verified Benign
    Contained --> Resolved : Root Cause Remediated
    Resolved --> Closed : Post-Incident Report Archived
```

## 7. Security & Privacy Controls
- **Authentication & Passwords**: Argon2 password hashing (`argon2-cffi`), short-lived HS256 JWT access tokens + refresh tokens.
- **RBAC**: Every endpoint enforces granular permissions mapped to `Security Analyst`, `Security Administrator`, and `Security Manager`.
- **Log & Secret Redaction**: Passwords, Bearer tokens, API keys, and SSN patterns are redacted automatically during log ingestion and application logging.
- **Prompt Injection Defense**: Retrieved RAG documents, uploaded logs, and user messages pass through `sanitize_untrusted_text` and system boundaries treating external text strictly as untrusted data.
- **Human-in-the-Loop Containment**: AI agents never execute firewall blocks, OS shell commands, or account lockouts automatically; high-impact actions create `ApprovalRequest` records requiring Security Administrator approval.
- **Phishing Safety**: Emails are analyzed statically without fetching URLs or executing attachments.

## 8. AWS Deployment Guide
1. **Container Registry (ECR)**: Build and push `backend/Dockerfile` and `frontend/Dockerfile` images to Amazon ECR.
2. **Compute (ECS Fargate or EKS)**: Deploy backend (port `8000`) and frontend Nginx (port `80`) behind an AWS Application Load Balancer with TLS 1.3 (ACM).
3. **Managed Data Stores**:
   - **Amazon RDS for PostgreSQL 16** for relational SOC state (`DATABASE_URL`).
   - **Amazon ElastiCache for Redis** for distributed rate limiting (`REDIS_URL`).
   - **Qdrant Cloud or ECS Task with EFS** for vector storage (`QDRANT_URL`).
4. **Secrets Management**: Store `SECRET_KEY`, `GEMINI_API_KEY`, and RDS credentials in AWS Secrets Manager injected via ECS task definitions.
5. **Observability**: Forward structured JSON logs from FastAPI to Amazon CloudWatch Logs.
