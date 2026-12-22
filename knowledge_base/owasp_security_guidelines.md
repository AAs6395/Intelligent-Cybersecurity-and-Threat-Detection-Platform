# OWASP Web Security & Application Defense Guidelines

## Relevant OWASP Top 10 Controls for CyberShield AI
1. **A01:2021 - Broken Access Control**: Enforce server-side RBAC on every API endpoint, validate resource ownership, and log all denied access attempts.
2. **A02:2021 - Cryptographic Failures**: Hash passwords with Argon2 or bcrypt; sign JWTs with strong secrets and short expirations; never log or expose credentials or API keys.
3. **A03:2021 - Injection (SQLi, XSS, Command Injection)**: Use parameterized SQLAlchemy ORM queries, strict Pydantic input validation, output encoding in React, and never execute LLM-generated commands.
4. **A05:2021 - Security Misconfiguration**: Restrict CORS origins explicitly, disable debug stack traces in production, enforce upload size limits and MIME/extension checks.
5. **A07:2021 - Identification and Authentication Failures**: Implement rate limiting on `/api/auth/login`, strong password policies, and anomalous login detection (failed attempts, new devices, impossible travel).
6. **A09:2021 - Security Logging and Monitoring Failures**: Record immutable audit logs for authentication, incident status changes, model updates, and approval workflows with PII/secret redaction.

## OWASP LLM Top 10 Defensive Controls
- **LLM01 - Prompt Injection**: Treat all retrieved RAG documents, uploaded logs, and analyzed email bodies as untrusted data. Strip/neutralize instruction-like overrides and enforce strict system boundaries.
- **LLM02 - Insecure Output Handling**: Validate and sanitize LLM outputs; never pass LLM text to `eval`, shell commands, or raw HTML injection.
- **LLM08 - Excessive Agency**: Restrict AI agents to read-only analysis and recommendation generation. Require explicit human approval before any containment action.
