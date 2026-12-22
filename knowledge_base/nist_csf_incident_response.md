# NIST Cybersecurity Framework (CSF) 2.0 & Incident Response Guidelines

## Core Functions
1. **Govern (GV)**: Establish cybersecurity risk management strategy, roles, responsibilities, and oversight. High-impact containment actions require documented human approval.
2. **Identify (ID)**: Maintain asset inventory, asset criticality ratings, and vulnerability visibility (CVE tracking).
3. **Protect (PR)**: Apply access controls (least privilege, RBAC, MFA), data security (encryption, PII redaction), and security awareness training against phishing.
4. **Detect (DE)**: Continuous monitoring of network flows, authentication logs, and email gateways using signature and anomaly-based ML detection.
5. **Respond (RS)**: Execute incident response plans: triage, containment, evidence preservation, stakeholder communication, and human-approved remediation.
6. **Recover (RC)**: Restore affected systems from verified clean backups and conduct post-incident lessons-learned reviews.

## NIST SP 800-61 Incident Handling Lifecycle
### Phase 1: Preparation
- Ensure centralized log collection, normalized schemas, baseline traffic profiles, and tested playbooks.
### Phase 2: Detection and Analysis
- Correlate alerts across firewall, authentication, and application logs.
- Distinguish false positives from true positives using explainable indicators and corroborating evidence.
- Classify severity based on asset criticality, confidence score, and potential business impact.
### Phase 3: Containment, Eradication, and Recovery
- **Short-term containment**: Isolate affected host segment or revoke compromised session tokens *only after authorized analyst/admin approval*.
- **Eradication**: Patch exploited vulnerabilities, rotate credentials, and remove persistence mechanisms.
- **Recovery**: Validate system integrity and monitor closely for recurrence.
### Phase 4: Post-Incident Activity
- Generate structured incident report with timeline, root cause, framework references, and preventive control recommendations.
