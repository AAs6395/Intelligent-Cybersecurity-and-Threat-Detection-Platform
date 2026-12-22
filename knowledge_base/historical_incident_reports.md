# CyberShield AI Historical Incident Reports (Sanitized Reference Archive)

## INC-HIST-001: Perimeter Brute-Force Campaign Against VPN Portal
- **Date**: 2026-09-14
- **Category**: Brute-force indicators (MITRE T1110)
- **Severity**: High
- **Summary**: Automated credential stuffing targeted 14 employee accounts over 25 minutes from three external proxy IPs (1,420 failed attempts). One account showed a login from a new device outside business hours, which was verified with the employee as unauthorized.
- **Detection Method**: Suspicious Login Detector (anomaly score 0.89) + Firewall log correlation.
- **Containment & Outcome**: Security Administrator approved temporary IP block and forced password/MFA reset. Zero lateral movement observed.
- **Lessons Learned**: Lowered failed-login alert threshold from 10 to 5 within 10 minutes and enforced hardware MFA for VPN access.

## INC-HIST-002: Spearphishing Campaign Impersonating Payroll Portal
- **Date**: 2026-10-03
- **Category**: Phishing (MITRE T1566.002)
- **Severity**: High
- **Summary**: Emails with subject "URGENT: Verify Payroll Direct Deposit Within 2 Hours" contained lookalike URL `hxxps://payroll-verify-corp[.]example` and mismatched Reply-To domain.
- **Detection Method**: NLP Phishing Classifier (DistilBERT + TF-IDF ensemble confidence 0.94).
- **Containment & Outcome**: Email quarantined across 42 mailboxes after analyst review; no users submitted credentials.
- **Lessons Learned**: Added external sender banner and DMARC reject policy.

## INC-HIST-003: Misconfigured Backup Job Triggering Data Exfiltration False Positive
- **Date**: 2026-11-11
- **Category**: False positive / Unusual data transfer
- **Severity**: Low (Downgraded from Medium)
- **Summary**: Nightly 18 GB transfer from `db-prod-01` to `backup-vault-02` triggered Isolation Forest anomaly score 0.78 because a maintenance window shifted by 2 hours.
- **Detection Method**: Network Anomaly Detection (Isolation Forest).
- **Outcome**: Classified as `False positive` after analyst verified authorized backup schedule and destination asset tag.
- **Lessons Learned**: Whitelisted scheduled backup asset pair in correlation rules to reduce analyst alert fatigue.
