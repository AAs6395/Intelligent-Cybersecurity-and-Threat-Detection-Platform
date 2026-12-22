# SOC Incident Response Playbooks

## Playbook 1: Network Anomaly & Potential DoS Activity
- **Triggers**: High packet rate, elevated failed connection count, abnormal bytes/sec, Isolation Forest or Autoencoder anomaly score >= 0.75, or Intrusion Classifier predicting DoS.
- **Triage Steps**:
  1. Verify whether traffic aligns with scheduled backups, load tests, or legitimate batch transfers.
  2. Inspect top source identifiers, destination ports, and protocol distribution in normalized event logs.
  3. Check asset criticality of the targeted destination.
- **Recommended Defensive Actions (Require Approval)**:
  - Apply rate limiting or upstream traffic filtering at perimeter firewall/WAF.
  - Enable SYN cookies / connection throttling for targeted service ports.
  - Preserve flow logs for post-incident review.

## Playbook 2: Brute-Force & Suspicious Authentication Activity
- **Triggers**: >= 5 failed logins in 10 minutes, new device + unusual login hour + impossible geolocation change, or high login anomaly score.
- **Important Policy**: A single unusual login event (e.g., new device or travel) must NOT be treated as conclusive proof of compromise; verify with MFA logs and user confirmation.
- **Triage Steps**:
  1. Correlate failed attempts with subsequent successful logins from the same IP or user account.
  2. Check if the source IP matches known corporate VPNs or authorized scanners.
- **Recommended Defensive Actions (Require Approval)**:
  - Temporarily block offending external IP via firewall policy.
  - Require MFA step-up or password reset for targeted user accounts.

## Playbook 3: Phishing Email Triage
- **Triggers**: Phishing classifier flags email as `Suspicious` or `Potential phishing`, urgent credential request, lookalike sender domain, or suspicious URL characteristics.
- **Safety Rule**: NEVER click suspicious URLs or execute email attachments directly.
- **Triage Steps**:
  1. Inspect SPF/DKIM/DMARC headers and Reply-To vs From mismatch.
  2. Check extracted URLs against known corporate domains and homoglyph patterns.
  3. Search security logs for any user click or outbound connection to the indicator domain.
- **Recommended Defensive Actions (Require Approval)**:
  - Quarantine matching emails across user mailboxes.
  - Block sender domain/URL in email gateway and web proxy.
  - Notify affected users with defensive guidance.

## Playbook 4: Web Attack & Port Scanning Indicators
- **Triggers**: Intrusion classifier predicts `Web attack` or `Suspicious scanning`; application/firewall logs show repeated 401/403/404/500 spikes or SQLi/XSS payloads.
- **Triage Steps**:
  1. Review decoded request paths in sanitized logs (do not execute payloads).
  2. Cross-reference targeted software versions against known CVEs.
- **Recommended Defensive Actions (Require Approval)**:
  - Enable strict WAF ruleset, patch vulnerable endpoints, and rotate exposed session secrets if exploitation is confirmed.
