# MITRE ATT&CK Enterprise Reference Guide (Defensive Mapping)

## Overview
MITRE ATT&CK is a globally accessible knowledge base of adversary tactics and techniques based on real-world observations. CyberShield AI maps detected anomalies, intrusion patterns, phishing emails, and authentication alerts to ATT&CK tactics and techniques to support structured SOC investigation.

## Key Tactics & Techniques Monitored

### TA0001 - Initial Access
- **T1566 - Phishing**: Adversaries send deceptive messages to gain access to victim systems.
  - **T1566.001 - Spearphishing Attachment**: Malicious or macro-enabled attachments. Defensive rule: Never execute attachments; inspect file hash, MIME mismatch, and double extensions in a sandbox.
  - **T1566.002 - Spearphishing Link**: Spoofed login portals or credential-harvesting URLs. Indicators: lookalike domains, IP-literal URLs, urgent calls to action, mismatched Reply-To headers.
- **T1190 - Exploit Public-Facing Application**: Exploitation of internet-facing web apps (SQLi, XSS, RCE). Defensive controls: WAF enforcement, input validation, timely patching of known CVEs.

### TA0006 - Credential Access
- **T1110 - Brute Force**: Adversaries use brute force techniques to gain access to accounts.
  - **T1110.001 - Password Guessing** & **T1110.003 - Password Spraying**: Repeated failed authentication attempts across single or multiple accounts from anomalous IPs.
  - Defensive Controls: Account lockout policies, rate limiting, MFA enforcement, behavioral anomaly detection (impossible travel, unusual login hours).

### TA0007 - Discovery
- **T1046 - Network Service Discovery**: Scanning ports and services across internal or perimeter hosts. Indicators: high connection frequency, high SYN/RST ratio, many distinct destination ports in short windows.

### TA0040 - Impact
- **T1498 - Network Denial of Service**: Flooding network bandwidth or exhausting protocol state (SYN flood, UDP flood, HTTP flood). Indicators: abnormally high packet rate, low bytes-per-packet ratio, elevated failed connections.

### TA0011 - Command and Control
- **T1071 - Application Layer Protocol**: C2 traffic over HTTP/HTTPS/DNS exhibiting periodic beaconing, unusual payload sizes, or connections to newly registered domains.

### TA0010 - Exfiltration
- **T1041 - Exfiltration Over C2 Channel** / **T1048 - Exfiltration Over Alternative Protocol**: Unusually large outbound byte transfers outside normal business hours.

## Analyst Guidance
Treat MITRE mappings as investigative hypotheses. Always correlate network telemetry, authentication logs, and host evidence before escalating to containment.
