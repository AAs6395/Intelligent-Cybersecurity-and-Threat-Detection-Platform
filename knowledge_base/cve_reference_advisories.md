# Common Vulnerabilities and Exposures (CVE) & Threat Reference

## Representative High-Impact CVE Patterns for Defensive Correlation
- **CVE-2024-3094 / Supply Chain & SSH Anomaly Context**: Unexpected SSH latency, unauthorized library modifications, or anomalous outbound connections from build/bastion hosts warrant immediate integrity verification.
- **CVE-2021-44228 (Log4Shell - JNDI Injection)**: Web attack payloads containing `${jndi:ldap://...}` or outbound LDAP/RMI connections from Java web servers. Mitigation: Upgrade Log4j >= 2.17.1, block outbound LDAP from DMZ servers, enable WAF signature rules.
- **CVE-2023-34362 (MOVEit / Web SQL Injection)**: Unusual HTTP POST bursts to file transfer endpoints followed by large outbound exfiltration. Mitigation: Apply vendor patches, inspect web shell indicators, isolate affected transfer server.
- **CVE-2024-21626 (Container Escape / Runtime Isolation)**: Unexpected process execution or host filesystem access from containerized workloads. Mitigation: Run containers non-root, drop capabilities, keep container runtime patched.
- **CVE-2023-44487 (HTTP/2 Rapid Reset DoS)**: Massive burst of HTTP/2 stream resets causing CPU exhaustion on reverse proxies and ingress controllers. Mitigation: Enforce HTTP/2 max concurrent streams and connection rate limits.

## Vulnerability Prioritization Criteria
CyberShield AI evaluates risk using CVSS severity context, asset criticality (Critical, High, Medium, Low), exposure (internet-facing vs internal), and active exploitation indicators in telemetry.
