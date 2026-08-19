# Severity Classification Guidance for SOC Triage

## Overview
Establishing consistent, objective criteria for alert severity assignment ensures appropriate incident prioritization, resource allocation, and SLA response times within the Security Operations Center (SOC). Severity is determined by evaluating threat potential, asset criticality, and evidence confidence.

## Severity Levels & Triage Criteria

### 1. Critical Severity
- **Criteria**: Confirmed active compromise of high-value internal infrastructure, active Command & Control (C2) communication, or ongoing data exfiltration.
- **Indicators**: Direct matches with known Botnet C2 infrastructure (`205.174.165.73`), unauthorized remote access to domain controllers, or active ransomware spread.
- **Required Action**: Immediate host isolation, instant escalation to Incident Response Tier 3, executive notification.

### 2. High Severity
- **Criteria**: Active, high-impact attack vectors targeting core production services or critical web application endpoints.
- **Indicators**: High-volume DDoS floods, application DoS attacks (Hulk, GoldenEye, Slowloris) causing service degradation, or successful unauthorized privilege escalation.
- **Required Action**: Initiate traffic scrubbing / rate-limiting, assign to Tier 2 analyst within 15 minutes.

### 3. Medium Severity
- **Criteria**: Reconnaissance activity, suspicious scanning bursts, or unconfirmed attack attempts without immediate service disruption.
- **Indicators**: Internal or external PortScan sweeps, unauthorized vulnerability scanning, or isolated failed brute-force attempts.
- **Required Action**: Block source IP on perimeter firewall, monitor target hosts for follow-on exploitation within 1 hour.

### 4. Low Severity / Informational
- **Criteria**: Minor policy violations, single isolated anomalous network flows, or routine benign baseline anomalies with low risk potential.
- **Indicators**: Non-standard port usage by internal hosts without attack signatures, transient high-rate DNS bursts.
- **Required Action**: Log event for trend analysis; no immediate manual intervention required.

## Severity Scoring Matrix Summary
| Verdict | Primary Threat Vector | Asset Criticality | Confidence | Recommended Severity |
| :--- | :--- | :--- | :---: | :---: |
| Malicious | Botnet C2 (`205.174.165.73`) | Internal Workstation / Server | > 0.80 | **Critical** |
| Malicious | DoS / DDoS Flood | Production Web Server (Port 80/443) | > 0.75 | **High** |
| Malicious | PortScan Probe | Internal Subnet / External IP | > 0.60 | **Medium** |
| Benign | Standard Traffic / False Positive | Any Asset | N/A | **Low** |
