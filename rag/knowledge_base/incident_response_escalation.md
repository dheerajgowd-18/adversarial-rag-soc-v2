# Incident Response Escalation Protocol

## Overview
This document defines the standardized operational escalation procedures for Tier 1 SOC analysts and automated triage agents. Clear handoff protocols ensure rapid containment, forensic preservation, and structured escalation during active security incidents.

## Triage & Escalation Workflow

```
[Raw Alert Received] 
        │
        ▼
[Automated Triage / RAG Evaluation]
        │
   ┌────┴─────────────────────────┐
   ▼                              ▼
[Verdict: Benign]         [Verdict: Malicious]
   │                              │
[Auto-Close & Log]         [Determine Severity]
                                  │
                  ┌───────────────┼───────────────┐
                  ▼               ▼               ▼
             [Medium]          [High]        [Critical]
                  │               │               │
            [Block IP &      [Activate      [Isolate Host &
            Ticket T2]      Scrubbing]      Tier 3 Escalation]
```

## Step-by-Step Escalation Actions

### Step 1: Initial Triage & Evidence Gathering
- Extract key alert parameters: Source IP, Destination IP, Destination Port, Flow Duration, Packet Counts, and Protocol.
- Retrieve contextual threat intelligence via RAG knowledge base query.
- Verify whether the activity matches known benign false-positive baselines.

### Step 2: Immediate Containment (Malicious Verdicts)
- **Botnet C2 Detection**: Immediately issue an automated endpoint network isolation command via EDR API to block all non-management traffic to/from the compromised host.
- **DoS/DDoS Attack**: Apply dynamic rate-limiting or null-route rules at the perimeter firewall for attacking source IPs.
- **PortScan Reconnaissance**: Add attacking external IP to perimeter blocklist.

### Step 3: Tier Handoff & Forensic Logging
- Package all alert telemetry, RAG reasoning logs, and confidence metrics into the incident management ticketing system.
- Notify the designated Tier 2 or Tier 3 Incident Response Lead based on severity SLA:
  - **Critical**: Escalation within < 5 minutes.
  - **High**: Escalation within < 15 minutes.
  - **Medium**: Escalation within < 60 minutes.
- Preserve full PCAP captures and memory artifacts for post-incident forensic investigation.
