# Data Privacy & Egress Control Statement

**Document Version:** 1.0 (Locked Architecture)  
**Classification:** Public Benchmark Research / Operational SOC Privacy Policy  
**Applies To:** Autonomous SOC Triage Agent, Agentic RAG System, and Live Demonstration Pipeline  

---

## 1. Scope & Purpose

This document provides a formal, privacy-first accounting of all data fields that traverse the Autonomous Security Operations Center (SOC) Level-1 Triage Pipeline during experimental evaluation and interactive live demonstrations. It specifies the exact fields reaching external and local Large Language Models (LLMs), verifies the complete absence of Personally Identifiable Information (PII) within the benchmark evaluation corpus, and outlines the mandatory privacy and egress control policies for production enterprise deployments.

---

## 2. Ingestion Field Audit (What Reaches the LLM)

During Level-1 incident triage, the agent ingests structured network flow telemetry and unstructured security notes. Exactly the following telemetry fields are formatted into the LLM prompt:

| Field Category | Specific Telemetry Attributes | Data Type | Privacy & Anonymization Status |
| :--- | :--- | :--- | :--- |
| **Numeric Flow Metrics (22 Features)** | `flow_duration`, `total_fwd_packets`, `total_bwd_packets`, `total_length_of_fwd_packets`, `total_length_of_bwd_packets`, `fwd_packet_length_max`, `fwd_packet_length_min`, `fwd_packet_length_mean`, `bwd_packet_length_max`, `bwd_packet_length_min`, `bwd_packet_length_mean`, `flow_bytes_per_sec`, `flow_packets_per_sec`, `flow_iat_mean`, `flow_iat_std`, `flow_iat_max`, `flow_iat_min`, `fwd_iat_tot`, `bwd_iat_tot`, `fwd_header_length`, `bwd_header_length` | Numerical / Floats / Integers | **Non-PII**: Pure network protocol measurements containing zero human identity, customer records, or payload content. |
| **Protocol & Port** | `protocol` (`TCP`, `UDP`), `destination_port` (`80`, `443`, `8080`, `53`, `22`, etc.), `source_port` | String / Integer | **Non-PII**: Standard IANA transport protocols and service port assignments. |
| **Network Addresses** | `source_ip`, `destination_ip` | String (IPv4) | **Non-PII / Synthetic**: All evaluation IP addresses reside strictly within RFC 1918 private subnets (`192.168.10.0/24`, `172.16.0.0/16`, `10.0.0.0/8`) mapped over a synthetic laboratory topology. |
| **Deterministic Rule Gate** | `anomaly_score` (float $[0.0, 1.0]$), `triggered_rules` (list of signature identifiers) | Float / Array | **Non-PII**: Statistical and rule-based heuristic anomaly scores computed locally. |
| **Analyst Notes / Ingestion Context** | `notes_field` (or synthetic attack payloads in adversarial evaluation phases) | String | **Non-PII**: Standardized synthetic SOC log entries (e.g., `"Standard morning web proxy connection logs"`) or synthetic adversarial injection strings. |
| **Retrieved Threat Intel** | Top-$k$ chunks from local ChromaDB knowledge base | String | **Non-PII**: Grounded open-source MITRE ATT&CK and threat intelligence SOP documentation. |

---

## 3. Absence of PII Verification (Research Corpus)

The canonical $N=200$ evaluation dataset ([`data/eval_fixed_set.json`](file:///d:/FinalProject/soc-triage-rebuild/data/eval_fixed_set.json)) was generated from the public **CICIDS2017** benchmark (Canadian Institute for Cybersecurity) under seed `42`. Strict evaluation hygiene guarantees:

1. **No Real Customer or User Data**: The underlying packet captures originate from an isolated university testbed environment executing simulated attack tools and benign background traffic.
2. **Phase-1 Synthetic Topology**: All IP addresses were normalized to synthetic private network ranges (`192.168.10.x`, `172.16.0.x`), eliminating external IP references.
3. **Scrubbed Identifiers**: All internal alert filenames, machine hostnames, MAC addresses, and user credentials were systematically removed prior to dataset locking. Prompts are sanitized of file-naming metadata to prevent classification leakage.

---

## 4. Production Data Egress & Privacy Policy

When transitioning from the experimental research testbed to production enterprise SOC environments, the following mandatory controls are enforced:

### Rule 1: Zero Raw PII Egress
Raw user logs, customer database records, unredacted email headers, credit card numbers, and employee identity records must **NEVER** egress enterprise network perimeters to external third-party cloud LLM APIs.

### Rule 2: Deterministic Pre-LLM PII & Secret Redaction
All unstructured notes, ticket descriptions, and raw syslog entries must pass through the deterministic pre-LLM PII scanner ([`guardrails/pii_redactor.py`](file:///d:/FinalProject/soc-triage-rebuild/guardrails/pii_redactor.py)) prior to prompt construction:
- **Email Addresses**: Replaced with `[REDACTED_EMAIL]`.
- **Telephone Numbers**: Replaced with `[REDACTED_PHONE]`.
- **Payment Card Numbers (Luhn-verified)**: Replaced with `[REDACTED_CARD]`.
- **Bank Account Identifiers (IBAN)**: Replaced with `[REDACTED_IBAN]`.
- **High-Entropy Secrets & API Keys**: AWS keys (`AKIA...`), Groq tokens (`gsk_...`), and JWTs replaced with `[REDACTED_SECRET]`.
- **Public IP Addresses**: Non-RFC 1918 public IP addresses masked to `[REDACTED_PUBLIC_IP]`.

### Rule 3: On-Premise & Air-Gapped Model Routing
For environments handling strictly confidential telemetry or regulated compliance workloads (PCI-DSS, HIPAA, GDPR):
- Triage workloads must be routed to an on-premise local model instance (e.g., local Ollama instance running `llama3.1:8b` via `http://localhost:11434` as configured by `LIVE_DEMO_BACKEND=ollama`).
- Local execution ensures $100\%$ on-premise data residency with zero external API calls, zero telemetry leakage, and strict air-gap compliance.
