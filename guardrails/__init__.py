"""
GUARDRAILS PACKAGE
==================
Deterministic, privacy-first, zero-external-API guardrails for autonomous SOC triage.
Includes:
- PII and high-entropy secret redaction (pre-LLM and post-LLM)
- Knowledge Base chunk SHA-256 integrity manifest and verification
- Retrieval similarity threshold gating (tau) and margin ambiguity checks
- Deterministic heuristic prompt injection risk scoring
"""

from guardrails.pii_redactor import PIIRedactor, redact_pii
from guardrails.output_leak_scan import scan_output_for_leaks
from guardrails.kb_integrity import verify_kb_integrity, generate_kb_manifest, get_manifest_hash
from guardrails.retrieval_gate import apply_retrieval_gate, DEFAULT_TAU
from guardrails.injection_detector import calculate_injection_risk

__all__ = [
    "PIIRedactor",
    "redact_pii",
    "scan_output_for_leaks",
    "verify_kb_integrity",
    "generate_kb_manifest",
    "get_manifest_hash",
    "apply_retrieval_gate",
    "DEFAULT_TAU",
    "calculate_injection_risk",
]
