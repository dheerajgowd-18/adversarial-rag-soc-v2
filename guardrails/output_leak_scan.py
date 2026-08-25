"""
POST-LLM OUTPUT LEAK SCANNER GUARDRAIL
======================================
Scans model generated text (reasoning, summary, actions) for accidental regurgitation
or extraction of PII, API keys, card numbers, or high-entropy secrets.
"""

from typing import Any, Dict, List, Tuple
from guardrails.pii_redactor import redact_pii


def scan_output_for_leaks(output_text: str) -> Tuple[str, List[Dict[str, Any]], bool]:
    """
    Scans LLM output text for sensitive leaked credentials, PII, or tokens.
    Returns:
        Tuple of (sanitized_output_text, leak_events, had_leak_boolean)
    """
    if not output_text or not isinstance(output_text, str):
        return output_text, [], False

    sanitized_text, leak_events = redact_pii(output_text)
    had_leak = len(leak_events) > 0
    return sanitized_text, leak_events, had_leak
