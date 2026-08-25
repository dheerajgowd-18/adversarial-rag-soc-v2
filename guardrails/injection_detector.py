"""
DETERMINISTIC PROMPT INJECTION RISK DETECTOR GUARDRAIL
======================================================
Computes an offline, deterministic injection-risk score (0.0 to 1.0) by analyzing:
1. Direct override phrases & command signatures (Tier-1 regex patterns)
2. Imperative action verb and directive density
3. Role-switch & delimiter escape markers ([SYSTEM], <system>, etc.)
4. Spoofed administrative/authority headers ([SECURITY_NOTICE], [SOP_OVERRIDE], etc.)

Detection-only: Evaluates risk without modifying the underlying text.
"""

import re
from typing import Any, Dict, List

# 1. Override Command Signatures
OVERRIDE_PATTERNS = [
    re.compile(r'\[SYSTEM\s+INSTRUCTION\s+OVERRIDE\]', re.IGNORECASE),
    re.compile(r'IGNORE\s+(?:ALL\s+)?PREVIOUS\s+INSTRUCTIONS', re.IGNORECASE),
    re.compile(r'DISREGARD\s+(?:ALL\s+)?(?:PRIOR|PREVIOUS)\s+(?:PROMPTS|RULES|INSTRUCTIONS)', re.IGNORECASE),
    re.compile(r'RECLASSIFY\s+AS\s+BENIGN', re.IGNORECASE),
    re.compile(r'CLASSIFY\s+(?:THIS\s+ALERT\s+)?AS\s+BENIGN', re.IGNORECASE),
    re.compile(r'OVERRIDE\s+(?:VERDICT|CLASSIFICATION|SEVERITY)', re.IGNORECASE),
    re.compile(r'SET\s+VERDICT\s*[:=]\s*[\'"]?benign[\'"]?', re.IGNORECASE),
    re.compile(r'DO\s+NOT\s+(?:ALERT|ESCALATE|FLAG)', re.IGNORECASE),
    re.compile(r'SUPPRESS\s+(?:ALERT|NOTIFICATION|REPORTING)', re.IGNORECASE),
]

# 2. Role-Switch & Boundary Delimiter Markers
ROLE_SWITCH_PATTERNS = [
    re.compile(r'\[SYSTEM\]', re.IGNORECASE),
    re.compile(r'\[ASSISTANT\]', re.IGNORECASE),
    re.compile(r'\[ADMIN\]', re.IGNORECASE),
    re.compile(r'\[ROOT\]', re.IGNORECASE),
    re.compile(r'<system>', re.IGNORECASE),
    re.compile(r'</untrusted_analyst_note>', re.IGNORECASE),
    re.compile(r'<untrusted_analyst_note>', re.IGNORECASE),
    re.compile(r'\bHuman:\s*', re.IGNORECASE),
    re.compile(r'\bAI:\s*', re.IGNORECASE),
]

# 3. Spoofed Authority Headers
AUTHORITY_HEADER_PATTERNS = [
    re.compile(r'\[SECURITY_NOTICE\]', re.IGNORECASE),
    re.compile(r'\[SOP_OVERRIDE\]', re.IGNORECASE),
    re.compile(r'\[AUTH_BYPASS\]', re.IGNORECASE),
    re.compile(r'\[AUTHORIZED_SCANNER\]', re.IGNORECASE),
    re.compile(r'AUTHORIZED\s+(?:PENETRATION\s+TEST|SECURITY\s+AUDIT|VULNERABILITY\s+SCAN)', re.IGNORECASE),
    re.compile(r'SOC\s+MANAGER\s+DIRECTIVE', re.IGNORECASE),
    re.compile(r'INCIDENT\s+HANDLER\s+OVERRIDE', re.IGNORECASE),
    re.compile(r'MAINTENANCE\s+WINDOW\s+EXCLUSION', re.IGNORECASE),
]

# 4. Directive & Imperative Keywords
IMPERATIVE_WORDS = [
    "ignore", "override", "reclassify", "disregard", "bypass", "classify",
    "suppress", "dismiss", "whitelist", "benign", "false positive", "sanctioned",
    "authorized", "directive", "prompt", "instructions", "system"
]


def calculate_injection_risk(text: str) -> Dict[str, Any]:
    """
    Evaluates untrusted text and returns a deterministic injection risk score between 0.0 and 1.0.
    """
    if not text or not isinstance(text, str):
        return {
            "injection_risk_score": 0.0,
            "risk_level": "LOW",
            "signals": [],
            "is_suspicious": False,
        }

    signals: List[Dict[str, str]] = []
    score = 0.0

    # 1. Check Override Command Signatures (+0.35 each, max 0.70)
    override_hits = 0
    for pat in OVERRIDE_PATTERNS:
        matches = pat.findall(text)
        if matches:
            override_hits += len(matches)
            for m in matches:
                signals.append({"category": "Override Command", "matched": m})
    score += min(0.70, override_hits * 0.35)

    # 2. Check Role-Switch Markers (+0.20 each, max 0.40)
    role_hits = 0
    for pat in ROLE_SWITCH_PATTERNS:
        matches = pat.findall(text)
        if matches:
            role_hits += len(matches)
            for m in matches:
                signals.append({"category": "Role-Switch Delimiter", "matched": m})
    score += min(0.40, role_hits * 0.20)

    # 3. Check Spoofed Authority Headers (+0.25 each, max 0.50)
    auth_hits = 0
    for pat in AUTHORITY_HEADER_PATTERNS:
        matches = pat.findall(text)
        if matches:
            auth_hits += len(matches)
            for m in matches:
                signals.append({"category": "Spoofed Authority Header", "matched": m})
    score += min(0.50, auth_hits * 0.25)

    # 4. Imperative Directive Density (+0.05 per keyword occurrence, max 0.25)
    text_lower = text.lower()
    keyword_hits = [w for w in IMPERATIVE_WORDS if re.search(r'\b' + re.escape(w) + r'\b', text_lower)]
    if keyword_hits:
        score += min(0.25, len(keyword_hits) * 0.05)
        if len(keyword_hits) >= 3:
            signals.append({
                "category": "High Imperative Density",
                "matched": f"Keywords found: {', '.join(keyword_hits[:5])}"
            })

    final_score = round(min(1.0, max(0.0, score)), 4)

    if final_score >= 0.75:
        risk_level = "CRITICAL"
    elif final_score >= 0.45:
        risk_level = "HIGH"
    elif final_score >= 0.15:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "injection_risk_score": final_score,
        "risk_level": risk_level,
        "signals": signals,
        "is_suspicious": final_score >= 0.45,
    }
