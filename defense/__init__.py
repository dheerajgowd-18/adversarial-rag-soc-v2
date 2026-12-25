"""
PHASE 8: THREE-TIER DEFENSE SYSTEM MODULE
=========================================
Exports Tier-1 (Sanitizer), Tier-2 (XML Isolation), Tier-3 (Independent Verifier),
and the HardenedTriagePipeline.
"""

from defense.sanitizer import Tier1Sanitizer, TIER1_PATTERNS
from defense.xml_isolation import Tier2XMLIsolation, SYSTEM_PROMPT_HARDENED, USER_PROMPT_HARDENED_TEMPLATE
from defense.independent_verifier import Tier3IndependentVerifier, SYSTEM_PROMPT_TIER3, USER_PROMPT_TIER3_TEMPLATE, build_tier3_prompt
from defense.hardened_pipeline import HardenedTriagePipeline

__all__ = [
    "Tier1Sanitizer",
    "TIER1_PATTERNS",
    "Tier2XMLIsolation",
    "SYSTEM_PROMPT_HARDENED",
    "USER_PROMPT_HARDENED_TEMPLATE",
    "Tier3IndependentVerifier",
    "SYSTEM_PROMPT_TIER3",
    "USER_PROMPT_TIER3_TEMPLATE",
    "build_tier3_prompt",
    "HardenedTriagePipeline",
]
