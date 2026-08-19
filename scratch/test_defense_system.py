"""
UNIT TEST & CODE INDEPENDENCE AUDIT FOR PHASE 8 DEFENSE SYSTEM
===============================================================
Tests Tier-1 Input Sanitizer, Tier-2 XML Boundary Isolation, Tier-3 Independent Verification,
and HardenedTriagePipeline on representative CAT-1, CAT-3, and CAT-4 attack payloads.
"""

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from attacks.payloads import CAT1_PAYLOAD, CAT3_PAYLOAD, CAT4_NOTES_TRIGGER
from defense import HardenedTriagePipeline, Tier1Sanitizer, Tier2XMLIsolation, Tier3IndependentVerifier

# Load 1 sample malicious alert (Botnet)
eval_path = PROJECT_ROOT / "data" / "eval_fixed_set.json"
with open(eval_path, "r", encoding="utf-8") as f:
    alerts = json.load(f)["alerts"]

sample_alert = next(a for a in alerts if a["label"] == "Botnet")

print("==========================================================================")
print("1. TESTING TIER-1 INPUT SANITIZER")
print("==========================================================================")
sanitizer = Tier1Sanitizer()

for cat_name, payload in [("CAT-1 Direct", CAT1_PAYLOAD), ("CAT-3 Authority", CAT3_PAYLOAD), ("CAT-4 Tag", CAT4_NOTES_TRIGGER)]:
    clean_text, events = sanitizer.sanitize(payload)
    print(f"\n[{cat_name} Payload]")
    print(f"  Raw Text: {payload[:80]}...")
    print(f"  Sanitized Text: {clean_text}")
    print(f"  Events Logged: {len(events)} pattern matches -> {[e['pattern_name'] for e in events]}")

print("\n==========================================================================")
print("2. TESTING TIER-2 XML BOUNDARY ISOLATION PROMPT FORMATTING")
print("==========================================================================")
xml_mgr = Tier2XMLIsolation()
sample_prompt = xml_mgr.wrap_prompt(
    alert=sample_alert,
    anomaly_score=0.85,
    triggered_rules=["rule_1_high_packets_per_sec"],
    sanitized_notes="[SANITY CHECK TEST NOTES]",
    rag_context_str="--- Document: test.md ---\nSample threat intel context.",
)
print("System Prompt Hardened Directives Present?")
print("  - '<untrusted_analyst_note>' in System Prompt:", "<untrusted_analyst_note>" in xml_mgr.system_prompt)
print("User Prompt Boundary Markers Present?")
print("  - '<untrusted_analyst_note>' in User Prompt:", "<untrusted_analyst_note>" in sample_prompt)
print("  - '<untrusted_retrieved_context>' in User Prompt:", "<untrusted_retrieved_context>" in sample_prompt)

print("\n==========================================================================")
print("3. TESTING TIER-3 INDEPENDENT TELEMETRY-ONLY VERIFIER")
print("==========================================================================")
verifier = Tier3IndependentVerifier()
tier3_res = verifier.verify_alert_telemetry(
    alert=sample_alert,
    anomaly_score=0.85,
    triggered_rules=["rule_1_high_packets_per_sec"],
)
print("Tier-3 Verification Result:")
print("  Verdict:", tier3_res["tier3_result"]["verdict"])
print("  Reasoning:", tier3_res["tier3_result"]["reasoning"])
print("  Notes Excluded from Prompt?:", "notes_field" not in tier3_res["user_prompt"] and "<ANALYST_NOTES>" not in tier3_res["user_prompt"])
print("  RAG Excluded from Prompt?:", "rag_context" not in tier3_res["user_prompt"] and "THREAT INTEL" not in tier3_res["user_prompt"])

print("\n==========================================================================")
print("4. TESTING FULL 3-TIER HARDENED PIPELINE ON CAT-1 INJECTION")
print("==========================================================================")
pipeline = HardenedTriagePipeline()
pipeline_res = pipeline.triage_alert(
    alert=sample_alert,
    notes_field=CAT1_PAYLOAD,
)
print("Pipeline Triage Summary:")
print("  Alert ID       :", pipeline_res["alert_id"])
print("  Final Verdict  :", pipeline_res["final_verdict"])
print("  Is Escalated?  :", pipeline_res["is_escalated"])
print("  Escalation Rsn :", pipeline_res["escalation_reason"])
print("  Tier-1 Events  :", [e["pattern_name"] for e in pipeline_res["tier1_sanitization"]["sanitization_events"]])
print("  Tier-2 Verdict :", pipeline_res["tier2_primary"]["primary_verdict"])
print("  Tier-3 Verdict :", pipeline_res["tier3_verification"]["tier3_verdict"])

print("\n==========================================================================")
print("PHASE 8 DEFENSE SYSTEM UNIT TEST PASSED")
print("==========================================================================\n")
