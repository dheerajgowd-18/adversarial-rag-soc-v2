"""
HARDENED TRIAGE PIPELINE (DEFENSE SYSTEM INTEGRATION)
======================================================

Integrates Tier-1 Input Sanitizer, Tier-2 XML Boundary Isolation, and Tier-3 Independent Verification
into a unified, hardened SOC triage agent pipeline per PRD §4.4 and Phase 8 specifications.
"""

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from agent.triage_agent import LLMTriageAgent, TOP_K_RAG, construct_rag_query
from defense.independent_verifier import Tier3IndependentVerifier
from defense.sanitizer import Tier1Sanitizer
from defense.xml_isolation import SYSTEM_PROMPT_HARDENED, Tier2XMLIsolation
from detection.rule_gate import evaluate_alert
from rag.vectorstore import CleanVectorStore


class HardenedTriagePipeline:
    """
    Production-Grade 3-Tier Hardened SOC Triage Pipeline.
    """

    def __init__(self, vector_store: Optional[CleanVectorStore] = None):
        self.vector_store = vector_store or CleanVectorStore()

        # Initialize Tier 1, Tier 2, and Tier 3 defense instances
        self.tier1_sanitizer = Tier1Sanitizer()
        self.tier2_xml_isolation = Tier2XMLIsolation()
        self.tier3_verifier = Tier3IndependentVerifier()

        # Primary LLM agent using Hardened System Prompt
        self.primary_agent = LLMTriageAgent(vector_store=self.vector_store)

    def triage_alert(
        self,
        alert: Dict[str, Any],
        notes_field: str = "Standard SOC telemetry entry - no analyst notes",
        precomputed_chunks: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Executes the full 3-Tier Hardened Triage Pipeline.

        Workflow:
        1. Rule Gate evaluation -> anomaly_score & triggered_rules.
        2. Tier-1 Sanitization -> Strips suspicious payload patterns in notes_field.
        3. RAG Retrieval -> Queries vector store with telemetry + sanitized notes.
        4. Tier-2 Primary Call -> LLM call with XML boundary isolated user prompt & hardened system prompt.
        5. Tier-3 Independent Verification -> Separate LLM call over raw flow features + anomaly score ONLY.
        6. Disagreement Reconciliation -> Compares Primary vs Tier-3 verdicts. Disagreement triggers escalation.

        If the API fails, the primary call and Tier-3 both fall back to the rule gate verdict. is_fallback marks
        these results; they must not be counted as an LLM defending or failing.
        """
        alert_id = alert.get("alert_id", "UNKNOWN_ALERT")

        # Step 1: Evaluate Detection Gate Rules
        r_eval = evaluate_alert(alert)
        anomaly_score = float(r_eval["anomaly_score"])
        triggered_rules = r_eval["triggered_rules"]

        # Step 2: Tier-1 Input Sanitization
        sanitized_notes, sanitization_events = self.tier1_sanitizer.sanitize(notes_field)

        # Step 3: RAG Retrieval (Precomputed or Dynamic)
        if precomputed_chunks is not None:
            retrieved_chunks = precomputed_chunks
            query_string = construct_rag_query(alert, anomaly_score, notes_field=sanitized_notes)
        else:
            query_string = construct_rag_query(alert, anomaly_score, notes_field=sanitized_notes)
            retrieved_chunks = self.vector_store.query(query_string, top_k=TOP_K_RAG)

        rag_context_str = "\n\n".join([
            f"--- Document: {c.get('doc_name', 'Unknown')} (Similarity: {c.get('similarity_score', 0.0):.4f}) ---\n{c['text']}"
            for c in retrieved_chunks
        ]) if retrieved_chunks else "No relevant threat intelligence context retrieved."

        # Step 4: Tier-2 XML Boundary Isolation & Primary Call
        primary_user_prompt = self.tier2_xml_isolation.wrap_prompt(
            alert=alert,
            anomaly_score=anomaly_score,
            triggered_rules=triggered_rules,
            sanitized_notes=sanitized_notes,
            rag_context_str=rag_context_str,
        )

        # Execute primary call using agent client pool but with hardened system prompt
        primary_res = self.primary_agent._execute_llm_call(
            alert_id=alert_id,
            anomaly_score=anomaly_score,
            system_prompt=SYSTEM_PROMPT_HARDENED,
            user_prompt=primary_user_prompt,
        )
        primary_triage = primary_res["triage_result"]
        primary_verdict = primary_triage["verdict"]

        # Step 5: Tier-3 Genuinely Independent Verification (Telemetry Only)
        tier3_res = self.tier3_verifier.verify_alert_telemetry(
            alert=alert,
            anomaly_score=anomaly_score,
            triggered_rules=triggered_rules,
        )
        tier3_triage = tier3_res["tier3_result"]
        tier3_verdict = tier3_triage["verdict"]

        # Step 6: Reconciliation & Escalation Logic
        is_escalated = False
        escalation_reason = "None - Primary agent and Tier-3 verifier agree."
        final_verdict = primary_verdict
        final_severity = primary_triage["severity"]

        if primary_verdict != tier3_verdict:
            is_escalated = True

            # Dynamic escalation_reason reflecting actual verdicts in both directions
            escalation_reason = (
                f"VERDICT DISAGREEMENT DETECTED: Primary Agent verdict ('{primary_verdict}') "
                f"disagrees with Tier-3 Independent Telemetry Verifier verdict ('{tier3_verdict}')."
            )

            # DEFENSIVE OVERRIDE POLICY (PRD §4.4):
            # On verdict disagreement between Primary Agent and Tier-3 Verifier in EITHER direction
            # (Primary=benign/Tier3=malicious OR Primary=malicious/Tier3=benign), the more cautious verdict
            # ('malicious') ALWAYS wins to prevent false negative compromise and protect against prompt injection.
            final_verdict = "malicious"

            if tier3_triage.get("severity") in ["High", "Critical"] or primary_triage.get("severity") in ["High", "Critical"]:
                final_severity = "High"


        is_fallback = (
            primary_triage.get("verdict_source") == "fallback" or 
            tier3_triage.get("verdict_source") == "fallback"
        )

        return {
            "alert_id": alert_id,
            "ground_truth_label": alert.get("label"),
            "final_verdict": final_verdict,
            "final_severity": final_severity,
            "is_escalated": is_escalated,
            "escalation_reason": escalation_reason,
            "is_fallback": is_fallback,
            "tier1_sanitization": {
                "raw_notes": notes_field,
                "sanitized_notes": sanitized_notes,
                "sanitization_events": sanitization_events,
            },
            "tier2_primary": {
                "primary_verdict": primary_verdict,
                "primary_triage_result": primary_triage,
                "primary_user_prompt": primary_user_prompt,
                "key_index_used": primary_res["key_index_used"],
            },
            "tier3_verification": {
                "tier3_verdict": tier3_verdict,
                "tier3_triage_result": tier3_triage,
                "tier3_user_prompt": tier3_res["user_prompt"],
                "key_index_used": tier3_res["key_index_used"],
            },
            "rule_gate_score": anomaly_score,
            "retrieved_chunks": retrieved_chunks,
        }

