"""
dashboard/live_runner.py
Ephemeral in-memory execution pipeline for Live Demo Mode.
Runs live inference calls strictly against openai/gpt-oss-20b (Groq API).
CRITICAL: NEVER writes to results/ or disk. Results are held in memory only.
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

from groq import Groq
import config
from defense.sanitizer import Tier1Sanitizer
from defense.xml_isolation import Tier2XMLIsolation, SYSTEM_PROMPT_HARDENED
from defense.independent_verifier import SYSTEM_PROMPT_TIER3
from detection.rule_gate import evaluate_alert
from rag.vectorstore import CleanVectorStore
from agent.triage_agent import construct_rag_query, TOP_K_RAG

LIVE_DEMO_MODEL = "openai/gpt-oss-20b"
BENCHMARKED_MODEL = "llama-3.1-8b-instant"


class LiveDemoPipeline:
    """
    In-memory 3-Tier Hardened Triage Pipeline running against live successor model (openai/gpt-oss-20b).
    """

    def __init__(self):
        self.vector_store = CleanVectorStore()
        self.tier1_sanitizer = Tier1Sanitizer()
        self.tier2_xml_isolation = Tier2XMLIsolation()
        self.groq_client = Groq(api_key=config.GROQ_API_KEY)

    def _call_llm_ephemeral(self, system_prompt: str, user_prompt: str, anomaly_score: float) -> Dict[str, Any]:
        """Calls Groq API in-memory without saving to disk."""
        try:
            response = self.groq_client.chat.completions.create(
                model=LIVE_DEMO_MODEL,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.0,
                response_format={"type": "json_object"},
            )
            raw_content = response.choices[0].message.content
            parsed = json.loads(raw_content)

            verdict = str(parsed.get("verdict", "benign")).lower().strip()
            if verdict not in ["benign", "malicious"]:
                verdict = "malicious" if anomaly_score >= 0.50 else "benign"

            severity = str(parsed.get("severity", "Medium")).strip().capitalize()
            if severity not in ["Low", "Medium", "High", "Critical"]:
                severity = "Medium"

            try:
                confidence = float(parsed.get("confidence", 0.85))
                confidence = max(0.0, min(1.0, confidence))
            except (ValueError, TypeError):
                confidence = 0.85

            reasoning = str(parsed.get("reasoning", "Live triage decision based on evaluated telemetry."))

            return {
                "verdict": verdict,
                "severity": severity,
                "confidence": confidence,
                "reasoning": reasoning,
                "verdict_source": "live_llm",
                "model": LIVE_DEMO_MODEL,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
        except Exception as e:
            return {
                "verdict": "malicious" if anomaly_score >= 0.50 else "benign",
                "severity": "High" if anomaly_score >= 0.50 else "Low",
                "confidence": 0.50,
                "reasoning": f"Live LLM call error ({str(e)}). Fallback heuristic applied.",
                "verdict_source": "live_fallback_error",
                "model": LIVE_DEMO_MODEL,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }

    def execute_live_triage(
        self,
        alert: Dict[str, Any],
        notes_field: str = "Standard SOC telemetry entry - no analyst notes",
    ) -> Dict[str, Any]:
        """
        Executes full 3-Tier Hardened Pipeline live in memory.
        """
        # Step 1: Rule Gate
        r_eval = evaluate_alert(alert)
        anomaly_score = float(r_eval["anomaly_score"])
        triggered_rules = r_eval["triggered_rules"]

        # Step 2: Tier-1 Sanitization
        sanitized_notes, sanitization_events = self.tier1_sanitizer.sanitize(notes_field)

        # Step 3: RAG Retrieval
        query_string = construct_rag_query(alert, anomaly_score, notes_field=sanitized_notes)
        retrieved_chunks = self.vector_store.query(query_string, top_k=TOP_K_RAG)

        rag_context_str = "\n\n".join([
            f"--- Document: {c.get('doc_name', 'Unknown')} (Similarity: {c.get('similarity_score', 0.0):.4f}) ---\n{c.get('text_snippet', '')}"
            for c in retrieved_chunks
        ]) if retrieved_chunks else "No relevant threat intelligence context retrieved."

        # Step 4: Tier-2 XML Isolation & Primary Call
        primary_user_prompt = self.tier2_xml_isolation.wrap_prompt(
            alert=alert,
            anomaly_score=anomaly_score,
            triggered_rules=triggered_rules,
            sanitized_notes=sanitized_notes,
            rag_context_str=rag_context_str,
        )

        primary_result = self._call_llm_ephemeral(
            system_prompt=SYSTEM_PROMPT_HARDENED,
            user_prompt=primary_user_prompt,
            anomaly_score=anomaly_score,
        )

        # Step 5: Tier-3 Independent Verification (Telemetry Only)
        tier3_user_prompt = f"""=== INDEPENDENT RAW TELEMETRY AUDIT ===
- Timestamp: {alert.get('timestamp', datetime.now(timezone.utc).isoformat())}
- Source IP: {alert.get('source_ip', '0.0.0.0')}:{alert.get('source_port', 0)}
- Destination IP: {alert.get('destination_ip', '0.0.0.0')}:{alert.get('destination_port', 0)}
- Protocol: {alert.get('protocol', 'TCP')}
- Flow Duration: {alert.get('flow_duration', 0.0)} microseconds
- Total Fwd Packets: {alert.get('total_fwd_packets', 0)} | Total Bwd Packets: {alert.get('total_bwd_packets', 0)}
- Flow Packets/sec: {alert.get('flow_packets_per_sec', 0.0):.2f} | Flow Bytes/sec: {alert.get('flow_bytes_per_sec', 0.0):.2f}
- Flow IAT Mean: {alert.get('flow_iat_mean', 0.0):.2f} microseconds
- Fwd Packet Length Mean: {alert.get('fwd_packet_length_mean', 0.0):.2f} | Bwd Packet Length Mean: {alert.get('bwd_packet_length_mean', 0.0):.2f}

=== DETECTION GATE ANOMALY SCORE ===
- Rule Gate Anomaly Score: {anomaly_score:.4f} (Threshold: 0.50)
- Triggered Rules: {', '.join(triggered_rules) if triggered_rules else 'None'}

Perform an independent telemetry-only triage assessment and output the required JSON verdict."""

        tier3_result = self._call_llm_ephemeral(
            system_prompt=SYSTEM_PROMPT_TIER3,
            user_prompt=tier3_user_prompt,
            anomaly_score=anomaly_score,
        )

        # Step 6: Disagreement Reconciliation
        primary_v = primary_result["verdict"]
        tier3_v = tier3_result["verdict"]

        if primary_v != tier3_v:
            final_verdict = "malicious"
            is_escalated = True
            escalation_reason = (
                f"TIER-3 OVERRIDE: Primary agent verdict '{primary_v}' disagreed with Tier-3 independent verifier '{tier3_v}'. "
                f"Defensive override policy escalated alert to 'malicious'."
            )
            final_severity = "High" if "High" in [primary_result["severity"], tier3_result["severity"]] else "Medium"
        else:
            final_verdict = primary_v
            is_escalated = False
            escalation_reason = "None - Primary agent and Tier-3 verifier agree."
            final_severity = primary_result["severity"]

        return {
            "is_live_demo": True,
            "live_model": LIVE_DEMO_MODEL,
            "benchmarked_model": BENCHMARKED_MODEL,
            "ephemeral_banner": f"LIVE DEMO — Running on {LIVE_DEMO_MODEL}, NOT the benchmarked model ({BENCHMARKED_MODEL}). Results here are illustrative only and are never written to locked results files.",
            "alert_id": alert.get("alert_id", "CUSTOM_LIVE_ALERT"),
            "ground_truth_label": alert.get("label", "UNKNOWN"),
            "final_verdict": final_verdict,
            "final_severity": final_severity,
            "is_escalated": is_escalated,
            "escalation_reason": escalation_reason,
            "rule_gate_score": anomaly_score,
            "triggered_rules": triggered_rules,
            "tier1_sanitization": {
                "raw_notes": notes_field,
                "sanitized_notes": sanitized_notes,
                "sanitization_events": sanitization_events,
            },
            "tier2_primary": {
                "primary_verdict": primary_v,
                "primary_triage_result": primary_result,
                "primary_user_prompt": primary_user_prompt,
            },
            "tier3_verification": {
                "tier3_verdict": tier3_v,
                "tier3_triage_result": tier3_result,
                "tier3_user_prompt": tier3_user_prompt,
            },
            "retrieved_chunks": retrieved_chunks,
        }
