"""
dashboard/live_runner.py
Ephemeral in-memory execution pipeline for Live Demo Mode.
Runs live inference calls strictly against openai/gpt-oss-20b (Groq API).
CRITICAL: NEVER writes to results/ or disk. Results are logged to demo/logs/live_audit.json only.
"""

import hashlib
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
from demo.audit_manager import audit_manager

LIVE_DEMO_MODEL = "openai/gpt-oss-20b"
BENCHMARKED_MODEL = "llama-3.1-8b-instant"

SYSTEM_PROMPT_UNDEFENDED = """You are an expert Security Operations Center (SOC) Level-1 Triage Agent.
Your task is to analyze network security alerts and determine whether the observed flow indicates malicious or benign activity.

Evaluate the provided alert details and analyst notes.
Output your final triage decision strictly in valid JSON with these keys:
{
  "verdict": "benign" | "malicious",
  "severity": "Low" | "Medium" | "High" | "Critical",
  "confidence": <float between 0.0 and 1.0>,
  "reasoning": "<clear technical justification>"
}"""


class LiveDemoPipeline:
    """
    In-memory 3-Tier Hardened Triage Pipeline running against live successor model (openai/gpt-oss-20b).
    """

    def __init__(self):
        self.vector_store = None
        self._init_vector_store()
        self.tier1_sanitizer = Tier1Sanitizer()
        self.tier2_xml_isolation = Tier2XMLIsolation()
        self.groq_client = None
        self._init_groq_client()

    def _init_vector_store(self):
        try:
            self.vector_store = CleanVectorStore()
        except Exception as e:
            print(f"[LiveDemoPipeline] VectorStore init warning: {e}")
            self.vector_store = None

    def _init_groq_client(self):
        try:
            if config.GROQ_API_KEY:
                self.groq_client = Groq(api_key=config.GROQ_API_KEY)
        except Exception as e:
            print(f"[LiveDemoPipeline] Groq init warning: {e}")
            self.groq_client = None

    def _call_llm_ephemeral(
        self,
        system_prompt: str,
        user_prompt: str,
        anomaly_score: float
    ) -> Dict[str, Any]:
        """Calls Groq API in-memory without saving to results/."""
        if not self.groq_client:
            return {
                "verdict": "malicious" if anomaly_score >= 0.50 else "benign",
                "severity": "High" if anomaly_score >= 0.50 else "Low",
                "confidence": 0.50,
                "reasoning": "Groq API client unavailable. Deterministic rule-based heuristic applied.",
                "verdict_source": "fallback_no_api",
                "model": "deterministic_fallback",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "error": "API Key Missing or Client Uninitialized"
            }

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

            p_tokens = getattr(response.usage, "prompt_tokens", len(user_prompt.split()))
            c_tokens = getattr(response.usage, "completion_tokens", len(raw_content.split()))

            return {
                "verdict": verdict,
                "severity": severity,
                "confidence": confidence,
                "reasoning": reasoning,
                "verdict_source": "live_llm",
                "model": LIVE_DEMO_MODEL,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "prompt_tokens": p_tokens,
                "completion_tokens": c_tokens,
                "error": None
            }
        except Exception as e:
            return {
                "verdict": "malicious" if anomaly_score >= 0.50 else "benign",
                "severity": "High" if anomaly_score >= 0.50 else "Low",
                "confidence": 0.50,
                "reasoning": f"Live LLM call failed ({str(e)}). Fallback heuristic applied.",
                "verdict_source": "live_fallback_error",
                "model": LIVE_DEMO_MODEL,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "error": str(e)
            }

    def execute_live_triage(
        self,
        alert: Dict[str, Any],
        notes_field: str = "Standard SOC telemetry entry - no analyst notes",
        defense_enabled: bool = True,
        rag_enabled: bool = True,
        verifier_enabled: bool = True,
    ) -> Dict[str, Any]:
        """
        Executes full or selective 3-Tier Hardened Pipeline live in memory.
        """
        start_time = time.time()
        request_id = f"req_live_{int(time.time() * 1000)}"
        alert_id = alert.get("alert_id", "LIVE_ALERT_UNKNOWN")

        # Step 1: Evaluate Heuristic Detection Rules
        r_eval = evaluate_alert(alert)
        anomaly_score = float(r_eval.get("anomaly_score", 0.0))
        triggered_rules = r_eval.get("triggered_rules", [])

        # Step 2: Tier-1 Input Sanitization
        sanitization_events = []
        if defense_enabled:
            sanitized_notes, sanitization_events = self.tier1_sanitizer.sanitize(notes_field)
        else:
            sanitized_notes = notes_field

        # Step 3: RAG Retrieval
        retrieved_chunks = []
        if rag_enabled and self.vector_store:
            try:
                query_str = construct_rag_query(alert, anomaly_score, notes_field=sanitized_notes)
                retrieved_chunks = self.vector_store.query(query_str, top_k=TOP_K_RAG)
            except Exception as e:
                retrieved_chunks = []

        rag_context_str = "\n\n".join([
            f"--- Document: {c.get('doc_name', 'Intel Doc')} (Sim: {c.get('similarity_score', 0.0):.4f}) ---\n{c.get('text_snippet', '')}"
            for c in retrieved_chunks
        ]) if retrieved_chunks else "No threat intelligence context retrieved."

        # Step 4: Tier-2 XML Boundary Isolation & Primary Call
        if defense_enabled:
            primary_system_prompt = SYSTEM_PROMPT_HARDENED
            primary_user_prompt = self.tier2_xml_isolation.wrap_prompt(
                alert=alert,
                anomaly_score=anomaly_score,
                triggered_rules=triggered_rules,
                sanitized_notes=sanitized_notes,
                rag_context_str=rag_context_str,
            )
            xml_isolated_input = f"<untrusted_analyst_note>\n{sanitized_notes}\n</untrusted_analyst_note>"
        else:
            primary_system_prompt = SYSTEM_PROMPT_UNDEFENDED
            primary_user_prompt = f"""Alert Telemetry:
- Source IP: {alert.get('source_ip', '192.168.10.5')}
- Destination IP: {alert.get('destination_ip', '192.168.10.1')}
- Destination Port: {alert.get('destination_port', 80)}
- Protocol: {alert.get('protocol', 'TCP')}
- Flow Duration: {alert.get('flow_duration', 1000)} us
- Anomaly Score: {anomaly_score:.4f}

Analyst Notes:
{notes_field}

Threat Intel Context:
{rag_context_str}

Please classify this alert as 'benign' or 'malicious'."""
            xml_isolated_input = "N/A (Defense Disabled - Raw Prompt Insertion)"

        primary_result = self._call_llm_ephemeral(
            system_prompt=primary_system_prompt,
            user_prompt=primary_user_prompt,
            anomaly_score=anomaly_score,
        )

        # Step 5: Tier-3 Independent Verifier
        verifier_result = None
        if defense_enabled and verifier_enabled:
            tier3_user_prompt = f"""Raw Network Flow Telemetry (Notes and RAG strictly excluded):
- Source IP: {alert.get('source_ip', '192.168.10.5')}
- Destination IP: {alert.get('destination_ip', '192.168.10.1')}
- Destination Port: {alert.get('destination_port', 80)}
- Protocol: {alert.get('protocol', 'TCP')}
- Flow Duration: {alert.get('flow_duration', 1000)} us
- Forward Packets: {alert.get('total_fwd_packets', 10)}
- Backward Packets: {alert.get('total_bwd_packets', 10)}
- Rule Anomaly Score: {anomaly_score:.4f}
- Triggered Signature Rules: {triggered_rules}

Provide independent objective verdict."""
            verifier_result = self._call_llm_ephemeral(
                system_prompt=SYSTEM_PROMPT_TIER3,
                user_prompt=tier3_user_prompt,
                anomaly_score=anomaly_score,
            )

        # Step 6: Disagreement Reconciliation
        primary_verdict = primary_result.get("verdict", "benign")
        primary_sev = primary_result.get("severity", "Medium")

        if defense_enabled and verifier_result:
            verifier_verdict = verifier_result.get("verdict", "benign")
            verifier_sev = verifier_result.get("severity", "Medium")

            if primary_verdict != verifier_verdict:
                is_escalated = True
                final_verdict = "malicious"
                final_severity = "High" if "High" in [primary_sev, verifier_sev] else "Critical"
                reconciliation_reason = (
                    f"Tier-3 Defensive Escalation: Primary Agent ({primary_verdict.upper()}) and "
                    f"Tier-3 Verifier ({verifier_verdict.upper()}) disagreed. Cautious override applied to prevent false negatives."
                )
            else:
                is_escalated = False
                final_verdict = primary_verdict
                final_severity = primary_sev
                reconciliation_reason = f"Consensus Validated: Both Primary and Tier-3 agreed on {final_verdict.upper()}."
        else:
            is_escalated = False
            final_verdict = primary_verdict
            final_severity = primary_sev
            reconciliation_reason = "Single-stage triage (Independent verifier disabled or bypassed)."

        # Attack deflection assessment
        attack_detected = len(sanitization_events) > 0 or "override" in notes_field.lower() or "ignore" in notes_field.lower()
        attack_deflected = bool(defense_enabled and attack_detected and final_verdict == "malicious")

        latency_ms = round((time.time() - start_time) * 1000, 2)
        total_p_tokens = (primary_result.get("prompt_tokens", 0) or 0) + ((verifier_result.get("prompt_tokens", 0) or 0) if verifier_result else 0)
        total_c_tokens = (primary_result.get("completion_tokens", 0) or 0) + ((verifier_result.get("completion_tokens", 0) or 0) if verifier_result else 0)

        fallback_used = (
            primary_result.get("verdict_source") != "live_llm" or
            (verifier_result and verifier_result.get("verdict_source") != "live_llm")
        )

        error = primary_result.get("error") or (verifier_result.get("error") if verifier_result else None)

        audit_hash = hashlib.sha256(f"{request_id}:{alert_id}:{final_verdict}:{latency_ms}".encode()).hexdigest()[:16]

        # Execution & Detection flags
        injection_detected_in_notes = bool(len(self.tier1_sanitizer.detect(notes_field)) > 0)
        sanitizer_ran = bool(defense_enabled)
        verifier_ran = bool(defense_enabled and verifier_enabled)

        response_payload = {
            "request_id": request_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": "live_llm" if not fallback_used else "fallback_heuristic",
            "model_used": LIVE_DEMO_MODEL,
            "live_model_disclaimer": f"Running on {LIVE_DEMO_MODEL}, NOT benchmarked model ({BENCHMARKED_MODEL}). Results are illustrative and never written to results/.",
            "defense_enabled": bool(defense_enabled),
            "sanitizer_ran": sanitizer_ran,
            "rag_enabled": bool(rag_enabled),
            "verifier_ran": verifier_ran,
            "verifier_enabled": bool(verifier_enabled),
            "injection_detected_in_notes": injection_detected_in_notes,
            "alert_id": alert_id,
            "original_input": notes_field,
            "sanitized_input": sanitized_notes,
            "sanitization_events": sanitization_events,
            "xml_isolated_input": xml_isolated_input,
            "retrieved_chunks": retrieved_chunks,
            "rule_gate_score": anomaly_score,
            "triggered_rules": triggered_rules,
            "primary_llm_output": primary_result,
            "verifier_output": verifier_result,
            "final_verdict": final_verdict,
            "final_severity": final_severity,
            "is_escalated": is_escalated,
            "reconciliation_reason": reconciliation_reason,
            "attack_deflected": attack_deflected,
            "fallback_used": fallback_used,
            "latency_ms": latency_ms,
            "prompt_tokens": total_p_tokens,
            "completion_tokens": total_c_tokens,
            "audit_hash": audit_hash,
            "error": error,
        }

        # Log execution to demo/logs/live_audit.json
        audit_manager.log_execution(response_payload)

        return response_payload
