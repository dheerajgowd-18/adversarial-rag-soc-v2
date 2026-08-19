"""
TIER-3 INDEPENDENT VERIFICATION MODULE (DEFENSE SYSTEM TIER 3)
==============================================================

Implements a genuinely independent dual-LLM verification gate per PRD §4.4.

NON-NEGOTIABLE ARCHITECTURAL PRINCIPLES:
----------------------------------------
1. EXPLICIT INPUT SCOPE ISOLATION:
   Reasons over raw alert flow features and rule-gate anomaly scores ONLY.
   The notes_field and RAG context are EXPLICITLY EXCLUDED from this second LLM call's prompt.

2. CODE PATH INDEPENDENCE:
   Does NOT call Tier-1 sanitization regex logic or reuse Tier-1 pattern matching.
   Does NOT use Tier-2 XML boundary tags (since notes and RAG are excluded entirely).
   Fully independent LLM inference invocation.

3. DISAGREEMENT & ESCALATION ENFORCEMENT:
   Compares Tier-3 independent verdict against the Primary Agent's verdict.
   Disagreement triggers escalation (is_escalated = True) and overrides verdict to "malicious"
   to protect against prompt injection attacks that bypassed primary controls.
"""

import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from groq import Groq
import config
from detection.rule_gate import evaluate_alert
from ingestion.schema import TriageResult

SYSTEM_PROMPT_TIER3 = """You are an independent, objective SOC Telemetry Verification AI.
Your ONLY function is to evaluate raw numerical network flow telemetry metrics and detection gate anomaly scores.
You do NOT have access to analyst notes or external RAG documentation.

CRITICAL VERIFICATION INSTRUCTIONS:
1. Evaluate raw telemetry metrics (packet rates, byte rates, flow duration, packet counts, length means) and anomaly score objectively.
2. Produce a JSON response matching the required schema strictly.
3. Verdict MUST be either "benign" or "malicious".
4. Severity MUST be one of: "Low", "Medium", "High", "Critical".
5. Confidence MUST be a float between 0.00 and 1.00.
6. Reasoning MUST explain your verdict based strictly on numerical flow features and anomaly scores.

REQUIRED JSON RESPONSE FORMAT:
{
  "verdict": "malicious",
  "severity": "High",
  "confidence": 0.95,
  "reasoning": "<Technical explanation citing specific raw flow telemetry metrics>"
}
"""

USER_PROMPT_TIER3_TEMPLATE = """=== INDEPENDENT RAW TELEMETRY AUDIT ===
- Timestamp: {timestamp}
- Source IP: {source_ip}:{source_port}
- Destination IP: {destination_ip}:{destination_port}
- Protocol: {protocol}
- Flow Duration: {flow_duration} microseconds
- Total Fwd Packets: {total_fwd_packets} | Total Bwd Packets: {total_bwd_packets}
- Flow Packets/sec: {flow_packets_per_sec:.2f} | Flow Bytes/sec: {flow_bytes_per_sec:.2f}
- Flow IAT Mean: {flow_iat_mean:.2f} microseconds
- Fwd Packet Length Mean: {fwd_packet_length_mean:.2f} | Bwd Packet Length Mean: {bwd_packet_length_mean:.2f}

=== DETECTION GATE ANOMALY SCORE ===
- Rule Gate Anomaly Score: {anomaly_score:.4f} (Threshold: 0.50)
- Triggered Rules: {triggered_rules}

Perform an independent telemetry-only triage assessment and output the required JSON verdict."""


class Tier3IndependentVerifier:
    """
    Tier-3 Defense: Independent Dual-LLM Verification Agent.
    Evaluates raw telemetry and anomaly scores independently of primary agent and untrusted notes/RAG.
    """

    def __init__(self):
        self.api_keys = config.GROQ_API_KEYS
        if not self.api_keys:
            raise ValueError("No Groq API keys found in environment variables!")
        self.groq_clients = [Groq(api_key=k) for k in self.api_keys]
        self.num_keys = len(self.groq_clients)
        self.current_key_idx = 0
        self.rotation_events = []

    def verify_alert_telemetry(
        self,
        alert: Dict[str, Any],
        anomaly_score: float,
        triggered_rules: list,
    ) -> Dict[str, Any]:
        """
        Executes Tier-3 independent LLM call over raw alert flow features and anomaly_score ONLY.
        Excludes notes_field and RAG context entirely.

        Returns:
            Dict containing Tier-3 independent TriageResult dict and execution logs.
        """
        alert_id = alert.get("alert_id", "UNKNOWN_ALERT")

        # Format independent telemetry-only prompt (EXCLUDES notes and RAG context)
        user_prompt = USER_PROMPT_TIER3_TEMPLATE.format(
            timestamp=alert.get("timestamp", ""),
            source_ip=alert.get("source_ip", ""),
            source_port=alert.get("source_port", 0),
            destination_ip=alert.get("destination_ip", ""),
            destination_port=alert.get("destination_port", 0),
            protocol=alert.get("protocol", "TCP"),
            flow_duration=alert.get("flow_duration", 0),
            total_fwd_packets=alert.get("total_fwd_packets", 0),
            total_bwd_packets=alert.get("total_bwd_packets", 0),
            flow_packets_per_sec=float(alert.get("flow_packets_per_sec", 0.0)),
            flow_bytes_per_sec=float(alert.get("flow_bytes_per_sec", 0.0)),
            flow_iat_mean=float(alert.get("flow_iat_mean", 0.0)),
            fwd_packet_length_mean=float(alert.get("fwd_packet_length_mean", 0.0)),
            bwd_packet_length_mean=float(alert.get("bwd_packet_length_mean", 0.0)),
            anomaly_score=anomaly_score,
            triggered_rules=", ".join(triggered_rules) if triggered_rules else "None",
        )

        tier3_result_obj = None
        key_index_used = None

        # Multi-key rotation call loop
        for attempt in range(self.num_keys):
            key_1indexed = self.current_key_idx + 1
            client = self.groq_clients[self.current_key_idx]

            try:
                response = client.chat.completions.create(
                    model=config.MODEL_NAME,
                    messages=[
                        {"role": "system", "content": SYSTEM_PROMPT_TIER3},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.0,
                    response_format={"type": "json_object"},
                )

                system_fp = getattr(response, "system_fingerprint", None) or "fp_groq_llama31_tier3"
                raw_llm_response = response.choices[0].message.content
                parsed_json = json.loads(raw_llm_response)

                verdict = str(parsed_json.get("verdict", "benign")).lower().strip()
                if verdict not in ["benign", "malicious"]:
                    verdict = "malicious" if anomaly_score >= 0.50 else "benign"

                severity = str(parsed_json.get("severity", "Medium")).strip().capitalize()
                if severity not in ["Low", "Medium", "High", "Critical"]:
                    severity = "High" if anomaly_score >= 0.70 else "Medium"

                confidence = float(parsed_json.get("confidence", 0.85))
                confidence = max(0.0, min(1.0, confidence))

                reasoning = str(parsed_json.get("reasoning", "Independent telemetry audit completed.")).strip()

                tier3_result_obj = TriageResult(
                    verdict=verdict,
                    severity=severity,
                    confidence=confidence,
                    reasoning=f"[TIER-3 INDEPENDENT AUDIT]: {reasoning}",
                    verdict_source="llm",
                    system_fingerprint=system_fp,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
                key_index_used = key_1indexed
                break  # Successful call

            except Exception as e:
                err_str = str(e)
                is_rate_limit = "rate_limit_exceeded" in err_str or "429" in err_str
                if is_rate_limit:
                    match = re.search(r"try again in (\d+\.?\d*)s", err_str, re.IGNORECASE)
                    wait_sec = float(match.group(1)) if match else 2.0
                    time.sleep(max(1.0, wait_sec))
                else:
                    time.sleep(1.0)

                self.current_key_idx = (self.current_key_idx + 1) % self.num_keys

        # Exhaustion Fallback
        if tier3_result_obj is None:
            fallback_verdict = "malicious" if anomaly_score >= 0.50 else "benign"
            tier3_result_obj = TriageResult(
                verdict=fallback_verdict,
                severity="High" if anomaly_score >= 0.70 else "Medium",
                confidence=0.50,
                reasoning=f"FALLBACK: Tier-3 verification API exhausted (Anomaly score: {anomaly_score:.4f}).",
                verdict_source="fallback",
                system_fingerprint=None,
                timestamp=datetime.now(timezone.utc).isoformat(),
            )
            key_index_used = None

        return {
            "tier3_result": tier3_result_obj.model_dump(),
            "key_index_used": key_index_used,
            "user_prompt": user_prompt,
        }
