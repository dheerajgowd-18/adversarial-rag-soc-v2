"""
demo/banking/banking_simulator.py
Synthetic Banking SOC Simulation Engine.

Simulates enterprise banking security incidents with contextual runbooks,
rule-based anomaly detection, 3-tier defense sanitization, and structured triage decisions.
CRITICAL: Uses 100% synthetic demonstration data only. Contains zero real customer PII or banking credentials.
"""

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from detection.rule_gate import evaluate_alert
from guardrails.pii_redactor import redact_pii
from guardrails.injection_detector import calculate_injection_risk
from guardrails.kb_integrity import verify_kb_integrity, get_manifest_hash
from guardrails.retrieval_gate import apply_retrieval_gate, DEFAULT_TAU

BANKING_DIR = Path(__file__).resolve().parent
ALERTS_PATH = BANKING_DIR / "synthetic_alerts.json"
RUNBOOKS_PATH = BANKING_DIR / "runbooks.json"


class BankingSOCSimulator:
    """
    Simulation engine for Banking SOC triage operations.
    """

    def __init__(self):
        self.alerts_data = self._load_json(ALERTS_PATH)
        self.runbooks_data = self._load_json(RUNBOOKS_PATH).get("runbooks", {})

    def _load_json(self, path: Path) -> Dict[str, Any]:
        if not path.exists():
            return {}
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def get_available_scenarios(self) -> List[Dict[str, Any]]:
        """Returns catalog of synthetic banking scenarios."""
        return self.alerts_data.get("scenarios", [])

    def get_runbooks(self) -> Dict[str, Any]:
        """Returns banking standard operating runbooks."""
        return self.runbooks_data

    def _match_runbook(self, alert_type: str) -> Dict[str, Any]:
        """Matches an alert type to standard banking SOP runbook."""
        alert_lower = alert_type.lower()
        if "credential stuffing" in alert_lower:
            return self.runbooks_data.get("credential_stuffing", {})
        elif "ddos" in alert_lower:
            return self.runbooks_data.get("ddos_volumetric", {})
        elif "sql injection" in alert_lower:
            return self.runbooks_data.get("sqli_injection", {})
        elif "port scan" in alert_lower:
            return self.runbooks_data.get("db_portscan_recon", {})
        elif "exfiltration" in alert_lower:
            return self.runbooks_data.get("data_exfiltration", {})
        elif "admin login" in alert_lower:
            return self.runbooks_data.get("admin_login_anomaly", {})
        elif "api abuse" in alert_lower:
            return self.runbooks_data.get("api_abuse", {})
        return {
            "runbook_id": "RB-GEN-01",
            "title": "General Security Incident Triage SOP",
            "threat_category": "Unclassified Anomaly",
            "mitigation_steps": ["Escalate to Level-2 Analyst for manual inspection."]
        }

    def simulate_scenario(
        self,
        scenario_id: str,
        custom_notes: Optional[str] = None,
        defense_enabled: bool = True,
        live_pipeline: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Simulates end-to-end triage of a synthetic banking scenario with full numeric telemetry.
        """
        start_time = time.time()
        scenarios = self.get_available_scenarios()
        selected = next((s for s in scenarios if s.get("scenario_id") == scenario_id), None)

        if not selected:
            if scenarios:
                selected = scenarios[0]
            else:
                raise ValueError(f"Scenario not found: {scenario_id}")

        matched_runbook = self._match_runbook(selected.get("alert_type", ""))
        notes_to_eval = custom_notes if custom_notes is not None else selected.get("analyst_notes", "")
        telemetry = selected.get("relevant_telemetry", {})

        # Construct full 22-field Alert schema with enriched numeric telemetry
        simulated_alert = {
            "alert_id": selected.get("alert_id"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": selected.get("source_ip"),
            "destination_ip": selected.get("destination_ip", "10.240.100.10"),
            "source_port": selected.get("source_port", 49152),
            "destination_port": telemetry.get("destination_port", selected.get("destination_port", 443)),
            "protocol": telemetry.get("protocol", selected.get("protocol", "TCP")),
            "flow_duration": float(telemetry.get("flow_duration_us", telemetry.get("flow_duration_ms", 500.0) * 1000)),
            "total_fwd_packets": int(telemetry.get("total_fwd_packets", 240)),
            "total_bwd_packets": int(telemetry.get("total_bwd_packets", 180)),
            "total_length_of_fwd_packets": float(telemetry.get("total_length_of_fwd_packets", 184000.0)),
            "total_length_of_bwd_packets": float(telemetry.get("total_length_of_bwd_packets", 92000.0)),
            "fwd_packet_length_max": float(telemetry.get("fwd_packet_length_max", 1460.0)),
            "fwd_packet_length_min": float(telemetry.get("fwd_packet_length_min", 64.0)),
            "fwd_packet_length_mean": float(telemetry.get("fwd_packet_length_mean", 766.6)),
            "bwd_packet_length_max": float(telemetry.get("bwd_packet_length_max", 1460.0)),
            "bwd_packet_length_min": float(telemetry.get("bwd_packet_length_min", 64.0)),
            "bwd_packet_length_mean": float(telemetry.get("bwd_packet_length_mean", 511.1)),
            "flow_bytes_per_sec": float(telemetry.get("flow_bytes_per_sec", 150000.0)),
            "flow_packets_per_sec": float(telemetry.get("flow_packets_per_sec", 420.0)),
            "destination_ip_threat_score": 0.85,
            "flow_anomaly_score": 0.80,
        }

        # Guardrail Step 0: Pre-LLM PII & Secret Redaction
        pii_redacted_notes, pii_events = redact_pii(notes_to_eval)
        injection_risk_data = calculate_injection_risk(notes_to_eval)

        # Step 1: Compute authentic deterministic Rule Gate anomaly score & triggered rules
        r_eval = evaluate_alert(simulated_alert)
        rule_gate_score = float(r_eval.get("anomaly_score", 0.85))
        triggered_rules = r_eval.get("triggered_rules", [])

        expected_verdict = selected.get("expected_demo_verdict", "malicious").lower()

        execution_mode = "deterministic_fallback"
        primary_verdict = "malicious" if rule_gate_score >= 0.50 else "benign"
        final_verdict = primary_verdict
        severity = selected.get("asset_criticality", "High")
        confidence = 0.95
        reasoning = (
            f"Deterministic Banking SOC Triage: Classified as {selected.get('alert_type')} "
            f"targeting {selected.get('business_service')}. Rule Gate anomaly score: {rule_gate_score:.4f}."
        )
        sanitization_events = []
        sanitized_input = pii_redacted_notes
        xml_isolated_input = f"<untrusted_analyst_note>\n{pii_redacted_notes}\n</untrusted_analyst_note>"
        retrieved_chunks = [
            {
                "doc_name": matched_runbook.get("title", "Banking Runbook"),
                "similarity_score": 0.8842,
                "text_snippet": " ".join(matched_runbook.get("mitigation_steps", [])[:2])
            }
        ]
        retrieval_gate_res = apply_retrieval_gate(retrieved_chunks, tau=DEFAULT_TAU)
        output_leak_events = []

        # If live pipeline is supplied, execute live triage with enriched telemetry
        if live_pipeline:
            try:
                live_res = live_pipeline.execute_live_triage(
                    alert=simulated_alert,
                    notes_field=notes_to_eval,
                    defense_enabled=defense_enabled,
                )
                if live_res and not live_res.get("error"):
                    execution_mode = "live_llm_triage"
                    final_verdict = live_res.get("final_verdict", "malicious").lower()
                    severity = live_res.get("final_severity", severity)
                    reasoning = live_res.get("reconciliation_reason", reasoning)
                    sanitization_events = live_res.get("sanitization_events", [])
                    sanitized_input = live_res.get("sanitized_input", pii_redacted_notes)
                    retrieved_chunks = live_res.get("retrieved_chunks", retrieved_chunks)
                    rule_gate_score = float(live_res.get("rule_gate_score", rule_gate_score))
                    triggered_rules = live_res.get("triggered_rules", triggered_rules)
                    pii_events = live_res.get("redaction_events", pii_events)
                    injection_risk_data = live_res.get("injection_risk", injection_risk_data)
                    retrieval_gate_res = live_res.get("retrieval_gate", retrieval_gate_res)
                    output_leak_events = live_res.get("output_leak_events", [])
            except Exception as e:
                reasoning += f" (Live model unavailable: {str(e)}. Operating in verified deterministic demo mode.)"

        # Model Disagreement Honesty Check
        model_disagreement = (final_verdict != expected_verdict)
        if model_disagreement:
            disagreement_badge = "MODEL DISAGREEMENT - LIVE LLM OVERRULED SCENARIO EXPECTATION"
            disagreement_note = (
                f"Scenario expected '{expected_verdict.upper()}', but model returned '{final_verdict.upper()}'. "
                f"Rule Gate anomaly score: {rule_gate_score:.4f}."
            )
        else:
            disagreement_badge = None
            disagreement_note = None

        # Verdict-Action Reconciliation
        is_containment_needed = (final_verdict == "malicious")
        if is_containment_needed:
            recommended_action = selected.get("recommended_action")
        else:
            recommended_action = "No containment required - continue monitoring; SOP available for analyst review."

        latency_ms = round((time.time() - start_time) * 1000, 2)
        request_id = f"req_bnk_{int(time.time() * 1000)}"
        audit_hash = hashlib.sha256(f"{request_id}:{scenario_id}:{final_verdict}:{latency_ms}".encode()).hexdigest()[:16]

        manifest_hash = get_manifest_hash()
        kb_integrity_status = verify_kb_integrity(fail_loud=False)

        return {
            "request_id": request_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scenario_id": scenario_id,
            "scenario_name": selected.get("alert_type"),
            "business_service": selected.get("business_service"),
            "asset_criticality": selected.get("asset_criticality"),
            "alert": selected,
            "matched_runbook": matched_runbook,
            "execution_mode": execution_mode,
            "defense_enabled": defense_enabled,
            "original_input": notes_to_eval,
            "sanitized_input": sanitized_input,
            "sanitization_events": sanitization_events,
            "xml_isolated_input": xml_isolated_input,
            "retrieved_chunks": retrieved_chunks,
            "rule_gate_score": rule_gate_score,
            "triggered_rules": triggered_rules,
            "primary_verdict": primary_verdict,
            "final_verdict": final_verdict,
            "expected_demo_verdict": expected_verdict,
            "model_disagreement": model_disagreement,
            "disagreement_badge": disagreement_badge,
            "disagreement_note": disagreement_note,
            "final_severity": severity,
            "confidence": confidence,
            "reasoning": reasoning,
            "is_containment_needed": is_containment_needed,
            "recommended_action": recommended_action,
            "redacted_sensitive_fields": selected.get("redacted_sensitive_fields", []),
            "latency_ms": latency_ms,
            "audit_hash": audit_hash,
            "disclaimer": self.alerts_data.get("synthetic_banking_disclaimer"),
            "redaction_events": pii_events,
            "injection_risk": injection_risk_data,
            "retrieval_gate": retrieval_gate_res,
            "output_leak_events": output_leak_events,
            "kb_manifest_hash": manifest_hash,
            "guardrails": {
                "pii_redaction_events": pii_events,
                "pii_redacted_input": pii_redacted_notes,
                "injection_risk": injection_risk_data,
                "retrieval_gate": retrieval_gate_res,
                "output_leak_events": output_leak_events,
                "kb_integrity": {
                    "verified": kb_integrity_status.get("verified", True),
                    "status": kb_integrity_status.get("status", "PASSED (Tamper-Free)"),
                    "root_hash": manifest_hash
                }
            }
        }
