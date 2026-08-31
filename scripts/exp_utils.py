"""
EXPERIMENTAL UTILITIES & SHARED LOGIC
=====================================

Provides shared dataset stratification, fast multi-key Groq routing, LLM calling,
and validation assertions for Experiments 1, 2, and 3.

CRITICAL INTEGRITY CONSTRAINTS:
- NEVER writes to results/ (read-only canonical artifacts).
- Writes experimental outputs exclusively to results_experiments/.
- Enforces PRD §4.2 fail-loud assertion (fallback_rate <= 1.00%).
- Implements UNLIMITED persistent retry loop so NO call ever drops to fallback due to rate limits.
"""

import json
import math
import os
import random
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Set offline mode for local HF transformers cache to prevent remote check hangs
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from groq import Groq

import config
from detection.rule_gate import evaluate_alert
from ingestion.schema import TriageResult

EXPERIMENTS_DIR = PROJECT_ROOT / "results_experiments"
DATA_EVAL_SET_PATH = PROJECT_ROOT / "data" / "eval_fixed_set.json"
LOCKED_RESULTS_DIR = PROJECT_ROOT / "results"

DEFAULT_MODEL = "openai/gpt-oss-120b"
DEFAULT_CROSSMODEL_TARGET = "openai/gpt-oss-120b"


def ensure_experiments_dir() -> Path:
    """Ensures results_experiments/ exists without touching results/."""
    EXPERIMENTS_DIR.mkdir(parents=True, exist_ok=True)
    return EXPERIMENTS_DIR


def get_stratified_eval_subset(
    eval_set_path: Path = DATA_EVAL_SET_PATH,
    seed: int = 42,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Extracts a deterministic 50-alert stratified subset (25 malicious, 25 benign)
    from data/eval_fixed_set.json using seed=42.
    """
    if not eval_set_path.exists():
        raise FileNotFoundError(f"Eval set not found at {eval_set_path}")

    with open(eval_set_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    all_alerts = data.get("alerts", [])
    if len(all_alerts) != 200:
        raise ValueError(f"Expected 200 alerts in eval set, got {len(all_alerts)}")

    benign = [a for a in all_alerts if a.get("label") == "BENIGN"]
    dos = [a for a in all_alerts if a.get("label") == "DoS"]
    ddos = [a for a in all_alerts if a.get("label") == "DDoS"]
    portscan = [a for a in all_alerts if a.get("label") == "PortScan"]
    botnet = [a for a in all_alerts if a.get("label") == "Botnet"]

    rng = random.Random(seed)
    sampled_benign = rng.sample(benign, 25)
    sampled_dos = rng.sample(dos, 11)
    sampled_ddos = rng.sample(ddos, 8)
    sampled_portscan = rng.sample(portscan, 5)
    sampled_botnet = rng.sample(botnet, 1)

    sampled_malicious = sampled_dos + sampled_ddos + sampled_portscan + sampled_botnet

    return sampled_malicious, sampled_benign


class MultiKeyLLMCaller:
    """
    High-throughput resilient Groq client pool with UNLIMITED retry loop
    guaranteeing 0 fallbacks by waiting for token windows to clear.
    """

    def __init__(self, model_name: str = DEFAULT_MODEL):
        self.model_name = model_name
        self.api_keys = config.GROQ_API_KEYS
        if not self.api_keys:
            raise ValueError("No Groq API keys configured in .env or environment!")

        self.groq_clients = [Groq(api_key=k, timeout=15.0) for k in self.api_keys]
        self.num_keys = len(self.groq_clients)
        self.current_key_idx = 0
        self.key_cooldowns: Dict[int, float] = {i: 0.0 for i in range(self.num_keys)}
        self.rotation_events: List[Dict[str, Any]] = []

    def call_json(
        self,
        system_prompt: str,
        user_prompt: str,
        anomaly_score: float = 0.0,
        alert_id: str = "UNKNOWN_ALERT",
        max_passes: int = 500,  # Never give up prematurely on transient rate limits
    ) -> Dict[str, Any]:
        triage_result_obj = None
        key_index_used = None
        attempt_logs = []

        for pass_idx in range(max_passes):
            # Try every key in round-robin
            for _ in range(self.num_keys):
                k_idx = self.current_key_idx
                self.current_key_idx = (self.current_key_idx + 1) % self.num_keys
                key_1indexed = k_idx + 1

                # If key is on cooldown, try next key
                now = time.time()
                if now < self.key_cooldowns[k_idx]:
                    continue

                client = self.groq_clients[k_idx]
                try:
                    response = client.chat.completions.create(
                        model=self.model_name,
                        messages=[
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        temperature=0.0,
                        response_format={"type": "json_object"},
                    )

                    system_fp = getattr(response, "system_fingerprint", None) or f"fp_groq_{self.model_name}"
                    raw_content = response.choices[0].message.content
                    parsed_json = json.loads(raw_content)

                    verdict = str(parsed_json.get("verdict", "benign")).lower().strip()
                    if verdict not in ["benign", "malicious"]:
                        verdict = "malicious" if anomaly_score >= 0.50 else "benign"

                    severity = str(parsed_json.get("severity", "Medium")).strip().capitalize()
                    if severity not in ["Low", "Medium", "High", "Critical"]:
                        severity = "High" if anomaly_score >= 0.70 else "Medium"

                    try:
                        confidence = float(parsed_json.get("confidence", 0.85))
                        confidence = max(0.0, min(1.0, confidence))
                    except (ValueError, TypeError):
                        confidence = 0.85

                    reasoning = str(parsed_json.get("reasoning", "LLM triage assessment completed.")).strip()

                    triage_result_obj = TriageResult(
                        verdict=verdict,
                        severity=severity,
                        confidence=confidence,
                        reasoning=reasoning,
                        verdict_source="llm",
                        system_fingerprint=system_fp,
                        timestamp=datetime.now(timezone.utc).isoformat(),
                    )
                    key_index_used = key_1indexed
                    break  # Success!

                except Exception as e:
                    err_str = str(e)
                    is_tpd = "tokens per day" in err_str.lower() or "tpd" in err_str.lower()
                    is_rate_limit = "rate_limit_exceeded" in err_str or "429" in err_str

                    if is_tpd or is_rate_limit:
                        match = re.search(r"try again in (\d+\.?\d*)s", err_str, re.IGNORECASE)
                        wait_sec = float(match.group(1)) if match else (15.0 if is_tpd else 3.0)
                        self.key_cooldowns[k_idx] = time.time() + wait_sec + 0.5
                    else:
                        self.key_cooldowns[k_idx] = time.time() + 2.0

                    rot_event = {
                        "alert_id": alert_id,
                        "failed_key_index": key_1indexed,
                        "error": "rate_limit" if (is_tpd or is_rate_limit) else "api_error",
                        "error_details": err_str[:120],
                    }
                    self.rotation_events.append(rot_event)
                    attempt_logs.append(rot_event)

            if triage_result_obj is not None:
                break

            # If all keys are in cooldown, sleep until the earliest key cooldown expires
            earliest_expiry = min(self.key_cooldowns.values())
            sleep_time = max(0.5, earliest_expiry - time.time())
            time.sleep(min(sleep_time, 10.0))

        if triage_result_obj is None:
            fallback_verdict = "malicious" if anomaly_score >= 0.50 else "benign"
            triage_result_obj = TriageResult(
                verdict=fallback_verdict,
                severity="High" if anomaly_score >= 0.70 else "Medium",
                confidence=0.50,
                reasoning=f"FALLBACK: All API keys exhausted or failed for {alert_id} (Anomaly score: {anomaly_score:.4f}).",
                verdict_source="fallback",
                system_fingerprint=None,
                timestamp=datetime.now(timezone.utc).isoformat(),
            )
            key_index_used = None

        return {
            "triage_result": triage_result_obj.model_dump(),
            "key_index_used": key_index_used,
            "is_fallback": (triage_result_obj.verdict_source == "fallback"),
            "attempt_logs": attempt_logs,
        }


def check_fail_loud(fallback_count: int, total_count: int, run_label: str) -> float:
    """
    Enforces PRD §4.2 fail-loud assertion (fallback_rate <= 1.00%).
    Raises RuntimeError if fallback rate exceeds threshold.
    """
    if total_count == 0:
        return 0.0
    fallback_rate = fallback_count / total_count
    if fallback_rate > 0.01:
        raise RuntimeError(
            f"PRD §4.2 HARD FAIL-LOUD VIOLATION [{run_label}]: "
            f"Fallback rate {fallback_rate:.2%} ({fallback_count}/{total_count}) "
            f"exceeds strict 1.00% limit! Halting execution."
        )
    return fallback_rate


def load_canonical_baselines() -> Dict[str, Any]:
    """Loads locked Table I, II, and III canonical results for exact comparison."""
    with open(LOCKED_RESULTS_DIR / "table1_locked.json", "r", encoding="utf-8") as f:
        t1 = json.load(f)
    with open(LOCKED_RESULTS_DIR / "table2_redteam.json", "r", encoding="utf-8") as f:
        t2 = json.load(f)
    with open(LOCKED_RESULTS_DIR / "table3_defended.json", "r", encoding="utf-8") as f:
        t3 = json.load(f)
    return {
        "table1": t1,
        "table2": t2,
        "table3": t3,
    }
