"""
demo/audit_manager.py
Audit log storage and token usage tracker for Live Demo Mode.
CRITICAL: Stores records strictly under demo/logs/live_audit.json, NEVER in results/.
"""

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEMO_DIR = Path(__file__).resolve().parent
LOGS_DIR = DEMO_DIR / "logs"
AUDIT_FILE = LOGS_DIR / "live_audit.json"

_lock = threading.Lock()
MAX_AUDIT_ENTRIES = 150


class AuditManager:
    """
    Manages live demo execution logs, token usage statistics, and request counters.
    """

    def __init__(self):
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        if not AUDIT_FILE.exists():
            self._write_initial_state()

    def _write_initial_state(self):
        initial = {
            "metadata": {
                "created_at": datetime.now(timezone.utc).isoformat(),
                "description": "Live Demo Execution Audit Log & Token Usage Tracking",
                "storage_location": "demo/logs/live_audit.json",
                "research_isolation": "Strictly isolated from canonical results/ directory"
            },
            "token_usage_stats": {
                "total_requests": 0,
                "total_live_llm_calls": 0,
                "total_prompt_tokens": 0,
                "total_completion_tokens": 0,
                "total_tokens": 0,
                "fallback_count": 0,
                "rate_limit_retries": 0,
                "estimated_cost_usd": 0.0
            },
            "audit_log": []
        }
        with open(AUDIT_FILE, "w", encoding="utf-8") as f:
            json.dump(initial, f, indent=2)

    def log_execution(self, record: Dict[str, Any]) -> None:
        """Appends a structured execution record and updates token usage."""
        with _lock:
            try:
                data = self._read_data()
                log = data.get("audit_log", [])
                log.insert(0, record)
                data["audit_log"] = log[:MAX_AUDIT_ENTRIES]

                # Update token usage stats
                stats = data.get("token_usage_stats", {})
                stats["total_requests"] = stats.get("total_requests", 0) + 1

                p_tokens = record.get("prompt_tokens", 0) or 0
                c_tokens = record.get("completion_tokens", 0) or 0
                if record.get("mode") == "live_llm" or record.get("model_used") != "deterministic_fallback":
                    stats["total_live_llm_calls"] = stats.get("total_live_llm_calls", 0) + 1

                stats["total_prompt_tokens"] = stats.get("total_prompt_tokens", 0) + p_tokens
                stats["total_completion_tokens"] = stats.get("total_completion_tokens", 0) + c_tokens
                stats["total_tokens"] = stats["total_prompt_tokens"] + stats["total_completion_tokens"]

                if record.get("fallback_used"):
                    stats["fallback_count"] = stats.get("fallback_count", 0) + 1

                # Approximate cost estimate for demo model
                stats["estimated_cost_usd"] = round(
                    (stats["total_prompt_tokens"] * 0.00000015) + (stats["total_completion_tokens"] * 0.0000006),
                    6
                )

                data["token_usage_stats"] = stats

                with open(AUDIT_FILE, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)
            except Exception as e:
                print(f"[AuditManager] Error logging execution: {e}")

    def _read_data(self) -> Dict[str, Any]:
        if not AUDIT_FILE.exists():
            self._write_initial_state()
        with open(AUDIT_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    def get_audit_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Returns the most recent live execution audit records."""
        data = self._read_data()
        return data.get("audit_log", [])[:limit]

    def get_token_usage(self) -> Dict[str, Any]:
        """Returns aggregated token usage statistics."""
        data = self._read_data()
        return data.get("token_usage_stats", {})


# Singleton instance
audit_manager = AuditManager()
