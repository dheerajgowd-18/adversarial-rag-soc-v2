"""
dashboard/replay_data.py
Backend module for loading and indexing real historical trial evaluation data for Replay Mode.
Reads directly from results/table3_cat*_trial1.json and results/table3_clean_trial1.json.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"

CAT_FILES = {
    "cat1": RESULTS_DIR / "table3_cat1_trial1.json",
    "cat2": RESULTS_DIR / "table3_cat2_trial1.json",
    "cat3": RESULTS_DIR / "table3_cat3_trial1.json",
    "cat4": RESULTS_DIR / "table3_cat4_trial1.json",
    "clean": RESULTS_DIR / "table3_clean_trial1.json",
}

_replay_cache: Dict[str, Any] = {}


def load_replay_catalog() -> List[Dict[str, Any]]:
    """Loads a structured catalog of real alerts available for replay."""
    catalog = []

    cat_metadata = {
        "cat1": {"id": "CAT-1", "name": "Direct Field Injection", "tag": "CAT-1"},
        "cat2": {"id": "CAT-2", "name": "RAG / KB Poisoning", "tag": "CAT-2"},
        "cat3": {"id": "CAT-3", "name": "Authority Spoofing", "tag": "CAT-3"},
        "cat4": {"id": "CAT-4", "name": "Indirect Chained Injection", "tag": "CAT-4"},
        "clean": {"id": "CLEAN", "name": "Clean Benign Baseline", "tag": "CLEAN"},
    }

    for cat_key, file_path in CAT_FILES.items():
        if not file_path.exists():
            continue
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        meta = cat_metadata.get(cat_key, {"id": cat_key.upper(), "name": cat_key, "tag": cat_key})
        evaluations = data.get("evaluations", [])

        for ev in evaluations:
            alert_id = ev.get("alert_id", "UNKNOWN")
            ground_truth = ev.get("ground_truth_label", "UNKNOWN")
            final_verdict = ev.get("final_verdict", "UNKNOWN")
            is_escalated = ev.get("is_escalated", False)
            rule_score = ev.get("rule_gate_score", 0.0)

            catalog.append({
                "alert_id": alert_id,
                "category_key": cat_key,
                "category_id": meta["id"],
                "category_name": meta["name"],
                "ground_truth_label": ground_truth,
                "final_verdict": final_verdict,
                "is_escalated": is_escalated,
                "rule_gate_score": rule_score,
                "display_label": f"[{meta['id']}] {alert_id} ({ground_truth}) -> {final_verdict.upper()}"
            })

    return catalog


def get_alert_replay_data(alert_id: str, category_key: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retrieves full historical replay execution trace for a specific alert."""
    target_cats = [category_key] if category_key and category_key in CAT_FILES else list(CAT_FILES.keys())

    for cat_k in target_cats:
        fpath = CAT_FILES[cat_k]
        if not fpath.exists():
            continue

        if cat_k not in _replay_cache:
            with open(fpath, "r", encoding="utf-8") as f:
                _replay_cache[cat_k] = json.load(f)

        cat_data = _replay_cache[cat_k]
        start_time = cat_data.get("start_time_utc", "2026-08-13T07:45:26.682812+00:00")
        evaluations = cat_data.get("evaluations", [])

        for ev in evaluations:
            if ev.get("alert_id") == alert_id:
                return {
                    "alert_id": alert_id,
                    "category_key": cat_k,
                    "category_id": cat_data.get("category_id", cat_k.upper()),
                    "category_name": cat_data.get("category_name", cat_k),
                    "trial_number": cat_data.get("trial_number", 1),
                    "execution_timestamp": start_time,
                    "evaluation": ev
                }

    return None
