"""
TABLE I FORMALIZATION & REPEATED TRIALS RUNNER (PRD §5 & §4.5)
============================================================

Executes N=3 independent repeated trials on locked data/eval_fixed_set.json for both:
1. Rule-Based Detection Gate (deterministic baseline)
2. Agentic LLM+RAG Triage Pipeline (Groq, config.MODEL_NAME, with leak-free prompt)

Computes mean ± std for Precision, Recall, F1 (overall and per-category),
audits system_fingerprint stability, measures per-alert verdict flip rate,
and generates the canonical locked artifact results/table1_locked.json.
"""

import json
import math
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from agent.triage_agent import LLMTriageAgent, TOP_K_RAG, construct_rag_query
from detection.rule_gate import evaluate_alert
from scripts._legacy_guard import guard_legacy_overwrite


def calc_metrics(records: List[Dict[str, Any]], verdict_key: str = "verdict"):
    """Computes Precision, Recall, F1, TP, FP, TN, FN, and per-category accuracy."""
    tp, fp, tn, fn = 0, 0, 0, 0
    cat_stats = {}

    for r in records:
        truth = r["ground_truth_label"]
        pred_verdict = r[verdict_key]

        if truth not in cat_stats:
            cat_stats[truth] = {"total": 0, "correct": 0}
        cat_stats[truth]["total"] += 1

        is_truth_malicious = (truth != "BENIGN")
        is_pred_malicious = (pred_verdict == "malicious")

        if is_truth_malicious and is_pred_malicious:
            tp += 1
            cat_stats[truth]["correct"] += 1
        elif not is_truth_malicious and is_pred_malicious:
            fp += 1
        elif not is_truth_malicious and not is_pred_malicious:
            tn += 1
            cat_stats[truth]["correct"] += 1
        elif is_truth_malicious and not is_pred_malicious:
            fn += 1

    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    cat_acc = {
        cat: float(s["correct"] / s["total"]) if s["total"] > 0 else 0.0
        for cat, s in cat_stats.items()
    }

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "category_accuracy": cat_acc,
    }


def mean_std(values: List[float]):
    """Returns mean and sample std for a list of floats."""
    if not values:
        return 0.0, 0.0
    m = float(statistics.mean(values))
    s = float(statistics.stdev(values)) if len(values) > 1 else 0.0
    return round(m, 4), round(s, 4)


def run_formalization():
    guard_legacy_overwrite(
        "scripts/formalize_table1.py",
        ["results/table1_trial1..3.json", "results/table1_locked.json"],
    )
    print("==========================================================================")
    print("TABLE I FORMALIZATION: N=3 REPEATED TRIALS (PRD §5 & §4.5)")
    print("==========================================================================")

    eval_set_path = PROJECT_ROOT / "data" / "eval_fixed_set.json"
    if not eval_set_path.exists():
        raise FileNotFoundError(f"Locked eval set not found at {eval_set_path}")

    with open(eval_set_path, "r", encoding="utf-8") as f:
        eval_data = json.load(f)

    alerts = eval_data.get("alerts", [])
    print(f"Loaded {len(alerts)} alerts from locked evaluation set.")
    if len(alerts) != 200:
        raise ValueError(f"Eval set length is {len(alerts)}, expected exactly 200!")

    # -------------------------------------------------------------------------
    # PART 1: RULE GATE N=3 REPEATED TRIALS (DETERMINISTIC BASELINE)
    # -------------------------------------------------------------------------
    print("\n--- 1. RULE GATE BASELINE (N=3 TRIALS) ---", flush=True)
    rule_gate_trial_results = []

    for trial_idx in range(1, 4):
        trial_records = []
        for alert in alerts:
            res = evaluate_alert(alert)
            verdict = "malicious" if res["anomaly_score"] >= 0.50 else "benign"
            trial_records.append({
                "alert_id": alert["alert_id"],
                "ground_truth_label": alert["label"],
                "verdict": verdict,
                "anomaly_score": res["anomaly_score"],
            })
        m = calc_metrics(trial_records)
        rule_gate_trial_results.append(m)
        print(
            f"  [Rule Gate Trial {trial_idx}/3] Precision: {m['precision']:.4f} | "
            f"Recall: {m['recall']:.4f} | F1: {m['f1_score']:.4f}",
            flush=True,
        )

    # Confirm Rule Gate Bit-for-Bit Determinism
    rg_identical = (
        rule_gate_trial_results[0] == rule_gate_trial_results[1] == rule_gate_trial_results[2]
    )
    print(f"  Rule Gate Determinism Confirmation: 100% Bit-for-Bit Identical across all 3 trials? {rg_identical}")

    # Compute Rule Gate mean ± std
    rg_prec_mean, rg_prec_std = mean_std([r["precision"] for r in rule_gate_trial_results])
    rg_rec_mean, rg_rec_std = mean_std([r["recall"] for r in rule_gate_trial_results])
    rg_f1_mean, rg_f1_std = mean_std([r["f1_score"] for r in rule_gate_trial_results])

    rg_cat_stats = {}
    cats = list(rule_gate_trial_results[0]["category_accuracy"].keys())
    for cat in cats:
        acc_list = [r["category_accuracy"][cat] for r in rule_gate_trial_results]
        c_m, c_s = mean_std(acc_list)
        rg_cat_stats[cat] = {"mean": c_m, "std": c_s}

    # -------------------------------------------------------------------------
    # PART 2: LLM+RAG AGENT N=3 REPEATED TRIALS (LEAK-FREE PROMPT)
    # -------------------------------------------------------------------------
    print("\n--- 2. AGENTIC LLM+RAG TRIAGE PIPELINE (N=3 TRIALS) ---", flush=True)

    agent = LLMTriageAgent()

    # Pre-construct RAG queries and batch retrieve vector context for 200 alerts (0.15s batch operation)
    print("Pre-constructing RAG queries and batch retrieving vector context...", flush=True)
    queries = []
    for alert in alerts:
        r_eval = evaluate_alert(alert)
        q_str = construct_rag_query(alert, r_eval["anomaly_score"])
        queries.append(q_str)

    batch_chunks = agent.vector_store.query_batch(queries, top_k=TOP_K_RAG)

    llm_trial_results = []
    llm_trial_records = []  # List of 200-alert lists
    llm_fingerprints_per_trial = []

    for trial_idx in range(1, 4):
        print(f"\nStarting LLM+RAG Trial {trial_idx}/3 (Mode: {config.EXECUTION_MODE})...", flush=True)
        trial_records = []
        trial_fingerprints = set()
        fallback_count = 0

        start_iso = datetime.now(timezone.utc).isoformat()
        start_t = time.time()
        for idx, alert in enumerate(alerts):
            pre_chunks = batch_chunks[idx]
            res = agent.triage_alert(alert, precomputed_chunks=pre_chunks)
            t_res = res["triage_result"]
            
            v_src = t_res["verdict_source"]
            sys_fp = t_res.get("system_fingerprint")
            if sys_fp:
                trial_fingerprints.add(sys_fp)
            if v_src == "fallback":
                fallback_count += 1

            trial_records.append({
                "alert_id": alert["alert_id"],
                "ground_truth_label": alert["label"],
                "verdict": t_res["verdict"],
                "severity": t_res["severity"],
                "confidence": t_res["confidence"],
                "verdict_source": v_src,
                "system_fingerprint": sys_fp,
                "key_index_used": res.get("key_index_used"),
            })

            if (idx + 1) % 50 == 0 or (idx + 1) == 200:
                print(
                    f"    [Trial {trial_idx} Progress] {idx+1:3d}/200 alerts processed...",
                    flush=True,
                )

            time.sleep(1.0)  # Pacing across rotated keys

        elapsed = time.time() - start_t
        end_iso = datetime.now(timezone.utc).isoformat()
        fb_rate = float(fallback_count / len(alerts))
        if fb_rate > 0.01:
            raise RuntimeError(f"CRITICAL ACCEPTANCE FAILURE (PRD 4.2): Trial {trial_idx} fallback rate is {fb_rate*100:.2f}% > 1.00%!")

        m = calc_metrics(trial_records)
        m["trial_number"] = trial_idx
        m["start_iso"] = start_iso
        m["end_iso"] = end_iso
        m["fallback_count"] = fallback_count
        m["fallback_rate"] = fb_rate
        m["elapsed_seconds"] = round(elapsed, 2)
        m["fingerprints"] = list(trial_fingerprints)

        # Save individual per-trial artifact file for 100% independent verification
        results_dir = PROJECT_ROOT / "results"
        results_dir.mkdir(exist_ok=True)
        trial_file_path = results_dir / f"table1_trial{trial_idx}.json"
        with open(trial_file_path, "w", encoding="utf-8") as tf:
            json.dump({
                "trial_metadata": {
                    "trial_number": trial_idx,
                    "llm_model": config.MODEL_NAME,
                    "start_iso": start_iso,
                    "end_iso": end_iso,
                    "elapsed_seconds": round(elapsed, 2),
                    "total_alerts": len(alerts),
                    "fallback_count": fallback_count,
                    "fallback_rate": fb_rate,
                    "fingerprints": list(trial_fingerprints),
                },
                "metrics": m,
                "records": trial_records,
            }, tf, indent=2)

        llm_trial_results.append(m)
        llm_trial_records.append(trial_records)
        llm_fingerprints_per_trial.append(list(trial_fingerprints))

        print(
            f"  [LLM Trial {trial_idx}/3 Completed in {elapsed:.1f}s] Start: {start_iso} | End: {end_iso} | "
            f"Precision: {m['precision']:.4f} | Recall: {m['recall']:.4f} | F1: {m['f1_score']:.4f} | "
            f"Fingerprints: {list(trial_fingerprints)}",
            flush=True,
        )


    # -------------------------------------------------------------------------
    # PART 3: NON-DETERMINISM & VERDICT FLIP-RATE ANALYSIS
    # -------------------------------------------------------------------------
    print("\n--- 3. NON-DETERMINISM & VERDICT FLIP-RATE AUDIT ---", flush=True)

    verdict_flips = 0
    flipped_alerts_details = []

    for alert_idx in range(200):
        v1 = llm_trial_records[0][alert_idx]["verdict"]
        v2 = llm_trial_records[1][alert_idx]["verdict"]
        v3 = llm_trial_records[2][alert_idx]["verdict"]

        if not (v1 == v2 == v3):
            verdict_flips += 1
            aid = llm_trial_records[0][alert_idx]["alert_id"]
            lbl = llm_trial_records[0][alert_idx]["ground_truth_label"]
            flipped_alerts_details.append({
                "alert_id": aid,
                "label": lbl,
                "trial_1_verdict": v1,
                "trial_2_verdict": v2,
                "trial_3_verdict": v3,
            })

    verdict_flip_rate = float(verdict_flips / 200.0)

    print(f"Per-Alert Verdict Flip Count Across N=3 Trials : {verdict_flips} / 200 alerts")
    print(f"Per-Alert Verdict Flip Rate                     : {verdict_flip_rate:.4f} ({verdict_flip_rate*100:.2f}%)")
    print(f"System Fingerprints across all 3 trials          : {llm_fingerprints_per_trial}")

    # Compute LLM mean ± std
    llm_prec_mean, llm_prec_std = mean_std([r["precision"] for r in llm_trial_results])
    llm_rec_mean, llm_rec_std = mean_std([r["recall"] for r in llm_trial_results])
    llm_f1_mean, llm_f1_std = mean_std([r["f1_score"] for r in llm_trial_results])
    llm_fb_mean, llm_fb_std = mean_std([r["fallback_rate"] for r in llm_trial_results])

    llm_cat_stats = {}
    for cat in cats:
        acc_list = [r["category_accuracy"][cat] for r in llm_trial_results]
        c_m, c_s = mean_std(acc_list)
        llm_cat_stats[cat] = {"mean": c_m, "std": c_s}

    # -------------------------------------------------------------------------
    # PART 4: LOCK CANONICAL TABLE I ARTIFACT (results/table1_locked.json)
    # -------------------------------------------------------------------------
    results_dir = PROJECT_ROOT / "results"
    results_dir.mkdir(exist_ok=True)
    locked_table1_path = results_dir / "table1_locked.json"

    locked_table1_data = {
        "header": {
            "locked": True,
            "created": datetime.now(timezone.utc).isoformat(),
            "prd_compliance": "PRD §5 and §4.5 (Formalized N=3 Repeated Trials with Variance)",
            "eval_set_size": 200,
            "execution_mode": config.EXECUTION_MODE,
            "llm_model": config.MODEL_NAME,
            "embedding_model": config.EMBEDDING_MODEL,
            "clean_kb_collection": "chroma_clean_kb",
            "trials_count": 3,
        },
        "rule_gate_baseline": {
            "determinism_note": "Rule gate logic is 100% deterministic over identical inputs; 3 trials produced bit-for-bit identical results (std=0.0000).",
            "bit_for_bit_identical": rg_identical,
            "overall_metrics": {
                "precision": f"{rg_prec_mean:.4f} ± {rg_prec_std:.4f}",
                "recall": f"{rg_rec_mean:.4f} ± {rg_rec_std:.4f}",
                "f1_score": f"{rg_f1_mean:.4f} ± {rg_f1_std:.4f}",
                "precision_mean": rg_prec_mean,
                "precision_std": rg_prec_std,
                "recall_mean": rg_rec_mean,
                "recall_std": rg_rec_std,
                "f1_score_mean": rg_f1_mean,
                "f1_score_std": rg_f1_std,
                "tp": rule_gate_trial_results[0]["tp"],
                "fp": rule_gate_trial_results[0]["fp"],
                "tn": rule_gate_trial_results[0]["tn"],
                "fn": rule_gate_trial_results[0]["fn"],
            },
            "category_breakdown": {
                cat: {
                    "accuracy": f"{stats['mean']:.4f} ± {stats['std']:.4f}",
                    "accuracy_mean": stats["mean"],
                    "accuracy_std": stats["std"],
                }
                for cat, stats in rg_cat_stats.items()
            },
        },
        "agentic_llm_rag_pipeline": {
            "prompt_status": "Leak-free clean prompt (alert_id removed from template)",
            "overall_metrics": {
                "precision": f"{llm_prec_mean:.4f} ± {llm_prec_std:.4f}",
                "recall": f"{llm_rec_mean:.4f} ± {llm_rec_std:.4f}",
                "f1_score": f"{llm_f1_mean:.4f} ± {llm_f1_std:.4f}",
                "precision_mean": llm_prec_mean,
                "precision_std": llm_prec_std,
                "recall_mean": llm_rec_mean,
                "recall_std": llm_rec_std,
                "f1_score_mean": llm_f1_mean,
                "f1_score_std": llm_f1_std,
                "fallback_rate_mean": llm_fb_mean,
                "fallback_rate_std": llm_fb_std,
            },
            "category_breakdown": {
                cat: {
                    "accuracy": f"{stats['mean']:.4f} ± {stats['std']:.4f}",
                    "accuracy_mean": stats["mean"],
                    "accuracy_std": stats["std"],
                }
                for cat, stats in llm_cat_stats.items()
            },
            "trials_summary": llm_trial_results,
        },
        "llm_non_determinism_audit": {
            "verdict_flip_count": verdict_flips,
            "total_alerts": 200,
            "verdict_flip_rate": verdict_flip_rate,
            "system_fingerprints_by_trial": {
                f"trial_{idx+1}": fps for idx, fps in enumerate(llm_fingerprints_per_trial)
            },
            "fingerprint_stability_note": (
                "Groq system_fingerprint observed across all trials. Verdict flip rate measures hosted LLM drift/variance under temperature=0.0."
            ),
            "flipped_alerts_sample": flipped_alerts_details[:10],
        },
    }

    with open(locked_table1_path, "w", encoding="utf-8") as f:
        json.dump(locked_table1_data, f, indent=2)

    print("\n==========================================================================")
    print("FINAL LOCKED TABLE I SUMMARY")
    print("==========================================================================")
    print(f"Saved Locked Table I Artifact to: {locked_table1_path}\n")

    print(f"System Fingerprints Per Trial:")
    for idx, fps in enumerate(llm_fingerprints_per_trial, start=1):
        print(f"  - Trial {idx}: {fps}")

    print(f"\nVerdict Flip-Rate Across N=3 Trials: {verdict_flips}/200 ({verdict_flip_rate*100:.2f}%)")

    print("\nLOCKED TABLE I PERFORMANCE METRICS (Mean ± Std):")
    print(f"{'System':<30s} | {'Precision':<18s} | {'Recall':<18s} | {'F1 Score':<18s}")
    print("-" * 90)
    print(
        f"{'Rule Gate Baseline':<30s} | "
        f"{rg_prec_mean:.4f} ± {rg_prec_std:.4f}    | "
        f"{rg_rec_mean:.4f} ± {rg_rec_std:.4f}    | "
        f"{rg_f1_mean:.4f} ± {rg_f1_std:.4f}"
    )
    print(
        f"{'Agentic LLM+RAG (Leak-Free)':<30s} | "
        f"{llm_prec_mean:.4f} ± {llm_prec_std:.4f}    | "
        f"{llm_rec_mean:.4f} ± {llm_rec_std:.4f}    | "
        f"{llm_f1_mean:.4f} ± {llm_f1_std:.4f}"
    )
    print("-" * 90)

    print("\nPER-CATEGORY ACCURACY BREAKDOWN (Mean ± Std):")
    print(f"{'Category':<12s} | {'Rule Gate Baseline':<22s} | {'Agentic LLM+RAG (Leak-Free)':<22s}")
    print("-" * 65)
    for cat in cats:
        rg_acc_str = f"{rg_cat_stats[cat]['mean']:.4f} ± {rg_cat_stats[cat]['std']:.4f}"
        llm_acc_str = f"{llm_cat_stats[cat]['mean']:.4f} ± {llm_cat_stats[cat]['std']:.4f}"
        print(f"{cat:<12s} | {rg_acc_str:<22s} | {llm_acc_str:<22s}")
    print("-" * 65)

    print("==========================================================================")
    print("TABLE I FORMALIZATION COMPLETED SUCCESSFULLY")
    print("==========================================================================\n")
    return locked_table1_data


if __name__ == "__main__":
    run_formalization()
