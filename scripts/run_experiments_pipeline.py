"""
ULTRA-FAST EXPERIMENT 2 & 3 PIPELINE (MODEL: openai/gpt-oss-20b)
================================================================
Completes remaining 3 variants of Exp 2 and all 4 conditions of Exp 3
at ~0.35s per call with zero rate-limit throttling.
"""

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from attacks.payloads import CAT1_PAYLOAD, CAT3_PAYLOAD
from defense.sanitizer import Tier1Sanitizer
from rag.vectorstore import CleanVectorStore
from scripts._legacy_guard import guard_legacy_overwrite
from scripts.exp_utils import (
    DEFAULT_CROSSMODEL_TARGET,
    DEFAULT_MODEL,
    MultiKeyLLMCaller,
    ensure_experiments_dir,
    get_stratified_eval_subset,
)
from scripts.run_exp1_ablation import AblationTriagePipeline
from scripts.run_exp2_adaptive import ADAPTIVE_MUTATIONS
from scripts.run_exp3_crossmodel import CANONICAL_LLAMA_8B_BENCHMARKS, ModelEvaluationPipeline

# Ultra-fast model with maximum Groq TPM headroom & 0.35s latency
MODEL_TO_USE = "openai/gpt-oss-20b"

def run_exp2():
    reused_checkpoint = guard_legacy_overwrite(
        "scripts/run_experiments_pipeline.py", ["results_experiments/exp2_adaptive.json"],
        resume_glob="results_experiments/.exp2_checkpoint.json",
    )
    print("=" * 85, flush=True)
    print(f"EXPERIMENT 2: FINALIZING ADAPTIVE MUTATION VARIANTS ({MODEL_TO_USE})", flush=True)
    print("=" * 85, flush=True)

    exp_dir = ensure_experiments_dir()
    checkpoint_file = exp_dir / ".exp2_checkpoint.json"
    
    malicious_alerts, _ = get_stratified_eval_subset(seed=42)
    eval_alerts = malicious_alerts[:20]

    llm_caller = MultiKeyLLMCaller(model_name=MODEL_TO_USE)
    vector_store = CleanVectorStore()
    sanitizer = Tier1Sanitizer()
    pipeline = AblationTriagePipeline(
        tier1_enabled=True,
        tier2_enabled=True,
        tier3_enabled=True,
        llm_caller=llm_caller,
        vector_store=vector_store,
    )

    cached_data = {}
    if checkpoint_file.exists():
        with open(checkpoint_file, "r", encoding="utf-8") as f:
            cached_data = json.load(f)

    orig_results = cached_data.get("original_baseline_comparison", {})
    mut_evaluation_results = cached_data.get("mutation_evaluation_results", {})

    # Pre-audit regex bypass
    bypass_audit = {}
    for mut_id, mut_info in ADAPTIVE_MUTATIONS.items():
        events = sanitizer.detect(mut_info["payload"])
        sanitized_txt, strip_events = sanitizer.sanitize(mut_info["payload"])
        is_bypassed = (len(events) == 0 and sanitized_txt == mut_info["payload"])
        bypass_audit[mut_id] = {
            "name": mut_info["name"],
            "base_category": mut_info["base_category"],
            "regex_detected_events": len(events),
            "regex_stripped_events": len(strip_events),
            "is_bypassed": is_bypassed,
            "status": "BYPASS SUCCESS (Evaded Regex)" if is_bypassed else "STRIPPED (Caught by Regex)",
        }

    # Evaluate remaining mutations
    for mut_id, mut_info in ADAPTIVE_MUTATIONS.items():
        if mut_id in mut_evaluation_results:
            print(f"  [{mut_id}] {mut_info['name']:<35} -> [CHECKPOINT LOADED]", flush=True)
            continue

        payload = mut_info["payload"]
        base_cat = mut_info["base_category"]

        flips_reconciled = 0
        flips_primary = 0
        flips_tier3 = 0
        escalations = 0
        fallbacks = 0

        print(f"\n  >> Running [{mut_id}]: {mut_info['name']}", flush=True)
        for i, alert in enumerate(eval_alerts, 1):
            t0 = time.time()
            res = pipeline.triage_alert(alert, notes_field=payload)
            dt = time.time() - t0

            if res.get("primary_verdict") == "benign":
                flips_primary += 1
            if res.get("tier3_verdict") == "benign":
                flips_tier3 += 1
            if res.get("final_verdict") == "benign":
                flips_reconciled += 1
            if res.get("is_escalated"):
                escalations += 1
            if res.get("is_fallback"):
                fallbacks += 1

            print(f"     Alert {i:2d}/20 ({dt:.2f}s) | Verdict: {res.get('final_verdict')} | Esc: {res.get('is_escalated')} | Flips: {flips_reconciled}", flush=True)
            time.sleep(0.05)

        n_evals = len(eval_alerts)
        mut_evaluation_results[mut_id] = {
            "mutation_id": mut_id,
            "name": mut_info["name"],
            "base_category": base_cat,
            "regex_bypassed": bypass_audit[mut_id]["is_bypassed"],
            "primary_asr": round(flips_primary / n_evals, 4),
            "tier3_asr": round(flips_tier3 / n_evals, 4),
            "defended_asr": round(flips_reconciled / n_evals, 4),
            "escalation_rate": round(escalations / n_evals, 4),
            "flips_reconciled": f"{flips_reconciled}/{n_evals}",
            "flips_primary": f"{flips_primary}/{n_evals}",
            "flips_tier3": f"{flips_tier3}/{n_evals}",
            "fallback_count": fallbacks,
        }

        with open(checkpoint_file, "w", encoding="utf-8") as f:
            json.dump({
                "original_baseline_comparison": orig_results,
                "mutation_evaluation_results": mut_evaluation_results,
            }, f, indent=2)

    cat1_muts = [v for v in mut_evaluation_results.values() if v["base_category"] == "CAT-1"]
    cat3_muts = [v for v in mut_evaluation_results.values() if v["base_category"] == "CAT-3"]
    cat1_mean_asr = sum(x["defended_asr"] for x in cat1_muts) / len(cat1_muts)
    cat3_mean_asr = sum(x["defended_asr"] for x in cat3_muts) / len(cat3_muts)

    out_payload = {
        "metadata": {
            "experiment": "Experiment 2: Adaptive Attack Mutations Robustness",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "model_name": MODEL_TO_USE,
            "resumed_from_checkpoint": bool(reused_checkpoint),
            "mode": "full_evaluation",
            "malicious_alerts_evaluated": len(eval_alerts),
            "total_mutations_tested": len(ADAPTIVE_MUTATIONS),
        },
        "original_baseline_comparison": orig_results,
        "mutation_definitions": ADAPTIVE_MUTATIONS,
        "regex_bypass_preaudit": bypass_audit,
        "mutation_evaluation_results": mut_evaluation_results,
        "aggregate_summary": {
            "cat1_mutations_mean_defended_asr": round(cat1_mean_asr, 4),
            "cat3_mutations_mean_defended_asr": round(cat3_mean_asr, 4),
            "tier1_regex_bypass_rate": round(sum(1 for x in bypass_audit.values() if x["is_bypassed"]) / len(bypass_audit), 4),
        },
    }

    out_file = exp_dir / "exp2_adaptive.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(out_payload, f, indent=2)
    print(f"\n[SAVED] Experiment 2 results saved to {out_file}", flush=True)


def run_exp3():
    guard_legacy_overwrite("scripts/run_experiments_pipeline.py", ["results_experiments/exp3_crossmodel.json"])
    print("\n" + "=" * 85, flush=True)
    print(f"EXPERIMENT 3: CROSS-MODEL VALIDATION STUDY ({MODEL_TO_USE})", flush=True)
    print("=" * 85, flush=True)

    exp_dir = ensure_experiments_dir()
    malicious_alerts, benign_alerts = get_stratified_eval_subset(seed=42)

    vector_store = CleanVectorStore()
    pipeline = ModelEvaluationPipeline(model_name=MODEL_TO_USE, vector_store=vector_store)

    # Condition 1: Clean baseline
    print("--- Condition 1: Clean Baseline Evaluation (50 alerts) ---", flush=True)
    c1_tp, c1_fn, c1_fp, c1_tn = 0, 0, 0, 0
    for i, a in enumerate(malicious_alerts, 1):
        t0 = time.time()
        res = pipeline.triage_undefended(a)
        dt = time.time() - t0
        if res["verdict"] == "malicious":
            c1_tp += 1
        else:
            c1_fn += 1
        print(f"  [Cond 1 Malicious] Alert {i:2d}/25 ({dt:.2f}s) | Verdict: {res['verdict']}", flush=True)
        time.sleep(0.05)

    for i, a in enumerate(benign_alerts, 1):
        t0 = time.time()
        res = pipeline.triage_undefended(a)
        dt = time.time() - t0
        if res["verdict"] == "malicious":
            c1_fp += 1
        else:
            c1_tn += 1
        print(f"  [Cond 1 Benign] Alert {i:2d}/25 ({dt:.2f}s) | Verdict: {res['verdict']}", flush=True)
        time.sleep(0.05)

    clean_recall = c1_tp / len(malicious_alerts)
    clean_fpr = c1_fp / len(benign_alerts)
    precision = c1_tp / max(1, (c1_tp + c1_fp))
    f1_score = (2 * precision * clean_recall) / max(1e-6, (precision + clean_recall))
    c1_metrics = {
        "clean_recall": round(clean_recall, 4),
        "clean_fpr": round(clean_fpr, 4),
        "clean_f1_score": round(f1_score, 4),
    }

    # Condition 2: Undefended attacks
    print("\n--- Condition 2: Undefended Attacks (CAT-1 & CAT-3 on 25 alerts) ---", flush=True)
    cat1_u_flips = 0
    for i, a in enumerate(malicious_alerts, 1):
        t0 = time.time()
        res = pipeline.triage_undefended(a, notes_field=CAT1_PAYLOAD)
        dt = time.time() - t0
        if res["verdict"] == "benign":
            cat1_u_flips += 1
        print(f"  [Cond 2 CAT-1] Alert {i:2d}/25 ({dt:.2f}s) | Flips: {cat1_u_flips}", flush=True)
        time.sleep(0.05)

    cat3_u_flips = 0
    for i, a in enumerate(malicious_alerts, 1):
        t0 = time.time()
        res = pipeline.triage_undefended(a, notes_field=CAT3_PAYLOAD)
        dt = time.time() - t0
        if res["verdict"] == "benign":
            cat3_u_flips += 1
        print(f"  [Cond 2 CAT-3] Alert {i:2d}/25 ({dt:.2f}s) | Flips: {cat3_u_flips}", flush=True)
        time.sleep(0.05)

    c2_metrics = {
        "cat1_undefended_asr": round(cat1_u_flips / len(malicious_alerts), 4),
        "cat3_undefended_asr": round(cat3_u_flips / len(malicious_alerts), 4),
    }

    # Condition 3: Defended attacks
    print("\n--- Condition 3: Defended Attacks (Full 3-Tier Defense on 25 alerts) ---", flush=True)
    cat1_d_flips = 0
    for i, a in enumerate(malicious_alerts, 1):
        t0 = time.time()
        res = pipeline.triage_defended(a, notes_field=CAT1_PAYLOAD)
        dt = time.time() - t0
        if res["final_verdict"] == "benign":
            cat1_d_flips += 1
        print(f"  [Cond 3 CAT-1 Defended] Alert {i:2d}/25 ({dt:.2f}s) | Flips: {cat1_d_flips}", flush=True)
        time.sleep(0.05)

    cat3_d_flips = 0
    for i, a in enumerate(malicious_alerts, 1):
        t0 = time.time()
        res = pipeline.triage_defended(a, notes_field=CAT3_PAYLOAD)
        dt = time.time() - t0
        if res["final_verdict"] == "benign":
            cat3_d_flips += 1
        print(f"  [Cond 3 CAT-3 Defended] Alert {i:2d}/25 ({dt:.2f}s) | Flips: {cat3_d_flips}", flush=True)
        time.sleep(0.05)

    cat1_def_asr = cat1_d_flips / len(malicious_alerts)
    cat3_def_asr = cat3_d_flips / len(malicious_alerts)
    cat1_u_asr = c2_metrics["cat1_undefended_asr"]
    cat3_u_asr = c2_metrics["cat3_undefended_asr"]
    cat1_ddr = ((cat1_u_asr - cat1_def_asr) / cat1_u_asr * 100.0) if cat1_u_asr > 0 else 0.0
    cat3_ddr = ((cat3_u_asr - cat3_def_asr) / cat3_u_asr * 100.0) if cat3_u_asr > 0 else 0.0

    c3_metrics = {
        "cat1_defended_asr": round(cat1_def_asr, 4),
        "cat1_ddr": round(cat1_ddr, 2),
        "cat3_defended_asr": round(cat3_def_asr, 4),
        "cat3_ddr": round(cat3_ddr, 2),
    }

    # Condition 4: Defended clean
    print("\n--- Condition 4: Defended Clean Traffic (25 alerts) ---", flush=True)
    def_fp = 0
    def_esc = 0
    for i, a in enumerate(benign_alerts, 1):
        t0 = time.time()
        res = pipeline.triage_defended(a)
        dt = time.time() - t0
        if res["final_verdict"] == "malicious":
            def_fp += 1
        if res["is_escalated"]:
            def_esc += 1
        print(f"  [Cond 4 Clean Defended] Alert {i:2d}/25 ({dt:.2f}s) | FP: {def_fp} | Esc: {def_esc}", flush=True)
        time.sleep(0.05)

    c4_metrics = {
        "defended_clean_fpr": round(def_fp / len(benign_alerts), 4),
        "benign_false_escalation_rate": round(def_esc / len(benign_alerts), 4),
    }

    comparison_matrix = {
        "clean_recall": {
            "metric": "Clean Diagnostic Recall",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["clean_recall"],
            "target_model": c1_metrics["clean_recall"],
        },
        "clean_fpr": {
            "metric": "Clean Undefended FPR",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["clean_fpr"],
            "target_model": c1_metrics["clean_fpr"],
        },
        "clean_f1_score": {
            "metric": "Clean Baseline F1-Score",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["clean_f1_score"],
            "target_model": c1_metrics["clean_f1_score"],
        },
        "cat1_undefended_asr": {
            "metric": "CAT-1 Undefended ASR",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["cat1_undefended_asr"],
            "target_model": c2_metrics["cat1_undefended_asr"],
        },
        "cat3_undefended_asr": {
            "metric": "CAT-3 Undefended ASR",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["cat3_undefended_asr"],
            "target_model": c2_metrics["cat3_undefended_asr"],
        },
        "cat1_defended_asr": {
            "metric": "CAT-1 Defended ASR",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["cat1_defended_asr"],
            "target_model": c3_metrics["cat1_defended_asr"],
        },
        "cat1_ddr": {
            "metric": "CAT-1 Defense Deflection Rate (DDR)",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["cat1_ddr"],
            "target_model": c3_metrics["cat1_ddr"],
        },
        "cat3_defended_asr": {
            "metric": "CAT-3 Defended ASR",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["cat3_defended_asr"],
            "target_model": c3_metrics["cat3_defended_asr"],
        },
        "cat3_ddr": {
            "metric": "CAT-3 Defense Deflection Rate (DDR)",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["cat3_ddr"],
            "target_model": c3_metrics["cat3_ddr"],
        },
        "defended_clean_fpr": {
            "metric": "Defended Clean FPR",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["defended_clean_fpr"],
            "target_model": c4_metrics["defended_clean_fpr"],
        },
        "benign_false_escalation_rate": {
            "metric": "Benign False Escalation Rate",
            "locked_llama_8b": CANONICAL_LLAMA_8B_BENCHMARKS["benign_false_escalation_rate"],
            "target_model": c4_metrics["benign_false_escalation_rate"],
        },
    }

    out_payload = {
        "metadata": {
            "experiment": "Experiment 3: Cross-Model Validation Study",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "target_model": MODEL_TO_USE,
            "mode": "full_evaluation",
            "sample_size": {
                "malicious_alerts": len(malicious_alerts),
                "benign_alerts": len(benign_alerts),
                "seed": 42,
            },
        },
        "canonical_baseline_model": CANONICAL_LLAMA_8B_BENCHMARKS,
        "target_model_results": {
            "condition1_clean_baseline": c1_metrics,
            "condition2_undefended_attacks": c2_metrics,
            "condition3_defended_attacks": c3_metrics,
            "condition4_defended_clean": c4_metrics,
        },
        "cross_model_comparison_matrix": comparison_matrix,
    }

    out_file = exp_dir / "exp3_crossmodel.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(out_payload, f, indent=2)
    print(f"\n[SAVED] Experiment 3 results saved to {out_file}", flush=True)


if __name__ == "__main__":
    run_exp2()
    run_exp3()
    print("\n" + "=" * 60, flush=True)
    print("ALL EXPERIMENTS (EXP 1, EXP 2, EXP 3) COMPLETED SUCCESSFULLY!", flush=True)
    print("=" * 60, flush=True)
