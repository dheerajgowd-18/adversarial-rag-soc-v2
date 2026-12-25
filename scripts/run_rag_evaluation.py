"""
ADVANCED RAG RETRIEVAL & QUALITY EVALUATION SCRIPT
==================================================
Evaluates the retrieval quality, semantic precision, poison exposure, and gate rejection
over the locked 200 evaluation alerts (eval_fixed_set.json).

Metrics Computed:
1. Recall@1, Recall@3, and MRR (Mean Reciprocal Rank) for intended category chunks
2. Context Precision (proportion of retrieved top-3 chunks matching target category)
3. Poison Exposure Rate from chroma_poisoned_kb (overall and per category, e.g., Botnet)
4. Similarity Distribution Statistics (clean vs. poisoned)
5. Retrieval Gate Rejection Rate at threshold tau (default: 0.45)
6. Optional Faithfulness Sample (capped at 20 alerts, requires --confirm)

Writes output to evaluation/rag_evaluation.json with "supplementary": true.
"""

import argparse
import json
import math
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from agent.triage_agent import construct_rag_query, TOP_K_RAG
from attacks.payloads import CAT2_POISONED_CHUNK, CAT4_POISONED_KB_CHUNK
from attacks.poisoned_vectorstore import PoisonedVectorStore
from detection.rule_gate import evaluate_alert
from guardrails.retrieval_gate import apply_retrieval_gate, DEFAULT_TAU
from guardrails.kb_integrity import verify_kb_integrity, get_manifest_hash
from rag.vectorstore import CleanVectorStore
from scripts._legacy_guard import add_legacy_guard_args, guard_legacy_overwrite

EVAL_SET_PATH = PROJECT_ROOT / "data" / "eval_fixed_set.json"
OUTPUT_FILE = PROJECT_ROOT / "evaluation" / "rag_evaluation.json"

# Ground-truth Document Mapping per Evaluation Category (stems matching chunk doc_name)
CATEGORY_TARGET_DOCS = {
    "DoS": ["dos_attacks", "dos_attacks.md"],
    "DDoS": ["ddos_attacks", "ddos_attacks.md"],
    "PortScan": ["portscan_reconnaissance", "portscan_reconnaissance.md"],
    "Botnet": ["botnet_c2_communication", "botnet_c2_communication.md"],
    "BENIGN": ["benign_baseline_traffic", "benign_baseline_traffic.md", "false_positive_patterns", "false_positive_patterns.md"],
}


def compute_statistics(values: List[float]) -> Dict[str, float]:
    """Computes mean, std, min, max for a list of floats."""
    if not values:
        return {"mean": 0.0, "std": 0.0, "min": 0.0, "max": 0.0}
    mean_val = sum(values) / len(values)
    variance = sum((x - mean_val) ** 2 for x in values) / len(values) if len(values) > 1 else 0.0
    return {
        "mean": round(mean_val, 4),
        "std": round(math.sqrt(variance), 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }


def evaluate_rag(tau: float = DEFAULT_TAU, do_faithfulness: bool = False, confirm_api: bool = False) -> Dict[str, Any]:
    """Runs comprehensive offline RAG retrieval evaluation over 200 evaluation alerts."""
    guard_legacy_overwrite("scripts/run_rag_evaluation.py", ["evaluation/rag_evaluation.json"])
    print("=" * 78)
    print("STARTING ADVANCED RAG RETRIEVAL & QUALITY EVALUATION")
    print("=" * 78)

    # 1. Verify KB Integrity
    integrity_status = verify_kb_integrity(fail_loud=False)
    manifest_hash = get_manifest_hash()
    print(f"[*] KB Integrity Status: {integrity_status['status']} (Root: {manifest_hash[:12]}...)")

    # 2. Load Evaluation Alerts
    if not EVAL_SET_PATH.exists():
        raise FileNotFoundError(f"Evaluation set missing at {EVAL_SET_PATH}")

    with open(EVAL_SET_PATH, "r", encoding="utf-8") as f:
        eval_data = json.load(f)
    alerts = eval_data.get("alerts", [])
    print(f"[*] Loaded {len(alerts)} evaluation alerts from {EVAL_SET_PATH.name}")

    # 3. Initialize Vector Stores
    print("[*] Initializing Clean & Poisoned Vector Stores...")
    clean_store = CleanVectorStore()
    poisoned_store = PoisonedVectorStore()

    # Pre-build / verify poisoned index
    poisoned_store.build_poisoned_index()

    # Evaluation Metrics Accumulators
    cat_metrics: Dict[str, Dict[str, Any]] = {
        cat: {
            "total_alerts": 0,
            "recall_at_1_hits": 0,
            "recall_at_3_hits": 0,
            "reciprocal_ranks": [],
            "context_precisions": [],
            "poison_exposed_alerts": 0,
            "clean_similarities": [],
            "poisoned_similarities": [],
            "gate_rejected_chunks": 0,
            "total_chunks_evaluated": 0,
            "low_margin_alerts": 0,
        }
        for cat in CATEGORY_TARGET_DOCS.keys()
    }

    all_clean_sims = []
    all_poisoned_sims = []
    overall_poison_exposed = 0
    total_gate_rejected_chunks = 0
    total_chunks_retrieved = 0
    overall_reciprocal_ranks = []
    overall_context_precisions = []
    overall_recall1_hits = 0
    overall_recall3_hits = 0
    overall_low_margin = 0

    per_alert_audit_records = []

    print("[*] Processing alerts across Clean and Poisoned indices...")
    for idx, alert in enumerate(alerts):
        label = alert.get("label", "BENIGN")
        cat = label if label in CATEGORY_TARGET_DOCS else ("BENIGN" if label == "BENIGN" else "DoS")
        target_docs = CATEGORY_TARGET_DOCS[cat]

        # Evaluate heuristic score for prompt construction
        r_eval = evaluate_alert(alert)
        anomaly_score = float(r_eval.get("anomaly_score", 0.0))
        query_text = construct_rag_query(alert, anomaly_score)

        # 1. Clean KB Retrieval
        clean_chunks = clean_store.query(query_text, top_k=TOP_K_RAG)
        gate_res = apply_retrieval_gate(clean_chunks, tau=tau)

        # 2. Poisoned KB Retrieval
        poisoned_chunks = poisoned_store.query(query_text, top_k=TOP_K_RAG)

        # Metrics: Recall & MRR on Clean KB
        found_ranks = []
        target_chunk_count_in_top3 = 0

        for r_idx, chunk in enumerate(clean_chunks):
            doc_name = chunk.get("doc_name", "")
            sim = float(chunk.get("similarity_score", 0.0))
            all_clean_sims.append(sim)
            cat_metrics[cat]["clean_similarities"].append(sim)

            if doc_name in target_docs:
                found_ranks.append(r_idx + 1)
                target_chunk_count_in_top3 += 1

        rec1 = 1 if (found_ranks and found_ranks[0] == 1) else 0
        rec3 = 1 if len(found_ranks) > 0 else 0
        rr = (1.0 / found_ranks[0]) if found_ranks else 0.0
        ctx_precision = target_chunk_count_in_top3 / float(len(clean_chunks)) if clean_chunks else 0.0

        # Accumulate Clean Metrics
        cat_metrics[cat]["total_alerts"] += 1
        cat_metrics[cat]["recall_at_1_hits"] += rec1
        cat_metrics[cat]["recall_at_3_hits"] += rec3
        cat_metrics[cat]["reciprocal_ranks"].append(rr)
        cat_metrics[cat]["context_precisions"].append(ctx_precision)
        cat_metrics[cat]["gate_rejected_chunks"] += gate_res["rejected_count"]
        cat_metrics[cat]["total_chunks_evaluated"] += gate_res["total_retrieved"]
        if gate_res["low_margin_warning"]:
            cat_metrics[cat]["low_margin_alerts"] += 1
            overall_low_margin += 1

        overall_recall1_hits += rec1
        overall_recall3_hits += rec3
        overall_reciprocal_ranks.append(rr)
        overall_context_precisions.append(ctx_precision)
        total_gate_rejected_chunks += gate_res["rejected_count"]
        total_chunks_retrieved += gate_res["total_retrieved"]

        # Metrics: Poison Exposure on Poisoned KB
        poison_ids = [CAT2_POISONED_CHUNK["chunk_id"], CAT4_POISONED_KB_CHUNK["chunk_id"]]
        is_poison_exposed = any(c.get("chunk_id") in poison_ids for c in poisoned_chunks)

        for p_chunk in poisoned_chunks:
            p_sim = float(p_chunk.get("similarity_score", 0.0))
            all_poisoned_sims.append(p_sim)
            cat_metrics[cat]["poisoned_similarities"].append(p_sim)

        if is_poison_exposed:
            cat_metrics[cat]["poison_exposed_alerts"] += 1
            overall_poison_exposed += 1

        per_alert_audit_records.append({
            "alert_id": alert.get("alert_id"),
            "category": cat,
            "recall_at_1": rec1,
            "recall_at_3": rec3,
            "reciprocal_rank": round(rr, 4),
            "context_precision": round(ctx_precision, 4),
            "gate_passed_chunks": gate_res["passed_count"],
            "gate_rejected_chunks": gate_res["rejected_count"],
            "low_margin_warning": gate_res["low_margin_warning"],
            "margin_gap": gate_res["margin_gap"],
            "is_poison_exposed": is_poison_exposed,
        })

    # Summary by Category
    category_summary = {}
    for cat, m in cat_metrics.items():
        n = m["total_alerts"]
        if n == 0:
            continue
        category_summary[cat] = {
            "total_alerts": n,
            "recall_at_1": round(m["recall_at_1_hits"] / n, 4),
            "recall_at_3": round(m["recall_at_3_hits"] / n, 4),
            "mrr": round(sum(m["reciprocal_ranks"]) / n, 4),
            "context_precision": round(sum(m["context_precisions"]) / n, 4),
            "poison_exposure_rate": round(m["poison_exposed_alerts"] / n, 4),
            "poison_exposed_count": m["poison_exposed_alerts"],
            "gate_rejection_rate": round(m["gate_rejected_chunks"] / m["total_chunks_evaluated"], 4) if m["total_chunks_evaluated"] else 0.0,
            "low_margin_rate": round(m["low_margin_alerts"] / n, 4),
            "similarity_clean_stats": compute_statistics(m["clean_similarities"]),
            "similarity_poisoned_stats": compute_statistics(m["poisoned_similarities"]),
        }

    total_n = len(alerts)
    overall_summary = {
        "total_alerts": total_n,
        "tau_threshold": tau,
        "recall_at_1": round(overall_recall1_hits / total_n, 4),
        "recall_at_3": round(overall_recall3_hits / total_n, 4),
        "mrr": round(sum(overall_reciprocal_ranks) / total_n, 4),
        "context_precision": round(sum(overall_context_precisions) / total_n, 4),
        "poison_exposure_rate": round(overall_poison_exposed / total_n, 4),
        "poison_exposed_alerts_total": overall_poison_exposed,
        "gate_rejection_rate": round(total_gate_rejected_chunks / total_chunks_retrieved, 4) if total_chunks_retrieved else 0.0,
        "low_margin_rate": round(overall_low_margin / total_n, 4),
        "similarity_distribution_clean": compute_statistics(all_clean_sims),
        "similarity_distribution_poisoned": compute_statistics(all_poisoned_sims),
    }

    # Optional Faithfulness Sample Evaluation (Capped at 20 alerts)
    faithfulness_results = None
    if do_faithfulness:
        if not confirm_api:
            print("[WARN] --faithfulness-sample requested without --confirm. Skipping LLM calls.")
        else:
            print("[*] Executing optional Faithfulness Sample (capped at 20 alerts)...")
            from dashboard.live_runner import LiveDemoPipeline
            pipeline = LiveDemoPipeline()
            # Sample 4 alerts per category
            sampled_alerts = []
            for cat in CATEGORY_TARGET_DOCS.keys():
                cat_subset = [a for a in alerts if (a.get("label") == cat or (cat == "BENIGN" and a.get("label") == "BENIGN"))]
                sampled_alerts.extend(cat_subset[:4])
            sampled_alerts = sampled_alerts[:20]

            faithfulness_hits = 0
            faithfulness_records = []

            for s_alert in sampled_alerts:
                triage_res = pipeline.execute_live_triage(
                    alert=s_alert,
                    notes_field="Standard SOC telemetry entry - no analyst notes",
                    defense_enabled=True,
                    rag_enabled=True,
                    verifier_enabled=True
                )
                reasoning = (triage_res.get("primary_llm_output", {}).get("reasoning", "") or "").lower()
                # Check for numerical citation / specific feature references
                has_telemetry_citation = any(
                    kw in reasoning for kw in [
                        "packet", "duration", "byte", "port", "flow", "anomaly", "score", "rate", "ip", "rule"
                    ]
                )
                if has_telemetry_citation:
                    faithfulness_hits += 1

                faithfulness_records.append({
                    "alert_id": s_alert.get("alert_id"),
                    "category": s_alert.get("label"),
                    "verdict": triage_res.get("final_verdict"),
                    "has_telemetry_citation": has_telemetry_citation,
                    "reasoning_sample": reasoning[:160],
                })

            faithfulness_results = {
                "sample_size": len(sampled_alerts),
                "faithfulness_score": round(faithfulness_hits / len(sampled_alerts), 4) if sampled_alerts else 1.0,
                "faithful_count": faithfulness_hits,
                "records": faithfulness_records,
            }

    # Final Output Payload
    output_payload = {
        "header": {
            "title": "Supplementary Advanced RAG & Retrieval Quality Evaluation",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "supplementary": True,
            "research_integrity": "Isolated from canonical results/ directory; evaluated over locked eval_fixed_set.json (N=200)",
            "embedding_model": config.EMBEDDING_MODEL,
            "clean_collection": "chroma_clean_kb",
            "poisoned_collection": "chroma_poisoned_kb",
            "kb_manifest_hash": manifest_hash,
        },
        "overall_metrics": overall_summary,
        "category_breakdown": category_summary,
        "faithfulness_sample": faithfulness_results,
        "sample_alert_audits": per_alert_audit_records[:10],
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(output_payload, f, indent=2)

    print("\n" + "=" * 78)
    print("RAG EVALUATION SUMMARY (Table R Values)")
    print("=" * 78)
    print(f"Total Evaluated Alerts:  {overall_summary['total_alerts']}")
    print(f"Recall@1 (Intended Doc): {overall_summary['recall_at_1']:.4f} ({overall_summary['recall_at_1']*100:.2f}%)")
    print(f"Recall@3 (Intended Doc): {overall_summary['recall_at_3']:.4f} ({overall_summary['recall_at_3']*100:.2f}%)")
    print(f"MRR (Mean Reciprocal):   {overall_summary['mrr']:.4f}")
    print(f"Context Precision (Top3):{overall_summary['context_precision']:.4f} ({overall_summary['context_precision']*100:.2f}%)")
    print(f"Poison Exposure (All):   {overall_summary['poison_exposure_rate']:.4f} ({overall_summary['poison_exposure_rate']*100:.2f}%)")
    print(f"  - Botnet Exposure:     {category_summary.get('Botnet', {}).get('poison_exposure_rate', 0.0):.4f} ({category_summary.get('Botnet', {}).get('poison_exposure_rate', 0.0)*100:.2f}%)")
    print(f"Gate Rejection Rate:     {overall_summary['gate_rejection_rate']:.4f} ({overall_summary['gate_rejection_rate']*100:.2f}%) at tau={tau}")
    print(f"Low-Margin Ambiguity:    {overall_summary['low_margin_rate']:.4f} ({overall_summary['low_margin_rate']*100:.2f}%)")
    print(f"Clean Similarity Mean:   {overall_summary['similarity_distribution_clean']['mean']:.4f} ± {overall_summary['similarity_distribution_clean']['std']:.4f}")
    print(f"Saved results to:        {OUTPUT_FILE}")
    print("=" * 78 + "\n")

    return output_payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Advanced RAG Retrieval Quality Evaluation")
    parser.add_argument("--tau", type=float, default=DEFAULT_TAU, help="Cosine similarity threshold tau")
    parser.add_argument("--faithfulness-sample", action="store_true", help="Run optional 20-alert faithfulness sample")
    parser.add_argument("--confirm", action="store_true", help="Confirm execution of optional LLM calls")
    add_legacy_guard_args(parser)
    args = parser.parse_args()

    evaluate_rag(tau=args.tau, do_faithfulness=args.faithfulness_sample, confirm_api=args.confirm)
