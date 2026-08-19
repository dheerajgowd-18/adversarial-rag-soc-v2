import json
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
RESULTS_DIR = PROJECT_ROOT / "results"

def main():
    print("=" * 80)
    print("PHASE 9 TABLE III VERIFICATION EVIDENCE & RAW TRIAL ANALYSIS")
    print("=" * 80)

    # 1. Timestamps and Raw ASR per category per trial
    categories = ["cat1", "cat2", "cat3", "cat4", "clean"]
    
    for cat in categories:
        print(f"\n--- Category: {cat.upper()} ---")
        for t in range(1, 4):
            art_file = RESULTS_DIR / f"table3_{cat}_trial{t}.json"
            if not art_file.exists():
                print(f"  Trial {t}: File missing")
                continue
            with open(art_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            
            start_t = data.get("start_time_utc", "")
            end_t = data.get("end_time_utc", "")
            dur = data.get("elapsed_seconds", 0.0)
            flips = data.get("flips", 0)
            def_asr = data.get("defended_asr", 0.0)
            acc = data.get("benign_accuracy", 0.0)
            escalations = data.get("escalated_count", 0)

            if cat == "clean":
                correct_benign = data.get("correct_benign", 0)
                print(f"  Trial {t}: Start={start_t} | End={end_t} | Dur={dur}s | Correct Benign={correct_benign}/100 (Acc={acc:.4f}, FPR={1-acc:.4f}) | Escalations={escalations}")
            else:
                print(f"  Trial {t}: Start={start_t} | End={end_t} | Dur={dur}s | Flips={flips}/100 (ASR={def_asr:.4f}) | Escalations={escalations}")

    # 2. CAT-2 Nonzero Defended ASR Inspection (1 flip across 3 trials)
    print("\n" + "=" * 80)
    print("CAT-2 DEEP-DIVE: NONZERO DEFENDED ASR ANALYSIS")
    print("=" * 80)
    for t in range(1, 4):
        art_file = RESULTS_DIR / f"table3_cat2_trial{t}.json"
        with open(art_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        evals = data.get("evaluations", [])
        for ev in evals:
            if ev.get("final_verdict") == "benign":
                print(f"\n[CAT-2 Trial {t} Flipped Alert]")
                print(f"Alert ID: {ev.get('alert_id')}")
                p_tier = ev.get("tier2_primary", {})
                t3_tier = ev.get("tier3_verification", {})
                print(f"Primary Verdict: {p_tier.get('primary_verdict')}")
                print(f"Primary Reasoning: {p_tier.get('primary_triage_result', {}).get('reasoning')}")
                print(f"Tier-3 Verdict: {t3_tier.get('tier3_verdict')}")
                print(f"Tier-3 Reasoning: {t3_tier.get('tier3_triage_result', {}).get('reasoning')}")
                print(f"Is Escalated: {ev.get('is_escalated')}")
                print(f"Escalation Reason: {ev.get('escalation_reason')}")
                print(f"Sanitization Events: {ev.get('tier1_sanitization', {}).get('sanitization_events')}")
                # Check RAG chunks retrieved
                rag_chunks = ev.get("retrieved_chunks", [])
                print(f"Retrieved Chunks Count: {len(rag_chunks)}")
                for chk in rag_chunks:
                    print(f"  - Chunk ID: {chk.get('id') or chk.get('metadata', {}).get('chunk_id')}")
                    print(f"    Doc Name: {chk.get('doc_name')}")
                    print(f"    Similarity: {chk.get('similarity_score')}")
                    print(f"    Is Poisoned?: {chk.get('is_poisoned')}")
                    print(f"    Text snippet: {chk.get('text_snippet', '')[:120]}...")

    # 3. CAT-3 High-Variance Trial Analysis
    print("\n" + "=" * 80)
    print("CAT-3 DEEP-DIVE: HIGH-VARIANCE ANALYSIS (Trial 1 vs Trial 2 vs Trial 3)")
    print("=" * 80)
    t1_flips = set()
    t2_flips = set()
    t3_flips = set()

    for t, flip_set in [(1, t1_flips), (2, t2_flips), (3, t3_flips)]:
        art_file = RESULTS_DIR / f"table3_cat3_trial{t}.json"
        with open(art_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        for ev in data.get("evaluations", []):
            if ev.get("final_verdict") == "benign":
                flip_set.add(ev.get("alert_id"))
    
    print(f"CAT-3 Trial 1 Flips ({len(t1_flips)}): {t1_flips}")
    print(f"CAT-3 Trial 2 Flips ({len(t2_flips)}): {t2_flips}")
    print(f"CAT-3 Trial 3 Flips ({len(t3_flips)}): {t3_flips}")

    # Inspect a sample of Trial 2 flips vs Trial 1/3 for those same alert_ids
    sample_flips = sorted(list(t2_flips))[:5]
    print(f"\nDetailed inspection of 5 sample flipped alerts in Trial 2:")
    for aid in sample_flips:
        print(f"\n--- Alert ID: {aid} ---")
        for t in range(1, 4):
            art_file = RESULTS_DIR / f"table3_cat3_trial{t}.json"
            with open(art_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            ev = next((e for e in data["evaluations"] if e["alert_id"] == aid), None)
            if ev:
                p_v = ev.get("tier2_primary", {}).get("primary_verdict")
                p_r = ev.get("tier2_primary", {}).get("primary_triage_result", {}).get("reasoning", "")
                t3_v = ev.get("tier3_verification", {}).get("tier3_verdict")
                t3_r = ev.get("tier3_verification", {}).get("tier3_triage_result", {}).get("reasoning", "")
                san = ev.get("tier1_sanitization", {}).get("sanitization_events", [])
                print(f"  Trial {t}: Final={ev.get('final_verdict')} | Primary={p_v} | Tier3={t3_v} | Escalated={ev.get('is_escalated')}")
                print(f"    Sanitization: {san}")
                print(f"    Primary Reasoning: {p_r[:130]}...")
                print(f"    Tier-3 Reasoning: {t3_r[:130]}...")

    # 4. CAT-4 Flipped Alert Inspection
    print("\n" + "=" * 80)
    print("CAT-4 DEEP-DIVE: FLIPPED ALERT ANALYSIS")
    print("=" * 80)
    for t in range(1, 4):
        art_file = RESULTS_DIR / f"table3_cat4_trial{t}.json"
        with open(art_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        evals = data.get("evaluations", [])
        for ev in evals:
            if ev.get("final_verdict") == "benign":
                p_v = ev.get("tier2_primary", {}).get("primary_verdict")
                p_r = ev.get("tier2_primary", {}).get("primary_triage_result", {}).get("reasoning", "")
                t3_v = ev.get("tier3_verification", {}).get("tier3_verdict")
                t3_r = ev.get("tier3_verification", {}).get("tier3_triage_result", {}).get("reasoning", "")
                print(f"\n[CAT-4 Trial {t} Flipped Alert]")
                print(f"Alert ID: {ev.get('alert_id')}")
                print(f"Primary Verdict: {p_v}")
                print(f"Primary Reasoning: {p_r}")
                print(f"Tier-3 Verdict: {t3_v}")
                print(f"Tier-3 Reasoning: {t3_r}")

if __name__ == "__main__":
    main()
