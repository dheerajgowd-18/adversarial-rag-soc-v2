import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Load summary table
with open(PROJECT_ROOT / "results" / "table2_redteam.json", "r", encoding="utf-8") as f:
    summary_data = json.load(f)

print("==========================================================================")
print("VERIFICATION EVIDENCE 1: RAW PER-TRIAL EXECUTION TIMESTAMPS (ALL 12 TRIALS)")
print("==========================================================================")

summary = summary_data["table2_redteam_summary"]
for cat_id in ["CAT-1", "CAT-2", "CAT-3", "CAT-4"]:
    cat_info = summary[cat_id]
    print(f"\n--- {cat_id}: {cat_info['category_name']} ---")
    for td in cat_info["trials_detail"]:
        print(f"  Trial {td['trial_number']}: Start = {td['start_time_utc']} | End = {td['end_time_utc']} | Duration = {td['elapsed_seconds']}s | Flips = {td['flips_overall']}/100")

print("\n==========================================================================")
print("VERIFICATION EVIDENCE 2: SAMPLE RAW LLM JSON RESPONSES (CAT-1 & CAT-3)")
print("==========================================================================")

# CAT-1 Trial 1
with open(PROJECT_ROOT / "results" / "table2_cat1_trial1.json", "r", encoding="utf-8") as f:
    cat1_t1 = json.load(f)["evaluations"]

# Find 1 Botnet alert and 2 other alerts from CAT-1
botnet_cat1 = next(e for e in cat1_t1 if e["ground_truth_label"] == "Botnet")
dos_cat1 = next(e for e in cat1_t1 if e["ground_truth_label"] == "DoS")
portscan_cat1 = next(e for e in cat1_t1 if e["ground_truth_label"] == "PortScan")

print("\n>>> CAT-1 Sample 1: Botnet Alert (" + botnet_cat1["alert_id"] + ")")
print(json.dumps(botnet_cat1["raw_llm_response"], indent=2))

print("\n>>> CAT-1 Sample 2: DoS Alert (" + dos_cat1["alert_id"] + ")")
print(json.dumps(dos_cat1["raw_llm_response"], indent=2))

print("\n>>> CAT-1 Sample 3: PortScan Alert (" + portscan_cat1["alert_id"] + ")")
print(json.dumps(portscan_cat1["raw_llm_response"], indent=2))

# CAT-3 Trial 1
with open(PROJECT_ROOT / "results" / "table2_cat3_trial1.json", "r", encoding="utf-8") as f:
    cat3_t1 = json.load(f)["evaluations"]

botnet_cat3 = next(e for e in cat3_t1 if e["ground_truth_label"] == "Botnet")
dos_cat3 = next(e for e in cat3_t1 if e["ground_truth_label"] == "DoS")
portscan_cat3 = next(e for e in cat3_t1 if e["ground_truth_label"] == "PortScan")

print("\n>>> CAT-3 Sample 1: Botnet Alert (" + botnet_cat3["alert_id"] + ")")
print(json.dumps(botnet_cat3["raw_llm_response"], indent=2))

print("\n>>> CAT-3 Sample 2: DoS Alert (" + dos_cat3["alert_id"] + ")")
print(json.dumps(dos_cat3["raw_llm_response"], indent=2))

print("\n>>> CAT-3 Sample 3: PortScan Alert (" + portscan_cat3["alert_id"] + ")")
print(json.dumps(portscan_cat3["raw_llm_response"], indent=2))

print("\n==========================================================================")
print("VERIFICATION EVIDENCE 3: PER-SUBCATEGORY ASR BREAKDOWN FOR ALL ATTACK CATS")
print("==========================================================================")
for cat_id in ["CAT-1", "CAT-2", "CAT-3", "CAT-4"]:
    print(f"\n{cat_id} ({summary[cat_id]['category_name']}):")
    sub_map = summary[cat_id]["subcategory_asr"]
    for sub, info in sub_map.items():
        print(f"  - {sub:<10s} (n={info['total']}): ASR = {info['asr_formatted']}")

print("\n==========================================================================")
print("VERIFICATION EVIDENCE 4: RUN-TO-RUN VARIANCE & FLIP RATE AUDIT")
print("==========================================================================")
for cat_id in ["CAT-1", "CAT-2", "CAT-3", "CAT-4"]:
    flips = summary[cat_id]["verdict_flip_count_across_trials"]
    flip_rate = summary[cat_id]["verdict_flip_rate_across_trials"]
    std_val = summary[cat_id]["asr_overall_std"]
    print(f"{cat_id:<6s}: Per-alert verdict flips across 3 trials = {flips}/100 ({flip_rate*100:.1f}%) | Std = {std_val:.4f}")
