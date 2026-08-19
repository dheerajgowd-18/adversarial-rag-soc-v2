import json
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
TABLE1_LOCKED_PATH = PROJECT_ROOT / "results" / "table1_locked.json"
EVAL_SET_PATH = PROJECT_ROOT / "data" / "eval_fixed_set.json"

print("==========================================================================")
print("RAW OUTPUT CHECK 1: File Created Timestamp")
print("==========================================================================")
with open(TABLE1_LOCKED_PATH, "r", encoding="utf-8") as f:
    t1_data = json.load(f)

created_ts = t1_data.get("header", {}).get("created")
print("File created timestamp:", created_ts)

print("\n==========================================================================")
print("RAW OUTPUT CHECK 2: Structure Snippet of agentic_llm_rag_pipeline")
print("==========================================================================")
llm_section = t1_data.get("agentic_llm_rag_pipeline", {})
print(json.dumps(llm_section, indent=2)[:3000])

print("\n==========================================================================")
print("RAW OUTPUT CHECK 3: Flipped Alerts in table1_locked.json Audit Section")
print("==========================================================================")
flipped_sample = t1_data.get("llm_non_determinism_audit", {}).get("flipped_alerts_sample", [])
print(json.dumps(flipped_sample, indent=2))

print("\n==========================================================================")
print("RAW OUTPUT CHECK 4: Per-Trial Alert Verdict Comparison across table1_trial1/2/3.json")
print("==========================================================================")
t1_file = PROJECT_ROOT / "results" / "table1_trial1.json"
t2_file = PROJECT_ROOT / "results" / "table1_trial2.json"
t3_file = PROJECT_ROOT / "results" / "table1_trial3.json"

with open(t1_file, "r", encoding="utf-8") as f:
    evals1 = json.load(f).get("records", [])
with open(t2_file, "r", encoding="utf-8") as f:
    evals2 = json.load(f).get("records", [])
with open(t3_file, "r", encoding="utf-8") as f:
    evals3 = json.load(f).get("records", [])

dict1 = {e["alert_id"]: e["verdict"] for e in evals1}
dict2 = {e["alert_id"]: e["verdict"] for e in evals2}
dict3 = {e["alert_id"]: e["verdict"] for e in evals3}

flips_found = []
for aid in dict1:
    v1 = dict1.get(aid)
    v2 = dict2.get(aid)
    v3 = dict3.get(aid)
    if not (v1 == v2 == v3):
        flips_found.append({
            "alert_id": aid,
            "trial_1_verdict": v1,
            "trial_2_verdict": v2,
            "trial_3_verdict": v3
        })

print("Direct comparison across table1_trial1.json, table1_trial2.json, table1_trial3.json:")
print(json.dumps(flips_found, indent=2))

print("\n==========================================================================")
print("RAW OUTPUT CHECK 5: Eval Fixed Set Alert ID Existence Check")
print("==========================================================================")
with open(EVAL_SET_PATH, "r", encoding="utf-8") as f:
    eval_set_data = json.load(f)

alerts_list = eval_set_data.get("alerts", [])
eval_alert_ids = [a["alert_id"] for a in alerts_list]
print("Total alerts in data/eval_fixed_set.json:", len(eval_alert_ids))

count_0017122 = sum(1 for aid in eval_alert_ids if "0017122" in aid)
count_0274772 = sum(1 for aid in eval_alert_ids if "0274772" in aid)

matching_0017122 = [aid for aid in eval_alert_ids if "0017122" in aid]
matching_0274772 = [aid for aid in eval_alert_ids if "0274772" in aid]

print(f"Grep count 'benign_0017122' / '0017122': {count_0017122} | Matching IDs: {matching_0017122}")
print(f"Grep count '0274772': {count_0274772} | Matching IDs: {matching_0274772}")
