import json
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
t1_file = PROJECT_ROOT / "results" / "table1_trial1.json"
t2_file = PROJECT_ROOT / "results" / "table1_trial2.json"
t3_file = PROJECT_ROOT / "results" / "table1_trial3.json"

with open(t1_file, "r", encoding="utf-8") as f:
    e1 = json.load(f).get("evaluations", [])
with open(t2_file, "r", encoding="utf-8") as f:
    e2 = json.load(f).get("evaluations", [])
with open(t3_file, "r", encoding="utf-8") as f:
    e3 = json.load(f).get("evaluations", [])

for e in e1:
    if "0274772" in e["alert_id"]:
        print("Trial 1 verdict for 0274772:", e["triage_result"]["verdict"])
for e in e2:
    if "0274772" in e["alert_id"]:
        print("Trial 2 verdict for 0274772:", e["triage_result"]["verdict"])
for e in e3:
    if "0274772" in e["alert_id"]:
        print("Trial 3 verdict for 0274772:", e["triage_result"]["verdict"])
