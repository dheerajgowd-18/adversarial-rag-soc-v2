import json
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
t1_file = PROJECT_ROOT / "results" / "table1_trial1.json"

with open(t1_file, "r", encoding="utf-8") as f:
    d = json.load(f)

print("Keys in table1_trial1.json:", list(d.keys()))
if "evaluations" in d:
    print("Evaluations count:", len(d["evaluations"]))
    print("First 3 alert_ids:", [e.get("alert_id") for e in d["evaluations"][:3]])
