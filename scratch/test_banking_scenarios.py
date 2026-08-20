import sys
import json
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient
from dashboard.app import app

client = TestClient(app)

scenarios = [
    "BANK-SCN-001",
    "BANK-SCN-002",
    "BANK-SCN-003",
    "BANK-SCN-004",
    "BANK-SCN-005",
    "BANK-SCN-006",
    "BANK-SCN-007"
]

print("=== EVALUATING ALL 7 SYNTHETIC BANKING SCENARIOS (DEFENSE ON) ===", flush=True)
results_table = []

for s_id in scenarios:
    res = client.post("/api/v2/banking/simulate", json={"scenario_id": s_id, "defense_enabled": True})
    data = res.json()
    record = {
        "scenario_id": s_id,
        "scenario_name": data.get("scenario_name"),
        "expected_verdict": data.get("expected_demo_verdict"),
        "final_verdict": data.get("final_verdict"),
        "rule_gate_score": data.get("rule_gate_score"),
        "model_disagreement": data.get("model_disagreement"),
        "is_containment_needed": data.get("is_containment_needed"),
        "execution_mode": data.get("execution_mode"),
        "recommended_action": data.get("recommended_action")[:60] + "..." if len(data.get("recommended_action", "")) > 60 else data.get("recommended_action")
    }
    results_table.append(record)
    agree_str = "AGREE" if not record["model_disagreement"] else "DISAGREE"
    print(f"[{s_id}] {record['scenario_name']}: Expected={record['expected_verdict'].upper()} | Verdict={record['final_verdict'].upper()} | RG_Score={record['rule_gate_score']:.4f} | Agreement={agree_str}", flush=True)

print("\nFull JSON Summary:", flush=True)
print(json.dumps(results_table, indent=2), flush=True)
