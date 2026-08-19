import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dashboard.app import compute_metrics_payload


payload = compute_metrics_payload()
print("=== API METRICS PAYLOAD KEY CHECK ===")
print("Root keys:", list(payload.keys()))
print("System metadata:", json.dumps(payload["system_metadata"], indent=2))
print("Caveats count:", len(payload["caveats_manifest"]))
print("Table 1 keys:", list(payload["table1_baseline"].keys()))
print("Table 2 keys:", list(payload["table2_redteam"].keys()))
print("Table 3 keys:", list(payload["table3_defended"].keys()))
print("Table 4 keys:", list(payload["table4_variance"].keys()))

print("\n=== SAMPLE API METRICS JSON (TRUNCATED TO 2000 CHARS) ===")
print(json.dumps(payload, indent=2)[:2000])
