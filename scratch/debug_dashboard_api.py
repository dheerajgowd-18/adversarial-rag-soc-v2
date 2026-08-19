import sys
import json
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient
from dashboard.app import app

client = TestClient(app)

print("=== TESTING /api/metrics ENDPOINT ===")
response = client.get("/api/metrics")
print(f"Status Code: {response.status_code}")
if response.status_code != 200:
    print("Response text:", response.text)
else:
    data = response.json()
    print("Success! Root keys:", list(data.keys()))
    print("Evaluated Model:", data["system_metadata"]["model_evaluated"])
    print("Rule Gate F1:", data["table1_baseline"]["rule_gate_baseline"]["overall_metrics"]["f1_score"])

print("\n=== TESTING STATIC INDEX.HTML ENDPOINT ===")
res_html = client.get("/")
print(f"Index HTML Status Code: {res_html.status_code}")
