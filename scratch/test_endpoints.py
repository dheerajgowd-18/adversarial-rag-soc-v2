import sys
import json
from pathlib import Path

PROJECT_ROOT = Path("d:/FinalProject/soc-triage-rebuild")
sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient
from dashboard.app import app

client = TestClient(app)

print("=== 1. TEST /api/metrics ===")
r_metrics = client.get("/api/metrics")
print("Status:", r_metrics.status_code)
print("KPI Strip:", json.dumps(r_metrics.json().get("kpi_strip"), indent=2))

print("\n=== 2. TEST /api/replay/alerts ===")
r_alerts = client.get("/api/replay/alerts")
print("Status:", r_alerts.status_code)
catalog = r_alerts.json().get("alerts", [])
print(f"Total replay alerts available: {len(catalog)}")
print("Sample alert 0:", catalog[0])

print("\n=== 3. TEST /api/replay/{alert_id} ===")
sample_id = catalog[0]["alert_id"]
sample_cat = catalog[0]["category_key"]
r_detail = client.get(f"/api/replay/{sample_id}?category_key={sample_cat}")
print(f"Status for {sample_id} ({sample_cat}):", r_detail.status_code)
detail = r_detail.json()
print("Evaluation Keys:", list(detail["evaluation"].keys()))
print("Tier 1 Sanitization Events:", len(detail["evaluation"]["tier1_sanitization"]["sanitization_events"]))
print("Primary Verdict:", detail["evaluation"]["tier2_primary"]["primary_verdict"])
print("Tier 3 Verdict:", detail["evaluation"]["tier3_verification"]["tier3_verdict"])
print("Final Verdict:", detail["evaluation"]["final_verdict"])

print("\n=== 4. TEST /api/payloads ===")
r_pay = client.get("/api/payloads")
print("Status:", r_pay.status_code)
print("Payloads categories:", list(r_pay.json().keys()))

print("\n=== ALL ENDPOINTS VERIFIED ===")
