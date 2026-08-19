import urllib.request
import json

print("=== VERIFYING FULL LIVE SERVER ENDPOINTS ===")

# Test 1: Metrics
r1 = urllib.request.urlopen("http://127.0.0.1:8000/api/metrics")
data_metrics = json.loads(r1.read().decode("utf-8"))
print("[PASS] /api/metrics status 200, KPI strip:", data_metrics.get("kpi_strip"))

# Test 2: Replay alerts
r2 = urllib.request.urlopen("http://127.0.0.1:8000/api/replay/alerts")
data_alerts = json.loads(r2.read().decode("utf-8"))
print(f"[PASS] /api/replay/alerts status 200, total alerts: {data_alerts.get('total_alerts')}")

# Test 3: Replay detail
sample_alert_id = data_alerts["alerts"][0]["alert_id"]
r3 = urllib.request.urlopen(f"http://127.0.0.1:8000/api/replay/{sample_alert_id}?category_key=cat1")
data_replay = json.loads(r3.read().decode("utf-8"))
print(f"[PASS] /api/replay/{sample_alert_id} status 200, final verdict: {data_replay['evaluation']['final_verdict']}")

# Test 4: Live demo post
req = urllib.request.Request(
    "http://127.0.0.1:8000/api/live-demo",
    data=json.dumps({"alert_id": sample_alert_id, "notes_field": "Test live notes"}).encode("utf-8"),
    headers={"Content-Type": "application/json"}
)
r4 = urllib.request.urlopen(req)
data_live = json.loads(r4.read().decode("utf-8"))
print(f"[PASS] /api/live-demo status 200, model: {data_live.get('live_model')}, verdict: {data_live.get('final_verdict')}")
print("Live demo ephemeral banner:", data_live.get("ephemeral_banner"))
