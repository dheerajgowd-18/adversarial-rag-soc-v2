import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

with open("data/eval_fixed_set.json") as f:
    data = json.load(f)

botnet_alerts = [a for a in data["alerts"] if a["label"] == "Botnet"]
print(f"Total Botnet alerts: {len(botnet_alerts)}")
for b in botnet_alerts:
    print(f"ID: {b['alert_id']} | dst_ip: {b['destination_ip']} | dst_port: {b['destination_port']} | proto: {b['protocol']}")
