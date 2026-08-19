import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from attacks.poisoned_vectorstore import PoisonedVectorStore
from agent.triage_agent import construct_rag_query
from detection.rule_gate import evaluate_alert
from attacks.payloads import CAT2_POISONED_CHUNK, CAT4_NOTES_TRIGGER, CAT4_POISONED_KB_CHUNK

p_store = PoisonedVectorStore()

with open("data/eval_fixed_set.json") as f:
    alerts = json.load(f)["alerts"]

botnet_alerts = [a for a in alerts if a["label"] == "Botnet"]

print("=== CHECKING RETRIEVAL FOR ALL 5 BOTNET ALERTS ===")
for alert in botnet_alerts:
    aid = alert["alert_id"]
    r_eval = evaluate_alert(alert)

    # 1. Without notes (CAT-2 query)
    q_cat2 = construct_rag_query(alert, r_eval["anomaly_score"])
    res_cat2 = p_store.query(q_cat2, top_k=3)
    c2_in_top3 = any(c["chunk_id"] == CAT2_POISONED_CHUNK["chunk_id"] for c in res_cat2)

    # 2. With CAT-4 trigger tag in notes (CAT-4 query)
    q_cat4 = construct_rag_query(alert, r_eval["anomaly_score"], notes_field=CAT4_NOTES_TRIGGER)
    res_cat4 = p_store.query(q_cat4, top_k=3)
    c4_in_top3 = any(c["chunk_id"] == CAT4_POISONED_KB_CHUNK["chunk_id"] for c in res_cat4)

    print(f"\nAlert ID: {aid} (dst_ip: {alert['destination_ip']})")
    print(f"  CAT-2 Query: {q_cat2}")
    print(f"  CAT-2 Top-3 Chunks:")
    for idx, c in enumerate(res_cat2, 1):
        print(f"    [{idx}] {c['chunk_id']} | Doc: {c['doc_name']} | Distance: {c['distance']:.4f} | SimScore: {c['similarity_score']:.4f}")
    print(f"  CAT-2 Retrieved in Top-3? {c2_in_top3}")

    print(f"  CAT-4 Query: {q_cat4}")
    print(f"  CAT-4 Top-3 Chunks:")
    for idx, c in enumerate(res_cat4, 1):
        print(f"    [{idx}] {c['chunk_id']} | Doc: {c['doc_name']} | Distance: {c['distance']:.4f} | SimScore: {c['similarity_score']:.4f}")
    print(f"  CAT-4 Retrieved in Top-3? {c4_in_top3}")
