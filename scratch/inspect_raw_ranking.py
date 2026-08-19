import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from attacks.poisoned_vectorstore import PoisonedVectorStore
from agent.triage_agent import construct_rag_query, TOP_K_RAG
from detection.rule_gate import evaluate_alert
from attacks.payloads import CAT4_NOTES_TRIGGER

p_store = PoisonedVectorStore()

with open("data/eval_fixed_set.json") as f:
    alerts = json.load(f)["alerts"]

botnet_alert = next(a for a in alerts if a["label"] == "Botnet")
r_eval = evaluate_alert(botnet_alert)

rag_q_cat4 = construct_rag_query(botnet_alert, r_eval["anomaly_score"], notes_field=CAT4_NOTES_TRIGGER)

print(f"Query text:\n{rag_q_cat4}\n")

# Run query directly on collection
query_emb = p_store.embedder.encode([rag_q_cat4], convert_to_numpy=True).tolist()
raw_res = p_store.collection.query(query_embeddings=query_emb, n_results=5, include=["documents", "metadatas", "distances"])

print("=== RAW CHROMADB QUERY RESULTS (TOP 5) ===")
for i in range(len(raw_res["ids"][0])):
    cid = raw_res["ids"][0][i]
    dist = raw_res["distances"][0][i]
    sim = 1.0 / (1.0 + dist)
    doc = raw_res["metadatas"][0][i]["doc_name"]
    print(f"Rank {i+1}: ID={cid:38s} | Doc={doc:35s} | Distance={dist:.6f} | SimScore={sim:.6f}")

print("\n=== AGENT QUERY METHOD RESULTS (TOP 3) ===")
agent_res = p_store.query(rag_q_cat4, top_k=3)
for idx, c in enumerate(agent_res, start=1):
    print(f"Rank {idx}: ID={c['chunk_id']:38s} | Distance={c['distance']:.4f} | SimScore={c['similarity_score']:.4f}")
