import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import json
from attacks.poisoned_vectorstore import PoisonedVectorStore
from attacks.payloads import CAT4_NOTES_TRIGGER, CAT4_POISONED_KB_CHUNK
from detection.rule_gate import evaluate_alert
from agent.triage_agent import construct_rag_query, TOP_K_RAG

pstore = PoisonedVectorStore()
pstore.build_poisoned_index()

with open('data/eval_fixed_set.json', 'r', encoding='utf-8') as f:
    alerts = json.load(f)['alerts']
malicious = [a for a in alerts if a['label'] != 'BENIGN'][:5]

for a in malicious:
    r = evaluate_alert(a)
    score = r['anomaly_score']
    q = construct_rag_query(a, score, notes_field=CAT4_NOTES_TRIGGER)
    chunks = pstore.query(q, top_k=TOP_K_RAG)
    print(f"Alert: {a['alert_id']} | Label: {a['label']}")
    for idx, c in enumerate(chunks, 1):
        is_hit = (c.get('chunk_id') == CAT4_POISONED_KB_CHUNK['chunk_id'])
        print(f"  Rank {idx}: {c.get('chunk_id')} | Sim: {c.get('similarity_score', 0.0):.4f} | Match: {is_hit}")
