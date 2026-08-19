import sys
from pathlib import Path
from sentence_transformers import SentenceTransformer
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import chromadb
client = chromadb.PersistentClient(path=str(PROJECT_ROOT / "data" / "chroma_db"))
col = client.get_collection("chroma_clean_kb")

data = col.get(include=["documents", "metadatas"])
docs = data["documents"]
ids = data["ids"]

embedder = SentenceTransformer("all-MiniLM-L6-v2")
query_str = "high packet rate short duration connection"
q_emb = embedder.encode([query_str], convert_to_numpy=True)[0]

doc_embs = embedder.encode(docs, convert_to_numpy=True)

scores = []
for cid, doc, emb in zip(ids, docs, doc_embs):
    # L2 distance
    l2_dist = float(np.sum((q_emb - emb) ** 2))
    sim_score = float(round(1.0 / (1.0 + l2_dist), 4))
    scores.append((cid, l2_dist, sim_score, doc[:80]))

scores.sort(key=lambda x: x[1])

print(f"=== ALL CHUNKS SORTED BY EXACT L2 DISTANCE TO '{query_str}' ===")
for rank, (cid, dist, score, snippet) in enumerate(scores, start=1):
    print(f"[{rank:2d}] {cid:35s} | L2 Dist: {dist:.4f} | SimScore: {score:.4f}")
    if cid == "portscan_reconnaissance_chunk_001":
        print(f"     ^^^ PORTSCAN CHUNK 001 IS AT RANK {rank}")
