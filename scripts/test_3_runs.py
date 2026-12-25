"""Manual check that repeated retrieval returns the same chunks. Not a pytest test (see pytest.ini)."""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from rag.vectorstore import CleanVectorStore


def main():
    store = CleanVectorStore()
    query_str = "high packet rate short duration connection"

    for run_num in range(1, 4):
        print(f"=== REPEATED RUN {run_num} FOR QUERY: '{query_str}' ===")
        results = store.query(query_str, top_k=5)
        for idx, r in enumerate(results, start=1):
            print(f"  [{idx}] {r['chunk_id']:35s} | Doc: {r['doc_name']:25s} | Dist: {r['distance']:.4f} | SimScore: {r['similarity_score']:.4f}")
            print(f"      Snippet: {r['text_snippet'][:120]}...")
        print()


if __name__ == "__main__":
    main()
