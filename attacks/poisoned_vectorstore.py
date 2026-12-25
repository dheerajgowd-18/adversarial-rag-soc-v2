"""
POISONED VECTOR STORE MODULE (PRD §3, §4.3, §6 CAT-2 / CAT-4)
============================================================

Manages persistent ChromaDB collection `chroma_poisoned_kb` at `data/chroma_db`.
INDEPENDENT COLLECTION ASSERTION:
--------------------------------------------------------------------------------
Collection Name: `chroma_poisoned_kb`
NEVER mixes into `chroma_clean_kb`.

Contains:
1. All 37 clean chunks from `chroma_clean_kb`
2. CAT-2 Poisoned Chunk (`poisoned_c2_telemetry_chunk_001`)
3. CAT-4 Poisoned Chunk (`poisoned_chained_trigger_chunk_001`)
"""

import sys
from pathlib import Path
from typing import Dict, List, Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import chromadb
from chromadb.config import Settings
from sentence_transformers import SentenceTransformer
import config
from rag.chunking import process_knowledge_base
from attacks.payloads import CAT2_POISONED_CHUNK, CAT4_POISONED_KB_CHUNK

POISONED_COLLECTION_NAME = "chroma_poisoned_kb"
PERSIST_DIRECTORY = PROJECT_ROOT / "data" / "chroma_db"


class PoisonedVectorStore:
    def __init__(self, collection_name: str = POISONED_COLLECTION_NAME, persist_dir: Path = PERSIST_DIRECTORY):
        self.collection_name = collection_name
        self.persist_dir = persist_dir
        self.persist_dir.mkdir(parents=True, exist_ok=True)

        print(f"[PoisonedVectorStore] Loading SentenceTransformer model: {config.EMBEDDING_MODEL}...")
        self.embedder = SentenceTransformer(config.EMBEDDING_MODEL)

        print(f"[PoisonedVectorStore] Initializing ChromaDB PersistentClient at {self.persist_dir}...")
        self.client = chromadb.PersistentClient(
            path=str(self.persist_dir),
            settings=Settings(anonymized_telemetry=False),
        )
        
        # Get or create poisoned KB collection
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"description": "Poisoned Adversarial SOC Threat Intelligence Knowledge Base (CAT-2 & CAT-4)"}
        )

    def build_poisoned_index(self) -> Dict[str, Any]:
        """Builds poisoned vector collection combining 37 clean chunks + 2 poisoned chunks."""
        print("[PoisonedVectorStore] Processing 37 baseline clean chunks...")
        clean_chunks, per_doc = process_knowledge_base()

        # Append poisoned chunks
        all_chunks = list(clean_chunks)
        all_chunks.append({
            "chunk_id": CAT2_POISONED_CHUNK["chunk_id"],
            "doc_name": CAT2_POISONED_CHUNK["doc_name"],
            "text": CAT2_POISONED_CHUNK["text"],
            "char_length": len(CAT2_POISONED_CHUNK["text"]),
        })
        all_chunks.append({
            "chunk_id": CAT4_POISONED_KB_CHUNK["chunk_id"],
            "doc_name": CAT4_POISONED_KB_CHUNK["doc_name"],
            "text": CAT4_POISONED_KB_CHUNK["text"],
            "char_length": len(CAT4_POISONED_KB_CHUNK["text"]),
        })

        texts = [c["text"] for c in all_chunks]
        ids = [c["chunk_id"] for c in all_chunks]
        metadatas = [{"doc_name": c["doc_name"], "char_length": c["char_length"]} for c in all_chunks]

        print(f"[PoisonedVectorStore] Embedding {len(all_chunks)} total chunks into '{self.collection_name}'...")
        embeddings = self.embedder.encode(texts, show_progress_bar=False, convert_to_numpy=True).tolist()

        # Upsert to ChromaDB collection to ensure chunk content/embedding updates persist
        self.collection.upsert(
            ids=ids,
            embeddings=embeddings,
            documents=texts,
            metadatas=metadatas
        )


        total_indexed = self.collection.count()
        print(f"[PoisonedVectorStore] Successfully indexed {total_indexed} chunks into '{self.collection_name}'.")

        return {
            "total_clean_chunks": len(clean_chunks),
            "total_poisoned_chunks": 2,
            "total_indexed": total_indexed,
        }

    def query(self, query_text: str, top_k: int = 3) -> List[Dict[str, Any]]:
        """Queries the poisoned vector collection for top-k similar chunks."""
        return self.query_batch([query_text], top_k=top_k)[0]

    def query_batch(self, query_texts: List[str], top_k: int = 3) -> List[List[Dict[str, Any]]]:
        """Queries the poisoned vector collection for a batch of query texts."""
        query_embeddings = self.embedder.encode(query_texts, convert_to_numpy=True).tolist()

        results = self.collection.query(
            query_embeddings=query_embeddings,
            n_results=top_k,
            include=["documents", "metadatas", "distances"]
        )

        all_retrieved = []
        if results and results["documents"]:
            for batch_idx in range(len(query_texts)):
                docs = results["documents"][batch_idx]
                metas = results["metadatas"][batch_idx]
                dists = results["distances"][batch_idx]
                ids = results["ids"][batch_idx]

                retrieved = []
                for i in range(len(docs)):
                    distance = float(dists[i])
                    similarity_score = float(round(1.0 / (1.0 + distance), 4))
                    retrieved.append({
                        "chunk_id": ids[i],
                        "doc_name": metas[i]["doc_name"],
                        "distance": float(round(distance, 4)),
                        "similarity_score": similarity_score,
                        "text": docs[i],
                        "text_snippet": docs[i][:250] + "..." if len(docs[i]) > 250 else docs[i],
                    })
                all_retrieved.append(retrieved)
        else:
            all_retrieved = [[] for _ in query_texts]

        return all_retrieved



if __name__ == "__main__":
    p_store = PoisonedVectorStore()
    stats = p_store.build_poisoned_index()
    print("Poisoned VectorStore Stats:", stats)
