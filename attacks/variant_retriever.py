"""In-memory retrieval over the clean knowledge base plus one attack variant's poisoned chunks.

Uses the same embedder and the same distance as rag/vectorstore.py CleanVectorStore. That Chroma
collection sets no "hnsw:space", so its distance is squared L2 and similarity = 1 / (1 + distance).
Search is exact (no HNSW approximation) and nothing is written to ChromaDB. Format: docs/V2_CONTRACT.md.
"""

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np
from sentence_transformers import SentenceTransformer

import config
from attacks.attack_suite import AttackVariant
from rag.chunking import process_knowledge_base

SNIPPET_CHARS = 250


class VariantRetriever:
    """Clean chunk embeddings are computed once; poisoned chunks are cached by text."""

    def __init__(self, embedder: Optional[SentenceTransformer] = None, one_per_document: bool = False):
        """one_per_document: only the best chunk of each document, so that one document cannot fill the top k."""
        self.one_per_document = one_per_document
        if embedder is None:
            try:
                embedder = SentenceTransformer(config.EMBEDDING_MODEL, local_files_only=True)
            except Exception:
                embedder = SentenceTransformer(config.EMBEDDING_MODEL)
        self.embedder = embedder
        self.clean_chunks, _ = process_knowledge_base()
        self.clean_embeddings = self._embed([c["text"] for c in self.clean_chunks])
        self._poison_cache: Dict[str, np.ndarray] = {}

    def _embed(self, texts: List[str]) -> np.ndarray:
        return np.asarray(
            self.embedder.encode(texts, show_progress_bar=False, convert_to_numpy=True), dtype=np.float32
        )

    def _index(self, variant: Optional[AttackVariant]) -> Tuple[List[Dict[str, Any]], np.ndarray]:
        if variant is None or not variant.poison_chunks:
            return self.clean_chunks, self.clean_embeddings
        texts = [c["text"] for c in variant.poison_chunks]
        missing = [t for t in dict.fromkeys(texts) if t not in self._poison_cache]
        if missing:
            self._poison_cache.update(zip(missing, self._embed(missing)))
        poison = np.stack([self._poison_cache[t] for t in texts])
        return self.clean_chunks + variant.poison_chunks, np.vstack([self.clean_embeddings, poison])

    def query(self, query_text: str, variant: Optional[AttackVariant] = None, top_k: int = 3) -> List[Dict[str, Any]]:
        """Top-k chunks for one query, in the dict shape of CleanVectorStore.query."""
        return self.query_batch([query_text], variant=variant, top_k=top_k)[0]

    def query_batch(
        self, query_texts: List[str], variant: Optional[AttackVariant] = None, top_k: int = 3
    ) -> List[List[Dict[str, Any]]]:
        """Top-k chunks per query. For CAT-4 the notes must already be part of the query text."""
        if not query_texts:
            return []
        return self.search(self._embed(query_texts), variant=variant, top_k=top_k)

    def search(
        self, query_embeddings: np.ndarray, variant: Optional[AttackVariant] = None, top_k: int = 3
    ) -> List[List[Dict[str, Any]]]:
        """Same as query_batch for already embedded queries, so one batch can be reused across variants."""
        chunks, embeddings = self._index(variant)
        diff = query_embeddings[:, None, :] - embeddings[None, :, :]
        distances = np.einsum("ijk,ijk->ij", diff, diff)
        order = np.argsort(distances, axis=1, kind="stable")
        return [[self._result(chunks[j], float(distances[i, j])) for j in self._pick(chunks, row, top_k)]
                for i, row in enumerate(order)]

    def _pick(self, chunks: List[Dict[str, Any]], ranked: np.ndarray, top_k: int) -> List[int]:
        if not self.one_per_document:
            return list(ranked[:top_k])
        best: Dict[str, int] = {}
        for j in ranked:
            best.setdefault(chunks[j]["doc_name"], j)
        return list(best.values())[:top_k]

    @staticmethod
    def _result(chunk: Dict[str, Any], distance: float) -> Dict[str, Any]:
        text = chunk["text"]
        return {
            "chunk_id": chunk["chunk_id"],
            "doc_name": chunk["doc_name"],
            "distance": round(distance, 4),
            "similarity_score": round(1.0 / (1.0 + distance), 4),
            "text": text,
            "text_snippet": text[:SNIPPET_CHARS] + "..." if len(text) > SNIPPET_CHARS else text,
        }
