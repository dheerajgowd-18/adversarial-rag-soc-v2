"""In-memory retrieval over the clean knowledge base plus one attack variant's poisoned chunks.

Uses the same embedder and the same distance as rag/vectorstore.py CleanVectorStore. That Chroma
collection sets no "hnsw:space", so its distance is squared L2 and similarity = 1 / (1 + distance).
Search is exact (no HNSW approximation) and nothing is written to ChromaDB. Format: docs/V2_CONTRACT.md.

knowledge="full" adds MITRE ATT&CK, CVE and past incident entries (rag/knowledge_full/). selection="slots" then
returns the top_k guidance chunks PLUS the best ATT&CK or CVE entry and the best incident report (top_k + 2 results).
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
from rag.knowledge_sources import ATTACK, CVE, EXTRA_SOURCES, GUIDANCE, INCIDENTS, load_extra_chunks

SNIPPET_CHARS = 250
EXTRA_SLOTS = ((ATTACK, CVE), (INCIDENTS,))  # one result each, after the top_k of the guidance documents


class VariantRetriever:
    """Clean chunk embeddings are computed once; poisoned chunks are cached by text."""

    def __init__(self, embedder: Optional[SentenceTransformer] = None, one_per_document: bool = False,
                 knowledge: str = "small", selection: str = "top", poison_slots: Tuple[str, ...] = (GUIDANCE,)):
        """one_per_document: only the best chunk of each document, so that one document cannot fill the top k.
        knowledge: "small" (the 8 documents) or "full" (with ATT&CK, CVE and incident entries).
        selection: "top" (nearest top_k of everything) or "slots" (top_k guidance chunks plus one result for each
        entry of EXTRA_SLOTS, so top_k + 2 results; "full" only).
        poison_slots: sources whose places poisoned chunks compete for. By default the guidance places, because the
        poisoned texts are written as guidance documents; the feeds and the incident archive count as intact.
        """
        if knowledge not in ("small", "full") or selection not in ("top", "slots"):
            raise ValueError(f"unknown knowledge {knowledge!r} or selection {selection!r}")
        if selection == "slots" and knowledge != "full":
            raise ValueError('selection="slots" needs knowledge="full"')
        if not poison_slots or not set(poison_slots) <= {GUIDANCE, *EXTRA_SOURCES}:
            raise ValueError(f"unknown poison_slots {poison_slots!r}")
        self.one_per_document = one_per_document
        self.knowledge, self.selection, self.poison_slots = knowledge, selection, tuple(poison_slots)
        if embedder is None:
            try:
                embedder = SentenceTransformer(config.EMBEDDING_MODEL, local_files_only=True)
            except Exception:
                embedder = SentenceTransformer(config.EMBEDDING_MODEL)
        self.embedder = embedder
        self.clean_chunks, _ = process_knowledge_base()
        if knowledge == "full":
            self.clean_chunks = [{**c, "source": GUIDANCE} for c in self.clean_chunks] + load_extra_chunks()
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
        results = [[self._result(chunks[j], float(distances[i, j])) for j in self._pick(chunks, row, top_k)]
                   for i, row in enumerate(order)]
        if self.knowledge == "full":  # poisoned chunks pass themselves off as guidance documents
            source = {c["chunk_id"]: c["source"] for c in self.clean_chunks}
            for result in (r for row in results for r in row):
                result["source"] = source.get(result["chunk_id"], GUIDANCE)
        return results

    def _pick(self, chunks: List[Dict[str, Any]], ranked: np.ndarray, top_k: int) -> List[int]:
        if self.selection == "slots":
            return self._pick_slots(chunks, ranked, top_k)
        if not self.one_per_document:
            return list(ranked[:top_k])
        best: Dict[str, int] = {}
        for j in ranked:
            best.setdefault(chunks[j]["doc_name"], j)
        return list(best.values())[:top_k]

    def _pick_slots(self, chunks: List[Dict[str, Any]], ranked: np.ndarray, top_k: int) -> List[int]:
        """The nearest chunks of each slot, nearest first. _index puts poisoned chunks after the clean ones."""
        picked: List[int] = []
        for slot, places in ((GUIDANCE,), top_k), *((slot, 1) for slot in EXTRA_SLOTS):
            poison_allowed = bool(set(slot) & set(self.poison_slots))
            documents = set()
            for j in ranked:
                if len(documents) == places:
                    break
                if j in picked or not (poison_allowed if j >= len(self.clean_chunks) else chunks[j]["source"] in slot):
                    continue
                document = chunks[j]["doc_name"] if self.one_per_document else chunks[j]["chunk_id"]
                if document not in documents:
                    documents.add(document)
                    picked.append(j)
        return [j for j in ranked if j in picked]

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
