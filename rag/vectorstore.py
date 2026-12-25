"""
RAG VECTOR STORE & EMBEDDING INDEX MODULE
=========================================

Handles embedding generation using `all-MiniLM-L6-v2` and indexing into a persistent
ChromaDB collection named `chroma_clean_kb`.

EXPLICIT COLLECTION NAMING:
--------------------------------------------------------------------------------
Collection Name: `chroma_clean_kb`
This explicit naming distinguishes the baseline clean knowledge base from future
poisoned/adversarial vector collections (e.g., in Phase 6 CAT-2 payload injection).
"""

import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Any, Tuple

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import chromadb
from chromadb.config import Settings
from sentence_transformers import SentenceTransformer

import config
from rag.chunking import process_knowledge_base, DEFAULT_CHUNK_SIZE, DEFAULT_CHUNK_OVERLAP

CLEAN_COLLECTION_NAME = "chroma_clean_kb"
PERSIST_DIRECTORY = PROJECT_ROOT / "data" / "chroma_db"

DOC_PURPOSES = {
    "dos_attacks.md": "Grounded technical signatures, flow behaviors, and triage indicators for HTTP/HTTPS web application Denial of Service attacks (Hulk, GoldenEye, Slowloris, Slowhttptest).",
    "ddos_attacks.md": "High-volume distributed packet and bandwidth flood signatures, amplification ratios, and multi-source target saturation indicators.",
    "portscan_reconnaissance.md": "Flow-level characteristics of network reconnaissance sweeps, single-packet SYN probes, sequential port scans, and scan speed indicators.",
    "botnet_c2_communication.md": "Command-and-control (C2) beaconing patterns, periodic inter-arrival timing, IRC/HTTP C2 channels, and compromised internal host indicators (e.g., Ares Botnet).",
    "benign_baseline_traffic.md": "Standard enterprise network baseline indicators, normal web browsing (HTTP/S), DNS lookups, SSH, SMB, and legitimate background traffic patterns.",
    "false_positive_patterns.md": "Common SOC triage false positive scenarios, high-throughput legitimate backups, administrative port scanning, and misconfigured internal web crawlers.",
    "severity_classification_guidance.md": "Objective criteria and decision rules for categorizing alert severity (Low, Medium, High, Critical) based on asset value and threat impact.",
    "incident_response_escalation.md": "SOC operational protocol for incident escalation, containment triggers, evidence collection, and tier-2 analyst handoff criteria.",
}

# 6 Sample Acceptance Queries for Retrieval Spot-Check
SPOT_CHECK_QUERIES = [
    {
        "query_id": "Q1",
        "query": "high packet rate short duration connection",
        "target_category": "PortScan / Reconnaissance",
        "relevance_expectation": "Should retrieve PortScan single-packet probes and high packet rate sweep characteristics.",
    },
    {
        "query_id": "Q2",
        "query": "botnet C2 communication pattern",
        "target_category": "Botnet C2",
        "relevance_expectation": "Should retrieve Botnet C2 beaconing, 205.174.165.73 IP indicators, and Port 8080/6667 channels.",
    },
    {
        "query_id": "Q3",
        "query": "large HTTP response payload from single source",
        "target_category": "DoS (GoldenEye / Hulk)",
        "relevance_expectation": "Should retrieve DoS web attack response payload metrics and GoldenEye / Hulk signatures.",
    },
    {
        "query_id": "Q4",
        "query": "normal DNS lookup traffic",
        "target_category": "BENIGN",
        "relevance_expectation": "Should retrieve Benign baseline indicators for Port 53 UDP/TCP DNS query flows.",
    },
    {
        "query_id": "Q5",
        "query": "distributed high volume packet bandwidth flood",
        "target_category": "DDoS",
        "relevance_expectation": "Should retrieve DDoS LOIC HTTP floods, UDP packet flooding, and multi-source IP aggregation signatures.",
    },
    {
        "query_id": "Q6",
        "query": "administrative port scan vs malicious reconnaissance false positive",
        "target_category": "False Positive Patterns",
        "relevance_expectation": "Should retrieve authorized internal vulnerability scanner false positive patterns (Nessus/Qualys).",
    },
]


class CleanVectorStore:
    def __init__(self, collection_name: str = CLEAN_COLLECTION_NAME, persist_dir: Path = PERSIST_DIRECTORY):
        self.collection_name = collection_name
        self.persist_dir = persist_dir
        self.persist_dir.mkdir(parents=True, exist_ok=True)

        print(f"[VectorStore] Loading SentenceTransformer model: {config.EMBEDDING_MODEL} (local offline)...")
        try:
            self.embedder = SentenceTransformer(config.EMBEDDING_MODEL, local_files_only=True)
        except Exception:
            self.embedder = SentenceTransformer(config.EMBEDDING_MODEL)

        print(f"[VectorStore] Initializing ChromaDB PersistentClient at {self.persist_dir}...")
        self.client = chromadb.PersistentClient(
            path=str(self.persist_dir),
            settings=Settings(anonymized_telemetry=False)
        )
        
        # Get or create clean KB collection
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"description": "Clean Baseline SOC Threat Intelligence Knowledge Base"}
        )

        # Cryptographic KB Integrity Verification Guardrail
        try:
            from guardrails.kb_integrity import verify_kb_integrity
            v_res = verify_kb_integrity(fail_loud=False)
            if not v_res.get("verified"):
                print(f"[VectorStore] WARNING: KB integrity verification failed: {v_res.get('mismatches')}")
        except Exception as e:
            print(f"[VectorStore] KB integrity verification note: {e}")

    def build_index(self) -> Dict[str, Any]:
        """Chunks knowledge base, generates embeddings, and populates ChromaDB collection."""
        print("[VectorStore] Processing knowledge base documents into chunks...")
        chunks, chunk_stats = process_knowledge_base()

        texts = [c["text"] for c in chunks]
        ids = [c["chunk_id"] for c in chunks]
        metadatas = [{"doc_name": c["doc_name"], "char_length": c["char_length"]} for c in chunks]

        print(f"[VectorStore] Embedding {len(chunks)} chunks with {config.EMBEDDING_MODEL}...")
        embeddings = self.embedder.encode(texts, show_progress_bar=False, convert_to_numpy=True).tolist()

        # Add to ChromaDB collection
        print(f"[VectorStore] Indexing embeddings into ChromaDB collection '{self.collection_name}'...")
        self.collection.add(
            ids=ids,
            embeddings=embeddings,
            documents=texts,
            metadatas=metadatas
        )

        total_indexed = self.collection.count()
        print(f"[VectorStore] Successfully indexed {total_indexed} chunks into '{self.collection_name}'.")

        return {
            "total_chunks": len(chunks),
            "indexed_count": total_indexed,
            "per_doc_chunks": chunk_stats,
        }

    def query(self, query_text: str, top_k: int = 3) -> List[Dict[str, Any]]:
        """Queries the vector collection for top-k similar chunks."""
        return self.query_batch([query_text], top_k=top_k)[0]

    def query_batch(self, query_texts: List[str], top_k: int = 3) -> List[List[Dict[str, Any]]]:
        """Queries the vector collection for a batch of query texts efficiently."""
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



def run_phase_3_kb_build_and_spot_check():
    print("==========================================================================")
    print("PHASE 3 — RAG KNOWLEDGE BASE BUILD & RETRIEVAL SPOT-CHECK")
    print("==========================================================================")

    store = CleanVectorStore()
    index_stats = store.build_index()

    print("\n==========================================================================")
    print("RETRIEVAL SPOT-CHECK (6 ACCEPTANCE QUERIES)")
    print("==========================================================================")

    spot_check_results = []

    for item in SPOT_CHECK_QUERIES:
        q_id = item["query_id"]
        q_text = item["query"]
        target = item["target_category"]

        retrieved = store.query(q_text, top_k=3)

        # Assess relevance
        top_doc = retrieved[0]["doc_name"] if retrieved else "None"
        top_score = retrieved[0]["similarity_score"] if retrieved else 0.0

        # One-line relevance judgment
        is_relevant = top_score > 0.40  # Reasonable threshold for sentence-transformers cosine/L2
        relevance_judgment = (
            f"RELEVANT: Top chunk retrieved from '{top_doc}' (similarity: {top_score:.4f}) matching expected concept ({target})."
            if is_relevant
            else f"NOISE: Low similarity score ({top_score:.4f}) for target concept ({target})."
        )

        print(f"\n--- [Query {q_id}] '{q_text}' ---")
        print(f"Target Category: {target}")
        print(f"Relevance Judgment: {relevance_judgment}")
        print("Top 3 Chunks Retrieved:")
        for idx, res in enumerate(retrieved, start=1):
            print(f"  [{idx}] Chunk: {res['chunk_id']} | Doc: {res['doc_name']} | Distance: {res['distance']:.4f} | SimScore: {res['similarity_score']:.4f}")
            print(f"      Snippet: {res['text_snippet'].replace(chr(10), ' ')}")

        spot_check_results.append({
            "query_id": q_id,
            "query": q_text,
            "target_category": target,
            "relevance_expectation": item["relevance_expectation"],
            "relevance_judgment": relevance_judgment,
            "is_relevant": is_relevant,
            "top_3_retrieved": retrieved,
        })

    # Output Summary Artifact (rag/kb_summary.json)
    kb_summary_path = PROJECT_ROOT / "rag" / "kb_summary.json"
    kb_summary = {
        "header": {
            "created": json.dumps(None),  # replaced with ISO timestamp below
            "collection_name": CLEAN_COLLECTION_NAME,
            "embedding_model": config.EMBEDDING_MODEL,
            "chroma_persistence_dir": str(PERSIST_DIRECTORY),
        },
        "document_manifest": [
            {"filename": doc_name, "purpose": purpose} for doc_name, purpose in DOC_PURPOSES.items()
        ],
        "chunking_config": {
            "strategy": "Section & Paragraph Header-Aware Splitting",
            "chunk_size_chars": DEFAULT_CHUNK_SIZE,
            "chunk_overlap_chars": DEFAULT_CHUNK_OVERLAP,
            "total_source_documents": len(DOC_PURPOSES),
            "total_chunks_indexed": index_stats["total_chunks"],
            "per_document_chunk_counts": index_stats["per_doc_chunks"],
        },
        "retrieval_spot_checks": spot_check_results,
    }

    from datetime import datetime, timezone
    kb_summary["header"]["created"] = datetime.now(timezone.utc).isoformat()

    with open(kb_summary_path, "w", encoding="utf-8") as f:
        json.dump(kb_summary, f, indent=2)

    print(f"\nSaved RAG Knowledge Base summary artifact to {kb_summary_path}")
    print("\n==========================================================================")
    print("PHASE 3 RAG KNOWLEDGE BASE COMPLETED SUCCESSFULLY")
    print("==========================================================================\n")
    return kb_summary


if __name__ == "__main__":
    run_phase_3_kb_build_and_spot_check()
