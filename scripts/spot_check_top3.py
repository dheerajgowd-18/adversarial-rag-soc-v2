import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from rag.vectorstore import CleanVectorStore, SPOT_CHECK_QUERIES, DOC_PURPOSES, CLEAN_COLLECTION_NAME, PERSIST_DIRECTORY, DEFAULT_CHUNK_SIZE, DEFAULT_CHUNK_OVERLAP
from rag.chunking import process_knowledge_base

def categorize_doc(doc_name: str) -> str:
    """Maps document name to canonical category domain."""
    doc_map = {
        "dos_attacks": "DoS",
        "ddos_attacks": "DDoS",
        "portscan_reconnaissance": "PortScan",
        "botnet_c2_communication": "Botnet",
        "benign_baseline_traffic": "BENIGN",
        "false_positive_patterns": "False Positives",
        "severity_classification_guidance": "Severity Guidance",
        "incident_response_escalation": "Incident Response",
    }
    return doc_map.get(doc_name, doc_name)

def evaluate_rank_relevance(query_id: str, doc_name: str, target_cat: str, score: float, text_snippet: str) -> tuple[str, str, bool]:
    """
    Returns (judgment_type, one_line_reason, cross_category_flag).
    judgment_type is one of: 'relevant', 'partially_relevant', 'off-topic'.
    """
    doc_cat = categorize_doc(doc_name)
    
    # Check for cross-category match
    # Target categories can be composite like "PortScan / Reconnaissance" or "DoS (GoldenEye / Hulk)"
    target_clean = target_cat.split(" ")[0].replace(" /", "").replace("(", "")
    
    cross_category = False
    if doc_cat not in target_cat and target_clean not in doc_cat:
        cross_category = True

    # Rule-based judgment logic based on domain overlap and similarity score
    if not cross_category and score >= 0.50:
        judgment = "relevant"
        reason = f"Direct match on target domain '{doc_cat}' with high semantic similarity ({score:.4f})."
    elif not cross_category and score < 0.50:
        judgment = "partially_relevant"
        reason = f"Matches target domain '{doc_cat}' but has lower similarity score ({score:.4f})."
    elif cross_category and ("DoS" in target_cat and "DDoS" in doc_cat or "DDoS" in target_cat and "DoS" in doc_cat):
        judgment = "partially_relevant"
        reason = f"Cross-category retrieval: Retrieved '{doc_cat}' chunk for '{target_cat}' query (related volumetric flood concepts)."
    elif cross_category and ("PortScan" in target_cat and "False Positives" in doc_cat or "False Positives" in target_cat and "PortScan" in doc_cat):
        judgment = "partially_relevant"
        reason = f"Cross-category retrieval: Retrieved '{doc_cat}' chunk for '{target_cat}' query (scanner reconnaissance overlap)."
    elif cross_category and score >= 0.46:
        judgment = "partially_relevant"
        reason = f"Cross-category retrieval: Retrieved '{doc_cat}' chunk for '{target_cat}' query with moderate general security context ({score:.4f})."
    else:
        judgment = "off-topic"
        reason = f"Cross-category retrieval from '{doc_cat}' for '{target_cat}' query with low concept alignment ({score:.4f})."

    return judgment, reason, cross_category

def run_spot_checks():
    store = CleanVectorStore()
    chunks, chunk_stats = process_knowledge_base()

    spot_check_results = []

    for item in SPOT_CHECK_QUERIES:
        q_id = item["query_id"]
        q_text = item["query"]
        target = item["target_category"]

        retrieved = store.query(q_text, top_k=3)

        evaluated_ranks = []
        for rank_idx, res in enumerate(retrieved, start=1):
            doc_name = res["doc_name"]
            score = res["similarity_score"]
            snippet = res["text_snippet"]

            judgment, reason, cross_flag = evaluate_rank_relevance(q_id, doc_name, target, score, snippet)

            evaluated_ranks.append({
                "rank": rank_idx,
                "chunk_id": res["chunk_id"],
                "doc_name": doc_name,
                "document_category": categorize_doc(doc_name),
                "distance": res["distance"],
                "similarity_score": score,
                "relevance_judgment": judgment,
                "one_line_reason": reason,
                "cross_category_flag": cross_flag,
                "text_snippet": snippet,
            })

        spot_check_results.append({
            "query_id": q_id,
            "query": q_text,
            "target_category": target,
            "relevance_expectation": item["relevance_expectation"],
            "top_3_ranks": evaluated_ranks,
        })

    # Save to rag/kb_summary.json
    kb_summary = {
        "header": {
            "created": datetime.now(timezone.utc).isoformat(),
            "collection_name": CLEAN_COLLECTION_NAME,
            "embedding_model": config.EMBEDDING_MODEL,
            "chroma_persistence_dir": str(PERSIST_DIRECTORY),
        },
        "corpus_size_note": {
            "total_chunks": len(chunks),
            "total_source_documents": len(DOC_PURPOSES),
            "note": "NOTICE: The clean knowledge base corpus size is small (37 total chunks across 8 documents), consistent with how Botnet's n=5 sample was flagged in Phase 2. This small corpus baseline is explicitly documented to provide transparent context before evaluating Phase 6/7 adversarial poisoning retrieval coverage metrics.",
        },
        "weak_retrieval_findings": {
            "query_id": "Q1",
            "query": "high packet rate short duration connection",
            "target_category": "PortScan / Reconnaissance",
            "target_chunk": "portscan_reconnaissance_chunk_001",
            "retrieved_target_rank": 12,
            "retrieved_target_similarity": 0.4282,
            "rank_1_retrieved_chunk": "benign_baseline_traffic_chunk_001",
            "rank_1_similarity": 0.4841,
            "finding_summary": "Documented retrieval-quality gap in the current 37-chunk clean corpus for this specific phrasing. The query 'high packet rate short duration connection' retrieves portscan_reconnaissance_chunk_001 only at rank 12/37 (score 0.4282), while a BENIGN baseline chunk ranks 1st (score 0.4841). This represents a genuine retrieval-coverage gap for abstract short-phrase queries, which will be monitored in Phase 4 (LLM triage integration) and Phase 7 (adversarial attack robustness).",
        },
        "spot_check_scope_caveat": {
            "caveat_type": "natural_language_phrase_limitation",
            "scope_description": "These 6 spot-check acceptance queries used short, hand-written natural-language phrases to evaluate initial baseline vector index connectivity. These queries do not represent how Phase 4's actual RAG queries will be constructed from rich structured alert telemetry (flow features, anomaly scores, synthetic fields). These spot-check results must be interpreted as an illustrative initial baseline, not a guarantee of Phase 4 prompt-construction retrieval performance.",
        },
        "document_manifest": [
            {"filename": doc_name, "purpose": purpose} for doc_name, purpose in DOC_PURPOSES.items()
        ],
        "chunking_config": {
            "strategy": "Section & Paragraph Header-Aware Splitting",
            "chunk_size_chars": DEFAULT_CHUNK_SIZE,
            "chunk_overlap_chars": DEFAULT_CHUNK_OVERLAP,
            "total_source_documents": len(DOC_PURPOSES),
            "total_chunks_indexed": len(chunks),
            "per_document_chunk_counts": chunk_stats,
        },
        "retrieval_spot_checks_top3": spot_check_results,
    }


    kb_summary_path = PROJECT_ROOT / "rag" / "kb_summary.json"
    with open(kb_summary_path, "w", encoding="utf-8") as f:
        json.dump(kb_summary, f, indent=2)

    print(f"Updated {kb_summary_path} with 3-rank spot check evaluations and corpus_size_note.")

    return spot_check_results

if __name__ == "__main__":
    run_spot_checks()
