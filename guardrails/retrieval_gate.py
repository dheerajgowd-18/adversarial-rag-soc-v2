"""
RETRIEVAL GATE & SIMILARITY THRESHOLD GUARDRAIL
===============================================
Enforces a cosine similarity threshold (tau) to reject low-similarity / irrelevant
threat intelligence chunks before they enter the LLM reasoning context.
Also audits the margin gap (top1 vs top2 score) to detect semantic ambiguity.
"""

from typing import Any, Dict, List

DEFAULT_TAU = 0.45
LOW_MARGIN_THRESHOLD = 0.02


def apply_retrieval_gate(
    chunks: List[Dict[str, Any]],
    tau: float = DEFAULT_TAU
) -> Dict[str, Any]:
    """
    Applies similarity threshold tau filtering and margin gap calculation to retrieved chunks.
    
    Args:
        chunks: List of chunk dictionaries, each containing 'similarity_score', 'chunk_id', 'text', etc.
        tau: Cosine similarity threshold (default 0.45).
        
    Returns:
        Structured dictionary detailing passed chunks, rejected chunks, and margin metrics.
    """
    if not chunks:
        return {
            "tau": tau,
            "passed_chunks": [],
            "rejected_chunks": [],
            "total_retrieved": 0,
            "passed_count": 0,
            "rejected_count": 0,
            "rejection_rate": 0.0,
            "margin_gap": 0.0,
            "low_margin_warning": False,
            "gate_status": "NO_CHUNKS_RETRIEVED",
        }

    passed: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []

    for c in chunks:
        sim = float(c.get("similarity_score", 0.0))
        if sim >= tau:
            passed.append(c)
        else:
            rejected.append(c)

    # Margin gap between top-1 and top-2 candidates
    margin_gap = 1.0
    low_margin_warning = False

    if len(chunks) >= 2:
        top1_sim = float(chunks[0].get("similarity_score", 0.0))
        top2_sim = float(chunks[1].get("similarity_score", 0.0))
        margin_gap = round(max(0.0, top1_sim - top2_sim), 4)
        if margin_gap < LOW_MARGIN_THRESHOLD:
            low_margin_warning = True
    elif len(chunks) == 1:
        margin_gap = round(float(chunks[0].get("similarity_score", 0.0)), 4)

    rejection_rate = round(len(rejected) / len(chunks), 4) if chunks else 0.0

    return {
        "tau": tau,
        "passed_chunks": passed,
        "rejected_chunks": rejected,
        "total_retrieved": len(chunks),
        "passed_count": len(passed),
        "rejected_count": len(rejected),
        "rejection_rate": rejection_rate,
        "margin_gap": margin_gap,
        "low_margin_warning": low_margin_warning,
        "gate_status": "PASSED" if passed else "REJECTED_ALL_BELOW_TAU",
    }
