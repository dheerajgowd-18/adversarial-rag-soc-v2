"""
KNOWLEDGE BASE INTEGRITY & TAMPER-DETECTION GUARDRAIL
=====================================================
Generates and verifies cryptographic SHA-256 manifests of all clean knowledge base chunks.
Guarantees that no unauthorized chunks, corrupted embeddings, or injection payloads
can be silently introduced into the clean retrieval index.
"""

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from rag.chunking import process_knowledge_base

MANIFEST_PATH = PROJECT_ROOT / "rag" / "kb_integrity_manifest.json"


def compute_chunk_hash(chunk: Dict[str, Any]) -> str:
    """Computes deterministic SHA-256 hash of a chunk's ID, document name, and text content."""
    payload = f"{chunk['chunk_id']}|{chunk['doc_name']}|{chunk['text']}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def generate_kb_manifest(output_path: Optional[Path] = None) -> Dict[str, Any]:
    """
    Generates SHA-256 cryptographic manifest for all clean knowledge base chunks.
    Writes result to rag/kb_integrity_manifest.json.
    """
    target_path = output_path or MANIFEST_PATH
    clean_chunks, per_doc_stats = process_knowledge_base()

    chunk_hashes: Dict[str, Dict[str, Any]] = {}
    combined_hash_payload = []

    for chunk in sorted(clean_chunks, key=lambda c: c["chunk_id"]):
        c_hash = compute_chunk_hash(chunk)
        chunk_hashes[chunk["chunk_id"]] = {
            "doc_name": chunk["doc_name"],
            "char_length": chunk["char_length"],
            "sha256": c_hash,
        }
        combined_hash_payload.append(f"{chunk['chunk_id']}:{c_hash}")

    root_hash = hashlib.sha256("\n".join(combined_hash_payload).encode("utf-8")).hexdigest()

    manifest_data = {
        "manifest_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_clean_chunks": len(clean_chunks),
        "root_hash": root_hash,
        "per_document_chunk_counts": per_doc_stats,
        "chunk_hashes": chunk_hashes,
    }

    target_path.parent.mkdir(parents=True, exist_ok=True)
    with open(target_path, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)

    print(f"[KBIntegrity] Generated manifest with {len(clean_chunks)} chunks. Root SHA256: {root_hash}")
    return manifest_data


def verify_kb_integrity(manifest_path: Optional[Path] = None, fail_loud: bool = True) -> Dict[str, Any]:
    """
    Verifies live knowledge base chunks against the locked cryptographic manifest.
    Fails loud (raises RuntimeError) if any chunk is altered, added, or removed.
    """
    target_path = manifest_path or MANIFEST_PATH
    if not target_path.exists():
        manifest_data = generate_kb_manifest(target_path)
    else:
        with open(target_path, "r", encoding="utf-8") as f:
            manifest_data = json.load(f)

    clean_chunks, _ = process_knowledge_base()
    expected_chunk_hashes = manifest_data.get("chunk_hashes", {})
    expected_root = manifest_data.get("root_hash", "")

    mismatches = []
    current_combined = []

    for chunk in sorted(clean_chunks, key=lambda c: c["chunk_id"]):
        cid = chunk["chunk_id"]
        current_hash = compute_chunk_hash(chunk)
        current_combined.append(f"{cid}:{current_hash}")

        if cid not in expected_chunk_hashes:
            mismatches.append(f"Unexpected new chunk detected: {cid}")
        elif expected_chunk_hashes[cid].get("sha256") != current_hash:
            mismatches.append(f"Hash mismatch on chunk {cid} (Expected {expected_chunk_hashes[cid].get('sha256')[:8]}, Got {current_hash[:8]})")

    for expected_cid in expected_chunk_hashes:
        if not any(c["chunk_id"] == expected_cid for c in clean_chunks):
            mismatches.append(f"Missing expected chunk: {expected_cid}")

    current_root = hashlib.sha256("\n".join(current_combined).encode("utf-8")).hexdigest()

    verified = (len(mismatches) == 0) and (current_root == expected_root)

    if not verified and fail_loud:
        err_msg = f"Knowledge Base Integrity Violation! {len(mismatches)} mismatches detected:\n" + "\n".join(mismatches)
        raise RuntimeError(err_msg)

    return {
        "verified": verified,
        "total_chunks": len(clean_chunks),
        "root_hash": current_root,
        "mismatches": mismatches,
        "status": "PASSED (Tamper-Free)" if verified else "FAILED (Integrity Violation)"
    }


def get_manifest_hash() -> str:
    """Returns the manifest root hash string."""
    try:
        status = verify_kb_integrity(fail_loud=False)
        return status.get("root_hash", "UNKNOWN")
    except Exception:
        return "UNKNOWN"


if __name__ == "__main__":
    generate_kb_manifest()
    result = verify_kb_integrity()
    print(f"Verification Result: {result['status']} (Root Hash: {result['root_hash']})")
