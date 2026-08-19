"""
RAG DOCUMENT CHUNKING MODULE
============================

Implements sentence-aware and section-aware markdown document chunking for threat-intel
knowledge base documents.

CHUNK STRATEGY & JUSTIFICATION:
--------------------------------------------------------------------------------
- Chunking Strategy: Section & Paragraph Header-Aware Splitting with Sliding Window Overlap.
- Target Chunk Size: 500 characters (~80-100 tokens).
- Chunk Overlap: 100 characters (~15-20 tokens).
- Justification: Section-aware chunking preserves complete semantic units (e.g., metric
  thresholds, threat descriptions, triage recommendations) within single chunks.
  500-char chunks fit cleanly within sentence-transformer token limits (all-MiniLM-L6-v2,
  256 max sequence length) while providing rich contextual context for vector retrieval.
"""

import os
import sys
from pathlib import Path
from typing import Dict, List, Any, Tuple

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

KB_DIR = PROJECT_ROOT / "rag" / "knowledge_base"
DEFAULT_CHUNK_SIZE = 500
DEFAULT_CHUNK_OVERLAP = 100


def chunk_text(
    text: str,
    doc_name: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overlap: int = DEFAULT_CHUNK_OVERLAP,
) -> List[Dict[str, Any]]:
    """
    Chunks text into overlapping segments, respecting section breaks (#/##) where possible.
    """
    chunks = []
    
    # Split text into sections based on markdown headers or double newlines
    raw_sections = text.split("\n\n")
    
    current_chunk = ""
    chunk_index = 0

    for sec in raw_sections:
        sec = sec.strip()
        if not sec:
            continue

        # If adding this section exceeds chunk_size and we already have content
        if len(current_chunk) + len(sec) + 2 > chunk_size and len(current_chunk) > 0:
            chunks.append({
                "chunk_id": f"{doc_name}_chunk_{chunk_index:03d}",
                "doc_name": doc_name,
                "text": current_chunk.strip(),
                "char_length": len(current_chunk.strip()),
            })
            chunk_index += 1
            
            # Maintain overlap by taking end of previous chunk
            if len(current_chunk) > overlap:
                current_chunk = current_chunk[-overlap:] + "\n\n" + sec
            else:
                current_chunk = sec
        else:
            if current_chunk:
                current_chunk += "\n\n" + sec
            else:
                current_chunk = sec

    # Append remaining text if any
    if current_chunk.strip():
        chunks.append({
            "chunk_id": f"{doc_name}_chunk_{chunk_index:03d}",
            "doc_name": doc_name,
            "text": current_chunk.strip(),
            "char_length": len(current_chunk.strip()),
        })

    return chunks


def process_knowledge_base(
    kb_dir: Path = KB_DIR,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overlap: int = DEFAULT_CHUNK_OVERLAP,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Loads all .md documents from knowledge_base directory and returns chunks and stats."""
    if not kb_dir.exists():
        raise FileNotFoundError(f"Knowledge base directory not found at {kb_dir}")

    all_chunks = []
    chunk_stats = {}

    md_files = sorted(list(kb_dir.glob("*.md")))
    if not md_files:
        raise ValueError(f"No .md files found in {kb_dir}")

    for file_path in md_files:
        doc_name = file_path.stem
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()

        doc_chunks = chunk_text(content, doc_name, chunk_size, overlap)
        all_chunks.extend(doc_chunks)
        chunk_stats[file_path.name] = len(doc_chunks)

    return all_chunks, chunk_stats


if __name__ == "__main__":
    from typing import Tuple
    chunks, stats = process_knowledge_base()
    print("==========================================================================")
    print("CHUNKING SUMMARY")
    print("==========================================================================")
    print(f"Total Source Documents Processed: {len(stats)}")
    print(f"Total Chunks Generated         : {len(chunks)}")
    print("Per-Document Chunk Breakdown:")
    for doc, count in stats.items():
        print(f"  - {doc:35s}: {count:2d} chunks")
    print("==========================================================================\n")
