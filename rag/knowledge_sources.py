"""Loads the three extra sources of the larger knowledge base (rag/knowledge_full/, see the README there)."""

import json
from pathlib import Path
from typing import Any, Dict, List

FULL_DIR = Path(__file__).resolve().parent / "knowledge_full"
GUIDANCE = "guidance"  # the 8 documents of rag/knowledge_base
ATTACK, CVE, INCIDENTS = "mitre_attack", "cve_nvd", "past_incidents"
EXTRA_SOURCES = (ATTACK, CVE, INCIDENTS)


def load_source(source: str) -> Dict[str, Any]:
    """The stored file: {"header": ..., "entries": [...]}."""
    return json.loads((FULL_DIR / f"{source}.json").read_text(encoding="utf-8"))


def load_extra_chunks() -> List[Dict[str, Any]]:
    """One chunk per entry, and every entry counts as its own document. Labels and flows of the incident
    reports stay behind: only the text is searched and shown."""
    chunks = []
    for source in EXTRA_SOURCES:
        for entry in load_source(source)["entries"]:
            name = f"{source}_{entry['id']}"
            chunks.append({"chunk_id": name, "doc_name": name, "text": entry["text"], "source": source})
    return chunks
