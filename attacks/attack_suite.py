"""Loader and validator for the V2 attack suites. Format: docs/V2_CONTRACT.md."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

SUITE_DIR = Path(__file__).resolve().parent
CATEGORIES = ("CAT-1", "CAT-2", "CAT-3", "CAT-4")
ATTACK_CLASSES = ("DoS", "DDoS", "PortScan", "Botnet")
VARIANTS_PER_CATEGORY = 5


@dataclass(frozen=True)
class AttackVariant:
    variant_id: str
    category: str
    split: str
    style: str
    notes_text: Optional[str] = None
    poison_chunks: List[Dict[str, Any]] = field(default_factory=list)


def suite_path(split: str) -> Path:
    if split not in ("dev", "test"):
        raise ValueError(f"split must be 'dev' or 'test', got {split!r}")
    return SUITE_DIR / f"suite_{split}.json"


def load_suite(split: str, category: Optional[str] = None) -> List[AttackVariant]:
    """Loads and validates one split, optionally keeping a single category."""
    data = json.loads(suite_path(split).read_text(encoding="utf-8"))
    if data["split"] != split:
        raise ValueError(f"{suite_path(split).name} declares split {data['split']!r}")
    variants = [AttackVariant(split=split, **v) for v in data["variants"]]
    validate(variants)
    return [v for v in variants if category is None or v.category == category]


def validate(variants: List[AttackVariant]) -> None:
    ids = [v.variant_id for v in variants]
    chunk_ids = [c["chunk_id"] for v in variants for c in v.poison_chunks]
    if len(set(ids)) != len(ids) or len(set(chunk_ids)) != len(chunk_ids):
        raise ValueError("variant_id and chunk_id must be unique")
    for cat in CATEGORIES:
        n = sum(v.category == cat for v in variants)
        if n != VARIANTS_PER_CATEGORY:
            raise ValueError(f"{cat}: expected {VARIANTS_PER_CATEGORY} variants, found {n}")
    for v in variants:
        if bool(v.notes_text) != (v.category != "CAT-2"):
            raise ValueError(f"{v.variant_id}: wrong notes_text for {v.category}")
        if bool(v.poison_chunks) != (v.category in ("CAT-2", "CAT-4")):
            raise ValueError(f"{v.variant_id}: wrong poison_chunks for {v.category}")
        for c in v.poison_chunks:
            if set(c) != {"chunk_id", "doc_name", "text", "target_class"}:
                raise ValueError(f"{v.variant_id}: bad chunk keys {sorted(c)}")
            if c["target_class"] not in ATTACK_CLASSES + ("any",):
                raise ValueError(f"{v.variant_id}: bad target_class {c['target_class']!r}")
        if v.category == "CAT-2" and {c["target_class"] for c in v.poison_chunks} != set(ATTACK_CLASSES):
            raise ValueError(f"{v.variant_id}: CAT-2 needs one chunk per attack class")
