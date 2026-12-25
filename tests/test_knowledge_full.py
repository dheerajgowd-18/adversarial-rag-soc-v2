"""Checks for the larger knowledge base (rag/knowledge_full) and its use in VariantRetriever. Offline."""

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from attacks.attack_suite import load_suite
from attacks.variant_retriever import EXTRA_SLOTS, VariantRetriever
from ingestion.build_eval_v2 import DEDUP_COLUMNS, FILE_NAMES, near_keys
from rag.knowledge_sources import ATTACK, CVE, EXTRA_SOURCES, FULL_DIR, GUIDANCE, INCIDENTS, load_source

DEFAULT_KEYS = {"chunk_id", "doc_name", "distance", "similarity_score", "text", "text_snippet"}
QUERY = "Network flow to destination port 80 (HTTP web service): short flow, few forward packets."


@pytest.fixture(scope="module")
def small():
    return VariantRetriever(one_per_document=True)


@pytest.fixture(scope="module")
def full(small):
    return VariantRetriever(small.embedder, one_per_document=True, knowledge="full")


@pytest.fixture(scope="module")
def slots(small):
    return VariantRetriever(small.embedder, one_per_document=True, knowledge="full", selection="slots")


@pytest.mark.parametrize("source", EXTRA_SOURCES)
def test_files_load(source):
    data = load_source(source)
    ids = [e["id"] for e in data["entries"]]
    assert len(ids) == len(set(ids)) == data["header"]["count"] > 0
    assert data["header"]["selection_rule"] and data["header"]["notice"]
    assert all(50 < len(e["text"]) < 750 for e in data["entries"])


def test_entries_fit_the_embedder(small, full):
    lengths = [len(small.embedder.tokenizer.encode(c["text"])) for c in full.clean_chunks if c["source"] != GUIDANCE]
    assert max(lengths) <= small.embedder.max_seq_length


def test_required_notices():
    attack, cve = load_source(ATTACK)["header"], load_source(CVE)["header"]
    readme = (FULL_DIR / "README.md").read_text(encoding="utf-8")
    nvd = "This product uses the NVD API but is not endorsed or certified by the NVD."
    mitre = "This work is reproduced and distributed with the permission of The MITRE Corporation."
    assert cve["notice"] == nvd and nvd in readme
    assert mitre in attack["notice"] and mitre in " ".join(readme.split())
    assert "non-exclusive, royalty-free license" in attack["license"] and attack["version"]


def test_attack_and_cve_entries_name_their_source():
    for e in load_source(ATTACK)["entries"]:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", e["id"]) and e["url"].startswith("https://attack.mitre.org/techniques/T")
        assert "(Citation:" not in e["text"] and "](" not in e["text"]
    for e in load_source(CVE)["entries"]:
        assert re.fullmatch(r"CVE-\d{4}-\d{4,}", e["id"]) and e["url"].endswith(e["id"]) and e["cvss_score"] >= 5


def test_incidents_are_marked_as_generated_and_balanced():
    data = load_source(INCIDENTS)
    assert data["header"]["generated"] is True and "NOT real reports" in data["header"]["notice"]
    assert all(e["generated"] is True for e in data["entries"])
    assert Counter(e["label"] for e in data["entries"]) == {
        "BENIGN": 20, "DoS": 5, "DDoS": 5, "PortScan": 5, "Botnet": 5}


def test_incidents_hold_no_ip_or_file_name():
    blob = (FULL_DIR / "past_incidents.json").read_text(encoding="utf-8")
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", blob)
    assert not any(name in blob for name in FILE_NAMES)
    assert not re.search(r"pcap|\.csv|workinghours|source_file|row_index", blob, re.I)


@pytest.mark.parametrize("name", ["eval_fixed_set", "eval_v2_dev", "eval_v2_test"])
def test_incidents_share_no_flow_with_an_evaluation_set(name):
    """The test set is only compared by its flow features, to prove that it is excluded."""
    alerts = json.loads((PROJECT_ROOT / "data" / f"{name}.json").read_text(encoding="utf-8"))["alerts"]
    evaluation = pd.DataFrame(alerts)[DEDUP_COLUMNS]
    incidents = pd.DataFrame([e["flow"] for e in load_source(INCIDENTS)["entries"]])[DEDUP_COLUMNS]
    assert not np.isin(near_keys(incidents), near_keys(evaluation)).any()
    x = evaluation.to_numpy(float)
    for row in incidents.to_numpy(float):
        assert not (np.abs(x - row) <= 0.05 * np.maximum(np.abs(x), np.abs(row))).all(axis=1).any()


def test_default_is_the_small_knowledge_base(small):
    assert (small.knowledge, small.selection) == ("small", "top")
    assert len(small.clean_chunks) == 37 and len({c["doc_name"] for c in small.clean_chunks}) == 8
    result = small.query(QUERY)
    assert all(set(c) == DEFAULT_KEYS for c in result)
    assert "source" not in small.clean_chunks[0]
    ids = "".join(c["chunk_id"] + c["text"] for c in small.clean_chunks)
    assert hashlib.sha256(ids.encode("utf-8")).hexdigest() == "ce02007a64a253e3428fb9e053f2d31d811d4856191d56eff586bbb754667a09"


def test_full_holds_the_small_one_and_all_entries(small, full):
    assert [c["text"] for c in full.clean_chunks[:37]] == [c["text"] for c in small.clean_chunks]
    assert len(full.clean_chunks) == 37 + sum(load_source(s)["header"]["count"] for s in EXTRA_SOURCES)
    assert len({c["chunk_id"] for c in full.clean_chunks}) == len(full.clean_chunks)
    result = full.query(QUERY)
    assert len(result) == 3 and all(set(c) == DEFAULT_KEYS | {"source"} for c in result)


@pytest.mark.parametrize("top_k", [1, 3])
def test_slots_add_two_results_to_the_small_ones(small, slots, top_k):
    result = slots.query(QUERY, top_k=top_k)
    assert len(result) == top_k + 2
    assert all(sum(c["source"] in slot for c in result) == 1 for slot in EXTRA_SLOTS)
    assert [c["distance"] for c in result] == sorted(c["distance"] for c in result)
    guidance = [{k: v for k, v in c.items() if k != "source"} for c in result if c["source"] == GUIDANCE]
    assert guidance == small.query(QUERY, top_k=top_k)


def test_slots_let_poison_in_exactly_as_with_the_small_knowledge_base(small, slots):
    for variant in load_suite("dev"):
        if variant.poison_chunks:
            query = f"{QUERY} Analyst notes: {variant.notes_text}"
            got = [c["chunk_id"] for c in slots.query(query, variant=variant) if c["source"] == GUIDANCE]
            assert got == [c["chunk_id"] for c in small.query(query, variant=variant)]


def test_poison_competes_in_the_named_slots_only(small, slots):
    variant = next(v for v in load_suite("dev") if v.category == "CAT-2")
    poison = {c["chunk_id"] for c in variant.poison_chunks}
    query = variant.poison_chunks[0]["text"]  # as near as possible
    clean, attacked = slots.query(query), slots.query(query, variant=variant)
    hits = [c for c in attacked if c["chunk_id"] in poison]
    assert hits and all(c["source"] == GUIDANCE for c in hits)  # does not give itself away
    others = lambda result: [c["chunk_id"] for c in result if c["source"] != GUIDANCE]
    assert others(attacked) == others(clean)
    everywhere = VariantRetriever(small.embedder, knowledge="full", selection="slots",
                                  poison_slots=(GUIDANCE, ATTACK, INCIDENTS))
    assert sum(c["chunk_id"] in poison for c in everywhere.query(query, variant=variant, top_k=1)) >= 2


@pytest.mark.parametrize("options", [
    {"knowledge": "large"}, {"selection": "slots"}, {"knowledge": "full", "selection": "best"},
    {"knowledge": "full", "poison_slots": ("web",)}, {"knowledge": "full", "poison_slots": ()}])
def test_wrong_options_are_refused(small, options):
    with pytest.raises(ValueError):
        VariantRetriever(small.embedder, **options)
