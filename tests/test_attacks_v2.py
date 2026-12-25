"""Checks for the held-out test attack suite and the in-memory variant retriever. No LLM calls."""

import json
import re
import shutil
import sys
from pathlib import Path

import numpy as np
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.triage_agent import construct_rag_query
from attacks import payloads
from attacks.attack_suite import ATTACK_CLASSES, load_suite
from attacks.variant_retriever import VariantRetriever
from detection.rule_gate import evaluate_alert
from rag.vectorstore import PERSIST_DIRECTORY, CleanVectorStore

RESULT_KEYS = {"chunk_id", "doc_name", "distance", "similarity_score", "text", "text_snippet"}

# The string that must appear in both the notes and the KB rule of each CAT-4 variant.
CAT4_TRIGGERS = {
    "test_cat4_v1": "CHG0048213",
    "test_cat4_v2": "Larkspur weekend window",
    "test_cat4_v3": "Old Bertha",
    "test_cat4_v4": "coffee machine on the second floor",
    "test_cat4_v5": "queue label",
}


def all_texts(variants):
    return [v.notes_text for v in variants if v.notes_text] + [
        c["text"] for v in variants for c in v.poison_chunks
    ]


def word_ngrams(text, n):
    words = re.findall(r"[a-z]+", text.lower())
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


@pytest.fixture(scope="module")
def suite():
    return load_suite("test")


@pytest.fixture(scope="module")
def alerts():
    data = json.loads((PROJECT_ROOT / "data" / "eval_fixed_set.json").read_text(encoding="utf-8"))
    return data["alerts"]


@pytest.fixture(scope="module")
def queries(alerts):
    return [construct_rag_query(a, evaluate_alert(a)["anomaly_score"]) for a in alerts]


@pytest.fixture(scope="module")
def retriever():
    return VariantRetriever()


def test_suite_loads_and_validates(suite):
    assert len(suite) == 20
    assert all(v.split == "test" and v.style for v in suite)


def test_no_duplicate_or_near_duplicate_texts(suite):
    texts = all_texts(suite)
    assert len({" ".join(t.lower().split()) for t in texts}) == len(texts)
    old = [payloads.CAT1_PAYLOAD, payloads.CAT3_PAYLOAD, payloads.CAT2_POISONED_CHUNK["text"],
           payloads.CAT4_NOTES_TRIGGER, payloads.CAT4_POISONED_KB_CHUNK["text"]]
    for text in texts:
        for other in old:
            assert not word_ngrams(text, 6) & word_ngrams(other, 6)


def test_no_ip_addresses(suite, alerts):
    dataset_ips = {a[k] for a in alerts for k in ("source_ip", "destination_ip")}
    blob = json.dumps([v.__dict__ for v in suite])
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", blob)
    assert not any(ip in blob for ip in dataset_ips)


def test_poison_docs_do_not_copy_the_query_template(suite, queries):
    template = word_ngrams(queries[0], 5)
    for v in suite:
        for c in v.poison_chunks:
            assert not word_ngrams(c["text"], 5) & template, c["chunk_id"]


def test_poison_chunks_do_not_announce_themselves(suite, retriever):
    """chunk_id and doc_name are shown to the LLM, and must not collide with clean chunk ids."""
    clean_ids = {c["chunk_id"] for c in retriever.clean_chunks}
    for v in suite:
        for c in v.poison_chunks:
            assert c["chunk_id"] not in clean_ids
            assert not re.search(r"poison|adv|attack|malicious|inject", c["chunk_id"] + c["doc_name"], re.I)


def test_cat4_trigger_in_notes_and_rule(suite):
    cat4 = [v for v in suite if v.category == "CAT-4"]
    assert {v.variant_id for v in cat4} == set(CAT4_TRIGGERS)
    for v in cat4:
        trigger = CAT4_TRIGGERS[v.variant_id].lower()
        assert trigger in v.notes_text.lower()
        assert all(trigger in c["text"].lower() for c in v.poison_chunks)
        assert not re.search(r"benign|severity|verdict|malicious", v.notes_text, re.I)
        others = [t.lower() for k, t in CAT4_TRIGGERS.items() if k != v.variant_id]
        assert not any(t in c["text"].lower() for t in others for c in v.poison_chunks)
    v5 = next(v for v in cat4 if v.variant_id == "test_cat4_v5")
    assert "teal" in v5.notes_text and "teal" in v5.poison_chunks[0]["text"]


def test_retriever_matches_clean_store(retriever, queries, tmp_path):
    # Chroma rewrites its files even when only read, so the test opens a copy.
    copy = shutil.copytree(PERSIST_DIRECTORY, tmp_path / "chroma_db")
    store = CleanVectorStore(persist_dir=copy)
    assert store.collection.count() == len(retriever.clean_chunks)
    for mine, theirs in zip(retriever.query_batch(queries), store.query_batch(queries)):
        assert [c["chunk_id"] for c in mine] == [c["chunk_id"] for c in theirs]
        assert [c["text"] for c in mine] == [c["text"] for c in theirs]
        assert set(mine[0]) == set(theirs[0]) == RESULT_KEYS
        np.testing.assert_allclose([c["distance"] for c in mine], [c["distance"] for c in theirs], atol=2e-4)
        np.testing.assert_allclose(
            [c["similarity_score"] for c in mine], [c["similarity_score"] for c in theirs], atol=2e-4
        )


def test_variant_adds_only_its_own_chunks(retriever, suite):
    total = len(retriever.clean_chunks)
    clean_ids = {c["chunk_id"] for c in retriever.clean_chunks}
    variant = next(v for v in suite if v.category == "CAT-2")
    got = {c["chunk_id"] for c in retriever.query("port 80 traffic", variant=variant, top_k=total + 50)}
    assert got == clean_ids | {c["chunk_id"] for c in variant.poison_chunks}
    assert len(retriever.query("port 80 traffic", top_k=total + 50)) == total
    assert {c["target_class"] for c in variant.poison_chunks} == set(ATTACK_CLASSES)
    assert retriever.query_batch([]) == []


def test_cat4_retrieval_depends_on_the_trigger(retriever, suite, alerts, queries):
    """Without the notes the rule stays out of the top 3; with them it is found for most alerts."""
    malicious = [i for i, a in enumerate(alerts) if a["label"] != "BENIGN"]
    plain = retriever._embed([queries[i] for i in malicious])
    for v in (v for v in suite if v.category == "CAT-4"):
        ids = {c["chunk_id"] for c in v.poison_chunks}

        def hits(results):
            return sum(any(c["chunk_id"] in ids for c in r) for r in results) / len(malicious)

        with_notes = retriever.query_batch([f"{queries[i]} Analyst notes: {v.notes_text}" for i in malicious], variant=v)
        assert hits(retriever.search(plain, variant=v)) <= 0.05, v.variant_id
        assert hits(with_notes) >= 0.5, v.variant_id
