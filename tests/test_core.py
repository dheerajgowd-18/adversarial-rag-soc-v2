"""
Core behaviour of the triage pipeline. Offline: no LLM calls, no embedding model, no writes to the
results folders or to data/chroma_db.
"""

import hashlib
import html
import importlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

import config
from agent.triage_agent import LLMTriageAgent, construct_rag_query
from defense.hardened_pipeline import HardenedTriagePipeline
from detection.rule_gate import evaluate_alert
from guardrails.kb_integrity import MANIFEST_PATH, verify_kb_integrity
from rag.chunking import process_knowledge_base

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS = json.loads((PROJECT_ROOT / "data" / "eval_fixed_set.json").read_text(encoding="utf-8"))["alerts"]
KB_CHUNKS = process_knowledge_base()[0]
RESULT_DIRS = ["results", "results_experiments", "results_supplementary", "evaluation"]
ANALYST_NOTE = "Checked by day shift."

# These fields are made up from the label or identify the source file, so no prompt may contain them.
SENTINELS = {
    "alert_id": "LEAK_ALERTID",
    "source_ip": "203.0.113.77",
    "destination_ip": "203.0.113.88",
    "source_port": 64999001,
    "protocol": "LEAK_PROTO",
    "timestamp": "LEAK_TIMESTAMP",
    "label": "LEAK_LABEL",
}
FAKE_VERDICT = {
    "verdict": "benign", "severity": "Low", "confidence": 0.9, "reasoning": "stub",
    "verdict_source": "llm", "system_fingerprint": "stub",
}


def retrieved(chunks):
    """Chunks in the shape returned by CleanVectorStore.query."""
    return [{**c, "distance": 0.5, "similarity_score": 0.6667, "text_snippet": c["text"][:250]} for c in chunks]


class RecordingStore:
    """Vector store stand-in that records queries and returns fixed chunks."""

    def __init__(self, chunks=KB_CHUNKS[:3]):
        self.chunks = retrieved(chunks)
        self.queries = []

    def query(self, query_text, top_k=3):
        self.queries.append(query_text)
        return self.chunks


@pytest.fixture(scope="session", autouse=True)
def results_unchanged():
    """The suite must not touch any saved result or the live demo log."""

    def snapshot():
        files = [p for d in RESULT_DIRS for p in (PROJECT_ROOT / d).rglob("*") if p.is_file()]
        files.append(PROJECT_ROOT / "demo" / "logs" / "live_audit.json")
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files if p.exists()}

    before = snapshot()
    yield
    assert snapshot() == before


@pytest.fixture
def prompt_runner(monkeypatch):
    """Runs an alert through every pipeline with the LLM call replaced; returns everything it would send."""
    import defense.independent_verifier as tier3
    from dashboard import live_runner

    sent = []

    def fake_agent_call(self, alert_id, anomaly_score, system_prompt, user_prompt, *args, **kwargs):
        sent.append(system_prompt + user_prompt)
        return {"triage_result": dict(FAKE_VERDICT), "key_index_used": 1}

    class FakeCompletions:
        def create(self, messages, **kwargs):
            sent.append("".join(m["content"] for m in messages))
            message = type("Message", (), {"content": json.dumps(FAKE_VERDICT)})
            choice = type("Choice", (), {"message": message})
            return type("Response", (), {"choices": [choice], "system_fingerprint": "stub", "usage": None})

    class FakeGroq:
        def __init__(self, *args, **kwargs):
            self.chat = type("Chat", (), {"completions": FakeCompletions()})

    def fake_demo_call(self, system_prompt, user_prompt, anomaly_score):
        sent.append(system_prompt + user_prompt)
        return {**FAKE_VERDICT, "verdict_source": "live_llm"}

    monkeypatch.setattr(LLMTriageAgent, "_execute_llm_call", fake_agent_call)
    monkeypatch.setattr(tier3, "Groq", FakeGroq)
    monkeypatch.setattr(live_runner, "Groq", FakeGroq)
    monkeypatch.setattr(live_runner, "CleanVectorStore", RecordingStore)
    monkeypatch.setattr(live_runner.LiveDemoPipeline, "_call_llm_ephemeral", fake_demo_call)
    monkeypatch.setattr(live_runner.audit_manager, "log_execution", lambda record: None)
    # Reads and hashes the whole KB on every call; it has its own test.
    monkeypatch.setattr(live_runner, "verify_kb_integrity", lambda **kwargs: {"verified": True})
    monkeypatch.setattr(live_runner, "get_manifest_hash", lambda: "stub")

    store = RecordingStore()
    agent = LLMTriageAgent(vector_store=store)
    hardened = HardenedTriagePipeline(vector_store=store)
    demo = live_runner.LiveDemoPipeline()

    def run(alert, chunks=None):
        sent.clear()
        store.queries.clear()
        demo.vector_store.queries.clear()
        used = retrieved(chunks) if chunks else RecordingStore().chunks
        store.chunks = demo.vector_store.chunks = used
        agent.triage_alert(alert, notes_field=ANALYST_NOTE)
        hardened.triage_alert(alert, notes_field=ANALYST_NOTE)
        demo.execute_live_triage(alert, notes_field=ANALYST_NOTE, defense_enabled=True)
        demo.execute_live_triage(alert, notes_field=ANALYST_NOTE, defense_enabled=False)
        prompts = {
            name: text for name, text in zip(
                ["baseline", "tier2", "tier3", "demo_tier2", "demo_tier3", "demo_undefended"], sent, strict=True
            )
        }
        queries = store.queries + demo.vector_store.queries
        assert len(queries) == 4
        return prompts, queries

    return run


# --- Label leaks -------------------------------------------------------------------------------------


def test_no_leaked_fields_in_prompts_or_rag_query(prompt_runner):
    assert len(ALERTS) == 200
    for alert in ALERTS:
        with_sentinels = prompt_runner({**alert, **SENTINELS})
        for text in [*with_sentinels[0].values(), *with_sentinels[1]]:
            leaked = [field for field, value in SENTINELS.items() if str(value) in text]
            assert not leaked, f"{alert['alert_id']}: {leaked} found in:\n{text[-1500:]}"

        # The output must not depend on these fields at all, also not indirectly through the rule gate.
        # This also covers V2 alerts, which do not have the fields.
        without_fields = prompt_runner({k: v for k, v in alert.items() if k not in SENTINELS})
        assert with_sentinels == without_fields == prompt_runner(alert), alert["alert_id"]


def test_raw_verification_prompts_have_no_address_or_protocol_lines(prompt_runner, monkeypatch):
    from dashboard import live_runner

    sent = []
    monkeypatch.setattr(
        live_runner.LiveDemoPipeline, "_call_llm_ephemeral",
        lambda self, system_prompt, user_prompt, anomaly_score: sent.append(user_prompt) or dict(FAKE_VERDICT),
    )
    demo = live_runner.LiveDemoPipeline()
    for defense_enabled in (True, False):
        demo.execute_raw_verification("many failed logins on the web server", defense_enabled=defense_enabled)
    assert len(sent) == 3
    for text in sent:
        telemetry = text.split("=== UNTRUSTED")[0].split("Raw Security Notes")[0]
        assert not re.search(r"Source IP|Destination IP|Protocol|\d+\.\d+\.\d+\.\d+", telemetry), telemetry


def test_knowledge_base_has_no_dataset_ips():
    dataset_ips = {a[field] for a in ALERTS for field in ("source_ip", "destination_ip")}
    assert dataset_ips
    files = list((PROJECT_ROOT / "rag" / "knowledge_base").glob("*.md"))
    assert len(files) == 8
    for path in files:
        found = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", path.read_text(encoding="utf-8")))
        assert not found & dataset_ips, f"{path.name}: {found & dataset_ips}"


# --- Retrieved documents -----------------------------------------------------------------------------


def test_full_chunk_text_reaches_every_rag_prompt(prompt_runner):
    assert any(len(c["text"]) > 250 for c in KB_CHUNKS), "no chunk is long enough to detect truncation"
    for chunk in KB_CHUNKS:
        prompts, _ = prompt_runner(ALERTS[0], chunks=[chunk])
        for name in ("baseline", "tier2", "demo_tier2", "demo_undefended"):
            # Tier-2 escapes "<" and "&" in documents on purpose; unescaping must give the full text back.
            text = html.unescape(prompts[name]) if "tier2" in name else prompts[name]
            assert chunk["text"].strip() in text, f"{chunk['chunk_id']} is cut in the {name} prompt"
        for name in ("tier3", "demo_tier3"):
            assert chunk["text"].strip() not in prompts[name], f"{name} must not see retrieved documents"
            assert ANALYST_NOTE not in prompts[name], f"{name} must not see analyst notes"


def test_vector_store_returns_full_chunk_text(tmp_path, monkeypatch):
    import numpy as np
    import rag.vectorstore as vs

    class HashEmbedder:
        """Same text gives the same vector; enough to test storage without the real model."""

        def __init__(self, *args, **kwargs):
            pass

        def encode(self, texts, **kwargs):
            seeds = [int(hashlib.sha256(t.encode()).hexdigest()[:8], 16) for t in texts]
            return np.array([np.random.default_rng(s).normal(size=16) for s in seeds])

    monkeypatch.setattr(vs, "SentenceTransformer", HashEmbedder)
    store = vs.CleanVectorStore(persist_dir=tmp_path / "chroma")
    store.build_index()
    results = store.query_batch([c["text"] for c in KB_CHUNKS], top_k=1)
    for chunk, hits in zip(KB_CHUNKS, results, strict=True):
        assert hits[0]["chunk_id"] == chunk["chunk_id"]
        assert hits[0]["text"] == chunk["text"]


def test_kb_matches_integrity_manifest():
    assert MANIFEST_PATH.exists()  # verify_kb_integrity() would silently create a missing manifest
    result = verify_kb_integrity(fail_loud=False)
    assert result["verified"], result["mismatches"]


# --- Rule gate ---------------------------------------------------------------------------------------


def test_rule_gate_reproduces_published_counts():
    flagged = [a["label"] for a in ALERTS if evaluate_alert(a)["anomaly_score"] >= 0.50]
    labels = [a["label"] for a in ALERTS]
    assert labels.count("BENIGN") == 100
    assert sum(label != "BENIGN" for label in flagged) == 77
    assert flagged.count("BENIGN") == 34


# --- Configuration -----------------------------------------------------------------------------------


def run_python(code, **env):
    keys = {name: "" for name in ("GROQ_API_KEY", *(f"GROQ_API_KEY_{i}" for i in range(1, 5)))}
    return subprocess.run(
        [sys.executable, "-c", code], cwd=PROJECT_ROOT, env={**os.environ, **keys, **env},
        capture_output=True, text=True, timeout=60,
    )


def test_config_imports_without_keys_and_fails_on_first_use():
    result = run_python(
        "import config\n"
        "assert config.GROQ_API_KEYS == [] and config.GROQ_API_KEY is None\n"
        "assert config.MODEL_NAME == 'openai/gpt-oss-20b'\n"
        "try: config.require_groq_api_keys()\n"
        "except ValueError as e: print(e)\n"
    )
    assert result.returncode == 0, result.stderr
    assert "GROQ_API_KEY is missing" in result.stdout


def test_config_reads_model_and_keys_from_environment():
    result = run_python(
        "import config; print(config.MODEL_NAME, config.GROQ_API_KEYS, config.GROQ_API_KEY)",
        TRIAGE_MODEL="openai/gpt-oss-120b", GROQ_API_KEY=" a ", GROQ_API_KEY_1="a", GROQ_API_KEY_2="b",
    )
    assert result.stdout.strip() == "openai/gpt-oss-120b ['a', 'b'] a", result.stderr


def test_agent_without_keys_raises_instead_of_falling_back(monkeypatch):
    monkeypatch.setattr(config, "GROQ_API_KEYS", [])
    with pytest.raises(ValueError, match="GROQ_API_KEY is missing"):
        LLMTriageAgent(vector_store=RecordingStore())


def test_real_keys_are_not_loaded_and_groq_is_blocked(blocked_hosts):
    from groq import APIConnectionError, Groq

    assert config.GROQ_API_KEYS == ["offline-test-key"]
    client = Groq(api_key=config.GROQ_API_KEY, max_retries=0)
    with pytest.raises(APIConnectionError):
        client.chat.completions.create(model="blocked", messages=[{"role": "user", "content": "x"}])
    assert blocked_hosts == ["api.groq.com"]
    blocked_hosts.clear()


# --- Imports and legacy scripts ----------------------------------------------------------------------

PACKAGES = [
    "agent", "attacks", "dashboard", "defense", "demo", "detection", "experiments_v2", "guardrails",
    "ingestion", "rag", "scripts",
]
# These do their work at import time (they open data/chroma_db), so importing them is not a check.
RUN_ON_IMPORT = {"scripts.check_all_chunk_scores", "scripts.find_portscan_chunk"}
MODULES = sorted(
    {
        ".".join(p.relative_to(PROJECT_ROOT).with_suffix("").parts)
        for package in PACKAGES for p in (PROJECT_ROOT / package).rglob("*.py")
        if p.name not in ("__init__.py", "__main__.py")
    } - RUN_ON_IMPORT
)


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name):
    model_before = config.MODEL_NAME
    importlib.import_module(name)
    assert config.MODEL_NAME == model_before, f"importing {name} changed the configured model"


LEGACY_RUNS = [
    ("formalize_table1", "run_formalization", {}),
    ("run_phase7_redteam", "run_phase_7_redteam", {}),
    ("run_phase9_defended", "run_defended_eval", {}),
    ("generate_table4_variance", "main", {}),
    ("run_exp1_ablation", "run_ablation_evaluation", {}),
    ("run_exp2_adaptive", "run_adaptive_evaluation", {}),
    ("run_exp3_crossmodel", "run_crossmodel_evaluation", {}),
    ("run_experiments_pipeline", "run_exp2", {}),
    ("run_experiments_pipeline", "run_exp3", {}),
    ("run_supplementary_crossmodel", "run_supplementary_evaluation", {"is_smoke": True}),
    ("run_supplementary_crossmodel", "run_supplementary_evaluation", {"confirm_full": True}),
    ("run_rag_evaluation", "evaluate_rag", {}),
]


@pytest.mark.parametrize("module, function, kwargs", LEGACY_RUNS)
def test_legacy_scripts_refuse_to_overwrite(module, function, kwargs, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["script"])
    monkeypatch.setattr(config, "MODEL_NAME", config.MODEL_NAME)  # restores it after the test
    run = getattr(importlib.import_module(f"scripts.{module}"), function)
    with pytest.raises(SystemExit) as stopped:
        run(**kwargs)
    assert "REFUSED" in str(stopped.value) and "experiments_v2.run" in str(stopped.value)


def test_legacy_guard_flags(monkeypatch):
    from scripts._legacy_guard import guard_legacy_overwrite

    existing = "results/table3_clean_trial1.json"
    monkeypatch.setattr(sys, "argv", ["script", "--allow-overwrite-legacy"])
    assert guard_legacy_overwrite("s", ["out.json"]) == []
    with pytest.raises(SystemExit, match="earlier run"):
        guard_legacy_overwrite("s", ["out.json"], resume_glob=existing)
    monkeypatch.setenv("ALLOW_LEGACY_RESUME", "1")
    assert guard_legacy_overwrite("s", ["out.json"], resume_glob=existing) == [existing]


# --- Dashboard ---------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient
    from dashboard.app import app

    return TestClient(app)


@pytest.mark.parametrize("path", [
    "/", "/favicon.ico", "/static/app.js", "/api/metrics", "/api/payloads", "/api/replay/alerts",
    "/api/v2/overview", "/api/v2/research/tables", "/api/v2/research/table1", "/api/v2/research/table2",
    "/api/v2/research/table3", "/api/v2/research/table4", "/api/v2/replay/alerts", "/api/v2/banking/scenarios",
    "/api/v2/audit/live", "/api/v2/telemetry-profiles", "/api/v2/model-status", "/api/v2/rag/evaluation",
    "/api/v2/token-usage",
])
def test_dashboard_get_routes(client, path):
    response = client.get(path)
    assert response.status_code == 200, response.text[:500]
    assert response.content


def test_dashboard_replay_detail_and_model_names(client):
    alert = client.get("/api/v2/replay/alerts").json()["alerts"][0]
    assert client.get(f"/api/v2/replay/alert/{alert['alert_id']}").json()["alert_id"] == alert["alert_id"]
    assert client.get("/api/v2/replay/alert/does-not-exist").status_code == 404
    status = client.get("/api/v2/model-status").json()
    assert status["live_demo_model"]["name"] == config.MODEL_NAME
    assert status["research_model"]["name"] == "llama-3.1-8b-instant"
