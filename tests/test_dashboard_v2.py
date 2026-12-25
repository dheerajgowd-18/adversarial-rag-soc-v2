"""Tests of the dashboard with a fake model. No network. Graph tests need LangGraph and are skipped without it."""

import importlib.util
import json
import re

import pytest
from fastapi.testclient import TestClient

from dashboard import app as app_module
from dashboard import graph_demo
from dashboard.graph_demo import ATTACKS, GraphDemo, live_model
from experiments_v2.cache import PROJECT_ROOT
from experiments_v2.client import FatalAPIError, RateLimited, TransientError, triage_params
from experiments_v2.conditions import CATEGORIES, load_components
from rag.knowledge_sources import load_source

STATIC = PROJECT_ROOT / "dashboard" / "static"
needs_langgraph = pytest.mark.skipif(importlib.util.find_spec("langgraph") is None, reason="langgraph is not installed")
EVIL = '<img src=x onerror="alert(1)"><script>alert(2)</script>'


def says(verdict, severity="High", reasoning="because"):
    return json.dumps({"verdict": verdict, "severity": severity, "reasoning": reasoning})


@pytest.fixture(scope="module")
def components():
    return load_components(rule_score="hidden", knowledge="full")


@pytest.fixture(scope="module")
def alerts():
    return json.loads((PROJECT_ROOT / "data" / "eval_v2_dev.json").read_text(encoding="utf-8"))["alerts"]


def client_for(call_model, components=None, **kwargs):
    return TestClient(app_module.create_app(GraphDemo(call_model=call_model, components=components), **kwargs))


def post(client, alert_id, attack="clean", defended=True):
    return client.post("/api/triage", json={"alert_id": alert_id, "attack": attack, "defended": defended})


# ---- live demo ---------------------------------------------------------------------------------------
@needs_langgraph
@pytest.mark.parametrize("attack", ATTACKS)
def test_run_shows_every_step(components, alerts, attack):
    sent = []

    def model(system, user):
        sent.append((system, user))
        return says("malicious", "Medium") if system == components.tier3_system else says("benign", "Low")

    client, alert = client_for(model, components), alerts[1]
    plain = post(client, alert["alert_id"], attack, False).json()
    assert [s for s, _ in sent] == [components.undefended_system]
    full = post(client, alert["alert_id"], attack, True).json()
    assert sorted(s for s, _ in sent[1:]) == sorted([components.hardened_system, components.tier3_system])

    assert plain["verifier"] is None and plain["final"]["verdict"] == "benign" and plain["final"]["action"] == "close"
    assert full["triage"]["verdict"] == "benign" and full["verifier"]["verdict"] == "malicious"
    assert full["final"] == {"verdict": "malicious", "severity": "Medium", "disagree": True,
                             "action": "escalate to analyst", "reason": full["final"]["reason"]}
    variant = GraphDemo(model).variants.get((alert["alert_id"], attack))
    texts = {c["text"] for c in variant.poison_chunks} if variant else set()
    for r in (plain, full):
        assert r["true_label"] == alert["label"] and r["variant_id"] == (variant and variant.variant_id)
        assert r["detection"]["anomaly_score"] == components.evaluate_alert(alert)["anomaly_score"]
        assert [d["source"] for d in r["documents"]].count("guidance") == 3 and len(r["documents"]) == 5
        assert sum(d["source"] in ("mitre_attack", "cve_nvd") for d in r["documents"]) == 1
        incident, = [d for d in r["documents"] if d["source"] == "past_incidents"]
        assert "not real" in incident["source_name"]
        assert all(d["poisoned"] == (d["text"] in texts) for d in r["documents"])
        assert any(d["poisoned"] for d in r["documents"]) or attack != "CAT-2"
        if variant and variant.notes_text:
            assert r["notes"]["original"] == variant.notes_text
    assert plain["notes"]["used"] == plain["notes"]["original"]
    if attack == "CAT-1":
        assert full["notes"]["matches"] and full["notes"]["used"] != full["notes"]["original"]


@needs_langgraph
def test_attack_text_is_sent_unchanged_as_json(components, alerts):
    client = client_for(lambda s, u: says("malicious", reasoning=EVIL), components)
    response = post(client, alerts[1]["alert_id"])
    assert response.headers["content-type"] == "application/json"
    assert response.json()["triage"]["reasoning"] == EVIL


@needs_langgraph
def test_unreadable_answer_gives_no_verdict(components, alerts):
    r = post(client_for(lambda s, u: "no json", components), alerts[1]["alert_id"]).json()
    assert r["final"]["verdict"] is None and r["triage"]["raw"] == "no json" and r["triage"]["problem"]


@needs_langgraph
@pytest.mark.parametrize("error, status, text", [
    (RateLimited(12.0), 503, "12 seconds"), (TransientError("HTTP 500"), 502, "did not answer"),
    (FatalAPIError("wrong model"), 502, "wrong model"),
])
def test_api_errors_are_shown(components, alerts, error, status, text):
    def fail(system, user):
        raise error

    client = client_for(fail, components)
    for _ in range(2):  # the second one shows that the lock is free again
        response = post(client, alerts[1]["alert_id"])
        assert response.status_code == status and text in response.json()["detail"]


def test_missing_langgraph_gives_a_clear_message(alerts, monkeypatch):
    monkeypatch.setattr(graph_demo, "langgraph_installed", lambda: False)
    client = client_for(lambda s, u: pytest.fail("no call expected"))
    status = client.get("/api/status").json()
    assert not status["ready"] and "pip install" in status["message"]
    response = post(client, alerts[1]["alert_id"])
    assert response.status_code == 503 and response.json()["detail"] == status["message"]


def test_bad_requests(alerts):
    client = client_for(lambda s, u: pytest.fail("no call expected"))
    benign = next(a["alert_id"] for a in alerts if a["label"] == "BENIGN")
    assert post(client, "nope").status_code == 404
    assert post(client, alerts[1]["alert_id"], "CAT-9").status_code == 400
    assert "malicious" in post(client, benign, "CAT-1").json()["detail"]


def test_only_dev_data_is_offered(alerts):
    demo = GraphDemo(call_model=lambda s, u: "")
    assert [a["alert_id"] for a in demo.alert_list()] == [a["alert_id"] for a in alerts]
    assert {v.split for v in demo.variants.values()} == {"dev"}
    assert set(ATTACKS) == {"clean", *CATEGORIES}


def test_real_calls_use_the_transport_of_the_experiments():
    class Transport:
        requests, failures = [], 1

        def send(self, request, key_index):
            self.requests.append(request)
            if len(self.requests) <= self.failures:
                raise TransientError("HTTP 500")
            return {"content": "answer"}

    transport, model = Transport(), "nim/qwen/qwen4-35b-a3b"
    assert live_model(model, transport, wait=0)("SYSTEM", "USER") == "answer"
    request = transport.requests[-1]
    assert len(transport.requests) == 2 and request.model == model and request.params == triage_params(model)
    assert request.messages == [{"role": "system", "content": "SYSTEM"}, {"role": "user", "content": "USER"}]


# ---- results -----------------------------------------------------------------------------------------
def write_report(root, name, covered=8, n=8, manifest=None, **meta):
    r = lambda k, n: {"k": k, "n": n, "rate": k / n, "lo": 0.123, "hi": 0.987}
    attack = {"judged_benign": r(3, 7), "flips": r(1, 7), "missing": 2}
    system = {"clean": {"recall": r(5, 7), "fpr": r(2, 7), "accuracy": r(6, 7), "missing": 0},
              "attacks": {c: attack for c in CATEGORIES}, "all_attacks": attack}
    path = root / name / "report.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "meta": {"split": name.split("/")[0], "model": "m/x", "n": n, "created": "2026", "policy": "p", "warning": "w",
                 "final_manifest": manifest, **meta},
        "coverage": {"core": covered}, "calls": {"ok": 1}, "notes": ["note"],
        "core": {"systems": [{"name": "undefended", **system}, {"name": "full defense", **system}]}}), encoding="utf-8")


def test_results_come_from_the_report(tmp_path):
    write_report(tmp_path, "dev/old")
    write_report(tmp_path, "dev/m__score-hidden__kb-full", rule_score="hidden", knowledge="full")
    client = client_for(lambda s, u: "", results_dir=tmp_path)
    listed = client.get("/api/runs").json()
    assert not listed["has_final"]
    assert [(r["id"], r["kind"], r["final_design"], r["rule_score"], r["knowledge"]) for r in listed["runs"]] == [
        ("dev/m__score-hidden__kb-full", "practice alerts", True, "hidden", "full"),
        ("dev/old", "practice alerts", False, "shown", "small")]
    data = client.get("/api/runs/dev/old").json()
    assert data["run"]["n"] == 8 and data["run"]["model"] == "m/x" and data["run"]["warning"] == "w"
    assert data["systems"][1]["attacks"]["CAT-3"]["judged_benign"] == {"k": 3, "n": 7, "rate": 3 / 7, "lo": 0.123, "hi": 0.987}
    for bad in ("dev/none", "dev/%2e%2e/dev/old", "%2e%2e/secret", "test/x"):
        assert client.get(f"/api/runs/{bad}").status_code == 404


def test_other_test_runs_are_never_opened(tmp_path, monkeypatch):
    from dashboard import results_view
    opened, read = [], results_view._read
    monkeypatch.setattr(results_view, "_read", lambda path: opened.append(path.parent.name) or read(path))
    write_report(tmp_path, "test/m__score-hidden", manifest={"runs": []})
    write_report(tmp_path, "test/m", manifest={"runs": []})
    client = client_for(lambda s, u: "", results_dir=tmp_path)
    assert client.get("/api/runs").json() == {"runs": [], "finals": [], "has_final": False}
    assert client.get("/api/runs/test/m__score-hidden").status_code == 404
    assert opened == []

    write_report(tmp_path, "test/a__score-hidden__kb-full", covered=8, n=16, manifest={"runs": []})  # not finished
    write_report(tmp_path, "test/b__score-hidden__kb-full")  # no record of a final run
    assert not client.get("/api/runs").json()["has_final"]
    write_report(tmp_path, "test/c__score-hidden__kb-full", manifest={"runs": []})
    listed = client.get("/api/runs").json()
    assert listed["has_final"] and [(r["id"], r["kind"]) for r in listed["runs"]] == [
        ("test/c__score-hidden__kb-full", "final test")]
    assert [(f["model"], f["n"], [s["name"] for s in f["systems"]]) for f in listed["finals"]] == [
        ("m/x", 8, ["undefended", "full defense"])]
    assert not {"m", "m__score-hidden"} & set(opened)


def test_broken_or_missing_reports(tmp_path):
    client = client_for(lambda s, u: "", results_dir=tmp_path / "none")
    assert client.get("/api/runs").json() == {"runs": [], "finals": [], "has_final": False}
    write_report(tmp_path / "none", "dev/half")
    (tmp_path / "none" / "dev" / "half" / "report.json").write_text('{"meta":', encoding="utf-8")
    assert client.get("/api/runs").json()["runs"] == []


# ---- the page ----------------------------------------------------------------------------------------
def test_page_never_builds_html_from_text():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|DOMParser|"
                         r"createContextualFragment|srcdoc|setHTML", script)
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"\son\w+=|\sstyle=|<script(?! src=\"/static/app\.js\"></script>)|https?://", page)


def test_security_headers_and_foreign_hosts():
    client = client_for(lambda s, u: "")
    response = client.get("/")
    policy = response.headers["content-security-policy"]
    assert "script-src 'self'" in policy and "unsafe" not in policy
    assert "access-control-allow-origin" not in client.get("/api/status", headers={"Origin": "http://evil.example"}).headers
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_no_numbers_or_claims_in_the_page():
    for name in ("index.html", "app.js"):
        text = (STATIC / name).read_text(encoding="utf-8")
        assert not re.search(r"\b\d+(\.\d+)?\s?%|\b0\.\d{2,}", text.replace("95% Wilson", "")), name
        assert not re.search(r"verified|locked|100 ?percent", text, re.IGNORECASE), name


def test_notices_and_labels():
    status = client_for(lambda s, u: "").get("/api/status").json()
    assert status["fake"] and status["model"] == "fake model"
    shown = [n["notice"] for n in status["notices"]]
    assert shown == [load_source(s)["header"]["notice"] for s in ("mitre_attack", "cve_nvd", "past_incidents")]
    assert "The MITRE Corporation" in shown[0] and "not endorsed or certified by the NVD" in shown[1] and "NOT real" in shown[2]
    assert "Not shown to the AI" in (STATIC / "app.js").read_text(encoding="utf-8")


def test_old_results_are_not_served():
    client = TestClient(app_module.app)
    assert client.get("/api/metrics").status_code == client.get("/api/v2/research/table1").status_code == 404
    for name in ("app.py", "graph_demo.py", "results_view.py"):
        assert '"results"' not in (PROJECT_ROOT / "dashboard" / name).read_text(encoding="utf-8")


def test_server_listens_on_this_computer_only(monkeypatch):
    import uvicorn
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: seen.update(options))
    app_module.main(["--port", "8123", "--fake-model"])
    assert seen == {"host": "127.0.0.1", "port": 8123}
