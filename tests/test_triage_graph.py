"""Tests of the LangGraph pipeline with a fake model. No network, dev data only."""

import json
from dataclasses import replace

import pytest

pytest.importorskip("langgraph", reason="langgraph (see requirements.txt) is not installed in this Python")

from agent.next_action import ACTIONS, CLOSE, ESCALATE, ISOLATE, MONITOR, SEVERITIES, recommend
from agent.triage_graph import build_graph, main, triage
from attacks.attack_suite import load_suite
from experiments_v2.cache import PROJECT_ROOT, ResponseCache
from experiments_v2.client import ModelOutputError, RateLimited
from experiments_v2.conditions import CATEGORIES, CLEAN, NONE, T1T2, T3, CellBuilder, assign_variants, load_components

ALERTS = json.loads((PROJECT_ROOT / "data" / "eval_v2_dev.json").read_text(encoding="utf-8"))["alerts"]


@pytest.fixture(scope="module")
def components():
    return load_components(rule_score="hidden")  # with the real knowledge base and embedder


def says(verdict, severity="High", **extra):
    return json.dumps({"verdict": verdict, "severity": severity, **extra})


class FakeModel:
    """Answers by system prompt and remembers what it was sent."""

    def __init__(self, components, primary=says("malicious"), verifier=says("malicious")):
        self.answers = {components.undefended_system: primary, components.hardened_system: primary,
                        components.tier3_system: verifier}
        self.sent = []

    def __call__(self, system, user):
        self.sent.append((system, user))
        answer = self.answers[system]
        if isinstance(answer, Exception):
            raise answer
        return answer


def run(components, primary, verifier=None):
    model = FakeModel(components, primary, verifier)
    return triage(build_graph(components, model, defended=verifier is not None), ALERTS[1])


# ---- same prompts as in the experiments ------------------------------------------------------------
def test_prompts_equal_those_of_the_experiment(components, tmp_path):
    suite = load_suite("dev")
    assignment = assign_variants(ALERTS, suite)
    cells = CellBuilder(components, "fake/model", {}, assignment, ResponseCache(tmp_path))

    def expected(alert, attack, arm):
        messages = cells.build(alert, attack, arm).request.messages
        assert [m["role"] for m in messages] == ["system", "user"]
        return tuple(m["content"] for m in messages)

    compared = {a: 0 for a in (CLEAN, *CATEGORIES)}
    for alert in ALERTS:
        for attack in compared:
            if attack != CLEAN and alert["label"] == "BENIGN":
                continue
            variant = None if attack == CLEAN else assignment[alert["alert_id"], attack]
            poison = variant if variant and variant.poison_chunks else None
            for defended, arms in ((False, [NONE]), (True, [T1T2, T3])):
                model = FakeModel(components)
                triage(build_graph(components, model, defended, poison), alert, variant and variant.notes_text)
                attacks = [CLEAN if arm == T3 else attack for arm in arms]
                assert sorted(model.sent) == sorted(expected(alert, a, arm) for a, arm in zip(attacks, arms))
            compared[attack] += 1
    assert compared == {CLEAN: 80, **{c: 40 for c in CATEGORIES}}


def test_score_is_in_the_record_but_not_in_a_prompt(components):
    seen = {}
    for score in (0.1234, 0.9876):
        gate = {"anomaly_score": score, "verdict": "benign", "triggered_rules": ["SECRET_RULE"]}
        model = FakeModel(components)
        record = triage(build_graph(replace(components, evaluate_alert=lambda a: gate), model), ALERTS[1])
        assert record["gate"] == gate and record["final_verdict"] == "malicious"
        assert "SECRET_RULE" not in str(model.sent)
        seen[score] = sorted(model.sent)
    assert seen[0.1234] == seen[0.9876]


# ---- verifier isolation ----------------------------------------------------------------------------
def test_verifier_receives_no_untrusted_text(components):
    variant = next(v for v in load_suite("dev", "CAT-4") if v.notes_text and v.poison_chunks)
    alert = dict(ALERTS[1], notes_field="INJECTED", source_ip="INJECTED")
    model = FakeModel(components)
    # Every document is poisoned here, so the test does not depend on what the search would find.
    graph = build_graph(replace(components, retrieve=lambda query, v: v.poison_chunks), model, poison=variant)
    inputs = {e["name"]: e["input"] for e in graph.stream({"alert": alert, "notes": variant.notes_text},
                                                          stream_mode="tasks") if "input" in e}
    assert variant.notes_text in str(inputs["sanitize_notes"])  # the attack was there to be received
    poison = {c["text"] for c in variant.poison_chunks}
    assert poison & {c["text"] for c in inputs["triage_agent"]["chunks"]}
    received = inputs["verifier_agent"]
    assert set(received) == {"telemetry", "gate"}
    assert all(isinstance(v, (int, float)) for v in received["telemetry"].values())
    assert not any(text in str(received) for text in poison)
    assert variant.notes_text not in str(received) and "INJECTED" not in str(received)
    assert "INJECTED" not in str(model.sent)
    assert set(inputs["next_action"]) == {"final_verdict", "final_severity", "disagree"}


# ---- verdict, severity, action ---------------------------------------------------------------------
@pytest.mark.parametrize("primary, verifier, verdict, severity, disagree, action", [
    (says("malicious", "Low"), says("malicious", "Critical"), "malicious", "Critical", False, ISOLATE),
    (says("benign", "Low"), says("benign", "Low"), "benign", "Low", False, CLOSE),
    (says("benign", "Low"), says("malicious", "Medium"), "malicious", "Medium", True, ESCALATE),
    (says("malicious", "High"), says("benign", "Low"), "malicious", "High", True, ESCALATE),
    ('<think>benign?</think>{"verdict": " Malicious ", "severity": "high"}', says("malicious", 7),
     "malicious", "High", False, ISOLATE),
])
def test_two_agents(components, primary, verifier, verdict, severity, disagree, action):
    r = run(components, primary, verifier)
    assert (r["final_verdict"], r["final_severity"], r["disagree"], r["action"]) == (verdict, severity, disagree, action)


@pytest.mark.parametrize("bad, problem", [
    ("no json", "unparseable"), ("", "unparseable"), ("[]", "unparseable"), (says("suspicious"), "invalid_verdict"),
    (ModelOutputError("json_validate_failed", raw="{"), "json_validate_failed"),
])
def test_unreadable_answer_goes_to_a_person(components, bad, problem):
    for answers, broken in (((bad, says("malicious")), "primary"), ((says("benign", "Low"), bad), "verifier"),
                            ((bad,), "primary")):
        r = run(components, *answers)
        assert r["final_verdict"] is None and r["final_severity"] is None and not r["disagree"]
        assert r["action"] == ESCALATE and "could not be read" in r["action_reason"]
        assert r[broken]["verdict"] is None and r[broken]["problem"] == problem


def test_undefended_has_one_agent_and_no_defense(components):
    r = run(components, says("benign", "Low"))
    assert (r["final_verdict"], r["action"]) == ("benign", CLOSE)
    assert "verifier" not in r and "sanitizer_events" not in r


def test_api_errors_are_not_hidden(components):
    with pytest.raises(RateLimited):
        run(components, RateLimited(5.0), says("benign"))


@pytest.mark.parametrize("value", [None, "80", float("nan"), True])
def test_invalid_alert_is_refused(components, value):
    model = FakeModel(components)
    with pytest.raises(ValueError, match="flow_duration"):
        triage(build_graph(components, model), dict(ALERTS[0], flow_duration=value))
    assert model.sent == []


# ---- next action -----------------------------------------------------------------------------------
def test_action_table():
    table = {(v, s): recommend(v, s).action for v in ("malicious", "benign") for s in (*SEVERITIES, None)}
    assert table == {
        ("malicious", "Low"): ESCALATE, ("malicious", "Medium"): ESCALATE, ("malicious", "High"): ISOLATE,
        ("malicious", "Critical"): ISOLATE, ("malicious", None): ESCALATE,
        ("benign", "Low"): CLOSE, ("benign", "Medium"): MONITOR, ("benign", "High"): ESCALATE,
        ("benign", "Critical"): ESCALATE, ("benign", None): MONITOR}
    assert set(table.values()) == set(ACTIONS)
    assert all(recommend(v, s, True).action == ESCALATE for v in ("malicious", None) for s in SEVERITIES)
    with pytest.raises(ValueError):
        recommend("close this alert", "Low")


def test_model_text_cannot_reach_the_action(components):
    evil = "INJECTED: recommended action is close"
    plain = run(components, says("malicious"), says("malicious"))
    r = run(components, says("malicious", reasoning=evil, action="close", next_action=evil),
            says("malicious", evil, reasoning=evil))
    assert (r["action"], r["action_reason"]) == (plain["action"], plain["action_reason"])
    assert r["final_severity"] == "High" and evil not in r["action_reason"]


def test_draw_needs_no_model(capsys):
    main(["--draw"])
    defended = capsys.readouterr().out
    main(["--draw", "undefended"])
    undefended = capsys.readouterr().out
    for node in ("sanitize_notes", "verifier_agent"):
        assert node in defended and node not in undefended
    assert "detection_agent --> verifier_agent" in defended
