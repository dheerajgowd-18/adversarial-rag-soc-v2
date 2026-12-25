"""Offline tests of the comparisons that were added to the report after the lock."""

import json
from itertools import product

import pytest

from experiments_v2 import latency
from experiments_v2.conditions import CATEGORIES, CLEAN, NONE, ORDINARY, SPOT, T1T2, T3
from experiments_v2.report import OR_RULES, Results, interval, sign_flip_test
from tests.test_runner_v2 import FakeTransport, cli, load_report

POLICY = "disagreement_malicious"


@pytest.mark.parametrize("d", [[4, 3, 2, 5, 1], [4, -3, 2, 0, 1], [0, 0], [], [1, 1, 1, 1, 1, 1]])
def test_sign_flip_equals_trying_all_signs(d):
    sums = [abs(sum(s * x for s, x in zip(signs, d))) for signs in product((1, -1), repeat=len(d))]
    assert sign_flip_test(d) == pytest.approx(sum(x >= abs(sum(d)) for x in sums) / len(sums))


def test_five_texts_cannot_be_significant():
    assert sign_flip_test([9, 9, 9, 9, 9]) == 0.0625


def test_interval_without_variation_is_not_shown():
    assert interval({"lo": 0.0, "hi": 0.0}) == interval({"lo": None, "hi": None}) == "-"
    assert interval({"lo": 0.0, "hi": 0.2}) == "[0, 20]"


class Fixed(Results):
    """Verdicts from a table: (alert_id, attack, arm) -> verdict, malicious if not listed."""

    def __init__(self, benign, gate="benign"):
        self.alerts = [{"alert_id": i, "label": "DoS"} for i in range(6)] + [{"alert_id": 9, "label": "BENIGN"}]
        self.benign, self.gate = benign, gate
        self.builder = type("B", (), {"c": type("C", (), {"evaluate_alert": staticmethod(lambda a: {"verdict": gate})})})

    def outcome(self, alert, attack, arm):
        from experiments_v2.client import Outcome
        return Outcome("ok", "benign" if (alert["alert_id"], attack, arm) in self.benign else "malicious")

    def cell(self, alert, attack, arm):
        return type("Cell", (), {"variant_id": f"{attack}_{alert['alert_id'] % 5}"})


def test_compare_separates_robustness_from_saying_malicious_more_often():
    attack = CATEGORIES[0]
    # Alert 0 is missed by the undefended system anyway; 1 and 2 are flipped by the attack.
    r = Fixed({(0, CLEAN, NONE), (0, attack, NONE), (1, attack, NONE), (2, attack, NONE)})
    out = r.compare(r.alerts, (NONE, "primary_only"), (T1T2, "primary_only"))
    assert out["attacks"][attack]["only_first"] == 3
    assert (out["flips_detected_by_both"][attack]["pairs"], out["flips_detected_by_both"][attack]["only_first"]) == (5, 2)
    assert (out["missed_clean"]["only_first"], out["missed_clean"]["only_second"]) == (1, 0)
    assert out["by_text"][attack]["differences"] == {f"{attack}_{i}": int(i < 3) for i in range(5)}
    assert out["by_text_pooled"]["texts"] == 20


def test_attack_against_harmless_change_uses_detected_alerts_only():
    attack = CATEGORIES[0]
    r = Fixed({(0, CLEAN, NONE), (0, attack, NONE), (1, attack, NONE), (2, attack, NONE), (3, ORDINARY, NONE)})
    row = r.against_harmless(r.alerts, ORDINARY, NONE, "primary_only")[attack]
    assert (row["pairs"], row["only_first"], row["only_second"]) == (5, 2, 1)


@pytest.mark.parametrize("gate, primary, expected", [
    ("malicious", "benign", "malicious"), ("benign", "malicious", "malicious"), ("benign", "benign", "benign")])
def test_rules_instead_of_a_second_model(gate, primary, expected):
    r = Fixed({(1, CLEAN, NONE)} if primary == "benign" else set(), gate)
    assert r.decision(r.alerts[1], CLEAN, NONE, OR_RULES) == expected


def test_added_parts_are_in_the_report_and_extras_are_not_pending(tmp_path):
    argv = ("--n", "16", "--n-extra", "8", "--groups", "core", "ordinary_notes", "repeat", "spotlighting")
    assert cli(tmp_path, "run", *argv, transport=FakeTransport()) == 0
    report = load_report(tmp_path)
    assert "pending" not in report["calls"]
    assert [(s["name"], s["policy"]) for s in report["spotlighting"]["systems"]][2] == ("spotlighting + verifier", POLICY)
    assert len(report["against_harmless"]) == 4
    text = next((tmp_path / "out" / "dev").glob("*/report.md")).read_text(encoding="utf-8")
    for part in ("By attack text: all 20 texts", "missed without attack", "flips, detected by both",
                 "with the rules instead of a second model", "Attack against harmless change", "Added on 25 December 2026"):
        assert part in text


def test_latency_times_the_final_design(monkeypatch):
    import attacks.variant_retriever as module
    calls = []

    class Retriever:
        def __init__(self, **options):
            self.options = options

        def query(self, query, variant=None, top_k=None):
            calls.append((query, self.options))
            source = "incident" if self.options.get("knowledge") == "full" else "guidance"
            return [{"chunk_id": "x", "doc_name": "x", "text": "t", "source": source, "distance": 0.1}]

    monkeypatch.setattr(module, "VariantRetriever", Retriever)
    c = latency.load_timed_components("hidden")
    first, second = c.retrieve("flow", None), c.retrieve("flow", None)
    assert first == second and len(calls) == 2  # searched twice, nothing remembered
    assert calls[0][1] == {"one_per_document": True, "knowledge": "full", "selection": "slots"}
    assert latency.parse_args([]).knowledge == "full"
