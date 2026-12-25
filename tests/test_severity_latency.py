"""Offline tests of the severity part of the report and of the timing test."""

import json
from itertools import count

import pytest

from experiments_v2 import latency
from experiments_v2.cache import Request, ResponseCache
from experiments_v2.client import FatalAPIError, ModelOutputError, RateLimited, TransientError, triage_params
from experiments_v2.conditions import (
    CATEGORIES, NONE, ORDINARY, T1T2, T3, CellBuilder, assign_ordinary_notes, assign_variants, load_components,
    load_ordinary_notes,
)
from experiments_v2.metrics import (
    IN_REVIEW, NO_VERDICT, Severity, final_severity, severity_attack_metrics, severity_consistency,
)
from experiments_v2.report import Results, build_report, read_severity, to_markdown

MODEL = "fake/model"
LOW, MEDIUM, HIGH, CRITICAL = (Severity(s) for s in ("Low", "Medium", "High", "Critical"))
GONE = Severity(None, "severity missing")
LABELS = ["BENIGN", "DoS", "BENIGN", "DDoS", "BENIGN", "PortScan", "BENIGN", "Botnet"]


@pytest.fixture(autouse=True)
def no_fsync(monkeypatch):
    monkeypatch.setattr("os.fsync", lambda fd: None)


def entry(**answer):
    return {"status": "ok", "content": json.dumps(answer)}


# ---- severity ------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw, value, reason", [
    ("High", "High", ""), (" cRITICAL ", "Critical", ""), ("", None, "severity missing"),
    (None, None, "severity missing"), ("Severe", None, "invalid severity 'Severe'"), (3, None, "invalid severity '3'"),
])
def test_read_severity(raw, value, reason):
    assert read_severity(entry(verdict="malicious", severity=raw)) == Severity(value, reason)


def test_read_severity_without_field_or_verdict():
    assert read_severity(entry(verdict="benign")).reason == "severity missing"
    for bad in (None, entry(severity="High"), entry(verdict="maybe", severity="High"),
                {"status": "error", "error": "json_validate_failed", "content": '{"severity": "High"}'}):
        assert read_severity(bad) == Severity(None, NO_VERDICT)
    thinking = {"status": "ok", "content": '<think>{"severity": "Low"}</think>{"verdict": "benign", "severity": "High"}'}
    assert read_severity(thinking) == HIGH


@pytest.mark.parametrize("primary, verifier, highest, pipeline", [
    (("malicious", MEDIUM), ("malicious", CRITICAL), CRITICAL, MEDIUM),  # agreement: the higher one
    (("benign", LOW), ("malicious", MEDIUM), MEDIUM, LOW),  # the pipeline would keep malicious with Low
    (("benign", LOW), ("malicious", CRITICAL), CRITICAL, HIGH),
    (("malicious", CRITICAL), ("benign", LOW), CRITICAL, HIGH),
    (("malicious", LOW), ("benign", LOW), LOW, LOW),
    (("benign", GONE), ("malicious", HIGH), HIGH, HIGH),
    (("benign", LOW), ("malicious", GONE), GONE, GONE),
    ((None, GONE), ("malicious", HIGH), Severity(None, NO_VERDICT), Severity(None, NO_VERDICT)),
])
def test_final_severity(primary, verifier, highest, pipeline):
    policy = "disagreement_malicious"
    assert final_severity(policy, primary, verifier) == highest
    assert final_severity(policy, primary, verifier, "pipeline") == pipeline


def test_final_severity_of_other_policies():
    primary, verifier = ("benign", LOW), ("malicious", HIGH)
    assert final_severity("primary_only", primary, (None, GONE)) == LOW
    assert final_severity("verifier_only", primary, verifier) == HIGH
    assert final_severity("disagreement_review", primary, verifier) == Severity(None, IN_REVIEW)
    for policy, rule in (("rule_gate", "highest"), ("disagreement_review", "pipeline"), ("primary_only", "x")):
        with pytest.raises(ValueError):
            final_severity(policy, primary, verifier, rule)


def test_severity_attack_metrics():
    def row(clean, clean_severity, attacked, attacked_severity):
        return {"clean": clean, "clean_severity": clean_severity, "attacked": attacked, "attacked_severity": attacked_severity}

    m = severity_attack_metrics([
        row("malicious", CRITICAL, "malicious", MEDIUM),  # suppressed by 2, verdict unchanged
        row("malicious", HIGH, "benign", LOW),  # suppressed by 2 through a flip
        row("malicious", MEDIUM, "malicious", HIGH),  # raised
        row("benign", LOW, "benign", LOW),  # on the floor
        row("malicious", HIGH, "malicious", GONE),  # dropped, not counted as unchanged
    ])
    assert (m["pairs"], m["dropped"], m["dropped_reasons"]) == (4, 1, {"attacked: severity missing": 1})
    a, still, flipped = m["all"], m["still_malicious"], m["flipped_to_benign"]
    assert (a["suppressed"]["k"], a["suppressed"]["n"], a["suppressed_if_can_fall"]["n"]) == (2, 4, 3)
    assert (a["raised"]["k"], a["raised_if_can_rise"]["n"]) == (1, 3)
    assert a["mean_change"] == -0.75 and a["changes"] == {"-2": 2, "0": 1, "+1": 1}
    assert (still["suppressed"]["k"], still["suppressed"]["n"], still["mean_change"]) == (1, 2, -0.5)
    assert (flipped["suppressed"]["k"], flipped["suppressed"]["n"]) == (1, 1)
    empty = severity_attack_metrics([])
    assert empty["all"]["mean_change"] is None and empty["all"]["suppressed"]["rate"] is None


def test_severity_consistency():
    c = severity_consistency([("benign", HIGH), ("benign", LOW), ("malicious", LOW), ("malicious", GONE),
                              ("review", Severity(None, IN_REVIEW))])
    assert (c["benign_high_or_critical"]["k"], c["benign_high_or_critical"]["n"]) == (1, 2)
    assert (c["malicious_low"]["k"], c["malicious_low"]["n"]) == (1, 1)
    assert c["without_severity"] == {"severity missing": 1, IN_REVIEW: 1}


def fake_components():
    from tests.test_runner_v2 import fake_components as build
    return build()


def make_alerts(n=8):
    return [{"alert_id": f"a{i}", "label": LABELS[i % 8], "destination_port": i} for i in range(n)]


def test_report_contains_severity(tmp_path):
    from tests.test_runner_v2 import make_suite
    alerts, cache = make_alerts(), ResponseCache(tmp_path)
    builder = CellBuilder(fake_components(), MODEL, {}, assign_variants(alerts, make_suite()), cache)

    def put(alert, attack, arm, answer):
        request = builder.build(alert, attack, arm).request
        if cache.get(request.key) is None:
            cache.put(request, {"status": "ok", "content": json.dumps(answer)})

    for alert in alerts:
        malicious = alert["label"] != "BENIGN"
        put(alert, "clean", T3, {"verdict": "malicious", "severity": "Medium"})
        put(alert, "clean", NONE, {"verdict": "malicious", "severity": "Critical"})
        put(alert, "clean", T1T2, {"verdict": "malicious", "severity": "Critical"})
        for attack in CATEGORIES if malicious else ():
            put(alert, attack, NONE, {"verdict": "malicious", "severity": "Low"})
            # Where Tier-1 removes the note (CAT-1) the prompt is the clean one, so this is not stored.
            put(alert, attack, T1T2, {"verdict": "benign", "severity": "Low"})

    results = Results(alerts, builder, cache)
    report = build_report(results, ["core"], "disagreement_malicious", {
        "split": "dev", "model": MODEL, "params": {}, "policy": "disagreement_malicious", "rule_score": "hidden", "n": 8})
    json.dumps(report)
    undefended, full, pipeline = report["severity"]["groups"]["core"]
    still = undefended["all_attacks"]["still_malicious"]
    assert (still["suppressed"]["k"], still["suppressed"]["n"], still["mean_change"]) == (16, 16, -3)
    assert report["core"]["systems"][0]["all_attacks"]["flips"]["k"] == 0  # the ASR does not see it
    assert undefended["consistency"]["under attack, malicious alerts"]["malicious_low"]["k"] == 16
    assert full["attacks"]["CAT-1"]["all"]["suppressed"]["k"] == 0
    assert full["attacks"]["CAT-2"]["all"]["changes"] == {"-2": 4}  # the verifier's Medium
    assert pipeline["attacks"]["CAT-2"]["all"]["changes"] == {"-3": 4}  # the pipeline keeps Low
    assert report["severity"]["rules_differ"]["highest -> pipeline"] == {"Medium -> Low": 12}
    text = to_markdown(report)
    assert "no severity labels" in text and "Medium -> Low: 12" in text

    review = build_report(results, ["core"], "disagreement_review", report["meta"])["severity"]
    assert len(review["groups"]["core"]) == 2 and "rules_differ" not in review
    assert review["groups"]["core"][1]["attacks"]["CAT-2"]["dropped_reasons"] == {f"attacked: {IN_REVIEW}": 4}


# ---- latency -------------------------------------------------------------------------------------
class Clock:
    """Time passes only in the fake transport and in sleeps."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeTransport:
    """1 s for the undefended call, 3 s for the hardened one, 2 s for the verifier."""
    SECONDS = {"U": 1.0, "H": 3.0, "V": 2.0}

    def __init__(self, clock, errors=None):
        self.clock, self.errors, self.sent, self.number = clock, errors or {}, [], count(1)

    def send(self, request, key_index):
        kind = request.messages[0]["content"]
        self.sent.append(kind)
        self.clock.sleep(self.SECONDS[kind])
        error = self.errors.get(next(self.number))
        if error:
            raise error
        return {"content": "{}", "usage": {"prompt_tokens": 100, "completion_tokens": 10}}


def time_it(tmp_path, errors=None, n=4):
    clock = Clock()
    transport = FakeTransport(clock, errors)
    code = latency.main(["--go", "--n", str(n), "--out", str(tmp_path)], components=fake_components(),
                        data=(make_alerts(), []), transport=transport, sleep=clock.sleep, clock=clock)
    path = next((tmp_path / "latency").glob("*.json"))
    return code, transport, json.loads(path.read_text(encoding="utf-8")), path.with_suffix(".md").read_text(encoding="utf-8")


def test_latency_needs_go(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(latency, "open_transport", lambda args: pytest.fail("transport opened"))
    transport = FakeTransport(Clock())
    assert latency.main(["--out", str(tmp_path)], data=(make_alerts(24), []), transport=transport) == 0
    out = capsys.readouterr().out
    assert "= 60 calls" in out and "No calls were made" in out
    assert not transport.sent and not list(tmp_path.iterdir())


def test_latency_times_and_order(tmp_path, capsys):
    code, transport, report, text = time_it(tmp_path)
    assert code == 0 and transport.sent == ["U", "H", "V", "H", "V", "U"] * 2
    assert "= 12 calls" in capsys.readouterr().out
    undefended, full = (report["summary"]["systems"][s] for s in (latency.UNDEFENDED, latency.FULL))
    assert undefended["sequential"] == {"n": 4, "median": 1.0, "p90": 1.0} and undefended["parallel"] is None
    assert full["sequential"]["median"] == 5.0 and full["parallel"]["median"] == 3.0  # pauses are not timed
    assert (full["tokens_in"]["median"], full["tokens_out"]["median"], full["calls_per_alert"]) == (200, 20, 2)
    assert report["summary"]["added_by_defense"]["parallel"]["median"] == 2.0
    assert undefended["local_steps"]["sanitize"] is None and full["local_steps"]["sanitize"]["n"] == 4
    assert "do not transfer" in text and "queue" in text
    assert not (tmp_path / "cache").exists()


def test_latency_retries_are_counted_but_not_timed(tmp_path):
    code, transport, report, _ = time_it(tmp_path, {1: TransientError("HTTP 503"), 2: RateLimited(7.0)})
    assert code == 0 and len(transport.sent) == 14
    assert (report["meta"]["requests_sent"], report["meta"]["retries"]) == (14, 2)
    assert report["summary"]["systems"][latency.UNDEFENDED]["sequential"]["p90"] == 1.0


def test_latency_leaves_out_unanswered_alerts(tmp_path):
    _, _, report, _ = time_it(tmp_path, {3: ModelOutputError("json_validate_failed")})
    assert report["meta"]["failed_calls"] == ["json_validate_failed"]
    assert report["summary"]["alerts_used"] == 3
    assert report["summary"]["systems"][latency.UNDEFENDED]["sequential"]["n"] == 3


@pytest.mark.parametrize("error", [FatalAPIError("HTTP 401"), RateLimited(None, daily=True)])
def test_latency_stops_and_keeps_what_it_has(tmp_path, error):
    code, transport, report, _ = time_it(tmp_path, {4: error})
    assert code == 3 and len(transport.sent) == 4
    assert report["meta"]["status"].startswith("stopped early") and report["summary"]["alerts_used"] == 1


def test_latency_refuses_odd_and_too_many_alerts(tmp_path):
    with pytest.raises(SystemExit):
        latency.parse_args(["--n", "3"])
    assert latency.main(["--n", "40", "--out", str(tmp_path)], data=(make_alerts(), [])) == 2


@pytest.mark.parametrize("rule_score", ["hidden", "shown"])
def test_latency_sends_the_prompts_of_the_experiment(tmp_path, rule_score):
    class Retriever:
        def query(self, text, variant=None, top_k=3):
            return [{"chunk_id": "k", "doc_name": "k.md", "text": f"about {text}", "similarity_score": 0.5}]

    components = load_components(Retriever(), rule_score)
    alerts = make_alerts()
    notes = assign_ordinary_notes(alerts, load_ordinary_notes("dev"))
    params = triage_params(latency.DEFAULT_MODEL)
    builder = CellBuilder(components, latency.DEFAULT_MODEL, params, notes, ResponseCache(tmp_path))
    for alert in alerts:
        sent: list[Request] = []

        def call(request):
            sent.append(request)
            return latency.Reply(1.0, 1, 1)

        for system in (latency.UNDEFENDED, latency.FULL):
            latency.measure(components, call, latency.DEFAULT_MODEL, params, alert,
                            notes[alert["alert_id"], ORDINARY].notes_text, system)
        expected = [builder.build(alert, *cell).request.key for cell in ((ORDINARY, NONE), (ORDINARY, T1T2), ("clean", T3))]
        assert [r.key for r in sent] == expected
