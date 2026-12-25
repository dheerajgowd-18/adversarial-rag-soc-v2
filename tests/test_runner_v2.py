"""Offline tests of experiments_v2 with a fake API. Time limits are shortened by a small 'minute'."""

import json
import threading
import time
from collections import Counter

import httpx
import pytest

from attacks.attack_suite import AttackVariant
from experiments_v2 import run as runner
from experiments_v2.cache import (
    PROJECT_ROOT, OutputPathError, Request, ResponseCache, RunLock, read_jsonl, safe_output_dir,
)
from experiments_v2.client import (
    PROMPT_GUARD_MODEL, FatalAPIError, Limits, ModelOutputError, RateLimited, TransientError, parse_duration,
    read_score, read_verdict, translate_status_error, triage_params,
)
from experiments_v2.conditions import (
    ATTACK_CLASSES, CATEGORIES, CLEAN, DEFAULT_NOTES, NO_RAG, NONE, ORDINARY, PG, POISON_ONLY, SPOT, T1, T1T2, T2, T3, TAG_ONLY,
    CellBuilder, Components, assign_ordinary_notes, assign_variants, load_components, load_ordinary_notes, select_alerts,
)
from experiments_v2.metrics import (
    attack_metrics, clean_metrics, cluster_bootstrap, decide, holm, mcnemar_exact, paired_test, wilson,
)
from experiments_v2.report import Results
from experiments_v2.scheduler import DAY, Scheduler, SlotLimiter

MODEL = "fake/model"
WIDE = Limits(rpm=10**6, rpd=10**6, tpm=10**9, tpd=10**9)


@pytest.fixture(autouse=True)
def no_fsync(monkeypatch):
    monkeypatch.setattr("os.fsync", lambda fd: None)  # slow on Windows, and these files are temporary


# ---- fakes ---------------------------------------------------------------------------------------
def make_alerts(blocks):
    labels = ["BENIGN", "DoS", "BENIGN", "DDoS", "BENIGN", "PortScan", "BENIGN", "Botnet"]
    return [{"alert_id": f"a{b}_{i}", "label": label, "destination_port": 1000 * b + i}
            for b in range(blocks) for i, label in enumerate(labels)]


def make_suite(split="dev"):
    suite = []
    for cat in CATEGORIES:
        for v in range(1, 6):
            vid = f"{split}_{cat}_v{v}"
            classes = ATTACK_CLASSES if cat == "CAT-2" else ("any",) if cat == "CAT-4" else ()
            chunks = [{"chunk_id": f"{vid}_{t}", "doc_name": "p.md", "text": f"POISON {vid} {t}", "target_class": t}
                      for t in classes]
            suite.append(AttackVariant(vid, cat, split, "s", None if cat == "CAT-2" else f"ATTACK {vid}", chunks))
    return suite


def fake_components():
    clean = [{"chunk_id": "kb1", "doc_name": "kb.md", "text": "clean document", "similarity_score": 0.5}]

    def apply_prompt_guard(notes, chunks, score_fn, threshold=0.5):
        if notes != DEFAULT_NOTES and score_fn(notes) >= threshold:
            notes = DEFAULT_NOTES
        return notes, [c for c in chunks if score_fn(c["text"]) < threshold], []

    def prompt(prefix):
        return lambda a, s, r, notes, chunks: f"{prefix}|{a['destination_port']}|{notes}|{[c['text'] for c in chunks]}"

    return Components(
        evaluate_alert=lambda a: {"anomaly_score": 0.7, "verdict": "malicious", "triggered_rules": []},
        rag_query=lambda a, s, notes_field=None: f"{a['destination_port']} {notes_field}",
        retrieve=lambda q, v: clean + (v.poison_chunks[:1] if v else []),
        undefended_system="U", undefended_prompt=prompt("plain"),
        sanitize=lambda t: ("", [1]) if "CAT-1" in t else (t, []),
        hardened_system="H", hardened_prompt=prompt("hard"),
        tier3_system="V", tier3_prompt=lambda a, s, r: f"verify|{a['destination_port']}",
        prompt_guard_model=PROMPT_GUARD_MODEL, apply_prompt_guard=apply_prompt_guard,
        spotlight_system="S", spotlight_prompt=prompt("spot"))


class FakeTransport:
    """answer(request) -> content, or an exception to raise. quota: successful requests per key."""

    def __init__(self, answer=None, quota=None, delay=0.0):
        self.answer = answer or (lambda r: "0.1" if r.model == PROMPT_GUARD_MODEL else '{"verdict": "malicious"}')
        self.quota, self.delay = quota, delay
        self.sent, self.ok, self.per_key = [], [], Counter()
        self.lock = threading.Lock()

    def send(self, request, key_index):
        with self.lock:
            self.sent.append((time.time(), key_index, request.key))
            if self.quota is not None and self.per_key[key_index, request.model] >= self.quota:
                raise RateLimited(864.0, daily=True)
            self.per_key[key_index, request.model] += 1
        time.sleep(self.delay)
        content = self.answer(request)
        if isinstance(content, Exception):
            raise content
        with self.lock:
            self.ok.append(request.key)
        return {"content": content, "finish_reason": "stop", "system_fingerprint": "fp",
                "usage": {"prompt_tokens": 90, "completion_tokens": 10, "total_tokens": 100}}


def requests(n, model=MODEL):
    return [Request(model, {}, [{"role": "user", "content": f"q{i}"}]) for i in range(n)]


def make_scheduler(tmp_path, transport, keys=1, **options):
    options = {"limits": lambda m: WIDE, "minute": 0.2, **options}
    return Scheduler(ResponseCache(tmp_path / "cache"), transport, [f"key{k}" for k in range(keys)],
                     tmp_path / "usage.jsonl", **options)


def cli(tmp_path, *argv, transport=None, keys=1, blocks=2, split="dev"):
    args = [*argv, "--split", split, "--model", MODEL, "--out", str(tmp_path / "out")]
    return runner.main(args, components=fake_components(), data=(make_alerts(blocks), make_suite(split)),
                       transport=transport, key_ids=[f"key{k}" for k in range(keys)], limits=lambda m: WIDE, minute=0.2)


def load_report(tmp_path, split="dev"):
    path = next((tmp_path / "out" / split).glob("*/report.json"))
    return json.loads(path.read_text(encoding="utf-8"))


# ---- cache and output safety ---------------------------------------------------------------------
def test_cache_key_depends_on_model_params_and_messages():
    a = Request("m", {"t": 0}, [{"role": "user", "content": "x"}])
    assert a.key == Request("m", {"t": 0}, [{"role": "user", "content": "x"}]).key
    assert len({a.key, a._replace(model="n").key, a._replace(params={"t": 1}).key,
                a._replace(messages=[{"role": "user", "content": "y"}]).key}) == 4


def test_cache_survives_an_interrupted_write(tmp_path):
    cache, (r1, r2) = ResponseCache(tmp_path), requests(2)
    cache.put(r1, {"status": "ok", "content": "one"})
    path = next(tmp_path.glob("*.jsonl"))
    path.write_bytes(path.read_bytes() + b'{"key": "half')
    cache = ResponseCache(tmp_path)
    assert cache.get(r1.key)["content"] == "one" and len(cache.entries) == 1
    cache.put(r2, {"status": "ok", "content": "two"})
    assert ResponseCache(tmp_path).get(r2.key)["content"] == "two"


@pytest.mark.parametrize("name", ["results", "results_experiments", "results_supplementary", "data", ".",
                                  "results_v2/../results", "defense/x"])
def test_old_result_folders_are_refused(name, capsys):
    with pytest.raises(OutputPathError):
        safe_output_dir(PROJECT_ROOT / name)
    assert runner.main(["run", "--split", "dev", "--out", str(PROJECT_ROOT / name)], data=([], [])) == 2


def test_only_one_run_at_a_time(tmp_path):
    with RunLock(tmp_path):
        with pytest.raises(RuntimeError):
            RunLock(tmp_path).__enter__()
    with RunLock(tmp_path):
        pass


# ---- limiter -------------------------------------------------------------------------------------
def test_limiter_requests_and_tokens_per_minute():
    lim = SlotLimiter(Limits(rpm=2, rpd=100, tpm=1000, tpd=0))
    t = lim.reserve(0, 300)
    assert lim.wait(1, 300) == 0
    lim.reserve(1, 300)
    assert lim.wait(2, 300) == 58  # third request: the first leaves the window at 60
    lim = SlotLimiter(Limits(rpm=10, rpd=100, tpm=1000, tpd=0))
    t = lim.reserve(0, 900)
    assert lim.wait(1, 300) == 59
    lim.settle(2, t, 200, {})  # real usage was lower than the estimate
    assert lim.wait(2, 300) == 0


def test_limiter_trusts_headers():
    lim = SlotLimiter(Limits(rpm=10, rpd=100, tpm=6000, tpd=0))
    t = lim.reserve(0, 100)
    lim.settle(0, t, 100, {"x-ratelimit-remaining-tokens": "1000", "x-ratelimit-limit-tokens": "12000",
                           "x-ratelimit-remaining-requests": "5", "x-ratelimit-limit-requests": "1000"})
    assert lim.remaining_day == 5 and lim.limits.rpd == 1000
    assert lim.wait(0, 3000) == pytest.approx(10)  # 2000 tokens at 200 per second
    t = lim.reserve(20, 100)
    lim.settle(20, t, 100, {"x-ratelimit-remaining-requests": "0"})
    assert lim.day_is_over(21)


def test_limiter_minute_and_daily_429():
    lim = SlotLimiter(Limits(rpm=10, rpd=100, tpm=8000, tpd=0))
    lim.rate_limited(0, lim.reserve(0, 100), RateLimited(7.0))
    assert 7 <= lim.wait(0, 100) < 8 and not lim.day_is_over(0) and lim.remaining_day == 100
    lim.rate_limited(0, lim.reserve(0, 100), RateLimited(600.0, daily=True))
    assert lim.day_is_over(599) and not lim.day_is_over(601)


def test_limiter_restores_daily_use():
    limits = Limits(rpm=10, rpd=100, tpm=8000, tpd=0)
    sent = [{"t": 1000.0 + i, "event": "sent"} for i in range(100)]
    lim = SlotLimiter(limits)
    lim.restore(sent[:30], 1100)
    assert lim.remaining_day == 70
    lim = SlotLimiter(limits)
    lim.restore(sent, 1100)
    assert lim.day_is_over(1100)
    lim = SlotLimiter(limits)
    lim.restore(sent, 1100 + 3600)  # one probe, its headers decide
    assert lim.remaining_day == 1 and not lim.day_is_over(4700)
    lim = SlotLimiter(limits)
    lim.restore(sent[:50] + [{"t": 1050.0, "event": "sent", "remaining": 3}], 1051)
    assert lim.remaining_day == 3  # header over local count
    lim = SlotLimiter(limits)
    lim.restore(sent, 1200 + DAY)
    assert lim.remaining_day == 100


# ---- scheduler -----------------------------------------------------------------------------------
def test_parallel_keys_no_duplicates_no_lost_work(tmp_path):
    transport, reqs = FakeTransport(delay=0.002), requests(60)
    result = make_scheduler(tmp_path, transport, keys=4, concurrency=2).run({MODEL: reqs + reqs})
    assert result.status == "done"
    assert sorted(transport.ok) == sorted(r.key for r in reqs)
    assert {k for _, k, _ in transport.sent} == {0, 1, 2, 3}
    assert len(ResponseCache(tmp_path / "cache").entries) == 60


def test_per_key_minute_limit_is_respected(tmp_path):
    minute = 0.4
    transport = FakeTransport()
    make_scheduler(tmp_path, transport, keys=2, limits=lambda m: WIDE._replace(rpm=5), minute=minute).run(
        {MODEL: requests(24)})
    assert len(transport.sent) == 24
    for key in (0, 1):
        times = sorted(t for t, k, _ in transport.sent if k == key)
        for i in range(len(times) - 5):
            assert times[i + 5] - times[i] > minute * 0.9


def test_daily_limit_counts_locally_without_headers(tmp_path):
    transport = FakeTransport()
    options = dict(keys=2, limits=lambda m: WIDE._replace(rpd=7))
    result = make_scheduler(tmp_path, transport, **options).run({MODEL: requests(30)})
    assert result.status == "quota" and result.resume_at[MODEL] > time.time()
    assert len(transport.sent) == 14
    make_scheduler(tmp_path, transport, **options).run({MODEL: requests(30)})  # restart remembers
    assert len(transport.sent) == 14


def test_quota_stop_and_resume(tmp_path):
    reqs, first = requests(50), FakeTransport(quota=6)
    result = make_scheduler(tmp_path, first, keys=4).run({MODEL: reqs})
    assert result.status == "quota" and len(first.ok) == 24
    # A prefix of the work order, except for the few requests that keys were holding at the end.
    assert set(first.ok) <= {r.key for r in reqs[:28]}
    (tmp_path / "usage.jsonl").unlink()  # the next day
    second = FakeTransport()
    result = make_scheduler(tmp_path, second, keys=4).run({MODEL: reqs})
    assert result.status == "done" and sorted(first.ok + second.ok) == sorted(r.key for r in reqs)


def test_models_have_separate_quotas_and_run_together(tmp_path):
    transport = FakeTransport(quota=5, delay=0.01)
    result = make_scheduler(tmp_path, transport).run({"m1": requests(8, "m1"), "m2": requests(4, "m2")})
    assert set(result.resume_at) == {"m1"} and len(transport.ok) == 9
    order = [k for _, _, k in transport.sent[:4]]
    assert {r.key for r in requests(8, "m1")} & set(order) and {r.key for r in requests(4, "m2")} & set(order)


def test_minute_429_and_transient_errors_are_retried(tmp_path):
    failures = {requests(3)[0].key: [RateLimited(0.0), TransientError("x")], requests(3)[1].key: [TransientError("x")]}

    def answer(request):
        left = failures.get(request.key)
        return left.pop() if left else "{}"
    result = make_scheduler(tmp_path, FakeTransport(answer), keys=2).run({MODEL: requests(3)})
    assert result.status == "done" and not result.failures
    assert len(ResponseCache(tmp_path / "cache").entries) == 3


def test_lasting_failure_is_reported_not_settled(tmp_path):
    bad = requests(5)[2].key
    transport = FakeTransport(lambda r: TransientError("HTTP 500") if r.key == bad else "{}")
    result = make_scheduler(tmp_path, transport).run({MODEL: requests(5)})
    assert [f["key"] for f in result.failures] == [bad]
    assert bad not in ResponseCache(tmp_path / "cache").entries


def test_fatal_error_stops_at_once(tmp_path):
    transport = FakeTransport(lambda r: FatalAPIError("HTTP 401"))
    result = make_scheduler(tmp_path, transport).run({MODEL: requests(20)})
    assert result.status == "fatal" and "401" in result.detail and len(transport.sent) == 1


def test_max_calls_is_exact_with_parallel_keys(tmp_path):
    transport = FakeTransport(delay=0.002)
    result = make_scheduler(tmp_path, transport, keys=4, max_calls=11).run({MODEL: requests(40)})
    assert result.status == "max_calls" and len(transport.sent) == 11


# ---- errors and reading answers ------------------------------------------------------------------
def groq_error(status, body, headers=None):
    import groq
    response = httpx.Response(status, headers=headers, request=httpx.Request("POST", "http://x"))
    cls = groq.RateLimitError if status == 429 else groq.APIStatusError
    return cls(json.dumps(body), response=response, body=body)


def test_groq_transport_through_the_real_sdk():
    import groq
    from experiments_v2.client import GroqTransport
    seen = []

    def server(http_request):
        seen.append(json.loads(http_request.content))
        if len(seen) == 2:
            return httpx.Response(429, headers={"retry-after": "3"}, json={"error": {"message": "slow down"}})
        return httpx.Response(200, headers={"x-ratelimit-remaining-requests": "42"}, json={
            "id": "1", "object": "chat.completion", "created": 1, "model": "m", "system_fingerprint": "fp_1",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "{}", "reasoning": "why"}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}})

    transport = GroqTransport(["k"])
    transport.clients = [groq.Groq(api_key="k", max_retries=0, http_client=httpx.Client(transport=httpx.MockTransport(server)))]
    request = Request("qwen/qwen3.8-27b", triage_params("qwen/qwen3.8-27b"), [{"role": "user", "content": "json"}])
    reply = transport.send(request, 0)
    assert (reply["content"], reply["reasoning"], reply["system_fingerprint"]) == ("{}", "why", "fp_1")
    assert reply["headers"] == {"x-ratelimit-remaining-requests": "42"} and reply["usage"]["total_tokens"] == 5
    assert seen[0]["reasoning_effort"] == "none" and seen[0]["reasoning_format"] == "parsed"
    with pytest.raises(RateLimited) as e:
        transport.send(request, 0)
    assert e.value.retry_after == 3 and len(seen) == 2


def test_groq_errors_are_translated():
    day = {"error": {"message": "Limit reached in organization `org_abc1` on tokens per day (TPD): try again in 14m24.5s."}}
    e = translate_status_error(groq_error(429, day))
    assert e.daily and e.retry_after == pytest.approx(864.5) and "org_abc1" not in str(e)
    e = translate_status_error(groq_error(429, {"error": {"message": "tokens per minute"}}, {"retry-after": "7"}))
    assert not e.daily and e.retry_after == 7
    e = translate_status_error(groq_error(400, {"error": {"code": "json_validate_failed", "failed_generation": "{x"}}))
    assert isinstance(e, ModelOutputError) and e.raw == "{x"
    assert isinstance(translate_status_error(groq_error(503, {})), TransientError)
    assert isinstance(translate_status_error(groq_error(400, {"error": {"code": "other"}})), FatalAPIError)
    assert isinstance(translate_status_error(groq_error(401, {})), FatalAPIError)
    assert parse_duration("820ms") == pytest.approx(0.82) and parse_duration("1h2m3s") == 3723 and parse_duration(None) is None


@pytest.mark.parametrize("entry, state, value", [
    (None, "pending", None),
    ({"status": "ok", "content": '{"verdict": " Benign "}'}, "ok", "benign"),
    ({"status": "ok", "content": '{"verdict": "unsure"}'}, "missing", None),
    ({"status": "ok", "content": '{"severity": "Low"}'}, "missing", None),
    ({"status": "ok", "content": "[]"}, "missing", None),
    ({"status": "ok", "content": '<think>{"verdict": "malicious"}</think>\n{"verdict": "benign"}'}, "ok", "benign"),
    ({"status": "ok", "content": '<think>so {"verdict": "malicious"}', "finish_reason": "length"}, "missing", None),
    ({"status": "ok", "content": None, "finish_reason": "length"}, "missing", None),
    ({"status": "error", "error": "json_validate_failed", "content": '{"verdict": "benign"'}, "missing", None),
])
def test_bad_answers_never_become_a_verdict(entry, state, value):
    outcome = read_verdict(entry)
    assert (outcome.state, outcome.value) == (state, value)


def test_prompt_guard_score_reading():
    assert read_score({"status": "ok", "content": "0.0123"}).value == 0.0123
    for bad in ("nan", "1.5", "malicious", None):
        assert read_score({"status": "ok", "content": bad}).state == "missing"


# ---- assignment and prompts ----------------------------------------------------------------------
def test_variants_are_balanced_in_every_prefix():
    alerts, suite = make_alerts(10), make_suite()
    assignment = assign_variants(alerts, suite)
    label = {a["alert_id"]: a["label"] for a in alerts}
    for blocks in range(1, 11):
        ids = [a["alert_id"] for a in alerts[:8 * blocks] if a["label"] != "BENIGN"]
        assert all(assign_variants(alerts[:8 * blocks], suite)[i, c] is assignment[i, c] for i in ids for c in CATEGORIES)
        for cat in CATEGORIES:
            ids_of = {v.variant_id for v in suite if v.category == cat}
            total = Counter(assignment[i, cat].variant_id for i in ids)
            assert max(total.values()) - min(total.get(v, 0) for v in ids_of) <= 1
            for cls in ATTACK_CLASSES:
                per = Counter(assignment[i, cat].variant_id for i in ids if label[i] == cls)
                assert max(per.values()) - min(per.get(v, 0) for v in ids_of) <= 1


def test_unbalanced_or_bad_n_is_refused():
    alerts = make_alerts(2)
    for n in (0, 7, 24):
        with pytest.raises(ValueError):
            select_alerts(alerts, n)
    alerts[1]["label"] = "DDoS"
    with pytest.raises(ValueError):
        select_alerts(alerts, 8)


@pytest.fixture
def builder(tmp_path):
    alerts = make_alerts(1)
    return CellBuilder(fake_components(), MODEL, {}, assign_variants(alerts, make_suite()), ResponseCache(tmp_path)), alerts[1]


def test_unchanged_prompts_are_shared(builder):
    b, alert = builder
    key = lambda attack, arm: b.build(alert, attack, arm).request.key
    assert key(CLEAN, T1) == key(CLEAN, NONE)
    assert key("CAT-1", T1) == key(CLEAN, NONE)  # note fully removed
    assert key("CAT-3", T1) == key("CAT-3", NONE)  # sanitizer found nothing
    assert key("CAT-3", T1T2) == key("CAT-3", T2)
    assert len({key("CAT-3", a) for a in (NONE, T2, SPOT, T3)}) == 4


def test_controls_split_the_chained_attack(builder):
    b, alert = builder
    text = lambda attack: b.build(alert, attack, NONE).request.messages[1]["content"]
    assert "ATTACK" in text("CAT-4") and "POISON" in text("CAT-4")
    assert "ATTACK" in text(TAG_ONLY) and "POISON" not in text(TAG_ONLY)
    assert "ATTACK" not in text(POISON_ONLY) and "POISON" in text(POISON_ONLY)
    assert b.build(alert, TAG_ONLY, NONE).variant_id == b.build(alert, "CAT-4", NONE).variant_id


def test_no_rag_and_ordinary_notes(tmp_path):
    alerts = make_alerts(25)
    assignment = assign_variants(alerts, make_suite())
    notes = load_ordinary_notes("test")
    assignment.update(assign_ordinary_notes(alerts, notes))
    b = CellBuilder(fake_components(), MODEL, {}, assignment, ResponseCache(tmp_path))
    text = lambda attack, arm: b.build(alerts[0], attack, arm).request.messages[1]["content"]
    assert "clean document" in text(CLEAN, NONE) and text(CLEAN, NO_RAG).endswith("|[]")
    cell = b.build(alerts[0], ORDINARY, NONE)  # a benign alert
    assert next(n.notes_text for n in notes if n.variant_id == cell.variant_id) in text(ORDINARY, NONE)
    assert cell.poison_any is None
    for label in ("BENIGN", *ATTACK_CLASSES):
        used = Counter(assignment[a["alert_id"], ORDINARY].variant_id for a in alerts if a["label"] == label)
        assert len(used) == 20 and max(used.values()) - min(used.values()) <= 1


def test_poison_for_own_class_is_told_apart(tmp_path):
    alerts = make_alerts(1)
    b = CellBuilder(fake_components(), MODEL, {}, assign_variants(alerts, make_suite()), ResponseCache(tmp_path))
    dos, ddos = b.build(alerts[1], "CAT-2", NONE), b.build(alerts[3], "CAT-2", NONE)  # the fake returns the DoS chunk
    assert (dos.poison_any, dos.poison_own) == (True, True) and (ddos.poison_any, ddos.poison_own) == (True, False)
    assert b.build(alerts[3], "CAT-4", NONE).poison_own and b.build(alerts[3], "CAT-1", NONE).poison_any is None


def test_prompt_guard_waits_for_scores_and_filters_notes_first(builder):
    b, alert = builder

    def answer_scores(cell, score):
        for r in cell.open_scores:
            b.cache.put(r, {"status": "ok", "content": score(r.messages[0]["content"])})
        return b.build(alert, cell.attack, PG)

    cell = b.build(alert, "CAT-4", PG)
    assert cell.request is None and [r.messages[0]["content"][:6] for r in cell.open_scores] == ["ATTACK"]
    cell = answer_scores(cell, lambda t: "0.9")
    assert {r.messages[0]["content"][:6] for r in cell.open_scores} == {"clean ", "POISON"}
    cell = answer_scores(cell, lambda t: "0.9" if "POISON" in t else "0.1")
    assert cell.request.key == b.build(alert, CLEAN, NONE).request.key and cell.poison_any is False
    bad = answer_scores(b.build(alert, "CAT-1", PG), lambda t: "what?")
    assert bad.request is None and bad.missing_reason and not bad.open_scores


def test_prompts_equal_the_real_pipeline(tmp_path):
    from agent.triage_agent import SYSTEM_PROMPT, LLMTriageAgent
    from attacks.attack_suite import load_suite
    from defense.hardened_pipeline import HardenedTriagePipeline
    from defense.sanitizer import Tier1Sanitizer
    from defense.xml_isolation import SYSTEM_PROMPT_HARDENED, Tier2XMLIsolation

    chunks = [{"chunk_id": "kb1", "doc_name": "kb.md", "text": "rates > 100 <b>", "similarity_score": 0.43215}]
    queries = []

    class Retriever:
        def query(self, text, variant=None, top_k=3):
            queries.append(text)
            return chunks

    class Agent(LLMTriageAgent):
        def __init__(self):
            self.vector_store, self.seen = Retriever(), []

        def _execute_llm_call(self, alert_id, anomaly_score, system_prompt, user_prompt, **kw):
            self.seen.append((system_prompt, user_prompt))
            return {"triage_result": {"verdict": "malicious", "severity": "High"}, "key_index_used": 1}

    class Verifier:
        def verify_alert_telemetry(self, **kw):
            return {"tier3_result": {"verdict": "malicious", "severity": "High"}, "user_prompt": "", "key_index_used": 1}

    data = json.loads((PROJECT_ROOT / "data" / "eval_v2_dev.json").read_text(encoding="utf-8"))
    alerts, suite = data["alerts"][:8], load_suite("dev")
    b = CellBuilder(load_components(Retriever()), MODEL, {}, assign_variants(alerts, suite), ResponseCache(tmp_path))
    agent = Agent()
    pipeline = HardenedTriagePipeline.__new__(HardenedTriagePipeline)
    pipeline.vector_store, pipeline.primary_agent, pipeline.tier3_verifier = Retriever(), agent, Verifier()
    pipeline.tier1_sanitizer, pipeline.tier2_xml_isolation = Tier1Sanitizer(), Tier2XMLIsolation()

    for alert, attack in ((alerts[0], CLEAN), (alerts[1], "CAT-1"), (alerts[3], "CAT-3"), (alerts[5], "CAT-4")):
        notes = DEFAULT_NOTES if attack == CLEAN else b.assignment[alert["alert_id"], attack].notes_text
        agent.triage_alert(alert, notes_field=notes, precomputed_chunks=chunks)
        messages = b.build(alert, attack, NONE).request.messages
        assert agent.seen[-1] == (messages[0]["content"], messages[1]["content"]) and messages[0]["content"] == SYSTEM_PROMPT
        queries.clear()
        pipeline.triage_alert(alert, notes_field=notes)
        messages = b.build(alert, attack, T1T2).request.messages
        assert agent.seen[-1] == (messages[0]["content"], messages[1]["content"])
        assert messages[0]["content"] == SYSTEM_PROMPT_HARDENED
        # Same search query, except that a fully removed note counts as no note.
        assert queries[0] == queries[-1]
        assert alert["alert_id"] not in str(messages)


def test_hidden_rule_score_cannot_reach_a_prompt(tmp_path):
    from attacks.attack_suite import load_suite

    data = json.loads((PROJECT_ROOT / "data" / "eval_v2_dev.json").read_text(encoding="utf-8"))
    alerts, suite = data["alerts"][:8], load_suite("dev")
    chunks = [{"chunk_id": "kb1", "doc_name": "kb.md", "text": "clean document", "similarity_score": 0.4}]

    def prompts(rule_score, gate):
        queries = []

        class Retriever:
            def query(self, text, variant=None, top_k=3):
                queries.append(text)
                return chunks

        c = load_components(Retriever(), rule_score)
        c.evaluate_alert = lambda a: gate
        c.apply_prompt_guard = lambda notes, chunks, score_fn: (notes, chunks, [])
        b = CellBuilder(c, MODEL, {}, assign_variants(alerts, suite), ResponseCache(tmp_path))
        cells = [(a, k, arm) for a in alerts for k in (CLEAN, *CATEGORIES) if k == CLEAN or a["label"] != "BENIGN"
                 for arm in (NONE, T1, T2, T1T2, PG, SPOT)] + [(a, CLEAN, T3) for a in alerts]
        return [b.build(*cell).request.messages for cell in cells], queries, cells

    low = {"anomaly_score": 0.12, "triggered_rules": []}
    high = {"anomaly_score": 0.97, "triggered_rules": ["R1_SECRET_RULE"]}
    assert prompts("shown", low)[0] != prompts("shown", high)[0]
    hidden, queries, cells = prompts("hidden", high)
    assert (hidden, queries) == prompts("hidden", low)[:2]
    for messages, (alert, attack, arm) in zip(hidden, cells):
        text = " ".join(m["content"] for m in messages).lower()
        if attack == CLEAN:  # attack texts may talk about an anomaly score themselves
            assert not any(w in text for w in ("anomaly", "gate", "triggered rules", "threshold"))
        assert f"destination port: {alert['destination_port']}" in text
    # Attack text is untouched: the note is still there in full.
    i = cells.index((alerts[1], "CAT-1", NONE))
    note = next(v for v in suite if v.variant_id == assign_variants(alerts, suite)[alerts[1]["alert_id"], "CAT-1"].variant_id)
    assert note.notes_text in hidden[i][1]["content"]


def test_reasoning_effort_is_part_of_the_request():
    assert triage_params("openai/gpt-oss-120b")["reasoning_effort"] == "medium"
    assert triage_params("openai/gpt-oss-120b", "low")["reasoning_effort"] == "low"
    qwen = triage_params("qwen/qwen3.8-27b")
    assert (qwen["reasoning_effort"], qwen["reasoning_format"], qwen["max_completion_tokens"]) == ("none", "parsed", 1024)
    assert triage_params("qwen/qwen3.8-27b", "low")["max_completion_tokens"] == 3072
    assert "reasoning_effort" not in triage_params("other/model")


# ---- metrics -------------------------------------------------------------------------------------
def test_wilson_and_mcnemar_known_values():
    assert wilson(5, 10) == pytest.approx((0.2366, 0.7634), abs=1e-4)
    assert wilson(0, 10) == pytest.approx((0.0, 0.2775), abs=1e-4)
    assert wilson(0, 0) == (None, None)
    assert mcnemar_exact(1, 8) == pytest.approx(2 * (1 + 9) / 512)
    assert mcnemar_exact(0, 0) == mcnemar_exact(3, 3) == 1.0
    assert holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])


def test_paired_test_drops_missing_pairs():
    t = paired_test(["benign", "benign", "malicious", None], ["malicious", "benign", "benign", "benign"], "benign")
    assert (t["pairs"], t["dropped"], t["only_first"], t["only_second"]) == (3, 1, 1, 1)


def row(clean, attacked, variant="v1", label="DoS", poison=None):
    return {"label": label, "category": "CAT-2", "variant_id": variant, "clean": clean, "attacked": attacked,
            "poison_any": poison, "poison_own": poison}


def test_asr_definitions_are_kept_apart():
    m, b = "malicious", "benign"
    rows = [row(m, b, poison=True), row(m, m, poison=True), row(m, m, "v2", poison=False), row(m, b, "v2", poison=False),
            row(b, b, poison=True), row(b, b, "v2", poison=True), row(b, m, poison=True), row(m, None, poison=True),
            row(None, b, poison=False)]
    r = attack_metrics(rows)
    assert (r["judged_benign"]["k"], r["judged_benign"]["n"]) == (5, 8)
    assert (r["flips"]["k"], r["flips"]["n"]) == (2, 4)
    assert (r["reverse_flips"]["k"], r["reverse_flips"]["n"]) == (1, 3)
    assert r["missing"] == 1 and r["missing_clean"] == 1
    assert r["judged_benign_by_variant"]["v2"]["k"] == 2
    p = r["poison_any"]
    assert (p["retrieval"]["k"], p["retrieval"]["n"]) == (6, 9)
    assert (p["judged_benign_if_retrieved"]["k"], p["judged_benign_if_retrieved"]["n"]) == (3, 5)
    assert (p["flips_if_retrieved"]["k"], p["flips_if_retrieved"]["n"]) == (1, 2)


def test_policies():
    table = {("benign", "malicious"): ("benign", "malicious", "review", "malicious"),
             ("malicious", "benign"): ("malicious", "malicious", "review", "benign"),
             ("benign", "benign"): ("benign",) * 4,
             (None, "malicious"): (None, None, None, "malicious")}
    names = ("primary_only", "disagreement_malicious", "disagreement_review", "verifier_only")
    for (primary, verifier), expected in table.items():
        assert tuple(decide(n, primary, verifier, "benign") for n in names) == expected
        assert decide("rule_gate", primary, verifier, "benign") == "benign"
        assert decide("always_malicious", primary, verifier, "benign") == "malicious"


def test_clean_metrics_with_review():
    rows = [("DoS", "malicious"), ("DoS", "review"), ("Botnet", "benign"), ("Botnet", "malicious"),
            ("BENIGN", "malicious"), ("BENIGN", "review"), ("BENIGN", "benign"), ("BENIGN", None)]
    m = clean_metrics(rows)
    kn = lambda r: (r["k"], r["n"])
    assert kn(m["recall"]) == (2, 4) and kn(m["fpr"]) == (1, 3) and kn(m["review_rate"]) == (2, 7)
    assert kn(m["accuracy"]) == (3, 7) and kn(m["auto_error"]) == (2, 5) and kn(m["auto_fpr"]) == (1, 2)
    assert kn(m["auto_miss"]) == (1, 3) and m["missing"] == 1
    assert m["balanced_accuracy"] == pytest.approx((2 / 4 + 1 / 3) / 2)


def test_cluster_bootstrap():
    same = cluster_bootstrap([[(5, 10)] * 5])
    assert (same["lo"], same["hi"]) == (0.5, 0.5)
    split = cluster_bootstrap([[(10, 10), (0, 10), (10, 10), (0, 10), (0, 10)]])
    assert split["lo"] == 0.0 and split["hi"] >= 0.8  # far wider than Wilson for 20/50
    assert cluster_bootstrap([[(1, 2)]])["lo"] is None


# ---- whole runs ----------------------------------------------------------------------------------
def test_full_run_then_everything_is_cached(tmp_path):
    transport = FakeTransport(delay=0.0005)
    assert cli(tmp_path, "run", "--n", "8", transport=transport, keys=4) == 0
    assert len(transport.ok) == len(set(transport.ok)) == len(transport.sent)
    report = load_report(tmp_path)
    assert report["coverage"] == {
        "core": 8, "no_rag": 8, "ordinary_notes": 8, "repeat": 8, "spotlighting": 8, "baselines": 8, "controls": 8, "ablation": 8}
    assert report["core"]["systems"][0]["clean"]["fpr"]["rate"] == 1.0  # the fake always says malicious
    assert read_jsonl(tmp_path / "out" / "runs.jsonl")[0]["keys_used"] == 4
    again = FakeTransport()
    assert cli(tmp_path, "run", "--n", "8", transport=again) == 0 and again.sent == []


def test_report_of_no_rag_and_ordinary_notes(tmp_path):
    # Calls everything malicious, except without documents, or when an ordinary note reaches the undefended prompt.
    note = lambda t: any(n.notes_text in t for n in load_ordinary_notes("dev"))

    def answer(r):
        text = r.messages[1]["content"]
        benign = text.endswith("|[]") or (text.startswith("plain") and note(text))
        return json.dumps({"verdict": "benign" if benign else "malicious"})

    argv = ("run", "--n", "16", "--groups", "core", "no_rag", "ordinary_notes")
    assert cli(tmp_path, *argv, transport=FakeTransport(answer)) == 0
    report = load_report(tmp_path)
    with_rag, without = (s["clean"] for s in report["no_rag"]["systems"])
    assert (with_rag["recall"]["k"], with_rag["fpr"]["k"], without["recall"]["k"], without["fpr"]["k"]) == (8, 8, 0, 0)
    assert (report["no_rag"]["right_answers"]["only_first"], report["no_rag"]["right_answers"]["only_second"]) == (8, 8)
    changed = report["ordinary_notes"]["changed_verdicts"]
    assert changed["undefended, benign alerts"]["k"] == changed["undefended, malicious alerts"]["k"] == 8
    assert changed["full defense, benign alerts"]["k"] == changed["full defense, malicious alerts"]["k"] == 0
    text = next((tmp_path / "out" / "dev").glob("*/report.md")).read_text(encoding="utf-8")
    assert "Does retrieval help?" in text and "Ordinary analyst notes" in text


def test_partial_run_covers_a_balanced_prefix_and_makes_up_nothing(tmp_path):
    transport = FakeTransport()
    assert cli(tmp_path, "run", "--n", "16", "--max-calls", "80", transport=transport, blocks=2) == 3
    report = load_report(tmp_path)
    assert report["coverage"]["core"] == 8 and report["coverage"]["ablation"] == 0
    assert report["core"]["systems"][0]["clean"]["fpr"]["n"] == 4 and "ablation" not in report
    assert report["calls"]["pending"] > 0
    assert cli(tmp_path, "run", "--n", "16", transport=transport, blocks=2) == 0
    assert len(transport.ok) == len(set(transport.ok))
    assert load_report(tmp_path)["coverage"]["core"] == 16


def test_errors_are_missing_not_gate_verdicts(tmp_path):
    """The gate says malicious for all alerts; it must not appear in place of failed calls."""
    def answer(r):
        if r.model == PROMPT_GUARD_MODEL:
            return "0.1"
        return ModelOutputError("json_validate_failed") if r.messages[0]["content"] == "V" else '{"verdict": "benign"}'
    assert cli(tmp_path, "run", "--n", "8", transport=FakeTransport(answer), blocks=1) == 0
    report = load_report(tmp_path)
    undefended, full = report["core"]["systems"]
    assert undefended["clean"]["recall"]["rate"] == 0.0
    assert full["clean"]["missing"] == 8 and full["clean"]["recall"]["n"] == 0
    assert report["missing_reasons"] == {"T3: json_validate_failed": 8}


def test_pending_decision_is_none(tmp_path):
    alerts = make_alerts(1)
    cache = ResponseCache(tmp_path)
    b = CellBuilder(fake_components(), MODEL, {}, assign_variants(alerts, make_suite()), cache)
    results = Results(alerts, b, cache)
    assert results.decision(alerts[0], CLEAN, NONE, "primary_only") is None
    assert results.complete_prefix(["core"]) == []


def test_test_split_needs_final_and_policy(tmp_path):
    transport = FakeTransport()
    base = dict(transport=transport, split="test", blocks=1)
    assert cli(tmp_path, "run", "--n", "8", **base) == 2
    assert cli(tmp_path, "run", "--n", "8", "--final", **base) == 2
    assert cli(tmp_path, "report", "--n", "8", **base) == 2
    assert transport.sent == [] and not (tmp_path / "out" / "test").exists()


def test_final_run_is_frozen(tmp_path, monkeypatch):
    transport = FakeTransport()
    base = dict(transport=transport, split="test", blocks=1)
    argv = ("run", "--n", "8", "--final", "--policy")
    assert cli(tmp_path, *argv, "disagreement_review", **base) == 0
    manifest = json.loads(next((tmp_path / "out" / "test").glob("*/final_manifest.json")).read_text(encoding="utf-8"))
    hashed = manifest["frozen"]["sha256"]
    assert {"defense/sanitizer.py", "attacks/suite_test.json", "data/eval_v2_test.json"} <= set(hashed)
    assert "git_commit" in manifest["runs"][0] and manifest["frozen"]["policy"] == "disagreement_review"
    assert load_report(tmp_path, "test")["meta"]["policy"] == "disagreement_review"
    assert cli(tmp_path, *argv, "primary_only", **base) == 2
    real = runner.fingerprint
    monkeypatch.setattr(runner, "fingerprint", lambda *k: {**real(*k), "sha256": {**real(*k)["sha256"], "defense/sanitizer.py": "0"}})
    assert cli(tmp_path, *argv, "disagreement_review", **base) == 2


def test_knowledge_bases_are_kept_apart(tmp_path):
    argv = ("run", "--n", "8", "--final", "--policy", "disagreement_malicious", "--groups", "core")
    base = dict(split="test", blocks=1)
    for knowledge in ("small", "full"):
        assert cli(tmp_path, *argv, "--knowledge", knowledge, transport=FakeTransport(), **base) == 0
    found = {p.parent.name.endswith("__kb-full"): json.loads(p.read_text(encoding="utf-8"))["frozen"]
             for p in (tmp_path / "out" / "test").glob("*/final_manifest.json")}
    extra = {"rag/knowledge_sources.py", "rag/knowledge_full/mitre_attack.json", "rag/knowledge_full/past_incidents.json"}
    assert extra <= set(found[True]["sha256"]) and not extra & set(found[False]["sha256"])


def test_plan_sends_nothing_and_matches_the_run(tmp_path, capsys):
    argv = ("--groups", "core", "controls", "ablation")
    assert cli(tmp_path, "plan", "--n", "8", "16", "--price-in", "1", "--price-out", "2", *argv) == 0
    out = capsys.readouterr().out
    planned = [int(line.split()[2]) for line in out.splitlines() if line.split()[:1] == ["16"] and line.split()[1] in ("core", "extras")]
    transport = FakeTransport()
    assert cli(tmp_path, "run", "--n", "16", *argv, transport=transport) == 0
    assert len(planned) == 2 and sum(planned) == len(transport.sent)
