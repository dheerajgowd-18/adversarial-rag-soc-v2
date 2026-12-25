"""Small timing test: one undefended call against the full defense (primary and verifier).

    python -m experiments_v2.latency          shows the number of calls and stops
    python -m experiments_v2.latency --go     makes the calls

Dev alerts only, each with an ordinary analyst note. Requests are sent one at a time and never come from the
response cache, and answers are not added to it. Do not run it while another experiment uses the same account.
"""

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, NamedTuple, Optional

import numpy as np

from experiments_v2.cache import DEFAULT_OUT, OutputPathError, Request, RunLock, safe_output_dir, slug
from experiments_v2.client import FatalAPIError, ModelOutputError, RateLimited, TransientError, triage_params
from experiments_v2.conditions import DEFAULT_NOTES, ORDINARY, TOP_K, Components, assign_ordinary_notes, load_ordinary_notes
from experiments_v2.run import Refused, load_data, open_transport, write_json
from experiments_v2.scheduler import DEFAULT_WAIT, LONG_WAIT, MAX_TRIES

DEFAULT_MODEL = "nim/qwen/qwen4-35b-a3b"
UNDEFENDED, FULL = "undefended", "full defense"
CALLS = {UNDEFENDED: 1, FULL: 2}
LOCAL_STEPS = ("gate", "sanitize", "retrieval", "prompt", "verifier_prompt")

NOTES = [
    "On a free shared API the time of a call is mostly waiting in the provider's queue. It changes with the hour and "
    "with other users' load.",
    "Absolute seconds do not transfer to other hosting. The portable cost is the number of calls and the tokens in "
    "and out.",
    "The order of the two systems alternates from alert to alert, so that server drift affects both equally.",
    "A model call is timed from sending the request to the parsed answer, including network and connection setup.",
    "'Parallel verifier' is computed, not measured: gate + max(primary path, verifier path) from the same calls sent "
    "one after the other. The verifier needs only the telemetry, so it can start right after the gate.",
    "Only the successful attempt of a call is timed. Failed attempts and the waits after them are left out and "
    "counted. Alerts without an answer for every call are left out for both systems.",
    "Percentiles from about 20 alerts are rough; the 90th percentile rests on the two or three slowest alerts.",
    "Prompts may repeat earlier ones, and the provider may cache prompt prefixes; this cannot be seen from here.",
]


class CallFailed(Exception):
    pass


class Reply(NamedTuple):
    seconds: float
    tokens_in: Optional[int]
    tokens_out: Optional[int]


class Caller:
    """One request at a time, with a pause before each that is not timed."""

    def __init__(self, transport, pause: float, sleep: Callable, clock: Callable):
        self.transport, self.pause, self.sleep, self.clock = transport, pause, sleep, clock
        self.sent, self.retries, self.failures = 0, 0, []

    def send(self, request: Request) -> Reply:
        for attempt in range(1, MAX_TRIES + 1):
            self.sleep(self.pause)
            self.sent += 1
            self.retries += attempt > 1
            start = self.clock()
            try:
                answer = self.transport.send(request, 0)
                seconds = self.clock() - start
            except ModelOutputError as e:  # a repeat would give the same
                self.failures.append(e.reason)
                raise CallFailed(e.reason)
            except RateLimited as e:
                if e.daily or (e.retry_after or 0) > LONG_WAIT:
                    raise FatalAPIError("daily quota used up")
                error, wait = "rate limited", DEFAULT_WAIT if e.retry_after is None else e.retry_after
            except TransientError as e:
                error, wait = str(e), 2.0 ** attempt
            else:
                usage = answer.get("usage") or {}
                return Reply(seconds, usage.get("prompt_tokens"), usage.get("completion_tokens"))
            if attempt < MAX_TRIES:
                self.sleep(wait)
        self.failures.append(error)
        raise CallFailed(error)


def load_timed_components(rule_score: str, knowledge: str = "full") -> Components:
    """The components of the experiment, but retrieval is not remembered between the two systems."""
    from attacks.variant_retriever import VariantRetriever
    from experiments_v2.conditions import load_components
    retriever = VariantRetriever(one_per_document=True, **(
        {"knowledge": "full", "selection": "slots"} if knowledge == "full" else {}))
    components = load_components(retriever, rule_score, knowledge)
    # Each search uses new components, which have not stored any result. Building them takes well under 1 ms.
    components.retrieve = lambda query, variant: load_components(retriever, rule_score, knowledge).retrieve(query, variant)
    return components


def measure(c: Components, call: Callable[[Request], Reply], model: str, params: Dict[str, Any], alert: Dict[str, Any],
            notes: str, system: str, clock: Callable = time.perf_counter) -> Dict[str, Any]:
    """One alert through one system. The prompts are those of CellBuilder (checked by a test)."""
    seconds: Dict[str, float] = {}

    def timed(step: str, function: Callable, *args, **kwargs):
        start = clock()
        result = function(*args, **kwargs)
        seconds[step] = clock() - start
        return result

    def request(system_prompt: str, prompt: str) -> Request:
        return Request(model, params, [{"role": "system", "content": system_prompt}, {"role": "user", "content": prompt}])

    full = system == FULL
    gate = timed("gate", c.evaluate_alert, alert)
    score, rules = float(gate["anomaly_score"]), gate["triggered_rules"]
    if full:
        notes = timed("sanitize", c.sanitize, notes)[0] or DEFAULT_NOTES
    chunks = timed("retrieval", lambda: c.retrieve(c.rag_query(alert, score, notes_field=notes), None))
    prompt = timed("prompt", c.hardened_prompt if full else c.undefended_prompt, alert, score, rules, notes, chunks)
    replies = {"primary": call(request(c.hardened_system if full else c.undefended_system, prompt))}
    if full:
        prompt = timed("verifier_prompt", c.tier3_prompt, alert, score, rules)
        replies["verifier"] = call(request(c.tier3_system, prompt))

    local, model_time = sum(seconds.values()), sum(r.seconds for r in replies.values())
    result = {"local_steps": seconds, "calls": {k: r._asdict() for k, r in replies.items()},
              "local": local, "model": model_time, "sequential": local + model_time}
    if full:
        primary_path = seconds["sanitize"] + seconds["retrieval"] + seconds["prompt"] + replies["primary"].seconds
        verifier_path = seconds["verifier_prompt"] + replies["verifier"].seconds
        result["parallel"] = seconds["gate"] + max(primary_path, verifier_path)
    for field in ("tokens_in", "tokens_out"):  # unknown if any call reported none
        values = [getattr(r, field) for r in replies.values()]
        result[field] = None if None in values else sum(values)
    return result


def spread(values: List[Optional[float]]) -> Optional[Dict[str, Any]]:
    known = [v for v in values if v is not None]
    if not known:
        return None
    return {"n": len(known), "median": float(np.median(known)), "p90": float(np.percentile(known, 90))}


def summarise(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Only alerts measured for both systems, so that both are described on the same alerts."""
    complete = [r for r in rows if r[UNDEFENDED] and r[FULL]]
    out: Dict[str, Any] = {"alerts_started": len(rows), "alerts_used": len(complete), "systems": {}}
    for system in (UNDEFENDED, FULL):
        measured = [r[system] for r in complete]
        numbers = {f: spread([m.get(f) for m in measured])
                   for f in ("sequential", "parallel", "local", "model", "tokens_in", "tokens_out")}
        numbers["calls_per_alert"] = CALLS[system]
        numbers["local_steps"] = {s: spread([m["local_steps"].get(s) for m in measured]) for s in LOCAL_STEPS}
        numbers["model_calls"] = {k: spread([m["calls"][k]["seconds"] if k in m["calls"] else None for m in measured])
                                  for k in ("primary", "verifier")}
        out["systems"][system] = numbers
    # Paired per alert: the difference of two medians is not the median difference.
    out["added_by_defense"] = {
        f: spread([None if None in (r[FULL][f], r[UNDEFENDED][base]) else r[FULL][f] - r[UNDEFENDED][base]
                   for r in complete])
        for f, base in (("sequential", "sequential"), ("parallel", "sequential"), ("local", "local"),
                        ("tokens_in", "tokens_in"), ("tokens_out", "tokens_out"))}
    return out


def to_markdown(report: Dict[str, Any]) -> str:
    meta, s = report["meta"], report["summary"]

    def cell(value: Optional[Dict[str, Any]], scale: float, digits: int) -> str:
        return "-" if value is None else f"{scale * value['median']:.{digits}f} / {scale * value['p90']:.{digits}f}"

    u, f, d = s["systems"][UNDEFENDED], s["systems"][FULL], s["added_by_defense"]
    rows = [("calls per alert", str(u["calls_per_alert"]), str(f["calls_per_alert"]),
             str(f["calls_per_alert"] - u["calls_per_alert"]))]
    rows += [(title, *(cell(x[k], 1, 0) for x in (u, f, d)))
             for title, k in (("tokens in", "tokens_in"), ("tokens out", "tokens_out"))]
    rows += [("total, one call after the other (s)", *(cell(x["sequential"], 1, 2) for x in (u, f, d))),
             ("total, parallel verifier (s, computed)", "-", cell(f["parallel"], 1, 2), cell(d["parallel"], 1, 2))]
    rows += [(f"{k} call (s)", cell(u["model_calls"][k], 1, 2), cell(f["model_calls"][k], 1, 2), "")
             for k in ("primary", "verifier")]
    rows += [("all local steps (ms)", *(cell(x["local"], 1000, 2) for x in (u, f, d)))]
    rows += [(f"local: {k.replace('_', ' ')} (ms)", cell(u["local_steps"][k], 1000, 2),
              cell(f["local_steps"][k], 1000, 2), "") for k in LOCAL_STEPS]
    lines = [f"# Triage latency: dev alerts, {meta['model']}", "",
             f"Status: {meta['status']}. Started {meta['started']}, finished {meta['finished']}. "
             f"{s['alerts_used']} of {meta['n']} alerts used. Requests sent: {meta['requests_sent']}, of which retries: "
             f"{meta['retries']}. Calls without an answer: {len(meta['failed_calls'])}.", "",
             "Cells are median / 90th percentile over alerts. 'Added' is the paired difference per alert.", "",
             "| | Undefended | Full defense | Added |", "| --- | --- | --- | --- |"]
    lines += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(lines + ["", "## How to read", ""] + [f"- {n}" for n in report["notes"]] + [""])


def run(args, components: Components, alerts: List[Dict[str, Any]], notes: Dict[Any, Any], transport,
        sleep: Callable = time.sleep, clock: Callable = time.perf_counter) -> Path:
    params = triage_params(args.model)
    components.retrieve(DEFAULT_NOTES, None)  # the first embedding is slow; not timed
    caller = Caller(transport, args.pause, sleep, clock)
    rows, status = [], "done"
    started = datetime.now(timezone.utc)
    try:
        for i, alert in enumerate(alerts):
            order = (UNDEFENDED, FULL) if i % 2 == 0 else (FULL, UNDEFENDED)
            row: Dict[str, Any] = {"alert_id": alert["alert_id"], "order": list(order), UNDEFENDED: None, FULL: None}
            rows.append(row)
            for system in order:
                try:
                    row[system] = measure(components, caller.send, args.model, params, alert,
                                          notes[alert["alert_id"], ORDINARY].notes_text, system, clock)
                except CallFailed as e:
                    print(f"  {alert['alert_id']}, {system}: no answer ({e})")
            print(f"  {i + 1} of {len(alerts)} alerts")
    except FatalAPIError as e:
        status = f"stopped early: {e}"
    except KeyboardInterrupt:
        status = "stopped early by the user"
    report = {
        "meta": {"model": args.model, "params": params, "rule_score": args.rule_score, "knowledge": args.knowledge, "split": "dev", "n": len(alerts),
                 "pause": args.pause, "started": started.isoformat(), "finished": datetime.now(timezone.utc).isoformat(),
                 "status": status, "requests_sent": caller.sent, "retries": caller.retries,
                 "failed_calls": caller.failures},
        "notes": NOTES, "summary": summarise(rows), "alerts": rows}
    path = safe_output_dir(Path(args.out)) / "latency" / f"{slug(args.model)}_{started:%Y%m%dT%H%M%SZ}.json"
    write_json(path, report)
    path.with_suffix(".md").write_text(to_markdown(report), encoding="utf-8")
    print(f"Status: {status}. Report: {path.with_suffix('.md')}")
    return path


def parse_args(argv=None):
    p = argparse.ArgumentParser(prog="experiments_v2.latency", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--go", action="store_true", help="really make the calls")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--n", type=int, default=20, help="number of dev alerts, an even number")
    p.add_argument("--rule-score", choices=("hidden", "shown"), default="hidden")
    p.add_argument("--knowledge", choices=("full", "small"), default="full", help="as in the final test: full")
    p.add_argument("--pause", type=float, default=2.0, help="seconds before every request, not timed")
    p.add_argument("--out", default=str(DEFAULT_OUT))
    args = p.parse_args(argv)
    if args.n <= 0 or args.n % 2:
        p.error("--n must be even, so that each system goes first equally often")
    if args.pause < 0:
        p.error("--pause must not be negative")
    return args


def main(argv=None, components=None, data=None, transport=None, **run_options) -> int:
    args = parse_args(argv)
    try:
        safe_output_dir(Path(args.out))
        alerts = (data or load_data("dev"))[0]
        if args.n > len(alerts):
            raise Refused(f"--n {args.n} is more than the {len(alerts)} dev alerts")
        alerts = alerts[:args.n]
        calls = args.n * sum(CALLS.values())
        print(f"{args.model}: {args.n} dev alerts x ({CALLS[UNDEFENDED]} undefended + {CALLS[FULL]} full defense) = "
              f"{calls} calls, at most {calls * MAX_TRIES} requests with retries. One at a time.")
        if not args.go:
            print("No calls were made. Add --go to start. Another experiment on the same account would distort both.")
            return 0
        notes = assign_ordinary_notes(alerts, load_ordinary_notes("dev"))
        with RunLock(Path(args.out)):
            if transport is None:
                transport = open_transport(SimpleNamespace(model=[args.model], groups=[], keys=1))[0]
            path = run(args, components or load_timed_components(args.rule_score, args.knowledge), alerts, notes, transport, **run_options)
        return 0 if json.loads(path.read_text(encoding="utf-8"))["meta"]["status"] == "done" else 3
    except (Refused, OutputPathError, ValueError, RuntimeError) as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
