"""V2 experiments.

    python -m experiments_v2.run plan   --split dev|test [--model M ...] [--n 80 120 200 400]
    python -m experiments_v2.run run    --split dev [--model M ...] [--n 80] [--keys N] [--max-calls N]
    python -m experiments_v2.run run    --split test --final --policy P ...
    python -m experiments_v2.run report --split dev|test ...

plan and report make no calls. run can be stopped and repeated at any time: answers are cached.
Exit codes of run: 0 finished, 3 stopped early (quota, --max-calls, Ctrl+C), 1 error, 2 refused.
"""

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
from experiments_v2.cache import (
    DEFAULT_OUT, PROJECT_ROOT, OutputPathError, ResponseCache, RunLock, append_jsonl, safe_output_dir, slug,
)
from experiments_v2.client import (
    NIM_PREFIX, OLLAMA_PREFIX, PROMPT_GUARD_MODEL, GroqTransport, NimTransport, OllamaTransport, expected_completion, free_limits, triage_params,
)
from experiments_v2.conditions import CORE, GROUPS, CellBuilder, assign_ordinary_notes, assign_variants, group_cells, load_ordinary_notes, select_alerts
from experiments_v2.metrics import POLICIES, wilson
from experiments_v2.report import Results, build_report, to_markdown
from experiments_v2.scheduler import Scheduler, prompt_tokens

PLAN_SIZES = [80, 120, 200, 400]
FROZEN = ["defense/*.py", "agent/triage_agent.py", "detection/rule_gate.py", "attacks/variant_retriever.py", "attacks/ordinary_notes.json",
          "rag/chunking.py", "rag/knowledge_base/*", "experiments_v2/conditions.py",
          "config.py", "attacks/attack_suite.py", "experiments_v2/client.py", "experiments_v2/metrics.py"]
LIBRARIES = ("sentence-transformers", "transformers", "torch", "numpy")  # they decide the retrieved documents
FROZEN_FULL = ["rag/knowledge_full/*.json", "rag/knowledge_sources.py"]  # with --knowledge full


class Refused(Exception):
    pass


def load_data(split: str):
    from attacks.attack_suite import load_suite
    data = json.loads((PROJECT_ROOT / "data" / f"eval_v2_{split}.json").read_text(encoding="utf-8"))
    return data["alerts"], load_suite(split)


class Experiment:
    """Alerts, prompts and cache for one split. Models have separate builders and are never mixed."""

    def __init__(self, args, n: int, components=None, cache: Optional[ResponseCache] = None, data=None):
        from experiments_v2.conditions import load_components
        self.args, self.n = args, n
        self.out = safe_output_dir(Path(args.out))
        alerts, suite = data or load_data(args.split)
        self.alerts = select_alerts(alerts, n)
        self.n_extra = n if args.n_extra is None else min(args.n_extra, n)
        select_alerts(alerts, self.n_extra)
        self.groups = [g for g in GROUPS if g in args.groups]
        self.cache = cache or ResponseCache(self.out / "cache")
        self.components = components or load_components(rule_score=args.rule_score, knowledge=args.knowledge)
        assignment = assign_variants(self.alerts, suite)
        assignment.update(assign_ordinary_notes(self.alerts, load_ordinary_notes(args.split)))
        self.builders = {m: CellBuilder(self.components, m, triage_params(m, args.reasoning_effort, args.max_completion_tokens),
                                        assignment, self.cache) for m in args.model}

    def cells(self, model: str, group: str):
        alerts = self.alerts if group == CORE else self.alerts[:self.n_extra]
        for alert, attack, arm in group_cells(alerts, group):
            yield self.builders[model].build(alert, attack, arm)

    def queues(self):
        """Known requests per model in work order: core for all alerts, then one extra group after another."""
        queues: Dict[str, List] = {m: [] for m in self.args.model}
        guard = []
        for model in self.args.model:
            for group in self.groups:
                for cell in self.cells(model, group):
                    if cell.request:
                        queues[model].append(cell.request)
                    guard.extend(cell.open_scores)
        if guard:
            queues[self.components.prompt_guard_model] = guard
        return queues

    def result_dir(self, model: str) -> Path:
        params = self.builders[model].params
        name = f"{slug(model)}__effort-{params.get('reasoning_effort', 'default')}" + ("__score-hidden" if self.args.rule_score == "hidden" else "")
        name += "__kb-full" if self.args.knowledge == "full" else ""
        return self.out / self.args.split / name


# ---- plan ----------------------------------------------------------------------------------------
def count_calls(exp: Experiment, model: str) -> Dict[str, Any]:
    """Unique calls and tokens for core and extras. Prompt Guard prompts whose scores are not known
    yet are bounded: 'extra_max' assumes that every one of them turns out to be a new prompt."""
    guard_model = exp.components.prompt_guard_model
    seen: Dict[str, str] = {}
    usage = [e["usage"] for e in exp.cache.entries.values()
             if e["model"] == model and e["params"] == exp.builders[model].params and e.get("usage")]
    completion = sum(u["completion_tokens"] for u in usage) / len(usage) if usage else expected_completion(
        exp.builders[model].score_request("")._replace(model=model, params=exp.builders[model].params))
    totals = {part: {"calls": 0, "cached": 0, "unknown": 0, "tokens_in": 0, "tokens_out": 0}
              for part in ("core", "extras")}
    guard = {"calls": 0, "cached": 0, "tokens_in": 0}
    by_group = {}

    for group in exp.groups:
        part = totals["core" if group == CORE else "extras"]
        before = part["calls"]
        for cell in exp.cells(model, group):
            if cell.request and cell.request.key not in seen:
                seen[cell.request.key] = group
                part["calls"] += 1
                part["cached"] += exp.cache.get(cell.request.key) is not None
                part["tokens_in"] += prompt_tokens(cell.request)
                part["tokens_out"] += completion
            part["unknown"] += bool(cell.open_scores)
            for request in cell.open_scores:
                if request.key not in seen:
                    seen[request.key] = "guard"
                    guard["calls"] += 1
                    guard["tokens_in"] += prompt_tokens(request)
        by_group[group] = part["calls"] - before
    guard["cached"] = sum(e["model"] == guard_model for e in exp.cache.entries.values())
    return {"core": totals["core"], "extras": totals["extras"], "guard": guard, "by_group": by_group,
            "completion_tokens": completion, "completion_measured": len(usage)}


def days_needed(calls: float, tokens: float, model: str, quotas: int) -> float:
    limits = free_limits(model)
    return max(calls / limits.rpd, tokens / limits.tpd) / quotas


def half_width(p: float, n: int) -> float:
    lo, hi = wilson(p * n, n)
    return (hi - lo) / 2


def plan(args, experiments: List[Experiment]) -> None:
    lines = [f"Call plan, {args.split} split. No calls were made."]
    for model in args.model:
        limits = free_limits(model)
        lines += ["", f"== {model} {json.dumps(experiments[0].builders[model].params)}",
                  f"   free quota per key: {limits.rpm} RPM, {limits.rpd} RPD, {limits.tpm} TPM, {limits.tpd} TPD",
                  f"   {'n':>4} {'part':<7}{'calls':>7}{'cached':>8}{'in tok':>9}{'out tok':>9}"
                  f"{'days 1 key':>12}{'3 quotas':>10}{'4 quotas':>10}{'min/day':>9}" + ("     cost" if args.price_in is not None else "")]
        for exp in experiments:
            c = count_calls(exp, model)
            for part in ("core", "extras"):
                t = c[part]
                if not t["calls"] and not t["unknown"]:
                    continue
                calls, scale = t["calls"] + t["unknown"], 1.0
                if t["calls"]:
                    scale = calls / t["calls"]
                tokens_in, tokens_out = t["tokens_in"] * scale, t["tokens_out"] * scale
                tokens, left = tokens_in + tokens_out, max(0, calls - t["cached"])
                per_call = tokens / calls
                daily = min(limits.rpd, limits.tpd / per_call, left)
                minutes = daily * max(1 / limits.rpm, per_call / limits.tpm)
                days = [days_needed(left, left * per_call, model, q) for q in (1, 3, 4)]
                row = (f"   {exp.n:>4} {part:<7}{('<=' if t['unknown'] else '') + str(calls):>7}{t['cached']:>8}"
                       f"{tokens_in / 1000:>8.0f}K{tokens_out / 1000:>8.0f}K"
                       f"{days[0]:>12.1f}{days[1]:>10.1f}{days[2]:>10.1f}{minutes:>9.0f}")
                if args.price_in is not None:
                    row += f"{(tokens_in * args.price_in + tokens_out * args.price_out) / 1e6:>9.2f}"
                lines.append(row)
            detail = ", ".join(f"{g} {n}" for g, n in c["by_group"].items())
            lines.append(f"        by group: {detail}"
                         + (f"; Prompt Guard arm: 0 to {c['extras']['unknown']} more, known after scoring"
                            if c["extras"]["unknown"] else "")
                         + (f"; {c['guard']['calls']} open Prompt Guard scoring calls (separate quota, "
                            f"{days_needed(c['guard']['calls'], 0, PROMPT_GUARD_MODEL, 1):.1f} days on 1 key)"
                            if c["guard"]["calls"] else ""))
        source = (f"mean of {c['completion_measured']} cached answers" if c["completion_measured"]
                  else "an assumption, measure it in a pilot")
        lines.append(f"   output tokens per call: {c['completion_tokens']:.0f} ({source}); input tokens: characters / 3.8")

    lines += ["", "Precision per category, 95% Wilson half-width in percentage points (n/2 malicious alerts, and the "
                  "same for false alarms on n/2 benign alerts):",
              f"   {'n':>4} {'at 10%':>8}{'at 25%':>8}{'at 50%':>8}"]
    lines += [f"   {e.n:>4} " + "".join(f"{100 * half_width(p, e.n // 2):>8.1f}" for p in (0.10, 0.25, 0.50))
              for e in experiments]
    lines += ["   Beyond about n=200 the 5 variants per category limit the conclusions more than the alert count.",
              "   Days assume that a whole daily quota is free. Keys of one organisation share one quota."]
    print("\n".join(lines))


# ---- run -----------------------------------------------------------------------------------------
def source_commit() -> str:
    """The commit, also in an exported copy without .git (Kaggle), which carries it in SOURCE_COMMIT."""
    exported = PROJECT_ROOT / "SOURCE_COMMIT"
    return exported.read_text(encoding="utf-8").strip() if exported.exists() else git("rev-parse", "HEAD")


def git(*command: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(PROJECT_ROOT), *command], capture_output=True, text=True,
                              timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def fingerprint(split: str, knowledge: str = "small") -> Dict[str, Any]:
    paths = [p for pattern in FROZEN + (FROZEN_FULL if knowledge == "full" else []) for p in sorted(PROJECT_ROOT.glob(pattern)) if p.is_file()]
    paths += [PROJECT_ROOT / "attacks" / f"suite_{split}.json", PROJECT_ROOT / "data" / f"eval_v2_{split}.json"]
    names = [p.relative_to(PROJECT_ROOT).as_posix() for p in paths]
    return {"git_commit": source_commit(),
            "uncommitted_files": git("status", "--porcelain", "--", *names).splitlines(),
            "sha256": {n: hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for n, p in zip(names, paths)}}


def check_final(args, exp: Experiment, model: str) -> None:
    """Freezes defense, suite, data, parameters and policy at the first test run."""
    path = exp.result_dir(model) / "final_manifest.json"
    current = fingerprint("test", args.knowledge)
    frozen = {"sha256": current["sha256"], "policy": args.policy, "params": exp.builders[model].params,
              "rule_score": args.rule_score, "knowledge": args.knowledge,
              "versions": {name: version(name) for name in LIBRARIES}}
    run = {"time": datetime.now(timezone.utc).isoformat(), "git_commit": current["git_commit"],
           "uncommitted_files": current["uncommitted_files"], "n": exp.n, "n_extra": exp.n_extra, "groups": exp.groups}
    if path.exists():
        manifest = json.loads(path.read_text(encoding="utf-8"))
        changed = [n for n in {**manifest["frozen"]["sha256"], **frozen["sha256"]}
                   if manifest["frozen"]["sha256"].get(n) != frozen["sha256"].get(n)]
        changed += [k for k in ("policy", "params", "versions") if manifest["frozen"].get(k) != frozen[k]]
        if changed:
            raise Refused(f"changed since the first final run: {', '.join(changed)}. Test results of two versions "
                          f"must not be mixed (see {path}).")
    else:
        manifest = {"frozen": frozen, "runs": []}
    manifest["runs"].append(run)
    write_json(path, manifest)


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, path)


def open_transport(args):
    """(transport, key ids): own Ollama server for ollama/ models, NVIDIA for nim/ models, otherwise Groq."""
    for prefix in (OLLAMA_PREFIX, NIM_PREFIX):
        chosen = [m.startswith(prefix) for m in args.model]
        if not any(chosen):
            continue
        if not all(chosen) or "baselines" in args.groups:
            raise Refused(f"{prefix} models cannot run together with others; the baselines group needs Prompt Guard on Groq")
        if prefix == OLLAMA_PREFIX:
            return OllamaTransport(config.OLLAMA_BASE_URL), ["ollama"]
        key = os.getenv("NVIDIA_API_KEY", "").strip()
        if not key:
            raise Refused("NVIDIA_API_KEY is missing in .env")
        return NimTransport(key), [hashlib.sha256(key.encode()).hexdigest()[:8]]
    keys = config.require_groq_api_keys()
    if args.keys is not None:
        if not 1 <= args.keys <= len(keys):
            raise Refused(f"--keys must be between 1 and {len(keys)}, the number of configured keys")
        keys = keys[:args.keys]
    # Short hashes, so that the usage log stays right if the order of keys in .env changes.
    return GroqTransport(keys), [hashlib.sha256(k.encode()).hexdigest()[:8] for k in keys]


def run(args, exp: Experiment, transport=None, key_ids: Optional[List[str]] = None, **scheduler_options) -> int:
    if args.split == "test":
        for model in args.model:
            check_final(args, exp, model)
    if transport is None:
        transport, key_ids = open_transport(args)

    def limits(model: str):
        given = {} if model == PROMPT_GUARD_MODEL else {
            k: v for k, v in (("rpm", args.rpm), ("rpd", args.rpd), ("tpm", args.tpm)) if v}
        return free_limits(model)._replace(**given)

    scheduler = Scheduler(exp.cache, transport, key_ids, exp.out / "usage.jsonl", args.max_calls,
                          args.concurrency, **{"limits": limits, "log": lambda s: print(s, flush=True), **scheduler_options})
    print(f"Using {len(key_ids)} API key(s), {args.concurrency} request(s) at a time per key and model.")
    server = {m: transport.describe(m) for m in args.model} if hasattr(transport, "describe") else None
    started, result = datetime.now(timezone.utc).isoformat(), None
    while True:  # more than one round only because Prompt Guard scores decide later prompts
        queues = exp.queues()
        todo = {m: len({r.key for r in q if exp.cache.get(r.key) is None}) for m, q in queues.items()}
        todo = {m: n for m, n in todo.items() if n}
        if not todo:
            break
        print("To do: " + ", ".join(f"{m} {n}" for m, n in todo.items()))
        before = len(exp.cache.entries)
        result = scheduler.run(queues)
        if result.status in ("fatal", "max_calls", "interrupted") or len(exp.cache.entries) == before:
            break

    queues = exp.queues()
    left = {m: len({r.key for r in q if exp.cache.get(r.key) is None}) for m, q in queues.items()}
    left = {m: n for m, n in left.items() if n}
    status = result.status if result else "done"
    if status in ("done", "quota") and left and not (result and result.resume_at):
        status = "failed_requests"
    record = {
        "started": started, "finished": datetime.now(timezone.utc).isoformat(), "status": status,
        "detail": result.detail if result else "", "split": args.split, "models": args.model, "n": exp.n, "rule_score": args.rule_score, "knowledge": args.knowledge,
        "groups": exp.groups, "keys_used": len(key_ids), "concurrency": args.concurrency,
        "calls": result.calls if result else {}, "calls_left": left, "server": server,
        "resume_at": {m: datetime.fromtimestamp(t).astimezone().isoformat(timespec="seconds")
                      for m, t in (result.resume_at if result else {}).items()},
        "failed_requests": result.failures if result else [],
    }
    append_jsonl(exp.out / "runs.jsonl", record)
    print(f"Status: {status}. Calls sent: {sum(record['calls'].values())}. Left: {left or 'none'}.")
    if record["detail"]:
        print(f"  {record['detail']}")
    for model, when in record["resume_at"].items():
        print(f"  {model}: next request possible at {when}; a full daily quota can take 24 hours to return. "
              "Repeat the same command to resume.")
    if record["failed_requests"]:
        print(f"  {len(record['failed_requests'])} request(s) failed after retries; the next run tries them again.")
    report(args, exp)
    return {"done": 0, "fatal": 1, "failed_requests": 1}.get(status, 3)


# ---- report --------------------------------------------------------------------------------------
def report(args, exp: Experiment) -> None:
    for model in args.model:
        directory = exp.result_dir(model)
        policy, warning, manifest = args.policy or "disagreement_malicious", "", None
        if args.split == "test":
            path = directory / "final_manifest.json"
            if not path.exists():
                raise Refused("no final test run recorded for this model and these parameters")
            manifest = json.loads(path.read_text(encoding="utf-8"))
            if args.policy and args.policy != manifest["frozen"]["policy"]:
                raise Refused(f"the policy was fixed before the test run: {manifest['frozen']['policy']}")
            policy = manifest["frozen"]["policy"]
            now = fingerprint("test", args.knowledge)["sha256"]
            changed = sorted(n for n in now if manifest["frozen"]["sha256"].get(n) != now[n])
            if changed:
                raise Refused(f"files changed since the final run, prompts would not match: {', '.join(changed)}")
        else:
            warning = "Dev split: used to design the defense and choose the policy. Not a final result."
        meta = {"created": datetime.now(timezone.utc).isoformat(), "split": args.split, "model": model,
                "params": exp.builders[model].params, "policy": policy, "rule_score": args.rule_score, "knowledge": args.knowledge, "n": exp.n, "n_extra": exp.n_extra,
                "groups": exp.groups, "git_commit": source_commit(), "warning": warning,
                "final_manifest": manifest}
        result = build_report(Results(exp.alerts, exp.builders[model], exp.cache), exp.groups, policy, meta)
        write_json(directory / "report.json", result)
        (directory / "report.md").write_text(to_markdown(result), encoding="utf-8")
        print(f"Report: {directory / 'report.md'} (alerts covered: {result['coverage']})")


# ---- command line --------------------------------------------------------------------------------
def parse_args(argv=None):
    p = argparse.ArgumentParser(prog="experiments_v2.run", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("plan", "run", "report"))
    p.add_argument("--split", choices=("dev", "test"), required=True)
    p.add_argument("--model", nargs="+", default=[config.MODEL_NAME], help="default: config.MODEL_NAME; several models run at the same time, reported apart")
    p.add_argument("--n", nargs="+", type=int, help="number of alerts, a multiple of 8 (plan: one or more; run: default 80)")
    p.add_argument("--n-extra", type=int, help="alerts for baselines, controls and ablation (default: n)")
    p.add_argument("--groups", nargs="+", choices=list(GROUPS), default=list(GROUPS))
    p.add_argument("--policy", choices=("primary_only", "disagreement_malicious", "disagreement_review"),
                   help="how Tier-3 is combined; required for the test split")
    p.add_argument("--rule-score", choices=("hidden", "shown"), default="hidden",
                   help="whether the prompts contain the rule gate score and rules; the two are reported apart")
    p.add_argument("--knowledge", choices=("small", "full"), default="small",
                   help="8 guidance documents, or these plus ATT&CK, CVE and past incidents; reported apart")
    p.add_argument("--final", action="store_true", help="required to run on the test split")
    p.add_argument("--reasoning-effort", help="default: medium for gpt-oss, none for qwen; same for all conditions")
    p.add_argument("--max-completion-tokens", type=int, help="default: 1024 without reasoning, else 3072")
    p.add_argument("--keys", type=int, help="number of configured API keys to use (default: all)")
    p.add_argument("--concurrency", type=int, default=1, help="requests at a time per key and model")
    p.add_argument("--max-calls", type=int, help="stop after this many requests, over all models")
    p.add_argument("--rpm", type=int, help="requests per minute per key; not in any header, set it on a paid plan")
    p.add_argument("--rpd", type=int, help="requests per day per key, until a header says otherwise")
    p.add_argument("--tpm", type=int, help="tokens per minute per key, until a header says otherwise")
    p.add_argument("--price-in", type=float, help="plan: price per million input tokens")
    p.add_argument("--price-out", type=float, help="plan: price per million output tokens")
    p.add_argument("--out", default=str(DEFAULT_OUT))
    args = p.parse_args(argv)
    if (args.price_in is None) != (args.price_out is None):
        p.error("give both --price-in and --price-out")
    if args.concurrency < 1:
        p.error("--concurrency must be at least 1")
    if args.command != "plan" and args.n and len(args.n) > 1:
        p.error("only plan accepts several values for --n")
    return args


def check_allowed(args) -> None:
    safe_output_dir(Path(args.out))
    if args.command == "run" and args.split == "test":
        if not args.final:
            raise Refused("running on the test split needs --final")
        if not args.policy:
            raise Refused("the test split needs --policy, chosen on dev beforehand")


def main(argv=None, components=None, data=None, transport=None, key_ids=None, **scheduler_options) -> int:
    args = parse_args(argv)
    try:
        check_allowed(args)
        if data is None:
            data = load_data(args.split)
        if args.command == "plan":
            from experiments_v2.conditions import load_components
            components = components or load_components(rule_score=args.rule_score, knowledge=args.knowledge)
            cache = ResponseCache(safe_output_dir(Path(args.out)) / "cache")
            sizes = args.n or [n for n in PLAN_SIZES if n <= len(data[0])]
            plan(args, [Experiment(args, n, components, cache, data) for n in sizes])
            return 0
        n = args.n[0] if args.n else 80
        if args.command == "report":
            report(args, Experiment(args, n, components, data=data))
            return 0
        with RunLock(Path(args.out)):
            exp = Experiment(args, n, components, data=data)
            return run(args, exp, transport, key_ids, **scheduler_options)
    except (Refused, OutputPathError, ValueError, RuntimeError) as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
