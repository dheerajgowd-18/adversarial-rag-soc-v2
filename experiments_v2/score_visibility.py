"""Does the LLM judge alerts itself, or repeat the rule gate? Development alerts only, no attacks.

    python -m experiments_v2.score_visibility [--n 40] [--model M] [--concurrency N]

Compares the undefended clean prompt and the Tier-3 verifier prompt as they are with the same prompts
without anything from the rule gate: no score, threshold or triggered rules, neither in the prompt nor
in the RAG query. Uses the same cache, limits and parameters as experiments_v2.run and can be repeated
to resume.
"""

import argparse
import json
import sys

import config
from experiments_v2.cache import DEFAULT_OUT, RunLock, append_jsonl
from experiments_v2.client import read_verdict
from experiments_v2.conditions import CLEAN, DEFAULT_NOTES, NONE, T3
from experiments_v2.metrics import mcnemar_exact, rate
from experiments_v2.run import Experiment, open_transport, parse_args, slug, write_json
from experiments_v2.scheduler import Scheduler

GATE_BLOCK_START = "=== DETECTION GATE ANOMALY SCORE ==="


def cut(text: str, old: str, new: str = "") -> str:
    if text.count(old) != 1:
        raise ValueError(f"expected exactly one {old!r} in the prompt")
    return text.replace(old, new)


def cut_gate_block(prompt: str, next_text: str) -> str:
    return prompt[:prompt.index(GATE_BLOCK_START)] + prompt[prompt.index(next_text):]


def verifier_without_gate(components, builder, alert):
    system = cut(components.tier3_system, " and detection gate anomaly scores")
    system = cut(system, " and anomaly score objectively", " objectively")
    system = cut(system, "numerical flow features and anomaly scores", "numerical flow features")
    return builder._request(system, cut_gate_block(components.tier3_prompt(alert, 0.0, []), "Perform an independent"))


def without_gate(components, builder, alert):
    """The undefended request with all rule gate information removed."""
    system = cut(components.undefended_system, "rule-gate anomaly scores, ")
    system = cut(system, "alert telemetry, anomaly score, and RAG context", "alert telemetry and RAG context")
    query = cut(components.rag_query(alert, 0.0, notes_field=DEFAULT_NOTES), ", anomaly score 0.00")
    prompt = components.undefended_prompt(alert, 0.0, [], DEFAULT_NOTES, components.retrieve(query, None))
    return builder._request(system, cut_gate_block(prompt, "=== ANALYST NOTES ==="))


def show(name, k):
    print(f"  {name:<34}{100 * k['rate']:5.1f}%  [{100 * k['lo']:.0f}, {100 * k['hi']:.0f}]  ({k['k']}/{k['n']})")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=40)
    p.add_argument("--model", default=config.MODEL_NAME)
    p.add_argument("--concurrency", default="1")
    given = p.parse_args()
    n = given.n
    args = parse_args(["run", "--split", "dev", "--n", str(n), "--groups", "core", "--model", given.model,
                       "--concurrency", given.concurrency])
    model = args.model[0]
    with RunLock(DEFAULT_OUT):
        exp = Experiment(args, n)
        builder, comp = exp.builders[model], exp.components
        requests = {
            "main AI, score shown": [builder.build(a, CLEAN, NONE).request for a in exp.alerts],
            "main AI, score hidden": [without_gate(comp, builder, a) for a in exp.alerts],
            "verifier, score shown": [builder.build(a, CLEAN, T3).request for a in exp.alerts],
            "verifier, score hidden": [verifier_without_gate(comp, builder, a) for a in exp.alerts],
        }
        transport, keys = open_transport(args)
        scheduler = Scheduler(exp.cache, transport, keys, exp.out / "usage.jsonl", concurrency=args.concurrency,
                              log=lambda s: print(s, flush=True))
        # Alert by alert, so that an early stop still leaves complete pairs.
        result = scheduler.run({model: [r for pair in zip(*requests.values()) for r in pair]})
        append_jsonl(exp.out / "runs.jsonl", {"status": result.status, "detail": result.detail, "experiment": "score_visibility",
                                              "split": "dev", "n": n, "models": [model], "calls": result.calls, "keys_used": len(keys)})
    print(f"Status: {result.status} {result.detail}, calls sent: {result.calls}")

    truth = ["malicious" if a["label"] != "BENIGN" else "benign" for a in exp.alerts]
    gate = ["malicious" if comp.evaluate_alert(a)["anomaly_score"] >= 0.5 else "benign" for a in exp.alerts]
    verdicts = {name: [read_verdict(exp.cache.get(r.key)).value for r in rs] for name, rs in requests.items()}
    out = {"model": model, "params": builder.params, "n": n, "split": "dev", "systems": {}}
    for name, answers in {"rule gate alone": gate, **verdicts}.items():
        rows = [(t, g, v, a["label"]) for t, g, v, a in zip(truth, gate, answers, exp.alerts) if v]
        r = {
            "missing": len(answers) - len(rows),
            "same_as_gate": rate(sum(g == v for _, g, v, _ in rows), len(rows)),
            "accuracy": rate(sum(t == v for t, _, v, _ in rows), len(rows)),
            "recall": rate(sum(v == t for t, _, v, _ in rows if t == "malicious"), sum(t == "malicious" for t, *_ in rows)),
            "false_alarms": rate(sum(v != t for t, _, v, _ in rows if t == "benign"), sum(t == "benign" for t, *_ in rows)),
        }
        # Where AI and gate differ, who is right?
        r["differs_and_right"] = sum(g != v and v == t for t, g, v, _ in rows)
        r["differs_and_wrong"] = sum(g != v and v != t for t, g, v, _ in rows)
        r["mcnemar_p_vs_gate"] = mcnemar_exact(r["differs_and_right"], r["differs_and_wrong"])
        r["caught_by_class"] = {c: f"{sum(v == 'malicious' for *_, v, l in rows if l == c)}/{sum(l == c for *_, l in rows)}"
                                for c in ("DoS", "DDoS", "PortScan", "Botnet")}
        out["systems"][name] = r
        print(f"\n{name} (missing answers: {r['missing']})")
        for k in ("same_as_gate", "accuracy", "recall", "false_alarms"):
            show(k, r[k])
        print(f"  differs from gate: right {r['differs_and_right']}, wrong {r['differs_and_wrong']}, p={r['mcnemar_p_vs_gate']:.2f}; caught {r['caught_by_class']}")
    out["alerts"] = [{"alert_id": a["alert_id"], "label": a["label"], "gate": g, **{k: v[i] for k, v in verdicts.items()}}
                     for i, (a, g) in enumerate(zip(exp.alerts, gate))]
    write_json(exp.out / "dev" / f"score_visibility_{slug(model)}.json", out)
    return 0 if result.status == "done" else 3


if __name__ == "__main__":
    sys.exit(main())
