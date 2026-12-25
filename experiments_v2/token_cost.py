"""Tokens per alert with and without the defense, from the answers of the final test. Makes no calls.

    python -m experiments_v2.token_cost

Clean alerts of the test set (no note, no attack). Every answer must be in the cache, otherwise it stops.
"""

import json
from types import SimpleNamespace

import numpy as np

from experiments_v2.cache import DEFAULT_OUT
from experiments_v2.conditions import CLEAN, NONE, T1T2, T3, load_components
from experiments_v2.run import Experiment

MODELS = ("nim/qwen/qwen4-35b-a3b", "nim/nvidia/nemotron-3.5-lightning-30b-a3b")


def main():
    args = SimpleNamespace(model=list(MODELS), split="test", out=str(DEFAULT_OUT), groups=[], n_extra=None, rule_score="hidden",
                           knowledge="full", reasoning_effort="none", max_completion_tokens=None)
    exp = Experiment(args, 200, components=load_components(rule_score="hidden", knowledge="full"))
    report = {}
    for model in MODELS:
        def used(alert, arm):
            entry = exp.cache.get(exp.builders[model].build(alert, CLEAN, arm).request.key)
            if not entry or not entry.get("usage"):
                raise SystemExit(f"No recorded usage: {model}, {alert['alert_id']}, {arm}")
            return np.array([entry["usage"]["prompt_tokens"], entry["usage"]["completion_tokens"]])

        arms = {arm: np.array([used(a, arm) for a in exp.alerts]) for arm in (NONE, T1T2, T3)}
        systems = {"undefended": arms[NONE], "full defense": arms[T1T2] + arms[T3], "triage agent, Tiers 1+2": arms[T1T2],
                   "verifier": arms[T3]}
        report[model] = {name: {"alerts": len(v), "input_mean": float(v[:, 0].mean()), "output_mean": float(v[:, 1].mean()),
                                "total_mean": float(v.sum(axis=1).mean())} for name, v in systems.items()}
        for name, r in report[model].items():
            print(f"{model:45} {name:25} n={r['alerts']}  in {r['input_mean']:7.1f}  out {r['output_mean']:6.1f}  total {r['total_mean']:7.1f}")
    path = DEFAULT_OUT / "test" / "token_cost.json"
    path.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(path)


if __name__ == "__main__":
    main()
