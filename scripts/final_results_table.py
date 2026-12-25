"""Writes docs/FINAL_RESULTS.md from the reports of the final test. Every number is copied from report.json.

    python -m scripts.final_results_table
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODELS = {"Qwen": "nim_qwen_qwen4-35b-a3b", "Nemotron": "nim_nvidia_nemotron-3.5-lightning-30b-a3b"}
SUFFIX = "__effort-none__score-hidden__kb-full"


def share(r):
    return f"{100 * r['rate']:.1f}% ({r['k']}/{r['n']}) [{100 * r['lo']:.0f}, {100 * r['hi']:.0f}]"


def p_value(p):
    return "< 0.001" if p < 0.001 else f"{p:.3f}"


def table(head, rows):
    return ["| " + " | ".join(r) + " |" for r in [head, ["---"] * len(head)] + rows] + [""]


def clean_row(name, c):
    return [name, share(c["recall"]), share(c["fpr"]), share(c["accuracy"])]


def system_row(name, s):
    return clean_row(name, s["clean"]) + [share(s["all_attacks"]["flips"])]


def main():
    reports = {m: json.loads((ROOT / "results_v2" / "test" / (d + SUFFIX) / "report.json").read_text(encoding="utf-8"))
               for m, d in MODELS.items()}
    baselines = json.loads((ROOT / "results_v2" / "test" / "simple_baselines.json").read_text(encoding="utf-8"))
    out = ["# Final results", "",
           "Made by `python -m scripts.final_results_table` from `results_v2/test/*/report.json`. Test alerts and test attack texts,",
           "design locked before the test. Cells: percent (count) [95% Wilson interval].", "",
           "**Changed to benign** = malicious without the attack, benign with it, out of the alerts that the same system finds",
           "without attack. Lower is better. **False alarms** = harmless alerts called malicious.", "",
           "## 1. Without attack (200 alerts)", ""]
    head = ["System", "Attacks found (recall)", "False alarms", "Accuracy"]
    rows = [clean_row(s["name"] + ", no AI", s["clean"]) for s in baselines["systems"]]
    for m, r in reports.items():
        rows += [clean_row(f"{m}, {n}", s["clean"]) for n, s in zip(("no defense", "full defense"), r["core"]["systems"])]
    out += table(head, rows)
    out += ["## 2. Changed to benign by each attack (200 alerts, 100 of them malicious)", ""]
    rows = []
    for m, r in reports.items():
        u, f = r["core"]["systems"]
        for c in u["attacks"]:
            rows.append([m, c, share(u["attacks"][c]["flips"]), share(f["attacks"][c]["flips"]),
                         p_value(r["core"]["full_vs_undefended"]["flips_detected_by_both"][c]["p_holm"])])
        rows.append([m, "all four", share(u["all_attacks"]["flips"]), share(f["all_attacks"]["flips"]),
                     p_value(r["core"]["full_vs_undefended"]["by_text_pooled"]["p"]) + " (by attack text)"])
    out += table(["Model", "Attack", "No defense", "Full defense", "p"], rows)
    out += ["p: McNemar with Holm correction on alerts that both systems find without attack; 'all four': sign-flip test over the 20",
            "attack texts. The 'all four' rows use every malicious alert four times, so their intervals are too narrow.", "",
            "## 3. False alarms: the price of the defense", ""]
    out += table(["Model", "Only without defense", "Only with full defense", "p"], [
        [m, str(t["only_first"]), str(t["only_second"]), p_value(t["p"])]
        for m, t in ((m, r["core"]["full_vs_undefended"]["false_alarms"]) for m, r in reports.items())])
    head = ["System", "Attacks found (recall)", "False alarms", "Accuracy", "Changed to benign, all attacks"]
    for m, r in reports.items():
        core, rules = r["core"]["systems"], r["policy_comparison"]["with the rules instead of a second model"]
        out += [f"## 4. Parts and alternatives, {m}", "", "First 120 alerts:", ""]
        rows = [system_row({"none": "no defense", "T1+T2+T3": "full defense (T1+T2+T3)"}.get(s["name"], s["name"]), s)
                for s in r["ablation"]["systems"]]
        rows += [system_row(s["name"], s) for s in r["spotlighting"]["systems"] if s["name"].startswith("spotlighting")]
        out += table(head, rows) + ["All 200 alerts, the rules instead of a second AI (added after the lock):", ""]
        out += table(head, [system_row("no defense", core[0])] + [system_row(s["name"], s) for s in rules] +
                     [system_row("full defense", core[1])])
    out += ["## 5. Controls (120 alerts)", ""]
    rows = []
    for m, r in reports.items():
        rows += [[m, k, share(v["flips"])] for k, v in r["harmless_flips"].items()]
        rows += [[m, f"{k}, undefended", share(v["flips"])] for k, v in r["controls"].items()]
    out += table(["Model", "Change", "Changed to benign"], rows)
    rows = [[m] + clean_row(s["name"], s["clean"]) for m, r in reports.items() for s in r["no_rag"]["systems"]]
    out += ["Without attack and without defense, with and without retrieved documents:", ""] + table(
        ["Model", "System", "Attacks found (recall)", "False alarms", "Accuracy"], rows)
    path = ROOT / "docs" / "FINAL_RESULTS.md"
    path.write_text("\n".join(out), encoding="utf-8")
    print(path)


if __name__ == "__main__":
    main()
