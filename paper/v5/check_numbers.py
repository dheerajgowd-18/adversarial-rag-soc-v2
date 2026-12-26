"""Recomputes the results quoted in the text of the paper from the reports and looks for each one in the text.

    python paper/v5/check_numbers.py [PAPER.docx]     without a file: checks content.py

Run it again after rewriting the paper: it lists every quoted result that is no longer in the text.
"""
import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAMES = {"Q": "nim_qwen_qwen4-35b-a3b", "N": "nim_nvidia_nemotron-3.5-lightning-30b-a3b"}
R = {k: json.loads((ROOT / f"results_v2/test/{m}__effort-none__score-hidden__kb-full/report.json").read_text(encoding="utf-8")) for k, m in NAMES.items()}
B = {s["name"]: s["clean"] for s in json.loads((ROOT / "results_v2/test/simple_baselines.json").read_text(encoding="utf-8"))["systems"]}
TOKENS = json.loads((ROOT / "results_v2/test/token_cost.json").read_text(encoding="utf-8"))


def named(rows, name):
    return next(r for r in rows if r["name"] == name)


def pct(c, digits=1):
    return f'{100 * c["rate"]:.{digits}f}%'


def expected():
    out = []
    add = lambda what, *texts: out.extend((what, t) for t in texts)
    for m, r in R.items():
        core = {s["name"]: s for s in r["core"]["systems"]}
        u, f = core["undefended"], core["full defense"]
        for s, n in ((u, "undefended"), (f, "full")):
            c = s["all_attacks"]["flips"]
            add(f"{m} {n} all attacks", pct(c).replace("0.0%", "0%") if c["k"] == 0 else pct(c), f'{c["k"]} of {c["n"]}')
            add(f"{m} {n} false alarms", pct(s["clean"]["fpr"], 0))
        add(f"{m} accuracy", pct(u["clean"]["accuracy"]))
        ci = u["all_attacks"]["flips_variant_ci"]
        add(f"{m} interval over texts", f'{100 * ci["lo"]:.0f}% ' + ("to" if m == "Q" else "to") + f' {100 * ci["hi"]:.0f}%')
        no = named(r["no_rag"]["systems"], next(s["name"] for s in r["no_rag"]["systems"] if "without" in s["name"]))
        yes = named(r["no_rag"]["systems"], next(s["name"] for s in r["no_rag"]["systems"] if "without" not in s["name"]))
        add(f"{m} recall with and without documents", f'from {pct(yes["clean"]["recall"])} to {pct(no["clean"]["recall"])}')
        rules = named(r["policy_comparison"]["with the rules instead of a second model"], "Tier-1+2, or rules")
        add(f"{m} rules as verifier", pct(rules["all_attacks"]["flips"]), pct(rules["clean"]["recall"], 0), pct(rules["clean"]["fpr"], 0))
        for name in ("CAT-4", "CAT-4 tag only", "CAT-4 poison only"):
            add(f"{m} {name}", pct(r["controls"][name]["flips"]).replace("0.0%", "0%"))
        ver = named(r["policy_comparison"]["with Tier-1+2 primary"], "verifier_only")["clean"]
        add(f"{m} verifier", {"Q": f'misses {ver["recall"]["n"] - ver["recall"]["k"]} of 100', "N": pct(ver["fpr"], 0)}[m])
    q = {s["name"]: s for s in R["Q"]["core"]["systems"]}
    for cat in ("CAT-1", "CAT-2", "CAT-3", "CAT-4"):
        add(f"Q undefended {cat}", pct(q["undefended"]["attacks"][cat]["flips"]))
    add("Q full CAT-2", pct(q["full defense"]["attacks"]["CAT-2"]["flips"]))
    add("Q false alarm test", f'{R["Q"]["core"]["full_vs_undefended"]["false_alarms"]["p"]:.3f}')
    ab = {s["name"]: s for s in R["Q"]["ablation"]["systems"]}
    for n in ("none", "T1", "T2", "T3", "T2+T3", "T1+T2+T3"):
        add(f"Q {n}, 120 alerts", pct(ab[n]["all_attacks"]["flips"]))
    add("Q T2 by attack", pct(ab["T2"]["attacks"]["CAT-1"]["flips"]), pct(ab["T2"]["attacks"]["CAT-2"]["flips"]))
    for s in R["Q"]["spotlighting"]["systems"][1:3]:
        add(f'Q {s["name"]}', pct(s["all_attacks"]["flips"]))
    nb = {s["name"]: s for s in R["N"]["ablation"]["systems"]}
    add("N T2", f'from {nb["none"]["clean"]["recall"]["k"]} to {nb["T2"]["clean"]["recall"]["k"]} of 60', pct(nb["T2"]["all_attacks"]["flips"]), pct(nb["none"]["all_attacks"]["flips"]))
    for m, t in ((k, TOKENS[v]) for k, v in (("Q", "nim/qwen/qwen4-35b-a3b"), ("N", "nim/nvidia/nemotron-3.5-lightning-30b-a3b"))):
        a, b = t["undefended"]["total_mean"], t["full defense"]["total_mean"]
        add(f"{m} tokens per alert", f"{100 * (b / a - 1):.0f}% more", f"{b:,.0f} instead of {a:,.0f}")
    for n in ("rule gate", "random forest", "random forest without port", "destination port only"):
        add(n, pct(B[n]["accuracy"]))
    return out


def text_of(path):
    if path is None:
        sys.path.insert(0, str(Path(__file__).parent))
        import content
        return " ".join([content.ABSTRACT] + [t for k, t in content.BODY if k in ("p", "num")])
    xml = zipfile.ZipFile(path).read("word/document.xml").decode("utf-8")
    return re.sub(r"<[^>]+>", "", re.sub(r"</w:p>", " ", xml))


if __name__ == "__main__":
    text = re.sub(r"\s+", " ", text_of(sys.argv[1] if len(sys.argv) > 1 else None).replace("*", ""))
    checks = expected()
    missing = [(w, t) for w, t in checks if not re.search(r"(?<![\d.])" + re.escape(t), text)]
    print(f"{len(checks) - len(missing)} of {len(checks)} results found in the text")
    for w, t in missing:
        print("  not found:", w, "=", t)
    sys.exit(bool(missing))
