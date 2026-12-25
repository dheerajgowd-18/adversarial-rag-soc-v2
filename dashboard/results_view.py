"""Reads the experiment reports (results_v2/<split>/<run>/report.json) for the results page. Never writes.

Test split: only the final design (rule score hidden, full knowledge base) is opened, and it is listed only when the
run covers all its alerts. Reports of other test runs are not opened at all.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

FINAL_DESIGN = "__score-hidden__kb-full"
KINDS = {"dev": "practice alerts", "test": "final test"}

MORE = {"ablation": "Parts of the defense", "spotlighting": "Spotlighting, a published defense",
        "no_rag": "With and without retrieved documents", "ordinary_notes": "With and without a harmless note"}


def _read(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _describe(split: str, name: str, report: Dict[str, Any]) -> Dict[str, Any]:
    meta = report["meta"]
    return {
        "id": f"{split}/{name}", "split": split, "kind": KINDS[split], "model": meta["model"], "n": meta["n"],
        "covered": report["coverage"].get("core", 0), "created": meta["created"], "policy": meta["policy"],
        "rule_score": meta.get("rule_score") or "shown",  # reports without the field are older than the option
        "knowledge": meta.get("knowledge") or "small",
        "final_design": name.endswith(FINAL_DESIGN),
        "warning": meta.get("warning", ""),
    }


def _reports(root: Path) -> Dict[str, Dict[str, Any]]:
    found = {}
    for split, pattern in (("test", f"*{FINAL_DESIGN}"), ("dev", "*")):
        for path in sorted((root / split).glob(f"{pattern}/report.json")):
            try:
                report = _read(path)
                run = _describe(split, path.parent.name, report)
            except (OSError, ValueError, KeyError):  # being replaced, or not a report
                continue
            if split == "test" and (run["covered"] < run["n"] or not report["meta"].get("final_manifest")):
                continue
            found[run["id"]] = {"run": run, "report": report}
    return found


def _short(systems: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [{"name": s["name"], "clean": {k: s["clean"][k] for k in ("recall", "fpr")},
             "flips": s["all_attacks"]["flips"] if "all_attacks" in s else None} for s in systems]


def list_runs(root: Path) -> Dict[str, Any]:
    found = _reports(root)
    runs = [r["run"] for r in found.values()]
    finals = [{"model": r["run"]["model"], "n": r["run"]["n"], "systems": _short(r["report"]["core"]["systems"])}
              for r in found.values() if r["run"]["split"] == "test"]
    runs.sort(key=lambda r: r["created"], reverse=True)
    runs.sort(key=lambda r: (r["split"] != "test", not r["final_design"], r["rule_score"] != "hidden"))
    return {"runs": runs, "finals": finals, "has_final": bool(finals)}


def final_reports(root: Path) -> List[Dict[str, Any]]:
    """The full reports of the complete final runs, main model first."""
    reports = [r["report"] for r in _reports(root).values() if r["run"]["split"] == "test"]
    return sorted(reports, key=lambda r: ("qwen" not in r["meta"]["model"], r["meta"]["model"]))


def run_summary(root: Path, run_id: str) -> Dict[str, Any]:
    """The main tables of one listed run. KeyError if it is not listed. Every number is copied from the report."""
    found = _reports(root)[run_id]
    report, core = found["report"], found["report"].get("core")
    systems: List[Dict[str, Any]] = []
    for s in core["systems"] if core else []:
        attacks = {**s["attacks"], "all four": s["all_attacks"]}
        systems.append({
            "name": s["name"], "clean": {k: s["clean"][k] for k in ("recall", "fpr", "accuracy", "missing")},
            "attacks": {name: {k: a[k] for k in ("judged_benign", "flips", "missing")} for name, a in attacks.items()}})
    more = [{"title": title, "covered": report["coverage"].get(group, 0), "systems": _short(report[group]["systems"])}
            for group, title in MORE.items() if group in report]
    harmless = [{"name": name, "flips": m["flips"]} for name, m in report.get("harmless_flips", {}).items()]
    return {"run": found["run"], "systems": systems, "more": more, "harmless": harmless, "calls": report["calls"], "notes": report["notes"]}
