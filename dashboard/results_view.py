"""Reads the experiment reports (results_v2/<split>/<run>/report.json) for the results page. Never writes.

Test split: only the final design (rule score hidden, full knowledge base) is opened, and it is listed only when the
run covers all its alerts. Reports of other test runs are not opened at all.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

FINAL_DESIGN = "__score-hidden__kb-full"
KINDS = {"dev": "practice alerts", "test": "final test"}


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


def list_runs(root: Path) -> Dict[str, Any]:
    runs = [r["run"] for r in _reports(root).values()]
    runs.sort(key=lambda r: r["created"], reverse=True)
    runs.sort(key=lambda r: (r["split"] != "test", not r["final_design"], r["rule_score"] != "hidden"))
    return {"runs": runs, "has_final": any(r["split"] == "test" for r in runs)}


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
    return {"run": found["run"], "systems": systems, "calls": report["calls"], "notes": report["notes"]}
