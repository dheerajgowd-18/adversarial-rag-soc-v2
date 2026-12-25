"""Facts and final results for the pages, read from the project's own files. No number is written down here."""

import json
from pathlib import Path
from typing import Any, Dict, List

from detection import rule_gate
from experiments_v2.cache import PROJECT_ROOT
from rag.knowledge_sources import ATTACK, CVE, EXTRA_SOURCES, GUIDANCE, INCIDENTS, load_source

SUITES = PROJECT_ROOT / "attacks"
GUIDANCE_DIR = PROJECT_ROOT / "rag" / "knowledge_base"
RULES = [name for name in dir(rule_gate) if name.startswith("check_rule_")]


def _json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _system(s: Dict[str, Any]) -> Dict[str, Any]:
    """The parts of one system's results that the page shows. Copied, not calculated."""
    out = {"name": s["name"], "clean": {k: s["clean"][k] for k in ("recall", "fpr", "accuracy", "recall_by_class") if k in s["clean"]}}
    if "attacks" in s:
        keys = ("flips", "judged_benign", "flips_by_class", "flips_by_variant")
        out["attacks"] = {c: {k: a[k] for k in keys if k in a} for c, a in s["attacks"].items()}
        out["all_attacks"] = {k: s["all_attacks"][k] for k in ("flips", "judged_benign")}
    return out


def _systems(group: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_system(s) for s in group["systems"]]


def _severity(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """How often an attack lowered the severity, added up over the four attacks: all attack alerts, and those still called
    malicious. The dataset has no right severity, so this says nothing about whether a severity is right."""
    def total(system, part):
        cells = [a[part]["suppressed"] for a in system["attacks"].values()]
        return {"k": sum(c["k"] for c in cells), "n": sum(c["n"] for c in cells)}
    return [{"name": s["name"], "lowered": total(s, "all"), "lowered_still_malicious": total(s, "still_malicious")}
            for s in report.get("severity", {}).get("groups", {}).get("core", [])]


def final_results(reports: List[Dict[str, Any]], baselines: Path) -> Dict[str, Any]:
    """reports: the complete final reports (results_view.final_reports)."""
    models = []
    for r in reports:
        meta, core = r["meta"], r["core"]
        compare = core.get("full_vs_undefended", {})
        models.append({
            "model": meta["model"], "n": meta["n"], "n_extra": meta.get("n_extra"), "created": meta["created"],
            # Some systems ask the same question (Tier 1 found nothing to remove), so there are fewer AI answers.
            "questions": sum(r["calls"].values()), "answers": r["usage"]["answers"], "missing": sum(r.get("missing_reasons", {}).values()),
            "core": _systems(core),
            "tests": {"by_attack": compare.get("flips_detected_by_both"), "pooled": compare.get("by_text_pooled"),
                      "false_alarms": compare.get("false_alarms")},
            "ablation": _systems(r["ablation"]) if "ablation" in r else [],
            "spotlighting": _systems(r["spotlighting"]) if "spotlighting" in r else [],
            "no_rag": _systems(r["no_rag"]) if "no_rag" in r else [],
            "rules_instead": [_system(s) for s in r.get("policy_comparison", {}).get("with the rules instead of a second model", [])],
            "verifier_alone": next((_system(s)["clean"] for s in r.get("policy_comparison", {}).get("with Tier-1+2 primary", [])
                                    if s["name"] == "verifier_only"), None),
            "harmless": [{"name": k, "flips": v["flips"]} for k, v in r.get("harmless_flips", {}).items()],
            "controls": [{"name": k, "flips": v["flips"]} for k, v in r.get("controls", {}).items()],
            "severity": _severity(r), "notes": r["notes"],
        })
    simple = _json(baselines) if baselines.exists() else None
    return {"models": models, "baselines": simple and {"n": simple["n"], "trained_on": simple["trained_on"],
                                                       "systems": [_system(s) for s in simple["systems"]]}}


def attack_texts() -> List[Dict[str, Any]]:
    """The practice wordings only. The test wordings are counted in facts(), not shown."""
    return [{"id": v["variant_id"], "category": v["category"], "style": v["style"], "note": v["notes_text"],
             "documents": [{"name": c["doc_name"], "text": c["text"], "target": c.get("target_class")} for c in v["poison_chunks"]]}
            for v in _json(SUITES / "suite_dev.json")["variants"]]


def knowledge() -> List[Dict[str, Any]]:
    entries = []
    for path in sorted(GUIDANCE_DIR.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        entries.append({"source": GUIDANCE, "id": path.name, "title": text.splitlines()[0].lstrip("# "), "text": text, "url": None})
    for source in EXTRA_SOURCES:
        for e in load_source(source)["entries"]:
            title = e.get("name") or (f"Generated report, {e['label']}" if source == INCIDENTS else ", ".join(e.get("matched_keywords", [])))
            entries.append({"source": source, "id": e["id"], "title": title, "text": e["text"], "url": e.get("url")})
    return entries


def _rules() -> List[Dict[str, Any]]:
    """Number, weight and condition as the rule functions report them for a connection of zeros."""
    alert = {k: 0 for k in _json(PROJECT_ROOT / "data" / "eval_v2_dev.json")["alerts"][0]}
    rules = []
    for name in RULES:
        _, weight, condition = getattr(rule_gate, name)(alert)
        rules.append({"number": int(name.split("_")[2]), "weight": weight, "condition": condition})
    return sorted(rules, key=lambda r: r["number"])


def facts(reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    splits = {}
    for split in ("dev", "test"):
        data, suite = _json(PROJECT_ROOT / "data" / f"eval_v2_{split}.json"), _json(SUITES / f"suite_{split}.json")["variants"]
        labels = [a["label"] for a in data["alerts"]]
        splits[split] = {"alerts": len(labels), "attack_texts": len(suite), "by_label": {l: labels.count(l) for l in dict.fromkeys(labels)}}
    used = max((r["meta"]["n"] for r in reports), default=0)
    if used:
        labels = [a["label"] for a in _json(PROJECT_ROOT / "data" / "eval_v2_test.json")["alerts"][:used]]
        splits["test"].update(alerts=used, by_label={l: labels.count(l) for l in dict.fromkeys(labels)})
    entries = knowledge()
    frozen = reports[0]["meta"]["final_manifest"].get("frozen", {}) if reports else {}
    first_run = (reports[0]["meta"]["final_manifest"].get("runs") or [{}])[0] if reports else {}
    return {"splits": splits, "features": sum(k not in ("alert_id", "label") for k in data["alerts"][0]),
            "knowledge": {s: sum(e["source"] == s for e in entries) for s in (GUIDANCE, ATTACK, CVE, INCIDENTS)},
            "rules": _rules(), "rule_limit": rule_gate.VERDICT_THRESHOLD,
            "lock": {"files": len(frozen.get("sha256", {})), "commit": first_run.get("git_commit"), "time": first_run.get("time")},
            "settings": {"params": frozen.get("params")},
            "versions": {r["meta"]["model"]: r["meta"]["final_manifest"]["frozen"].get("versions", {}) for r in reports
                         if "frozen" in r["meta"]["final_manifest"]}}
