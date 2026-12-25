"""Recorded demo runs: the real saved answers of the practice experiments, put through the live-demo graph once.

    python -m dashboard.recordings        writes results_v2/demo_recordings/<model>.json. No network, no quota.

The dashboard only reads these files, so a recorded run needs no internet, no key, no LangGraph and no search model.
A recording has the same form as the answer of /api/triage. Practice (dev) alerts and practice attacks only.
The files contain full AI answers, like results_v2/cache.
"""

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from experiments_v2.cache import DEFAULT_OUT, ResponseCache, Request, slug

RECORDINGS = Path(DEFAULT_OUT) / "demo_recordings"
MODELS = ("nim/qwen/qwen4-35b-a3b", "nim/nvidia/nemotron-3.5-lightning-30b-a3b")


class NotRecorded(Exception):
    pass


def record(model: str, cache: ResponseCache, components=None, limit: Optional[int] = None) -> Dict[str, Any]:
    """Every practice alert for which all answers of the demo are saved. Others are left out, never filled in."""
    from dashboard.graph_demo import ATTACKS, GraphDemo
    from experiments_v2.client import triage_params
    from experiments_v2.conditions import CLEAN
    params = triage_params(model)

    def saved(system: str, user: str) -> str:
        request = Request(model, params, [{"role": "system", "content": system}, {"role": "user", "content": user}])
        entry = cache.get(request.key)
        if not entry or entry["status"] != "ok" or not entry.get("content"):
            raise NotRecorded
        return entry["content"]

    demo = GraphDemo(call_model=saved, components=components)
    alerts = {}
    for alert in demo.alert_list()[:limit]:
        attacks = [a for a in ATTACKS if a == CLEAN or (alert["alert_id"], a) in demo.variants]
        try:
            runs = {a: {side: demo.run(alert["alert_id"], a, side == "defended") for side in ("undefended", "defended")}
                    for a in attacks}
        except NotRecorded:
            continue
        for pair in runs.values():
            for run in pair.values():
                run.update(model=model, fake=False)
        alerts[alert["alert_id"]] = runs
    return {"model": model, "split": "dev", "alerts": alerts}


def write_all(directory: Path = RECORDINGS) -> None:
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    from experiments_v2.conditions import load_components
    cache, components = ResponseCache(Path(DEFAULT_OUT) / "cache"), load_components(rule_score="hidden", knowledge="full")
    directory.mkdir(parents=True, exist_ok=True)
    for model in MODELS:
        data = record(model, cache, components)
        path = directory / f"{slug(model)}.json"
        path.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"{path}: {len(data['alerts'])} alerts")


@lru_cache(maxsize=8)
def _load(path: Path, changed: int) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _all(directory: Path) -> List[Dict[str, Any]]:
    data = [_load(p, p.stat().st_mtime_ns) for p in sorted(directory.glob("*.json"))]
    order = {m: i for i, m in enumerate(MODELS)}
    return sorted(data, key=lambda d: order.get(d["model"], len(order)))


def index(directory: Path = RECORDINGS) -> List[Dict[str, Any]]:
    """What is recorded, with the two verdicts of each run, so that a page can offer good examples."""
    return [{"model": d["model"], "alerts": [
        {"alert_id": alert_id, "label": runs["clean"]["defended"]["true_label"],
         "runs": {attack: {side: pair[side]["final"]["verdict"] for side in pair} for attack, pair in runs.items()}}
        for alert_id, runs in d["alerts"].items()]} for d in _all(directory)]


def get(model: str, alert_id: str, attack: str, directory: Path = RECORDINGS) -> Dict[str, Any]:
    """{"undefended": run, "defended": run}. KeyError if it is not recorded."""
    return {d["model"]: d for d in _all(directory)}[model]["alerts"][alert_id][attack]


if __name__ == "__main__":
    write_all()
