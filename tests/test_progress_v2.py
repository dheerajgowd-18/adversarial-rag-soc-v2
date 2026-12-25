import json

from experiments_v2.cache import Request, ResponseCache, append_jsonl
from experiments_v2.progress import show, snapshot, write_plan


def test_counts(tmp_path):
    reqs = [Request("m", {}, [{"role": "user", "content": str(i)}]) for i in range(5)]
    write_plan(tmp_path, {"m": reqs + reqs[:1]})
    start = json.loads((tmp_path / "progress.json").read_text())["started"]
    cache = ResponseCache(tmp_path / "cache")
    cache.put(reqs[0], {"status": "ok"})
    cache.put(reqs[1], {"status": "ok"})
    cache.put(reqs[2], {"status": "error"})
    cache.put(Request("m", {}, []), {"status": "ok"})  # belongs to another run
    for t, event, tokens in ((-5, "refused", None), (10, "refused", None), (20, "sent", 9), (30, "sent", 9), (40, "sent", None)):
        append_jsonl(tmp_path / "usage.jsonl", {"t": start + t, "model": "m", "event": event, "tokens": tokens})
    row, = snapshot(tmp_path, start + 60)
    assert (row["total"], row["success"], row["unreadable"], row["left"]) == (5, 2, 1, 2)
    assert (row["refused"], row["other_failures"], round(row["per_minute"], 3)) == (1, 1, 2)
    assert "Remaining          2" in show(row)


def test_no_run(tmp_path):
    assert snapshot(tmp_path, 0) == []
