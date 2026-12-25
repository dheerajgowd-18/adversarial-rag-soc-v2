"""Live progress of the current run. Only reads files, so it is safe to use while a run is going.

    python -m experiments_v2.progress [--every 5] [--once]
"""

import argparse
import json
import os
import time
from pathlib import Path

from experiments_v2.cache import DEFAULT_OUT, read_jsonl

PLAN = "progress.json"
RECENT = 300  # seconds used for the speed


def write_plan(out: Path, queues) -> None:
    """Called by the scheduler: which answers does this run need, including those already saved?"""
    plan = {"started": time.time(), "models": {m: sorted({r.key for r in rs}) for m, rs in queues.items()}}
    temp = Path(out) / (PLAN + ".tmp")
    temp.parent.mkdir(parents=True, exist_ok=True)
    temp.write_text(json.dumps(plan), encoding="utf-8")
    os.replace(temp, Path(out) / PLAN)


def snapshot(out: Path, now: float) -> list:
    path = Path(out) / PLAN
    if not path.exists():
        return []
    plan = json.loads(path.read_text(encoding="utf-8"))
    entries = {}
    for file in (Path(out) / "cache").glob("*.jsonl"):
        for e in read_jsonl(file):
            if "key" in e and "status" in e:
                entries.setdefault(e["key"], e)
    usage = [u for u in read_jsonl(Path(out) / "usage.jsonl") if u["t"] >= plan["started"]]
    rows = []
    for model, keys in plan["models"].items():
        saved = [entries[k] for k in keys if k in entries]
        mine = [u for u in usage if u["model"] == model]
        # A sent request without a token count got no usable answer (server error) and is tried again.
        good = [u["t"] for u in mine if u["event"] == "sent" and u["tokens"]]
        window = max(min(RECENT, now - plan["started"]), 1)
        speed = 60 * sum(t > now - window for t in good) / window
        left = len(keys) - len(saved)
        rows.append({
            "model": model, "total": len(keys), "success": sum(e["status"] == "ok" for e in saved),
            "unreadable": sum(e["status"] != "ok" for e in saved), "left": left,
            "refused": sum(u["event"] == "refused" for u in mine),
            "other_failures": sum(u["event"] == "sent" and not u["tokens"] for u in mine),
            "per_minute": speed, "minutes_left": left / speed if speed else None,
            "last_answer_s": now - max(good) if good else None,
        })
    return rows


def show(row: dict) -> str:
    done = row["total"] - row["left"]
    share = done / row["total"] if row["total"] else 1.0
    bar = "#" * int(30 * share) + "-" * (30 - int(30 * share))
    lines = [row["model"], f"  [{bar}] {100 * share:.0f}%",
             f"  Total needed       {row['total']}",
             f"  Success (saved)    {row['success']}",
             f"  Unreadable answers {row['unreadable']}",
             f"  Remaining          {row['left']}",
             f"  Refused, too fast  {row['refused']}  (sent again automatically)",
             f"  Other failures     {row['other_failures']}  (usually tried again)",
             f"  Speed              {row['per_minute']:.1f} answers per minute"]
    if row["left"]:
        lines.append("  Time left          " + (f"about {row['minutes_left']:.0f} minutes" if row["minutes_left"] else "unknown"))
        if row["last_answer_s"] is not None:
            lines.append(f"  Last answer        {row['last_answer_s']:.0f} seconds ago")
    else:
        lines.append("  THIS STAGE IS COMPLETE")
    return "\n".join(lines)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--every", type=float, default=5)
    p.add_argument("--once", action="store_true")
    args = p.parse_args()
    try:
        while True:
            rows = snapshot(DEFAULT_OUT, time.time())
            if not args.once:
                os.system("cls" if os.name == "nt" else "clear")
            print(time.strftime("%H:%M:%S"), "\n" + ("\n\n".join(map(show, rows)) or "No run has started yet."), flush=True)
            if args.once:
                return 0
            print("\nCtrl+C closes this view only. The run continues.", flush=True)
            time.sleep(max(args.every, 1))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
