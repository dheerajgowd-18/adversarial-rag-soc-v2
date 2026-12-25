"""Append-only JSONL response cache, keyed by a hash of (model, params, messages), and output path safety."""

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = PROJECT_ROOT / "results_v2"


class OutputPathError(ValueError):
    pass


def safe_output_dir(path: Path) -> Path:
    """Inside the project only results_v2/ may be written; other locations (test folders) are allowed."""
    resolved = Path(path).resolve()
    if resolved == DEFAULT_OUT or DEFAULT_OUT in resolved.parents:
        return resolved
    if resolved == PROJECT_ROOT or PROJECT_ROOT in resolved.parents or resolved in PROJECT_ROOT.parents:
        raise OutputPathError(f"refusing to write to {resolved}: only {DEFAULT_OUT} is allowed in the project")
    return resolved


def slug(text: str) -> str:
    return "".join(c if c.isalnum() or c in "-." else "_" for c in text)


def append_jsonl(path: Path, record: Dict[str, Any]) -> None:
    """Durable append. If an interrupted write left half a line, starts a new one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False).encode("utf-8") + b"\n"
    with open(path, "a+b") as f:
        f.seek(0, os.SEEK_END)
        if f.tell():
            f.seek(-1, os.SEEK_END)
            if f.read(1) != b"\n":
                line = b"\n" + line
        f.write(line)
        f.flush()
        os.fsync(f.fileno())


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    """All complete records; torn lines are skipped."""
    records = []
    if path.exists():
        for raw in path.read_bytes().split(b"\n"):
            try:
                record = json.loads(raw.decode("utf-8"))
            except ValueError:
                continue
            if isinstance(record, dict):
                records.append(record)
    return records


class Request(NamedTuple):
    model: str
    params: Dict[str, Any]
    messages: List[Dict[str, str]]

    @property
    def key(self) -> str:
        blob = json.dumps([self.model, self.params, self.messages], sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class ResponseCache:
    """One file per model; the first entry for a key wins. Writes must be serialised by the caller."""

    def __init__(self, directory: Path):
        self.directory = safe_output_dir(directory)
        self.entries: Dict[str, Dict[str, Any]] = {}
        for path in sorted(self.directory.glob("*.jsonl")) if self.directory.exists() else []:
            for entry in read_jsonl(path):
                if "key" in entry and "status" in entry:
                    self.entries.setdefault(entry["key"], entry)

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        return self.entries.get(key)

    def put(self, request: Request, entry: Dict[str, Any]) -> None:
        entry = {"key": request.key, "model": request.model, "params": request.params,
                 "messages": request.messages, **entry}
        append_jsonl(self.directory / f"{slug(request.model)}.jsonl", entry)
        self.entries.setdefault(request.key, entry)


class RunLock:
    """OS lock, released even if the process dies, so two runs never pay for the same prompt."""

    def __init__(self, directory: Path):
        self.path = safe_output_dir(directory) / "run.lock"

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = open(self.path, "a+")
        try:
            self._lock(True)
        except OSError:
            self.file.close()
            raise RuntimeError(f"another run is using {self.path.parent}")
        return self

    def __exit__(self, *exc):
        self._lock(False)
        self.file.close()

    def _lock(self, acquire: bool) -> None:
        if os.name == "nt":
            import msvcrt
            self.file.seek(0)
            msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK if acquire else msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(self.file, (fcntl.LOCK_EX | fcntl.LOCK_NB) if acquire else fcntl.LOCK_UN)
