"""One JSON line per tool call, so any agent run can be reconstructed.

Lines are shaped to load straight into a warehouse table (BigQuery, Postgres):
run_id, agent_id, tool, arguments, outcome, error, latency_ms, at.

Set COMMITGUARD_RUNLOG=- to write the lines to stderr instead (containers, Cloud Logging). stderr, not
stdout, because the stdio transport uses stdout for the MCP protocol itself.
Every record is also counted in commitguard.metrics, whether or not it is written anywhere.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .metrics import METRICS
from .store import now

# Agent-chosen values (arguments, unknown tool names, errors that quote them) are cut before
# they are written: a line must stay small enough for log pipelines to keep it (Cloud Logging
# takes at most 256 KiB per entry), and json.dumps can turn one character into six bytes.
MAX_TEXT = 200
MAX_ITEMS = 20
MAX_DEPTH = 3
MAX_LINE = 16 * 1024


def _cut(text: str, limit: int = MAX_TEXT) -> str:
    return text if len(text) <= limit else f"{text[:limit]}...(cut {len(text) - limit} chars)"


def _bounded(value: Any, depth: int = 0) -> Any:
    if isinstance(value, str):
        return _cut(value)
    if isinstance(value, dict | list | tuple) and depth >= MAX_DEPTH:
        return f"(cut: nested {type(value).__name__} of {len(value)} items)"
    if isinstance(value, dict):
        items = list(value.items())
        out = {_cut(str(k), 64): _bounded(v, depth + 1) for k, v in items[:MAX_ITEMS]}
        if len(items) > MAX_ITEMS:
            out["..."] = f"(cut {len(items) - MAX_ITEMS} more items)"
        return out
    if isinstance(value, list | tuple):
        seq = [_bounded(v, depth + 1) for v in list(value)[:MAX_ITEMS]]
        if len(value) > MAX_ITEMS:
            seq.append(f"(cut {len(value) - MAX_ITEMS} more items)")
        return seq
    return value


def _line(record: dict[str, Any]) -> str:
    record = {**record}
    for field in ("tool", "error"):
        if isinstance(record.get(field), str):
            record[field] = _cut(record[field], MAX_TEXT if field == "tool" else 500)
    if "arguments" in record:
        record["arguments"] = _bounded(record["arguments"])
    line = json.dumps(record, sort_keys=True, default=str)
    if len(line) > MAX_LINE:  # still too big: keep only the argument names
        args = record.get("arguments")
        names = sorted(_cut(str(k), 64) for k in args)[:MAX_ITEMS] if isinstance(args, dict) else []
        record["arguments"] = {"keys": names, "cut": f"arguments were {len(line)} bytes in the log"}
        line = json.dumps(record, sort_keys=True, default=str)
    return line + "\n"


class RunLog:
    def __init__(self, path: str | Path | None):
        self.stdout = path == "-"
        self.path = Path(path) if path and not self.stdout else None
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict[str, Any]) -> None:
        METRICS.observe(record)
        if not (self.path or self.stdout):
            return
        if self.stdout:  # Cloud Logging reads "severity" from JSON lines
            record = {"severity": "INFO" if record.get("outcome") == "ok" else "WARNING", **record}
        line = _line(record)
        with self._lock:
            if self.stdout:
                sys.stderr.write(line)
                sys.stderr.flush()
            elif self.path is not None:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)

    @contextmanager
    def call(self, run_id: str, agent_id: str, tool: str, arguments: dict[str, Any]) -> Iterator[dict]:
        rec: dict[str, Any] = {"at": now(), "run_id": run_id, "agent_id": agent_id,
                               "tool": tool, "arguments": arguments, "outcome": "ok", "error": None}
        start = time.perf_counter()
        try:
            yield rec
        except Exception as exc:  # recorded, then re-raised to the caller
            rec["outcome"] = "error"
            rec["error"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            rec["latency_ms"] = round((time.perf_counter() - start) * 1000, 2)
            self.write(rec)


def default_log() -> RunLog:
    return RunLog(os.environ.get("COMMITGUARD_RUNLOG", "runs/runlog.jsonl"))
