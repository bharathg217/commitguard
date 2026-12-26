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

MAX_ERROR_CHARS = 1000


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
        line = json.dumps(record, sort_keys=True, default=str) + "\n"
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
            rec["error"] = f"{type(exc).__name__}: {exc}"[:MAX_ERROR_CHARS]  # messages can echo agent input
            raise
        finally:
            rec["latency_ms"] = round((time.perf_counter() - start) * 1000, 2)
            self.write(rec)


def default_log() -> RunLog:
    return RunLog(os.environ.get("COMMITGUARD_RUNLOG", "runs/runlog.jsonl"))
