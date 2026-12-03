"""One JSON line per tool call, so any agent run can be reconstructed.

Lines are shaped to load straight into a warehouse table (BigQuery, Postgres):
run_id, agent_id, tool, arguments, outcome, error, latency_ms, at.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .store import now


class RunLog:
    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict[str, Any]) -> None:
        if not self.path:
            return
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True, default=str) + "\n")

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
