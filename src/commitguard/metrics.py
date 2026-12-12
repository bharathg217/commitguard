"""In-process metrics in Prometheus text format, with no extra dependency.

Every tool call recorded by RunLog is also counted here, so /metrics shows:
  commitguard_tool_calls_total{tool, outcome}          calls by result (ok / error / rejected_before_tool)
  commitguard_tool_latency_seconds{tool} (histogram)   how long each tool took
  commitguard_up, commitguard_build_info{version}      liveness and the running version
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Any

# Seconds. Covers a local SQLite call (~1 ms) up to a slow GitHub API round trip.
BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
_MAX_LABEL = 64


def _label(value: Any) -> str:
    """Label values come from tool names, which a client controls: keep them short and safe."""
    s = str(value)[:_MAX_LABEL]
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


class Metrics:
    # Unknown tool names are client-chosen; cap distinct label sets so they cannot grow memory forever.
    MAX_SERIES = 200

    def __init__(self, known_tools: set[str] | None = None) -> None:
        self._lock = threading.Lock()
        # The server's real tool names. Any other name (clients choose it freely) is counted as
        # "_unknown", so an agent spraying made-up tool names can't crowd the real tools out.
        self.known_tools = set(known_tools or ())
        self._clear()

    def _clear(self) -> None:
        self.started = time.time()
        self.calls: dict[tuple[str, str], int] = defaultdict(int)
        self.buckets: dict[str, list[int]] = {}
        self.sums: dict[str, float] = defaultdict(float)
        self.counts: dict[str, int] = defaultdict(int)

    def reset(self) -> None:
        with self._lock:
            self._clear()

    def observe(self, record: dict[str, Any]) -> None:
        tool = _label(record.get("tool", "unknown"))
        outcome = _label(record.get("outcome", "unknown"))
        if self.known_tools and tool not in self.known_tools:
            tool = "_unknown"
        latency_ms = record.get("latency_ms")
        with self._lock:
            if (tool, outcome) not in self.calls and len(self.calls) >= self.MAX_SERIES:
                tool = "_other"
            self.calls[(tool, outcome)] += 1
            if latency_ms is None:
                return
            if tool not in self.buckets and len(self.buckets) >= self.MAX_SERIES:
                tool = "_other"
            seconds = float(latency_ms) / 1000
            counts = self.buckets.setdefault(tool, [0] * len(BUCKETS))
            for i, edge in enumerate(BUCKETS):
                if seconds <= edge:
                    counts[i] += 1
            self.sums[tool] += seconds
            self.counts[tool] += 1

    def render(self, version: str) -> str:
        with self._lock:
            out = [
                "# HELP commitguard_up 1 while the server is running.",
                "# TYPE commitguard_up gauge",
                "commitguard_up 1",
                "# HELP commitguard_build_info Running version.",
                "# TYPE commitguard_build_info gauge",
                f'commitguard_build_info{{version="{_label(version)}"}} 1',
                "# HELP commitguard_uptime_seconds Seconds since the process started.",
                "# TYPE commitguard_uptime_seconds gauge",
                f"commitguard_uptime_seconds {time.time() - self.started:.0f}",
                "# HELP commitguard_tool_calls_total Tool calls by tool and outcome.",
                "# TYPE commitguard_tool_calls_total counter",
            ]
            for (tool, outcome), n in sorted(self.calls.items()):
                out.append(f'commitguard_tool_calls_total{{tool="{tool}",outcome="{outcome}"}} {n}')
            out += ["# HELP commitguard_tool_latency_seconds Tool call latency.",
                    "# TYPE commitguard_tool_latency_seconds histogram"]
            for tool in sorted(self.buckets):
                for edge, n in zip(BUCKETS, self.buckets[tool], strict=True):
                    out.append(f'commitguard_tool_latency_seconds_bucket{{tool="{tool}",le="{edge}"}} {n}')
                out.append(f'commitguard_tool_latency_seconds_bucket{{tool="{tool}",le="+Inf"}} {self.counts[tool]}')
                out.append(f'commitguard_tool_latency_seconds_sum{{tool="{tool}"}} {self.sums[tool]:.6f}')
                out.append(f'commitguard_tool_latency_seconds_count{{tool="{tool}"}} {self.counts[tool]}')
            return "\n".join(out) + "\n"


TOOLS = {"search_issues", "get_issue", "add_comment", "propose_update", "list_my_proposals", "propose_release"}
METRICS = Metrics(TOOLS)
