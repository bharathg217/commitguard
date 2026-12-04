#!/usr/bin/env python3
"""HTTP load test for a running CommitGuard server (standard library only).

    python scripts/loadtest.py --url http://127.0.0.1:8080 --seconds 15 --workers 8

Each worker opens its own MCP session and loops over a realistic mix of read and refused
calls. Prints p50/p95/p99 latency, throughput and error rate; writes JSON and Markdown
reports; exits non-zero when p95 or the error rate is over budget, so CI can gate on it.
"""

from __future__ import annotations

import argparse
import http.client
import json
import statistics
import sys
import threading
import time
import urllib.parse
from pathlib import Path

ACCEPT = "application/json, text/event-stream"
MIX = [  # what an agent session typically does; the last two are refused by design
    ("search_issues", {"query": "login"}),
    ("get_issue", {"issue_id": "ENG-101"}),
    ("get_issue", {"issue_id": "ENG-102"}),
    ("list_my_proposals", {}),
    ("get_issue", {"issue_id": "SEC-001"}),
    ("update_issue", {"issue_id": "ENG-101", "status": "done"}),
]


class Session:
    def __init__(self, url: str):
        u = urllib.parse.urlsplit(url)
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        self.conn = cls(u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout=10)
        self.path = (u.path.rstrip("/") or "") + "/mcp"
        self.sid: str | None = None
        self.n = 0

    def post(self, payload: dict) -> tuple[int, dict | None]:
        headers = {"Content-Type": "application/json", "Accept": ACCEPT}
        if self.sid:
            headers["mcp-session-id"] = self.sid
        self.conn.request("POST", self.path, json.dumps(payload), headers)
        r = self.conn.getresponse()
        body = r.read()
        self.sid = r.getheader("mcp-session-id") or self.sid
        return r.status, (json.loads(body) if body else None)

    def open(self) -> None:
        status, _ = self.post({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "loadtest", "version": "1"}}})
        if status != 200:
            raise RuntimeError(f"initialize returned HTTP {status}")
        self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, name: str, args: dict) -> tuple[int, dict | None]:
        self.n += 1
        return self.post({"jsonrpc": "2.0", "id": self.n, "method": "tools/call",
                          "params": {"name": name, "arguments": args}})


def worker(url: str, until: float, out: list, errors: list, lock: threading.Lock) -> None:
    s = Session(url)
    try:
        s.open()
    except Exception as exc:  # noqa: BLE001
        with lock:
            errors.append(f"session: {exc}")
        return
    i = 0
    local: list[float] = []
    while time.perf_counter() < until:
        name, args = MIX[i % len(MIX)]
        i += 1
        t0 = time.perf_counter()
        try:
            status, body = s.call(name, args)
        except Exception as exc:  # noqa: BLE001
            with lock:
                errors.append(f"{name}: {exc}")
            try:
                s = Session(url)
                s.open()
            except Exception as reconnect_exc:  # noqa: BLE001
                with lock:
                    errors.append(f"reconnect: {reconnect_exc}")
                break
            continue
        local.append(time.perf_counter() - t0)
        # A refusal is a correct answer (isError or a JSON-RPC error), not a failure. HTTP errors are failures.
        if status != 200 or body is None:
            with lock:
                errors.append(f"{name}: HTTP {status}")
    with lock:
        out.extend(local)


def pct(values: list[float], p: float) -> float:
    return statistics.quantiles(values, n=100, method="inclusive")[int(p) - 1] if len(values) > 1 else values[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--seconds", type=float, default=15)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--p95-budget-ms", type=float, default=250)
    ap.add_argument("--max-error-rate", type=float, default=0.0)
    ap.add_argument("--out", default="loadtest-report")
    a = ap.parse_args()

    latencies: list[float] = []
    errors: list[str] = []
    lock = threading.Lock()
    until = time.perf_counter() + a.seconds
    threads = [threading.Thread(target=worker, args=(a.url, until, latencies, errors, lock)) for _ in range(a.workers)]
    start = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - start
    if not latencies:
        print("no successful requests:", errors[:5])
        return 1

    total = len(latencies)
    report = {
        "url": a.url, "workers": a.workers, "seconds": round(elapsed, 2), "requests": total,
        "throughput_rps": round(total / elapsed, 1),
        "p50_ms": round(pct(latencies, 50) * 1000, 2), "p95_ms": round(pct(latencies, 95) * 1000, 2),
        "p99_ms": round(pct(latencies, 99) * 1000, 2), "max_ms": round(max(latencies) * 1000, 2),
        "errors": len(errors), "error_rate": round(len(errors) / (total + len(errors)), 4),
        "p95_budget_ms": a.p95_budget_ms, "sample_errors": errors[:5],
    }
    report["passed"] = report["p95_ms"] <= a.p95_budget_ms and report["error_rate"] <= a.max_error_rate
    Path(a.out + ".json").write_text(json.dumps(report, indent=2))
    md = (f"### Load test: {'PASSED' if report['passed'] else 'FAILED'}\n\n"
          f"| workers | requests | throughput | p50 | p95 (budget) | p99 | errors |\n|---|---|---|---|---|---|---|\n"
          f"| {a.workers} | {total} | {report['throughput_rps']} req/s | {report['p50_ms']} ms | "
          f"{report['p95_ms']} ms ({a.p95_budget_ms:g}) | {report['p99_ms']} ms | {len(errors)} |\n")
    Path(a.out + ".md").write_text(md)
    print(md)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
