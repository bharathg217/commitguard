#!/usr/bin/env bash
# Start a built CommitGuard image and check it behaves like a production container should.
#   scripts/smoke_test.sh commitguard:ci
set -euo pipefail
IMAGE="${1:?usage: smoke_test.sh <image>}"
NAME="cg-smoke-$$"
PORT="${PORT:-18080}"
cleanup() { docker logs "$NAME" > smoke-container.log 2>&1 || true; docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:8080" \
  --read-only --tmpfs /tmp --mount type=tmpfs,destination=/data,tmpfs-mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges \
  -e COMMITGUARD_SEED_DEMO=1 -e COMMITGUARD_ALLOW_UNAUTHENTICATED=1 "$IMAGE" >/dev/null

for i in $(seq 1 30); do
  curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1 && break
  sleep 1
  [ "$i" = 30 ] && { echo "FAIL: /healthz never came up"; exit 1; }
done
echo "ok   /healthz"
curl -fsS "http://127.0.0.1:${PORT}/readyz" >/dev/null && echo "ok   /readyz"

uid=$(docker exec "$NAME" id -u)
[ "$uid" != "0" ] && echo "ok   runs as non-root (uid $uid)" || { echo "FAIL: running as root"; exit 1; }

docker exec "$NAME" sh -c 'touch /home/app/.write-test 2>/dev/null' && { echo "FAIL: root filesystem is writable"; exit 1; }
echo "ok   root filesystem is read-only"

code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' -H 'Accept: application/json, text/event-stream' \
  -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "http://127.0.0.1:${PORT}/mcp")
case "$code" in 400|421) echo "ok   foreign Host header refused ($code)";; *) echo "FAIL: foreign Host got $code"; exit 1;; esac

python3 scripts/loadtest.py --url "http://127.0.0.1:${PORT}" --seconds "${LOAD_SECONDS:-10}" --workers 8 \
  --p95-budget-ms "${P95_BUDGET_MS:-250}" --out loadtest-report

if curl -fsS "http://127.0.0.1:${PORT}/metrics" | grep -q 'outcome="rejected_before_tool"'; then
  echo "ok   /metrics counted the refused write attempts"
else
  echo "FAIL: /metrics did not count the refused write attempts"; exit 1
fi
echo "SMOKE TEST PASSED"
