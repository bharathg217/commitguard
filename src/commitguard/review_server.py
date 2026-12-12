"""The reviewer process for a broker deployment: holds the tracker write credential and
applies a decision only when it carries a signature from a key in the allowed_signers file.

Run it next to the MCP server (same database, different process, ideally a different
container or user):

    COMMITGUARD_APPROVAL_SIGNERS=/config/allowed_signers commitguard review-server

The person reviewing needs no token at all, only their signing key:

    commitguard review  --remote http://broker:8090 --sign-with ~/.ssh/id_reviewer.pub
    commitguard approve p_123 --remote http://broker:8090 --sign-with ~/.ssh/id_reviewer.pub

Endpoints:
    GET  /proposals   pending proposals. Without a signed listing request only ids, issues,
                      agents, the names of changed fields, states and digests are shown; held
                      comment text and new titles (possibly private) need a signed request.
    POST /decisions   {"proposal_id", "decision": "approve"|"reject", "signature", "reason",
                      "allow_leak"}. Anyone may post; only a valid signature does anything.
    POST /decisions/batch  {"items": [{"proposal_id", "digest"}, ...] (1 to 50), "signature"}:
                      one signature approves every listed proposal at the listed digest. Each is
                      then checked and applied on its own; leak-flagged proposals are refused.
                      The answer lists the result for every proposal.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import time
from typing import Any

from .review import (
    ReviewerClient,
    batch_items,
    check_batch,
    proposal_digest,
    rotate_nonce,
    touch_keys_from_env,
    verify_decision,
    verify_signed,
)
from .store import connect

LIST_WINDOW_SECONDS = 300
SIGNATURE_CHECKS_AT_ONCE = 4  # ssh-keygen runs at a time; unsigned requests never start one
MAX_BODY = 32 * 1024  # a 50-proposal batch is about 6 KB


def list_message(timestamp: int) -> bytes:
    return f"commitguard-list:v1:{timestamp}".encode()


def _redact(row: dict) -> dict:
    return {"id": row["id"], "issue_id": row["issue_id"], "agent_id": row["agent_id"], "state": row["state"],
            "fields": sorted(row["changes"]), "digest": row["digest"], "expires_at": row["expires_at"],
            "leak_sources": bool(row.get("leak_sources"))}


DEFAULT_REVIEW_HOSTS = "localhost,localhost:*,127.0.0.1,127.0.0.1:*"


def _host_allowed(host: str, allowed: list[str]) -> bool:
    name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return any(host == a or (a.endswith(":*") and name == a[:-2]) for a in allowed)


def review_app(db_path: str, tracker_factory, signers_file: str, allowed_hosts: list[str] | None = None):
    """ASGI app. tracker_factory(conn) returns the reviewer tracker holding the write credential."""
    if not signers_file or not os.path.isfile(signers_file):
        raise SystemExit("review-server needs COMMITGUARD_APPROVAL_SIGNERS (an ssh allowed_signers file): "
                         "signatures are its only authentication")
    try:
        touch_keys_from_env()  # a malformed COMMITGUARD_TOUCH_KEYS stops the server at start, not mid-decision
    except ValueError as exc:
        raise SystemExit(str(exc)) from None

    checks = asyncio.Semaphore(SIGNATURE_CHECKS_AT_ONCE)

    async def checked(fn, *args):
        """Run a signature check off the event loop, a few at a time. Requests are never
        refused for volume: a valid signature always gets checked, just possibly later."""
        async with checks:
            return await asyncio.to_thread(fn, *args)
    hosts = allowed_hosts or [h.strip() for h in os.environ.get("REVIEW_ALLOWED_HOSTS", DEFAULT_REVIEW_HOSTS)
                              .split(",") if h.strip()]

    def client() -> ReviewerClient:
        conn = connect(db_path)
        return ReviewerClient(conn, tracker_factory(conn), "awaiting signature", signers=signers_file)

    def pre_check(proposal_id: str, decision: str, signature: str) -> None:
        conn = connect(db_path)
        try:
            row = conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise LookupError(f"proposal {proposal_id} not found")
        verify_decision(signers_file, decision, proposal_id, proposal_digest(row), signature)

    def lister() -> ReviewerClient:
        # Listing only reads the queue: no tracker, so anonymous requests spend no API quota.
        from .review import SqliteReviewerTracker
        conn = connect(db_path)
        return ReviewerClient(conn, SqliteReviewerTracker(conn), "viewer", signers=signers_file)

    def signed_listing(headers: dict[str, str]) -> bool:
        sig = headers.get("x-commitguard-signature")
        stamp = headers.get("x-commitguard-time", "")
        if not sig or not (stamp.isascii() and stamp.isdigit()) or len(stamp) > 12 \
                or abs(time.time() - int(stamp)) > LIST_WINDOW_SECONDS:
            return False
        try:
            armored = base64.b64decode(sig, validate=True).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            return False
        return verify_signed(signers_file, list_message(int(stamp)), armored) is not None

    async def respond(send, status: int, payload: Any) -> None:
        body = json.dumps(payload, indent=2, default=str).encode()
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]})
        await send({"type": "http.response.body", "body": body})

    async def read_body(receive) -> bytes:
        chunks, size = [], 0
        while True:
            msg = await receive()
            chunk = msg.get("body", b"")
            size += len(chunk)
            if size > MAX_BODY:
                raise ValueError("request too large")
            chunks.append(chunk)
            if not msg.get("more_body"):
                return b"".join(chunks)

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        method, path = scope.get("method"), scope.get("path")
        if not _host_allowed(headers.get("host", ""), hosts):
            return await respond(send, 421, {"error": "host not allowed"})
        if method == "GET" and path == "/healthz":
            return await respond(send, 200, {"ok": True})
        if method == "GET" and path == "/proposals":
            # Read-only and off the event loop: a busy database can't stall the server.
            rows = await asyncio.to_thread(lambda: lister().pending(expire=False))
            if headers.get("x-commitguard-signature") and await checked(signed_listing, headers):
                return await respond(send, 200, {"full": True, "proposals": rows})
            return await respond(send, 200, {"full": False, "proposals": [_redact(r) for r in rows]})
        if method == "POST" and path == "/decisions/batch":
            try:
                data = json.loads(await read_body(receive) or b"{}")
                if not isinstance(data, dict):
                    return await respond(send, 400, {"error": "send a JSON object"})
                signature = str(data.get("signature", ""))
                if "BEGIN SSH SIGNATURE" not in signature:  # costs nothing to refuse, so nothing to limit
                    raise PermissionError("a signed batch is required "
                                          "(commitguard approve --batch <id> <id> ... --sign-with <key>)")
                try:
                    items = batch_items(data.get("items"))
                except ValueError as exc:
                    return await respond(send, 400, {"error": str(exc)})
                # The signed message carries every digest, so it is checked without the database
                # or the tracker; only a genuine signature from a listed key goes further.
                await checked(check_batch, signers_file, items, signature)

                def decide_batch() -> dict:
                    return client().approve_batch(items, signature=signature)

                try:
                    result = await asyncio.to_thread(decide_batch)
                except Exception:
                    conn = connect(db_path)  # a valid batch failed as a whole: retire it for every item
                    try:
                        for pid in items:
                            rotate_nonce(conn, pid)
                    finally:
                        conn.close()
                    raise
                return await respond(send, 200, result)
            except PermissionError as exc:
                return await respond(send, 403, {"error": str(exc)})
            except ValueError as exc:
                return await respond(send, 409, {"error": str(exc)})
            except RuntimeError as exc:
                return await respond(send, 502, {"error": f"tracker unavailable: {exc}"})
        if method == "POST" and path == "/decisions":
            try:
                data = json.loads(await read_body(receive) or b"{}")
                if not isinstance(data, dict):
                    return await respond(send, 400, {"error": "send a JSON object"})
                pid, decision = str(data.get("proposal_id", "")), data.get("decision")
                signature = str(data.get("signature", ""))
                allow_leak = data.get("allow_leak") is True  # only a JSON true, and it must be signed too
                if decision not in ("approve", "reject"):
                    return await respond(send, 400, {"error": "decision must be approve or reject"})
                # Check the signature against the stored proposal first, with no tracker: anonymous
                # or forged requests never spend the reviewer token's API quota.
                if "BEGIN SSH SIGNATURE" not in signature:  # costs nothing to refuse, so nothing to limit
                    raise PermissionError("a signed decision is required (commitguard approve <id> --sign-with <key>)")
                await checked(pre_check, pid, "approve+leak" if decision == "approve" and allow_leak else decision,
                              signature)

                def decide() -> dict:
                    reviewer = client()
                    if decision == "approve":
                        return reviewer.approve(pid, allow_leak=allow_leak, signature=signature)
                    return reviewer.reject(pid, str(data.get("reason", ""))[:500], signature=signature)

                # Tracker calls can wait on rate limits: keep them off the event loop.
                try:
                    result = await asyncio.to_thread(decide)
                except Exception:
                    # A valid signature was presented and the decision still failed: retire it.
                    conn = connect(db_path)
                    try:
                        rotate_nonce(conn, pid)
                    finally:
                        conn.close()
                    raise
                return await respond(send, 200, result)
            except PermissionError as exc:
                return await respond(send, 403, {"error": str(exc)})
            except LookupError as exc:
                return await respond(send, 404, {"error": str(exc)})
            except ValueError as exc:
                return await respond(send, 409, {"error": str(exc)})
            except RuntimeError as exc:
                return await respond(send, 502, {"error": f"tracker unavailable: {exc}"})
        return await respond(send, 404, {"error": "not found"})

    return app
