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
"""

from __future__ import annotations

import base64
import json
import os
import time
from typing import Any

from .review import ReviewerClient, verify_signed
from .store import connect

LIST_WINDOW_SECONDS = 300
MAX_BODY = 16 * 1024


def list_message(timestamp: int) -> bytes:
    return f"commitguard-list:v1:{timestamp}".encode()


def _redact(row: dict) -> dict:
    return {"id": row["id"], "issue_id": row["issue_id"], "agent_id": row["agent_id"], "state": row["state"],
            "fields": sorted(row["changes"]), "digest": row["digest"], "expires_at": row["expires_at"],
            "leak_sources": bool(row.get("leak_sources"))}


def review_app(db_path: str, tracker_factory, signers_file: str):
    """ASGI app. tracker_factory(conn) returns the reviewer tracker holding the write credential."""
    if not signers_file or not os.path.isfile(signers_file):
        raise SystemExit("review-server needs COMMITGUARD_APPROVAL_SIGNERS (an ssh allowed_signers file): "
                         "signatures are its only authentication")

    def client() -> ReviewerClient:
        conn = connect(db_path)
        return ReviewerClient(conn, tracker_factory(conn), "awaiting signature")

    def signed_listing(headers: dict[str, str]) -> bool:
        sig = headers.get("x-commitguard-signature")
        stamp = headers.get("x-commitguard-time", "")
        if not sig or not stamp.isdigit() or abs(time.time() - int(stamp)) > LIST_WINDOW_SECONDS:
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
        if method == "GET" and path == "/healthz":
            return await respond(send, 200, {"ok": True})
        if method == "GET" and path == "/proposals":
            rows = client().pending()
            if signed_listing(headers):
                return await respond(send, 200, {"full": True, "proposals": rows})
            return await respond(send, 200, {"full": False, "proposals": [_redact(r) for r in rows]})
        if method == "POST" and path == "/decisions":
            try:
                data = json.loads(await read_body(receive) or b"{}")
                pid, decision = str(data.get("proposal_id", "")), data.get("decision")
                signature = str(data.get("signature", ""))
                reviewer = client()
                if decision == "approve":
                    result = reviewer.approve(pid, allow_leak=bool(data.get("allow_leak")), signature=signature)
                elif decision == "reject":
                    result = reviewer.reject(pid, str(data.get("reason", ""))[:500], signature=signature)
                else:
                    return await respond(send, 400, {"error": "decision must be approve or reject"})
                return await respond(send, 200, result)
            except PermissionError as exc:
                return await respond(send, 403, {"error": str(exc)})
            except LookupError as exc:
                return await respond(send, 404, {"error": str(exc)})
            except ValueError as exc:
                return await respond(send, 409, {"error": str(exc)})
        return await respond(send, 404, {"error": "not found"})

    return app
