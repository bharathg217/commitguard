"""The reviewer process for a broker deployment: holds the tracker write credential and
applies a decision only when it carries a signature from a key in the allowed_signers file,
or (with passkeys on) a passkey confirmation from a passkey in the allowed-passkeys file.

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
                      The answer lists the result for every proposal. Needs SSH signers:
                      passkey decisions are one proposal at a time, on the review page.

With passkeys (COMMITGUARD_PASSKEYS, REVIEW_RP_ID, REVIEW_ORIGIN; see docs/PASSKEYS.md):
    GET  /review, /enroll           the review page (and the enrollment page)
    POST /passkey/login/options     a sign-in challenge; POST /passkey/login sets a 15-minute
                                    session cookie that shows full text in GET /proposals
    POST /passkey/decision/options  {"proposal_id", "decision"}: a challenge for that decision
    POST /passkey/decision          {"ticket", "credential", "reason"}: applies it
    POST /passkey/enroll/options, /passkey/enroll, /passkey/logout
Every /passkey POST must be JSON from REVIEW_ORIGIN (Origin header checked): CSRF-safe.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.parse
from typing import Any

from .review import (
    ReviewerClient,
    batch_is_spent,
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
SESSION_LIFETIME = 900
SIGNATURE_CHECKS_AT_ONCE = 4  # ssh-keygen runs at a time; unsigned requests never start one
MAX_BODY = 32 * 1024  # a 50-proposal batch is about 6 KB
MAX_ENROLL_BODY = 64 * 1024  # attestation objects can carry certificates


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


def _json(raw: bytes) -> Any:
    """Parse a request body. Deep nesting ("[[[[...") makes json raise RecursionError, which
    isn't a ValueError: without this it escapes as a 500 with a traceback for every request."""
    try:
        return json.loads(raw or b"{}")
    except RecursionError:
        raise ValueError("request body is nested too deeply") from None


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Sessions:
    """Passkey sign-ins: 15 minutes, never extended, stored only as hashes. A session only
    shows full proposal text; every decision still needs its own passkey confirmation.

    Each session has two secrets and needs both: an HttpOnly, SameSite=Strict cookie, and a
    view token the page keeps in its own (per-origin) storage and sends as a header. Browsers
    send localhost cookies to every port, so on localhost another local web server could
    receive the cookie; without the view token it shows nothing.

    A session remembers which passkey started it and ends as soon as that passkey's line is
    removed from the allowed-passkeys file (revocation), not 15 minutes later."""

    def __init__(self, lifetime: int):
        self.lifetime = lifetime
        self._live: dict[str, tuple[str, float, str, bytes]] = {}
        self._lock = threading.Lock()

    def start(self, name: str, credential_id: bytes = b"") -> tuple[str, str]:
        cookie, view = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self._lock:
            now = time.time()
            for k in [k for k, (_, t, _v, _c) in self._live.items() if t < now]:
                del self._live[k]
            self._live[_h(cookie)] = (name, now + self.lifetime, _h(view), credential_id)
        return cookie, view

    def who(self, cookie: str | None, view: str | None, enrolled=None) -> str | None:
        if not cookie or not view or len(cookie) > 100 or len(view) > 100:
            return None
        with self._lock:
            found = self._live.get(_h(cookie))
        if not found or found[1] < time.time() or not secrets.compare_digest(found[2], _h(view)):
            return None
        if enrolled is not None and not enrolled(found[3]):
            return None  # the passkey was revoked: its session ends now
        return found[0]

    def end(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._live.pop(_h(token), None)


def _cookie(headers: dict[str, str], name: str) -> str | None:
    for part in headers.get("cookie", "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return None


def review_app(db_path: str, tracker_factory, signers_file: str, allowed_hosts: list[str] | None = None,
               passkeys: Any = None):
    """ASGI app. tracker_factory(conn) returns the reviewer tracker holding the write credential.
    ``passkeys`` is a commitguard.passkeys.PasskeyAuthority, or None for SSH signatures only."""
    if signers_file and not os.path.isfile(signers_file):
        raise SystemExit(f"COMMITGUARD_APPROVAL_SIGNERS points at {signers_file}, which isn't a file")
    if not signers_file and passkeys is None:
        raise SystemExit("review-server needs COMMITGUARD_APPROVAL_SIGNERS (an ssh allowed_signers file) "
                         "or passkeys (COMMITGUARD_PASSKEYS with REVIEW_RP_ID and REVIEW_ORIGIN): "
                         "they are its only authentication")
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
    if passkeys is not None:
        hosts = hosts + [urllib.parse.urlsplit(passkeys.origin).netloc]  # the configured origin is answered
    sessions = Sessions(SESSION_LIFETIME)
    cookie_name = "__Host-cg_session" if passkeys is not None and passkeys.secure else "cg_session"

    def client() -> ReviewerClient:
        conn = connect(db_path)
        return ReviewerClient(conn, tracker_factory(conn), "awaiting signature", signers=signers_file or None,
                              require_proof=True)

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
        return ReviewerClient(conn, SqliteReviewerTracker(conn), "viewer", signers=signers_file or None)

    def current_row(proposal_id: str) -> Any:
        conn = connect(db_path)
        try:
            row = conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise LookupError(f"proposal {proposal_id} not found")
        return row

    def signed_listing(headers: dict[str, str]) -> bool:
        if not signers_file:
            return False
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

    async def respond(send, status: int, payload: Any, extra: list | None = None) -> None:
        body = json.dumps(payload, indent=2, default=str).encode()
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")] + (extra or [])})
        await send({"type": "http.response.body", "body": body})

    async def page(send) -> None:
        from .review_page import CSP, PAGE
        body = PAGE.encode()
        await send({"type": "http.response.start", "status": 200, "headers": [
            (b"content-type", b"text/html; charset=utf-8"), (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff"),
            (b"content-security-policy", CSP.encode()), (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"no-referrer"), (b"cross-origin-opener-policy", b"same-origin"),
            (b"permissions-policy", b"publickey-credentials-get=(self), publickey-credentials-create=(self)")]})
        await send({"type": "http.response.body", "body": body})

    def session_cookie(token: str, max_age: int) -> list:
        secure = "; Secure" if cookie_name.startswith("__Host-") else ""
        value = f"{cookie_name}={token}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}"
        return [(b"set-cookie", value.encode())]

    def same_origin_json(headers: dict[str, str]) -> bool:
        """CSRF: a cross-site page can't send JSON without a preflight we never answer, can't
        forge Origin, and gets no SameSite=Strict cookie. Each check alone would do."""
        if passkeys is None or headers.get("origin") != passkeys.origin:
            return False
        if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return False
        return headers.get("sec-fetch-site", "same-origin") == "same-origin"

    async def read_body(receive, limit: int = MAX_BODY) -> bytes:
        chunks, size = [], 0
        while True:
            msg = await receive()
            chunk = msg.get("body", b"")
            size += len(chunk)
            if size > limit:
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
            viewer = sessions.who(_cookie(headers, cookie_name), headers.get("x-commitguard-view"),
                                  lambda cid: passkeys.file.find(cid) is not None) \
                if passkeys is not None else None
            if viewer:
                return await respond(send, 200, {"full": True, "reviewer": viewer, "proposals": rows})
            if headers.get("x-commitguard-signature") and await checked(signed_listing, headers):
                return await respond(send, 200, {"full": True, "proposals": rows})
            return await respond(send, 200, {"full": False, "proposals": [_redact(r) for r in rows]})
        if passkeys is not None and method == "GET" and path in ("/review", "/enroll", "/"):
            return await page(send)
        if passkeys is not None and method == "POST" and path.startswith("/passkey/"):
            return await passkey_route(path, headers, receive, send)
        if method == "POST" and path == "/decisions/batch":
            try:
                if not signers_file:  # passkey decisions are per proposal; a batch needs one SSH signature
                    raise PermissionError("batch approval needs SSH signatures (COMMITGUARD_APPROVAL_SIGNERS), "
                                          "which aren't enabled here; approve each proposal on the review page")
                data = _json(await read_body(receive))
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
                        if not batch_is_spent(conn, items):  # a replayed batch changes nothing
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
                if not signers_file:
                    raise PermissionError("SSH-signed decisions aren't enabled here; use the review page")
                data = _json(await read_body(receive))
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

    async def passkey_route(path: str, headers: dict[str, str], receive, send):
        if not same_origin_json(headers):
            return await respond(send, 403, {"error": "passkey requests must come from the review page"})
        try:
            data = _json(await read_body(receive, MAX_ENROLL_BODY if path == "/passkey/enroll" else MAX_BODY))
            if not isinstance(data, dict):
                return await respond(send, 400, {"error": "send a JSON object"})
            if path == "/passkey/login/options":
                return await respond(send, 200, await asyncio.to_thread(passkeys.login_options))
            if path == "/passkey/login":
                cred = await checked(passkeys.verify_login_credential, data.get("ticket"), data.get("credential"))
                name = cred.name
                cookie, view = sessions.start(name, cred.credential_id)
                return await respond(send, 200, {"reviewer": name, "expires_in": SESSION_LIFETIME, "view": view},
                                     session_cookie(cookie, SESSION_LIFETIME))
            if path == "/passkey/logout":
                sessions.end(_cookie(headers, cookie_name))
                return await respond(send, 200, {"signed_out": True}, session_cookie("", 0))
            if path == "/passkey/decision/options":
                pid, decision = str(data.get("proposal_id", ""))[:100], data.get("decision")
                row = await asyncio.to_thread(current_row, pid)
                if row["state"] != "pending":
                    raise ValueError(f"proposal {pid} is {row['state']}, not pending")
                digest = proposal_digest(row)
                if "digest" in data and data["digest"] != digest:  # what the reviewer read is what they confirm
                    raise ValueError(f"proposal {pid} changed since you loaded it; reload and read it again")
                return await respond(send, 200, passkeys.decision_options(decision, pid, digest))
            if path == "/passkey/decision":
                return await passkey_decision(data, send)
            if path == "/passkey/enroll/options":
                return await respond(send, 200, await asyncio.to_thread(passkeys.enroll_options, data.get("code")))
            if path == "/passkey/enroll":
                cred = await checked(passkeys.verify_enroll, data.get("ticket"), data.get("credential"))
                await asyncio.to_thread(record_enrollment, cred.name)
                return await respond(send, 200, {"name": cred.name, "enrolled": True})
            return await respond(send, 404, {"error": "not found"})
        except PermissionError as exc:
            return await respond(send, 403, {"error": str(exc)})
        except LookupError as exc:
            return await respond(send, 404, {"error": str(exc)})
        except ValueError as exc:
            return await respond(send, 409, {"error": str(exc)})
        except RuntimeError as exc:
            return await respond(send, 502, {"error": f"tracker unavailable: {exc}"})

    def record_enrollment(name: str) -> None:
        from .store import audit
        conn = connect(db_path)
        try:
            with conn:
                audit(conn, "review-server", "passkey_enrolled", {"reviewer": name})
        finally:
            conn.close()

    async def passkey_decision(data: dict, send):
        decision, pid = passkeys.open_decision(data.get("ticket"))  # cheap HMAC check first
        row = await asyncio.to_thread(current_row, pid)
        proof = await checked(passkeys.verify_decision, data.get("ticket"), data.get("credential"),
                              proposal_digest(row))

        def decide() -> dict:
            reviewer = client()
            if decision == "reject":
                return reviewer.reject(pid, str(data.get("reason", ""))[:500], proof=proof)
            return reviewer.approve(pid, allow_leak=decision == "approve+leak", proof=proof)

        try:
            result = await asyncio.to_thread(decide)
        except Exception:
            conn = connect(db_path)  # a verified confirmation that still failed is retired
            try:
                rotate_nonce(conn, pid)
            finally:
                conn.close()
            raise
        return await respond(send, 200, result)

    return app
