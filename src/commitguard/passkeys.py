"""Passkey (WebAuthn) decisions for the review-server: approve or reject from any phone or
browser with Face ID, a fingerprint, Windows Hello, an Android screen lock or a security key.

Optional: ``pip install 'commitguard-mcp[passkeys]'`` adds py_webauthn (Duo's library), which
does all the WebAuthn verification. This module only decides *what* is verified:

- A decision challenge is derived from the same v2 decision message an SSH signature covers
  (decision, proposal id, proposal digest including its decision nonce, signed_at), plus a
  server salt. An assertion over it proves one decision on one exact proposal state.
- Challenges are issued by the server inside an HMAC-sealed ticket (no server memory spent on
  anonymous requests), expire after 15 minutes, and each can succeed once: a challenge that
  verified is remembered until it expires, and a second use is refused.
- User presence and user verification are both required. Sign counters must go up whenever
  either side is non-zero (synced passkeys report 0 forever, so they can't be checked).
- Credentials live in an allowed-passkeys file, one per line, like allowed_signers:
  ``name credential_id public_key sign_count`` (base64url, the key in COSE form).
- Enrollment needs a one-time code that ``commitguard passkey-enroll`` writes only to the
  terminal it runs in. Pending codes are stored (as hashes) beside the allowed-passkeys file,
  so creating one needs the same access as editing that file. See docs/PASSKEYS.md.

Nothing here is imported by the MCP server, and the core package works without py_webauthn.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from .review import DECISION_LIFETIME_SECONDS, VerifiedDecision, decision_message

ENROLL_LIFETIME_SECONDS = 600     # an enrollment code is good for 10 minutes
SESSION_LIFETIME_SECONDS = 900    # a passkey sign-in shows full text for 15 minutes
LOGIN_LIFETIME_SECONDS = 300      # a sign-in challenge is good for 5 minutes
DECISIONS = ("approve", "approve+leak", "reject")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}")
_B64URL = re.compile(r"[A-Za-z0-9_-]{1,2048}")
INSTALL_HINT = "passkeys need the optional extra: pip install 'commitguard-mcp[passkeys]'"


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    if not isinstance(text, str) or not _B64URL.fullmatch(text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _webauthn():
    try:
        import webauthn
        from webauthn.helpers import structs
    except ImportError:
        raise SystemExit(INSTALL_HINT) from None
    return webauthn, structs


# --------------------------------------------------------------------------- challenges
def decision_challenge(decision: str, proposal_id: str, digest: str, signed_at: int, salt: bytes) -> bytes:
    """The WebAuthn challenge for one decision: sha256 over the SSH v2 decision message."""
    return hashlib.sha256(b"commitguard-passkey:v1\n" + decision_message(decision, proposal_id, digest, signed_at)
                          + b"\n" + salt).digest()


def login_challenge(issued_at: int, salt: bytes) -> bytes:
    return hashlib.sha256(f"commitguard-passkey-login:v1:{issued_at}\n".encode() + salt).digest()


class Tickets:
    """Server-issued, HMAC-sealed challenge tickets, and the record of challenges already used.

    Issuing costs no memory, so anonymous callers can't fill anything up. A challenge is
    remembered only once an assertion over it has verified, which needs a real passkey."""

    def __init__(self, key: bytes | None = None):
        self._key = key or secrets.token_bytes(32)
        self._used: dict[bytes, float] = {}
        self._lock = threading.Lock()

    def seal(self, payload: dict) -> str:
        body = b64u(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        mac = hmac.new(self._key, body.encode(), hashlib.sha256).digest()
        return f"{body}.{b64u(mac)}"

    def open(self, ticket: Any) -> dict:
        if not isinstance(ticket, str) or len(ticket) > 2048 or ticket.count(".") != 1:
            raise PermissionError("missing or malformed challenge ticket")
        body, mac = ticket.split(".")
        try:
            good = hmac.compare_digest(unb64u(mac), hmac.new(self._key, body.encode(), hashlib.sha256).digest())
            payload = json.loads(unb64u(body)) if good else None
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            raise PermissionError("this challenge was not issued by this server (or it restarted); try again")
        return payload

    def spend(self, challenge: bytes, expires: float) -> None:
        """Mark a verified challenge used. Raises if it was already used."""
        now = time.time()
        with self._lock:
            for c in [c for c, t in self._used.items() if t < now]:
                del self._used[c]
            if challenge in self._used:
                raise PermissionError("this passkey confirmation was already used")
            self._used[challenge] = expires

    def was_spent(self, challenge: bytes) -> bool:
        with self._lock:
            return challenge in self._used


# --------------------------------------------------------------------------- the credentials file
@dataclass
class Credential:
    name: str
    credential_id: bytes
    public_key: bytes
    sign_count: int

    def line(self) -> str:
        return f"{self.name} {b64u(self.credential_id)} {b64u(self.public_key)} {self.sign_count}"


def parse_line(line: str) -> Credential | None:
    parts = line.split()
    if len(parts) != 4 or line.lstrip().startswith("#") or not NAME.fullmatch(parts[0]):
        return None
    try:
        count = int(parts[3]) if parts[3].isascii() and parts[3].isdigit() and len(parts[3]) <= 10 else -1
        if count < 0:
            return None
        return Credential(parts[0], unb64u(parts[1]), unb64u(parts[2]), count)
    except ValueError:
        return None


class PasskeyFile:
    """The allowed-passkeys file. Only the review-server writes it (enrollments, counters);
    every write replaces the whole file atomically, so readers never see half a line."""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()

    def load(self) -> list[Credential]:
        try:
            with open(self.path, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            return []
        return [c for c in (parse_line(line) for line in lines) if c is not None]

    def find(self, credential_id: bytes) -> Credential | None:
        return next((c for c in self.load() if hmac.compare_digest(c.credential_id, credential_id)), None)

    def _rewrite(self, transform) -> None:
        try:
            with open(self.path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            mode = os.stat(self.path).st_mode & 0o777
        except FileNotFoundError:
            lines, mode = [], 0o600
        lines = transform(lines)
        folder = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".passkeys-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            os.chmod(tmp, mode)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def add(self, cred: Credential) -> None:
        with self.lock:
            if any(c.credential_id == cred.credential_id for c in self.load()):
                raise PermissionError("this passkey is already enrolled")
            self._rewrite(lambda lines: lines + [cred.line()])

    def advance(self, credential_id: bytes, new_count: int) -> None:
        """Store a new sign counter, refusing any that doesn't go up (checked under the lock,
        so two assertions racing with the same counter can't both pass)."""
        with self.lock:
            current = self.find(credential_id)
            if current is None:
                raise PermissionError("this passkey is no longer enrolled")
            if (new_count or current.sign_count) and new_count <= current.sign_count:
                raise PermissionError("the passkey's sign counter went backwards: it may have been cloned")
            if new_count == current.sign_count:
                return

            def bump(lines: list[str]) -> list[str]:
                out = []
                for line in lines:
                    c = parse_line(line)
                    if c is not None and c.credential_id == credential_id:
                        c.sign_count = new_count
                        line = c.line()
                    out.append(line)
                return out
            self._rewrite(bump)


# --------------------------------------------------------------------------- enrollment codes
def enroll_dir(passkeys_file: str) -> str:
    return os.path.abspath(passkeys_file) + ".enroll"


def normalize_code(code: str) -> str:
    return "".join(ch for ch in str(code).upper() if ch.isalnum())[:64]


def _code_path(passkeys_file: str, code: str) -> str:
    return os.path.join(enroll_dir(passkeys_file), hashlib.sha256(normalize_code(code).encode()).hexdigest() + ".json")


def create_enrollment(passkeys_file: str, name: str, now: float | None = None) -> str:
    """Store a one-time enrollment code for ``name`` (only its hash) and return the code."""
    if not NAME.fullmatch(name or ""):
        raise ValueError("reviewer names use letters, digits, '.', '_', '@' and '-' (up to 64)")
    now = time.time() if now is None else now
    folder = enroll_dir(passkeys_file)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    for entry in os.listdir(folder):  # tidy up expired codes
        path = os.path.join(folder, entry)
        try:
            with open(path, encoding="utf-8") as f:
                expired = json.load(f).get("expires", 0) < now
            if expired:  # removed after closing: Windows can't delete an open file
                os.remove(path)
        except (OSError, ValueError, AttributeError):
            continue
    raw = base64.b32encode(secrets.token_bytes(15)).decode()  # 120 bits, easy to type
    code = "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))
    fd = os.open(_code_path(passkeys_file, code), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"name": name, "expires": now + ENROLL_LIFETIME_SECONDS}, f)
    return code


def consume_enrollment(passkeys_file: str, code: str) -> tuple[str, float]:
    """Use up a code: returns (name, expires). Each code works once, whatever happens next."""
    if not normalize_code(code):
        raise PermissionError("enter the enrollment code from `commitguard passkey-enroll`")
    path = _code_path(passkeys_file, code)
    try:
        with open(path, encoding="utf-8") as f:
            entry = json.load(f)
        os.remove(path)  # only one caller's remove succeeds: the code is single-use
    except (OSError, ValueError):
        raise PermissionError("unknown or already used enrollment code") from None
    if not isinstance(entry, dict) or not NAME.fullmatch(str(entry.get("name", ""))) \
            or not isinstance(entry.get("expires"), (int, float)):
        raise PermissionError("unknown or already used enrollment code")
    if entry["expires"] < time.time():
        raise PermissionError("this enrollment code has expired (they last 10 minutes); run passkey-enroll again")
    return entry["name"], float(entry["expires"])


# --------------------------------------------------------------------------- the authority
def check_config(rp_id: str, origin: str) -> tuple[str, str]:
    """Validate REVIEW_RP_ID / REVIEW_ORIGIN. WebAuthn needs HTTPS, except on localhost."""
    rp_id, origin = (rp_id or "").strip().lower(), (origin or "").strip().rstrip("/")
    if not rp_id or not origin:
        raise SystemExit("passkeys need REVIEW_RP_ID (e.g. review.example.com) and REVIEW_ORIGIN "
                         "(e.g. https://review.example.com)")
    parts = urllib.parse.urlsplit(origin)
    host = (parts.hostname or "").lower()
    if parts.path or parts.query or parts.fragment or parts.username or not host:
        raise SystemExit("REVIEW_ORIGIN is a scheme, host and optional port only, like https://review.example.com")
    if parts.scheme != "https" and not (parts.scheme == "http" and host == "localhost"):
        raise SystemExit("REVIEW_ORIGIN must be https:// (browsers allow passkeys over plain http only on localhost)")
    if not re.fullmatch(r"[a-z0-9.-]+", rp_id) or not (host == rp_id or host.endswith("." + rp_id)):
        raise SystemExit("REVIEW_RP_ID must be the origin's host name or a parent domain of it (no IP addresses)")
    return rp_id, origin.lower() if parts.scheme == "https" else origin


class PasskeyAuthority:
    """Issues challenges and verifies passkey ceremonies. Thread-safe."""

    def __init__(self, passkeys_file: str, rp_id: str, origin: str, rp_name: str = "CommitGuard",
                 ticket_key: bytes | None = None):
        _webauthn()  # fail at start-up, not on the first approval, if the extra is missing
        if not passkeys_file:
            raise SystemExit("set COMMITGUARD_PASSKEYS to the allowed-passkeys file")
        self.rp_id, self.origin = check_config(rp_id, origin)
        self.rp_name = rp_name
        self.file = PasskeyFile(passkeys_file)
        self.tickets = Tickets(ticket_key)

    @classmethod
    def from_env(cls) -> PasskeyAuthority:
        return cls(os.environ.get("COMMITGUARD_PASSKEYS", ""), os.environ.get("REVIEW_RP_ID", ""),
                   os.environ.get("REVIEW_ORIGIN", ""))

    @property
    def secure(self) -> bool:
        return self.origin.startswith("https://")

    # ---- shared pieces
    def _request_options(self, challenge: bytes) -> dict:
        webauthn, structs = _webauthn()
        options = webauthn.generate_authentication_options(
            rp_id=self.rp_id, challenge=challenge, timeout=120000,
            allow_credentials=[structs.PublicKeyCredentialDescriptor(id=c.credential_id) for c in self.file.load()],
            user_verification=structs.UserVerificationRequirement.REQUIRED)
        return json.loads(webauthn.options_to_json(options))

    def _assert(self, credential: Any, challenge: bytes, expires: float) -> Credential:
        """Verify an assertion over ``challenge``; spend the challenge and advance the counter."""
        webauthn, _ = _webauthn()
        if not isinstance(credential, dict):
            raise PermissionError("send the passkey response")
        try:
            raw_id = unb64u(credential.get("rawId") or credential.get("id") or "")
        except ValueError:
            raise PermissionError("malformed passkey response") from None
        stored = self.file.find(raw_id)
        if stored is None:
            raise PermissionError("this passkey is not enrolled")
        if self.tickets.was_spent(challenge):
            raise PermissionError("this passkey confirmation was already used")
        try:
            result = webauthn.verify_authentication_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origin, credential_public_key=stored.public_key,
                credential_current_sign_count=stored.sign_count, require_user_verification=True)
        except Exception as exc:  # py_webauthn raises several types for malformed input
            raise PermissionError(f"passkey check failed: {str(exc)[:160]}") from None
        if not result.user_verified:  # belt and braces: py_webauthn already enforced it
            raise PermissionError("the passkey did not verify the user (Face ID, fingerprint or PIN)")
        self.tickets.spend(challenge, expires)
        self.file.advance(stored.credential_id, result.new_sign_count)
        return stored

    # ---- decisions
    def decision_options(self, decision: str, proposal_id: str, digest: str) -> dict:
        if decision not in DECISIONS:
            raise ValueError("decision must be approve, approve+leak or reject")
        signed_at, salt = int(time.time()), secrets.token_bytes(16)
        challenge = decision_challenge(decision, proposal_id, digest, signed_at, salt)
        ticket = self.tickets.seal({"k": "decision", "d": decision, "p": proposal_id, "t": signed_at,
                                    "s": b64u(salt)})
        return {"publicKey": self._request_options(challenge), "ticket": ticket,
                "message": decision_message(decision, proposal_id, digest, signed_at).decode()}

    def open_decision(self, ticket: Any) -> tuple[str, str]:
        """(decision, proposal_id) named by a ticket, so the caller can load that proposal."""
        t = self.tickets.open(ticket)
        if t.get("k") != "decision" or t.get("d") not in DECISIONS or not isinstance(t.get("p"), str):
            raise PermissionError("not a decision challenge")
        return t["d"], t["p"]

    def verify_decision(self, ticket: Any, credential: Any, current_digest: str) -> VerifiedDecision:
        """Verify against the proposal's digest *now*: if it changed since the challenge was
        issued (an edit, a failed attempt rotating its nonce), the challenge can't match."""
        t = self.tickets.open(ticket)
        decision, pid = self.open_decision(ticket)
        signed_at = t.get("t")
        if not isinstance(signed_at, int):
            raise PermissionError("malformed challenge ticket")
        age = time.time() - signed_at
        if age > DECISION_LIFETIME_SECONDS or age < -60:
            raise PermissionError("this confirmation has expired (they last 15 minutes); try again")
        try:
            salt = unb64u(t.get("s", ""))
        except ValueError:
            raise PermissionError("malformed challenge ticket") from None
        challenge = decision_challenge(decision, pid, current_digest, signed_at, salt)
        cred = self._assert(credential, challenge, signed_at + DECISION_LIFETIME_SECONDS)
        return VerifiedDecision(reviewer=cred.name, method="passkey", decision=decision, proposal_id=pid,
                                digest=current_digest, human_verified=True)

    # ---- sign-in (to see full proposal text)
    def login_options(self) -> dict:
        issued_at, salt = int(time.time()), secrets.token_bytes(16)
        return {"publicKey": self._request_options(login_challenge(issued_at, salt)),
                "ticket": self.tickets.seal({"k": "login", "t": issued_at, "s": b64u(salt)})}

    def verify_login(self, ticket: Any, credential: Any) -> str:
        return self.verify_login_credential(ticket, credential).name

    def verify_login_credential(self, ticket: Any, credential: Any) -> Credential:
        """The enrolled passkey that signed in (so a session can end when it's revoked)."""
        t = self.tickets.open(ticket)
        issued_at = t.get("t")
        if t.get("k") != "login" or not isinstance(issued_at, int):
            raise PermissionError("not a sign-in challenge")
        age = time.time() - issued_at
        if age > LOGIN_LIFETIME_SECONDS or age < -60:
            raise PermissionError("this sign-in challenge has expired; try again")
        try:
            salt = unb64u(t.get("s", ""))
        except ValueError:
            raise PermissionError("malformed challenge ticket") from None
        return self._assert(credential, login_challenge(issued_at, salt), issued_at + LOGIN_LIFETIME_SECONDS)

    # ---- enrollment
    def enroll_options(self, code: Any) -> dict:
        webauthn, structs = _webauthn()
        name, expires = consume_enrollment(self.file.path, str(code or ""))
        challenge, user_id = secrets.token_bytes(32), secrets.token_bytes(16)
        options = webauthn.generate_registration_options(
            rp_id=self.rp_id, rp_name=self.rp_name, user_name=name, user_id=user_id,
            user_display_name=f"{name} (CommitGuard reviewer)", challenge=challenge, timeout=120000,
            attestation=structs.AttestationConveyancePreference.NONE,
            authenticator_selection=structs.AuthenticatorSelectionCriteria(
                resident_key=structs.ResidentKeyRequirement.PREFERRED,
                user_verification=structs.UserVerificationRequirement.REQUIRED),
            exclude_credentials=[structs.PublicKeyCredentialDescriptor(id=c.credential_id) for c in self.file.load()])
        ticket = self.tickets.seal({"k": "enroll", "n": name, "c": b64u(challenge), "e": expires})
        return {"publicKey": json.loads(webauthn.options_to_json(options)), "ticket": ticket, "name": name}

    def verify_enroll(self, ticket: Any, credential: Any) -> Credential:
        webauthn, _ = _webauthn()
        t = self.tickets.open(ticket)
        if t.get("k") != "enroll" or not NAME.fullmatch(str(t.get("n", ""))) \
                or not isinstance(t.get("e"), (int, float)):
            raise PermissionError("not an enrollment challenge")
        if t["e"] < time.time():
            raise PermissionError("this enrollment has expired; run passkey-enroll again")
        try:
            challenge = unb64u(t.get("c", ""))
        except ValueError:
            raise PermissionError("malformed challenge ticket") from None
        if not isinstance(credential, dict):
            raise PermissionError("send the passkey response")
        if self.tickets.was_spent(challenge):
            raise PermissionError("this enrollment was already completed")
        try:
            result = webauthn.verify_registration_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origin, require_user_presence=True, require_user_verification=True)
        except Exception as exc:
            raise PermissionError(f"passkey enrollment failed: {str(exc)[:160]}") from None
        self.tickets.spend(challenge, float(t["e"]))
        cred = Credential(t["n"], result.credential_id, result.credential_public_key, result.sign_count)
        self.file.add(cred)
        return cred
