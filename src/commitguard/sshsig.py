"""Fast, in-process check of an OpenSSH signature (the SSHSIG format of `ssh-keygen -Y sign`).

It answers one question cheaply: does this signature really verify against the public key
embedded in it, for this namespace and message? A forged signature fails here in
microseconds, so only real signatures ever reach ssh-keygen (which still makes the final
decision: allowed_signers principals, namespaces and validity). Supported key types:
ssh-ed25519, ecdsa-sha2-nistp256/384/521, rsa-sha2-256/512, and the FIDO types
sk-ssh-ed25519@openssh.com and sk-ecdsa-sha2-nistp256@openssh.com. Anything else returns
None ("can't tell"), and the caller falls back to ssh-keygen alone.

It also reads what a signature says about its key (``details``): the key type, its SHA256
fingerprint (as ``ssh-keygen -l`` prints it) and, for FIDO keys, the authenticator's flags
byte. The flags are covered by the signature, so once the signature verifies they are
authentic. Bit 0x01 (user presence) means the security key was touched for this signature;
0x04 (user verification) means a PIN or fingerprint was checked too. ``ssh-keygen -Y verify``
does not check these flags (tested with OpenSSH 9.6), so CommitGuard does.

Format: PROTOCOL.sshsig and PROTOCOL.u2f in the OpenSSH source.
"""

from __future__ import annotations

import base64
import hashlib


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("truncated")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def string(self) -> bytes:
        size = self.u32()
        if size > 16384:
            raise ValueError("field too large")
        return self.take(size)

    def mpint(self) -> int:
        return int.from_bytes(self.string(), "big", signed=True)


SK_KEY_TYPES = (b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com")
USER_PRESENT = 0x01
USER_VERIFIED = 0x04


def _pack(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def parse(armored: str) -> dict | None:
    try:
        body = armored.split("-----BEGIN SSH SIGNATURE-----", 1)[1].split("-----END SSH SIGNATURE-----", 1)[0]
        blob = base64.b64decode("".join(body.split()), validate=True)
        r = _Reader(blob)
        if r.take(6) != b"SSHSIG" or r.u32() != 1:
            return None
        out = {"public_key": r.string(), "namespace": r.string(), "reserved": r.string(),
               "hash_alg": r.string(), "signature": r.string()}
        return out if r.pos == len(blob) else None
    except (IndexError, ValueError):
        return None


def fingerprint(key_blob: bytes) -> str:
    """The key's fingerprint exactly as ``ssh-keygen -lf key.pub`` prints it."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(key_blob).digest()).decode().rstrip("=")


def details(armored: str) -> dict | None:
    """Key type, fingerprint and (FIDO keys only, else None) the flags byte of a signature,
    or None if the signature is malformed. Says nothing about validity: verify first."""
    sig = parse(armored)
    if sig is None:
        return None
    try:
        ktype = _Reader(sig["public_key"]).string()
        s = _Reader(sig["signature"])
        stype = s.string()
        s.string()  # the signature bytes
        flags = None
        if ktype in SK_KEY_TYPES:
            if stype != ktype:
                return None
            flags = s.take(1)[0]
            s.u32()  # the authenticator's signature counter
            if s.pos != len(sig["signature"]):
                return None
        return {"key_type": ktype.decode("ascii", "replace"), "fingerprint": fingerprint(sig["public_key"]),
                "sk_flags": flags}
    except ValueError:
        return None


def verifies(armored: str, namespace: str, message: bytes) -> bool | None:
    """True / False, or None when the key type or library isn't supported here."""
    sig = parse(armored)
    if sig is None or sig["namespace"] != namespace.encode() or sig["reserved"]:
        return False
    if sig["hash_alg"] == b"sha512":
        digest = hashlib.sha512(message).digest()
    elif sig["hash_alg"] == b"sha256":
        digest = hashlib.sha256(message).digest()
    else:
        return False
    signed = b"SSHSIG" + _pack(namespace.encode()) + _pack(b"") + _pack(sig["hash_alg"]) + _pack(digest)
    try:
        return _check(sig["public_key"], sig["signature"], signed)
    except (ValueError, TypeError):
        return False


def _check(key_blob: bytes, sig_blob: bytes, data: bytes) -> bool | None:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
    except ImportError:
        return None
    k = _Reader(key_blob)
    ktype = k.string()
    s = _Reader(sig_blob)
    stype = s.string()
    raw = s.string()
    curves = {b"nistp256": (ec.SECP256R1(), hashes.SHA256()), b"nistp384": (ec.SECP384R1(), hashes.SHA384()),
              b"nistp521": (ec.SECP521R1(), hashes.SHA512())}
    # A key type we know with a signature type that doesn't belong to it is a forgery, not
    # "can't tell": answering None here would send it on to ssh-keygen. (ssh-keygen also
    # refuses RSA signatures made with SHA-1, "ssh-rsa", in SSHSIG.)
    allowed = {b"ssh-ed25519": (b"ssh-ed25519",), b"ssh-rsa": (b"rsa-sha2-256", b"rsa-sha2-512")}
    if (ktype in allowed and stype not in allowed[ktype]) \
            or ((ktype.startswith(b"ecdsa-sha2-") or ktype in SK_KEY_TYPES) and stype != ktype):
        return False
    try:
        if ktype == b"ssh-ed25519" and stype == b"ssh-ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(k.string()).verify(raw, data)
            return True
        if ktype.startswith(b"ecdsa-sha2-") and stype == ktype:
            curve, hash_ = curves[k.string()]
            pub = ec.EllipticCurvePublicKey.from_encoded_point(curve, k.string())
            rs = _Reader(raw)
            pub.verify(utils.encode_dss_signature(rs.mpint(), rs.mpint()), data, ec.ECDSA(hash_))
            return True
        if ktype == b"ssh-rsa" and stype in (b"rsa-sha2-256", b"rsa-sha2-512"):
            e, n = k.mpint(), k.mpint()
            hash_ = hashes.SHA256() if stype == b"rsa-sha2-256" else hashes.SHA512()
            rsa.RSAPublicNumbers(e, n).public_key().verify(raw, data, padding.PKCS1v15(), hash_)
            return True
        if ktype in (b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com") and stype == ktype:
            if ktype.startswith(b"sk-ssh-ed25519"):
                point = k.string()
            else:
                k.string()  # curve name
                point = k.string()
            application = k.string()
            flags, counter = s.take(1), s.take(4)
            signed = hashlib.sha256(application).digest() + flags + counter + hashlib.sha256(data).digest()
            if ktype.startswith(b"sk-ssh-ed25519"):
                ed25519.Ed25519PublicKey.from_public_bytes(point).verify(raw, signed)
            else:
                rs = _Reader(raw)
                pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
                pub.verify(utils.encode_dss_signature(rs.mpint(), rs.mpint()), signed, ec.ECDSA(hashes.SHA256()))
            return True
    except (InvalidSignature, KeyError):
        return False
    return None
