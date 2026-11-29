"""Zero-dependency RFC 8032 Ed25519 signatures and append-only Transparency Log.

Provides genuine asymmetric cryptographic verification for JoJo's federated
third-party auditors without requiring external C extensions or pip packages.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

# --- RFC 8032 Ed25519 parameters ---
_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_ZERO = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(s: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = _ZERO
    addend = point
    while s > 0:
        if s & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        s >>= 1
    return acc


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decode_point(data: bytes) -> tuple[int, int, int, int]:
    if len(data) != 32:
        raise ValueError("Invalid Ed25519 point length")
    y = int.from_bytes(data, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    if y >= _P:
        raise ValueError("Invalid Ed25519 y coordinate")
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if xx == 0:
        if sign:
            raise ValueError("Invalid Ed25519 zero x sign")
        return (0, y, 1, 0)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("Point not on Ed25519 curve")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _clamp_scalar(digest_low: bytes) -> int:
    s = bytearray(digest_low)
    s[0] &= 248
    s[31] &= 127
    s[31] |= 64
    return int.from_bytes(s, "little")


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte private seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    return _encode_point(_scalar_mult(a, _B))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign a message using RFC 8032 Ed25519, returning a 64-byte signature."""
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _encode_point(_scalar_mult(a, _B))

    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _Q
    r_enc = _encode_point(_scalar_mult(r, _B))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _Q
    s = (r + k * a) % _Q
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature. Returns True iff cryptographically valid."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _decode_point(public_key)
        r_pt = _decode_point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _Q
    lhs = _scalar_mult(s, _B)
    rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
    return _encode_point(lhs) == _encode_point(rhs)


def canonical_attestation_payload(
    auditor_id: str,
    artifact_sha256: str,
    transparency_log_id: str,
    checks_passed: list[str] | tuple[str, ...],
) -> bytes:
    """Canonical byte representation signed by every federated auditor."""
    obj = {
        "auditor_id": auditor_id,
        "artifact_sha256": artifact_sha256,
        "transparency_log_id": transparency_log_id,
        "checks_passed": sorted(checks_passed),
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


# --- Hash-Chained Append-Only Transparency Log ---
@dataclass(frozen=True)
class TransparencyLogEntry:
    tlog_id: str
    index: int
    prev_hash: str
    payload_sha256: str
    entry_hash: str
    auditor_id: str
    artifact_sha256: str


class TransparencyLog:
    """Append-only hash-chained public transparency log for auditor attestations."""

    GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self._entries: list[TransparencyLogEntry] = []
        self._by_id: dict[str, TransparencyLogEntry] = {}

    def append(self, auditor_id: str, artifact_sha256: str, payload: bytes) -> TransparencyLogEntry:
        idx = len(self._entries)
        prev_hash = self._entries[-1].entry_hash if self._entries else self.GENESIS_HASH
        payload_sha256 = hashlib.sha256(payload).hexdigest()
        tlog_id = f"tlog-2026-{idx + 1:06d}"
        chain_material = f"{idx}|{tlog_id}|{prev_hash}|{payload_sha256}".encode("utf-8")
        entry_hash = hashlib.sha256(chain_material).hexdigest()

        entry = TransparencyLogEntry(
            tlog_id=tlog_id,
            index=idx,
            prev_hash=prev_hash,
            payload_sha256=payload_sha256,
            entry_hash=entry_hash,
            auditor_id=auditor_id,
            artifact_sha256=artifact_sha256,
        )
        self._entries.append(entry)
        self._by_id[tlog_id] = entry
        return entry

    def verify_chain(self) -> bool:
        """Verify integrity of the entire append-only hash chain."""
        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(self._entries):
            if entry.index != idx or entry.prev_hash != expected_prev:
                return False
            chain_material = f"{entry.index}|{entry.tlog_id}|{entry.prev_hash}|{entry.payload_sha256}".encode("utf-8")
            if hashlib.sha256(chain_material).hexdigest() != entry.entry_hash:
                return False
            expected_prev = entry.entry_hash
        return True

    def verify_inclusion(self, tlog_id: str, expected_payload: bytes) -> bool:
        """Verify that a specific attestation payload was publicly logged."""
        entry = self._by_id.get(tlog_id)
        if entry is None:
            return False
        return entry.payload_sha256 == hashlib.sha256(expected_payload).hexdigest() and self.verify_chain()


# --- Deterministic demo auditor keypairs for local prototyping & examples ---
def _demo_seed(label: str) -> bytes:
    return hashlib.sha256(f"jojo-os-demo-seed::{label}".encode("utf-8")).digest()


DEMO_AUDITOR_SEEDS: dict[str, bytes] = {
    "auditor.open-sec-alliance.org": _demo_seed("open-sec-alliance"),
    "auditor.community-verify.net": _demo_seed("community-verify"),
    "auditor.redteam-lab.io": _demo_seed("redteam-lab"),
}

DEMO_AUDITOR_PUBLIC_KEYS: dict[str, str] = {
    auditor_id: ed25519_public_key(seed).hex()
    for auditor_id, seed in DEMO_AUDITOR_SEEDS.items()
}
