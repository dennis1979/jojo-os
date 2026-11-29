"""Tests for RFC 8032 Ed25519 signatures and append-only Transparency Log."""

from __future__ import annotations

import unittest

from prototype.crypto import (
    TransparencyLog,
    TransparencyLogEntry,
    canonical_attestation_payload,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
)


class TestEd25519AndTransparencyLog(unittest.TestCase):
    def test_rfc8032_official_test_vector_1(self) -> None:
        """RFC 8032 Section 7.1 TEST 1 (empty message) — bit-exact compliance."""
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        expected_pub = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        pub = ed25519_public_key(seed)
        sig = ed25519_sign(seed, b"")
        self.assertEqual(pub, expected_pub)
        self.assertEqual(sig, expected_sig)
        self.assertTrue(ed25519_verify(pub, b"", sig))
        self.assertFalse(ed25519_verify(pub, b"tampered", sig))

    def test_transparency_log_inclusion_and_tamper_detection(self) -> None:
        tlog = TransparencyLog()
        p1 = canonical_attestation_payload("auditor.a", "a" * 64, "tlog-2026-000001", ["reproducible_build"])
        p2 = canonical_attestation_payload("auditor.b", "b" * 64, "tlog-2026-000002", ["reproducible_build"])

        e1 = tlog.append("auditor.a", "a" * 64, p1)
        e2 = tlog.append("auditor.b", "b" * 64, p2)

        self.assertTrue(tlog.verify_chain())
        self.assertTrue(tlog.verify_inclusion(e1.tlog_id, p1))
        self.assertTrue(tlog.verify_inclusion(e2.tlog_id, p2))
        self.assertFalse(tlog.verify_inclusion(e1.tlog_id, p2))

        # Tamper with an earlier entry in the log -> chain verification must fail
        tlog._entries[0] = TransparencyLogEntry(
            tlog_id=e1.tlog_id,
            index=e1.index,
            prev_hash=e1.prev_hash,
            payload_sha256="f" * 64,
            entry_hash=e1.entry_hash,
            auditor_id=e1.auditor_id,
            artifact_sha256=e1.artifact_sha256,
        )
        self.assertFalse(tlog.verify_chain())
        self.assertFalse(tlog.verify_inclusion(e2.tlog_id, p2))


if __name__ == "__main__":
    unittest.main()
