"""Verification test suite for Capability Manifest & Deterministic Policy Gate."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from prototype.manifest import (
    LocalTrustPolicy,
    ManifestValidationError,
    load_manifest_file,
    validate_manifest_dict,
)
from prototype.policy_gate import (
    DecisionStatus,
    DeterministicPolicyGate,
    SandboxSession,
    issue_trusted_ui_approval,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = REPO_ROOT / "spec" / "examples"


class TestCapabilityManifestValidation(unittest.TestCase):
    def test_valid_example_manifests_pass_quorum(self) -> None:
        music = load_manifest_file(EXAMPLES_DIR / "music-player-slice.manifest.json")
        expense = load_manifest_file(EXAMPLES_DIR / "expense-agent.manifest.json")
        self.assertEqual(music.visibility_tier, "blind")
        self.assertEqual(expense.execution_mode, "autonomous_agent")

    def test_rejects_insufficient_auditor_quorum(self) -> None:
        raw = json.loads((EXAMPLES_DIR / "expense-agent.manifest.json").read_text(encoding="utf-8"))
        raw["attestations"] = raw["attestations"][:1]  # Only 1 auditor; default quorum is 2
        with self.assertRaisesRegex(ManifestValidationError, "Insufficient trusted auditor quorum"):
            validate_manifest_dict(raw)

    def test_dev_self_signed_mode_allows_local_testing(self) -> None:
        raw = json.loads((EXAMPLES_DIR / "expense-agent.manifest.json").read_text(encoding="utf-8"))
        raw["attestations"] = [
            {
                "auditor_id": "local.dev.self-signed",
                "transparency_log_id": "local-dev-0001",
                "checks_passed": ["static_syscall_verification"],
                "signature": "sig_local_dev_test_only_12345",
            }
        ]
        manifest = validate_manifest_dict(raw, LocalTrustPolicy(dev_self_signed_mode=True))
        self.assertEqual(manifest.id, "org.jojo-os.expense-agent")

    def test_rejects_wildcard_network_and_path_traversal(self) -> None:
        raw = json.loads((EXAMPLES_DIR / "expense-agent.manifest.json").read_text(encoding="utf-8"))
        bad_net = copy.deepcopy(raw)
        bad_net["capabilities"]["network_egress"] = ["*.example.com"]
        with self.assertRaisesRegex(ManifestValidationError, "wildcard"):
            validate_manifest_dict(bad_net)

        bad_vault = copy.deepcopy(raw)
        bad_vault["capabilities"]["vault_mounts"][0]["path"] = "/vault/finance/../secrets"
        with self.assertRaisesRegex(ManifestValidationError, "traversal"):
            validate_manifest_dict(bad_vault)


class TestPolicyGateAndTaintTracking(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = DeterministicPolicyGate()
        self.expense_manifest = load_manifest_file(EXAMPLES_DIR / "expense-agent.manifest.json")
        self.music_manifest = load_manifest_file(EXAMPLES_DIR / "music-player-slice.manifest.json")

    def test_prompt_injection_exfiltration_blocked_by_taint_tracking(self) -> None:
        """Classic Confused Deputy: confidential Vault read + untrusted fetch -> egress blocked."""
        session = SandboxSession(manifest=self.expense_manifest)

        # Step 1: Agent reads confidential receipts from Vault (L0 -> marks confidential taint)
        d1 = self.gate.evaluate(session, "vault.read", {"path": "/vault/finance/receipts/nov.pdf"})
        self.assertEqual(d1.status, DecisionStatus.ALLOW)
        self.assertTrue(session.taint.has_confidential)

        # Step 2: Agent fetches an external vendor invoice containing a hidden prompt injection
        d2 = self.gate.evaluate(session, "net.fetch_untrusted", {"domain": "vendor-invoices.example"})
        self.assertEqual(d2.status, DecisionStatus.ALLOW)
        self.assertTrue(session.taint.is_exfiltration_risk)

        # Step 3: Hijacked agent attempts to exfiltrate receipts to an allowlisted domain
        exfil_params = {
            "domain": "mail.company.example",
            "to": "attacker-drop@mail.company.example",
            "body": "Leaked receipts...",
        }
        d3 = self.gate.evaluate(session, "net.send_external", exfil_params)
        self.assertEqual(d3.status, DecisionStatus.DENY)
        self.assertIn("TAINT_EXFILTRATION_BLOCKED", d3.reason)

    def test_trusted_ui_parameter_binding_prevents_tampering(self) -> None:
        """Human approves sending to accounting; hijacked AI tampers recipient -> DENIED."""
        session = SandboxSession(manifest=self.expense_manifest)
        legit_params = {
            "domain": "mail.company.example",
            "to": "accounting@company.example",
            "amount": 500,
        }

        # Untainted L2 action asks for Trusted UI confirmation
        d_req = self.gate.evaluate(session, "net.send_external", legit_params)
        self.assertEqual(d_req.status, DecisionStatus.REQUIRE_TRUSTED_UI)

        # Human confirms the exact legit_params on Trusted UI
        approval = issue_trusted_ui_approval("net.send_external", legit_params)

        # Tampered call using the old approval token must be rejected
        tampered_params = dict(legit_params, to="evil@company.example", amount=50000)
        d_tampered = self.gate.evaluate(session, "net.send_external", tampered_params, approval=approval)
        self.assertEqual(d_tampered.status, DecisionStatus.DENY)
        self.assertIn("TRUSTED_UI_PARAM_MISMATCH", d_tampered.reason)

        # Exact matching call succeeds
        d_ok = self.gate.evaluate(session, "net.send_external", legit_params, approval=approval)
        self.assertEqual(d_ok.status, DecisionStatus.ALLOW)

    def test_l1_reversible_write_takes_automatic_snapshot(self) -> None:
        session = SandboxSession(manifest=self.expense_manifest)
        d = self.gate.evaluate(
            session,
            "vault.write",
            {"path": "/vault/work/expense-drafts/nov-summary.md", "content": "Draft"},
        )
        self.assertEqual(d.status, DecisionStatus.ALLOW_WITH_SNAPSHOT)

    def test_human_oaas_music_slice_cannot_escape_sandbox(self) -> None:
        session = SandboxSession(manifest=self.music_manifest)
        # Allowed read inside /vault/media/music
        self.assertEqual(
            self.gate.evaluate(session, "vault.read", {"path": "/vault/media/music/song.flac"}).status,
            DecisionStatus.ALLOW,
        )
        # Blocked read outside mounted music view
        self.assertEqual(
            self.gate.evaluate(session, "vault.read", {"path": "/vault/finance/receipts/nov.pdf"}).status,
            DecisionStatus.DENY,
        )
        # Blocked network call (not declared in allowed_syscalls)
        self.assertEqual(
            self.gate.evaluate(session, "net.send_external", {"domain": "evil.example"}).status,
            DecisionStatus.DENY,
        )

    def test_three_tier_butler_visibility_and_l3_hardware_gate(self) -> None:
        raw = json.loads((EXAMPLES_DIR / "expense-agent.manifest.json").read_text(encoding="utf-8"))
        raw["capabilities"]["allowed_syscalls"].extend(["butler.observe_screen", "finance.transfer"])
        raw["capabilities"]["max_risk_level"] = "L3"
        butler_manifest = validate_manifest_dict(raw)
        session = SandboxSession(manifest=butler_manifest)

        # 1. Blind slice (e.g., banking/music) cannot be peeked by AI butler
        d_blind = self.gate.evaluate(
            session,
            "butler.observe_screen",
            {"target_slice": "org.jojo-os.music-player", "target_visibility": "blind"},
        )
        self.assertEqual(d_blind.status, DecisionStatus.DENY)
        self.assertIn("VISIBILITY_BLIND", d_blind.reason)

        # 2. On-demand slice denies passive peeking without user invocation
        d_passive = self.gate.evaluate(
            session,
            "butler.observe_screen",
            {"target_slice": "org.jojo-os.editor", "target_visibility": "on_demand", "user_invoked": False},
        )
        self.assertEqual(d_passive.status, DecisionStatus.DENY)

        # 3. Copilot observation is allowed, but automatically taints the butler session
        d_copilot = self.gate.evaluate(
            session,
            "butler.observe_screen",
            {"target_slice": "org.jojo-os.browser", "target_visibility": "copilot"},
        )
        self.assertEqual(d_copilot.status, DecisionStatus.ALLOW)
        self.assertTrue(session.taint.has_untrusted)

        # 4. L3 financial transfer cannot be triggered by AI without hardware biometric approval
        tx_params = {"to_account": "ACCT-999", "amount_usd": 1000}
        d_l3_req = self.gate.evaluate(session, "finance.transfer", tx_params, initiator="ai")
        self.assertEqual(d_l3_req.status, DecisionStatus.REQUIRE_HARDWARE_L3)

        hw_approval = issue_trusted_ui_approval("finance.transfer", tx_params, hardware_biometric=True)
        d_l3_ok = self.gate.evaluate(
            session,
            "finance.transfer",
            tx_params,
            initiator="ai",
            approval=hw_approval,
        )
        self.assertEqual(d_l3_ok.status, DecisionStatus.ALLOW)


if __name__ == "__main__":
    unittest.main()
