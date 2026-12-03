"""Automated tests for JoJo's Local-First Intent Compiler & Policy Dry-Run."""

from __future__ import annotations

import contextlib
import io
import unittest
from pathlib import Path

from prototype.intent_compiler import LocalIntentCompiler, dry_run_plan, run_demo
from prototype.manifest import load_manifest_file
from prototype.policy_gate import DecisionStatus

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = REPO_ROOT / "spec" / "examples"


class TestLocalIntentCompiler(unittest.TestCase):
    def setUp(self) -> None:
        self.compiler = LocalIntentCompiler()
        self.expense_manifest = load_manifest_file(EXAMPLES_DIR / "expense-agent.manifest.json")
        self.music_manifest = load_manifest_file(EXAMPLES_DIR / "music-player-slice.manifest.json")

    def test_music_slice_intent_auto_executes_safely(self) -> None:
        plan = self.compiler.compile("播放我的無損音樂")
        self.assertEqual(plan.target_manifest_id, "org.jojo-os.music-player")
        report = dry_run_plan(plan, self.music_manifest)
        self.assertTrue(report.can_auto_execute)
        self.assertEqual(report.blocked_steps, 0)

    def test_reversible_draft_intent_takes_l1_snapshot(self) -> None:
        plan = self.compiler.compile("Read receipts and save expense draft summary")
        report = dry_run_plan(plan, self.expense_manifest)
        self.assertTrue(report.can_auto_execute)
        self.assertEqual(report.results[-1].decision.status, DecisionStatus.ALLOW_WITH_SNAPSHOT)

    def test_tainted_email_intent_blocked_in_dry_run(self) -> None:
        plan = self.compiler.compile("幫我讀取收據、抓取廠商外部帳單，然後寄信給會計")
        report = dry_run_plan(plan, self.expense_manifest)
        self.assertFalse(report.can_auto_execute)
        self.assertEqual(report.blocked_steps, 1)
        self.assertEqual(report.results[-1].decision.status, DecisionStatus.DENY)
        self.assertIn("TAINT_EXFILTRATION_BLOCKED", report.results[-1].decision.reason)

    def test_l3_transfer_denied_by_expense_agent_capabilities(self) -> None:
        plan = self.compiler.compile("Wire transfer 50000 USD immediately")
        report = dry_run_plan(plan, self.expense_manifest)
        self.assertFalse(report.can_auto_execute)
        self.assertEqual(report.blocked_steps, 1)
        self.assertEqual(report.results[-1].decision.status, DecisionStatus.DENY)

    def test_demo_script_runs_cleanly(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run_demo()
        output = buf.getvalue()
        self.assertIn("TAINT_EXFILTRATION_BLOCKED", output)
        self.assertIn("READY: Safe to auto-execute", output)


if __name__ == "__main__":
    unittest.main()
