"""Automated tests for the interactive CLI simulator (both --demo and interactive mode)."""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest.mock import patch

from prototype.cli_sim import run_demo, run_interactive


class TestCliSimulator(unittest.TestCase):
    def test_demo_mode_runs_cleanly(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run_demo()
        output = buf.getvalue()
        self.assertIn("TAINT_EXFILTRATION_BLOCKED", output)
        self.assertIn("TRUSTED_UI_PARAM_MISMATCH", output)
        self.assertIn("VAULT_OUT_OF_BOUNDS", output)

    def test_interactive_flow_runs_cleanly(self) -> None:
        # Boot expense-agent -> read confidential -> fetch untrusted -> attempt send
        # -> invoke Trusted UI & simulate AI tampering -> test visibility tiers -> audit log -> reset -> exit
        inputs = iter(["1", "1", "2", "3", "", "y", "t", "6", "7", "8", "0"])
        buf = io.StringIO()
        with patch("builtins.input", side_effect=lambda _: next(inputs)):
            with contextlib.redirect_stdout(buf):
                run_interactive()
        output = buf.getvalue()
        self.assertIn("EXFILTRATION RISK", output)
        self.assertIn("TAINT_EXFILTRATION_BLOCKED", output)
        self.assertIn("TRUSTED_UI_PARAM_MISMATCH", output)
        self.assertIn("VISIBILITY_BLIND", output)


if __name__ == "__main__":
    unittest.main()
