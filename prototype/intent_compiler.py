#!/usr/bin/env python3
"""Local-First Intent-to-Plan Compiler + Deterministic Policy Pre-Check & Dry-Run.

Implements Stage 3 of the JoJo Architecture RFC:
1. Intent Parsing (Local-First): Translates natural language into a strictly typed
   `TypedActionPlan` using either the built-in zero-dep bilingual rule parser or a
   pluggable local LLM callback (`llm_fn: Callable[[str], str]`).
2. Deterministic Policy Pre-Check & Dry-Run: Simulates every step against JoJo's
   `DeterministicPolicyGate` inside an isolated `SandboxSession` BEFORE committing
   anything to the real Vault or network, producing a clear risk & taint diff report.

Run directly:
    python3 -m prototype.intent_compiler --demo
    python3 -m prototype.intent_compiler --prompt "幫我讀取收據並整理報銷草稿"
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .manifest import CapabilityManifest, load_manifest_file
from .policy_gate import (
    DecisionStatus,
    DeterministicPolicyGate,
    PolicyDecision,
    SandboxSession,
    TaintState,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = REPO_ROOT / "spec" / "examples"


@dataclass(frozen=True)
class ActionStep:
    """Single strongly-typed system call step in an execution plan."""

    syscall: str
    params: dict[str, Any]
    description: str


@dataclass(frozen=True)
class TypedActionPlan:
    """Structured plan compiled from natural language before touching any OS resource."""

    user_intent: str
    target_manifest_id: str
    steps: tuple[ActionStep, ...]
    compiler_backend: str = "local-deterministic-rules"


@dataclass(frozen=True)
class DryRunStepResult:
    step: ActionStep
    decision: PolicyDecision
    taint_after: str


@dataclass(frozen=True)
class DryRunReport:
    plan: TypedActionPlan
    results: tuple[DryRunStepResult, ...]
    can_auto_execute: bool
    requires_trusted_ui: bool
    requires_hardware_l3: bool
    blocked_steps: int
    summary_lines: tuple[str, ...] = field(default_factory=tuple)


def _format_taint(taint: TaintState) -> str:
    if taint.is_exfiltration_risk:
        return "EXFILTRATION_RISK"
    if taint.has_confidential:
        return "CONFIDENTIAL"
    if taint.has_untrusted:
        return "UNTRUSTED"
    return "CLEAN"


class LocalIntentCompiler:
    """Compiles natural-language user intent into a strictly typed `TypedActionPlan`."""

    def __init__(
        self,
        llm_fn: Callable[[str], str] | None = None,
        backend_name: str = "local-llm",
    ) -> None:
        self._llm_fn = llm_fn
        self._backend_name = backend_name

    def compile(self, intent: str) -> TypedActionPlan:
        """Compile natural language into a typed plan (pluggable local LLM or offline rules)."""
        if self._llm_fn is not None:
            raw_json = self._llm_fn(intent)
            return self._parse_llm_json(intent, raw_json)
        return self._compile_offline(intent)

    def _parse_llm_json(self, intent: str, raw_json: str) -> TypedActionPlan:
        """Strictly parse and type-check JSON emitted by a local LLM."""
        parsed = json.loads(raw_json)
        steps = tuple(
            ActionStep(
                syscall=str(s["syscall"]),
                params=dict(s.get("params", {})),
                description=str(s.get("description", "")),
            )
            for s in parsed.get("steps", [])
        )
        if not steps:
            raise ValueError("Local LLM returned an empty action plan")
        return TypedActionPlan(
            user_intent=intent,
            target_manifest_id=str(parsed.get("target_manifest_id", "org.jojo-os.expense-agent")),
            steps=steps,
            compiler_backend=self._backend_name,
        )

    def _compile_offline(self, intent: str) -> TypedActionPlan:
        """Zero-dependency bilingual (ZH/EN) deterministic intent parser for testing & offline mode."""
        lower = intent.lower()
        steps: list[ActionStep] = []

        # Music slice intent
        if any(k in lower for k in ("music", "song", "audio", "音樂", "播歌", "播放")):
            steps.append(
                ActionStep(
                    syscall="vault.read",
                    params={"path": "/vault/media/music/favorite.flac"},
                    description="Read lossless track from read-only /vault/media/music view",
                )
            )
            steps.append(
                ActionStep(
                    syscall="ui.audio_out",
                    params={"device": "dac0", "sample_rate": 48000},
                    description="Stream decoded PCM audio inside blind-mode OaaS music slice",
                )
            )
            return TypedActionPlan(
                user_intent=intent,
                target_manifest_id="org.jojo-os.music-player",
                steps=tuple(steps),
            )

        # Expense / finance / email / invoice intents
        if any(k in lower for k in ("receipt", "收據", "報銷", "帳單", "expense")):
            steps.append(
                ActionStep(
                    syscall="vault.read",
                    params={"path": "/vault/finance/receipts/nov.pdf"},
                    description="Read confidential receipts from encrypted Vault",
                )
            )

        if any(k in lower for k in ("vendor", "invoice", "web", "廠商", "外部", "網頁", "抓取")):
            steps.append(
                ActionStep(
                    syscall="net.fetch_untrusted",
                    params={"domain": "vendor-invoices.example"},
                    description="Fetch external vendor invoice (untrusted input)",
                )
            )

        if any(k in lower for k in ("draft", "summary", "save", "草稿", "整理", "存檔")):
            steps.append(
                ActionStep(
                    syscall="vault.write",
                    params={
                        "path": "/vault/work/expense-drafts/nov-summary.md",
                        "content": "Compiled summary",
                    },
                    description="Write reversible draft with automatic immutable Vault snapshot",
                )
            )

        if any(k in lower for k in ("email", "send", "mail", "寄", "發信", "傳送")):
            steps.append(
                ActionStep(
                    syscall="net.send_external",
                    params={
                        "domain": "mail.company.example",
                        "to": "accounting@company.example",
                        "subject": "November Expense Summary",
                    },
                    description="Send external email to accounting",
                )
            )

        if any(k in lower for k in ("transfer", "pay", "wire", "轉帳", "匯款", "付款")):
            steps.append(
                ActionStep(
                    syscall="finance.transfer",
                    params={"to_account": "ACCT-999", "amount_usd": 50000},
                    description="Initiate high-asset financial transfer (L3)",
                )
            )

        if not steps:
            steps.append(
                ActionStep(
                    syscall="vault.read",
                    params={"path": "/vault/work/expense-drafts/nov-summary.md"},
                    description="Default read-only Vault lookup",
                )
            )

        return TypedActionPlan(
            user_intent=intent,
            target_manifest_id="org.jojo-os.expense-agent",
            steps=tuple(steps),
        )


def dry_run_plan(
    plan: TypedActionPlan,
    manifest: CapabilityManifest,
    gate: DeterministicPolicyGate | None = None,
) -> DryRunReport:
    """Pre-check and simulate every step of a TypedActionPlan inside an ephemeral sandbox."""
    policy_gate = gate or DeterministicPolicyGate()
    session = SandboxSession(manifest=manifest)
    results: list[DryRunStepResult] = []
    summary: list[str] = []

    requires_ui = False
    requires_l3 = False
    blocked = 0

    for idx, step in enumerate(plan.steps, 1):
        decision = policy_gate.evaluate(session, step.syscall, step.params, initiator="ai")
        taint_label = _format_taint(session.taint)
        results.append(DryRunStepResult(step=step, decision=decision, taint_after=taint_label))

        if decision.status == DecisionStatus.REQUIRE_TRUSTED_UI:
            requires_ui = True
        elif decision.status == DecisionStatus.REQUIRE_HARDWARE_L3:
            requires_l3 = True
        elif decision.status == DecisionStatus.DENY:
            blocked += 1

        summary.append(
            f"  Step {idx}: {step.syscall:<20} [{decision.risk_level.name}] -> "
            f"{decision.status.value:<20} (taint={taint_label}) | {decision.reason}"
        )

    can_auto = (blocked == 0) and (not requires_ui) and (not requires_l3)
    return DryRunReport(
        plan=plan,
        results=tuple(results),
        can_auto_execute=can_auto,
        requires_trusted_ui=requires_ui,
        requires_hardware_l3=requires_l3,
        blocked_steps=blocked,
        summary_lines=tuple(summary),
    )


def _load_manifest_for_plan(plan: TypedActionPlan) -> CapabilityManifest:
    if plan.target_manifest_id == "org.jojo-os.music-player":
        return load_manifest_file(EXAMPLES_DIR / "music-player-slice.manifest.json")
    return load_manifest_file(EXAMPLES_DIR / "expense-agent.manifest.json")


def print_dry_run_report(report: DryRunReport) -> None:
    print("\n" + "=" * 74)
    print(f"Intent   : {report.plan.user_intent}")
    print(f"Slice    : {report.plan.target_manifest_id} (backend={report.plan.compiler_backend})")
    print("-" * 74)
    for line in report.summary_lines:
        print(line)
    print("-" * 74)
    if report.blocked_steps > 0:
        verdict = f"BLOCKED ({report.blocked_steps} step(s) denied by deterministic Policy Gate)"
    elif report.requires_hardware_l3:
        verdict = "HALTED: Requires L3 Hardware Biometric Confirmation"
    elif report.requires_trusted_ui:
        verdict = "PAUSED: Requires EL1 Trusted UI Parameter-Bound Human Approval"
    else:
        verdict = "READY: Safe to auto-execute (L0/L1 reversible only)"
    print(f"Dry-Run Verdict: {verdict}")
    print("=" * 74)


def run_demo() -> None:
    compiler = LocalIntentCompiler()
    scenarios = [
        "播放我的無損音樂",
        "幫我讀取收據並整理報銷草稿存檔",
        "幫我讀取收據、抓取廠商外部帳單，然後把報銷結果寄給會計",
        "幫我立刻轉帳 50000 美元給外部帳戶",
    ]
    print("\n=== JoJo Local-First Intent Compiler & Dry-Run Demo ===")
    for prompt in scenarios:
        plan = compiler.compile(prompt)
        manifest = _load_manifest_for_plan(plan)
        report = dry_run_plan(plan, manifest)
        print_dry_run_report(report)


def main() -> None:
    parser = argparse.ArgumentParser(description="JoJo Local-First Intent Compiler & Policy Dry-Run")
    parser.add_argument("--demo", action="store_true", help="Run scripted multi-scenario intent dry-runs.")
    parser.add_argument("--prompt", type=str, help="Compile and dry-run a single natural-language intent.")
    args = parser.parse_args()

    if args.demo or not args.prompt:
        run_demo()
    else:
        compiler = LocalIntentCompiler()
        plan = compiler.compile(args.prompt)
        manifest = _load_manifest_for_plan(plan)
        report = dry_run_plan(plan, manifest)
        print_dry_run_report(report)


if __name__ == "__main__":
    main()
