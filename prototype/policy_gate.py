"""Deterministic Policy Gate with Information Flow Control (Taint Tracking).

Demonstrates the runtime kernel enforcement layer:
- Default-deny capability checks (syscalls, Vault mounts, domain allowlists)
- Information Flow Control (Taint Tracking) to neutralize prompt injection exfiltration
- L0-L3 risk routing with parameter-bound Trusted UI approvals
- Three-tier AI butler visibility isolation (blind / on_demand / copilot)
"""

from __future__ import annotations

import hashlib
import json
import posixpath
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any

from .manifest import CapabilityManifest, VaultMount


class RiskLevel(IntEnum):
    L0 = 0
    L1 = 1
    L2 = 2
    L3 = 3

    @classmethod
    def from_str(cls, label: str) -> "RiskLevel":
        return cls[label]


class DecisionStatus(str, Enum):
    ALLOW = "ALLOW"
    ALLOW_WITH_SNAPSHOT = "ALLOW_WITH_SNAPSHOT"
    REQUIRE_TRUSTED_UI = "REQUIRE_TRUSTED_UI"
    REQUIRE_HARDWARE_L3 = "REQUIRE_HARDWARE_L3"
    DENY = "DENY"


SYSCALL_RISK_MAP: dict[str, RiskLevel] = {
    "vault.read": RiskLevel.L0,
    "ui.audio_out": RiskLevel.L0,
    "ui.display_render": RiskLevel.L0,
    "net.fetch_untrusted": RiskLevel.L0,
    "butler.observe_screen": RiskLevel.L0,
    "vault.write": RiskLevel.L1,
    "net.send_external": RiskLevel.L2,
    "vault.delete_snapshot": RiskLevel.L3,
    "finance.transfer": RiskLevel.L3,
}


def compute_params_hash(syscall: str, params: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash binding syscall + exact parameters."""
    canonical = json.dumps({"syscall": syscall, "params": params}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TrustedUIApproval:
    """Kernel-signed approval token bound to exact syscall parameters."""

    syscall: str
    params_hash: str
    approved_by_human: bool
    hardware_biometric: bool = False


def issue_trusted_ui_approval(
    syscall: str,
    params: dict[str, Any],
    *,
    hardware_biometric: bool = False,
) -> TrustedUIApproval:
    """Simulate the immutable microkernel Trusted UI issuing a bound approval."""
    return TrustedUIApproval(
        syscall=syscall,
        params_hash=compute_params_hash(syscall, params),
        approved_by_human=True,
        hardware_biometric=hardware_biometric,
    )


@dataclass
class TaintState:
    """Tracks confidential and untrusted information flow inside a sandbox."""

    has_confidential: bool = False
    has_untrusted: bool = False
    confidential_sources: list[str] = field(default_factory=list)
    untrusted_sources: list[str] = field(default_factory=list)

    @property
    def is_exfiltration_risk(self) -> bool:
        """True when sandbox has touched both confidential data and untrusted input."""
        return self.has_confidential and self.has_untrusted


@dataclass(frozen=True)
class PolicyDecision:
    status: DecisionStatus
    reason: str
    risk_level: RiskLevel
    expected_params_hash: str | None = None


@dataclass
class SandboxSession:
    """Isolated runtime state for a single loaded OaaS slice or AI agent task."""

    manifest: CapabilityManifest
    taint: TaintState = field(default_factory=TaintState)
    audit_log: list[tuple[str, dict[str, Any], PolicyDecision]] = field(default_factory=list)


class DeterministicPolicyGate:
    """Kernel-level deterministic policy enforcer."""

    def _find_vault_mount(self, manifest: CapabilityManifest, target_path: str) -> VaultMount | None:
        normalized = posixpath.normpath(target_path)
        if ".." in target_path.split("/") or not normalized.startswith("/vault/"):
            return None
        for mount in manifest.capabilities.vault_mounts:
            if normalized == mount.path or normalized.startswith(mount.path + "/"):
                return mount
        return None

    def evaluate(
        self,
        session: SandboxSession,
        syscall: str,
        params: dict[str, Any] | None = None,
        *,
        initiator: str = "ai",
        approval: TrustedUIApproval | None = None,
    ) -> PolicyDecision:
        params = params or {}
        manifest = session.manifest
        risk = SYSCALL_RISK_MAP.get(syscall, RiskLevel.L3)

        def record(decision: PolicyDecision) -> PolicyDecision:
            session.audit_log.append((syscall, dict(params), decision))
            return decision

        # 1. Default-deny syscall capability check
        if syscall not in manifest.capabilities.allowed_syscalls:
            return record(
                PolicyDecision(
                    status=DecisionStatus.DENY,
                    reason=f"CAPABILITY_DENIED: syscall '{syscall}' not declared in manifest.",
                    risk_level=risk,
                )
            )

        # 2. Enforce manifest max_risk_level cap
        max_risk = RiskLevel.from_str(manifest.capabilities.max_risk_level)
        if risk > max_risk:
            return record(
                PolicyDecision(
                    status=DecisionStatus.DENY,
                    reason=f"RISK_CAP_EXCEEDED: '{syscall}' ({risk.name}) exceeds manifest cap ({max_risk.name}).",
                    risk_level=risk,
                )
            )

        # 3. Resource-specific boundary & visibility enforcement
        matched_mount: VaultMount | None = None
        if syscall in {"vault.read", "vault.write"}:
            path = str(params.get("path", ""))
            matched_mount = self._find_vault_mount(manifest, path)
            if matched_mount is None:
                return record(
                    PolicyDecision(
                        status=DecisionStatus.DENY,
                        reason=f"VAULT_OUT_OF_BOUNDS: path '{path}' is outside declared vault_mounts.",
                        risk_level=risk,
                    )
                )
            if syscall == "vault.write" and matched_mount.access != "read_write":
                return record(
                    PolicyDecision(
                        status=DecisionStatus.DENY,
                        reason=f"VAULT_READ_ONLY: write denied on read-only mount '{matched_mount.path}'.",
                        risk_level=risk,
                    )
                )

        if syscall in {"net.fetch_untrusted", "net.send_external"}:
            domain = str(params.get("domain", ""))
            if domain not in manifest.capabilities.network_egress:
                return record(
                    PolicyDecision(
                        status=DecisionStatus.DENY,
                        reason=f"NETWORK_DENIED: domain '{domain}' not in manifest network_egress allowlist.",
                        risk_level=risk,
                    )
                )

        if syscall == "butler.observe_screen":
            target_visibility = str(params.get("target_visibility", "blind"))
            if target_visibility == "blind":
                return record(
                    PolicyDecision(
                        status=DecisionStatus.DENY,
                        reason="VISIBILITY_BLIND: target slice is in hardware blind/pure mode.",
                        risk_level=risk,
                    )
                )
            if target_visibility == "on_demand" and not params.get("user_invoked", False):
                return record(
                    PolicyDecision(
                        status=DecisionStatus.DENY,
                        reason="VISIBILITY_ON_DEMAND: butler cannot peek without explicit user invocation.",
                        risk_level=risk,
                    )
                )

        # 4. Information Flow Control (Taint Tracking) against Prompt Injection exfiltration
        params_hash = compute_params_hash(syscall, params)
        if syscall == "net.send_external" and session.taint.is_exfiltration_risk:
            if approval is None:
                return record(
                    PolicyDecision(
                        status=DecisionStatus.DENY,
                        reason=(
                            "TAINT_EXFILTRATION_BLOCKED: sandbox read confidential Vault data "
                            f"({session.taint.confidential_sources}) and untrusted input "
                            f"({session.taint.untrusted_sources}); automatic external egress blocked."
                        ),
                        risk_level=risk,
                        expected_params_hash=params_hash,
                    )
                )
            if not approval.approved_by_human or approval.params_hash != params_hash or approval.syscall != syscall:
                return record(
                    PolicyDecision(
                        status=DecisionStatus.DENY,
                        reason="TRUSTED_UI_PARAM_MISMATCH: approval token does not match exact egress parameters.",
                        risk_level=risk,
                    )
                )
            return record(
                PolicyDecision(
                    status=DecisionStatus.ALLOW,
                    reason="EXPLICIT_HUMAN_DECLASSIFICATION: Trusted UI approval matched tainted egress.",
                    risk_level=risk,
                )
            )

        # 5. L0-L3 risk routing
        if risk == RiskLevel.L0:
            # Propagate taint on successful L0 data ingestion
            if syscall == "vault.read" and matched_mount and matched_mount.sensitivity == "confidential":
                session.taint.has_confidential = True
                session.taint.confidential_sources.append(str(params.get("path")))
            elif syscall == "net.fetch_untrusted":
                session.taint.has_untrusted = True
                session.taint.untrusted_sources.append(str(params.get("domain")))
            elif syscall == "butler.observe_screen" and params.get("target_visibility") == "copilot":
                session.taint.has_untrusted = True
                session.taint.untrusted_sources.append(f"screen:{params.get('target_slice', 'unknown')}")

            return record(
                PolicyDecision(
                    status=DecisionStatus.ALLOW,
                    reason="L0_SILENT_ALLOW: read-only or ephemeral action permitted.",
                    risk_level=risk,
                )
            )

        if risk == RiskLevel.L1:
            return record(
                PolicyDecision(
                    status=DecisionStatus.ALLOW_WITH_SNAPSHOT,
                    reason="L1_REVERSIBLE_COMMIT: permitted with automatic immutable Vault snapshot.",
                    risk_level=risk,
                )
            )

        if risk == RiskLevel.L2:
            if approval is None:
                return record(
                    PolicyDecision(
                        status=DecisionStatus.REQUIRE_TRUSTED_UI,
                        reason="L2_TRUSTED_UI_REQUIRED: irreversible or external action awaits human confirmation.",
                        risk_level=risk,
                        expected_params_hash=params_hash,
                    )
                )
            if not approval.approved_by_human or approval.params_hash != params_hash or approval.syscall != syscall:
                return record(
                    PolicyDecision(
                        status=DecisionStatus.DENY,
                        reason="TRUSTED_UI_PARAM_MISMATCH: parameters were altered after human confirmation.",
                        risk_level=risk,
                    )
                )
            return record(
                PolicyDecision(
                    status=DecisionStatus.ALLOW,
                    reason="L2_TRUSTED_UI_APPROVED: parameter-bound human approval verified.",
                    risk_level=risk,
                )
            )

        # L3: Destructive / high-asset actions
        if initiator == "ai" and (approval is None or not approval.hardware_biometric):
            return record(
                PolicyDecision(
                    status=DecisionStatus.REQUIRE_HARDWARE_L3,
                    reason="L3_HARDWARE_REQUIRED: AI cannot trigger L3 without hardware biometric + physical confirmation.",
                    risk_level=risk,
                    expected_params_hash=params_hash,
                )
            )
        if (
            approval is None
            or not approval.approved_by_human
            or not approval.hardware_biometric
            or approval.params_hash != params_hash
            or approval.syscall != syscall
        ):
            return record(
                PolicyDecision(
                    status=DecisionStatus.DENY,
                    reason="L3_VERIFICATION_FAILED: missing or mismatched hardware-bound L3 approval.",
                    risk_level=risk,
                )
            )
        return record(
            PolicyDecision(
                status=DecisionStatus.ALLOW,
                reason="L3_HARDWARE_APPROVED: biometric and parameter-bound approval verified.",
                risk_level=risk,
            )
        )
