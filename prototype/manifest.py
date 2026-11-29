"""Capability Manifest loader and deterministic validator.

Enforces federated third-party auditor ('ruthless third-party') attestations,
least-privilege capability declarations, and non-disableable taint invariants.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import (
    DEMO_AUDITOR_PUBLIC_KEYS,
    TransparencyLog,
    canonical_attestation_payload,
    ed25519_verify,
)

VALID_EXECUTION_MODES = {"autonomous_agent", "human_oaas_slice"}
VALID_VISIBILITY_TIERS = {"blind", "on_demand", "copilot"}
VALID_ACCESS_MODES = {"read", "read_write"}
VALID_SENSITIVITIES = {"public", "internal", "confidential"}
VALID_RISK_LEVELS = {"L0", "L1", "L2", "L3"}
VALID_SYSCALLS = {
    "vault.read",
    "vault.write",
    "vault.delete_snapshot",
    "net.fetch_untrusted",
    "net.send_external",
    "ui.audio_out",
    "ui.display_render",
    "butler.observe_screen",
    "finance.transfer",
}
VALID_CHECKS = {
    "reproducible_build",
    "static_syscall_verification",
    "adversarial_prompt_injection_fuzz",
    "memory_isolation_audit",
}

ID_RE = re.compile(r"^[a-z0-9]+(\.[a-z0-9-]+)+$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")


class ManifestValidationError(ValueError):
    """Raised when a Capability Manifest violates schema or local trust policy."""


@dataclass(frozen=True)
class VaultMount:
    path: str
    access: str
    sensitivity: str


@dataclass(frozen=True)
class Attestation:
    auditor_id: str
    transparency_log_id: str
    checks_passed: tuple[str, ...]
    signature: str


@dataclass(frozen=True)
class Capabilities:
    vault_mounts: tuple[VaultMount, ...]
    network_egress: tuple[str, ...]
    allowed_syscalls: frozenset[str]
    max_risk_level: str


@dataclass(frozen=True)
class TaintPolicy:
    block_egress_when_confidential_and_untrusted: bool
    require_trusted_ui_for_l2: bool


@dataclass(frozen=True)
class CapabilityManifest:
    manifest_version: str
    id: str
    version: str
    execution_mode: str
    visibility_tier: str
    artifact_sha256: str
    attestations: tuple[Attestation, ...]
    capabilities: Capabilities
    taint_policy: TaintPolicy


@dataclass(frozen=True)
class LocalTrustPolicy:
    """User-owned local verification thresholds and Ed25519 auditor keyring."""

    trusted_auditor_keys: dict[str, str] = field(default_factory=lambda: dict(DEMO_AUDITOR_PUBLIC_KEYS))
    min_auditor_quorum: int = 2
    dev_self_signed_mode: bool = False
    transparency_log: TransparencyLog | None = None


def _validate_vault_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/vault/"):
        raise ManifestValidationError(f"Vault mount path must start with '/vault/': {path!r}")
    normalized = posixpath.normpath(path)
    if normalized != path or ".." in path.split("/"):
        raise ManifestValidationError(f"Non-canonical or traversal vault path rejected: {path!r}")
    return normalized


def validate_manifest_dict(
    raw: dict[str, Any],
    trust_policy: LocalTrustPolicy | None = None,
) -> CapabilityManifest:
    """Strictly validate a manifest dictionary against schema + local trust policy."""
    policy = trust_policy or LocalTrustPolicy()

    if raw.get("manifest_version") != "1.0":
        raise ManifestValidationError("Unsupported manifest_version; expected '1.0'.")

    module_id = raw.get("id", "")
    if not isinstance(module_id, str) or not ID_RE.match(module_id):
        raise ManifestValidationError(f"Invalid reverse-DNS module id: {module_id!r}")

    version = raw.get("version", "")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        raise ManifestValidationError(f"Invalid semantic version: {version!r}")

    execution_mode = raw.get("execution_mode")
    if execution_mode not in VALID_EXECUTION_MODES:
        raise ManifestValidationError(f"Invalid execution_mode: {execution_mode!r}")

    visibility_tier = raw.get("visibility_tier")
    if visibility_tier not in VALID_VISIBILITY_TIERS:
        raise ManifestValidationError(f"Invalid visibility_tier: {visibility_tier!r}")

    artifact_sha256 = raw.get("artifact_sha256", "")
    if not isinstance(artifact_sha256, str) or not SHA256_RE.match(artifact_sha256):
        raise ManifestValidationError("artifact_sha256 must be a 64-char lowercase hex digest.")

    # Parse & verify federated third-party attestations
    raw_attestations = raw.get("attestations")
    if not isinstance(raw_attestations, list) or not raw_attestations:
        raise ManifestValidationError("At least one attestation is required.")

    attestations: list[Attestation] = []
    verified_auditors: set[str] = set()
    has_prompt_injection_fuzz = False

    for item in raw_attestations:
        auditor_id = item.get("auditor_id", "")
        tlog_id = item.get("transparency_log_id", "")
        checks = item.get("checks_passed", [])
        sig = item.get("signature", "")

        if not auditor_id or not tlog_id or len(sig) < 16:
            raise ManifestValidationError(f"Malformed attestation entry: {item!r}")
        if not isinstance(checks, list) or not set(checks).issubset(VALID_CHECKS):
            raise ManifestValidationError(f"Invalid checks_passed in attestation: {checks!r}")

        att = Attestation(
            auditor_id=auditor_id,
            transparency_log_id=tlog_id,
            checks_passed=tuple(checks),
            signature=sig,
        )
        attestations.append(att)

        if not policy.dev_self_signed_mode and auditor_id in policy.trusted_auditor_keys:
            pub_hex = policy.trusted_auditor_keys[auditor_id]
            sig_hex = sig.removeprefix("ed25519:")
            payload = canonical_attestation_payload(auditor_id, artifact_sha256, tlog_id, checks)
            try:
                sig_valid = ed25519_verify(bytes.fromhex(pub_hex), payload, bytes.fromhex(sig_hex))
            except ValueError:
                sig_valid = False
            if not sig_valid:
                raise ManifestValidationError(
                    f"Invalid Ed25519 signature for trusted auditor '{auditor_id}'."
                )
            if policy.transparency_log is not None:
                if not policy.transparency_log.verify_inclusion(tlog_id, payload):
                    raise ManifestValidationError(
                        f"Attestation '{tlog_id}' from '{auditor_id}' failed Transparency Log inclusion check."
                    )
            if "static_syscall_verification" in checks:
                verified_auditors.add(auditor_id)
                if "adversarial_prompt_injection_fuzz" in checks:
                    has_prompt_injection_fuzz = True

    if not policy.dev_self_signed_mode:
        if len(verified_auditors) < policy.min_auditor_quorum:
            raise ManifestValidationError(
                f"Insufficient trusted auditor quorum: got {len(verified_auditors)}, "
                f"need {policy.min_auditor_quorum}."
            )
        if execution_mode == "autonomous_agent" and not has_prompt_injection_fuzz:
            raise ManifestValidationError(
                "Autonomous agents require 'adversarial_prompt_injection_fuzz' attestation."
            )

    # Parse & validate capabilities (default-deny, no wildcards)
    raw_caps = raw.get("capabilities")
    if not isinstance(raw_caps, dict):
        raise ManifestValidationError("Missing capabilities section.")

    vault_mounts: list[VaultMount] = []
    for m in raw_caps.get("vault_mounts", []):
        path = _validate_vault_path(m.get("path", ""))
        access = m.get("access")
        sensitivity = m.get("sensitivity")
        if access not in VALID_ACCESS_MODES:
            raise ManifestValidationError(f"Invalid vault access mode: {access!r}")
        if sensitivity not in VALID_SENSITIVITIES:
            raise ManifestValidationError(f"Invalid sensitivity level: {sensitivity!r}")
        vault_mounts.append(VaultMount(path=path, access=access, sensitivity=sensitivity))

    network_egress: list[str] = []
    for domain in raw_caps.get("network_egress", []):
        if not isinstance(domain, str) or "*" in domain or not DOMAIN_RE.match(domain):
            raise ManifestValidationError(
                f"Invalid or wildcard network_egress domain rejected: {domain!r}"
            )
        network_egress.append(domain)

    syscalls = raw_caps.get("allowed_syscalls", [])
    if not isinstance(syscalls, list) or not set(syscalls).issubset(VALID_SYSCALLS):
        raise ManifestValidationError(f"Undeclared or unknown syscall in allowed_syscalls: {syscalls!r}")

    max_risk_level = raw_caps.get("max_risk_level")
    if max_risk_level not in VALID_RISK_LEVELS:
        raise ManifestValidationError(f"Invalid max_risk_level: {max_risk_level!r}")

    # Enforce non-disableable kernel taint invariants
    raw_taint = raw.get("taint_policy", {})
    if raw_taint.get("block_egress_when_confidential_and_untrusted") is not True:
        raise ManifestValidationError(
            "taint_policy.block_egress_when_confidential_and_untrusted must be true."
        )
    if raw_taint.get("require_trusted_ui_for_l2") is not True:
        raise ManifestValidationError("taint_policy.require_trusted_ui_for_l2 must be true.")

    return CapabilityManifest(
        manifest_version=raw["manifest_version"],
        id=module_id,
        version=version,
        execution_mode=execution_mode,
        visibility_tier=visibility_tier,
        artifact_sha256=artifact_sha256,
        attestations=tuple(attestations),
        capabilities=Capabilities(
            vault_mounts=tuple(vault_mounts),
            network_egress=tuple(network_egress),
            allowed_syscalls=frozenset(syscalls),
            max_risk_level=max_risk_level,
        ),
        taint_policy=TaintPolicy(
            block_egress_when_confidential_and_untrusted=True,
            require_trusted_ui_for_l2=True,
        ),
    )


def load_manifest_file(
    path: str | Path,
    trust_policy: LocalTrustPolicy | None = None,
) -> CapabilityManifest:
    """Load and validate a JSON Capability Manifest from disk."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return validate_manifest_dict(data, trust_policy=trust_policy)
