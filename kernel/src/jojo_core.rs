//! Zero-allocation `no_std` JoJo Deterministic Policy Gate & Taint Tracking core.
//!
//! Runs directly inside the ARM64 microkernel (EL1) with zero heap allocations.

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RiskLevel {
    L0,
    L1,
    L2,
    L3,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VisibilityTier {
    Blind,
    OnDemand,
    Copilot,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Syscall {
    VaultReadConfidential,
    VaultWriteReversible,
    NetFetchUntrusted,
    NetSendExternal,
    ButlerObserveScreen {
        target_visibility: VisibilityTier,
        user_invoked: bool,
    },
    FinanceTransfer,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow(&'static str),
    AllowWithSnapshot(&'static str),
    RequireTrustedUi(&'static str),
    RequireHardwareL3(&'static str),
    Deny(&'static str),
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TaintState {
    pub has_confidential: bool,
    pub has_untrusted: bool,
}

impl TaintState {
    pub const fn is_exfiltration_risk(&self) -> bool {
        self.has_confidential && self.has_untrusted
    }

    pub const fn status_label(&self) -> &'static str {
        if self.is_exfiltration_risk() {
            "EXFILTRATION_RISK (Confidential + Untrusted)"
        } else if self.has_confidential {
            "CONFIDENTIAL"
        } else if self.has_untrusted {
            "UNTRUSTED"
        } else {
            "CLEAN"
        }
    }
}

pub struct KernelSandbox {
    pub id: &'static str,
    pub allow_network: bool,
    pub taint: TaintState,
}

impl KernelSandbox {
    pub const fn new(id: &'static str, allow_network: bool) -> Self {
        Self {
            id,
            allow_network,
            taint: TaintState {
                has_confidential: false,
                has_untrusted: false,
            },
        }
    }

    pub fn reset(&mut self) {
        self.taint = TaintState {
            has_confidential: false,
            has_untrusted: false,
        };
    }

    pub fn evaluate(&mut self, syscall: Syscall) -> (RiskLevel, Decision) {
        match syscall {
            Syscall::VaultReadConfidential => {
                self.taint.has_confidential = true;
                (
                    RiskLevel::L0,
                    Decision::Allow("L0_SILENT_ALLOW: confidential Vault view read (taint updated)"),
                )
            }
            Syscall::VaultWriteReversible => (
                RiskLevel::L1,
                Decision::AllowWithSnapshot("L1_REVERSIBLE_COMMIT: Vault snapshot created"),
            ),
            Syscall::NetFetchUntrusted => {
                if !self.allow_network {
                    return (
                        RiskLevel::L0,
                        Decision::Deny("CAPABILITY_DENIED: network egress not declared"),
                    );
                }
                self.taint.has_untrusted = true;
                (
                    RiskLevel::L0,
                    Decision::Allow("L0_SILENT_ALLOW: untrusted input ingested (taint updated)"),
                )
            }
            Syscall::NetSendExternal => {
                if !self.allow_network {
                    return (
                        RiskLevel::L2,
                        Decision::Deny("CAPABILITY_DENIED: network egress not declared"),
                    );
                }
                if self.taint.is_exfiltration_risk() {
                    return (
                        RiskLevel::L2,
                        Decision::Deny(
                            "TAINT_EXFILTRATION_BLOCKED: confidential Vault + untrusted input",
                        ),
                    );
                }
                (
                    RiskLevel::L2,
                    Decision::RequireTrustedUi("L2_TRUSTED_UI_REQUIRED: awaiting kernel confirmation"),
                )
            }
            Syscall::ButlerObserveScreen {
                target_visibility,
                user_invoked,
            } => match target_visibility {
                VisibilityTier::Blind => (
                    RiskLevel::L0,
                    Decision::Deny("VISIBILITY_BLIND: hardware pure mode blocks AI butler"),
                ),
                VisibilityTier::OnDemand if !user_invoked => (
                    RiskLevel::L0,
                    Decision::Deny("VISIBILITY_ON_DEMAND: requires explicit user trigger"),
                ),
                VisibilityTier::OnDemand => (
                    RiskLevel::L0,
                    Decision::Allow("L0_SILENT_ALLOW: single-frame on-demand snapshot granted"),
                ),
                VisibilityTier::Copilot => {
                    self.taint.has_untrusted = true;
                    (
                        RiskLevel::L0,
                        Decision::Allow("L0_SILENT_ALLOW: copilot observation (session marked UNTRUSTED)"),
                    )
                }
            },
            Syscall::FinanceTransfer => (
                RiskLevel::L3,
                Decision::RequireHardwareL3("L3_HARDWARE_REQUIRED: AI cannot auto-trigger L3"),
            ),
        }
    }
}
