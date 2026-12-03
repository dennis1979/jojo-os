# JoJo (`jojo-os`)

English | [繁體中文](README.zh-TW.md)

> **Sealed yet User-Owned**: A next-generation AI-native operating system architecture RFC, Capability Manifest specification, and zero-dependency security isolation prototype.

Traditional operating systems rely on a 50-year-old assumption: *"The human user is the trusted operator, and every program acts as an extension of human intent."* In the AI era—where probabilistic AI agents become primary operators and software is increasingly generated on demand—**human error, malicious code, and indirect prompt injection** break traditional identity-based permission models.

Inspired by the metaphor of *"Host & Stand, strict capability boundaries, and deterministic rule-based enforcement,"* **JoJo** (`jojo-os`) explores an open-source OS paradigm that is **sealed by architecture, owned by the user, and verified by independent automated auditors**—supporting both headless autonomous AI execution and semi-closed human **OaaS (OS as a Service)** experience slices.

## Architecture Overview

```text
┌─────────────────────────────────────────────────────────────────────────┐
│  [Intent Layer & Trusted UI]  NL -> Typed Plan -> L0-L3 Risk & Approval │
├──────────────────────────────────┬──────────────────────────────────────┤
│  Mode A: Autonomous AI Mode      │  Mode B: Human Semi-Closed OaaS      │
│  (Headless Agents + Sandboxes)   │  (Gaming / Music / Studio Cartridges)│
├──────────────────────────────────┴──────────────────────────────────────┤
│  [Sealed Microkernel]  Capability Gate | Taint Tracking | Visibility    │
├─────────────────────────────────────────────────────────────────────────┤
│  [Encrypted Personal Data Vault]  Decoupled state; scoped virtual views │
└─────────────────────────────────────────────────────────────────────────┘
        ▲ Pre-Load Trust: Reproducible Builds + Federated Automated Auditors
```

### Four Core Pillars
* **Dual Defense (Pre-Load + Runtime)**: Before loading, independent automated verification nodes ("ruthless third-party auditors") run reproducible build hash checks, static AST/syscall escape verification, and adversarial prompt-injection fuzzing to issue a **Behavioral Attestation**. At runtime, kernel-level **Information Flow Control (Taint Tracking)** automatically blocks external egress whenever a sandbox has touched both confidential Vault data and untrusted external input.
* **Sealed Immutable Microkernel + Personal Data Vault**: No global filesystem. Every slice and agent starts with zero privileges and can only access explicitly declared virtual Vault views and allowlisted egress domains.
* **Dual-Mode OaaS & Three-Tier Visibility**: One immutable base supports both headless autonomous AI operation and read-only, ephemeral human experience slices. The local-first AI butler defaults to `on_demand` visibility, with hardware-enforced `blind` (pure/private) mode and taint-bound `copilot` mode.
* **L0–L3 Risk Routing & Kernel Trusted UI**: L0 silent allow, L1 automatic immutable Vault snapshots (instant rollback), L2 parameter-hash-bound Trusted UI confirmation drawn directly by the read-only microkernel, and L3 hardware biometric + physical confirmation (never auto-triggered by AI).

For the full design, see **[docs/architecture-rfc.md](docs/architecture-rfc.md)**.

## Quick Start (Zero External Dependencies, Python 3.10+)

### 1. Run the Scripted Attack & Defense Demo
Watch the kernel reject an under-attested package, neutralize a prompt-injection data exfiltration attempt, and catch a post-approval Trusted UI parameter tampering attack:

```bash
python3 -m prototype.cli_sim --demo
```

### 2. Launch the Interactive CLI Simulator
Switch between the autonomous Expense Agent and the blind-mode OaaS Music Slice, observe live taint transitions (`CLEAN` -> `CONFIDENTIAL` -> `EXFILTRATION RISK`), and inspect the kernel audit log:

```bash
python3 -m prototype.cli_sim
```

### 3. Run the Local-First Intent Compiler & Policy Dry-Run
```bash
python3 -m prototype.intent_compiler --demo
```

### 4. Run the Automated Test Suite (23 Tests)
```bash
python3 -m unittest discover -s prototype -v
```

### 5. Boot the ARM64 Rust `no_std` Microkernel on QEMU (v0.9)
Requires `qemu-system-aarch64` (`brew install qemu`) and Rust `aarch64-unknown-none` (`rustup target add aarch64-unknown-none`):

```bash
# Headless serial console (EL0 SVC + MMU TTBR0/ASID + Encrypted Vault + Wasm 1.0 VM + VirtIO-Net)
cd kernel && make run

# Graphical mode with EL1-protected 640x480 RAMFB Trusted UI & VirtIO Keyboard
cd kernel && make run-gui
```

## Repository Layout

```text
jojo-os/
├── kernel/                                    # ARM64 (aarch64) Rust no_std microkernel (v0.9)
│   ├── Cargo.toml / Makefile / linker.ld      # Zero-dep bare-metal build & QEMU virt runner
│   └── src/
│       ├── arch/aarch64/                      # boot.rs, exceptions.rs (EL0 SVC), mmu.rs (TTBR0/ASID), uart.rs
│       ├── drivers/                           # virtio_blk.rs, virtio_net.rs, virtio_input.rs, ramfb.rs (Trusted UI)
│       ├── crypto.rs / aead.rs / vault.rs     # RFC 8032 Ed25519, RFC 8439 ChaCha20-Poly1305 Snapshot Vault
│       ├── wasm_cartridge.rs                  # Ed25519-gated WebAssembly 1.0 digital cartridge VM
│       └── jojo_core.rs / main.rs             # Zero-alloc Policy Gate, Taint Tracking & boot self-tests
├── docs/
│   ├── architecture-rfc.md                    # Full Architecture RFC (English)
│   └── architecture-rfc.zh-TW.md              # Full Architecture RFC (Traditional Chinese)
├── spec/
│   ├── capability-manifest.schema.json        # Formal Capability Manifest JSON Schema
│   └── examples/
│       ├── music-player-slice.manifest.json   # Human semi-closed OaaS music slice example
│       └── expense-agent.manifest.json        # Autonomous AI expense agent example
├── prototype/
│   ├── crypto.py                              # Zero-dep RFC 8032 Ed25519 & Transparency Log
│   ├── manifest.py                            # Manifest validator, Ed25519 keyring & quorum
│   ├── policy_gate.py                         # Deterministic policy gate, taint tracking, L0-L3
│   ├── auditor.py                             # Automated static AST verifier & red-team fuzzer
│   ├── cli_sim.py                             # Interactive CLI simulator & --demo mode
│   ├── test_crypto.py                         # RFC 8032 Ed25519 & Transparency Log tests
│   ├── test_prototype.py                      # Manifest & policy gate unit tests
│   ├── test_auditor.py                        # End-to-end federated auditor & forgery tests
│   └── test_cli_sim.py                        # CLI simulator automated tests
├── CONTRIBUTING.md                            # Contribution guidelines
├── LICENSE                                    # MIT License
├── README.md                                  # Project overview (English)
└── README.zh-TW.md                            # Project overview (Traditional Chinese)
```

## Roadmap

* [x] **v0.1 Concept & Prototype**: Three-stage Architecture RFC, Capability Manifest schema, deterministic taint-tracking policy gate, automated third-party auditor prototype, and interactive CLI simulator.
* [x] **v0.2a Real Cryptography & Transparency Log**: Upgraded to zero-dependency RFC 8032 Ed25519 signatures, auditor public-key ring verification, and an append-only hash-chained Transparency Log.
* [x] **v0.2b–v0.8 ARM64 Bare-Metal Microkernel (`kernel/`)**: Built a zero-dependency Rust `no_std` ARM64 microkernel on QEMU `virt` featuring hardware EL1/EL0 `SVC #0` gating, 4 KiB W^X + Per-Slice `TTBR0_EL1`/ASID isolation, in-kernel RFC 8032 Ed25519 & RFC 8439 ChaCha20-Poly1305 encrypted immutable-snapshot Vault on VirtIO-Block, Ed25519-signed WebAssembly 1.0 digital cartridges, and an EL1-only RAMFB Trusted UI renderer.
* [x] **v0.9 VirtIO-Input/Net Egress Gate & Local-First Intent Compiler**: Added VirtIO-Keyboard for direct GUI Trusted UI confirmation, VirtIO-Net with NIC-level Taint Gate egress firewall, and `prototype/intent_compiler.py` (Natural Language -> Typed Action Plan -> Deterministic Policy Dry-Run).
* [ ] **v1.0 Hardware Bring-Up**: Bring up JoJo on Raspberry Pi 5 / ARM64 KVM MicroVMs.

## Contributing

Contributions from systems engineers, security researchers, AI builders, and OS enthusiasts are warmly welcome! See **[CONTRIBUTING.md](CONTRIBUTING.md)** for guidelines and core security invariants.

## License

Licensed under the **[MIT License](LICENSE)**.
