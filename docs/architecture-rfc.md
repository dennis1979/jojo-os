# JoJo — Next-Generation AI Operating System Architecture RFC

English | [繁體中文](architecture-rfc.zh-TW.md)

> **Status**: Draft v0.1  
> **Goal**: Design a sealed, immutable, capability-isolated, and open-source verifiable OS architecture for the AI era that mitigates both human operational errors and AI prompt injection attacks.

## 1. Motivation & Paradigm Shift

Traditional operating systems (Unix, Linux, Windows, macOS) are built on a decades-old trust model: **"The human user is the trusted root, and applications act on the user's behalf."**

In the AI era, two structural shifts break this model:
1. **Probabilistic Operators**: AI agents read untrusted external data (web pages, emails, PDFs) and invoke tools autonomously, making them vulnerable to **Indirect Prompt Injection** (the *Confused Deputy* problem).
2. **AI-Generated Software Volume**: When humans state intent and AI generates applications on demand, manual code review or identity-only CAs can no longer guarantee behavioral safety.

JoJo shifts the paradigm from open, identity-based general-purpose desktops to a **Sealed yet User-Owned** architecture.

## 2. Stage 1: Trust Model & Dual Security Defense

### 2.1 Runtime Defense Against Prompt Injection
Static scanning cannot stop prompt injection that occurs at runtime when a clean agent ingests hostile external data. The kernel therefore enforces:
* **Control Plane vs. Data Plane Separation**: Analogous to a CPU's NX bit, the kernel tags all data flows to distinguish trusted human intent from untrusted external content.
* **Information Flow Control (Taint Tracking)**: Once a sandbox reads `confidential` Vault data **and** ingests `untrusted` external input, the deterministic policy gate automatically locks down external egress (network sends, emails, system mutations).
* **Deterministic Policy Gate**: Security boundaries never rely solely on another LLM; high-risk syscalls are gated by deterministic rules.

### 2.2 Pre-Load Defense: Open Source + Federated Automated Auditors
Traditional CAs prove *who* signed a binary, not whether it behaves safely. JoJo uses a three-layer federated attestation model:
1. **Kernel Root of Trust**: Open-source reproducible builds verified at boot via hardware TPM / Secure Boot.
2. **Independent Automated Auditors ("Ruthless Third-Party" Nodes)**:
   * Every AI-generated module or OaaS slice compiles to a restricted target (e.g., Wasm / eBPF-style bytecode) accompanied by a machine-readable **Capability Manifest**.
   * Independent auditor nodes (run by open-source alliances, security organizations, or enterprises) automatically execute reproducible build hash checks, static syscall verification, and adversarial dynamic prompt-injection fuzzing.
   * Passing modules receive a **Behavioral Attestation** recorded in a public Transparency Log.
3. **User Local Trust Policy**: Users control their own local policy (e.g., requiring a quorum of at least 2 trusted independent auditors by default, with a local self-signed dev mode that still enforces runtime sandboxing).

## 3. Stage 2: Sealed Microkernel & OaaS Slice Isolation

### 3.1 Immutable Microkernel + Micro-Hypervisor
Instead of a massive monolithic kernel, the read-only core keeps only four deterministic responsibilities:
* **Hardware Memory & Device Isolation (MMU / IOMMU)**
* **Policy-Enforced IPC & Capability Routing**
* **First-Class Heterogeneous Scheduling (CPU / GPU / NPU)**
* **Isolated User-Space Drivers**

### 3.2 Personal Data Vault (Decoupling State from System)
There is no global filesystem. Personal files, AI memory, and keys live inside an encrypted **Personal Data Vault**. Slices and agents start with zero filesystem visibility and only receive scoped virtual views declared in their Capability Manifest.

### 3.3 Dual Execution Modes on One Kernel

| Dimension | Mode A: Autonomous AI Mode | Mode B: Human Semi-Closed OaaS Mode |
| :--- | :--- | :--- |
| **Role** | Headless appliance; human gives natural-language intent | Next-gen User Mode: purpose-built slices (gaming, music, studio) |
| **Composition** | AI Orchestrator + millisecond ephemeral sandboxes; no GUI/shell | On-demand read-only **OaaS slices** with minimal media/input stack |
| **Lifecycle** | Sandbox destroyed immediately after task completion | Legitimate outputs written back to Vault; slice state resets to zero |

### 3.4 Local-First Hybrid AI & Three-Tier Visibility
* **Local-First with Optional Cloud Uplink**: Core butler and sensitive decisions run locally; complex tasks may call cloud APIs through a policy-gated egress channel (with optional redaction).
* **Three-Tier Butler Visibility**:
  1. **`blind` (Pure Mode)**: Hardware-level cutoff of screen and input capture—even the AI butler cannot see it (banking, passwords, competitive gaming).
  2. **`on_demand` (Default)**: Butler remains blind until explicitly invoked by a physical key or voice trigger, receiving only a single point-in-time snapshot.
  3. **`copilot`**: Continuous observation permitted only in low-sensitivity workspaces, strictly bound to taint tracking so external egress of confidential data is automatically locked.

## 4. Stage 3: Intent Layer & Human-in-the-Loop Approval

### 4.1 Intent-to-Plan Compiler
Separates probabilistic reasoning from deterministic execution:
1. **Intent Parsing (Probabilistic)**: Local butler translates natural language into a structured **Typed Action Plan**.
2. **Policy Pre-Check (Deterministic)**: Kernel policy gate validates capabilities, risk tiers, and taint status.
3. **Sandbox Dry-Run**: Executes in an ephemeral sandbox to produce a concise diff/summary before committing.

### 4.2 Four-Tier Risk Routing (Eliminating Approval Fatigue)
* **L0 Read-Only / Ephemeral**: Silent allow (queries, switching slices, launching sandboxes).
* **L1 Reversible Local Mutations**: Execute immediately with automatic immutable Vault snapshots (instant rollback).
* **L2 Irreversible / External Output**: Kernel Trusted UI displays a structured approval card with immutable key facts (recipient, domain, payload).
* **L3 Destructive / High-Asset Actions**: Requires hardware biometric + physical confirmation; never auto-triggered by an AI-only chain.

### 4.3 Kernel-Level Trusted UI
L2/L3 approval cards are rendered directly by the read-only microkernel in a protected display region that neither AI agents nor OaaS slices can spoof or overlay. Every approval token is cryptographically bound to the exact SHA-256 hash of the syscall parameters, ensuring *what you see is strictly what executes*.
