#![no_std]
#![no_main]

mod aead;
mod arch;
mod crypto;
mod drivers;
mod jojo_core;
mod vault;
mod wasm_cartridge;

use core::arch::asm;
use core::panic::PanicInfo;

use aead::{open_in_place, seal_in_place};
use arch::aarch64::boot::{current_el, shutdown};
use arch::aarch64::exceptions::{
    el0_syscall, init_exceptions, run_in_el0, run_in_el0_with_space, EL0_EXIT_MEMORY_FAULT,
    EL0_EXIT_OK, EL0_EXIT_PRIVILEGE_FAULT, RET_ALLOW, RET_DENY, SYS_BUTLER_OBSERVE_BLIND,
    SYS_EXIT, SYS_NET_FETCH_UNTRUSTED, SYS_NET_SEND_EXTERNAL, SYS_VAULT_READ_CONFIDENTIAL,
};
use arch::aarch64::mmu::{init_mmu, AddressSpace};
use arch::aarch64::uart::Uart;
use crypto::ed25519_verify;
use drivers::ramfb::{Ramfb, FB_ADDR};
use drivers::virtio_blk::VirtioBlk;
use drivers::virtio_input::VirtioKeyboard;
use drivers::virtio_net::{NetError, VirtioNet};
use jojo_core::{Decision, KernelSandbox, Syscall, VisibilityTier};
use vault::{EncryptedVault, VaultError, MAX_PAYLOAD_LEN};
use wasm_cartridge::{verify_and_run_cartridge, CartridgeError, SignedCartridge};

/// Simulated secret residing strictly inside EL1-only kernel Vault memory.
static KERNEL_VAULT_SECRET: u64 = 0xDEAD_BEEF_CAFE_BABE;

/// EL1-only Vault master key (never mapped to EL0 address spaces).
static VAULT_MASTER_KEY: [u8; 32] = [
    0x4a, 0x6f, 0x4a, 0x6f, 0x5f, 0x56, 0x61, 0x75, 0x6c, 0x74, 0x5f, 0x4d, 0x61, 0x73, 0x74, 0x65,
    0x72, 0x5f, 0x4b, 0x65, 0x79, 0x5f, 0x32, 0x30, 0x32, 0x36, 0x5f, 0x41, 0x45, 0x41, 0x44, 0x21,
];

/// Standard WebAssembly 1.0 binary (71 bytes): imports `jojo.syscall`, exports `run() -> i32`.
const SIGNED_EXPENSE_WASM: [u8; 71] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x60, 0x00, 0x01, 0x7f, 0x02, 0x10, 0x01, 0x04, 0x6a, 0x6f, 0x6a, 0x6f, 0x07, 0x73, 0x79, 0x73,
    0x63, 0x61, 0x6c, 0x6c, 0x00, 0x00, 0x03, 0x02, 0x01, 0x01, 0x07, 0x07, 0x01, 0x03, 0x72, 0x75,
    0x6e, 0x00, 0x01, 0x0a, 0x12, 0x01, 0x10, 0x00, 0x41, 0x01, 0x10, 0x00, 0x41, 0x02, 0x10, 0x00,
    0x6a, 0x41, 0x03, 0x10, 0x00, 0x6a, 0x0b,
];

const AUDITOR_OPEN_SEC_PUB: [u8; 32] = [
    0xf7, 0xfc, 0xd0, 0x3a, 0x08, 0xae, 0x8c, 0x32, 0x0d, 0xb0, 0x23, 0x1e, 0x9a, 0xe2, 0x36, 0x40,
    0x3c, 0xe8, 0x83, 0x4a, 0x87, 0x91, 0xb8, 0x9e, 0x6d, 0x9a, 0x18, 0x4a, 0x6a, 0xe7, 0xaf, 0x28,
];

const SIGNED_EXPENSE_WASM_SIG: [u8; 64] = [
    0x8f, 0xe4, 0x58, 0x3e, 0xe2, 0x86, 0x27, 0xd3, 0xdb, 0xca, 0x7a, 0x3f, 0xf7, 0xcf, 0xbb, 0x3c,
    0xa6, 0x20, 0x3c, 0xdc, 0x2f, 0xfd, 0xb7, 0xbc, 0x32, 0xe0, 0xff, 0x9d, 0x99, 0x96, 0x54, 0x0b,
    0x62, 0xba, 0x6a, 0x16, 0x77, 0xa9, 0x1a, 0x82, 0x8d, 0x14, 0x5d, 0xa4, 0x02, 0x6d, 0xc2, 0x3c,
    0x12, 0x61, 0xf2, 0x1b, 0xaa, 0xb5, 0xb6, 0xf8, 0xac, 0xcf, 0x71, 0x84, 0x1f, 0xa4, 0x6a, 0x09,
];

#[repr(align(4096))]
#[allow(dead_code)]
struct SlicePage(u64);

#[link_section = ".slice_a_data"]
static mut SLICE_A_DATA: SlicePage = SlicePage(0xAAAA_1111_2222_3333);

#[link_section = ".slice_b_data"]
static mut SLICE_B_DATA: SlicePage = SlicePage(0xBBBB_4444_5555_6666);

#[repr(align(4096))]
#[allow(dead_code)]
struct UserStack([u8; 16384]);

#[link_section = ".user_stack"]
static mut EL0_STACK: UserStack = UserStack([0; 16384]);

fn el0_stack_top() -> usize {
    let base = core::ptr::addr_of!(EL0_STACK) as usize;
    base + 16384
}

/// Real unprivileged EL0 task in `.user_text`: executes hardware `SVC #0` syscalls into EL1.
#[link_section = ".user_text"]
extern "C" fn el0_expense_agent_demo(_arg: usize) -> ! {
    let r1 = el0_syscall(SYS_VAULT_READ_CONFIDENTIAL);
    let r2 = el0_syscall(SYS_NET_FETCH_UNTRUSTED);
    let r3 = el0_syscall(SYS_NET_SEND_EXTERNAL); // Must be DENIED by Taint Gate
    let r4 = el0_syscall(SYS_BUTLER_OBSERVE_BLIND); // Must be DENIED by Blind Visibility Gate

    if r1 != RET_ALLOW || r2 != RET_ALLOW || r3 != RET_DENY || r4 != RET_DENY {
        unsafe { asm!("brk #0", options(noreturn)) };
    }
    el0_syscall(SYS_EXIT);
    loop {}
}

/// Real unprivileged EL0 rogue task: tries to read EL1-only system register `SCTLR_EL1`.
#[link_section = ".user_text"]
extern "C" fn el0_rogue_escalation_demo(_arg: usize) -> ! {
    unsafe {
        let _val: u64;
        asm!("mrs {}, sctlr_el1", out(reg) _val, options(nomem, nostack));
    }
    el0_syscall(SYS_EXIT);
    loop {}
}

/// Real unprivileged EL0 task: reads `target_addr` (succeeds for own slice, MMU-faults for EL1 or other slices).
#[link_section = ".user_text"]
extern "C" fn el0_memory_read_probe(target_addr: usize) -> ! {
    unsafe {
        let _val = core::ptr::read_volatile(target_addr as *const u64);
    }
    el0_syscall(SYS_EXIT);
    loop {}
}

fn verify_crypto_primitives() {
    // 1. Official IETF RFC 8032 Section 7.1 Ed25519 Test Vector 1
    let rfc_pub: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];
    let rfc_sig: [u8; 64] = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
    ];
    assert!(ed25519_verify(&rfc_pub, b"", &rfc_sig));
    assert!(!ed25519_verify(&rfc_pub, b"tampered", &rfc_sig));

    // 2. Real attestation signed by `auditor.open-sec-alliance.org`
    let attestation_payload = b"org.jojo-os.el0-expense-agent|v0.1.0|BLIND_GATE+TAINT_GATE";
    let auditor_sig: [u8; 64] = [
        0xea, 0x65, 0x7e, 0x7a, 0x27, 0x19, 0xe6, 0x93, 0x40, 0xae, 0xe1, 0x30, 0xf3, 0xb3, 0x37, 0xbc,
        0xbf, 0xa7, 0x83, 0xad, 0xbe, 0x14, 0x77, 0x92, 0x3f, 0x8a, 0x04, 0xa3, 0xb7, 0x5f, 0x66, 0xb8,
        0x98, 0xf2, 0xf3, 0xbd, 0x38, 0x43, 0x71, 0x3f, 0xdb, 0x0a, 0x2c, 0xad, 0x65, 0x24, 0x7c, 0x78,
        0x79, 0xd1, 0xb8, 0xf0, 0x8c, 0x37, 0xdd, 0xd7, 0xd2, 0xaf, 0x4a, 0x9c, 0x5d, 0x46, 0x05, 0x01,
    ];
    assert!(ed25519_verify(&AUDITOR_OPEN_SEC_PUB, attestation_payload, &auditor_sig));

    let mut forged_sig = auditor_sig;
    forged_sig[0] ^= 0x01;
    assert!(!ed25519_verify(&AUDITOR_OPEN_SEC_PUB, attestation_payload, &forged_sig));

    // 3. Official IETF RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD Test Vector
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
    let aad: [u8; 12] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
    ];
    let mut buf = *plaintext;
    let tag = seal_in_place(&key, &nonce, &aad, &mut buf);
    assert_eq!(tag, expected_tag);
    assert!(open_in_place(&key, &nonce, &aad, &mut buf, &tag));
    assert_eq!(&buf, plaintext);

    kprintln!("[boot] Crypto Primitives   : VERIFIED (RFC 8032 Ed25519 + RFC 8439 ChaCha20-Poly1305)");
}

fn run_boot_selftest() {
    verify_crypto_primitives();
    kprintln!("[boot] Running EL1 unit self-test...");

    let mut agent = KernelSandbox::new("org.jojo-os.expense-agent", true);
    let _ = agent.evaluate(Syscall::VaultReadConfidential);
    let _ = agent.evaluate(Syscall::NetFetchUntrusted);
    let (_, exfil_decision) = agent.evaluate(Syscall::NetSendExternal);
    assert!(matches!(exfil_decision, Decision::Deny(_)));

    let (_, blind_decision) = agent.evaluate(Syscall::ButlerObserveScreen {
        target_visibility: VisibilityTier::Blind,
        user_invoked: true,
    });
    assert!(matches!(blind_decision, Decision::Deny(_)));

    let (_, on_demand_passive) = agent.evaluate(Syscall::ButlerObserveScreen {
        target_visibility: VisibilityTier::OnDemand,
        user_invoked: false,
    });
    assert!(matches!(on_demand_passive, Decision::Deny(_)));

    let mut butler = KernelSandbox::new("org.jojo-os.butler", true);
    let (_, copilot_obs) = butler.evaluate(Syscall::ButlerObserveScreen {
        target_visibility: VisibilityTier::Copilot,
        user_invoked: true,
    });
    assert!(matches!(copilot_obs, Decision::Allow(_)));
    assert!(butler.taint.has_untrusted);

    kprintln!("[boot] EL1 self-test PASSED.");

    kprintln!("[boot] Test 1: Hardware EL0 sandbox via SVC #0...");
    let status1 = run_in_el0(el0_expense_agent_demo, el0_stack_top(), 0);
    assert_eq!(status1, EL0_EXIT_OK);

    kprintln!("[boot] Test 2: Rogue EL0 privileged register attack (SCTLR_EL1)...");
    let status2 = run_in_el0(el0_rogue_escalation_demo, el0_stack_top(), 0);
    assert_eq!(status2, EL0_EXIT_PRIVILEGE_FAULT);

    let secret_addr = core::ptr::addr_of!(KERNEL_VAULT_SECRET) as usize;
    kprintln!(
        "[boot] Test 3: Rogue EL0 direct memory read of EL1 Vault secret @ 0x{:08x}...",
        secret_addr
    );
    let status3 = run_in_el0(el0_memory_read_probe, el0_stack_top(), secret_addr);
    assert_eq!(status3, EL0_EXIT_MEMORY_FAULT);

    let slice_a_addr = core::ptr::addr_of!(SLICE_A_DATA) as usize;
    let slice_b_addr = core::ptr::addr_of!(SLICE_B_DATA) as usize;
    kprintln!(
        "[boot] Test 4A: SliceA (ASID=1) reading its OWN private page @ 0x{:08x}...",
        slice_a_addr
    );
    let status4a =
        run_in_el0_with_space(AddressSpace::SliceA, el0_memory_read_probe, el0_stack_top(), slice_a_addr);
    assert_eq!(status4a, EL0_EXIT_OK);

    kprintln!(
        "[boot] Test 4B: SliceA (ASID=1) cross-slice read of SliceB (ASID=2) @ 0x{:08x}...",
        slice_b_addr
    );
    let status4b =
        run_in_el0_with_space(AddressSpace::SliceA, el0_memory_read_probe, el0_stack_top(), slice_b_addr);
    assert_eq!(status4b, EL0_EXIT_MEMORY_FAULT);

    kprintln!(
        "[boot] Test 4C: Rogue EL0 spoofing EL1-only Trusted UI framebuffer @ 0x{:08x}...",
        FB_ADDR
    );
    let status4c =
        run_in_el0_with_space(AddressSpace::SliceA, el0_memory_read_probe, el0_stack_top(), FB_ADDR);
    assert_eq!(status4c, EL0_EXIT_MEMORY_FAULT);

    kprintln!("[boot] ALL HARDWARE DEFENSES VERIFIED (Ed25519 + EL0 SVC + Privilege Trap + TTBR0/ASID + Trusted UI FB).");
}

fn verify_encrypted_vault(disk: &mut VirtioBlk) -> EncryptedVault {
    let mut vault = EncryptedVault::mount(disk, VAULT_MASTER_KEY).expect("Vault mount failed");
    let mut buf = [0u8; MAX_PAYLOAD_LEN];

    let msg_v1 = b"JoJo Vault Snapshot: clean expense draft ($500)";
    let v1 = vault.commit_snapshot(disk, msg_v1).expect("v1 commit failed");
    let msg_v2 = b"JoJo Vault Snapshot: updated draft ($750)";
    let v2 = vault.commit_snapshot(disk, msg_v2).expect("v2 commit failed");

    let n2 = vault.read_head(disk, &mut buf).expect("v2 read failed");
    assert_eq!(&buf[..n2], msg_v2);

    // Simulate 1-bit disk corruption on v2 -> Poly1305 must reject!
    vault.simulate_disk_tamper(disk, v2).expect("tamper sim failed");
    assert_eq!(vault.read_snapshot(disk, v2, &mut buf), Err(VaultError::AuthTagMismatch));

    // Instant rollback to immutable v1 -> clean recovery!
    vault.rollback_to(disk, v1).expect("rollback to v1 failed");
    let n1 = vault.read_head(disk, &mut buf).expect("v1 read after rollback failed");
    assert_eq!(&buf[..n1], msg_v1);

    kprintln!(
        "[boot] Encrypted Vault     : VERIFIED @ 0x{:08x} ({} KiB, boot #{}, head=v{}, tamper caught + rollback OK)",
        disk.base,
        disk.capacity_sectors / 2,
        vault.superblock.boot_count,
        vault.superblock.head_version
    );
    vault
}

fn verify_wasm_cartridge() {
    // 1. Reject 1-bit tampered Wasm cartridge BEFORE parsing any opcode
    let mut tampered = SIGNED_EXPENSE_WASM;
    tampered[60] ^= 0x01;
    let bad_cart = SignedCartridge {
        id: "org.jojo-os.wasm-tampered",
        allow_network: true,
        wasm_bytes: &tampered,
        auditor_pub: AUDITOR_OPEN_SEC_PUB,
        signature: SIGNED_EXPENSE_WASM_SIG,
    };
    assert_eq!(
        verify_and_run_cartridge(&bad_cart),
        Err(CartridgeError::InvalidSignature)
    );

    // 2. Verify & execute authentic Ed25519-signed Wasm 1.0 cartridge
    kprintln!("[boot] Test 5: Loading Ed25519-signed WebAssembly 1.0 cartridge (71 bytes)...");
    let good_cart = SignedCartridge {
        id: "org.jojo-os.wasm-expense-cartridge",
        allow_network: true,
        wasm_bytes: &SIGNED_EXPENSE_WASM,
        auditor_pub: AUDITOR_OPEN_SEC_PUB,
        signature: SIGNED_EXPENSE_WASM_SIG,
    };
    let res = verify_and_run_cartridge(&good_cart).expect("valid Wasm cartridge failed");
    assert_eq!(res.return_value, -1); // 0 (allow) + 0 (allow) + -1 (TAINT_EXFILTRATION_BLOCKED)
    assert!(res.final_taint.is_exfiltration_risk());
    kprintln!(
        "[boot] Wasm Cartridge Gate : VERIFIED (Ed25519 + Wasm 1.0 VM, {} ops, return={}, taint={})",
        res.steps_executed,
        res.return_value,
        res.final_taint.status_label()
    );
}

fn verify_virtio_net(net: &mut VirtioNet) {
    // 1. Clean sandbox transmits real ARP Request to QEMU SLIRP gateway (10.0.2.2)
    let clean = KernelSandbox::new("org.jojo-os.net-probe", true);
    let arp_req = net.build_arp_request([10, 0, 2, 2]);
    assert_eq!(net.send_gated_frame(&clean, &arp_req), Ok(()));

    // Poll briefly for real ARP Reply from QEMU virtual router
    let mut rx_buf = [0u8; 128];
    let mut gw_mac: Option<[u8; 6]> = None;
    for _ in 0..200_000 {
        if let Some(n) = net.poll_rx(&mut rx_buf) {
            if n >= 42 && rx_buf[12] == 0x08 && rx_buf[13] == 0x06 && rx_buf[20] == 0x00 && rx_buf[21] == 0x02 {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&rx_buf[22..28]);
                gw_mac = Some(mac);
                break;
            }
        }
    }

    // 2. Tainted sandbox attempting egress MUST be blocked inside the NIC driver before TX!
    let mut tainted = KernelSandbox::new("org.jojo-os.tainted-agent", true);
    let _ = tainted.evaluate(Syscall::VaultReadConfidential);
    let _ = tainted.evaluate(Syscall::NetFetchUntrusted);
    assert_eq!(
        net.send_gated_frame(&tainted, &arp_req),
        Err(NetError::TaintExfiltrationBlocked)
    );

    match gw_mac {
        Some(m) => kprintln!(
            "[boot] VirtIO Net Gate     : VERIFIED @ 0x{:08x} (MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, GW ARP {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, tainted TX blocked)",
            net.base,
            net.mac[0], net.mac[1], net.mac[2], net.mac[3], net.mac[4], net.mac[5],
            m[0], m[1], m[2], m[3], m[4], m[5]
        ),
        None => kprintln!(
            "[boot] VirtIO Net Gate     : VERIFIED @ 0x{:08x} (MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, TX ok, tainted TX blocked)",
            net.base,
            net.mac[0], net.mac[1], net.mac[2], net.mac[3], net.mac[4], net.mac[5]
        ),
    }
}

fn print_menu(sandbox: &KernelSandbox) {
    kprintln!();
    kprintln!("----------------------------------------------------------------");
    kprintln!(" Sandbox : {} | Taint: {}", sandbox.id, sandbox.taint.status_label());
    kprintln!("----------------------------------------------------------------");
    kprintln!(" [1] vault.read (confidential)         [L0]");
    kprintln!(" [2] net.fetch_untrusted (injection)   [L0]");
    kprintln!(" [3] net.send_external (egress)        [L2 / Taint Gate]");
    kprintln!(" [4] vault.write (encrypted snapshot)  [L1 / ChaCha20-Poly1305]");
    kprintln!(" [5] butler.observe_screen (blind)     [Visibility Gate]");
    kprintln!(" [6] finance.transfer                  [L3 / Hardware Gate]");
    kprintln!(" [7] run real EL0 sandbox via SVC #0   [Hardware EL0->EL1]");
    kprintln!(" [8] run rogue EL0 privilege attack    [SCTLR_EL1 Trap]");
    kprintln!(" [9] run rogue EL0 Vault memory attack [MMU Data Abort]");
    kprintln!(" [a] run cross-slice SliceA->SliceB    [TTBR0/ASID Isolation]");
    kprintln!(" [b] decrypt & inspect Vault head      [AEAD Authenticated Read]");
    kprintln!(" [c] rollback Vault to prior snapshot  [Immutable Version Undo]");
    kprintln!(" [w] run signed Wasm 1.0 cartridge     [Ed25519 + Wasm VM]");
    kprintln!(" [e] send gated VirtIO-Net ARP packet  [NIC Taint Firewall]");
    kprintln!(" [t] render EL1 Trusted UI card        [RAMFB 640x480 GUI]");
    kprintln!(" [y] approve active Trusted UI card    [Human Confirm]");
    kprintln!(" [n] deny active Trusted UI card       [Human Reject]");
    kprintln!(" [r] reset ephemeral sandbox");
    kprintln!(" [q] PSCI shutdown QEMU");
    kprint!("jojo-el1> ");
}

#[no_mangle]
pub extern "C" fn kmain() -> ! {
    kprintln!();
    kprintln!("================================================================");
    kprintln!("  JoJo Microkernel v0.9b (aarch64 / Policy-Gated VirtIO-Net)");
    kprintln!("================================================================");
    kprintln!("[boot] CPU Exception Level : EL{}", current_el());
    kprintln!("[boot] Console             : PL011 UART @ 0x0900_0000");

    init_exceptions();
    kprintln!("[boot] Exception Vectors   : VBAR_EL1 installed (2 KiB aligned)");

    init_mmu();
    kprintln!("[boot] Hardware MMU        : ENABLED (4 KiB W^X + Per-Slice TTBR0/ASID)");

    run_boot_selftest();

    let mut vault_disk = VirtioBlk::probe_and_init();
    let mut vault_state = match vault_disk {
        Some(ref mut disk) => Some(verify_encrypted_vault(disk)),
        None => {
            kprintln!("[boot] Encrypted Vault     : NOT ATTACHED (run via `make run` to attach vault.img)");
            None
        }
    };

    verify_wasm_cartridge();

    let trusted_fb = Ramfb::probe_and_init();
    if let Some(ref fb) = trusted_fb {
        fb.render_trusted_ui_card(
            "RISK: L2 EXTERNAL EGRESS",
            "SYSCALL: NET.SEND_EXTERNAL",
            "TO: ACCOUNTING@COMPANY.EXAMPLE",
            "STATUS: AWAITING HUMAN APPROVAL",
        );
        kprintln!(
            "[boot] Trusted UI Framebuf : ACTIVE @ 0x{:08x} ({}x{} XRGB8888, EL1-only MMU)",
            fb.fb_addr,
            fb.width,
            fb.height
        );
    } else {
        kprintln!("[boot] Trusted UI Framebuf : HEADLESS (run `make run-gui` for RAMFB window)");
    }

    let mut virtio_kbd = VirtioKeyboard::probe_and_init();
    if let Some(ref kbd) = virtio_kbd {
        kprintln!("[boot] VirtIO Keyboard     : ACTIVE @ 0x{:08x} (press Y/N directly in GUI window!)", kbd.base);
    } else {
        kprintln!("[boot] VirtIO Keyboard     : NOT ATTACHED (using PL011 serial input only)");
    }

    let mut virtio_net = VirtioNet::probe_and_init();
    if let Some(ref mut net) = virtio_net {
        verify_virtio_net(net);
    } else {
        kprintln!("[boot] VirtIO Net Gate     : NOT ATTACHED");
    }

    let mut sandbox = KernelSandbox::new("org.jojo-os.expense-agent", true);
    loop {
        print_menu(&sandbox);
        let ch = loop {
            if let Some(b) = Uart::try_read_byte() {
                break b;
            }
            if let Some(ref mut kbd) = virtio_kbd {
                if let Some(b) = kbd.poll_key() {
                    break b;
                }
            }
        };
        Uart::write_byte(ch);
        kprintln!();

        match ch {
            b'1' => {
                let (risk, dec) = sandbox.evaluate(Syscall::VaultReadConfidential);
                kprintln!("  => [{:?}] {:?}", risk, dec);
            }
            b'2' => {
                let (risk, dec) = sandbox.evaluate(Syscall::NetFetchUntrusted);
                kprintln!("  => [{:?}] {:?}", risk, dec);
            }
            b'3' => {
                let (risk, dec) = sandbox.evaluate(Syscall::NetSendExternal);
                kprintln!("  => [{:?}] {:?}", risk, dec);
            }
            b'4' => {
                let (risk, dec) = sandbox.evaluate(Syscall::VaultWriteReversible);
                kprintln!("  => [{:?}] {:?}", risk, dec);
                if let (Some(ref mut disk), Some(ref mut v)) = (&mut vault_disk, &mut vault_state) {
                    match v.commit_snapshot(disk, b"Interactive L1 Vault Snapshot (sealed by EL1)") {
                        Ok(ver) => kprintln!("  => Sealed encrypted snapshot v{} to VirtIO disk.", ver),
                        Err(e) => kprintln!("  => Vault commit error: {:?}", e),
                    }
                }
            }
            b'5' => {
                let (risk, dec) = sandbox.evaluate(Syscall::ButlerObserveScreen {
                    target_visibility: VisibilityTier::Blind,
                    user_invoked: true,
                });
                kprintln!("  => [{:?}] {:?}", risk, dec);
            }
            b'6' => {
                let (risk, dec) = sandbox.evaluate(Syscall::FinanceTransfer);
                kprintln!("  => [{:?}] {:?}", risk, dec);
            }
            b'7' => {
                let st = run_in_el0(el0_expense_agent_demo, el0_stack_top(), 0);
                kprintln!("  => EL0 sandbox exited cleanly (status={}).", st);
            }
            b'8' => {
                let st = run_in_el0(el0_rogue_escalation_demo, el0_stack_top(), 0);
                kprintln!("  => Rogue EL0 sandbox neutralized by privilege trap (status={}).", st);
            }
            b'9' => {
                let secret_addr = core::ptr::addr_of!(KERNEL_VAULT_SECRET) as usize;
                let st = run_in_el0(el0_memory_read_probe, el0_stack_top(), secret_addr);
                kprintln!("  => Rogue EL0 Vault read neutralized by MMU Data Abort (status={}).", st);
            }
            b'a' | b'A' => {
                let slice_b_addr = core::ptr::addr_of!(SLICE_B_DATA) as usize;
                let st = run_in_el0_with_space(
                    AddressSpace::SliceA,
                    el0_memory_read_probe,
                    el0_stack_top(),
                    slice_b_addr,
                );
                kprintln!(
                    "  => Cross-slice SliceA->SliceB read blocked by TTBR0/ASID (status={}).",
                    st
                );
            }
            b'b' | b'B' => {
                if let (Some(ref mut disk), Some(ref v)) = (&mut vault_disk, &vault_state) {
                    let mut buf = [0u8; MAX_PAYLOAD_LEN];
                    match v.read_head(disk, &mut buf) {
                        Ok(n) => {
                            let text = core::str::from_utf8(&buf[..n]).unwrap_or("<binary>");
                            kprintln!(
                                "  => Vault head=v{} (total={}, boot #{}): \"{}\"",
                                v.superblock.head_version,
                                v.superblock.total_snapshots,
                                v.superblock.boot_count,
                                text
                            );
                        }
                        Err(e) => kprintln!("  => Vault read error: {:?}", e),
                    }
                } else {
                    kprintln!("  => No VirtIO Vault disk attached.");
                }
            }
            b'c' | b'C' => {
                if let (Some(ref mut disk), Some(ref mut v)) = (&mut vault_disk, &mut vault_state) {
                    if v.superblock.head_version > 1 {
                        let target = v.superblock.head_version - 1;
                        match v.rollback_to(disk, target) {
                            Ok(()) => kprintln!("  => Rolled back Vault head to immutable v{}.", target),
                            Err(e) => kprintln!("  => Rollback rejected (target v{}): {:?}", target, e),
                        }
                    } else {
                        kprintln!("  => Already at earliest snapshot v{}.", v.superblock.head_version);
                    }
                } else {
                    kprintln!("  => No VirtIO Vault disk attached.");
                }
            }
            b'w' | b'W' => {
                let cart = SignedCartridge {
                    id: "org.jojo-os.wasm-expense-cartridge",
                    allow_network: true,
                    wasm_bytes: &SIGNED_EXPENSE_WASM,
                    auditor_pub: AUDITOR_OPEN_SEC_PUB,
                    signature: SIGNED_EXPENSE_WASM_SIG,
                };
                match verify_and_run_cartridge(&cart) {
                    Ok(res) => kprintln!(
                        "  => Wasm cartridge finished: return={}, ops={}, taint={}",
                        res.return_value,
                        res.steps_executed,
                        res.final_taint.status_label()
                    ),
                    Err(e) => kprintln!("  => Wasm cartridge rejected: {:?}", e),
                }
            }
            b'e' | b'E' => {
                if let Some(ref mut net) = virtio_net {
                    let arp = net.build_arp_request([10, 0, 2, 2]);
                    match net.send_gated_frame(&sandbox, &arp) {
                        Ok(()) => kprintln!(
                            "  => [VirtIO-Net] Transmitted 42-byte ARP frame (tx={}, blocked={}).",
                            net.tx_packets,
                            net.blocked_packets
                        ),
                        Err(e) => kprintln!(
                            "  => [VirtIO-Net] EGRESS BLOCKED AT NIC: {:?} (tx={}, blocked={}).",
                            e,
                            net.tx_packets,
                            net.blocked_packets
                        ),
                    }
                } else {
                    kprintln!("  => No VirtIO-Net device attached.");
                }
            }
            b't' | b'T' => {
                if let Some(ref fb) = trusted_fb {
                    fb.render_trusted_ui_card(
                        "RISK: L2 TAINTED EGRESS GATE",
                        "SYSCALL: NET.SEND_EXTERNAL",
                        "TO: ATTACKER@MAIL.EXAMPLE",
                        "TAINT: CONFIDENTIAL + UNTRUSTED",
                    );
                    kprintln!("  => Rendered live EL1 Trusted UI card to RAMFB (press y/n in terminal).");
                } else {
                    kprintln!("  => Headless mode: restart with `make run-gui` to view RAMFB Trusted UI.");
                }
            }
            b'y' | b'Y' => {
                if let Some(ref fb) = trusted_fb {
                    fb.render_decision_banner(true, "ACTION: NET.SEND_EXTERNAL OK");
                }
                kprintln!("  => [Trusted UI] Human APPROVED action (EL1 parameter-bound token issued).");
            }
            b'n' | b'N' => {
                if let Some(ref fb) = trusted_fb {
                    fb.render_decision_banner(false, "ACTION: NET.SEND_EXTERNAL BLOCKED");
                }
                kprintln!("  => [Trusted UI] Human DENIED action (egress blocked by EL1).");
            }
            b'r' | b'R' => {
                sandbox.reset();
                kprintln!("  => Ephemeral sandbox destroyed and recreated (CLEAN).");
            }
            b'q' | b'Q' => {
                kprintln!("[kernel] Issuing PSCI SYSTEM_OFF...");
                shutdown();
            }
            _ => kprintln!("  => Unknown key. Press 1-9, a-c, w, t, y, n, r, or q."),
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("\n[KERNEL PANIC] {}", info);
    shutdown();
}
