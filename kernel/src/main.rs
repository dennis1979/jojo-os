#![no_std]
#![no_main]

mod arch;
mod crypto;
mod drivers;
mod jojo_core;

use core::arch::asm;
use core::panic::PanicInfo;

use arch::aarch64::boot::{current_el, shutdown};
use arch::aarch64::exceptions::{
    el0_syscall, init_exceptions, run_in_el0, run_in_el0_with_space, EL0_EXIT_MEMORY_FAULT,
    EL0_EXIT_OK, EL0_EXIT_PRIVILEGE_FAULT, RET_ALLOW, RET_DENY, SYS_BUTLER_OBSERVE_BLIND,
    SYS_EXIT, SYS_NET_FETCH_UNTRUSTED, SYS_NET_SEND_EXTERNAL, SYS_VAULT_READ_CONFIDENTIAL,
};
use arch::aarch64::mmu::{init_mmu, AddressSpace};
use arch::aarch64::uart::Uart;
use crypto::ed25519_verify;
use drivers::virtio_blk::VirtioBlk;
use jojo_core::{Decision, KernelSandbox, Syscall, VisibilityTier};

/// Simulated secret residing strictly inside EL1-only kernel Vault memory.
static KERNEL_VAULT_SECRET: u64 = 0xDEAD_BEEF_CAFE_BABE;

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

fn verify_auditor_chain() {
    // 1. Official IETF RFC 8032 Section 7.1 Test Vector 1 (empty message)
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

    // 2. Verify real attestation signed by `auditor.open-sec-alliance.org` from prototype/crypto.py
    let auditor_pub: [u8; 32] = [
        0xf7, 0xfc, 0xd0, 0x3a, 0x08, 0xae, 0x8c, 0x32, 0x0d, 0xb0, 0x23, 0x1e, 0x9a, 0xe2, 0x36, 0x40,
        0x3c, 0xe8, 0x83, 0x4a, 0x87, 0x91, 0xb8, 0x9e, 0x6d, 0x9a, 0x18, 0x4a, 0x6a, 0xe7, 0xaf, 0x28,
    ];
    let attestation_payload = b"org.jojo-os.el0-expense-agent|v0.1.0|BLIND_GATE+TAINT_GATE";
    let auditor_sig: [u8; 64] = [
        0xea, 0x65, 0x7e, 0x7a, 0x27, 0x19, 0xe6, 0x93, 0x40, 0xae, 0xe1, 0x30, 0xf3, 0xb3, 0x37, 0xbc,
        0xbf, 0xa7, 0x83, 0xad, 0xbe, 0x14, 0x77, 0x92, 0x3f, 0x8a, 0x04, 0xa3, 0xb7, 0x5f, 0x66, 0xb8,
        0x98, 0xf2, 0xf3, 0xbd, 0x38, 0x43, 0x71, 0x3f, 0xdb, 0x0a, 0x2c, 0xad, 0x65, 0x24, 0x7c, 0x78,
        0x79, 0xd1, 0xb8, 0xf0, 0x8c, 0x37, 0xdd, 0xd7, 0xd2, 0xaf, 0x4a, 0x9c, 0x5d, 0x46, 0x05, 0x01,
    ];
    assert!(ed25519_verify(&auditor_pub, attestation_payload, &auditor_sig));

    // 3. Reject forged attestation
    let mut forged_sig = auditor_sig;
    forged_sig[0] ^= 0x01;
    assert!(!ed25519_verify(&auditor_pub, attestation_payload, &forged_sig));

    kprintln!("[boot] Ed25519 Gate      : VERIFIED (RFC 8032 + auditor.open-sec-alliance.org)");
}

fn run_boot_selftest() {
    verify_auditor_chain();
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

    kprintln!("[boot] ALL HARDWARE DEFENSES VERIFIED (Ed25519 + EL0 SVC + Privilege Trap + Per-Slice TTBR0/ASID).");
}

fn verify_virtio_vault(disk: &mut VirtioBlk) {
    let mut existing = [0u8; 512];
    assert!(disk.read_sector(0, &mut existing).is_ok());
    let magic = b"JOJO-VAULT-V05";
    let prev_boots = if &existing[..magic.len()] == magic {
        u32::from_le_bytes([existing[16], existing[17], existing[18], existing[19]])
    } else {
        0
    };
    let next_boots = prev_boots.wrapping_add(1);

    let mut sector0 = [0u8; 512];
    sector0[..magic.len()].copy_from_slice(magic);
    sector0[16..20].copy_from_slice(&next_boots.to_le_bytes());
    assert!(disk.write_sector(0, &sector0).is_ok());

    let mut verify = [0u8; 512];
    assert!(disk.read_sector(0, &mut verify).is_ok());
    assert_eq!(&verify[..20], &sector0[..20]);
    kprintln!(
        "[boot] VirtIO Vault Disk   : VERIFIED @ 0x{:08x} ({} KiB, persistent boot #{})",
        disk.base,
        disk.capacity_sectors / 2,
        next_boots
    );
}

fn print_menu(sandbox: &KernelSandbox) {
    kprintln!();
    kprintln!("----------------------------------------------------------------");
    kprintln!(" Sandbox : {} | Taint: {}", sandbox.id, sandbox.taint.status_label());
    kprintln!("----------------------------------------------------------------");
    kprintln!(" [1] vault.read (confidential)         [L0]");
    kprintln!(" [2] net.fetch_untrusted (injection)   [L0]");
    kprintln!(" [3] net.send_external (egress)        [L2 / Taint Gate]");
    kprintln!(" [4] vault.write (draft)               [L1 / Auto-Snapshot]");
    kprintln!(" [5] butler.observe_screen (blind)     [Visibility Gate]");
    kprintln!(" [6] finance.transfer                  [L3 / Hardware Gate]");
    kprintln!(" [7] run real EL0 sandbox via SVC #0   [Hardware EL0->EL1]");
    kprintln!(" [8] run rogue EL0 privilege attack    [SCTLR_EL1 Trap]");
    kprintln!(" [9] run rogue EL0 Vault memory attack [MMU Data Abort]");
    kprintln!(" [a] run cross-slice SliceA->SliceB    [TTBR0/ASID Isolation]");
    kprintln!(" [b] read VirtIO Vault superblock      [Persistent Disk I/O]");
    kprintln!(" [r] reset ephemeral sandbox");
    kprintln!(" [q] PSCI shutdown QEMU");
    kprint!("jojo-el1> ");
}

#[no_mangle]
pub extern "C" fn kmain() -> ! {
    kprintln!();
    kprintln!("================================================================");
    kprintln!("  JoJo Microkernel v0.5 (aarch64 / TTBR0+ASID + VirtIO Vault Disk)");
    kprintln!("================================================================");
    kprintln!("[boot] CPU Exception Level : EL{}", current_el());
    kprintln!("[boot] Console             : PL011 UART @ 0x0900_0000");

    init_exceptions();
    kprintln!("[boot] Exception Vectors   : VBAR_EL1 installed (2 KiB aligned)");

    init_mmu();
    kprintln!("[boot] Hardware MMU        : ENABLED (4 KiB W^X + Per-Slice TTBR0/ASID)");

    run_boot_selftest();

    let mut vault_disk = VirtioBlk::probe_and_init();
    if let Some(ref mut disk) = vault_disk {
        verify_virtio_vault(disk);
    } else {
        kprintln!("[boot] VirtIO Vault Disk   : NOT ATTACHED (run via `make run` to attach vault.img)");
    }

    let mut sandbox = KernelSandbox::new("org.jojo-os.expense-agent", true);
    loop {
        print_menu(&sandbox);
        let ch = Uart::read_byte();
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
                if let Some(ref mut disk) = vault_disk {
                    let mut buf = [0u8; 512];
                    match disk.read_sector(0, &mut buf) {
                        Ok(()) => {
                            let boots = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
                            let magic = core::str::from_utf8(&buf[..14]).unwrap_or("<invalid>");
                            kprintln!(
                                "  => Vault Disk sector 0: magic='{}', persistent_boots={}, capacity={} KiB",
                                magic,
                                boots,
                                disk.capacity_sectors / 2
                            );
                        }
                        Err(code) => kprintln!("  => VirtIO disk read error: status={}", code),
                    }
                } else {
                    kprintln!("  => No VirtIO-Block disk attached.");
                }
            }
            b'r' | b'R' => {
                sandbox.reset();
                kprintln!("  => Ephemeral sandbox destroyed and recreated (CLEAN).");
            }
            b'q' | b'Q' => {
                kprintln!("[kernel] Issuing PSCI SYSTEM_OFF...");
                shutdown();
            }
            _ => kprintln!("  => Unknown key. Press 1-9, a, b, r, or q."),
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("\n[KERNEL PANIC] {}", info);
    shutdown();
}
