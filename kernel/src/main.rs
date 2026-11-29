#![no_std]
#![no_main]

mod arch;
mod jojo_core;

use core::arch::asm;
use core::panic::PanicInfo;

use arch::aarch64::boot::{current_el, shutdown};
use arch::aarch64::exceptions::{
    el0_syscall, init_exceptions, run_in_el0, EL0_EXIT_MEMORY_FAULT, EL0_EXIT_OK,
    EL0_EXIT_PRIVILEGE_FAULT, RET_ALLOW, RET_DENY, SYS_BUTLER_OBSERVE_BLIND, SYS_EXIT,
    SYS_NET_FETCH_UNTRUSTED, SYS_NET_SEND_EXTERNAL, SYS_VAULT_READ_CONFIDENTIAL,
};
use arch::aarch64::mmu::init_mmu;
use arch::aarch64::uart::Uart;
use jojo_core::{Decision, KernelSandbox, Syscall, VisibilityTier};

/// Simulated secret residing strictly inside EL1-only kernel Vault memory.
static KERNEL_VAULT_SECRET: u64 = 0xDEAD_BEEF_CAFE_BABE;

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

/// Real unprivileged EL0 rogue task: tries to directly read EL1-only Vault RAM across MMU boundary!
#[link_section = ".user_text"]
extern "C" fn el0_rogue_memory_read_demo(secret_addr: usize) -> ! {
    unsafe {
        let _stolen = core::ptr::read_volatile(secret_addr as *const u64);
    }
    el0_syscall(SYS_EXIT);
    loop {}
}

fn run_boot_selftest() {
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
    let status3 = run_in_el0(el0_rogue_memory_read_demo, el0_stack_top(), secret_addr);
    assert_eq!(status3, EL0_EXIT_MEMORY_FAULT);

    kprintln!("[boot] ALL HARDWARE DEFENSES VERIFIED (EL0 SVC + Privilege Trap + MMU W^X Isolation).");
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
    kprintln!(" [r] reset ephemeral sandbox");
    kprintln!(" [q] PSCI shutdown QEMU");
    kprint!("jojo-el1> ");
}

#[no_mangle]
pub extern "C" fn kmain() -> ! {
    kprintln!();
    kprintln!("================================================================");
    kprintln!("  JoJo Microkernel v0.3 (aarch64 / MMU W^X + EL1/EL0 Isolation)");
    kprintln!("================================================================");
    kprintln!("[boot] CPU Exception Level : EL{}", current_el());
    kprintln!("[boot] Console             : PL011 UART @ 0x0900_0000");

    init_exceptions();
    kprintln!("[boot] Exception Vectors   : VBAR_EL1 installed (2 KiB aligned)");

    init_mmu();
    kprintln!("[boot] Hardware MMU        : ENABLED (4 KiB W^X + EL1/EL0 Vault isolation)");

    run_boot_selftest();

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
                let st = run_in_el0(el0_rogue_memory_read_demo, el0_stack_top(), secret_addr);
                kprintln!("  => Rogue EL0 Vault read neutralized by MMU Data Abort (status={}).", st);
            }
            b'r' | b'R' => {
                sandbox.reset();
                kprintln!("  => Ephemeral sandbox destroyed and recreated (CLEAN).");
            }
            b'q' | b'Q' => {
                kprintln!("[kernel] Issuing PSCI SYSTEM_OFF...");
                shutdown();
            }
            _ => kprintln!("  => Unknown key. Press 1-9, r, or q."),
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("\n[KERNEL PANIC] {}", info);
    shutdown();
}
