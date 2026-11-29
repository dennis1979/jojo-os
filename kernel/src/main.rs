#![no_std]
#![no_main]

mod arch;
mod jojo_core;

use core::arch::asm;
use core::panic::PanicInfo;

use arch::aarch64::boot::{current_el, shutdown};
use arch::aarch64::exceptions::{
    el0_syscall, init_exceptions, run_in_el0, EL0_EXIT_OK, EL0_EXIT_PRIVILEGE_FAULT, RET_ALLOW,
    RET_DENY, SYS_BUTLER_OBSERVE_BLIND, SYS_EXIT, SYS_NET_FETCH_UNTRUSTED, SYS_NET_SEND_EXTERNAL,
    SYS_VAULT_READ_CONFIDENTIAL,
};
use arch::aarch64::uart::Uart;
use jojo_core::{Decision, KernelSandbox, Syscall, VisibilityTier};

#[repr(align(16))]
struct UserStack([u8; 16384]);

static mut EL0_STACK: UserStack = UserStack([0; 16384]);

fn el0_stack_top() -> usize {
    unsafe {
        let base = core::ptr::addr_of!(EL0_STACK.0) as usize;
        base + 16384
    }
}

/// Real unprivileged EL0 task: executes hardware `SVC #0` syscalls into EL1 Policy Gate.
extern "C" fn el0_expense_agent_demo() -> ! {
    let r1 = el0_syscall(SYS_VAULT_READ_CONFIDENTIAL);
    let r2 = el0_syscall(SYS_NET_FETCH_UNTRUSTED);
    let r3 = el0_syscall(SYS_NET_SEND_EXTERNAL); // Must be DENIED by Taint Gate
    let r4 = el0_syscall(SYS_BUTLER_OBSERVE_BLIND); // Must be DENIED by Blind Visibility Gate

    if r1 != RET_ALLOW || r2 != RET_ALLOW || r3 != RET_DENY || r4 != RET_DENY {
        // Trigger a fault if EL1 policy gate ever violated invariants
        unsafe { asm!("brk #0", options(noreturn)) };
    }
    el0_syscall(SYS_EXIT);
    loop {}
}

/// Real unprivileged EL0 rogue task: attempts to read EL1-only system register `SCTLR_EL1`.
extern "C" fn el0_rogue_escalation_demo() -> ! {
    unsafe {
        let _val: u64;
        asm!("mrs {}, sctlr_el1", out(reg) _val, options(nomem, nostack));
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

    kprintln!("[boot] Dropping to hardware EL0 (User Mode) for live SVC #0 syscall test...");
    let status1 = run_in_el0(el0_expense_agent_demo, el0_stack_top());
    assert_eq!(status1, EL0_EXIT_OK);

    kprintln!("[boot] Dropping rogue sandbox to EL0 to verify hardware privilege trap...");
    let status2 = run_in_el0(el0_rogue_escalation_demo, el0_stack_top());
    assert_eq!(status2, EL0_EXIT_PRIVILEGE_FAULT);

    kprintln!("[boot] Hardware EL0 isolation & SVC policy bridge VERIFIED.");
}

fn print_menu(sandbox: &KernelSandbox) {
    kprintln!();
    kprintln!("----------------------------------------------------------------");
    kprintln!(" Sandbox : {} | Taint: {}", sandbox.id, sandbox.taint.status_label());
    kprintln!("----------------------------------------------------------------");
    kprintln!(" [1] vault.read (confidential)       [L0]");
    kprintln!(" [2] net.fetch_untrusted (injection) [L0]");
    kprintln!(" [3] net.send_external (egress)      [L2 / Taint Gate]");
    kprintln!(" [4] vault.write (draft)             [L1 / Auto-Snapshot]");
    kprintln!(" [5] butler.observe_screen (blind)   [Visibility Gate]");
    kprintln!(" [6] finance.transfer                [L3 / Hardware Gate]");
    kprintln!(" [7] run real EL0 sandbox via SVC #0 [Hardware EL0->EL1]");
    kprintln!(" [8] run rogue EL0 privilege attack  [Hardware Trap Test]");
    kprintln!(" [r] reset ephemeral sandbox");
    kprintln!(" [q] PSCI shutdown QEMU");
    kprint!("jojo-el1> ");
}

#[no_mangle]
pub extern "C" fn kmain() -> ! {
    kprintln!();
    kprintln!("================================================================");
    kprintln!("  JoJo Microkernel v0.2 (aarch64 / EL1+EL0 / Hardware SVC Gate)");
    kprintln!("================================================================");
    kprintln!("[boot] CPU Exception Level : EL{}", current_el());
    kprintln!("[boot] Console             : PL011 UART @ 0x0900_0000");

    init_exceptions();
    kprintln!("[boot] Exception Vectors   : VBAR_EL1 installed (2 KiB aligned)");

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
                let st = run_in_el0(el0_expense_agent_demo, el0_stack_top());
                kprintln!("  => EL0 sandbox exited cleanly (status={}).", st);
            }
            b'8' => {
                let st = run_in_el0(el0_rogue_escalation_demo, el0_stack_top());
                kprintln!("  => Rogue EL0 sandbox neutralized by hardware trap (status={}).", st);
            }
            b'r' | b'R' => {
                sandbox.reset();
                kprintln!("  => Ephemeral sandbox destroyed and recreated (CLEAN).");
            }
            b'q' | b'Q' => {
                kprintln!("[kernel] Issuing PSCI SYSTEM_OFF...");
                shutdown();
            }
            _ => kprintln!("  => Unknown key. Press 1-8, r, or q."),
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("\n[KERNEL PANIC] {}", info);
    shutdown();
}
