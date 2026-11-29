#![no_std]
#![no_main]

mod arch;
mod jojo_core;

use core::panic::PanicInfo;

use arch::aarch64::boot::{current_el, shutdown};
use arch::aarch64::uart::Uart;
use jojo_core::{Decision, KernelSandbox, Syscall, VisibilityTier};

fn run_boot_selftest() {
    kprintln!("[boot] Running deterministic kernel policy gate self-test...");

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

    kprintln!("[boot] Self-test PASSED: taint gate & 3-tier visibility verified.");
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
    kprintln!(" [r] reset ephemeral sandbox");
    kprintln!(" [q] PSCI shutdown QEMU");
    kprint!("jojo-el1> ");
}

#[no_mangle]
pub extern "C" fn kmain() -> ! {
    kprintln!();
    kprintln!("================================================================");
    kprintln!("  JoJo Microkernel v0.1 (aarch64 / Rust no_std / Sealed Core)");
    kprintln!("================================================================");
    kprintln!("[boot] CPU Exception Level : EL{}", current_el());
    kprintln!("[boot] Console             : PL011 UART @ 0x0900_0000");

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
            b'r' | b'R' => {
                sandbox.reset();
                kprintln!("  => Ephemeral sandbox destroyed and recreated (CLEAN).");
            }
            b'q' | b'Q' => {
                kprintln!("[kernel] Issuing PSCI SYSTEM_OFF...");
                shutdown();
            }
            _ => kprintln!("  => Unknown key. Press 1-6, r, or q."),
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("\n[KERNEL PANIC] {}", info);
    shutdown();
}
