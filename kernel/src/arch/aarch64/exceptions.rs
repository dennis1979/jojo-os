//! ARM64 Exception Vector Table (VBAR_EL1), EL1 -> EL0 privilege drop,
//! and hardware `SVC #0` syscall trap into JoJo's EL1 Policy Gate.

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;

use crate::jojo_core::{Decision, KernelSandbox, Syscall, VisibilityTier};
use crate::kprintln;

// Syscall numbers passed in x8 by EL0 sandboxes
pub const SYS_VAULT_READ_CONFIDENTIAL: u64 = 1;
pub const SYS_NET_FETCH_UNTRUSTED: u64 = 2;
pub const SYS_NET_SEND_EXTERNAL: u64 = 3;
pub const SYS_VAULT_WRITE_REVERSIBLE: u64 = 4;
pub const SYS_BUTLER_OBSERVE_BLIND: u64 = 5;
pub const SYS_FINANCE_TRANSFER: u64 = 6;
pub const SYS_EXIT: u64 = 99;

// Return codes placed in x0 for EL0
pub const RET_ALLOW: i64 = 0;
pub const RET_ALLOW_SNAPSHOT: i64 = 1;
pub const RET_REQUIRE_TRUSTED_UI: i64 = 2;
pub const RET_REQUIRE_HARDWARE_L3: i64 = 3;
pub const RET_DENY: i64 = -1;

// Exit codes returned to EL1 caller of `run_in_el0`
pub const EL0_EXIT_OK: i64 = 0;
pub const EL0_EXIT_PRIVILEGE_FAULT: i64 = -100;
pub const EL0_EXIT_MEMORY_FAULT: i64 = -101;

#[repr(C)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub _pad: u64,
}

struct SyncSandbox(UnsafeCell<KernelSandbox>);
unsafe impl Sync for SyncSandbox {}

static ACTIVE_EL0_SANDBOX: SyncSandbox = SyncSandbox(UnsafeCell::new(KernelSandbox::new(
    "org.jojo-os.el0-expense-agent",
    true,
)));

#[no_mangle]
static mut EL1_RETURN_CTX: [u64; 14] = [0; 14];

global_asm!(
    r#"
.section .text.vectors, "ax"
.balign 2048
.global __exception_vectors
__exception_vectors:
    // 0-3: Current EL with SP0
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception

    // 4-7: Current EL with SPx
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception

    // 8-11: Lower EL using AArch64 (EL0 -> EL1)
    .balign 128
    b __el0_sync_entry
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception

    // 12-15: Lower EL using AArch32
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception
    .balign 128
    b __unhandled_exception

__el0_sync_entry:
    sub  sp, sp, #272
    stp  x0,  x1,  [sp, #0]
    stp  x2,  x3,  [sp, #16]
    stp  x4,  x5,  [sp, #32]
    stp  x6,  x7,  [sp, #48]
    stp  x8,  x9,  [sp, #64]
    stp  x10, x11, [sp, #80]
    stp  x12, x13, [sp, #96]
    stp  x14, x15, [sp, #112]
    stp  x16, x17, [sp, #128]
    stp  x18, x19, [sp, #144]
    stp  x20, x21, [sp, #160]
    stp  x22, x23, [sp, #176]
    stp  x24, x25, [sp, #192]
    stp  x26, x27, [sp, #208]
    stp  x28, x29, [sp, #224]
    mrs  x0,  elr_el1
    stp  x30, x0,  [sp, #240]
    mrs  x1,  spsr_el1
    str  x1,  [sp, #256]

    mov  x0, sp
    bl   el0_sync_handler

    ldr  x1,  [sp, #256]
    msr  spsr_el1, x1
    ldp  x30, x0,  [sp, #240]
    msr  elr_el1, x0
    ldp  x28, x29, [sp, #224]
    ldp  x26, x27, [sp, #208]
    ldp  x24, x25, [sp, #192]
    ldp  x22, x23, [sp, #176]
    ldp  x20, x21, [sp, #160]
    ldp  x18, x19, [sp, #144]
    ldp  x16, x17, [sp, #128]
    ldp  x14, x15, [sp, #112]
    ldp  x12, x13, [sp, #96]
    ldp  x10, x11, [sp, #80]
    ldp  x8,  x9,  [sp, #64]
    ldp  x6,  x7,  [sp, #48]
    ldp  x4,  x5,  [sp, #32]
    ldp  x2,  x3,  [sp, #16]
    ldp  x0,  x1,  [sp, #0]
    add  sp,  sp,  #272
    eret

__unhandled_exception:
    bl   unhandled_exception_handler
    b    .

// i64 run_in_el0_asm(usize entry, usize user_sp, usize arg0)
.global run_in_el0_asm
run_in_el0_asm:
    adrp x9, EL1_RETURN_CTX
    add  x9, x9, :lo12:EL1_RETURN_CTX
    stp  x19, x20, [x9, #0]
    stp  x21, x22, [x9, #16]
    stp  x23, x24, [x9, #32]
    stp  x25, x26, [x9, #48]
    stp  x27, x28, [x9, #64]
    stp  x29, x30, [x9, #80]
    mov  x10, sp
    str  x10, [x9, #96]

    // Configure EL0t (SPSR_EL1 = 0x3c0: EL0t with DAIF masked)
    msr  sp_el0, x1
    msr  elr_el1, x0
    mov  x10, #0x3c0
    msr  spsr_el1, x10
    mov  x0, x2
    isb
    eret

// ! return_from_el0_asm(i64 exit_code)
.global return_from_el0_asm
return_from_el0_asm:
    adrp x9, EL1_RETURN_CTX
    add  x9, x9, :lo12:EL1_RETURN_CTX
    ldp  x19, x20, [x9, #0]
    ldp  x21, x22, [x9, #16]
    ldp  x23, x24, [x9, #32]
    ldp  x25, x26, [x9, #48]
    ldp  x27, x28, [x9, #64]
    ldp  x29, x30, [x9, #80]
    ldr  x10, [x9, #96]
    mov  sp,  x10
    ret
"#
);

extern "C" {
    static __exception_vectors: u8;
    fn run_in_el0_asm(entry: usize, user_sp: usize, arg0: usize) -> i64;
    fn return_from_el0_asm(exit_code: i64) -> !;
}

/// Install the ARM64 Exception Vector Table into VBAR_EL1.
pub fn init_exceptions() {
    unsafe {
        let vbar = &__exception_vectors as *const u8 as u64;
        asm!("msr vbar_el1, {}", "isb", in(reg) vbar, options(nomem, nostack));
    }
}

/// Drop hardware privilege from EL1 -> EL0 inside a dedicated `TTBR0_EL1` + ASID address space,
/// run `entry(arg0)` with `user_sp`, and always restore `AddressSpace::Kernel` upon return.
pub fn run_in_el0_with_space(
    space: crate::arch::aarch64::mmu::AddressSpace,
    entry: extern "C" fn(usize) -> !,
    user_sp: usize,
    arg0: usize,
) -> i64 {
    crate::arch::aarch64::mmu::switch_address_space(space);
    let status = unsafe {
        (*ACTIVE_EL0_SANDBOX.0.get()).reset();
        run_in_el0_asm(entry as usize, user_sp, arg0)
    };
    crate::arch::aarch64::mmu::switch_address_space(crate::arch::aarch64::mmu::AddressSpace::Kernel);
    status
}

/// Convenience wrapper running in `AddressSpace::SliceA`.
pub fn run_in_el0(entry: extern "C" fn(usize) -> !, user_sp: usize, arg0: usize) -> i64 {
    run_in_el0_with_space(crate::arch::aarch64::mmu::AddressSpace::SliceA, entry, user_sp, arg0)
}

/// Helper for EL0 code to invoke a hardware `SVC #0` syscall into EL1.
#[inline(always)]
pub fn el0_syscall(num: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") num,
            lateout("x0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
extern "C" fn el0_sync_handler(tf: &mut TrapFrame) {
    let esr: u64;
    let far: u64;
    unsafe {
        asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack));
        asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack));
    }

    let ec = (esr >> 26) & 0x3f;

    // EC == 0x15 -> SVC instruction from AArch64 EL0
    if ec == 0x15 {
        let sys_num = tf.x[8];
        if sys_num == SYS_EXIT {
            kprintln!("  [EL1<-EL0 SVC] SYS_EXIT received; terminating ephemeral EL0 sandbox.");
            unsafe {
                return_from_el0_asm(EL0_EXIT_OK);
            }
        }

        let mapped = match sys_num {
            SYS_VAULT_READ_CONFIDENTIAL => Some(Syscall::VaultReadConfidential),
            SYS_NET_FETCH_UNTRUSTED => Some(Syscall::NetFetchUntrusted),
            SYS_NET_SEND_EXTERNAL => Some(Syscall::NetSendExternal),
            SYS_VAULT_WRITE_REVERSIBLE => Some(Syscall::VaultWriteReversible),
            SYS_BUTLER_OBSERVE_BLIND => Some(Syscall::ButlerObserveScreen {
                target_visibility: VisibilityTier::Blind,
                user_invoked: true,
            }),
            SYS_FINANCE_TRANSFER => Some(Syscall::FinanceTransfer),
            _ => None,
        };

        let ret_code = match mapped {
            Some(sc) => {
                let (risk, dec) = unsafe { (*ACTIVE_EL0_SANDBOX.0.get()).evaluate(sc) };
                kprintln!("  [EL1<-EL0 SVC #{}] [{:?}] {:?}", sys_num, risk, dec);
                match dec {
                    Decision::Allow(_) => RET_ALLOW,
                    Decision::AllowWithSnapshot(_) => RET_ALLOW_SNAPSHOT,
                    Decision::RequireTrustedUi(_) => RET_REQUIRE_TRUSTED_UI,
                    Decision::RequireHardwareL3(_) => RET_REQUIRE_HARDWARE_L3,
                    Decision::Deny(_) => RET_DENY,
                }
            }
            None => {
                kprintln!("  [EL1<-EL0 SVC #{}] DENY: unknown syscall number", sys_num);
                RET_DENY
            }
        };

        tf.x[0] = ret_code as u64;
        return;
    }

    // EC == 0x24 -> Data Abort from Lower EL (EL0 violated MMU page permissions!)
    if ec == 0x24 {
        kprintln!(
            "  [EL1 MMU FAULT] EL0 memory isolation violation! EC=0x24 FAR_EL1=0x{:016x} ELR_EL1=0x{:016x}",
            far,
            tf.elr_el1
        );
        kprintln!("  [EL1 MMU FAULT] EL0 blocked from reading EL1-only Vault memory; rogue sandbox killed.");
        unsafe {
            return_from_el0_asm(EL0_EXIT_MEMORY_FAULT);
        }
    }

    // Any other synchronous exception from EL0 (e.g., illegal privileged register access)
    kprintln!(
        "  [EL1 TRAP] Hardware privilege violation in EL0! EC=0x{:02x} ESR_EL1=0x{:016x} ELR_EL1=0x{:016x}",
        ec,
        esr,
        tf.elr_el1
    );
    kprintln!("  [EL1 TRAP] Rogue EL0 sandbox killed; kernel integrity intact.");
    unsafe {
        return_from_el0_asm(EL0_EXIT_PRIVILEGE_FAULT);
    }
}

#[no_mangle]
extern "C" fn unhandled_exception_handler() -> ! {
    let esr: u64;
    let elr: u64;
    let far: u64;
    unsafe {
        asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack));
        asm!("mrs {}, elr_el1", out(reg) elr, options(nomem, nostack));
        asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack));
    }
    kprintln!(
        "\n[KERNEL EXCEPTION] Unhandled exception: ESR_EL1=0x{:016x} ELR_EL1=0x{:016x} FAR_EL1=0x{:016x}",
        esr,
        elr,
        far
    );
    crate::arch::aarch64::boot::shutdown();
}
