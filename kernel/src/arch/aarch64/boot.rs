//! ARM64 (aarch64) bare-metal boot entry, EL inspection, and PSCI shutdown.

use core::arch::{asm, global_asm};

global_asm!(
    r#"
.section .text.boot, "ax"
.global _start
_start:
    // Park secondary cores if SMP is enabled
    mrs x0, mpidr_el1
    and x0, x0, #0xff
    cbnz x0, .Lpark

    // Enable FP/SIMD (NEON) in EL1 & EL0 (CPACR_EL1.FPEN = 0b11)
    mrs x0, cpacr_el1
    orr x0, x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    // Initialize 64 KiB kernel stack
    adrp x0, __stack_top
    add  x0, x0, :lo12:__stack_top
    mov  sp, x0

    // Zero .bss section
    adrp x0, __bss_start
    add  x0, x0, :lo12:__bss_start
    adrp x1, __bss_end
    add  x1, x1, :lo12:__bss_end
.Lbss_loop:
    cmp  x0, x1
    b.hs .Lbss_done
    str  xzr, [x0], #8
    b    .Lbss_loop
.Lbss_done:

    // Jump to Rust kernel main
    bl   kmain

.Lpark:
    wfe
    b    .Lpark
"#
);

/// Read the current ARM64 Exception Level (0..3).
pub fn current_el() -> u64 {
    let el: u64;
    unsafe {
        asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack));
    }
    (el >> 2) & 0x3
}

/// Request clean VM power-off via PSCI SYSTEM_OFF (QEMU virt EL1 HVC conduit).
pub fn shutdown() -> ! {
    unsafe {
        asm!(
            "movz x0, #0x0008",
            "movk x0, #0x8400, lsl #16",
            "hvc  #0",
            options(nomem, nostack)
        );
    }
    loop {
        unsafe {
            asm!("wfe", options(nomem, nostack));
        }
    }
}
