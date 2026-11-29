//! ARM64 Stage-1 MMU with 4 KiB granularity, W^X enforcement, and EL1/EL0 isolation.
//!
//! Memory layout on QEMU `aarch64 -M virt` (identity mapped via TTBR0_EL1):
//! - 0x0000_0000 .. 0x3FFF_FFFF : Device MMIO (PL011 UART) — EL1 RW only, NX
//! - 0x4000_0000 .. 0x401F_FFFF : 4 KiB fine-grained pages:
//!     * Kernel .text      : EL1 RO + Exec (W^X immutable core; EL0 forbidden)
//!     * User   .text.user : EL0/EL1 RO + EL0 Exec + PXN (W^X; EL1 cannot exec user code)
//!     * Kernel .rodata    : EL1 RO + NX (EL0 forbidden)
//!     * Kernel .data/.bss : EL1 RW + NX (EL0 forbidden -> protects Vault secrets)
//!     * User   stack      : EL0/EL1 RW + NX (no stack shellcode)
//! - 0x4020_0000 .. 0x47FF_FFFF : Remaining 126 MiB RAM — EL1 RW only, NX

use core::arch::asm;
use core::cell::UnsafeCell;

const PAGE_SIZE: usize = 4096;
const RAM_BASE: usize = 0x4000_0000;

// Descriptor types
const DESC_BLOCK: u64 = 0b01;
const DESC_TABLE_OR_PAGE: u64 = 0b11;

// MAIR indices
const ATTR_DEVICE: u64 = 0 << 2; // MAIR[0] = 0x00 (Device-nGnRnE)
const ATTR_NORMAL: u64 = 1 << 2; // MAIR[1] = 0xFF (Normal WBWA)

// Access Permissions AP[2:1]
const AP_EL1_RW: u64 = 0b00 << 6;
const AP_EL0_RW: u64 = 0b01 << 6;
const AP_EL1_RO: u64 = 0b10 << 6;
const AP_EL0_RO: u64 = 0b11 << 6;

// Shareability & Access Flag
const SH_INNER: u64 = 0b11 << 8;
const AF: u64 = 1 << 10;

// Execute Never bits
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

#[repr(C, align(4096))]
struct PageTable([u64; 512]);

struct SyncPageTable(UnsafeCell<PageTable>);
unsafe impl Sync for SyncPageTable {}

impl SyncPageTable {
    const fn new() -> Self {
        Self(UnsafeCell::new(PageTable([0; 512])))
    }

    fn as_mut_ptr(&self) -> *mut u64 {
        unsafe { (*self.0.get()).0.as_mut_ptr() }
    }

    fn addr(&self) -> u64 {
        self.0.get() as u64
    }
}

static L1_TABLE: SyncPageTable = SyncPageTable::new();
static L2_RAM_TABLE: SyncPageTable = SyncPageTable::new();
static L3_KERNEL_TABLE: SyncPageTable = SyncPageTable::new();

extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __user_text_start: u8;
    static __user_text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __user_stack_start: u8;
    static __user_stack_end: u8;
}

#[inline]
fn sym_addr(sym: &u8) -> usize {
    sym as *const u8 as usize
}

/// Build Stage-1 page tables and enable the ARM64 MMU + caches with strict W^X.
pub fn init_mmu() {
    let text_start = unsafe { sym_addr(&__text_start) };
    let text_end = unsafe { sym_addr(&__text_end) };
    let user_text_start = unsafe { sym_addr(&__user_text_start) };
    let user_text_end = unsafe { sym_addr(&__user_text_end) };
    let rodata_start = unsafe { sym_addr(&__rodata_start) };
    let rodata_end = unsafe { sym_addr(&__rodata_end) };
    let user_stack_start = unsafe { sym_addr(&__user_stack_start) };
    let user_stack_end = unsafe { sym_addr(&__user_stack_end) };

    unsafe {
        let l1 = L1_TABLE.as_mut_ptr();
        let l2 = L2_RAM_TABLE.as_mut_ptr();
        let l3 = L3_KERNEL_TABLE.as_mut_ptr();

        // L1[0]: 0x0000_0000..0x3FFF_FFFF (1 GiB Device MMIO: EL1 RW only, NX)
        *l1.add(0) = 0x0000_0000 | DESC_BLOCK | ATTR_DEVICE | AP_EL1_RW | AF | PXN | UXN;

        // L1[1]: 0x4000_0000..0x7FFF_FFFF -> L2_RAM_TABLE
        *l1.add(1) = L2_RAM_TABLE.addr() | DESC_TABLE_OR_PAGE;

        // L2[0]: 0x4000_0000..0x401F_FFFF (first 2 MiB) -> L3_KERNEL_TABLE (4 KiB pages)
        *l2.add(0) = L3_KERNEL_TABLE.addr() | DESC_TABLE_OR_PAGE;

        // L2[1..64]: Remaining 126 MiB RAM (2 MiB blocks, EL1 RW only, NX)
        for i in 1..64usize {
            let pa = (RAM_BASE + i * 0x0020_0000) as u64;
            *l2.add(i) = pa | DESC_BLOCK | ATTR_NORMAL | AP_EL1_RW | SH_INNER | AF | PXN | UXN;
        }

        // L3[0..512]: Fine-grained 4 KiB pages covering 0x4000_0000..0x401F_FFFF
        for i in 0..512usize {
            let pa = RAM_BASE + i * PAGE_SIZE;
            let flags = if pa >= text_start && pa < text_end {
                // Kernel code: EL1 Read-Only + Executable (immutable W^X, EL0 forbidden)
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL1_RO | SH_INNER | AF | UXN
            } else if pa >= user_text_start && pa < user_text_end {
                // EL0 sandbox code: RO + EL0 Executable + PXN (W^X, EL1 cannot exec user code)
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL0_RO | SH_INNER | AF | PXN
            } else if pa >= rodata_start && pa < rodata_end {
                // Kernel read-only data: EL1 RO + NX (EL0 forbidden)
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL1_RO | SH_INNER | AF | PXN | UXN
            } else if pa >= user_stack_start && pa < user_stack_end {
                // EL0 stack: EL0/EL1 RW + NX (no stack execution)
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL0_RW | SH_INNER | AF | PXN | UXN
            } else {
                // Kernel .data, .bss, Vault secrets, kernel stack: EL1 RW only + NX
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL1_RW | SH_INNER | AF | PXN | UXN
            };
            *l3.add(i) = (pa as u64) | flags;
        }

        // Configure MAIR_EL1: Attr0 = Device-nGnRnE (0x00), Attr1 = Normal WBWA (0xFF)
        let mair: u64 = 0x0000_0000_0000_FF00;
        // Configure TCR_EL1: T0SZ=25 (39-bit VA), 4KiB granule, Inner Shareable, WBWA, EPD1=1, IPS=40-bit
        let tcr: u64 = 25
            | (0b01 << 8)
            | (0b01 << 10)
            | (0b11 << 12)
            | (0b00 << 14)
            | (1 << 23)
            | (0b010 << 32);

        let ttbr0 = L1_TABLE.addr();

        asm!(
            "msr mair_el1, {mair}",
            "msr tcr_el1, {tcr}",
            "msr ttbr0_el1, {ttbr0}",
            "dsb ish",
            "isb",
            "mrs {sctlr}, sctlr_el1",
            "orr {sctlr}, {sctlr}, #(1 << 0)",   // M: MMU enable
            "orr {sctlr}, {sctlr}, #(1 << 2)",   // C: Data cache enable
            "orr {sctlr}, {sctlr}, #(1 << 12)",  // I: Instruction cache enable
            "msr sctlr_el1, {sctlr}",
            "dsb ish",
            "isb",
            mair = in(reg) mair,
            tcr = in(reg) tcr,
            ttbr0 = in(reg) ttbr0,
            sctlr = out(reg) _,
            options(nostack)
        );
    }
}
