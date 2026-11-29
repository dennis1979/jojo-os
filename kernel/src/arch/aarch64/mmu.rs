//! ARM64 Stage-1 MMU with 4 KiB granularity, W^X enforcement,
//! EL1/EL0 Vault isolation, and Per-Sandbox `TTBR0_EL1` + ASID address spaces.
//!
//! Address spaces:
//! - ASID 0 (`Kernel`) : Base EL1 kernel mapping (no slice private RAM exposed to EL0)
//! - ASID 1 (`SliceA`) : Exposes `.slice_a_data` to EL0; `.slice_b_data` is EL1-only (faults on EL0!)
//! - ASID 2 (`SliceB`) : Exposes `.slice_b_data` to EL0; `.slice_a_data` is EL1-only (faults on EL0!)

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

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AddressSpace {
    Kernel, // ASID 0
    SliceA, // ASID 1 (org.jojo-os.expense-agent)
    SliceB, // ASID 2 (org.jojo-os.music-player)
}

impl AddressSpace {
    pub const fn asid(self) -> u64 {
        match self {
            AddressSpace::Kernel => 0,
            AddressSpace::SliceA => 1,
            AddressSpace::SliceB => 2,
        }
    }
}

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

// Kernel base tables (ASID 0)
static L1_KERNEL: SyncPageTable = SyncPageTable::new();
static L2_KERNEL: SyncPageTable = SyncPageTable::new();
static L3_KERNEL: SyncPageTable = SyncPageTable::new();

// Slice A private tables (ASID 1)
static L1_SLICE_A: SyncPageTable = SyncPageTable::new();
static L2_SLICE_A: SyncPageTable = SyncPageTable::new();
static L3_SLICE_A: SyncPageTable = SyncPageTable::new();

// Slice B private tables (ASID 2)
static L1_SLICE_B: SyncPageTable = SyncPageTable::new();
static L2_SLICE_B: SyncPageTable = SyncPageTable::new();
static L3_SLICE_B: SyncPageTable = SyncPageTable::new();

extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __user_text_start: u8;
    static __user_text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __user_stack_start: u8;
    static __user_stack_end: u8;
    static __slice_a_start: u8;
    static __slice_a_end: u8;
    static __slice_b_start: u8;
    static __slice_b_end: u8;
}

#[inline]
fn sym_addr(sym: &u8) -> usize {
    sym as *const u8 as usize
}

unsafe fn populate_tables(
    l1_tbl: &SyncPageTable,
    l2_tbl: &SyncPageTable,
    l3_tbl: &SyncPageTable,
    space: AddressSpace,
) {
    let text_start = sym_addr(&__text_start);
    let text_end = sym_addr(&__text_end);
    let user_text_start = sym_addr(&__user_text_start);
    let user_text_end = sym_addr(&__user_text_end);
    let rodata_start = sym_addr(&__rodata_start);
    let rodata_end = sym_addr(&__rodata_end);
    let user_stack_start = sym_addr(&__user_stack_start);
    let user_stack_end = sym_addr(&__user_stack_end);
    let slice_a_start = sym_addr(&__slice_a_start);
    let slice_a_end = sym_addr(&__slice_a_end);
    let slice_b_start = sym_addr(&__slice_b_start);
    let slice_b_end = sym_addr(&__slice_b_end);

    let l1 = l1_tbl.as_mut_ptr();
    let l2 = l2_tbl.as_mut_ptr();
    let l3 = l3_tbl.as_mut_ptr();

    // L1[0]: 0x0000_0000..0x3FFF_FFFF (1 GiB Device MMIO: EL1 RW only, NX)
    *l1.add(0) = 0x0000_0000 | DESC_BLOCK | ATTR_DEVICE | AP_EL1_RW | AF | PXN | UXN;

    // L1[1]: 0x4000_0000..0x7FFF_FFFF -> L2 table
    *l1.add(1) = l2_tbl.addr() | DESC_TABLE_OR_PAGE;

    // L2[0]: 0x4000_0000..0x401F_FFFF -> L3 table (4 KiB fine-grained pages)
    *l2.add(0) = l3_tbl.addr() | DESC_TABLE_OR_PAGE;

    // L2[1..64]: Remaining 126 MiB RAM (EL1 RW only, NX)
    for i in 1..64usize {
        let pa = (RAM_BASE + i * 0x0020_0000) as u64;
        *l2.add(i) = pa | DESC_BLOCK | ATTR_NORMAL | AP_EL1_RW | SH_INNER | AF | PXN | UXN;
    }

    // L3[0..512]: Fine-grained 4 KiB pages covering 0x4000_0000..0x401F_FFFF
    for i in 0..512usize {
        let pa = RAM_BASE + i * PAGE_SIZE;
        let flags = if pa >= text_start && pa < text_end {
            // Kernel code: EL1 RO + Exec (W^X immutable core; EL0 forbidden)
            DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL1_RO | SH_INNER | AF | UXN
        } else if pa >= user_text_start && pa < user_text_end {
            // EL0 sandbox code: RO + EL0 Exec + PXN
            DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL0_RO | SH_INNER | AF | PXN
        } else if pa >= rodata_start && pa < rodata_end {
            // Kernel RO data: EL1 RO + NX
            DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL1_RO | SH_INNER | AF | PXN | UXN
        } else if pa >= user_stack_start && pa < user_stack_end {
            // EL0 stack: EL0/EL1 RW + NX
            DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL0_RW | SH_INNER | AF | PXN | UXN
        } else if pa >= slice_a_start && pa < slice_a_end {
            // Slice A private RAM: ONLY accessible by SliceA (ASID 1)
            if space == AddressSpace::SliceA {
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL0_RW | SH_INNER | AF | PXN | UXN
            } else {
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL1_RW | SH_INNER | AF | PXN | UXN
            }
        } else if pa >= slice_b_start && pa < slice_b_end {
            // Slice B private RAM: ONLY accessible by SliceB (ASID 2)
            if space == AddressSpace::SliceB {
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL0_RW | SH_INNER | AF | PXN | UXN
            } else {
                DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL1_RW | SH_INNER | AF | PXN | UXN
            }
        } else {
            // Kernel .data, .bss, Vault secrets, kernel stack: EL1 RW only + NX
            DESC_TABLE_OR_PAGE | ATTR_NORMAL | AP_EL1_RW | SH_INNER | AF | PXN | UXN
        };
        *l3.add(i) = (pa as u64) | flags;
    }
}

/// Switch active `TTBR0_EL1` page table root + hardware ASID.
pub fn switch_address_space(space: AddressSpace) {
    let l1_pa = match space {
        AddressSpace::Kernel => L1_KERNEL.addr(),
        AddressSpace::SliceA => L1_SLICE_A.addr(),
        AddressSpace::SliceB => L1_SLICE_B.addr(),
    };
    let ttbr0_val = (space.asid() << 48) | l1_pa;
    unsafe {
        asm!(
            "msr ttbr0_el1, {val}",
            "isb",
            val = in(reg) ttbr0_val,
            options(nomem, nostack)
        );
    }
}

/// Build all Stage-1 address spaces (Kernel, SliceA, SliceB) and enable ARM64 MMU.
pub fn init_mmu() {
    unsafe {
        populate_tables(&L1_KERNEL, &L2_KERNEL, &L3_KERNEL, AddressSpace::Kernel);
        populate_tables(&L1_SLICE_A, &L2_SLICE_A, &L3_SLICE_A, AddressSpace::SliceA);
        populate_tables(&L1_SLICE_B, &L2_SLICE_B, &L3_SLICE_B, AddressSpace::SliceB);

        // MAIR_EL1: Attr0 = Device-nGnRnE (0x00), Attr1 = Normal WBWA (0xFF)
        let mair: u64 = 0x0000_0000_0000_FF00;
        // TCR_EL1: T0SZ=25 (39-bit VA), 4KiB granule, Inner Shareable, WBWA, EPD1=1, IPS=40-bit
        let tcr: u64 = 25
            | (0b01 << 8)
            | (0b01 << 10)
            | (0b11 << 12)
            | (0b00 << 14)
            | (1 << 23)
            | (0b010 << 32);

        let ttbr0 = (AddressSpace::Kernel.asid() << 48) | L1_KERNEL.addr();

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
