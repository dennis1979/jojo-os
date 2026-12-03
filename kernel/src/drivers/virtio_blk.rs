//! Minimal zero-dependency `no_std` VirtIO-MMIO v2 (modern 1.0+) Block Driver
//! for QEMU `aarch64 -M virt` (MMIO probe range 0x0a00_0000 .. 0x0a00_3e00).
//!
//! Provides persistent 512-byte sector I/O for JoJo's EL1 Personal Data Vault.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};

const VIRTIO_MMIO_BASE: usize = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_SLOTS: usize = 32;

const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_VERSION_MODERN: u32 = 2;
const VIRTIO_DEVICE_BLK: u32 = 2;

// VirtIO MMIO v2 register offsets
const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_DRIVER_FEATURES: usize = 0x020;
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_READY: usize = 0x044;
const REG_QUEUE_NOTIFY: usize = 0x050;
const REG_INTERRUPT_STATUS: usize = 0x060;
const REG_INTERRUPT_ACK: usize = 0x064;
const REG_STATUS: usize = 0x070;
const REG_QUEUE_DESC_LOW: usize = 0x080;
const REG_QUEUE_DESC_HIGH: usize = 0x084;
const REG_QUEUE_DRIVER_LOW: usize = 0x090;
const REG_QUEUE_DRIVER_HIGH: usize = 0x094;
const REG_QUEUE_DEVICE_LOW: usize = 0x0a0;
const REG_QUEUE_DEVICE_HIGH: usize = 0x0a4;
const REG_CONFIG_CAPACITY_LO: usize = 0x100;
const REG_CONFIG_CAPACITY_HI: usize = 0x104;

// Status bits
const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;

// Descriptor flags
const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

// VirtIO Block request types
const VIRTIO_BLK_T_IN: u32 = 0; // Read from disk
const VIRTIO_BLK_T_OUT: u32 = 1; // Write to disk

const QUEUE_SIZE: usize = 8;

#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C, align(2))]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C, align(4))]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C)]
struct VirtioBlkReqHeader {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

#[repr(C, align(4096))]
struct DmaState {
    desc: [VirtqDesc; QUEUE_SIZE],
    avail: VirtqAvail,
    used: VirtqUsed,
    req_hdr: VirtioBlkReqHeader,
    req_status: u8,
    data_buf: [u8; 512],
}

struct SyncDma(UnsafeCell<DmaState>);
unsafe impl Sync for SyncDma {}

static DMA: SyncDma = SyncDma(UnsafeCell::new(DmaState {
    desc: [VirtqDesc {
        addr: 0,
        len: 0,
        flags: 0,
        next: 0,
    }; QUEUE_SIZE],
    avail: VirtqAvail {
        flags: 0,
        idx: 0,
        ring: [0; QUEUE_SIZE],
        used_event: 0,
    },
    used: VirtqUsed {
        flags: 0,
        idx: 0,
        ring: [VirtqUsedElem { id: 0, len: 0 }; QUEUE_SIZE],
        avail_event: 0,
    },
    req_hdr: VirtioBlkReqHeader {
        req_type: 0,
        reserved: 0,
        sector: 0,
    },
    req_status: 0xff,
    data_buf: [0; 512],
}));

#[inline(always)]
fn dsb_sy() {
    unsafe {
        asm!("dsb sy", options(nostack));
    }
}

#[inline(always)]
unsafe fn mmio_read(base: usize, offset: usize) -> u32 {
    read_volatile((base + offset) as *const u32)
}

#[inline(always)]
unsafe fn mmio_write(base: usize, offset: usize, val: u32) {
    write_volatile((base + offset) as *mut u32, val);
}

pub struct VirtioBlk {
    pub base: usize,
    pub capacity_sectors: u64,
    last_used_idx: u16,
}

impl VirtioBlk {
    /// Probe QEMU `virt` MMIO slots and initialize the first modern VirtIO-Block device.
    pub fn probe_and_init() -> Option<Self> {
        for slot in 0..VIRTIO_MMIO_SLOTS {
            let base = VIRTIO_MMIO_BASE + slot * VIRTIO_MMIO_STRIDE;
            unsafe {
                if mmio_read(base, REG_MAGIC) != VIRTIO_MAGIC {
                    continue;
                }
                if mmio_read(base, REG_VERSION) != VIRTIO_VERSION_MODERN {
                    continue;
                }
                if mmio_read(base, REG_DEVICE_ID) != VIRTIO_DEVICE_BLK {
                    continue;
                }

                // 1. Reset device
                mmio_write(base, REG_STATUS, 0);
                dsb_sy();

                // 2. Acknowledge & Driver
                mmio_write(base, REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

                // 3. Negotiate minimal features (VIRTIO_F_VERSION_1 = bit 32)
                mmio_write(base, REG_DEVICE_FEATURES_SEL, 0);
                let _f0 = mmio_read(base, REG_DEVICE_FEATURES);
                mmio_write(base, REG_DRIVER_FEATURES_SEL, 0);
                mmio_write(base, REG_DRIVER_FEATURES, 0);

                mmio_write(base, REG_DEVICE_FEATURES_SEL, 1);
                let f1 = mmio_read(base, REG_DEVICE_FEATURES);
                mmio_write(base, REG_DRIVER_FEATURES_SEL, 1);
                mmio_write(base, REG_DRIVER_FEATURES, f1 & 1); // bit 0 of word 1 = bit 32 (VERSION_1)

                mmio_write(
                    base,
                    REG_STATUS,
                    STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK,
                );
                if (mmio_read(base, REG_STATUS) & STATUS_FEATURES_OK) == 0 {
                    continue;
                }

                // 4. Configure Virtqueue 0
                mmio_write(base, REG_QUEUE_SEL, 0);
                let max_q = mmio_read(base, REG_QUEUE_NUM_MAX);
                if max_q < QUEUE_SIZE as u32 {
                    continue;
                }
                mmio_write(base, REG_QUEUE_NUM, QUEUE_SIZE as u32);

                let dma = &mut *DMA.0.get();
                dma.avail.flags = 0;
                dma.avail.idx = 0;
                dma.used.flags = 0;
                dma.used.idx = 0;

                let desc_pa = dma.desc.as_ptr() as u64;
                let avail_pa = (&dma.avail as *const VirtqAvail) as u64;
                let used_pa = (&dma.used as *const VirtqUsed) as u64;

                mmio_write(base, REG_QUEUE_DESC_LOW, desc_pa as u32);
                mmio_write(base, REG_QUEUE_DESC_HIGH, (desc_pa >> 32) as u32);
                mmio_write(base, REG_QUEUE_DRIVER_LOW, avail_pa as u32);
                mmio_write(base, REG_QUEUE_DRIVER_HIGH, (avail_pa >> 32) as u32);
                mmio_write(base, REG_QUEUE_DEVICE_LOW, used_pa as u32);
                mmio_write(base, REG_QUEUE_DEVICE_HIGH, (used_pa >> 32) as u32);
                dsb_sy();

                mmio_write(base, REG_QUEUE_READY, 1);

                // 5. Mark DRIVER_OK
                mmio_write(
                    base,
                    REG_STATUS,
                    STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
                );
                dsb_sy();

                let cap_lo = mmio_read(base, REG_CONFIG_CAPACITY_LO) as u64;
                let cap_hi = mmio_read(base, REG_CONFIG_CAPACITY_HI) as u64;
                let capacity_sectors = (cap_hi << 32) | cap_lo;

                return Some(Self {
                    base,
                    capacity_sectors,
                    last_used_idx: 0,
                });
            }
        }
        None
    }

    fn submit_io(&mut self, sector: u64, is_write: bool, buf: &mut [u8; 512]) -> Result<(), u8> {
        unsafe {
            let dma = &mut *DMA.0.get();
            dma.req_hdr = VirtioBlkReqHeader {
                req_type: if is_write { VIRTIO_BLK_T_OUT } else { VIRTIO_BLK_T_IN },
                reserved: 0,
                sector,
            };
            dma.req_status = 0xff;
            if is_write {
                dma.data_buf.copy_from_slice(buf);
            }

            let hdr_pa = (&dma.req_hdr as *const VirtioBlkReqHeader) as u64;
            let data_pa = dma.data_buf.as_ptr() as u64;
            let status_pa = (&dma.req_status as *const u8) as u64;

            dma.desc[0] = VirtqDesc {
                addr: hdr_pa,
                len: core::mem::size_of::<VirtioBlkReqHeader>() as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: 1,
            };
            dma.desc[1] = VirtqDesc {
                addr: data_pa,
                len: 512,
                flags: if is_write {
                    VIRTQ_DESC_F_NEXT
                } else {
                    VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE
                },
                next: 2,
            };
            dma.desc[2] = VirtqDesc {
                addr: status_pa,
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            };

            let avail_slot = (dma.avail.idx as usize) % QUEUE_SIZE;
            dma.avail.ring[avail_slot] = 0; // head descriptor index = 0
            dsb_sy();
            write_volatile(&mut dma.avail.idx, dma.avail.idx.wrapping_add(1));
            dsb_sy();

            // Ring queue 0 doorbell
            mmio_write(self.base, REG_QUEUE_NOTIFY, 0);

            // Poll used ring until device completes request
            while read_volatile(&dma.used.idx) == self.last_used_idx {
                dsb_sy();
            }
            self.last_used_idx = self.last_used_idx.wrapping_add(1);

            // Acknowledge any pending device interrupt
            let isr = mmio_read(self.base, REG_INTERRUPT_STATUS);
            if isr != 0 {
                mmio_write(self.base, REG_INTERRUPT_ACK, isr);
            }

            dsb_sy();
            let status = read_volatile(&dma.req_status);
            if status != 0 {
                return Err(status);
            }
            if !is_write {
                buf.copy_from_slice(&dma.data_buf);
            }
            Ok(())
        }
    }

    pub fn read_sector(&mut self, sector: u64, out: &mut [u8; 512]) -> Result<(), u8> {
        self.submit_io(sector, false, out)
    }

    pub fn write_sector(&mut self, sector: u64, data: &[u8; 512]) -> Result<(), u8> {
        let mut tmp = *data;
        self.submit_io(sector, true, &mut tmp)
    }
}
