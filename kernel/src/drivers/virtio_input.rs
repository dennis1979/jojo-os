//! Minimal zero-dependency `no_std` VirtIO-MMIO v2 Input (Keyboard) Driver
//! for QEMU `aarch64 -M virt` (`-device virtio-keyboard-device`).
//!
//! Allows human L2/L3 Trusted UI confirmations ([Y] / [N]) directly inside the
//! QEMU graphical window without switching back to the host serial terminal.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};

const VIRTIO_MMIO_BASE: usize = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_SLOTS: usize = 32;

const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_VERSION_MODERN: u32 = 2;
const VIRTIO_DEVICE_INPUT: u32 = 18;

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

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;

const VIRTQ_DESC_F_WRITE: u16 = 2;

const EV_KEY: u16 = 1;
const QUEUE_SIZE: usize = 16;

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
#[derive(Copy, Clone)]
struct VirtioInputEvent {
    event_type: u16,
    code: u16,
    value: u32,
}

#[repr(C, align(4096))]
struct InputDmaState {
    desc: [VirtqDesc; QUEUE_SIZE],
    avail: VirtqAvail,
    used: VirtqUsed,
    events: [VirtioInputEvent; QUEUE_SIZE],
}

struct SyncInputDma(UnsafeCell<InputDmaState>);
unsafe impl Sync for SyncInputDma {}

static INPUT_DMA: SyncInputDma = SyncInputDma(UnsafeCell::new(InputDmaState {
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
    events: [VirtioInputEvent {
        event_type: 0,
        code: 0,
        value: 0,
    }; QUEUE_SIZE],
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

/// Map Linux evdev keycodes to ASCII for JoJo's EL1 console & Trusted UI controls.
fn evdev_to_ascii(code: u16) -> Option<u8> {
    match code {
        2 => Some(b'1'),
        3 => Some(b'2'),
        4 => Some(b'3'),
        5 => Some(b'4'),
        6 => Some(b'5'),
        7 => Some(b'6'),
        8 => Some(b'7'),
        9 => Some(b'8'),
        10 => Some(b'9'),
        16 => Some(b'q'),
        17 => Some(b'w'),
        19 => Some(b'r'),
        20 => Some(b't'),
        21 => Some(b'y'),
        30 => Some(b'a'),
        46 => Some(b'c'),
        48 => Some(b'b'),
        49 => Some(b'n'),
        _ => None,
    }
}

pub struct VirtioKeyboard {
    pub base: usize,
    last_used_idx: u16,
}

impl VirtioKeyboard {
    /// Probe QEMU `virt` MMIO slots and initialize the first modern VirtIO-Input device.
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
                if mmio_read(base, REG_DEVICE_ID) != VIRTIO_DEVICE_INPUT {
                    continue;
                }

                // 1. Reset & negotiate VIRTIO_F_VERSION_1
                mmio_write(base, REG_STATUS, 0);
                dsb_sy();
                mmio_write(base, REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

                mmio_write(base, REG_DEVICE_FEATURES_SEL, 0);
                let _ = mmio_read(base, REG_DEVICE_FEATURES);
                mmio_write(base, REG_DRIVER_FEATURES_SEL, 0);
                mmio_write(base, REG_DRIVER_FEATURES, 0);

                mmio_write(base, REG_DEVICE_FEATURES_SEL, 1);
                let f1 = mmio_read(base, REG_DEVICE_FEATURES);
                mmio_write(base, REG_DRIVER_FEATURES_SEL, 1);
                mmio_write(base, REG_DRIVER_FEATURES, f1 & 1);

                mmio_write(
                    base,
                    REG_STATUS,
                    STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK,
                );
                if (mmio_read(base, REG_STATUS) & STATUS_FEATURES_OK) == 0 {
                    continue;
                }

                // 2. Configure eventq (queue 0) with 16 pre-posted receive buffers
                mmio_write(base, REG_QUEUE_SEL, 0);
                if mmio_read(base, REG_QUEUE_NUM_MAX) < QUEUE_SIZE as u32 {
                    continue;
                }
                mmio_write(base, REG_QUEUE_NUM, QUEUE_SIZE as u32);

                let dma = &mut *INPUT_DMA.0.get();
                dma.avail.flags = 0;
                dma.used.flags = 0;
                dma.used.idx = 0;

                for i in 0..QUEUE_SIZE {
                    let ev_pa = (&dma.events[i] as *const VirtioInputEvent) as u64;
                    dma.desc[i] = VirtqDesc {
                        addr: ev_pa,
                        len: core::mem::size_of::<VirtioInputEvent>() as u32,
                        flags: VIRTQ_DESC_F_WRITE,
                        next: 0,
                    };
                    dma.avail.ring[i] = i as u16;
                }
                dma.avail.idx = QUEUE_SIZE as u16;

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
                mmio_write(
                    base,
                    REG_STATUS,
                    STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
                );
                dsb_sy();

                // Notify device that receive buffers are ready
                mmio_write(base, REG_QUEUE_NOTIFY, 0);

                return Some(Self {
                    base,
                    last_used_idx: 0,
                });
            }
        }
        None
    }

    /// Non-blocking poll for the next key press from the QEMU GUI window.
    pub fn poll_key(&mut self) -> Option<u8> {
        unsafe {
            let dma = &mut *INPUT_DMA.0.get();
            dsb_sy();
            while read_volatile(&dma.used.idx) != self.last_used_idx {
                let used_slot = (self.last_used_idx as usize) % QUEUE_SIZE;
                let desc_id = read_volatile(&dma.used.ring[used_slot].id) as usize;
                let ev = read_volatile(&dma.events[desc_id]);
                self.last_used_idx = self.last_used_idx.wrapping_add(1);

                // Recycle buffer back to avail ring immediately
                let avail_slot = (dma.avail.idx as usize) % QUEUE_SIZE;
                dma.avail.ring[avail_slot] = desc_id as u16;
                dsb_sy();
                write_volatile(&mut dma.avail.idx, dma.avail.idx.wrapping_add(1));
                dsb_sy();
                mmio_write(self.base, REG_QUEUE_NOTIFY, 0);

                let isr = mmio_read(self.base, REG_INTERRUPT_STATUS);
                if isr != 0 {
                    mmio_write(self.base, REG_INTERRUPT_ACK, isr);
                }

                // Trigger only on key-down (value == 1)
                if ev.event_type == EV_KEY && ev.value == 1 {
                    if let Some(ch) = evdev_to_ascii(ev.code) {
                        return Some(ch);
                    }
                }
            }
            None
        }
    }
}
