//! Minimal zero-dependency `no_std` VirtIO-MMIO v2 Network Driver
//! with hardware-adjacent Taint Gate egress enforcement.
//!
//! Probes QEMU `aarch64 -M virt` (`-netdev user,id=net0 -device virtio-net-device,netdev=net0`),
//! reads the NIC MAC address, performs real bidirectional Ethernet/ARP I/O with QEMU's
//! SLIRP gateway (10.0.2.2), and refuses to enqueue ANY TX packet if the calling sandbox
//! carries `EXFILTRATION_RISK` taint.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};

use crate::jojo_core::KernelSandbox;

const VIRTIO_MMIO_BASE: usize = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_SLOTS: usize = 32;

const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_VERSION_MODERN: u32 = 2;
const VIRTIO_DEVICE_NET: u32 = 1;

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
const REG_CONFIG_MAC: usize = 0x100;

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;

const VIRTIO_NET_F_MAC: u32 = 1 << 5;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const QUEUE_SIZE: usize = 8;
const VIRTIO_NET_HDR_LEN: usize = 12; // Modern VirtIO 1.0 virtio_net_hdr_v1
const MAX_FRAME_LEN: usize = 1514;
const BUF_SIZE: usize = VIRTIO_NET_HDR_LEN + MAX_FRAME_LEN;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    CapabilityDenied,
    TaintExfiltrationBlocked,
    FrameTooLarge,
}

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

#[repr(C, align(4))]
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

#[repr(C, align(4096))]
struct NetDmaState {
    rx_desc: [VirtqDesc; QUEUE_SIZE],
    rx_avail: VirtqAvail,
    rx_used: VirtqUsed,
    tx_desc: [VirtqDesc; QUEUE_SIZE],
    tx_avail: VirtqAvail,
    tx_used: VirtqUsed,
    rx_bufs: [[u8; BUF_SIZE]; QUEUE_SIZE],
    tx_buf: [u8; BUF_SIZE],
}

struct SyncNetDma(UnsafeCell<NetDmaState>);
unsafe impl Sync for SyncNetDma {}

static NET_DMA: SyncNetDma = SyncNetDma(UnsafeCell::new(NetDmaState {
    rx_desc: [VirtqDesc {
        addr: 0,
        len: 0,
        flags: 0,
        next: 0,
    }; QUEUE_SIZE],
    rx_avail: VirtqAvail {
        flags: 0,
        idx: 0,
        ring: [0; QUEUE_SIZE],
        used_event: 0,
    },
    rx_used: VirtqUsed {
        flags: 0,
        idx: 0,
        ring: [VirtqUsedElem { id: 0, len: 0 }; QUEUE_SIZE],
        avail_event: 0,
    },
    tx_desc: [VirtqDesc {
        addr: 0,
        len: 0,
        flags: 0,
        next: 0,
    }; QUEUE_SIZE],
    tx_avail: VirtqAvail {
        flags: 0,
        idx: 0,
        ring: [0; QUEUE_SIZE],
        used_event: 0,
    },
    tx_used: VirtqUsed {
        flags: 0,
        idx: 0,
        ring: [VirtqUsedElem { id: 0, len: 0 }; QUEUE_SIZE],
        avail_event: 0,
    },
    rx_bufs: [[0; BUF_SIZE]; QUEUE_SIZE],
    tx_buf: [0; BUF_SIZE],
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

pub struct VirtioNet {
    pub base: usize,
    pub mac: [u8; 6],
    rx_last_used: u16,
    tx_last_used: u16,
    pub tx_packets: u32,
    pub blocked_packets: u32,
}

impl VirtioNet {
    /// Probe QEMU `virt` MMIO slots and initialize the first modern VirtIO-Net device.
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
                if mmio_read(base, REG_DEVICE_ID) != VIRTIO_DEVICE_NET {
                    continue;
                }

                // 1. Reset & negotiate VIRTIO_NET_F_MAC + VIRTIO_F_VERSION_1
                mmio_write(base, REG_STATUS, 0);
                dsb_sy();
                mmio_write(base, REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

                mmio_write(base, REG_DEVICE_FEATURES_SEL, 0);
                let f0 = mmio_read(base, REG_DEVICE_FEATURES);
                mmio_write(base, REG_DRIVER_FEATURES_SEL, 0);
                mmio_write(base, REG_DRIVER_FEATURES, f0 & VIRTIO_NET_F_MAC);

                mmio_write(base, REG_DEVICE_FEATURES_SEL, 1);
                let f1 = mmio_read(base, REG_DEVICE_FEATURES);
                mmio_write(base, REG_DRIVER_FEATURES_SEL, 1);
                mmio_write(base, REG_DRIVER_FEATURES, f1 & 1); // bit 32 = VERSION_1

                mmio_write(
                    base,
                    REG_STATUS,
                    STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK,
                );
                if (mmio_read(base, REG_STATUS) & STATUS_FEATURES_OK) == 0 {
                    continue;
                }

                let dma = &mut *NET_DMA.0.get();

                // 2. Configure RX queue (queue 0)
                mmio_write(base, REG_QUEUE_SEL, 0);
                if mmio_read(base, REG_QUEUE_NUM_MAX) < QUEUE_SIZE as u32 {
                    continue;
                }
                mmio_write(base, REG_QUEUE_NUM, QUEUE_SIZE as u32);
                dma.rx_avail.flags = 0;
                dma.rx_used.flags = 0;
                dma.rx_used.idx = 0;

                for i in 0..QUEUE_SIZE {
                    dma.rx_desc[i] = VirtqDesc {
                        addr: dma.rx_bufs[i].as_ptr() as u64,
                        len: BUF_SIZE as u32,
                        flags: VIRTQ_DESC_F_WRITE,
                        next: 0,
                    };
                    dma.rx_avail.ring[i] = i as u16;
                }
                dma.rx_avail.idx = QUEUE_SIZE as u16;

                let rx_desc_pa = dma.rx_desc.as_ptr() as u64;
                let rx_avail_pa = (&dma.rx_avail as *const VirtqAvail) as u64;
                let rx_used_pa = (&dma.rx_used as *const VirtqUsed) as u64;
                mmio_write(base, REG_QUEUE_DESC_LOW, rx_desc_pa as u32);
                mmio_write(base, REG_QUEUE_DESC_HIGH, (rx_desc_pa >> 32) as u32);
                mmio_write(base, REG_QUEUE_DRIVER_LOW, rx_avail_pa as u32);
                mmio_write(base, REG_QUEUE_DRIVER_HIGH, (rx_avail_pa >> 32) as u32);
                mmio_write(base, REG_QUEUE_DEVICE_LOW, rx_used_pa as u32);
                mmio_write(base, REG_QUEUE_DEVICE_HIGH, (rx_used_pa >> 32) as u32);
                dsb_sy();
                mmio_write(base, REG_QUEUE_READY, 1);

                // 3. Configure TX queue (queue 1)
                mmio_write(base, REG_QUEUE_SEL, 1);
                if mmio_read(base, REG_QUEUE_NUM_MAX) < QUEUE_SIZE as u32 {
                    continue;
                }
                mmio_write(base, REG_QUEUE_NUM, QUEUE_SIZE as u32);
                dma.tx_avail.flags = 0;
                dma.tx_avail.idx = 0;
                dma.tx_used.flags = 0;
                dma.tx_used.idx = 0;

                let tx_desc_pa = dma.tx_desc.as_ptr() as u64;
                let tx_avail_pa = (&dma.tx_avail as *const VirtqAvail) as u64;
                let tx_used_pa = (&dma.tx_used as *const VirtqUsed) as u64;
                mmio_write(base, REG_QUEUE_DESC_LOW, tx_desc_pa as u32);
                mmio_write(base, REG_QUEUE_DESC_HIGH, (tx_desc_pa >> 32) as u32);
                mmio_write(base, REG_QUEUE_DRIVER_LOW, tx_avail_pa as u32);
                mmio_write(base, REG_QUEUE_DRIVER_HIGH, (tx_avail_pa >> 32) as u32);
                mmio_write(base, REG_QUEUE_DEVICE_LOW, tx_used_pa as u32);
                mmio_write(base, REG_QUEUE_DEVICE_HIGH, (tx_used_pa >> 32) as u32);
                dsb_sy();
                mmio_write(base, REG_QUEUE_READY, 1);

                // 4. Mark DRIVER_OK & notify RX queue
                mmio_write(
                    base,
                    REG_STATUS,
                    STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
                );
                dsb_sy();
                mmio_write(base, REG_QUEUE_NOTIFY, 0);

                // Read MAC address from config space
                let mut mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
                if (f0 & VIRTIO_NET_F_MAC) != 0 {
                    for i in 0..6 {
                        mac[i] = read_volatile((base + REG_CONFIG_MAC + i) as *const u8);
                    }
                }

                return Some(Self {
                    base,
                    mac,
                    rx_last_used: 0,
                    tx_last_used: 0,
                    tx_packets: 0,
                    blocked_packets: 0,
                });
            }
        }
        None
    }

    /// Policy-gated Ethernet frame transmission: refuses to touch hardware TX ring if
    /// the sandbox lacks network capability or carries `EXFILTRATION_RISK` taint!
    pub fn send_gated_frame(&mut self, sandbox: &KernelSandbox, frame: &[u8]) -> Result<(), NetError> {
        if !sandbox.allow_network {
            self.blocked_packets = self.blocked_packets.wrapping_add(1);
            return Err(NetError::CapabilityDenied);
        }
        if sandbox.taint.is_exfiltration_risk() {
            self.blocked_packets = self.blocked_packets.wrapping_add(1);
            return Err(NetError::TaintExfiltrationBlocked);
        }
        if frame.len() > MAX_FRAME_LEN {
            return Err(NetError::FrameTooLarge);
        }

        unsafe {
            let dma = &mut *NET_DMA.0.get();
            for b in &mut dma.tx_buf[..VIRTIO_NET_HDR_LEN] {
                *b = 0;
            }
            dma.tx_buf[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + frame.len()].copy_from_slice(frame);

            dma.tx_desc[0] = VirtqDesc {
                addr: dma.tx_buf.as_ptr() as u64,
                len: (VIRTIO_NET_HDR_LEN + frame.len()) as u32,
                flags: 0,
                next: 0,
            };
            let slot = (dma.tx_avail.idx as usize) % QUEUE_SIZE;
            dma.tx_avail.ring[slot] = 0;
            dsb_sy();
            write_volatile(&mut dma.tx_avail.idx, dma.tx_avail.idx.wrapping_add(1));
            dsb_sy();

            // Ring TX doorbell (queue 1)
            mmio_write(self.base, REG_QUEUE_NOTIFY, 1);

            while read_volatile(&dma.tx_used.idx) == self.tx_last_used {
                dsb_sy();
            }
            self.tx_last_used = self.tx_last_used.wrapping_add(1);

            let isr = mmio_read(self.base, REG_INTERRUPT_STATUS);
            if isr != 0 {
                mmio_write(self.base, REG_INTERRUPT_ACK, isr);
            }
        }

        self.tx_packets = self.tx_packets.wrapping_add(1);
        Ok(())
    }

    /// Poll RX queue for an incoming Ethernet frame (returns frame length copied into `out`).
    pub fn poll_rx(&mut self, out: &mut [u8]) -> Option<usize> {
        unsafe {
            let dma = &mut *NET_DMA.0.get();
            dsb_sy();
            if read_volatile(&dma.rx_used.idx) == self.rx_last_used {
                return None;
            }
            let used_slot = (self.rx_last_used as usize) % QUEUE_SIZE;
            let elem = read_volatile(&dma.rx_used.ring[used_slot]);
            self.rx_last_used = self.rx_last_used.wrapping_add(1);

            let desc_id = elem.id as usize;
            let total_len = elem.len as usize;
            let frame_len = total_len.saturating_sub(VIRTIO_NET_HDR_LEN);
            let copy_len = core::cmp::min(frame_len, out.len());
            if copy_len > 0 {
                out[..copy_len]
                    .copy_from_slice(&dma.rx_bufs[desc_id][VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + copy_len]);
            }

            // Recycle RX buffer
            let avail_slot = (dma.rx_avail.idx as usize) % QUEUE_SIZE;
            dma.rx_avail.ring[avail_slot] = desc_id as u16;
            dsb_sy();
            write_volatile(&mut dma.rx_avail.idx, dma.rx_avail.idx.wrapping_add(1));
            dsb_sy();
            mmio_write(self.base, REG_QUEUE_NOTIFY, 0);

            let isr = mmio_read(self.base, REG_INTERRUPT_STATUS);
            if isr != 0 {
                mmio_write(self.base, REG_INTERRUPT_ACK, isr);
            }

            Some(copy_len)
        }
    }

    /// Build a standard 42-byte Ethernet ARP Request for QEMU's SLIRP gateway (10.0.2.2).
    pub fn build_arp_request(&self, target_ip: [u8; 4]) -> [u8; 42] {
        let mut frame = [0u8; 42];
        // Ethernet header: broadcast dst, our MAC src, EtherType 0x0806 (ARP)
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&[0x08, 0x06]);
        // ARP payload: Ethernet (1), IPv4 (0x0800), hlen=6, plen=4, op=1 (request)
        frame[14..22].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01]);
        frame[22..28].copy_from_slice(&self.mac);
        frame[28..32].copy_from_slice(&[10, 0, 2, 15]); // Guest IP in QEMU user-net
        frame[32..38].copy_from_slice(&[0x00; 6]);
        frame[38..42].copy_from_slice(&target_ip);
        frame
    }
}
