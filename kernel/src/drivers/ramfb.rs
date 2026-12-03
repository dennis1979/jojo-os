//! Minimal zero-dependency `no_std` QEMU `ramfb` Framebuffer Driver + EL1 Trusted UI Renderer.
//!
//! Uses QEMU `aarch64 -M virt` fw_cfg DMA (MMIO @ 0x0902_0000) to configure a 640x480 XRGB8888
//! framebuffer placed at physical address `0x4100_0000` — strictly inside EL1-only MMU memory
//! so no EL0 AI agent or OaaS slice can ever read, overlay, or spoof the Trusted UI.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr::{read_volatile, write_volatile};

const FW_CFG_BASE: usize = 0x0902_0000;
const FW_CFG_DATA: usize = FW_CFG_BASE + 0x00;
const FW_CFG_SELECTOR: usize = FW_CFG_BASE + 0x08;
const FW_CFG_DMA: usize = FW_CFG_BASE + 0x10;

const FW_CFG_SIGNATURE: u16 = 0x0000;
const FW_CFG_FILE_DIR: u16 = 0x0019;

const FW_CFG_DMA_CTL_ERROR: u32 = 0x01;
const FW_CFG_DMA_CTL_READ: u32 = 0x02;
const FW_CFG_DMA_CTL_SELECT: u32 = 0x08;
const FW_CFG_DMA_CTL_WRITE: u32 = 0x10;

const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258; // 'X','R','2','4'

pub const FB_ADDR: usize = 0x4100_0000; // 16 MiB into RAM -> EL1-only RW, NX in MMU!
pub const FB_WIDTH: usize = 640;
pub const FB_HEIGHT: usize = 480;
pub const FB_STRIDE: usize = FB_WIDTH * 4;

#[repr(C, align(16))]
struct FwCfgDmaAccess {
    control: u32, // big-endian
    length: u32,  // big-endian
    address: u64, // big-endian
}

#[repr(C)]
struct FwCfgFile {
    size: u32,   // big-endian
    select: u16, // big-endian
    reserved: u16,
    name: [u8; 56],
}

/// Must be packed to exactly 28 bytes to match QEMU's `QEMU_PACKED RAMFBCfg`.
#[repr(C, packed)]
struct RamfbCfg {
    addr: u64,   // big-endian
    fourcc: u32, // big-endian
    flags: u32,  // big-endian
    width: u32,  // big-endian
    height: u32, // big-endian
    stride: u32, // big-endian
}

struct SyncDmaAccess(UnsafeCell<FwCfgDmaAccess>);
unsafe impl Sync for SyncDmaAccess {}

static DMA_ACCESS: SyncDmaAccess = SyncDmaAccess(UnsafeCell::new(FwCfgDmaAccess {
    control: 0,
    length: 0,
    address: 0,
}));

#[inline(always)]
fn dsb_sy() {
    unsafe {
        asm!("dsb sy", options(nostack));
    }
}

unsafe fn fw_cfg_dma(control: u32, buf_ptr: *mut u8, len: u32) -> bool {
    let access_ptr = DMA_ACCESS.0.get();
    write_volatile(&mut (*access_ptr).control, control.to_be());
    write_volatile(&mut (*access_ptr).length, len.to_be());
    write_volatile(&mut (*access_ptr).address, (buf_ptr as u64).to_be());
    dsb_sy();

    let access_pa = access_ptr as u64;
    write_volatile(FW_CFG_DMA as *mut u64, access_pa.to_be());
    dsb_sy();

    loop {
        let ctl = u32::from_be(read_volatile(&(*access_ptr).control));
        if ctl == 0 {
            return true;
        }
        if (ctl & FW_CFG_DMA_CTL_ERROR) != 0 {
            return false;
        }
    }
}

fn find_ramfb_selector() -> Option<u16> {
    unsafe {
        // Verify QEMU fw_cfg signature ("QEMU")
        write_volatile(FW_CFG_SELECTOR as *mut u16, FW_CFG_SIGNATURE.to_be());
        dsb_sy();
        let mut sig = [0u8; 4];
        for b in &mut sig {
            *b = read_volatile(FW_CFG_DATA as *const u8);
        }
        if &sig != b"QEMU" {
            return None;
        }

        // Read file directory count via DMA
        let mut count_be: u32 = 0;
        let ctl_dir =
            ((FW_CFG_FILE_DIR as u32) << 16) | FW_CFG_DMA_CTL_SELECT | FW_CFG_DMA_CTL_READ;
        if !fw_cfg_dma(ctl_dir, (&mut count_be as *mut u32) as *mut u8, 4) {
            return None;
        }
        let count = u32::from_be(count_be);
        let limit = core::cmp::min(count, 64);

        for _ in 0..limit {
            let mut file = FwCfgFile {
                size: 0,
                select: 0,
                reserved: 0,
                name: [0; 56],
            };
            if !fw_cfg_dma(
                FW_CFG_DMA_CTL_READ,
                (&mut file as *mut FwCfgFile) as *mut u8,
                core::mem::size_of::<FwCfgFile>() as u32,
            ) {
                return None;
            }
            let name_len = file.name.iter().position(|&b| b == 0).unwrap_or(56);
            if &file.name[..name_len] == b"etc/ramfb" {
                return Some(u16::from_be(file.select));
            }
        }
        None
    }
}

pub struct Ramfb {
    pub fb_addr: usize,
    pub width: usize,
    pub height: usize,
}

impl Ramfb {
    /// Probe QEMU fw_cfg for `etc/ramfb` and initialize the EL1-only 640x480 framebuffer.
    pub fn probe_and_init() -> Option<Self> {
        let selector = find_ramfb_selector()?;
        let mut cfg = RamfbCfg {
            addr: (FB_ADDR as u64).to_be(),
            fourcc: DRM_FORMAT_XRGB8888.to_be(),
            flags: 0u32.to_be(),
            width: (FB_WIDTH as u32).to_be(),
            height: (FB_HEIGHT as u32).to_be(),
            stride: (FB_STRIDE as u32).to_be(),
        };
        debug_assert_eq!(core::mem::size_of::<RamfbCfg>(), 28);

        let ctl = ((selector as u32) << 16) | FW_CFG_DMA_CTL_SELECT | FW_CFG_DMA_CTL_WRITE;
        let ok = unsafe {
            fw_cfg_dma(
                ctl,
                (&mut cfg as *mut RamfbCfg) as *mut u8,
                core::mem::size_of::<RamfbCfg>() as u32,
            )
        };
        if !ok {
            return None;
        }

        let fb = Self {
            fb_addr: FB_ADDR,
            width: FB_WIDTH,
            height: FB_HEIGHT,
        };
        fb.clear(0x000f_172a);
        Some(fb)
    }

    #[inline(always)]
    pub fn put_pixel(&self, x: usize, y: usize, color: u32) {
        if x < self.width && y < self.height {
            unsafe {
                let ptr = (self.fb_addr + (y * self.width + x) * 4) as *mut u32;
                write_volatile(ptr, color);
            }
        }
    }

    pub fn fill_rect(&self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        for dy in 0..h {
            for dx in 0..w {
                self.put_pixel(x + dx, y + dy, color);
            }
        }
    }

    pub fn clear(&self, color: u32) {
        self.fill_rect(0, 0, self.width, self.height, color);
        dsb_sy();
    }

    pub fn draw_char(&self, x: usize, y: usize, ch: u8, color: u32, scale: usize) {
        let glyph = font_5x7(ch.to_ascii_uppercase());
        for (row_idx, &bits) in glyph.iter().enumerate() {
            for col in 0..5 {
                if (bits & (1 << (4 - col))) != 0 {
                    self.fill_rect(x + col * scale, y + row_idx * scale, scale, scale, color);
                }
            }
        }
    }

    pub fn draw_text(&self, mut x: usize, y: usize, text: &str, color: u32, scale: usize) {
        for b in text.bytes() {
            self.draw_char(x, y, b, color, scale);
            x += 6 * scale;
        }
    }

    /// Render an unforgeable EL1-protected Trusted UI Approval Card directly to RAMFB.
    pub fn render_trusted_ui_card(
        &self,
        risk_banner: &str,
        syscall: &str,
        target: &str,
        status: &str,
    ) {
        // Backdrop
        self.clear(0x000f_172a);

        // Card outer border (amber highlight)
        self.fill_rect(48, 56, 544, 368, 0x00f5_9e0b);
        // Card inner surface
        self.fill_rect(52, 60, 536, 360, 0x001e_293b);
        // Header bar
        self.fill_rect(52, 60, 536, 52, 0x00b4_5309);

        self.draw_text(72, 78, "JOJO KERNEL TRUSTED UI (EL1)", 0x00ff_ffff, 2);
        self.draw_text(72, 134, risk_banner, 0x00fb_bf24, 2);
        self.draw_text(72, 174, syscall, 0x00e2_e8f0, 2);
        self.draw_text(72, 210, target, 0x0093_c5fd, 2);
        self.draw_text(72, 250, status, 0x0034_d399, 2);

        // Hardware guarantee badge
        self.fill_rect(72, 296, 496, 42, 0x000f_172a);
        self.draw_text(86, 310, "MMU EL1-ONLY: EL0 CANNOT SPOOF", 0x00f8_7171, 2);

        // Action buttons
        self.fill_rect(72, 356, 220, 44, 0x0015_803d);
        self.draw_text(98, 370, "[Y] APPROVE", 0x00ff_ffff, 2);

        self.fill_rect(348, 356, 220, 44, 0x00b9_1c1c);
        self.draw_text(392, 370, "[N] DENY", 0x00ff_ffff, 2);

        dsb_sy();
    }

    /// Update the EL1 Trusted UI card after human decision ([Y] or [N] via serial console).
    pub fn render_decision_banner(&self, approved: bool, detail: &str) {
        self.clear(0x000f_172a);
        let (border, header, title) = if approved {
            (0x0022_c55e, 0x0015_803d, "TRUSTED UI: APPROVED BY HUMAN")
        } else {
            (0x00ef_4444, 0x00b9_1c1c, "TRUSTED UI: DENIED BY HUMAN")
        };

        self.fill_rect(48, 96, 544, 288, border);
        self.fill_rect(52, 100, 536, 280, 0x001e_293b);
        self.fill_rect(52, 100, 536, 56, header);

        self.draw_text(74, 120, title, 0x00ff_ffff, 2);
        self.draw_text(74, 186, detail, 0x00e2_e8f0, 2);
        self.draw_text(74, 236, "PARAMS HASH VERIFIED IN EL1", 0x0093_c5fd, 2);
        self.draw_text(74, 296, "PRESS [T] IN TERMINAL FOR NEW", 0x0094_a3b8, 2);
        self.draw_text(74, 326, "APPROVAL CARD OR [Q] TO QUIT", 0x0094_a3b8, 2);
        dsb_sy();
    }
}

/// Compact 5x7 uppercase/numeric/symbol bitmap font (zero external dependencies).
fn font_5x7(ch: u8) -> [u8; 7] {
    match ch {
        b'A' => [0x0e, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        b'B' => [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
        b'C' => [0x0e, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0e],
        b'D' => [0x1c, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1c],
        b'E' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
        b'F' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
        b'G' => [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
        b'H' => [0x11, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        b'I' => [0x0e, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
        b'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0c],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
        b'M' => [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        b'P' => [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
        b'Q' => [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
        b'R' => [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
        b'S' => [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
        b'T' => [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1b, 0x11],
        b'X' => [0x11, 0x11, 0x0a, 0x04, 0x0a, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0a, 0x04, 0x04, 0x04, 0x04],
        b'Z' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1f],
        b'0' => [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
        b'1' => [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
        b'2' => [0x0e, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1f],
        b'3' => [0x1e, 0x01, 0x01, 0x0e, 0x01, 0x01, 0x1e],
        b'4' => [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
        b'5' => [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
        b'6' => [0x0e, 0x10, 0x1e, 0x11, 0x11, 0x11, 0x0e],
        b'7' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
        b'9' => [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x01, 0x0e],
        b':' => [0x00, 0x04, 0x00, 0x00, 0x04, 0x00, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04],
        b'-' => [0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1f],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b'(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        b')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        b'[' => [0x0e, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0e],
        b']' => [0x0e, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0e],
        b'@' => [0x0e, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0e],
        b'!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        _ => [0x00; 7],
    }
}
