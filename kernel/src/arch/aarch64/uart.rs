//! Minimal PL011 UART driver for QEMU aarch64 `virt` (MMIO base 0x0900_0000).

use core::fmt;
use core::ptr::{read_volatile, write_volatile};

const UART0_BASE: usize = 0x0900_0000;
const UART_DR: usize = UART0_BASE + 0x00;
const UART_FR: usize = UART0_BASE + 0x18;

const FR_TXFF: u32 = 1 << 5; // Transmit FIFO full
const FR_RXFE: u32 = 1 << 4; // Receive FIFO empty

pub struct Uart;

impl Uart {
    #[inline]
    pub fn write_byte(byte: u8) {
        unsafe {
            while (read_volatile(UART_FR as *const u32) & FR_TXFF) != 0 {}
            write_volatile(UART_DR as *mut u32, byte as u32);
        }
    }

    #[inline]
    pub fn try_read_byte() -> Option<u8> {
        unsafe {
            if (read_volatile(UART_FR as *const u32) & FR_RXFE) != 0 {
                None
            } else {
                Some((read_volatile(UART_DR as *const u32) & 0xff) as u8)
            }
        }
    }
}

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                Self::write_byte(b'\r');
            }
            Self::write_byte(b);
        }
        Ok(())
    }
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let _ = write!($crate::arch::aarch64::uart::Uart, $($arg)*);
    }};
}

#[macro_export]
macro_rules! kprintln {
    () => ($crate::kprint!("\n"));
    ($($arg:tt)*) => {{
        $crate::kprint!($($arg)*);
        $crate::kprint!("\n");
    }};
}
