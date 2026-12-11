#![no_std]
#![deny(clippy::all)]

use g_0s_abi::{CapRights, RingView};
use g_0s_bus::MmioBus;

g_0s_abi::declare_component_meta!(CapRights::MMIO.bits() | CapRights::RECV.bits(), 16);

const PL011_DR: usize = 0x00;
const PL011_FR: usize = 0x18;
const PL011_FR_TXFF: u32 = 1 << 5;
const MAX_SPIN: u32 = 4096;

/// Userspace PL011-compatible UART driver communicating over `MmioBus` and SPSC rings.
pub struct SerialDriver<B: MmioBus> {
    bus: B,
    bytes_written: u64,
}

impl<B: MmioBus> SerialDriver<B> {
    pub fn new(bus: B) -> Self {
        Self {
            bus,
            bytes_written: 0,
        }
    }

    pub fn write_byte(&mut self, b: u8) -> bool {
        let mut spins = 0u32;
        while (self.bus.read32(PL011_FR) & PL011_FR_TXFF) != 0 && spins < MAX_SPIN {
            spins += 1;
        }
        if spins >= MAX_SPIN {
            return false;
        }
        self.bus.write32(PL011_DR, b as u32);
        self.bytes_written += 1;
        true
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> usize {
        let mut n = 0;
        while n < data.len() {
            if !self.write_byte(data[n]) {
                break;
            }
            n += 1;
        }
        n
    }

    /// Drains up to `max_msgs` slots from the shared-memory SPSC log ring.
    pub fn drain_ring(&mut self, ring: &mut RingView<'_>, max_msgs: usize) -> usize {
        let mut drained = 0usize;
        let mut buf = [0u8; 64];
        while drained < max_msgs {
            let Some((len, _was_full)) = ring.pop(&mut buf) else {
                break;
            };
            let mut end = len;
            while end > 0 && buf[end - 1] == 0 {
                end -= 1;
            }
            let _ = self.write_bytes(&buf[..end]);
            drained += 1;
        }
        drained
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub fn bus(&self) -> &B {
        &self.bus
    }
}
