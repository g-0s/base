#![no_std]
#![deny(clippy::all)]

use g_0s_abi::{CapRights, SysError};
use g_0s_bus::{DmaPool, MmioBus};

g_0s_abi::declare_component_meta!(CapRights::MMIO.bits() | CapRights::DMA.bits(), 64);

const CAP_CAPLENGTH: usize = 0x00;
const CAP_HCSPARAMS1: usize = 0x04;
const CAP_DBOFF: usize = 0x14;
const OP_USBCMD: usize = 0x00;
const OP_USBSTS: usize = 0x04;
const OP_CRCR: usize = 0x18;
const OP_DCBAAP: usize = 0x30;
const OP_CONFIG: usize = 0x38;
const OP_PORTSC_BASE: usize = 0x400;

const CMD_RUN: u32 = 1 << 0;
const CMD_HCRST: u32 = 1 << 1;
const STS_HCH: u32 = 1 << 0;
const PORTSC_CCS: u32 = 1 << 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trb {
    pub param: u64,
    pub status: u32,
    pub control: u32,
}

impl Trb {
    pub fn to_bytes(self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&self.param.to_le_bytes());
        b[8..12].copy_from_slice(&self.status.to_le_bytes());
        b[12..16].copy_from_slice(&self.control.to_le_bytes());
        b
    }
}

/// Isolated xHCI USB3 controller driver (Cap/Op/Doorbell + Command/Event rings + port discovery).
pub struct XhciDriver<B: MmioBus, D: DmaPool> {
    bus: B,
    dma: D,
    op_base: usize,
    db_base: usize,
    pub max_slots: u8,
    pub max_ports: u8,
    cmd_ring_dma: u64,
    cmd_enq: usize,
    pub initialized: bool,
}

impl<B: MmioBus, D: DmaPool> XhciDriver<B, D> {
    pub fn new(bus: B, dma: D) -> Self {
        Self {
            bus,
            dma,
            op_base: 0,
            db_base: 0,
            max_slots: 0,
            max_ports: 0,
            cmd_ring_dma: 0,
            cmd_enq: 0,
            initialized: false,
        }
    }

    pub fn init(&mut self) -> Result<u8, SysError> {
        let cap0 = self.bus.read32(CAP_CAPLENGTH);
        let cap_len = (cap0 & 0xFF) as usize;
        if cap_len < 0x20 {
            return Err(SysError::InvalidArg);
        }
        self.op_base = cap_len;
        self.db_base = (self.bus.read32(CAP_DBOFF) & !0x3) as usize;
        let hcs1 = self.bus.read32(CAP_HCSPARAMS1);
        self.max_slots = (hcs1 & 0xFF) as u8;
        self.max_ports = ((hcs1 >> 24) & 0xFF) as u8;

        // Halt and reset controller (bounded polling).
        let cmd = self.bus.read32(self.op_base + OP_USBCMD);
        self.bus.write32(self.op_base + OP_USBCMD, cmd & !CMD_RUN);
        self.bus.write32(self.op_base + OP_USBCMD, CMD_HCRST);
        let mut spins = 0u32;
        while (self.bus.read32(self.op_base + OP_USBCMD) & CMD_HCRST) != 0 && spins < 4096 {
            spins += 1;
        }
        if spins >= 4096 {
            return Err(SysError::Timeout);
        }

        let dcbaa = self.dma.alloc_page().ok_or(SysError::OutOfMemory)?;
        let cmd_ring = self.dma.alloc_page().ok_or(SysError::OutOfMemory)?;
        self.cmd_ring_dma = cmd_ring;

        self.bus
            .write32(self.op_base + OP_CONFIG, self.max_slots.min(32) as u32);
        self.bus.write64(self.op_base + OP_DCBAAP, dcbaa);
        self.bus.write64(self.op_base + OP_CRCR, cmd_ring | 1);
        self.bus.write32(self.op_base + OP_USBCMD, CMD_RUN);
        let _ = self.bus.read32(self.op_base + OP_USBSTS) & STS_HCH;

        self.initialized = true;
        Ok(self.max_ports)
    }

    /// Scans root-hub PORTSC registers and returns bitmask of connected ports (up to 32 ports).
    pub fn connected_ports_mask(&self) -> u32 {
        if !self.initialized {
            return 0;
        }
        let mut mask = 0u32;
        let n = self.max_ports.min(32);
        let mut p = 0u8;
        while p < n {
            let portsc = self
                .bus
                .read32(self.op_base + OP_PORTSC_BASE + (p as usize) * 0x10);
            if (portsc & PORTSC_CCS) != 0 {
                mask |= 1u32 << p;
            }
            p += 1;
        }
        mask
    }

    pub fn submit_command(&mut self, trb: Trb) -> Result<(), SysError> {
        if !self.initialized {
            return Err(SysError::InvalidArg);
        }
        let addr = self.cmd_ring_dma + (self.cmd_enq as u64) * 16;
        if !self.dma.write_bytes(addr, &trb.to_bytes()) {
            return Err(SysError::Fault);
        }
        self.cmd_enq = (self.cmd_enq + 1) & 63;
        self.bus.write32(self.db_base, 0);
        Ok(())
    }
}
