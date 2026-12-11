#![no_std]
#![deny(clippy::all)]

use g_0s_abi::{CapRights, SysError};
use g_0s_bus::{DiskSummary, DmaPool, MmioBus};

g_0s_abi::declare_component_meta!(CapRights::MMIO.bits() | CapRights::DMA.bits(), 32);

pub const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
pub const VIRTIO_DEV_BLK: u32 = 2;

const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_STATUS: usize = 0x070;
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_READY: usize = 0x044;
const REG_QUEUE_NOTIFY: usize = 0x050;
const REG_INT_STATUS: usize = 0x060;
const REG_INT_ACK: usize = 0x064;
const REG_QUEUE_DESC_LOW: usize = 0x080;
const REG_QUEUE_DESC_HIGH: usize = 0x084;
const REG_CONFIG_CAPACITY_LO: usize = 0x100;
const REG_CONFIG_CAPACITY_HI: usize = 0x104;

const STATUS_ACK: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;

/// Isolated VirtIO-MMIO block driver (zero unsafe via `MmioBus` + `DmaPool`).
pub struct VirtioBlkDriver<B: MmioBus, D: DmaPool> {
    bus: B,
    dma: D,
    queue_size: u32,
    desc_dma: u64,
    sector_count: u64,
    initialized: bool,
    pub fault_injected: bool,
    pub io_ops: u64,
}

impl<B: MmioBus, D: DmaPool> VirtioBlkDriver<B, D> {
    pub fn new(bus: B, dma: D) -> Self {
        Self {
            bus,
            dma,
            queue_size: 0,
            desc_dma: 0,
            sector_count: 0,
            initialized: false,
            fault_injected: false,
            io_ops: 0,
        }
    }

    pub fn init(&mut self) -> Result<DiskSummary, SysError> {
        if self.bus.read32(REG_MAGIC) != VIRTIO_MAGIC {
            return Err(SysError::InvalidArg);
        }
        let ver = self.bus.read32(REG_VERSION);
        if ver != 1 && ver != 2 {
            return Err(SysError::InvalidArg);
        }
        if self.bus.read32(REG_DEVICE_ID) != VIRTIO_DEV_BLK {
            return Err(SysError::InvalidArg);
        }
        self.bus.write32(REG_STATUS, 0);
        self.bus.write32(REG_STATUS, STATUS_ACK | STATUS_DRIVER);
        self.bus
            .write32(REG_STATUS, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
        if (self.bus.read32(REG_STATUS) & STATUS_FEATURES_OK) == 0 {
            return Err(SysError::Fault);
        }
        self.bus.write32(REG_QUEUE_SEL, 0);
        let qmax = self.bus.read32(REG_QUEUE_NUM_MAX);
        if qmax == 0 {
            return Err(SysError::Fault);
        }
        self.queue_size = qmax.min(64);
        self.bus.write32(REG_QUEUE_NUM, self.queue_size);
        let desc_dma = self.dma.alloc_page().ok_or(SysError::OutOfMemory)?;
        self.desc_dma = desc_dma;
        self.bus.write32(REG_QUEUE_DESC_LOW, desc_dma as u32);
        self.bus
            .write32(REG_QUEUE_DESC_HIGH, (desc_dma >> 32) as u32);
        self.bus.write32(REG_QUEUE_READY, 1);
        self.bus.write32(
            REG_STATUS,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );
        let cap_lo = self.bus.read32(REG_CONFIG_CAPACITY_LO) as u64;
        let cap_hi = self.bus.read32(REG_CONFIG_CAPACITY_HI) as u64;
        self.sector_count = cap_lo | (cap_hi << 32);
        self.initialized = true;
        Ok(self.summary())
    }

    pub fn summary(&self) -> DiskSummary {
        DiskSummary {
            sector_size: 512,
            sector_count: self.sector_count,
            kind: 1,
            healthy: self.initialized && !self.fault_injected,
        }
    }

    pub fn read_sector(&mut self, lba: u64, dst: &mut [u8; 512]) -> Result<(), SysError> {
        if !self.initialized || lba >= self.sector_count {
            return Err(SysError::InvalidArg);
        }
        if self.fault_injected {
            return Err(SysError::Fault);
        }
        // Write 16-byte virtio_blk_req header into descriptor DMA page and ring doorbell.
        let mut req = [0u8; 16];
        req[0..4].copy_from_slice(&0u32.to_le_bytes()); // VIRTIO_BLK_T_IN
        req[8..16].copy_from_slice(&lba.to_le_bytes());
        if !self.dma.write_bytes(self.desc_dma, &req) {
            return Err(SysError::Fault);
        }
        self.bus.write32(REG_QUEUE_NOTIFY, 0);
        let isr = self.bus.read32(REG_INT_STATUS);
        if isr != 0 {
            self.bus.write32(REG_INT_ACK, isr);
        }
        if !self.dma.read_bytes(self.desc_dma + 512, dst) {
            return Err(SysError::Fault);
        }
        self.io_ops += 1;
        Ok(())
    }

    pub fn inject_mid_read_fault(&mut self) {
        self.fault_injected = true;
    }

    pub fn into_parts(self) -> (B, D) {
        (self.bus, self.dma)
    }
}
