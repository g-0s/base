#![no_std]
#![deny(clippy::all)]

use g_0s_abi::{CapId, CapRights, CrashLogHeader, SysError, SyscallBackend};
use g_0s_bus::{DiskSummary, DmaPool, MmioBus};

g_0s_abi::declare_component_meta!(CapRights::MMIO.bits() | CapRights::DMA.bits(), 64);

const REG_CAP: usize = 0x00;
const REG_VS: usize = 0x08;
const REG_CC: usize = 0x14;
const REG_CSTS: usize = 0x1C;
const REG_AQA: usize = 0x24;
const REG_ASQ: usize = 0x28;
const REG_ACQ: usize = 0x30;
const REG_DB_BASE: usize = 0x1000;

const CC_ENABLE: u32 = 1 << 0;
const CC_IOSQES_64B: u32 = 6 << 16;
const CC_IOCQES_16B: u32 = 4 << 20;
const CSTS_RDY: u32 = 1 << 0;

const NVME_ADMIN_IDENTIFY: u8 = 0x06;
const NVME_ADMIN_CREATE_IOCQ: u8 = 0x05;
const NVME_ADMIN_CREATE_IOSQ: u8 = 0x01;
const NVME_IO_WRITE: u8 = 0x01;
const NVME_IO_READ: u8 = 0x02;

const MAX_POLL_ITERS: u32 = 4096;

/// Isolated NVMe controller driver (Admin Queue + 1 I/O Queue + raw `g-0s-log` telemetry flush).
pub struct NvmeDriver<B: MmioBus, D: DmaPool> {
    bus: B,
    dma: D,
    dstrd: usize,
    asq_dma: u64,
    acq_dma: u64,
    iosq_dma: u64,
    iocq_dma: u64,
    data_dma: u64,
    asq_tail: u16,
    iosq_tail: u16,
    cid: u16,
    pub sector_count: u64,
    pub sector_size: u32,
    pub initialized: bool,
    pub fault_injected: bool,
    pub io_ops: u64,
}

impl<B: MmioBus, D: DmaPool> NvmeDriver<B, D> {
    pub fn new(bus: B, dma: D) -> Self {
        Self {
            bus,
            dma,
            dstrd: 4,
            asq_dma: 0,
            acq_dma: 0,
            iosq_dma: 0,
            iocq_dma: 0,
            data_dma: 0,
            asq_tail: 0,
            iosq_tail: 0,
            cid: 1,
            sector_count: 0,
            sector_size: 512,
            initialized: false,
            fault_injected: false,
            io_ops: 0,
        }
    }

    pub fn init(
        &mut self,
        sys: Option<&dyn SyscallBackend>,
        irq_notify: Option<CapId>,
    ) -> Result<DiskSummary, SysError> {
        let cap = self.bus.read64(REG_CAP);
        let vs = self.bus.read32(REG_VS);
        if cap == 0 || vs == 0 {
            return Err(SysError::InvalidArg);
        }
        let dstrd_shift = ((cap >> 32) & 0xF) as usize;
        self.dstrd = 4usize << dstrd_shift;

        // 1. Disable controller and wait for CSTS.RDY == 0.
        let cc = self.bus.read32(REG_CC);
        self.bus.write32(REG_CC, cc & !CC_ENABLE);
        if !self.wait_ready(false) {
            return Err(SysError::Timeout);
        }

        // 2. Allocate Admin + I/O queue DMA pages.
        self.asq_dma = self.dma.alloc_page().ok_or(SysError::OutOfMemory)?;
        self.acq_dma = self.dma.alloc_page().ok_or(SysError::OutOfMemory)?;
        self.iosq_dma = self.dma.alloc_page().ok_or(SysError::OutOfMemory)?;
        self.iocq_dma = self.dma.alloc_page().ok_or(SysError::OutOfMemory)?;
        self.data_dma = self.dma.alloc_page().ok_or(SysError::OutOfMemory)?;

        // 3. Configure Admin Queue Attributes (16 entries each = 15 zero-based).
        self.bus.write32(REG_AQA, (15 << 16) | 15);
        self.bus.write64(REG_ASQ, self.asq_dma);
        self.bus.write64(REG_ACQ, self.acq_dma);

        // 4. Enable controller with 64B SQ entries and 16B CQ entries.
        self.bus
            .write32(REG_CC, CC_ENABLE | CC_IOSQES_64B | CC_IOCQES_16B);
        if !self.wait_ready(true) {
            return Err(SysError::Timeout);
        }

        // 5. Identify namespace 1 + Create I/O CQ (qid=1) + Create I/O SQ (qid=1).
        self.submit_admin(NVME_ADMIN_IDENTIFY, 1, self.data_dma, 0, 0)?;
        self.submit_admin(
            NVME_ADMIN_CREATE_IOCQ,
            0,
            self.iocq_dma,
            (15 << 16) | 1,
            0x03,
        )?;
        self.submit_admin(
            NVME_ADMIN_CREATE_IOSQ,
            0,
            self.iosq_dma,
            (15 << 16) | 1,
            (1 << 16) | 1,
        )?;

        let mut id_hdr = [0u8; 16];
        if self.dma.read_bytes(self.data_dma, &mut id_hdr) {
            let nsze = u64::from_le_bytes([
                id_hdr[0], id_hdr[1], id_hdr[2], id_hdr[3], id_hdr[4], id_hdr[5], id_hdr[6],
                id_hdr[7],
            ]);
            self.sector_count = if nsze > 0 { nsze } else { 2048 };
        } else {
            self.sector_count = 2048;
        }

        if let (Some(s), Some(ncap)) = (sys, irq_notify) {
            let _ = s.sys_notify(ncap, 1);
        }
        self.initialized = true;
        Ok(self.summary())
    }

    fn wait_ready(&self, want_ready: bool) -> bool {
        let mut i = 0u32;
        while i < MAX_POLL_ITERS {
            let rdy = (self.bus.read32(REG_CSTS) & CSTS_RDY) != 0;
            if rdy == want_ready {
                return true;
            }
            i += 1;
        }
        false
    }

    fn build_sqe(&mut self, opcode: u8, nsid: u32, prp1: u64, cdw10: u32, cdw11: u32) -> [u8; 64] {
        let cid = self.cid;
        self.cid = self.cid.wrapping_add(1).max(1);
        let mut sqe = [0u8; 64];
        let cdw0 = (opcode as u32) | ((cid as u32) << 16);
        sqe[0..4].copy_from_slice(&cdw0.to_le_bytes());
        sqe[4..8].copy_from_slice(&nsid.to_le_bytes());
        sqe[24..32].copy_from_slice(&prp1.to_le_bytes());
        sqe[40..44].copy_from_slice(&cdw10.to_le_bytes());
        sqe[44..48].copy_from_slice(&cdw11.to_le_bytes());
        sqe
    }

    fn submit_admin(
        &mut self,
        opcode: u8,
        nsid: u32,
        prp1: u64,
        cdw10: u32,
        cdw11: u32,
    ) -> Result<(), SysError> {
        let sqe = self.build_sqe(opcode, nsid, prp1, cdw10, cdw11);
        let slot_addr = self.asq_dma + (self.asq_tail as u64) * 64;
        if !self.dma.write_bytes(slot_addr, &sqe) {
            return Err(SysError::Fault);
        }
        self.asq_tail = (self.asq_tail + 1) & 15;
        self.bus.write32(REG_DB_BASE, self.asq_tail as u32);
        Ok(())
    }

    pub fn read_sector(&mut self, lba: u64, dst: &mut [u8; 512]) -> Result<(), SysError> {
        if !self.initialized || lba >= self.sector_count {
            return Err(SysError::InvalidArg);
        }
        if self.fault_injected {
            return Err(SysError::Fault);
        }
        let sqe = self.build_sqe(
            NVME_IO_READ,
            1,
            self.data_dma,
            lba as u32,
            (lba >> 32) as u32,
        );
        let slot_addr = self.iosq_dma + (self.iosq_tail as u64) * 64;
        if !self.dma.write_bytes(slot_addr, &sqe) {
            return Err(SysError::Fault);
        }
        self.iosq_tail = (self.iosq_tail + 1) & 15;
        self.bus
            .write32(REG_DB_BASE + 2 * self.dstrd, self.iosq_tail as u32);
        if !self.dma.read_bytes(self.data_dma, dst) {
            return Err(SysError::Fault);
        }
        self.io_ops += 1;
        Ok(())
    }

    pub fn write_sector(&mut self, lba: u64, src: &[u8; 512]) -> Result<(), SysError> {
        if !self.initialized || lba >= self.sector_count {
            return Err(SysError::InvalidArg);
        }
        if self.fault_injected {
            return Err(SysError::Fault);
        }
        if !self.dma.write_bytes(self.data_dma, src) {
            return Err(SysError::Fault);
        }
        let sqe = self.build_sqe(
            NVME_IO_WRITE,
            1,
            self.data_dma,
            lba as u32,
            (lba >> 32) as u32,
        );
        let slot_addr = self.iosq_dma + (self.iosq_tail as u64) * 64;
        if !self.dma.write_bytes(slot_addr, &sqe) {
            return Err(SysError::Fault);
        }
        self.iosq_tail = (self.iosq_tail + 1) & 15;
        self.bus
            .write32(REG_DB_BASE + 2 * self.dstrd, self.iosq_tail as u32);
        self.io_ops += 1;
        Ok(())
    }

    /// Flushes sealed `CrashLogHeader` + JSONL payload directly to the raw `g-0s-log` partition LBA.
    pub fn flush_crash_log(
        &mut self,
        log_start_lba: u64,
        hdr: &CrashLogHeader,
        payload: &[u8],
    ) -> Result<(), SysError> {
        let mut sector = [0u8; 512];
        sector[0..8].copy_from_slice(&hdr.magic);
        sector[8..16].copy_from_slice(&hdr.boot_id.to_le_bytes());
        sector[16..20].copy_from_slice(&hdr.write_offset.to_le_bytes());
        sector[20..24].copy_from_slice(&hdr.flags.to_le_bytes());
        sector[24..28].copy_from_slice(&hdr.payload_crc32.to_le_bytes());
        sector[28..32].copy_from_slice(&hdr.header_crc32.to_le_bytes());
        let first_chunk = payload.len().min(512 - 32);
        sector[32..32 + first_chunk].copy_from_slice(&payload[..first_chunk]);
        self.write_sector(log_start_lba, &sector)
    }

    pub fn summary(&self) -> DiskSummary {
        DiskSummary {
            sector_size: self.sector_size,
            sector_count: self.sector_count,
            kind: 2,
            healthy: self.initialized && !self.fault_injected,
        }
    }

    pub fn inject_mid_read_fault(&mut self) {
        self.fault_injected = true;
    }

    pub fn into_parts(self) -> (B, D) {
        (self.bus, self.dma)
    }
}
