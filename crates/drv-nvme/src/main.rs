#![no_std]
#![no_main]
#![deny(clippy::all)]

use core::panic::PanicInfo;
use g_0s_abi::{crc32c, CapId, CapRights, IpcMsg, SyscallBackend};
use g_0s_bus::{
    boot_page_ref, opcode, trigger_unmapped_fault, DmaBuffer, HwSyscall, MmioBus, MmioRegion,
};

const NVME_MAGIC_PREFIX: &[u8; 31] = b"G-0S-NVME-SECTOR0-VERIFIED-2026";
const QEMU_NVME_SERIAL: &[u8; 9] = b"G0SNVME01";
const REG_CAP: usize = 0x00;
const REG_CC: usize = 0x14;
const REG_CSTS: usize = 0x1C;
const REG_AQA: usize = 0x24;
const REG_ASQ: usize = 0x28;
const REG_ACQ: usize = 0x30;
const REG_DB_BASE: usize = 0x1000;

const OFF_ASQ: usize = 0x0000;
const OFF_ACQ: usize = 0x1000;
const OFF_IDENT: usize = 0x2000;
const OFF_IOSQ: usize = 0x3000;
const OFF_IOCQ: usize = 0x4000;
const OFF_DATA: usize = 0x5000;

struct RealNvme {
    mmio: MmioRegion,
    dma: DmaBuffer,
    stride: usize,
    asq_tail: u16,
    acq_head: u16,
    acq_phase: u32,
    iosq_tail: u16,
    iocq_head: u16,
    iocq_phase: u32,
    cid: u16,
    ready: bool,
    serial: [u8; 16],
}

impl RealNvme {
    fn new(mmio_va: u64, mmio_len: u64, dma_va: u64, dma_pa: u64, dma_len: u64) -> Self {
        Self {
            mmio: MmioRegion::new(mmio_va, mmio_len),
            dma: DmaBuffer::new(dma_va, dma_pa, dma_len),
            stride: 4,
            asq_tail: 0,
            acq_head: 0,
            acq_phase: 1,
            iosq_tail: 0,
            iocq_head: 0,
            iocq_phase: 1,
            cid: 1,
            ready: false,
            serial: [0u8; 16],
        }
    }

    fn init(&mut self) -> bool {
        let cap = self.mmio.read64(REG_CAP);
        if cap == 0 || cap == u64::MAX {
            return false;
        }
        let dstrd = ((cap >> 32) & 0xF) as usize;
        self.stride = 4usize << dstrd;

        // 1. Disable controller and wait CSTS.RDY == 0 before zeroing DMA queues.
        self.mmio.write32(REG_CC, 0);
        let mut spins = 0u32;
        while (self.mmio.read32(REG_CSTS) & 1) != 0 {
            spins += 1;
            if spins > 200_000 {
                return false;
            }
            core::hint::spin_loop();
        }
        self.dma.zero_all();

        // 2. Program Admin Queue Attributes + physical addresses.
        let dma_pa = self.dma.phys_base();
        self.mmio.write32(REG_AQA, (63u32 << 16) | 63u32);
        self.mmio.write64(REG_ASQ, dma_pa + OFF_ASQ as u64);
        self.mmio.write64(REG_ACQ, dma_pa + OFF_ACQ as u64);

        // 3. Enable controller (IOCQES=4 -> 16B, IOSQES=6 -> 64B, MPS=0 -> 4KiB, EN=1).
        self.mmio
            .write32(REG_CC, (4u32 << 20) | (6u32 << 16) | 1u32);
        spins = 0;
        while (self.mmio.read32(REG_CSTS) & 1) == 0 {
            spins += 1;
            if spins > 200_000 {
                return false;
            }
            core::hint::spin_loop();
        }

        // 4. Admin Identify Controller (CNS = 1) -> extract controller serial at offset 4..20.
        if !self.submit_admin(0x06, 0, dma_pa + OFF_IDENT as u64, 1, 0) {
            return false;
        }
        let mut raw_ser = [0u8; 20];
        let _ = self.dma.read_slice_at(OFF_IDENT + 4, &mut raw_ser);
        let mut start = 0usize;
        while start < raw_ser.len() && (raw_ser[start] == b' ' || raw_ser[start] == 0) {
            start += 1;
        }
        let mut i = 0usize;
        while i < 16 && start + i < raw_ser.len() {
            let b = raw_ser[start + i];
            if b == b' ' || b == 0 {
                break;
            }
            self.serial[i] = b;
            i += 1;
        }

        // 5. Admin Create I/O CQ #1 (physically contiguous, 64 entries).
        if !self.submit_admin(0x05, 0, dma_pa + OFF_IOCQ as u64, (63u32 << 16) | 1u32, 1) {
            return false;
        }
        // 6. Admin Create I/O SQ #1 (CQID = 1, physically contiguous, 64 entries).
        if !self.submit_admin(
            0x01,
            0,
            dma_pa + OFF_IOSQ as u64,
            (63u32 << 16) | 1u32,
            (1u32 << 16) | 1u32,
        ) {
            return false;
        }

        self.ready = true;
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn write_sqe(
        &mut self,
        sq_off: usize,
        slot: u16,
        opc: u8,
        nsid: u32,
        prp1: u64,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
    ) {
        let base = sq_off + (slot as usize) * 64;
        let cid = self.cid;
        self.cid = self.cid.wrapping_add(1).max(1);
        let mut w = 0usize;
        while w < 64 {
            self.dma.write_u32_at(base + w, 0);
            w += 4;
        }
        self.dma
            .write_u32_at(base, (opc as u32) | ((cid as u32) << 16));
        self.dma.write_u32_at(base + 4, nsid);
        self.dma.write_u64_at(base + 24, prp1);
        self.dma.write_u32_at(base + 40, cdw10);
        self.dma.write_u32_at(base + 44, cdw11);
        self.dma.write_u32_at(base + 48, cdw12);
    }

    fn submit_admin(&mut self, opc: u8, nsid: u32, prp1: u64, cdw10: u32, cdw11: u32) -> bool {
        let slot = self.asq_tail;
        self.write_sqe(OFF_ASQ, slot, opc, nsid, prp1, cdw10, cdw11, 0);
        self.asq_tail = (self.asq_tail + 1) & 63;
        self.mmio.write32(REG_DB_BASE, self.asq_tail as u32);

        let cq_entry = OFF_ACQ + (self.acq_head as usize) * 16;
        let mut spins = 0u32;
        let dw3 = loop {
            let v = self.dma.read_u32_at(cq_entry + 12);
            if ((v >> 16) & 1) == self.acq_phase {
                break v;
            }
            spins += 1;
            if spins > 400_000 {
                return false;
            }
            core::hint::spin_loop();
        };
        self.acq_head = (self.acq_head + 1) & 63;
        if self.acq_head == 0 {
            self.acq_phase ^= 1;
        }
        self.mmio
            .write32(REG_DB_BASE + self.stride, self.acq_head as u32);
        (dw3 >> 17) == 0
    }

    fn is_qemu_serial(&self) -> bool {
        let mut i = 0usize;
        while i < QEMU_NVME_SERIAL.len() {
            if self.serial[i] != QEMU_NVME_SERIAL[i] {
                return false;
            }
            i += 1;
        }
        self.serial[QEMU_NVME_SERIAL.len()] == 0
    }

    fn has_serial(&self) -> bool {
        self.serial[0] != 0
    }

    fn verify_sector(&self, sector: &[u8; 512]) -> bool {
        if self.is_qemu_serial() {
            let mut i = 0usize;
            while i < NVME_MAGIC_PREFIX.len() {
                if sector[i] != NVME_MAGIC_PREFIX[i] {
                    return false;
                }
                i += 1;
            }
            true
        } else if self.has_serial() {
            // Strictly read-only real-hardware HIL mode: verify non-zero LBA 0 payload.
            let mut i = 0usize;
            while i < sector.len() {
                if sector[i] != 0 {
                    return true;
                }
                i += 1;
            }
            false
        } else {
            false
        }
    }

    fn read_sector(&mut self, lba: u64, dst: &mut [u8; 512]) -> bool {
        if !self.ready {
            return false;
        }
        let mut z = 0usize;
        while z < 512 {
            self.dma.write_u32_at(OFF_DATA + z, 0);
            z += 4;
        }
        let slot = self.iosq_tail;
        let prp1 = self.dma.phys_base() + OFF_DATA as u64;
        self.write_sqe(
            OFF_IOSQ,
            slot,
            0x02,
            1,
            prp1,
            lba as u32,
            (lba >> 32) as u32,
            0,
        );
        self.iosq_tail = (self.iosq_tail + 1) & 63;
        self.mmio
            .write32(REG_DB_BASE + 2 * self.stride, self.iosq_tail as u32);

        let cq_entry = OFF_IOCQ + (self.iocq_head as usize) * 16;
        let mut spins = 0u32;
        let dw3 = loop {
            let v = self.dma.read_u32_at(cq_entry + 12);
            if ((v >> 16) & 1) == self.iocq_phase {
                break v;
            }
            spins += 1;
            if spins > 400_000 {
                return false;
            }
            core::hint::spin_loop();
        };
        self.iocq_head = (self.iocq_head + 1) & 63;
        if self.iocq_head == 0 {
            self.iocq_phase ^= 1;
        }
        self.mmio
            .write32(REG_DB_BASE + 3 * self.stride, self.iocq_head as u32);
        if (dw3 >> 17) != 0 {
            return false;
        }
        self.dma.read_slice_at(OFF_DATA, dst)
    }
}

#[no_mangle]
#[link_section = ".text.boot"]
pub extern "C" fn _start(bp_va: u64) -> ! {
    let _meta = core::hint::black_box(&drv_nvme::G_0S_COMPONENT_META);
    let bp = boot_page_ref(bp_va);
    let sys = HwSyscall;
    let space = CapId(bp.cap_self_space);
    let ep_main = CapId(bp.cap_ep_main);

    let dma_pa = if bp.role == 2 {
        let rw = CapRights::READ.union(CapRights::WRITE);
        let mmio_r = rw.union(CapRights::MMIO);
        if bp.cap_mem0 != 0 {
            let _ = sys.sys_mem_map(space, CapId(bp.cap_mem0), bp.mmio_va, mmio_r);
        }
        if bp.cap_mem1 != 0 {
            let _ = sys.sys_mem_map(space, CapId(bp.cap_mem1), bp.dma_va, rw);
            sys.sys_mem_dma_addr(CapId(bp.cap_mem1))
                .unwrap_or(bp.dma_phys)
        } else {
            bp.dma_phys
        }
    } else {
        bp.dma_phys
    };

    let mut nvme = RealNvme::new(bp.mmio_va, bp.mmio_len, bp.dma_va, dma_pa, bp.dma_len);
    if bp.nvme_bar_found != 0 {
        let _ = nvme.init();
    }

    let mut pending_reply: Option<IpcMsg> = None;
    loop {
        let Ok(req) = sys.sys_ipc_reply_recv(ep_main, pending_reply.take()) else {
            let _ = sys.sys_yield();
            continue;
        };
        let rep = match req.regs[0] {
            opcode::PING => g_0s_bus::ipc_regs([0x504F_4E47, _meta.abi_schema_hash, 0, 0, 0, 0]),
            opcode::BLK_READ => {
                let mut sector = [0u8; 512];
                let ok = nvme.read_sector(req.regs[1], &mut sector);
                let magic_ok = ok && nvme.verify_sector(&sector);
                let crc = if ok { crc32c(&sector) } else { 0 };
                let s_lo = u64::from_le_bytes([
                    nvme.serial[0],
                    nvme.serial[1],
                    nvme.serial[2],
                    nvme.serial[3],
                    nvme.serial[4],
                    nvme.serial[5],
                    nvme.serial[6],
                    nvme.serial[7],
                ]);
                let s_hi = u64::from_le_bytes([
                    nvme.serial[8],
                    nvme.serial[9],
                    nvme.serial[10],
                    nvme.serial[11],
                    nvme.serial[12],
                    nvme.serial[13],
                    nvme.serial[14],
                    nvme.serial[15],
                ]);
                g_0s_bus::ipc_regs([
                    if ok { 1 } else { 0 },
                    if magic_ok { 1 } else { 0 },
                    crc as u64,
                    s_lo,
                    s_hi,
                    bp.mmio_phys,
                ])
            }
            opcode::BLK_INJECT_CRASH => {
                trigger_unmapped_fault();
            }
            _ => g_0s_bus::ipc_regs([0, 0, 0, 0, 0, 0]),
        };
        pending_reply = Some(rep);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
