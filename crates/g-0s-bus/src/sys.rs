use g_0s_abi::{
    CapId, CapRights, IommuMapReq, IpcMsg, RestrictedReason, RestrictedState, SysError,
    SyscallBackend, SyscallNum, ThreadCtrlOp, VmCtrlOp, VmExitInfo, VmMemRegion, WaitItem,
    CAP_NONE,
};

pub const MAX_WAIT_MANY_ITEMS: usize = 64;

pub const fn ipc_regs(regs: [u64; 6]) -> IpcMsg {
    IpcMsg {
        regs,
        caps: [CAP_NONE, CAP_NONE],
    }
}

#[derive(Clone, Copy)]
struct RawRet {
    r: [u64; 8],
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline(never)]
fn raw_syscall(num: u32, a: [u64; 9]) -> RawRet {
    let mut r0 = a[0];
    let mut r1 = a[1];
    let mut r2 = a[2];
    let mut r3 = a[3];
    let mut r4 = a[4];
    let mut r5 = a[5];
    let mut r6 = a[6];
    let mut r7 = a[7];
    // SAFETY: Genuine EL0 `svc #0` trap into `g-0s-kernel` following frozen register ABI.
    unsafe {
        core::arch::asm!(
            "svc #0",
            inout("x0") r0,
            inout("x1") r1,
            inout("x2") r2,
            inout("x3") r3,
            inout("x4") r4,
            inout("x5") r5,
            inout("x6") r6,
            inout("x7") r7,
            in("x8") num as u64,
            in("x9") a[8],
            options(nostack),
        );
    }
    RawRet {
        r: [r0, r1, r2, r3, r4, r5, r6, r7],
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline(never)]
fn raw_syscall(num: u32, a: [u64; 9]) -> RawRet {
    let mut r0 = a[0];
    let mut r1 = a[1];
    let mut r2 = a[2];
    let mut r3 = a[3];
    let mut r4 = a[4];
    let mut r5 = a[5];
    let mut r6 = a[6];
    let mut r7 = a[7];
    // SAFETY: Genuine Ring-3 `syscall` trap into `g-0s-kernel` preserving callee-saved registers.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "push rbp",
            "push r15",
            "syscall",
            "pop r15",
            "pop rbp",
            "pop rbx",
            inout("rdi") r0,
            inout("rsi") r1,
            inout("rdx") r2,
            inout("r10") r3,
            inout("r8") r4,
            inout("r9") r5,
            inout("r12") r6,
            inout("r13") r7,
            inout("rax") (num as u64) => _,
            in("r14") a[8],
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    RawRet {
        r: [r0, r1, r2, r3, r4, r5, r6, r7],
    }
}

#[cfg(not(all(
    any(target_arch = "aarch64", target_arch = "x86_64"),
    target_os = "none"
)))]
fn raw_syscall(_num: u32, _a: [u64; 9]) -> RawRet {
    RawRet {
        r: [
            (SysError::InvalidSyscall as i64) as u64,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
    }
}

fn decode_err(v: u64) -> Result<u64, SysError> {
    let s = v as i64;
    if s < 0 {
        Err(match s {
            -1 => SysError::InvalidSyscall,
            -2 => SysError::InvalidCap,
            -3 => SysError::InvalidRights,
            -4 => SysError::InvalidArg,
            -5 => SysError::OutOfMemory,
            -6 => SysError::Timeout,
            -7 => SysError::WouldBlock,
            -8 => SysError::PeerDead,
            -9 => SysError::NotAligned,
            -10 => SysError::TableFull,
            -11 => SysError::Fault,
            _ => SysError::InvalidArg,
        })
    } else {
        Ok(v)
    }
}

fn decode_ipc(ret: RawRet) -> Result<IpcMsg, SysError> {
    decode_err(ret.r[0])?;
    Ok(IpcMsg {
        regs: [ret.r[1], ret.r[2], ret.r[3], ret.r[4], ret.r[5], ret.r[6]],
        caps: [
            CapId((ret.r[7] & 0xFFFF_FFFF) as u32),
            CapId(((ret.r[7] >> 32) & 0xFFFF_FFFF) as u32),
        ],
    })
}

/// Real hardware EL0/Ring-3 syscall client invoking `svc #0` / `syscall`.
pub struct HwSyscall;

impl HwSyscall {
    pub fn clock_now_raw() -> (u64, u64, u64) {
        let ret = raw_syscall(SyscallNum::ClockNow as u32, [0; 9]);
        (ret.r[0], ret.r[1], ret.r[2])
    }

    pub fn space_create_ext(
        budget_mem: CapId,
        fault_ep: CapId,
    ) -> Result<(CapId, CapId), SysError> {
        let ret = raw_syscall(
            SyscallNum::SpaceCreate as u32,
            [budget_mem.0 as u64, fault_ep.0 as u64, 0, 0, 0, 0, 0, 0, 0],
        );
        let sp = decode_err(ret.r[0])? as u32;
        Ok((CapId(sp), CapId(ret.r[1] as u32)))
    }

    pub fn read_fault_regs(thread_cap: CapId) -> Result<(u64, u64, u32), SysError> {
        let ret = raw_syscall(
            SyscallNum::ThreadCtrl as u32,
            [
                thread_cap.0 as u64,
                ThreadCtrlOp::ReadFaultRegs as u64,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        let pc = decode_err(ret.r[0])?;
        Ok((pc, ret.r[1], ret.r[2] as u32))
    }

    /// Invokes `SyscallNum::IommuCtrl` (`a[0]=op, a[1]=a0, a[2]=a1, a[3]=a2`).
    pub fn sys_iommu_ctrl(&self, op: u32, a0: u64, a1: u64, a2: u64) -> Result<u64, SysError> {
        let ret = raw_syscall(
            SyscallNum::IommuCtrl as u32,
            [op as u64, a0, a1, a2, 0, 0, 0, 0, 0],
        );
        decode_err(ret.r[0])
    }

    pub fn iommu_create_domain(&self, bdf_or_stream: u32) -> Result<CapId, SysError> {
        self.sys_iommu_ctrl(0, bdf_or_stream as u64, 0, 0)
            .map(|v| CapId(v as u32))
    }

    pub fn iommu_map(&self, req: &IommuMapReq) -> Result<(), SysError> {
        if req.domain_cap == CAP_NONE || req.mem_cap == CAP_NONE {
            return Err(SysError::InvalidCap);
        }
        if req.rights.violates_wx() {
            return Err(SysError::InvalidRights);
        }
        self.sys_iommu_ctrl(1, (req as *const IommuMapReq) as u64, 0, 0)
            .map(|_| ())
    }

    pub fn iommu_unmap(&self, domain_cap: CapId, iova: u64) -> Result<(), SysError> {
        if domain_cap == CAP_NONE {
            return Err(SysError::InvalidCap);
        }
        self.sys_iommu_ctrl(2, domain_cap.0 as u64, iova, 0)
            .map(|_| ())
    }

    pub fn iommu_faults(&self, domain_cap: CapId) -> Result<u64, SysError> {
        if domain_cap == CAP_NONE {
            return Err(SysError::InvalidCap);
        }
        self.sys_iommu_ctrl(3, domain_cap.0 as u64, 0, 0)
    }

    pub fn iommu_check_dma(
        &self,
        domain_cap: CapId,
        iova: u64,
        len: u64,
        is_write: bool,
    ) -> Result<u64, SysError> {
        if domain_cap == CAP_NONE {
            return Err(SysError::InvalidCap);
        }
        if (len >> 63) != 0 {
            return Err(SysError::InvalidArg);
        }
        let arg2 = len | ((is_write as u64) << 63);
        self.sys_iommu_ctrl(4, domain_cap.0 as u64, iova, arg2)
    }

    /// Invokes `SyscallNum::VmEnter` (`a[0]=op, a[1]=a0, a[2]=a1, a[3]=a2`).
    pub fn sys_vm_ctrl(&self, op: VmCtrlOp, a0: u64, a1: u64, a2: u64) -> Result<u64, SysError> {
        let ret = raw_syscall(SyscallNum::VmEnter as u32, [op as u64, a0, a1, a2, 0, 0, 0, 0, 0]);
        decode_err(ret.r[0])
    }

    pub fn vm_create(&self) -> Result<CapId, SysError> {
        self.sys_vm_ctrl(VmCtrlOp::Create, 0, 0, 0).map(|v| CapId(v as u32))
    }

    pub fn vm_map_stage2(&self, req: &VmMemRegion) -> Result<(), SysError> {
        if req.vm_cap == CAP_NONE || req.mem_cap == CAP_NONE {
            return Err(SysError::InvalidCap);
        }
        self.sys_vm_ctrl(VmCtrlOp::MapStage2, (req as *const VmMemRegion) as u64, 0, 0).map(|_| ())
    }

    pub fn vm_unmap_stage2(&self, vm: CapId, gpa: u64) -> Result<(), SysError> {
        if vm == CAP_NONE {
            return Err(SysError::InvalidCap);
        }
        self.sys_vm_ctrl(VmCtrlOp::UnmapStage2, vm.0 as u64, gpa, 0).map(|_| ())
    }

    /// Invokes `SyscallNum::VmEnter` (`VmCtrlOp::Enter`).
    pub fn sys_vm_enter(&self, vm_cap: CapId, kick_flags: u64) -> Result<VmExitInfo, SysError> {
        if vm_cap == CAP_NONE {
            return Err(SysError::InvalidCap);
        }
        let mut exit = VmExitInfo::default();
        self.sys_vm_ctrl(VmCtrlOp::Enter, vm_cap.0 as u64, (&mut exit as *mut VmExitInfo) as u64, kick_flags)?;
        Ok(exit)
    }

    /// Invokes `SyscallNum::RestrictedEnter` to execute in a restricted address-space view.
    pub fn sys_restricted_enter(
        &self,
        space_cap: CapId,
        state: &mut RestrictedState,
        vector_vaddr: u64,
    ) -> Result<RestrictedReason, SysError> {
        if space_cap == CAP_NONE {
            return Err(SysError::InvalidCap);
        }
        let ret = raw_syscall(
            SyscallNum::RestrictedEnter as u32,
            [
                space_cap.0 as u64,
                (state as *mut RestrictedState) as u64,
                vector_vaddr,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        let code = decode_err(ret.r[0])?;
        RestrictedReason::from_u32(code as u32).ok_or(SysError::InvalidArg)
    }

    /// Invokes `SyscallNum::WaitMany` to wait across up to `MAX_WAIT_MANY_ITEMS` wait items.
    pub fn sys_wait_many(
        &self,
        items: &mut [WaitItem],
        timeout_ns: u64,
    ) -> Result<usize, SysError> {
        if items.is_empty() || items.len() > MAX_WAIT_MANY_ITEMS {
            return Err(SysError::InvalidArg);
        }
        let ret = raw_syscall(
            SyscallNum::WaitMany as u32,
            [
                items.as_mut_ptr() as u64,
                items.len() as u64,
                timeout_ns,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        decode_err(ret.r[0]).map(|n| n as usize)
    }

    pub fn early_serial(msg: &[u8]) {
        let mut off = 0usize;
        while off < msg.len() {
            let chunk = (msg.len() - off).min(40);
            let mut words = [0u64; 5];
            let mut i = 0usize;
            while i < chunk {
                words[i / 8] |= (msg[off + i] as u64) << ((i % 8) * 8);
                i += 1;
            }
            let _ = raw_syscall(
                SyscallNum::EarlySerial as u32,
                [
                    chunk as u64,
                    words[0],
                    words[1],
                    words[2],
                    words[3],
                    words[4],
                    0,
                    0,
                    0,
                ],
            );
            off += chunk;
        }
    }
}

impl SyscallBackend for HwSyscall {
    fn sys_yield(&self) -> Result<(), SysError> {
        let ret = raw_syscall(SyscallNum::Yield as u32, [0; 9]);
        decode_err(ret.r[0]).map(|_| ())
    }

    fn sys_clock_now(&self) -> u64 {
        raw_syscall(SyscallNum::ClockNow as u32, [0; 9]).r[0]
    }

    fn sys_ipc_call(&self, ep: CapId, msg: IpcMsg, timeout_ns: u64) -> Result<IpcMsg, SysError> {
        let caps = (msg.caps[0].0 as u64) | ((msg.caps[1].0 as u64) << 32);
        let ret = raw_syscall(
            SyscallNum::IpcCall as u32,
            [
                ep.0 as u64,
                msg.regs[0],
                msg.regs[1],
                msg.regs[2],
                msg.regs[3],
                msg.regs[4],
                msg.regs[5],
                caps,
                timeout_ns,
            ],
        );
        decode_ipc(ret)
    }

    fn sys_ipc_reply_recv(&self, ep: CapId, reply: Option<IpcMsg>) -> Result<IpcMsg, SysError> {
        let (hdr, r, caps) = match reply {
            Some(m) => (
                (ep.0 as u64) | (1u64 << 32),
                m.regs,
                (m.caps[0].0 as u64) | ((m.caps[1].0 as u64) << 32),
            ),
            None => (ep.0 as u64, [0; 6], 0),
        };
        let ret = raw_syscall(
            SyscallNum::IpcReplyRecv as u32,
            [hdr, r[0], r[1], r[2], r[3], r[4], r[5], caps, 0],
        );
        decode_ipc(ret)
    }

    fn sys_notify(&self, cap: CapId, bits: u64) -> Result<(), SysError> {
        let ret = raw_syscall(
            SyscallNum::Notify as u32,
            [cap.0 as u64, bits, 0, 0, 0, 0, 0, 0, 0],
        );
        decode_err(ret.r[0]).map(|_| ())
    }

    fn sys_wait(&self, cap: CapId, timeout_ns: u64) -> Result<u64, SysError> {
        let ret = raw_syscall(
            SyscallNum::Wait as u32,
            [cap.0 as u64, timeout_ns, 0, 0, 0, 0, 0, 0, 0],
        );
        decode_err(ret.r[0])
    }

    fn sys_cap_derive(
        &self,
        src: CapId,
        dst_slot: u32,
        rights: CapRights,
    ) -> Result<CapId, SysError> {
        let ret = raw_syscall(
            SyscallNum::CapDerive as u32,
            [
                src.0 as u64,
                dst_slot as u64,
                rights.0 as u64,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        decode_err(ret.r[0]).map(|v| CapId(v as u32))
    }

    fn sys_cap_revoke(&self, cap: CapId) -> Result<(), SysError> {
        let ret = raw_syscall(
            SyscallNum::CapRevoke as u32,
            [cap.0 as u64, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        decode_err(ret.r[0]).map(|_| ())
    }

    fn sys_mem_map(
        &self,
        space: CapId,
        mem: CapId,
        vaddr: u64,
        flags: CapRights,
    ) -> Result<(), SysError> {
        let ret = raw_syscall(
            SyscallNum::MemMap as u32,
            [
                space.0 as u64,
                mem.0 as u64,
                vaddr,
                flags.0 as u64,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        decode_err(ret.r[0]).map(|_| ())
    }

    fn sys_mem_unmap(&self, space: CapId, vaddr: u64, pages: u32) -> Result<(), SysError> {
        let ret = raw_syscall(
            SyscallNum::MemUnmap as u32,
            [space.0 as u64, vaddr, pages as u64, 0, 0, 0, 0, 0, 0],
        );
        decode_err(ret.r[0]).map(|_| ())
    }

    fn sys_mem_dma_addr(&self, mem: CapId) -> Result<u64, SysError> {
        let ret = raw_syscall(
            SyscallNum::MemDmaAddr as u32,
            [mem.0 as u64, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        decode_err(ret.r[0])
    }

    fn sys_space_create(&self, budget_mem: CapId, fault_ep: CapId) -> Result<CapId, SysError> {
        Self::space_create_ext(budget_mem, fault_ep).map(|(sp, _)| sp)
    }

    fn sys_thread_create(
        &self,
        space: CapId,
        budget_mem: CapId,
        entry: u64,
        sp: u64,
        arg: u64,
        prio: u8,
    ) -> Result<CapId, SysError> {
        let ret = raw_syscall(
            SyscallNum::ThreadCreate as u32,
            [
                space.0 as u64,
                budget_mem.0 as u64,
                entry,
                sp,
                arg,
                prio as u64,
                0,
                0,
                0,
            ],
        );
        decode_err(ret.r[0]).map(|v| CapId(v as u32))
    }

    fn sys_thread_ctrl(&self, thread: CapId, op: ThreadCtrlOp, arg: u64) -> Result<u64, SysError> {
        let ret = raw_syscall(
            SyscallNum::ThreadCtrl as u32,
            [thread.0 as u64, op as u64, arg, 0, 0, 0, 0, 0, 0],
        );
        decode_err(ret.r[0])
    }
}

/// Real unprivileged EL0/Ring-3 probe thread entry for `oracle_kernel_read_trap`:
/// executes a raw load against kernel HHDM address `addr`, triggering a genuine hardware Data Abort / #PF!
pub extern "C" fn probe_read_u64(addr: u64) -> ! {
    // SAFETY: Deliberate unprivileged EL0/Ring-3 read of kernel HHDM to verify hardware fault trapping.
    let v = unsafe { core::ptr::read_volatile(addr as *const u64) };
    core::hint::black_box(v);
    loop {
        core::hint::spin_loop();
    }
}

/// Real unprivileged EL0/Ring-3 fault trigger for `oracle_driver_crash_recovery`:
/// executes a raw write to unmapped address `0x9000`, triggering a genuine hardware Data Abort / #PF!
pub fn trigger_unmapped_fault() -> ! {
    // SAFETY: Deliberate unprivileged EL0/Ring-3 fault in isolated driver Space to prove live respawn.
    unsafe { core::ptr::write_volatile(0x9000usize as *mut u64, 0xDEAD_C0DE) };
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_syscall_wrappers_validate_and_dispatch_safely_on_host() {
        let sys = HwSyscall;
        let bad_wx = IommuMapReq {
            domain_cap: CapId(1),
            mem_cap: CapId(2),
            iova: 0x1000,
            len: 0x1000,
            rights: CapRights::WRITE.union(CapRights::EXEC),
            _pad: 0,
        };
        assert_eq!(sys.iommu_map(&bad_wx), Err(SysError::InvalidRights));

        let bad_cap = IommuMapReq {
            domain_cap: CAP_NONE,
            ..bad_wx
        };
        assert_eq!(sys.iommu_map(&bad_cap), Err(SysError::InvalidCap));

        let good_req = IommuMapReq {
            domain_cap: CapId(1),
            mem_cap: CapId(2),
            iova: 0x1000,
            len: 0x1000,
            rights: CapRights::READ.union(CapRights::DMA),
            _pad: 0,
        };
        assert_eq!(sys.iommu_create_domain(0x0100), Err(SysError::InvalidSyscall));
        assert_eq!(sys.iommu_map(&good_req), Err(SysError::InvalidSyscall));
        assert_eq!(sys.iommu_unmap(CAP_NONE, 0x1000), Err(SysError::InvalidCap));
        assert_eq!(sys.iommu_unmap(CapId(1), 0x1000), Err(SysError::InvalidSyscall));
        assert_eq!(sys.iommu_faults(CAP_NONE), Err(SysError::InvalidCap));
        assert_eq!(sys.iommu_faults(CapId(1)), Err(SysError::InvalidSyscall));
        assert_eq!(
            sys.iommu_check_dma(CAP_NONE, 0x1000, 64, false),
            Err(SysError::InvalidCap)
        );
        assert_eq!(
            sys.iommu_check_dma(CapId(1), 0x1000, 1u64 << 63, false),
            Err(SysError::InvalidArg)
        );
        assert_eq!(
            sys.iommu_check_dma(CapId(1), 0x1000, 64, true),
            Err(SysError::InvalidSyscall)
        );
        assert_eq!(
            sys.sys_iommu_ctrl(1, (&good_req as *const IommuMapReq) as u64, 0, 0),
            Err(SysError::InvalidSyscall)
        );

        assert_eq!(sys.vm_create(), Err(SysError::InvalidSyscall));
        let bad_vm_reg = VmMemRegion {
            vm_cap: CAP_NONE,
            mem_cap: CapId(2),
            gpa: 0x4000_0000,
            len: 4096,
            rights: CapRights::READ.union(CapRights::WRITE),
            _pad: 0,
        };
        assert_eq!(sys.vm_map_stage2(&bad_vm_reg), Err(SysError::InvalidCap));
        assert_eq!(
            sys.vm_map_stage2(&VmMemRegion {
                vm_cap: CapId(3),
                ..bad_vm_reg
            }),
            Err(SysError::InvalidSyscall)
        );
        assert_eq!(sys.vm_unmap_stage2(CAP_NONE, 0x4000_0000), Err(SysError::InvalidCap));
        assert_eq!(sys.vm_unmap_stage2(CapId(3), 0x4000_0000), Err(SysError::InvalidSyscall));
        assert_eq!(sys.sys_vm_enter(CAP_NONE, 0), Err(SysError::InvalidCap));
        assert_eq!(sys.sys_vm_enter(CapId(3), 1), Err(SysError::InvalidSyscall));

        let mut st = RestrictedState::default();
        assert_eq!(
            sys.sys_restricted_enter(CAP_NONE, &mut st, 0x2000),
            Err(SysError::InvalidCap)
        );
        assert_eq!(
            sys.sys_restricted_enter(CapId(4), &mut st, 0x2000),
            Err(SysError::InvalidSyscall)
        );

        let mut empty: [WaitItem; 0] = [];
        assert_eq!(sys.sys_wait_many(&mut empty, 0), Err(SysError::InvalidArg));
        let mut items = [WaitItem {
            cap: CapId(5),
            mask: 1,
            observed: 0,
        }];
        assert_eq!(
            sys.sys_wait_many(&mut items, 100),
            Err(SysError::InvalidSyscall)
        );
    }
}
