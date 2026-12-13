#![no_std]
#![no_main]
#![deny(clippy::all)]

use compat_linux::{FdKind, LinuxArch, LinuxProcess};
use core::panic::PanicInfo;
use g_0s_abi::{
    CapId, CapRights, ComponentEntry, CrashLogHeader, ImgHeader, IommuMapReq, RestrictedState,
    SysError, SyscallBackend, ThreadCtrlOp, VmMemRegion, WaitItem, ABI_SCHEMA_HASH, IMG_MAGIC,
};
use g_0s_bus::{
    boot_page_mut, mapped_slice_mut, mapped_slice_ro, opcode, probe_read_u64, write_boot_page,
    HwSyscall, UserBootPage, USER_BOOT_PAGE_VA, USER_STACK_BASE, USER_STACK_TOP,
};
use g_0s_init::{
    step_linux_guest_probe, GuestStepResult, LINUX_GUEST_CODE_VA, LINUX_GUEST_PAYLOAD,
};

const SCRATCH_CODE_VA: u64 = 0x0500_0000;
const SCRATCH_DATA_VA: u64 = 0x0510_0000;
const SCRATCH_BOOT_VA: u64 = 0x0520_0000;
const GUEST_SCRATCH_VA: u64 = 0x0540_0000;
const WX_TEST_VA: u64 = 0x0580_0000;
const GUEST_STACK_VA: u64 = 0x0040_1000;

fn r16(buf: &[u8], off: usize) -> u16 {
    match buf.get(off..off + 2) {
        Some(s) => u16::from_le_bytes([s[0], s[1]]),
        None => 0,
    }
}

fn r32(buf: &[u8], off: usize) -> u32 {
    match buf.get(off..off + 4) {
        Some(s) => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        None => 0,
    }
}

fn r64(buf: &[u8], off: usize) -> u64 {
    match buf.get(off..off + 8) {
        Some(s) => u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
        None => 0,
    }
}

fn name_eq(raw: &[u8], target: &[u8]) -> bool {
    if raw.len() < 32 || target.len() > 32 {
        return false;
    }
    let mut i = 0usize;
    while i < target.len() {
        if raw[i] != target[i] {
            return false;
        }
        i += 1;
    }
    target.len() == 32 || raw[target.len()] == 0
}

fn find_elf_in_bundle<'a>(bundle: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    if bundle.len() < 4096 {
        return None;
    }
    let count = r32(bundle, 24).min(32) as usize;
    let schema = r64(bundle, 32);
    let entries_off = r32(bundle, 48) as usize;
    let _hdr_size = core::mem::size_of::<ImgHeader>();
    if bundle[0..8] != IMG_MAGIC || schema != ABI_SCHEMA_HASH {
        return None;
    }
    let esz = core::mem::size_of::<ComponentEntry>();
    let mut i = 0usize;
    while i < count {
        let off = entries_off + i * esz;
        if off + esz > bundle.len() {
            return None;
        }
        if name_eq(&bundle[off..off + 32], name) {
            let e_off = r64(bundle, off + 32) as usize;
            let e_len = r64(bundle, off + 40) as usize;
            let e_hash = r64(bundle, off + 48);
            if e_hash == ABI_SCHEMA_HASH && e_off.saturating_add(e_len) <= bundle.len() {
                return Some(&bundle[e_off..e_off + e_len]);
            }
        }
        i += 1;
    }
    None
}

/// Respawns a fresh isolated EL0 Space 5 for `drv-nvme` from `g-0s.img` using strict W^X syscalls.
fn respawn_drv_nvme(sys: &HwSyscall, bp: &UserBootPage) -> Option<CapId> {
    let self_sp = CapId(bp.cap_self_space);
    let rw = CapRights::READ.union(CapRights::WRITE);
    let rx = CapRights::READ.union(CapRights::EXEC);
    let mmio_r = rw.union(CapRights::MMIO);

    sys.sys_mem_map(self_sp, CapId(bp.cap_mem0), bp.bundle_va, CapRights::READ)
        .ok()?;
    let bundle = mapped_slice_ro(bp.bundle_va, bp.bundle_len as usize);
    let elf = find_elf_in_bundle(bundle, b"drv-nvme")?;
    if elf.len() < 64 || &elf[0..4] != b"\x7FELF" {
        return None;
    }

    let entry = r64(elf, 24);
    let phoff = r64(elf, 32) as usize;
    let phentsize = r16(elf, 54) as usize;
    let phnum = r16(elf, 56) as usize;

    // 1. Copy non-writable PT_LOAD segments (.text/.rodata) into RW scratch frame, then unmap!
    sys.sys_mem_map(self_sp, CapId(bp.cap_mem3), SCRATCH_CODE_VA, rw)
        .ok()?;
    let code_dst = mapped_slice_mut(SCRATCH_CODE_VA, 16 * 4096);
    code_dst.fill(0);

    // 2. Copy writable PT_LOAD segments (.data/.bss) into RW data frame, then unmap!
    sys.sys_mem_map(self_sp, CapId(bp.cap_mem4), SCRATCH_DATA_VA, rw)
        .ok()?;
    let data_dst = mapped_slice_mut(SCRATCH_DATA_VA, 16 * 4096);
    data_dst.fill(0);

    let mut code_base = u64::MAX;
    let mut data_base = u64::MAX;
    let mut i = 0usize;
    while i < phnum {
        let off = phoff + i * phentsize;
        if off + 56 > elf.len() {
            return None;
        }
        if r32(elf, off) == 1 {
            let p_flags = r32(elf, off + 4);
            let p_offset = r64(elf, off + 8) as usize;
            let p_vaddr = r64(elf, off + 16);
            let p_filesz = r64(elf, off + 32) as usize;
            if p_offset.saturating_add(p_filesz) > elf.len() {
                return None;
            }
            let is_write = (p_flags & 2) != 0;
            if is_write {
                if data_base == u64::MAX {
                    data_base = p_vaddr & !0xFFF;
                }
                let rel = p_vaddr.saturating_sub(data_base) as usize;
                if rel.saturating_add(p_filesz) <= data_dst.len() {
                    data_dst[rel..rel + p_filesz].copy_from_slice(&elf[p_offset..p_offset + p_filesz]);
                }
            } else {
                if code_base == u64::MAX {
                    code_base = p_vaddr & !0xFFF;
                }
                let rel = p_vaddr.saturating_sub(code_base) as usize;
                if rel.saturating_add(p_filesz) <= code_dst.len() {
                    code_dst[rel..rel + p_filesz].copy_from_slice(&elf[p_offset..p_offset + p_filesz]);
                }
            }
        }
        i += 1;
    }

    let _ = sys.sys_mem_unmap(self_sp, SCRATCH_CODE_VA, 16);
    let _ = sys.sys_mem_unmap(self_sp, SCRATCH_DATA_VA, 16);
    let _ = sys.sys_mem_unmap(self_sp, bp.bundle_va, bp.bundle_len.div_ceil(4096) as u32);
    if code_base == u64::MAX {
        return None;
    }

    // 3. Create fresh hardware Space 5 (`TTBR0_EL1` / `CR3`) with `respawn_ep` installed in slot 0!
    let (new_sp, child_ep) =
        HwSyscall::space_create_ext(CapId(bp.cap_mem1), CapId(bp.cap_ep_aux3)).ok()?;

    // 4. Populate Space 5's `UserBootPage` (role = 20 = pre-mapped respawned NVMe driver).
    sys.sys_mem_map(self_sp, CapId(bp.cap_mem6), SCRATCH_BOOT_VA, rw)
        .ok()?;
    let mut nb = UserBootPage::zero();
    nb.role = 20;
    nb.timer_freq_hz = bp.timer_freq_hz;
    nb.cap_ep_main = child_ep.0;
    nb.nvme_bar_found = bp.nvme_bar_found;
    nb.mmio_va = bp.mmio_va;
    nb.mmio_phys = bp.mmio_phys;
    nb.mmio_len = bp.mmio_len;
    nb.dma_va = bp.dma_va;
    nb.dma_phys = bp.dma_phys;
    nb.dma_len = bp.dma_len;
    write_boot_page(SCRATCH_BOOT_VA, &nb);
    let _ = sys.sys_mem_unmap(self_sp, SCRATCH_BOOT_VA, 1);

    // 5. Map strict hardware W^X regions into Space 5: RX code first, RW data/stack/boot/MMIO/DMA.
    sys.sys_mem_map(new_sp, CapId(bp.cap_code_rx), code_base, rx)
        .ok()?;
    if data_base != u64::MAX {
        sys.sys_mem_map(new_sp, CapId(bp.cap_mem4), data_base, rw)
            .ok()?;
    }
    sys.sys_mem_map(new_sp, CapId(bp.cap_mem5), USER_STACK_BASE, rw)
        .ok()?;
    sys.sys_mem_map(new_sp, CapId(bp.cap_mem6), USER_BOOT_PAGE_VA, rw)
        .ok()?;
    if bp.fb_width != 0 && bp.mmio_va != 0 {
        sys.sys_mem_map(new_sp, CapId(bp.fb_width), bp.mmio_va, mmio_r)
            .ok()?;
    }
    if bp.fb_height != 0 && bp.dma_va != 0 {
        sys.sys_mem_map(new_sp, CapId(bp.fb_height), bp.dma_va, rw)
            .ok()?;
    }

    // 6. Create and start fresh EL0 thread in Space 5 (prio 12 > init prio 10).
    let new_tid = sys
        .sys_thread_create(
            new_sp,
            CapId(bp.cap_mem2),
            entry,
            USER_STACK_TOP,
            USER_BOOT_PAGE_VA,
            12,
        )
        .ok()?;
    sys.sys_thread_ctrl(new_tid, ThreadCtrlOp::Start, 0).ok()?;
    let _ = sys.sys_yield();
    Some(new_tid)
}

fn probe_v2_syscalls(sys: &HwSyscall, bp: &UserBootPage) -> bool {
    let Ok(dom_cap) = sys.iommu_create_domain(0x0100) else {
        return false;
    };
    let req = IommuMapReq {
        domain_cap: dom_cap,
        mem_cap: CapId(bp.cap_mem7),
        iova: 0x1000_0000,
        len: 4096,
        rights: CapRights::READ.union(CapRights::WRITE).union(CapRights::DMA),
        _pad: 0,
    };
    let iommu_ok = sys.iommu_map(&req).is_ok()
        && sys.iommu_check_dma(dom_cap, 0x1000_0000, 64, true).is_ok()
        && sys.iommu_check_dma(dom_cap, 0x2000_0000, 64, false) == Err(SysError::Fault)
        && sys.iommu_faults(dom_cap) == Ok(1)
        && sys.sys_cap_revoke(dom_cap).is_ok()
        && sys.iommu_check_dma(dom_cap, 0x1000_0000, 64, false) == Err(SysError::InvalidCap);

    let mut items = [WaitItem {
        cap: CapId(bp.cap_notify),
        mask: 0x10,
        observed: 0,
    }];
    let wait_ok = sys.sys_notify(CapId(bp.cap_notify), 0x12).is_ok()
        && sys.sys_wait_many(&mut items, 0) == Ok(1)
        && items[0].observed == 0x10
        && sys.sys_wait(CapId(bp.cap_notify), 0) == Ok(0x02);

    let vm_ok = if let Ok(vm) = sys.vm_create() {
        let wx_reg = VmMemRegion {
            vm_cap: vm,
            mem_cap: CapId(bp.cap_mem7),
            gpa: 0x4000_0000,
            len: 4096,
            rights: CapRights::READ.union(CapRights::WRITE).union(CapRights::EXEC),
            _pad: 0,
        };
        let rw_reg = VmMemRegion {
            rights: CapRights::READ.union(CapRights::WRITE),
            ..wx_reg
        };
        sys.vm_map_stage2(&wx_reg) == Err(SysError::InvalidRights)
            && sys.vm_map_stage2(&rw_reg).is_ok()
            && sys.vm_unmap_stage2(vm, 0x4000_0000).is_ok()
            && sys.sys_cap_revoke(vm).is_ok()
    } else {
        false
    };

    iommu_ok && wait_ok && vm_ok
}

fn probe_linux_el0_guest(sys: &HwSyscall, bp: &mut UserBootPage) -> bool {
    let self_sp = CapId(bp.cap_self_space);
    let rw = CapRights::READ.union(CapRights::WRITE);
    let rx = CapRights::READ.union(CapRights::EXEC);
    let Ok(guest_sp) = sys.sys_space_create(CapId(bp.cap_extra2), CapId(bp.cap_fault_ep)) else {
        return false;
    };
    if sys
        .sys_mem_map(self_sp, CapId(bp.cap_guest_code_rw), GUEST_SCRATCH_VA, rw)
        .is_err()
    {
        return false;
    }
    let page = mapped_slice_mut(GUEST_SCRATCH_VA, 4096);
    page.fill(0);
    const TLS_VAL: u64 = 0xCAFE_BABE_1234_5678;
    #[cfg(target_arch = "aarch64")]
    let expected_tls: u64 = {
        const CODE: [u32; 22] = [
            0xd53b_d049,
            0x5800_04aa,
            0xca0a_012b,
            0xd280_15c8,
            0xd400_0001,
            0xaa00_016b,
            0xd280_0020,
            0x9100_03e1,
            0xd280_0e28,
            0xd400_0001,
            0xaa00_016b,
            0xd280_0020,
            0x1000_0281,
            0xd280_0222,
            0xd280_0808,
            0xd400_0001,
            0xd100_4400,
            0xaa00_016b,
            0xaa0b_03e0,
            0xd280_0bc8,
            0xd400_0001,
            0x1400_0000,
        ];
        let mut i = 0usize;
        while i < CODE.len() {
            page[i * 4..i * 4 + 4].copy_from_slice(&CODE[i].to_le_bytes());
            i += 1;
        }
        page[0x80..0x80 + LINUX_GUEST_PAYLOAD.len()].copy_from_slice(LINUX_GUEST_PAYLOAD);
        page[0x98..0xA0].copy_from_slice(&TLS_VAL.to_le_bytes());
        TLS_VAL
    };
    #[cfg(target_arch = "x86_64")]
    let expected_tls: u64 = {
        const CODE: [u8; 90] = [
            0x64, 0x4c, 0x8b, 0x24, 0x25, 0x00, 0x00, 0x00, 0x00,
            0x4c, 0x8b, 0x2d, 0x68, 0x00, 0x00, 0x00,
            0x4d, 0x31, 0xec,
            0xb8, 0x66, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x49, 0x09, 0xc4,
            0xbf, 0x01, 0x00, 0x00, 0x00, 0x48, 0x89, 0xe6,
            0xb8, 0xe4, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x49, 0x09, 0xc4,
            0xbf, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x35, 0x25, 0x00, 0x00, 0x00,
            0xba, 0x11, 0x00, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05,
            0x48, 0x83, 0xe8, 0x11, 0x49, 0x09, 0xc4,
            0x4c, 0x89, 0xe7, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xfe,
        ];
        page[..CODE.len()].copy_from_slice(&CODE);
        page[0x60..0x60 + LINUX_GUEST_PAYLOAD.len()].copy_from_slice(LINUX_GUEST_PAYLOAD);
        page[0x78..0x80].copy_from_slice(&TLS_VAL.to_le_bytes());
        LINUX_GUEST_CODE_VA + 0x78
    };
    if sys.sys_mem_unmap(self_sp, GUEST_SCRATCH_VA, 1).is_err() {
        return false;
    }

    #[cfg(target_arch = "aarch64")]
    let arch = LinuxArch::Aarch64;
    #[cfg(target_arch = "x86_64")]
    let arch = LinuxArch::X86_64;

    let mut proc = LinuxProcess::new(
        arch,
        1,
        0x0050_0000,
        0x0060_0000,
        0x0060_0000,
        CapId(bp.cap_notify),
    );
    if proc
        .grant_fd(1, CapId(bp.cap_notify), CapRights::WRITE, FdKind::Console)
        .is_err()
    {
        return false;
    }
    if sys
        .sys_mem_map(guest_sp, CapId(bp.cap_guest_code_rx), LINUX_GUEST_CODE_VA, rx)
        .is_err()
        || sys
            .sys_mem_map(guest_sp, CapId(bp.cap_guest_stack_rw), GUEST_STACK_VA, rw)
            .is_err()
        || sys
            .sys_mem_map(
                self_sp,
                CapId(bp.cap_guest_code_rx),
                GUEST_SCRATCH_VA,
                CapRights::READ,
            )
            .is_err()
    {
        let _ = sys.sys_mem_unmap(self_sp, GUEST_SCRATCH_VA, 1);
        return false;
    }

    let ro_view = mapped_slice_ro(GUEST_SCRATCH_VA, 4096);
    let mut st = RestrictedState {
        pc: LINUX_GUEST_CODE_VA,
        sp: GUEST_STACK_VA + 0x0F00,
        tls: expected_tls,
        ..RestrictedState::default()
    };
    let mut wrote_ok = false;
    let mut exited_ok = false;
    let mut exits = 0u32;
    let mut step = 0usize;
    while step < 8 {
        let Ok(reason) = sys.sys_restricted_enter(guest_sp, &mut st, 0) else {
            break;
        };
        exits += 1;
        match step_linux_guest_probe(&mut proc, &mut st, reason, LINUX_GUEST_CODE_VA, ro_view) {
            GuestStepResult::Continue => {}
            GuestStepResult::WrotePayload => wrote_ok = true,
            GuestStepResult::ExitedZero => {
                exited_ok = true;
                break;
            }
            GuestStepResult::Failed => break,
        }
        step += 1;
    }
    let _ = sys.sys_mem_unmap(self_sp, GUEST_SCRATCH_VA, 1);
    if wrote_ok && exited_ok && exits >= 4 && st.tls == expected_tls {
        bp.report_linux_guest_ok = 1;
        true
    } else {
        false
    }
}

#[no_mangle]
#[link_section = ".text.boot"]
pub extern "C" fn _start(bp_va: u64) -> ! {
    let _meta = core::hint::black_box(&g_0s_init::G_0S_COMPONENT_META);
    let bp = boot_page_mut(bp_va);
    let sys = HwSyscall;
    let self_sp = CapId(bp.cap_self_space);
    let self_th = CapId(bp.cap_self_thread);
    let ep_nvme = CapId(bp.cap_ep_main);
    let ep_gop = CapId(bp.cap_ep_aux1);
    let ep_ui = CapId(bp.cap_ep_aux2);
    let ep_respawn = CapId(bp.cap_ep_aux3);
    let mut mask = 0u64;

    // ── Oracle 1: REAL EL0 hardware Data Abort on kernel HHDM read ──────────────────────
    let (ns0, tk0, _freq) = HwSyscall::clock_now_raw();
    let mut o1 = false;
    if let Ok(probe_th) = sys.sys_thread_create(
        self_sp,
        CapId(bp.cap_extra1),
        probe_read_u64 as *const () as usize as u64,
        USER_STACK_BASE + 8192,
        bp.hhdm_probe_va,
        15,
    ) {
        if sys.sys_thread_ctrl(probe_th, ThreadCtrlOp::Start, 0).is_ok() {
            let _ = sys.sys_yield();
            if let Ok((_pc, far, _cause)) = HwSyscall::read_fault_regs(probe_th) {
                bp.report_probe_far = far;
                o1 = far == bp.hhdm_probe_va;
            }
            let _ = sys.sys_thread_ctrl(probe_th, ThreadCtrlOp::Kill, 0);
        }
    }
    let (ns1, tk1, _) = HwSyscall::clock_now_raw();
    bp.report_oracle_ticks[0] = tk1.saturating_sub(tk0);
    bp.report_oracle_ns[0] = ns1.saturating_sub(ns0);
    if o1 {
        mask |= 1 << 0;
    }

    // ── Oracle 2: REAL EL0 W^X enforcement via SVC #0 MemMap(WRITE|EXEC) ────────────────
    let (ns0, tk0, _) = HwSyscall::clock_now_raw();
    let wx = CapRights::READ.union(CapRights::WRITE).union(CapRights::EXEC);
    let o2 = sys.sys_mem_map(self_sp, CapId(bp.cap_mem7), WX_TEST_VA, wx)
        == Err(SysError::InvalidRights);
    let (ns1, tk1, _) = HwSyscall::clock_now_raw();
    bp.report_oracle_ticks[1] = tk1.saturating_sub(tk0);
    bp.report_oracle_ns[1] = ns1.saturating_sub(ns0);
    if o2 {
        mask |= 1 << 1;
    }

    // ── Oracle 3: Forged cap + CapDerive/CapRevoke CDT + Notify/Wait syscalls ───────────
    let (ns0, tk0, _) = HwSyscall::clock_now_raw();
    let forged_ok = sys.sys_mem_dma_addr(CapId(0xDEAD_BEEF)) == Err(SysError::InvalidCap);
    let mut cdt_ok = false;
    let ro_dma = CapRights::READ.union(CapRights::DMA);
    if let Ok(d1) = sys.sys_cap_derive(CapId(bp.cap_mem7), 200, ro_dma) {
        if let Ok(d2) = sys.sys_cap_derive(d1, 201, CapRights::DMA) {
            if sys.sys_cap_revoke(d1).is_ok() {
                cdt_ok = sys.sys_mem_dma_addr(d1) == Err(SysError::InvalidCap)
                    && sys.sys_mem_dma_addr(d2) == Err(SysError::InvalidCap);
            }
        }
    }
    let notify_ok = sys.sys_notify(CapId(bp.cap_notify), 0xA5).is_ok()
        && sys.sys_wait(CapId(bp.cap_notify), 0) == Ok(0xA5);
    let o3 = forged_ok && cdt_ok && notify_ok;
    let (ns1, tk1, _) = HwSyscall::clock_now_raw();
    bp.report_oracle_ticks[2] = tk1.saturating_sub(tk0);
    bp.report_oracle_ns[2] = ns1.saturating_sub(ns0);
    if o3 {
        mask |= 1 << 2;
    }

    // ── Oracle 4: REAL 40-iteration cross-Space EL0 IPC round-trip + DoS immunity ───────
    const IPC_ITERS: u64 = 40;
    let ping = g_0s_bus::ipc_regs([opcode::PING, 0, 0, 0, 0, 0]);
    let _ = sys.sys_ipc_call(ep_gop, ping, 0); // Warmup
    let (ns0, tk0, _) = HwSyscall::clock_now_raw();
    let mut ipc_ok = true;
    let mut it = 0u64;
    while it < IPC_ITERS {
        match sys.sys_ipc_call(ep_gop, ping, 0) {
            Ok(rep) if rep.regs[0] == 0x504F_4E47 => {}
            _ => {
                ipc_ok = false;
                break;
            }
        }
        it += 1;
    }
    let (ns1, tk1, _) = HwSyscall::clock_now_raw();
    let total_ipc_ticks = tk1.saturating_sub(tk0);
    let total_ipc_ns = ns1.saturating_sub(ns0);
    bp.report_ipc_iters = IPC_ITERS;
    bp.report_ipc_ticks = total_ipc_ticks / IPC_ITERS;
    bp.report_ipc_ns = total_ipc_ns / IPC_ITERS;
    // Anti-DoS: non-blocking IPC to idle endpoint fails cleanly with Timeout; post-DoS ping succeeds.
    let timeout_ok = sys.sys_ipc_call(CapId(bp.cap_extra3), ping, 0) == Err(SysError::Timeout);
    let still_alive = matches!(sys.sys_ipc_call(ep_gop, ping, 0), Ok(r) if r.regs[0] == 0x504F_4E47);
    let o4 = ipc_ok && timeout_ok && still_alive;
    bp.report_oracle_ticks[3] = bp.report_ipc_ticks;
    bp.report_oracle_ns[3] = bp.report_ipc_ns;
    if o4 {
        mask |= 1 << 3;
    }

    // ── Real EL0 NVMe Read #1 + Oracle 5: REAL EL0 crash -> Space 5 respawn -> Read #2 ──
    let read_req = g_0s_bus::ipc_regs([opcode::BLK_READ, 0, 0, 0, 0, 0]);
    let mut crc1 = 0u64;
    let mut magic1 = false;
    if let Ok(rep1) = sys.sys_ipc_call(ep_nvme, read_req, 0) {
        magic1 = rep1.regs[0] == 1 && rep1.regs[1] == 1;
        crc1 = rep1.regs[2];
        let slo = rep1.regs[3].to_le_bytes();
        let shi = rep1.regs[4].to_le_bytes();
        bp.report_nvme_serial[0..8].copy_from_slice(&slo);
        bp.report_nvme_serial[8..16].copy_from_slice(&shi);
        bp.report_nvme_crc32c = crc1;
    }

    let (ns0, tk0, _) = HwSyscall::clock_now_raw();
    let crash_req = g_0s_bus::ipc_regs([opcode::BLK_INJECT_CRASH, 0, 0, 0, 0, 0]);
    let crash_detected = sys.sys_ipc_call(ep_nvme, crash_req, 0) == Err(SysError::PeerDead);
    let mut fault_verified = false;
    if let Ok((fpc, ffar, _fcause)) = HwSyscall::read_fault_regs(CapId(bp.cap_extra0)) {
        bp.report_fault_pc = fpc;
        bp.report_fault_far = ffar;
        fault_verified = fpc != 0 && ffar == 0x9000;
    }
    let _ = sys.sys_thread_ctrl(CapId(bp.cap_extra0), ThreadCtrlOp::Kill, 0);

    let mut crc2 = 0u64;
    let mut magic2 = false;
    if crash_detected && respawn_drv_nvme(&sys, bp).is_some() {
        if let Ok(rep2) = sys.sys_ipc_call(ep_respawn, read_req, 0) {
            magic2 = rep2.regs[0] == 1 && rep2.regs[1] == 1;
            crc2 = rep2.regs[2];
            bp.report_nvme_crc32c_respawn = crc2;
        }
    }
    let (ns1, tk1, _) = HwSyscall::clock_now_raw();
    let restart_ns = ns1.saturating_sub(ns0);
    let restart_us = (restart_ns / 1000).max(1);
    bp.report_restart_us = restart_us;
    bp.report_oracle_ticks[4] = tk1.saturating_sub(tk0);
    bp.report_oracle_ns[4] = restart_ns;
    bp.report_nvme_magic_ok = if magic1 && magic2 { 1 } else { 0 };
    let o5 = crash_detected && fault_verified && magic1 && magic2 && crc1 != 0 && crc1 == crc2 && restart_us < 5000;
    if o5 {
        mask |= 1 << 4;
    }

    // ── Real EL0 `ui-sbm` (`sbm-gfx`) render -> `drv-gop` blit ─────────────────────────
    let ui_req = g_0s_bus::ipc_regs([opcode::UI_RENDER_FRAME, 0, 0, 0, 0, 0]);
    if let Ok(ui_rep) = sys.sys_ipc_call(ep_ui, ui_req, 0) {
        if ui_rep.regs[0] == 1 && ui_rep.regs[1] != 0 && ui_rep.regs[1] == ui_rep.regs[2] {
            bp.report_ui_fb_crc32c = ui_rep.regs[1];
        }
    }

    // ── Oracle 6: OTA trial crash-log header CRC32C seal + verify ───────────────────────
    let (ns0, tk0, _) = HwSyscall::clock_now_raw();
    let mut hdr = CrashLogHeader::new(bp.boot_id);
    let sample = b"{\"event\":\"trial_rollback_check\",\"status\":\"ok\"}\n";
    hdr.seal(sample);
    let o6 = hdr.validate(sample);
    let (ns1, tk1, _) = HwSyscall::clock_now_raw();
    bp.report_oracle_ticks[5] = tk1.saturating_sub(tk0);
    bp.report_oracle_ns[5] = ns1.saturating_sub(ns0);
    if o6 {
        mask |= 1 << 5;
    }

    if !probe_v2_syscalls(&sys, bp) || !probe_linux_el0_guest(&sys, bp) {
        mask = 0;
    }

    bp.report_oracles_mask = mask;
    let _ = sys.sys_thread_ctrl(self_th, ThreadCtrlOp::SysReset, 0);
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
