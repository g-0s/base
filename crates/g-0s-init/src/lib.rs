#![no_std]
#![deny(clippy::all)]

use compat_linux::{DispatchAction, LinuxProcess};
use g_0s_abi::{
    CapId, CapRights, ComponentMeta, IpcMsg, RestrictedReason, RestrictedState, SysError,
    SyscallBackend, ThreadCtrlOp, ABI_MAJOR, ABI_MINOR, ABI_SCHEMA_HASH, CAP_NONE, META_MAGIC,
};
use g_0s_bus::opcode;

g_0s_abi::declare_component_meta!(CapRights::CTRL.bits() | CapRights::GRANT.bits(), 64);

pub const MAX_SERVICES: usize = 16;
pub const LINUX_GUEST_CODE_VA: u64 = 0x0040_0000;
pub const LINUX_GUEST_PAYLOAD: &[u8; 17] = b"hello-from-linux\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Empty,
    Running,
    Faulted,
    Restarted,
    Failed,
}

#[derive(Clone, Copy, Debug)]
pub struct ManagedService {
    pub id: u16,
    pub state: ServiceState,
    pub space_cap: CapId,
    pub thread_cap: CapId,
    pub ep_cap: CapId,
    pub entry: u64,
    pub sp: u64,
    pub prio: u8,
    pub restarts: u32,
    pub max_restarts: u32,
    pub last_heartbeat_ns: u64,
    pub last_restart_us: u64,
}

impl ManagedService {
    pub const fn empty() -> Self {
        Self {
            id: 0,
            state: ServiceState::Empty,
            space_cap: CAP_NONE,
            thread_cap: CAP_NONE,
            ep_cap: CAP_NONE,
            entry: 0,
            sp: 0,
            prio: 5,
            restarts: 0,
            max_restarts: 5,
            last_heartbeat_ns: 0,
            last_restart_us: 0,
        }
    }
}

/// Validates a component's `.g-0s.meta` header before `g-0s-init` maps or launches it.
pub fn verify_component_meta(meta: &ComponentMeta) -> bool {
    meta.magic == META_MAGIC
        && meta.abi_major == ABI_MAJOR
        && meta.abi_minor >= ABI_MINOR
        && meta.abi_schema_hash == ABI_SCHEMA_HASH
}

/// Userspace Supervisor: enforces ABI hash gate, monitors heartbeats, and restarts faulted drivers in <5 ms.
pub struct Supervisor {
    pub services: [ManagedService; MAX_SERVICES],
    pub total_restarts: u32,
}

impl Supervisor {
    pub const fn new() -> Self {
        Self {
            services: [ManagedService::empty(); MAX_SERVICES],
            total_restarts: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_and_launch(
        &mut self,
        sys: &dyn SyscallBackend,
        id: u16,
        meta: &ComponentMeta,
        budget_space: CapId,
        budget_thread: CapId,
        fault_ep: CapId,
        ep_cap: CapId,
        entry: u64,
        sp: u64,
        prio: u8,
    ) -> Result<usize, SysError> {
        if !verify_component_meta(meta) {
            return Err(SysError::InvalidArg);
        }
        let mut slot = None;
        let mut i = 0;
        while i < MAX_SERVICES {
            if self.services[i].state == ServiceState::Empty {
                slot = Some(i);
                break;
            }
            i += 1;
        }
        let idx = slot.ok_or(SysError::TableFull)?;
        let space_cap = sys.sys_space_create(budget_space, fault_ep)?;
        let thread_cap =
            sys.sys_thread_create(space_cap, budget_thread, entry, sp, id as u64, prio)?;
        let _ = sys.sys_thread_ctrl(thread_cap, ThreadCtrlOp::Start, 0)?;

        self.services[idx] = ManagedService {
            id,
            state: ServiceState::Running,
            space_cap,
            thread_cap,
            ep_cap,
            entry,
            sp,
            prio,
            restarts: 0,
            max_restarts: 5,
            last_heartbeat_ns: sys.sys_clock_now(),
            last_restart_us: 0,
        };
        Ok(idx)
    }

    /// Handles a fault notification for service `idx` and revives it using fresh caller-donated budget.
    /// Returns restart latency in microseconds.
    pub fn handle_fault_and_restart(
        &mut self,
        sys: &dyn SyscallBackend,
        idx: usize,
        fresh_budget: CapId,
    ) -> Result<u64, SysError> {
        if idx >= MAX_SERVICES || self.services[idx].state == ServiceState::Empty {
            return Err(SysError::InvalidArg);
        }
        let t0 = sys.sys_clock_now();
        let svc = &mut self.services[idx];
        svc.state = ServiceState::Faulted;
        if svc.restarts >= svc.max_restarts {
            svc.state = ServiceState::Failed;
            return Err(SysError::Fault);
        }

        let _ = sys.sys_thread_ctrl(svc.thread_cap, ThreadCtrlOp::Kill, 0);
        let new_thread = sys.sys_thread_create(
            svc.space_cap,
            fresh_budget,
            svc.entry,
            svc.sp,
            svc.id as u64,
            svc.prio,
        )?;
        let _ = sys.sys_thread_ctrl(new_thread, ThreadCtrlOp::Start, 0)?;

        let dt_us = sys.sys_clock_now().saturating_sub(t0) / 1000;
        svc.thread_cap = new_thread;
        svc.restarts += 1;
        svc.last_restart_us = dt_us;
        svc.last_heartbeat_ns = sys.sys_clock_now();
        svc.state = ServiceState::Restarted;
        self.total_restarts += 1;
        Ok(dt_us)
    }

    pub fn poll_heartbeat(&mut self, sys: &dyn SyscallBackend, idx: usize) -> bool {
        if idx >= MAX_SERVICES {
            return false;
        }
        let ep = self.services[idx].ep_cap;
        if ep == CAP_NONE {
            return true;
        }
        let mut msg = IpcMsg::empty();
        msg.regs[0] = opcode::HEARTBEAT;
        if sys.sys_ipc_call(ep, msg, 1_000_000).is_ok() {
            self.services[idx].last_heartbeat_ns = sys.sys_clock_now();
            return true;
        }
        false
    }
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestStepResult {
    Continue,
    WrotePayload,
    ExitedZero,
    Failed,
}

/// Dispatches one restricted-mode exit from the EL0 Linux guest via `compat_linux::LinuxProcess`.
pub fn step_linux_guest_probe(
    proc: &mut LinuxProcess,
    state: &mut RestrictedState,
    reason: RestrictedReason,
    code_va: u64,
    ro_page: &[u8],
) -> GuestStepResult {
    match proc.dispatch_restricted(state, reason) {
        DispatchAction::Resume => GuestStepResult::Continue,
        DispatchAction::ClockNow { .. } => {
            proc.arch.set_return(state, 0);
            GuestStepResult::Continue
        }
        DispatchAction::WriteCap {
            fd: 1,
            buf_ptr,
            len,
            ..
        } => {
            if buf_ptr < code_va || len != LINUX_GUEST_PAYLOAD.len() {
                return GuestStepResult::Failed;
            }
            let off = (buf_ptr - code_va) as usize;
            let Some(end) = off.checked_add(LINUX_GUEST_PAYLOAD.len()) else {
                return GuestStepResult::Failed;
            };
            if end > ro_page.len() || &ro_page[off..end] != LINUX_GUEST_PAYLOAD {
                return GuestStepResult::Failed;
            }
            proc.arch.set_return(state, LINUX_GUEST_PAYLOAD.len() as i64);
            GuestStepResult::WrotePayload
        }
        DispatchAction::Exit { code } => {
            if code == 0 {
                GuestStepResult::ExitedZero
            } else {
                GuestStepResult::Failed
            }
        }
        _ => GuestStepResult::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use compat_linux::{FdKind, LinuxArch, LinuxSyscall, CLOCK_MONOTONIC};

    #[test]
    fn linux_guest_probe_steps_four_syscall_sequence_on_both_arches() {
        let mut ro_page = [0u8; 4096];
        ro_page[0x80..0x80 + LINUX_GUEST_PAYLOAD.len()].copy_from_slice(LINUX_GUEST_PAYLOAD);

        for arch in [LinuxArch::Aarch64, LinuxArch::X86_64] {
            let mut proc = LinuxProcess::new(arch, 1, 0x0050_0000, 0x0060_0000, 0x0060_0000, CapId(9));
            proc.grant_fd(1, CapId(9), CapRights::WRITE, FdKind::Console)
                .expect("grant stdout");
            let mut st = RestrictedState::default();

            // 1. getuid -> 0 (Continue)
            st.regs[8] = arch.encode_syscall(LinuxSyscall::Getuid);
            assert_eq!(
                step_linux_guest_probe(&mut proc, &mut st, RestrictedReason::Syscall, LINUX_GUEST_CODE_VA, &ro_page),
                GuestStepResult::Continue
            );
            assert_eq!(arch.get_return(&st), 0);

            // 2. clock_gettime(CLOCK_MONOTONIC, sp) -> 0 (Continue)
            st.regs[0] = CLOCK_MONOTONIC;
            st.regs[1] = 0x0040_1F00;
            st.regs[8] = arch.encode_syscall(LinuxSyscall::ClockGettime);
            assert_eq!(
                step_linux_guest_probe(&mut proc, &mut st, RestrictedReason::Syscall, LINUX_GUEST_CODE_VA, &ro_page),
                GuestStepResult::Continue
            );
            assert_eq!(arch.get_return(&st), 0);

            // 3. write(1, msg, 17) -> 17 (WrotePayload)
            st.regs[0] = 1;
            st.regs[1] = LINUX_GUEST_CODE_VA + 0x80;
            st.regs[2] = LINUX_GUEST_PAYLOAD.len() as u64;
            st.regs[8] = arch.encode_syscall(LinuxSyscall::Write);
            assert_eq!(
                step_linux_guest_probe(&mut proc, &mut st, RestrictedReason::Syscall, LINUX_GUEST_CODE_VA, &ro_page),
                GuestStepResult::WrotePayload
            );
            assert_eq!(arch.get_return(&st), 17);

            // 4. exit_group(0) -> ExitedZero
            st.regs[0] = (arch.get_return(&st) as u64).wrapping_sub(17);
            st.regs[8] = arch.encode_syscall(LinuxSyscall::ExitGroup);
            assert_eq!(
                step_linux_guest_probe(&mut proc, &mut st, RestrictedReason::Syscall, LINUX_GUEST_CODE_VA, &ro_page),
                GuestStepResult::ExitedZero
            );
            assert!(proc.has_exited());
            assert_eq!(proc.exit_code(), 0);
        }
    }

    #[test]
    fn linux_guest_probe_steps_write_return_and_exit_zero_on_both_arches() {
        let mut ro_page = [0u8; 4096];
        ro_page[0x40..0x40 + LINUX_GUEST_PAYLOAD.len()].copy_from_slice(LINUX_GUEST_PAYLOAD);

        for arch in [LinuxArch::Aarch64, LinuxArch::X86_64] {
            let mut proc = LinuxProcess::new(arch, 1, 0x0050_0000, 0x0060_0000, 0x0060_0000, CapId(9));
            proc.grant_fd(1, CapId(9), CapRights::WRITE, FdKind::Console)
                .expect("grant stdout");
            let mut st = RestrictedState::default();
            st.regs[0] = 1;
            st.regs[1] = LINUX_GUEST_CODE_VA + 0x40;
            st.regs[2] = LINUX_GUEST_PAYLOAD.len() as u64;
            st.regs[8] = arch.encode_syscall(LinuxSyscall::Write);

            assert_eq!(
                step_linux_guest_probe(&mut proc, &mut st, RestrictedReason::Syscall, LINUX_GUEST_CODE_VA, &ro_page),
                GuestStepResult::WrotePayload
            );
            assert_eq!(arch.get_return(&st), 17);

            // Simulate guest `sub x0, x0, #17` / `sub rax, 17; mov rdi, rax` -> exit_group(0)
            let ret_after_sub = (arch.get_return(&st) as u64).wrapping_sub(17);
            st.regs[0] = ret_after_sub;
            st.regs[8] = arch.encode_syscall(LinuxSyscall::ExitGroup);
            assert_eq!(
                step_linux_guest_probe(&mut proc, &mut st, RestrictedReason::Syscall, LINUX_GUEST_CODE_VA, &ro_page),
                GuestStepResult::ExitedZero
            );
            assert!(proc.has_exited());
            assert_eq!(proc.exit_code(), 0);
        }
    }
}
