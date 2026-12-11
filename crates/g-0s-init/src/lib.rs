#![no_std]
#![deny(clippy::all)]

use g_0s_abi::{
    CapId, CapRights, ComponentMeta, IpcMsg, SysError, SyscallBackend, ThreadCtrlOp, ABI_MAJOR,
    ABI_MINOR, ABI_SCHEMA_HASH, CAP_NONE, META_MAGIC,
};
use g_0s_bus::opcode;

g_0s_abi::declare_component_meta!(CapRights::CTRL.bits() | CapRights::GRANT.bits(), 64);

pub const MAX_SERVICES: usize = 16;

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
