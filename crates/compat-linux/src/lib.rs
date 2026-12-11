#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::all)]

use g_0s_abi::{CapId, CapRights, RestrictedReason, RestrictedState, WaitItem, CAP_NONE};

g_0s_abi::declare_component_meta!(
    CapRights::SEND.bits() | CapRights::RECV.bits() | CapRights::WAIT.bits(),
    256
);

pub const MAX_FDS: usize = 32;
pub const MAX_GRANTED_PATHS: usize = 16;
pub const MAX_PATH_LEN: usize = 64;
pub const MAX_VMAS: usize = 32;
pub const LINUX_PAGE_SIZE: u64 = 4096;

/// Standard Linux errno numbers (returned negated in guest syscall return register).
pub mod errno {
    pub const EPERM: i64 = 1;
    pub const ENOENT: i64 = 2;
    pub const EIO: i64 = 5;
    pub const EBADF: i64 = 9;
    pub const EAGAIN: i64 = 11;
    pub const ENOMEM: i64 = 12;
    pub const EACCES: i64 = 13;
    pub const EFAULT: i64 = 14;
    pub const EINVAL: i64 = 22;
    pub const EMFILE: i64 = 24;
    pub const ENOSYS: i64 = 38;
}

pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;

pub const O_RDONLY: u64 = 0;
pub const O_WRONLY: u64 = 1;
pub const O_RDWR: u64 = 2;
pub const O_ACCMODE: u64 = 3;
pub const O_CREAT: u64 = 0o100;
pub const O_TRUNC: u64 = 0o1000;

pub const CLOCK_REALTIME: u64 = 0;
pub const CLOCK_MONOTONIC: u64 = 1;
pub const CLOCK_BOOTTIME: u64 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxArch {
    Aarch64,
    X86_64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxSyscall {
    Read,
    Write,
    OpenAt,
    Close,
    Brk,
    Mmap,
    Munmap,
    Futex,
    ClockGettime,
    Uname,
    Getpid,
    ExitGroup,
}

impl LinuxArch {
    /// Normalizes raw architecture-specific Linux syscall numbers to canonical `LinuxSyscall`.
    pub const fn decode_syscall(self, nr: u64) -> Option<LinuxSyscall> {
        match (self, nr) {
            (Self::X86_64, 0) | (Self::Aarch64, 63) => Some(LinuxSyscall::Read),
            (Self::X86_64, 1) | (Self::Aarch64, 64) => Some(LinuxSyscall::Write),
            (Self::X86_64, 257) | (Self::Aarch64, 56) => Some(LinuxSyscall::OpenAt),
            (Self::X86_64, 3) | (Self::Aarch64, 57) => Some(LinuxSyscall::Close),
            (Self::X86_64, 12) | (Self::Aarch64, 214) => Some(LinuxSyscall::Brk),
            (Self::X86_64, 9) | (Self::Aarch64, 222) => Some(LinuxSyscall::Mmap),
            (Self::X86_64, 11) | (Self::Aarch64, 215) => Some(LinuxSyscall::Munmap),
            (Self::X86_64, 202) | (Self::Aarch64, 98) => Some(LinuxSyscall::Futex),
            (Self::X86_64, 228) | (Self::Aarch64, 113) => Some(LinuxSyscall::ClockGettime),
            (Self::X86_64, 63) | (Self::Aarch64, 160) => Some(LinuxSyscall::Uname),
            (Self::X86_64, 39) | (Self::Aarch64, 172) => Some(LinuxSyscall::Getpid),
            (Self::X86_64, 231) | (Self::Aarch64, 94) => Some(LinuxSyscall::ExitGroup),
            _ => None,
        }
    }

    pub const fn encode_syscall(self, sc: LinuxSyscall) -> u64 {
        match (self, sc) {
            (Self::X86_64, LinuxSyscall::Read) => 0,
            (Self::Aarch64, LinuxSyscall::Read) => 63,
            (Self::X86_64, LinuxSyscall::Write) => 1,
            (Self::Aarch64, LinuxSyscall::Write) => 64,
            (Self::X86_64, LinuxSyscall::OpenAt) => 257,
            (Self::Aarch64, LinuxSyscall::OpenAt) => 56,
            (Self::X86_64, LinuxSyscall::Close) => 3,
            (Self::Aarch64, LinuxSyscall::Close) => 57,
            (Self::X86_64, LinuxSyscall::Brk) => 12,
            (Self::Aarch64, LinuxSyscall::Brk) => 214,
            (Self::X86_64, LinuxSyscall::Mmap) => 9,
            (Self::Aarch64, LinuxSyscall::Mmap) => 222,
            (Self::X86_64, LinuxSyscall::Munmap) => 11,
            (Self::Aarch64, LinuxSyscall::Munmap) => 215,
            (Self::X86_64, LinuxSyscall::Futex) => 202,
            (Self::Aarch64, LinuxSyscall::Futex) => 98,
            (Self::X86_64, LinuxSyscall::ClockGettime) => 228,
            (Self::Aarch64, LinuxSyscall::ClockGettime) => 113,
            (Self::X86_64, LinuxSyscall::Uname) => 63,
            (Self::Aarch64, LinuxSyscall::Uname) => 160,
            (Self::X86_64, LinuxSyscall::Getpid) => 39,
            (Self::Aarch64, LinuxSyscall::Getpid) => 172,
            (Self::X86_64, LinuxSyscall::ExitGroup) => 231,
            (Self::Aarch64, LinuxSyscall::ExitGroup) => 94,
        }
    }

    /// Reads canonical syscall number from `RestrictedState` (`x8` on AArch64, `rax` in `regs[8]` on x86_64).
    pub const fn syscall_nr(self, state: &RestrictedState) -> u64 {
        state.regs[8]
    }

    /// Reads the 6 syscall argument registers (`x0..x5` on AArch64, `rdi/rsi/rdx/r10/r8/r9` in `regs[0..6]` on x86_64).
    pub const fn syscall_args(self, state: &RestrictedState) -> [u64; 6] {
        [
            state.regs[0],
            state.regs[1],
            state.regs[2],
            state.regs[3],
            state.regs[4],
            state.regs[5],
        ]
    }

    /// Writes syscall return value (`x0` on AArch64, `rax` in `regs[8]` on x86_64).
    pub fn set_return(self, state: &mut RestrictedState, val: i64) {
        match self {
            Self::Aarch64 => state.regs[0] = val as u64,
            Self::X86_64 => state.regs[8] = val as u64,
        }
    }

    pub const fn get_return(self, state: &RestrictedState) -> i64 {
        match self {
            Self::Aarch64 => state.regs[0] as i64,
            Self::X86_64 => state.regs[8] as i64,
        }
    }

    pub const fn machine_name(self) -> &'static [u8] {
        match self {
            Self::Aarch64 => b"aarch64",
            Self::X86_64 => b"x86_64",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdKind {
    Console,
    File,
    Pipe,
    Device,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdEntry {
    pub active: bool,
    pub cap: CapId,
    pub rights: CapRights,
    pub kind: FdKind,
    pub offset: u64,
}

impl FdEntry {
    const EMPTY: Self = Self {
        active: false,
        cap: CAP_NONE,
        rights: CapRights::NONE,
        kind: FdKind::File,
        offset: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GrantedPath {
    active: bool,
    path: [u8; MAX_PATH_LEN],
    len: usize,
    cap: CapId,
    rights: CapRights,
    kind: FdKind,
}

impl GrantedPath {
    const EMPTY: Self = Self {
        active: false,
        path: [0; MAX_PATH_LEN],
        len: 0,
        cap: CAP_NONE,
        rights: CapRights::NONE,
        kind: FdKind::File,
    };

    fn matches(&self, target: &[u8]) -> bool {
        self.active && self.len == target.len() && &self.path[..self.len] == target
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VmaSlot {
    active: bool,
    base: u64,
    len: u64,
    rights: CapRights,
}

impl VmaSlot {
    const EMPTY: Self = Self {
        active: false,
        base: 0,
        len: 0,
        rights: CapRights::NONE,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtsName {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
}

impl UtsName {
    pub fn for_arch(arch: LinuxArch) -> Self {
        fn fill(src: &[u8]) -> [u8; 65] {
            let mut out = [0u8; 65];
            let n = src.len().min(64);
            out[..n].copy_from_slice(&src[..n]);
            out
        }
        Self {
            sysname: fill(b"Linux"),
            nodename: fill(b"g-0s"),
            release: fill(b"6.6.0-g0s"),
            version: fill(b"#1 SMP g-0s compat-linux"),
            machine: fill(arch.machine_name()),
        }
    }
}

/// Action returned by `LinuxProcess::dispatch_restricted` for the userspace supervisor loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchAction {
    Resume,
    ReadCap {
        fd: u32,
        cap: CapId,
        buf_ptr: u64,
        len: usize,
    },
    WriteCap {
        fd: u32,
        cap: CapId,
        buf_ptr: u64,
        len: usize,
    },
    OpenPath {
        dirfd: i32,
        path_ptr: u64,
        flags: u64,
        mode: u64,
    },
    MapMemory {
        vaddr: u64,
        len: u64,
        rights: CapRights,
        backing_cap: Option<CapId>,
    },
    UnmapMemory {
        vaddr: u64,
        len: u64,
    },
    WaitMany {
        item: WaitItem,
        uaddr: u64,
        op: u32,
        timeout_ptr: u64,
    },
    ClockNow {
        clock_id: u64,
        out_ptr: u64,
    },
    WriteUname {
        out_ptr: u64,
        arch: LinuxArch,
    },
    Yield,
    Fault {
        trap_code: u64,
        trap_addr: u64,
    },
    IoFault {
        trap_addr: u64,
    },
    Exit {
        code: i32,
    },
}

fn path_has_traversal(path: &[u8]) -> bool {
    if path.is_empty() || path[0] != b'/' {
        return true;
    }
    let mut i = 0usize;
    while i < path.len() {
        if path[i] == 0 {
            return true;
        }
        if path[i] == b'.'
            && i + 1 < path.len()
            && path[i + 1] == b'.'
            && (i == 0 || path[i - 1] == b'/')
            && (i + 2 == path.len() || path[i + 2] == b'/')
        {
            return true;
        }
        i += 1;
    }
    false
}

fn prot_to_rights(prot: u64) -> Result<CapRights, i64> {
    if (prot & !(PROT_READ | PROT_WRITE | PROT_EXEC)) != 0 {
        return Err(-errno::EINVAL);
    }
    let mut r = CapRights::NONE;
    if (prot & PROT_READ) != 0 {
        r = r.union(CapRights::READ);
    }
    if (prot & PROT_WRITE) != 0 {
        r = r.union(CapRights::WRITE);
    }
    if (prot & PROT_EXEC) != 0 {
        r = r.union(CapRights::EXEC);
    }
    if r.violates_wx() {
        return Err(-errno::EACCES);
    }
    Ok(r)
}

fn open_flags_rights(flags: u64) -> CapRights {
    let mut r = match flags & O_ACCMODE {
        O_WRONLY => CapRights::WRITE,
        O_RDWR => CapRights::READ.union(CapRights::WRITE),
        _ => CapRights::READ,
    };
    if (flags & (O_CREAT | O_TRUNC)) != 0 {
        r = r.union(CapRights::WRITE);
    }
    r
}

fn align_up_page(v: u64) -> Option<u64> {
    v.checked_add(LINUX_PAGE_SIZE - 1)
        .map(|x| x & !(LINUX_PAGE_SIZE - 1))
}

/// Zero-ambient-authority capability-backed Linux process state machine.
#[derive(Clone, Debug)]
pub struct LinuxProcess {
    pub arch: LinuxArch,
    pub pid: u32,
    fds: [FdEntry; MAX_FDS],
    granted_paths: [GrantedPath; MAX_GRANTED_PATHS],
    vmas: [VmaSlot; MAX_VMAS],
    heap_base: u64,
    heap_cur: u64,
    heap_limit: u64,
    mmap_cursor: u64,
    futex_notify_cap: CapId,
    exited: bool,
    exit_code: i32,
}

impl LinuxProcess {
    /// Creates a new process with ZERO open FDs and ZERO granted paths (zero ambient authority).
    pub const fn new(
        arch: LinuxArch,
        pid: u32,
        heap_base: u64,
        heap_limit: u64,
        mmap_base: u64,
        futex_notify_cap: CapId,
    ) -> Self {
        Self {
            arch,
            pid,
            fds: [FdEntry::EMPTY; MAX_FDS],
            granted_paths: [GrantedPath::EMPTY; MAX_GRANTED_PATHS],
            vmas: [VmaSlot::EMPTY; MAX_VMAS],
            heap_base,
            heap_cur: heap_base,
            heap_limit,
            mmap_cursor: mmap_base,
            futex_notify_cap,
            exited: false,
            exit_code: 0,
        }
    }

    pub const fn heap_brk(&self) -> u64 {
        self.heap_cur
    }

    pub const fn has_exited(&self) -> bool {
        self.exited
    }

    pub const fn exit_code(&self) -> i32 {
        self.exit_code
    }

    pub fn fd(&self, fd: usize) -> Option<&FdEntry> {
        let entry = self.fds.get(fd)?;
        entry.active.then_some(entry)
    }

    /// Explicitly grants an open FD backed by `cap` with scoped `rights`.
    pub fn grant_fd(
        &mut self,
        fd: usize,
        cap: CapId,
        rights: CapRights,
        kind: FdKind,
    ) -> Result<(), i64> {
        if cap == CAP_NONE || fd >= MAX_FDS {
            return Err(-errno::EINVAL);
        }
        self.fds[fd] = FdEntry {
            active: true,
            cap,
            rights,
            kind,
            offset: 0,
        };
        Ok(())
    }

    /// Explicitly grants a single canonical path mapped to a capability (zero ambient filesystem).
    pub fn grant_path(
        &mut self,
        path: &[u8],
        cap: CapId,
        rights: CapRights,
        kind: FdKind,
    ) -> Result<(), i64> {
        if cap == CAP_NONE || path.len() > MAX_PATH_LEN || path_has_traversal(path) {
            return Err(-errno::EINVAL);
        }
        let slot = self
            .granted_paths
            .iter_mut()
            .find(|g| !g.active)
            .ok_or(-errno::ENOMEM)?;
        let mut buf = [0u8; MAX_PATH_LEN];
        buf[..path.len()].copy_from_slice(path);
        *slot = GrantedPath {
            active: true,
            path: buf,
            len: path.len(),
            cap,
            rights,
            kind,
        };
        Ok(())
    }

    /// Resolves `openat` strictly against the explicitly granted path table.
    /// Unmapped paths return `-ENOENT`; traversal or insufficient rights return `-EACCES`.
    pub fn open_granted_path(&mut self, path: &[u8], flags: u64) -> Result<u32, i64> {
        if path_has_traversal(path) {
            return Err(-errno::EACCES);
        }
        let granted = self
            .granted_paths
            .iter()
            .find(|g| g.matches(path))
            .copied()
            .ok_or(-errno::ENOENT)?;
        let req_rights = open_flags_rights(flags);
        if !granted.rights.contains(req_rights) {
            return Err(-errno::EACCES);
        }
        let fd_idx = self
            .fds
            .iter()
            .position(|f| !f.active)
            .ok_or(-errno::EMFILE)?;
        self.fds[fd_idx] = FdEntry {
            active: true,
            cap: granted.cap,
            rights: granted.rights.intersect(req_rights),
            kind: granted.kind,
            offset: 0,
        };
        Ok(fd_idx as u32)
    }

    /// Completes an `OpenPath` action after the supervisor copies `path` bytes from guest memory.
    pub fn complete_openat(
        &mut self,
        state: &mut RestrictedState,
        path: &[u8],
        flags: u64,
    ) -> DispatchAction {
        match self.open_granted_path(path, flags) {
            Ok(fd) => self.arch.set_return(state, fd as i64),
            Err(neg_err) => self.arch.set_return(state, neg_err),
        }
        DispatchAction::Resume
    }

    /// Core Starnix-style restricted-mode trap dispatcher.
    pub fn dispatch_restricted(
        &mut self,
        state: &mut RestrictedState,
        reason: RestrictedReason,
    ) -> DispatchAction {
        match reason {
            RestrictedReason::Kick => return DispatchAction::Yield,
            RestrictedReason::Exception => {
                return DispatchAction::Fault {
                    trap_code: state.trap_code,
                    trap_addr: state.trap_addr,
                };
            }
            RestrictedReason::IoFault => {
                return DispatchAction::IoFault {
                    trap_addr: state.trap_addr,
                };
            }
            RestrictedReason::Syscall => {}
        }

        let nr = self.arch.syscall_nr(state);
        let args = self.arch.syscall_args(state);
        let Some(sc) = self.arch.decode_syscall(nr) else {
            self.arch.set_return(state, -errno::ENOSYS);
            return DispatchAction::Resume;
        };

        match sc {
            LinuxSyscall::Read => self.handle_rw(state, args, false),
            LinuxSyscall::Write => self.handle_rw(state, args, true),
            LinuxSyscall::OpenAt => {
                if args[1] == 0 {
                    self.arch.set_return(state, -errno::EFAULT);
                    return DispatchAction::Resume;
                }
                DispatchAction::OpenPath {
                    dirfd: args[0] as i32,
                    path_ptr: args[1],
                    flags: args[2],
                    mode: args[3],
                }
            }
            LinuxSyscall::Close => {
                let fd = args[0] as usize;
                if fd >= MAX_FDS || !self.fds[fd].active {
                    self.arch.set_return(state, -errno::EBADF);
                } else {
                    self.fds[fd] = FdEntry::EMPTY;
                    self.arch.set_return(state, 0);
                }
                DispatchAction::Resume
            }
            LinuxSyscall::Brk => {
                let req = args[0];
                if req != 0 && req >= self.heap_base && req <= self.heap_limit {
                    self.heap_cur = req;
                }
                self.arch.set_return(state, self.heap_cur as i64);
                DispatchAction::Resume
            }
            LinuxSyscall::Mmap => self.handle_mmap(state, args),
            LinuxSyscall::Munmap => self.handle_munmap(state, args),
            LinuxSyscall::Futex => {
                let uaddr = args[0];
                let op = args[1] as u32;
                let val = args[2];
                let timeout_ptr = args[3];
                if uaddr == 0 || (uaddr & 3) != 0 {
                    self.arch.set_return(state, -errno::EINVAL);
                    return DispatchAction::Resume;
                }
                if self.futex_notify_cap == CAP_NONE {
                    self.arch.set_return(state, -errno::ENOSYS);
                    return DispatchAction::Resume;
                }
                DispatchAction::WaitMany {
                    item: WaitItem {
                        cap: self.futex_notify_cap,
                        mask: (uaddr as u32) | 1,
                        observed: val,
                    },
                    uaddr,
                    op,
                    timeout_ptr,
                }
            }
            LinuxSyscall::ClockGettime => {
                let clock_id = args[0];
                let out_ptr = args[1];
                if out_ptr == 0 {
                    self.arch.set_return(state, -errno::EFAULT);
                    return DispatchAction::Resume;
                }
                if !matches!(clock_id, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME) {
                    self.arch.set_return(state, -errno::EINVAL);
                    return DispatchAction::Resume;
                }
                DispatchAction::ClockNow { clock_id, out_ptr }
            }
            LinuxSyscall::Uname => {
                let out_ptr = args[0];
                if out_ptr == 0 {
                    self.arch.set_return(state, -errno::EFAULT);
                    return DispatchAction::Resume;
                }
                self.arch.set_return(state, 0);
                DispatchAction::WriteUname {
                    out_ptr,
                    arch: self.arch,
                }
            }
            LinuxSyscall::Getpid => {
                self.arch.set_return(state, self.pid as i64);
                DispatchAction::Resume
            }
            LinuxSyscall::ExitGroup => {
                let code = args[0] as i32;
                self.exited = true;
                self.exit_code = code;
                self.arch.set_return(state, 0);
                DispatchAction::Exit { code }
            }
        }
    }

    fn handle_rw(
        &mut self,
        state: &mut RestrictedState,
        args: [u64; 6],
        is_write: bool,
    ) -> DispatchAction {
        let fd = args[0] as usize;
        let buf_ptr = args[1];
        let len = args[2] as usize;
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            self.arch.set_return(state, -errno::EBADF);
            return DispatchAction::Resume;
        };
        let need = if is_write {
            CapRights::WRITE
        } else {
            CapRights::READ
        };
        if !entry.rights.contains(need) {
            self.arch.set_return(state, -errno::EACCES);
            return DispatchAction::Resume;
        }
        if len > 0 && buf_ptr == 0 {
            self.arch.set_return(state, -errno::EFAULT);
            return DispatchAction::Resume;
        }
        if is_write {
            DispatchAction::WriteCap {
                fd: fd as u32,
                cap: entry.cap,
                buf_ptr,
                len,
            }
        } else {
            DispatchAction::ReadCap {
                fd: fd as u32,
                cap: entry.cap,
                buf_ptr,
                len,
            }
        }
    }

    fn handle_mmap(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let len_raw = args[1];
        let prot = args[2];
        let fd_raw = args[4] as i64;
        if len_raw == 0 {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        let Some(len) = align_up_page(len_raw) else {
            self.arch.set_return(state, -errno::ENOMEM);
            return DispatchAction::Resume;
        };
        let rights = match prot_to_rights(prot) {
            Ok(r) => r,
            Err(e) => {
                self.arch.set_return(state, e);
                return DispatchAction::Resume;
            }
        };
        let backing_cap = if fd_raw >= 0 {
            let idx = fd_raw as usize;
            let Some(entry) = self.fds.get(idx).filter(|f| f.active) else {
                self.arch.set_return(state, -errno::EBADF);
                return DispatchAction::Resume;
            };
            if !entry.rights.contains(rights) {
                self.arch.set_return(state, -errno::EACCES);
                return DispatchAction::Resume;
            }
            Some(entry.cap)
        } else {
            None
        };

        let Some(slot) = self.vmas.iter_mut().find(|v| !v.active) else {
            self.arch.set_return(state, -errno::ENOMEM);
            return DispatchAction::Resume;
        };
        let vaddr = self.mmap_cursor;
        let Some(next) = vaddr.checked_add(len) else {
            self.arch.set_return(state, -errno::ENOMEM);
            return DispatchAction::Resume;
        };
        self.mmap_cursor = next;
        *slot = VmaSlot {
            active: true,
            base: vaddr,
            len,
            rights,
        };
        self.arch.set_return(state, vaddr as i64);
        DispatchAction::MapMemory {
            vaddr,
            len,
            rights,
            backing_cap,
        }
    }

    fn handle_munmap(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let addr = args[0];
        let len_raw = args[1];
        if len_raw == 0 || (addr & (LINUX_PAGE_SIZE - 1)) != 0 {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        let Some(len) = align_up_page(len_raw) else {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        };
        let Some(slot) = self
            .vmas
            .iter_mut()
            .find(|v| v.active && v.base == addr && v.len == len)
        else {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        };
        *slot = VmaSlot::EMPTY;
        self.arch.set_return(state, 0);
        DispatchAction::UnmapMemory { vaddr: addr, len }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_state(arch: LinuxArch, sc: LinuxSyscall, args: [u64; 6]) -> RestrictedState {
        let mut st = RestrictedState::default();
        st.regs[0..6].copy_from_slice(&args);
        st.regs[8] = arch.encode_syscall(sc);
        st
    }

    #[test]
    fn normalizes_and_dispatches_core_syscalls_on_both_arches() {
        for arch in [LinuxArch::Aarch64, LinuxArch::X86_64] {
            let mut proc =
                LinuxProcess::new(arch, 42, 0x1000_0000, 0x1010_0000, 0x2000_0000, CapId(77));
            proc.grant_fd(1, CapId(10), CapRights::WRITE, FdKind::Console)
                .expect("grant stdout");

            // getpid
            let mut st = mk_state(arch, LinuxSyscall::Getpid, [0; 6]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Resume
            );
            assert_eq!(arch.get_return(&st), 42);

            // write to granted stdout fd
            let mut st = mk_state(arch, LinuxSyscall::Write, [1, 0x4000, 12, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::WriteCap {
                    fd: 1,
                    cap: CapId(10),
                    buf_ptr: 0x4000,
                    len: 12,
                }
            );

            // brk query & grow
            let mut st = mk_state(arch, LinuxSyscall::Brk, [0; 6]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Resume
            );
            assert_eq!(arch.get_return(&st), 0x1000_0000);
            let mut st = mk_state(arch, LinuxSyscall::Brk, [0x1000_8000, 0, 0, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Resume
            );
            assert_eq!(arch.get_return(&st), 0x1000_8000);
            assert_eq!(proc.heap_brk(), 0x1000_8000);

            // mmap + munmap (rejecting W^X first)
            let mut st_wx = mk_state(
                arch,
                LinuxSyscall::Mmap,
                [0, 4096, PROT_WRITE | PROT_EXEC, 0, u64::MAX, 0],
            );
            assert_eq!(
                proc.dispatch_restricted(&mut st_wx, RestrictedReason::Syscall),
                DispatchAction::Resume
            );
            assert_eq!(arch.get_return(&st_wx), -errno::EACCES);

            let mut st_mm = mk_state(
                arch,
                LinuxSyscall::Mmap,
                [0, 4096, PROT_READ | PROT_WRITE, 0, u64::MAX, 0],
            );
            assert_eq!(
                proc.dispatch_restricted(&mut st_mm, RestrictedReason::Syscall),
                DispatchAction::MapMemory {
                    vaddr: 0x2000_0000,
                    len: 4096,
                    rights: CapRights::READ.union(CapRights::WRITE),
                    backing_cap: None,
                }
            );
            assert_eq!(arch.get_return(&st_mm), 0x2000_0000);

            let mut st_un = mk_state(arch, LinuxSyscall::Munmap, [0x2000_0000, 4096, 0, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st_un, RestrictedReason::Syscall),
                DispatchAction::UnmapMemory {
                    vaddr: 0x2000_0000,
                    len: 4096,
                }
            );

            // futex routed to WaitMany semantics
            let mut st_ftx = mk_state(arch, LinuxSyscall::Futex, [0x5000, 0, 1, 0, 0, 0]);
            match proc.dispatch_restricted(&mut st_ftx, RestrictedReason::Syscall) {
                DispatchAction::WaitMany { item, uaddr, .. } => {
                    assert_eq!(item.cap, CapId(77));
                    assert_eq!(item.observed, 1);
                    assert_eq!(uaddr, 0x5000);
                }
                other => panic!("expected WaitMany, got {other:?}"),
            }

            // clock_gettime routed to ClockNow
            let mut st_clk = mk_state(
                arch,
                LinuxSyscall::ClockGettime,
                [CLOCK_MONOTONIC, 0x6000, 0, 0, 0, 0],
            );
            assert_eq!(
                proc.dispatch_restricted(&mut st_clk, RestrictedReason::Syscall),
                DispatchAction::ClockNow {
                    clock_id: CLOCK_MONOTONIC,
                    out_ptr: 0x6000,
                }
            );

            // uname reports correct architecture
            let mut st_unm = mk_state(arch, LinuxSyscall::Uname, [0x7000, 0, 0, 0, 0, 0]);
            match proc.dispatch_restricted(&mut st_unm, RestrictedReason::Syscall) {
                DispatchAction::WriteUname { out_ptr, arch: a } => {
                    assert_eq!(out_ptr, 0x7000);
                    assert_eq!(a, arch);
                    let uts = UtsName::for_arch(a);
                    let m = arch.machine_name();
                    assert_eq!(&uts.machine[..m.len()], m);
                }
                other => panic!("expected WriteUname, got {other:?}"),
            }

            // exit_group terminates cleanly
            let mut st_ex = mk_state(arch, LinuxSyscall::ExitGroup, [7, 0, 0, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st_ex, RestrictedReason::Syscall),
                DispatchAction::Exit { code: 7 }
            );
            assert!(proc.has_exited());
            assert_eq!(proc.exit_code(), 7);
        }
    }

    #[test]
    fn enforces_zero_ambient_authority_and_denies_ungranted_paths_and_fds() {
        let arch = LinuxArch::Aarch64;
        let mut proc =
            LinuxProcess::new(arch, 100, 0x1000_0000, 0x1010_0000, 0x2000_0000, CapId(88));

        // Reading ungranted fd 0 fails with -EBADF.
        let mut st = mk_state(arch, LinuxSyscall::Read, [0, 0x4000, 16, 0, 0, 0]);
        assert_eq!(
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
            DispatchAction::Resume
        );
        assert_eq!(arch.get_return(&st), -errno::EBADF);

        // Grant only a read-only file path.
        proc.grant_path(
            b"/etc/g-0s-release",
            CapId(50),
            CapRights::READ,
            FdKind::File,
        )
        .expect("grant release path");

        // Ungranted path -> -ENOENT.
        let mut st_open = mk_state(arch, LinuxSyscall::OpenAt, [0, 0x8000, O_RDONLY, 0, 0, 0]);
        assert_eq!(
            proc.dispatch_restricted(&mut st_open, RestrictedReason::Syscall),
            DispatchAction::OpenPath {
                dirfd: 0,
                path_ptr: 0x8000,
                flags: O_RDONLY,
                mode: 0,
            }
        );
        proc.complete_openat(&mut st_open, b"/etc/shadow", O_RDONLY);
        assert_eq!(arch.get_return(&st_open), -errno::ENOENT);

        // Traversal attempt -> -EACCES.
        proc.complete_openat(&mut st_open, b"/etc/../etc/g-0s-release", O_RDONLY);
        assert_eq!(arch.get_return(&st_open), -errno::EACCES);

        // Requesting write on a read-only granted path -> -EACCES.
        proc.complete_openat(&mut st_open, b"/etc/g-0s-release", O_RDWR);
        assert_eq!(arch.get_return(&st_open), -errno::EACCES);

        // Opening granted path read-only succeeds and allocates an FD; writing to it fails with -EACCES.
        proc.complete_openat(&mut st_open, b"/etc/g-0s-release", O_RDONLY);
        let fd = arch.get_return(&st_open);
        assert!(fd >= 0);

        let mut st_wr = mk_state(arch, LinuxSyscall::Write, [fd as u64, 0x4000, 4, 0, 0, 0]);
        assert_eq!(
            proc.dispatch_restricted(&mut st_wr, RestrictedReason::Syscall),
            DispatchAction::Resume
        );
        assert_eq!(arch.get_return(&st_wr), -errno::EACCES);

        // Closing the FD succeeds; re-closing returns -EBADF.
        let mut st_cl = mk_state(arch, LinuxSyscall::Close, [fd as u64, 0, 0, 0, 0, 0]);
        assert_eq!(
            proc.dispatch_restricted(&mut st_cl, RestrictedReason::Syscall),
            DispatchAction::Resume
        );
        assert_eq!(arch.get_return(&st_cl), 0);
        let mut st_cl2 = mk_state(arch, LinuxSyscall::Close, [fd as u64, 0, 0, 0, 0, 0]);
        assert_eq!(
            proc.dispatch_restricted(&mut st_cl2, RestrictedReason::Syscall),
            DispatchAction::Resume
        );
        assert_eq!(arch.get_return(&st_cl2), -errno::EBADF);
    }
}
