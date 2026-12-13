use g_0s_abi::{CapId, CapRights, RestrictedState, WaitItem, CAP_NONE};

pub const MAX_FDS: usize = 32;
pub const MAX_GRANTED_PATHS: usize = 16;
pub const MAX_PATH_LEN: usize = 64;
pub const MAX_VMAS: usize = 32;
pub const MAX_SIGNALS: usize = 64;
pub const MAX_IOV: usize = 1024;
pub const RLIMIT_NLIMITS: usize = 16;
pub const LINUX_PAGE_SIZE: u64 = 4096;
pub const ROBUST_LIST_HEAD_SIZE: u64 = 24;

pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;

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
    pub const ENOTTY: i64 = 25;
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
pub const O_NONBLOCK: u64 = 0o4000;
pub const O_CLOEXEC: u64 = 0o200_0000;

pub const F_DUPFD: u64 = 0;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const F_DUPFD_CLOEXEC: u64 = 1030;
pub const FD_CLOEXEC: u64 = 1;

pub const AT_EMPTY_PATH: u32 = 0x1000;
pub const GRND_NONBLOCK: u64 = 0x1;
pub const GRND_RANDOM: u64 = 0x2;

pub const SIG_BLOCK: u64 = 0;
pub const SIG_UNBLOCK: u64 = 1;
pub const SIG_SETMASK: u64 = 2;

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
    Ioctl,
    Fcntl,
    Fstat,
    Statx,
    Getdents64,
    Pipe2,
    Dup3,
    RtSigaction,
    RtSigprocmask,
    SetTidAddress,
    Prlimit64,
    Getrandom,
    Nanosleep,
    Readv,
    Writev,
    Mprotect,
    ArchPrctl,
    Gettid,
    Getuid,
    Geteuid,
    Getgid,
    Getegid,
    SetRobustList,
}

const SYSCALL_TABLE: [(LinuxSyscall, u16, u16); 35] = [
    (LinuxSyscall::Read, 0, 63),
    (LinuxSyscall::Write, 1, 64),
    (LinuxSyscall::OpenAt, 257, 56),
    (LinuxSyscall::Close, 3, 57),
    (LinuxSyscall::Brk, 12, 214),
    (LinuxSyscall::Mmap, 9, 222),
    (LinuxSyscall::Munmap, 11, 215),
    (LinuxSyscall::Futex, 202, 98),
    (LinuxSyscall::ClockGettime, 228, 113),
    (LinuxSyscall::Uname, 63, 160),
    (LinuxSyscall::Getpid, 39, 172),
    (LinuxSyscall::ExitGroup, 231, 94),
    (LinuxSyscall::Ioctl, 16, 29),
    (LinuxSyscall::Fcntl, 72, 25),
    (LinuxSyscall::Fstat, 5, 80),
    (LinuxSyscall::Statx, 332, 291),
    (LinuxSyscall::Getdents64, 217, 61),
    (LinuxSyscall::Pipe2, 293, 59),
    (LinuxSyscall::Dup3, 292, 24),
    (LinuxSyscall::RtSigaction, 13, 134),
    (LinuxSyscall::RtSigprocmask, 14, 135),
    (LinuxSyscall::SetTidAddress, 218, 96),
    (LinuxSyscall::Prlimit64, 302, 261),
    (LinuxSyscall::Getrandom, 318, 278),
    (LinuxSyscall::Nanosleep, 35, 101),
    (LinuxSyscall::Readv, 19, 65),
    (LinuxSyscall::Writev, 20, 66),
    (LinuxSyscall::Mprotect, 10, 226),
    (LinuxSyscall::ArchPrctl, 158, u16::MAX),
    (LinuxSyscall::Gettid, 186, 178),
    (LinuxSyscall::Getuid, 102, 174),
    (LinuxSyscall::Geteuid, 107, 175),
    (LinuxSyscall::Getgid, 104, 176),
    (LinuxSyscall::Getegid, 108, 177),
    (LinuxSyscall::SetRobustList, 273, 99),
];

impl LinuxArch {
    pub const fn decode_syscall(self, nr: u64) -> Option<LinuxSyscall> {
        let mut i = 0usize;
        while i < SYSCALL_TABLE.len() {
            let (sc, x86, arm) = SYSCALL_TABLE[i];
            let match_nr = match self {
                Self::X86_64 => x86,
                Self::Aarch64 => arm,
            };
            if match_nr != u16::MAX && match_nr as u64 == nr {
                return Some(sc);
            }
            i += 1;
        }
        None
    }

    pub const fn encode_syscall(self, sc: LinuxSyscall) -> u64 {
        let mut i = 0usize;
        while i < SYSCALL_TABLE.len() {
            let (entry_sc, x86, arm) = SYSCALL_TABLE[i];
            if entry_sc as u8 == sc as u8 {
                let code = match self {
                    Self::X86_64 => x86,
                    Self::Aarch64 => arm,
                };
                return if code == u16::MAX {
                    u64::MAX
                } else {
                    code as u64
                };
            }
            i += 1;
        }
        u64::MAX
    }

    pub const fn syscall_nr(self, state: &RestrictedState) -> u64 {
        state.regs[8]
    }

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
    MemFs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdEntry {
    pub active: bool,
    pub cap: CapId,
    pub rights: CapRights,
    pub kind: FdKind,
    pub offset: u64,
    pub cloexec: bool,
    pub memfs_idx: u8,
}

impl FdEntry {
    pub(crate) const EMPTY: Self = Self {
        active: false,
        cap: CAP_NONE,
        rights: CapRights::NONE,
        kind: FdKind::File,
        offset: 0,
        cloexec: false,
        memfs_idx: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GrantedPath {
    pub active: bool,
    pub path: [u8; MAX_PATH_LEN],
    pub len: usize,
    pub cap: CapId,
    pub rights: CapRights,
    pub kind: FdKind,
}

impl GrantedPath {
    pub(crate) const EMPTY: Self = Self {
        active: false,
        path: [0; MAX_PATH_LEN],
        len: 0,
        cap: CAP_NONE,
        rights: CapRights::NONE,
        kind: FdKind::File,
    };

    pub(crate) fn matches(&self, target: &[u8]) -> bool {
        self.active && self.len == target.len() && &self.path[..self.len] == target
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VmaSlot {
    pub active: bool,
    pub base: u64,
    pub len: u64,
    pub rights: CapRights,
}

impl VmaSlot {
    pub(crate) const EMPTY: Self = Self {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchAction {
    Resume,
    ReadCap { fd: u32, cap: CapId, buf_ptr: u64, len: usize },
    WriteCap { fd: u32, cap: CapId, buf_ptr: u64, len: usize },
    ReadvCap { fd: u32, cap: CapId, iov_ptr: u64, iovcnt: usize },
    WritevCap { fd: u32, cap: CapId, iov_ptr: u64, iovcnt: usize },
    OpenPath { dirfd: i32, path_ptr: u64, flags: u64, mode: u64 },
    IoctlCap { fd: u32, cap: CapId, request: u64, arg: u64 },
    StatCap { fd: u32, cap: CapId, kind: FdKind, out_ptr: u64, is_statx: bool },
    StatPath { dirfd: i32, path_ptr: u64, flags: u32, mask: u32, out_ptr: u64 },
    GetDents64 { fd: u32, cap: CapId, out_ptr: u64, count: usize },
    PipeCreated { fds_ptr: u64, read_fd: u32, write_fd: u32 },
    SigAction { sig: u32, act_ptr: u64, oldact_ptr: u64 },
    SigProcmask { how: u32, set_ptr: u64, oldset_ptr: u64, current_mask: u64 },
    Prlimit64 { resource: u32, new_limit_ptr: u64, old_limit_ptr: u64 },
    GetRandom { buf_ptr: u64, len: usize, flags: u32 },
    Nanosleep { req_ptr: u64, rem_ptr: u64 },
    MapMemory { vaddr: u64, len: u64, rights: CapRights, backing_cap: Option<CapId> },
    ProtectMemory { vaddr: u64, len: u64, rights: CapRights },
    UnmapMemory { vaddr: u64, len: u64 },
    WriteTls { out_ptr: u64, tls: u64 },
    WaitMany { item: WaitItem, uaddr: u64, op: u32, timeout_ptr: u64 },
    ClockNow { clock_id: u64, out_ptr: u64 },
    WriteUname { out_ptr: u64, arch: LinuxArch },
    Yield,
    Fault { trap_code: u64, trap_addr: u64 },
    IoFault { trap_addr: u64 },
    Exit { code: i32 },
}

pub(crate) fn path_has_traversal(path: &[u8]) -> bool {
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

pub(crate) fn prot_to_rights(prot: u64) -> Result<CapRights, i64> {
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

pub(crate) fn open_flags_rights(flags: u64) -> CapRights {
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

pub(crate) fn align_up_page(v: u64) -> Option<u64> {
    v.checked_add(LINUX_PAGE_SIZE - 1)
        .map(|x| x & !(LINUX_PAGE_SIZE - 1))
}
