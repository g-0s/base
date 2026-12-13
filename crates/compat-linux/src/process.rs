use crate::abi::{
    errno, open_flags_rights, path_has_traversal, DispatchAction, FdEntry, FdKind, GrantedPath,
    LinuxArch, VmaSlot, MAX_FDS, MAX_GRANTED_PATHS, MAX_PATH_LEN, MAX_SIGNALS, MAX_VMAS,
    O_CLOEXEC, RLIMIT_NLIMITS, SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK,
};
use g_0s_abi::{CapId, CapRights, RestrictedState, CAP_NONE};

#[derive(Clone, Debug)]
pub struct LinuxProcess {
    pub arch: LinuxArch,
    pub pid: u32,
    pub(crate) fds: [FdEntry; MAX_FDS],
    pub(crate) granted_paths: [GrantedPath; MAX_GRANTED_PATHS],
    pub(crate) vmas: [VmaSlot; MAX_VMAS],
    pub(crate) heap_base: u64,
    pub(crate) heap_cur: u64,
    pub(crate) heap_limit: u64,
    pub(crate) mmap_cursor: u64,
    pub(crate) futex_notify_cap: CapId,
    pub(crate) pipe_cap: CapId,
    pub(crate) clear_child_tid: u64,
    pub(crate) sig_mask: u64,
    pub(crate) sig_handlers: [u64; MAX_SIGNALS],
    pub(crate) rlimits: [(u64, u64); RLIMIT_NLIMITS],
    pub(crate) exited: bool,
    pub(crate) exit_code: i32,
}

impl LinuxProcess {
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
            pipe_cap: CAP_NONE,
            clear_child_tid: 0,
            sig_mask: 0,
            sig_handlers: [0; MAX_SIGNALS],
            rlimits: [(MAX_FDS as u64, MAX_FDS as u64); RLIMIT_NLIMITS],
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
    pub const fn clear_child_tid(&self) -> u64 {
        self.clear_child_tid
    }
    pub const fn sig_mask(&self) -> u64 {
        self.sig_mask
    }
    pub fn rlimit(&self, resource: usize) -> Option<(u64, u64)> {
        self.rlimits.get(resource).copied()
    }
    pub fn fd(&self, fd: usize) -> Option<&FdEntry> {
        self.fds.get(fd).filter(|e| e.active)
    }

    pub fn grant_pipe_cap(&mut self, cap: CapId) -> Result<(), i64> {
        if cap == CAP_NONE {
            return Err(-errno::EINVAL);
        }
        self.pipe_cap = cap;
        Ok(())
    }

    pub fn grant_fd(&mut self, fd: usize, cap: CapId, rights: CapRights, kind: FdKind) -> Result<(), i64> {
        if cap == CAP_NONE || fd >= MAX_FDS {
            return Err(-errno::EINVAL);
        }
        self.fds[fd] = FdEntry {
            active: true,
            cap,
            rights,
            kind,
            offset: 0,
            cloexec: false,
        };
        Ok(())
    }

    pub fn grant_path(&mut self, path: &[u8], cap: CapId, rights: CapRights, kind: FdKind) -> Result<(), i64> {
        if cap == CAP_NONE || path.len() > MAX_PATH_LEN || path_has_traversal(path) {
            return Err(-errno::EINVAL);
        }
        let slot = self.granted_paths.iter_mut().find(|g| !g.active).ok_or(-errno::ENOMEM)?;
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
        let fd_idx = self.fds.iter().position(|f| !f.active).ok_or(-errno::EMFILE)?;
        self.fds[fd_idx] = FdEntry {
            active: true,
            cap: granted.cap,
            rights: granted.rights.intersect(req_rights),
            kind: granted.kind,
            offset: 0,
            cloexec: (flags & O_CLOEXEC) != 0,
        };
        Ok(fd_idx as u32)
    }

    pub fn complete_openat(&mut self, state: &mut RestrictedState, path: &[u8], flags: u64) -> DispatchAction {
        match self.open_granted_path(path, flags) {
            Ok(fd) => self.arch.set_return(state, fd as i64),
            Err(neg_err) => self.arch.set_return(state, neg_err),
        }
        DispatchAction::Resume
    }

    pub fn complete_statx(&mut self, state: &mut RestrictedState, path: &[u8], out_ptr: u64) -> DispatchAction {
        if path_has_traversal(path) {
            self.arch.set_return(state, -errno::EACCES);
            return DispatchAction::Resume;
        }
        let Some(granted) = self.granted_paths.iter().find(|g| g.matches(path)) else {
            self.arch.set_return(state, -errno::ENOENT);
            return DispatchAction::Resume;
        };
        self.arch.set_return(state, 0);
        DispatchAction::StatCap {
            fd: u32::MAX,
            cap: granted.cap,
            kind: granted.kind,
            out_ptr,
            is_statx: true,
        }
    }

    pub fn complete_sigprocmask(
        &mut self,
        state: &mut RestrictedState,
        how: u32,
        new_set: Option<u64>,
    ) -> u64 {
        let old = self.sig_mask;
        let unmaskable = (1u64 << 8) | (1u64 << 18); // SIGKILL(9), SIGSTOP(19)
        if let Some(set) = new_set {
            let masked = set & !unmaskable;
            match how as u64 {
                SIG_BLOCK => self.sig_mask |= masked,
                SIG_UNBLOCK => self.sig_mask &= !masked,
                SIG_SETMASK => self.sig_mask = masked,
                _ => {
                    self.arch.set_return(state, -errno::EINVAL);
                    return old;
                }
            }
        }
        self.arch.set_return(state, 0);
        old
    }

    pub fn complete_prlimit64(
        &mut self,
        state: &mut RestrictedState,
        resource: u32,
        new_limit: Option<(u64, u64)>,
    ) {
        let idx = resource as usize;
        if idx >= RLIMIT_NLIMITS {
            self.arch.set_return(state, -errno::EINVAL);
            return;
        }
        if let Some((cur, max)) = new_limit {
            if cur > max || max > self.rlimits[idx].1 {
                self.arch.set_return(state, -errno::EPERM);
                return;
            }
            self.rlimits[idx] = (cur, max);
        }
        self.arch.set_return(state, 0);
    }
}
