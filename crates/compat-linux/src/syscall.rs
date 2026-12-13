pub use crate::abi::*;
pub use crate::process::LinuxProcess;
use g_0s_abi::{CapRights, RestrictedReason, RestrictedState, WaitItem, CAP_NONE};

impl LinuxProcess {
    fn ret_resume(&self, state: &mut RestrictedState, val: i64) -> DispatchAction {
        self.arch.set_return(state, val);
        DispatchAction::Resume
    }

    pub fn dispatch_restricted(&mut self, state: &mut RestrictedState, reason: RestrictedReason) -> DispatchAction {
        match reason {
            RestrictedReason::Kick => return DispatchAction::Yield,
            RestrictedReason::Exception => {
                return DispatchAction::Fault {
                    trap_code: state.trap_code,
                    trap_addr: state.trap_addr,
                };
            }
            RestrictedReason::IoFault => {
                return DispatchAction::IoFault { trap_addr: state.trap_addr };
            }
            RestrictedReason::Syscall => {}
        }

        let nr = self.arch.syscall_nr(state);
        let args = self.arch.syscall_args(state);
        let Some(sc) = self.arch.decode_syscall(nr) else {
            return self.ret_resume(state, -errno::ENOSYS);
        };

        match sc {
            LinuxSyscall::Read => self.handle_rw(state, args, false),
            LinuxSyscall::Write => self.handle_rw(state, args, true),
            LinuxSyscall::OpenAt => {
                if args[1] == 0 {
                    return self.ret_resume(state, -errno::EFAULT);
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
                    self.ret_resume(state, -errno::EBADF)
                } else {
                    self.fds[fd] = FdEntry::EMPTY;
                    self.ret_resume(state, 0)
                }
            }
            LinuxSyscall::Brk => {
                let req = args[0];
                if req != 0 && req >= self.heap_base && req <= self.heap_limit {
                    self.heap_cur = req;
                }
                self.ret_resume(state, self.heap_cur as i64)
            }
            LinuxSyscall::Mmap => self.handle_mmap(state, args),
            LinuxSyscall::Munmap => self.handle_munmap(state, args),
            LinuxSyscall::Futex => {
                let (uaddr, op, val, timeout_ptr) = (args[0], args[1] as u32, args[2], args[3]);
                if uaddr == 0 || (uaddr & 3) != 0 {
                    return self.ret_resume(state, -errno::EINVAL);
                }
                if self.futex_notify_cap == CAP_NONE {
                    return self.ret_resume(state, -errno::ENOSYS);
                }
                DispatchAction::WaitMany {
                    item: WaitItem { cap: self.futex_notify_cap, mask: (uaddr as u32) | 1, observed: val },
                    uaddr,
                    op,
                    timeout_ptr,
                }
            }
            LinuxSyscall::ClockGettime => {
                let (clock_id, out_ptr) = (args[0], args[1]);
                if out_ptr == 0 {
                    return self.ret_resume(state, -errno::EFAULT);
                }
                if !matches!(clock_id, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME) {
                    return self.ret_resume(state, -errno::EINVAL);
                }
                DispatchAction::ClockNow { clock_id, out_ptr }
            }
            LinuxSyscall::Uname => {
                if args[0] == 0 {
                    return self.ret_resume(state, -errno::EFAULT);
                }
                self.arch.set_return(state, 0);
                DispatchAction::WriteUname { out_ptr: args[0], arch: self.arch }
            }
            LinuxSyscall::Getpid | LinuxSyscall::Gettid => self.ret_resume(state, self.pid as i64),
            LinuxSyscall::Getuid
            | LinuxSyscall::Geteuid
            | LinuxSyscall::Getgid
            | LinuxSyscall::Getegid => self.ret_resume(state, 0),
            LinuxSyscall::SetRobustList => {
                if args[1] != ROBUST_LIST_HEAD_SIZE {
                    return self.ret_resume(state, -errno::EINVAL);
                }
                self.robust_list_head = args[0];
                self.ret_resume(state, 0)
            }
            LinuxSyscall::Readv => self.handle_rwv(state, args, false),
            LinuxSyscall::Writev => self.handle_rwv(state, args, true),
            LinuxSyscall::Mprotect => self.handle_mprotect(state, args),
            LinuxSyscall::ArchPrctl => self.handle_arch_prctl(state, args),
            LinuxSyscall::ExitGroup => {
                let code = args[0] as i32;
                self.exited = true;
                self.exit_code = code;
                self.arch.set_return(state, 0);
                DispatchAction::Exit { code }
            }
            LinuxSyscall::Ioctl => self.handle_ioctl(state, args),
            LinuxSyscall::Fcntl => self.handle_fcntl(state, args),
            LinuxSyscall::Fstat => self.handle_fstat(state, args),
            LinuxSyscall::Statx => self.handle_statx(state, args),
            LinuxSyscall::Getdents64 => self.handle_getdents64(state, args),
            LinuxSyscall::Pipe2 => self.handle_pipe2(state, args),
            LinuxSyscall::Dup3 => self.handle_dup3(state, args),
            LinuxSyscall::RtSigaction => self.handle_rt_sigaction(state, args),
            LinuxSyscall::RtSigprocmask => self.handle_rt_sigprocmask(state, args),
            LinuxSyscall::SetTidAddress => {
                self.clear_child_tid = args[0];
                self.ret_resume(state, self.pid as i64)
            }
            LinuxSyscall::Prlimit64 => self.handle_prlimit64(state, args),
            LinuxSyscall::Getrandom => self.handle_getrandom(state, args),
            LinuxSyscall::Nanosleep => {
                if args[0] == 0 {
                    return self.ret_resume(state, -errno::EFAULT);
                }
                DispatchAction::Nanosleep { req_ptr: args[0], rem_ptr: args[1] }
            }
        }
    }

    fn handle_rw(&mut self, state: &mut RestrictedState, args: [u64; 6], is_write: bool) -> DispatchAction {
        let (fd, buf_ptr, len) = (args[0] as usize, args[1], args[2] as usize);
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            return self.ret_resume(state, -errno::EBADF);
        };
        let need = if is_write { CapRights::WRITE } else { CapRights::READ };
        if !entry.rights.contains(need) {
            return self.ret_resume(state, -errno::EACCES);
        }
        if len > 0 && buf_ptr == 0 {
            return self.ret_resume(state, -errno::EFAULT);
        }
        if is_write {
            DispatchAction::WriteCap { fd: fd as u32, cap: entry.cap, buf_ptr, len }
        } else {
            DispatchAction::ReadCap { fd: fd as u32, cap: entry.cap, buf_ptr, len }
        }
    }

    fn handle_rwv(&self, state: &mut RestrictedState, args: [u64; 6], is_write: bool) -> DispatchAction {
        let (fd, iov_ptr, iovcnt_raw) = (args[0] as usize, args[1], args[2] as i64);
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            return self.ret_resume(state, -errno::EBADF);
        };
        let need = if is_write { CapRights::WRITE } else { CapRights::READ };
        if !entry.rights.contains(need) {
            return self.ret_resume(state, -errno::EACCES);
        }
        if iovcnt_raw < 0 || iovcnt_raw > MAX_IOV as i64 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        let iovcnt = iovcnt_raw as usize;
        if iovcnt == 0 {
            return self.ret_resume(state, 0);
        }
        if iov_ptr == 0 {
            return self.ret_resume(state, -errno::EFAULT);
        }
        if is_write {
            DispatchAction::WritevCap { fd: fd as u32, cap: entry.cap, iov_ptr, iovcnt }
        } else {
            DispatchAction::ReadvCap { fd: fd as u32, cap: entry.cap, iov_ptr, iovcnt }
        }
    }

    fn handle_ioctl(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let fd = args[0] as usize;
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            return self.ret_resume(state, -errno::EBADF);
        };
        if !matches!(entry.kind, FdKind::Device | FdKind::Console) {
            return self.ret_resume(state, -errno::ENOTTY);
        }
        let allowed = CapRights::READ.union(CapRights::WRITE).union(CapRights::CTRL);
        if entry.rights.intersect(allowed) == CapRights::NONE {
            return self.ret_resume(state, -errno::EACCES);
        }
        DispatchAction::IoctlCap { fd: fd as u32, cap: entry.cap, request: args[1], arg: args[2] }
    }

    fn handle_fcntl(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (fd, cmd, arg) = (args[0] as usize, args[1], args[2]);
        let Some(entry) = self.fds.get(fd).copied().filter(|f| f.active) else {
            return self.ret_resume(state, -errno::EBADF);
        };
        let ret = match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let min_fd = arg as usize;
                if min_fd >= MAX_FDS {
                    -errno::EINVAL
                } else if let Some(slot) = (min_fd..MAX_FDS).find(|&i| !self.fds[i].active) {
                    self.fds[slot] = FdEntry {
                        cloexec: cmd == F_DUPFD_CLOEXEC,
                        ..entry
                    };
                    slot as i64
                } else {
                    -errno::EMFILE
                }
            }
            F_GETFD => i64::from(entry.cloexec),
            F_SETFD => {
                self.fds[fd].cloexec = (arg & FD_CLOEXEC) != 0;
                0
            }
            F_GETFL => {
                if entry.rights.contains(CapRights::READ.union(CapRights::WRITE)) {
                    O_RDWR as i64
                } else if entry.rights.contains(CapRights::WRITE) {
                    O_WRONLY as i64
                } else {
                    O_RDONLY as i64
                }
            }
            F_SETFL => 0,
            _ => -errno::EINVAL,
        };
        self.ret_resume(state, ret)
    }

    fn handle_fstat(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (fd, out_ptr) = (args[0] as usize, args[1]);
        if out_ptr == 0 {
            return self.ret_resume(state, -errno::EFAULT);
        }
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            return self.ret_resume(state, -errno::EBADF);
        };
        self.arch.set_return(state, 0);
        DispatchAction::StatCap {
            fd: fd as u32,
            cap: entry.cap,
            kind: entry.kind,
            out_ptr,
            is_statx: false,
        }
    }

    fn handle_statx(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (dirfd, path_ptr, flags, mask, out_ptr) =
            (args[0] as i32, args[1], args[2] as u32, args[3] as u32, args[4]);
        if path_ptr == 0 || out_ptr == 0 {
            return self.ret_resume(state, -errno::EFAULT);
        }
        if (flags & AT_EMPTY_PATH) != 0 && dirfd >= 0 {
            let fd = dirfd as usize;
            let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
                return self.ret_resume(state, -errno::EBADF);
            };
            self.arch.set_return(state, 0);
            return DispatchAction::StatCap {
                fd: fd as u32,
                cap: entry.cap,
                kind: entry.kind,
                out_ptr,
                is_statx: true,
            };
        }
        DispatchAction::StatPath { dirfd, path_ptr, flags, mask, out_ptr }
    }

    fn handle_getdents64(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (fd, out_ptr, count) = (args[0] as usize, args[1], args[2] as usize);
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            return self.ret_resume(state, -errno::EBADF);
        };
        if !entry.rights.contains(CapRights::READ) {
            return self.ret_resume(state, -errno::EACCES);
        }
        if out_ptr == 0 {
            return self.ret_resume(state, -errno::EFAULT);
        }
        if count == 0 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        DispatchAction::GetDents64 { fd: fd as u32, cap: entry.cap, out_ptr, count }
    }

    fn handle_pipe2(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (fds_ptr, flags) = (args[0], args[1]);
        if fds_ptr == 0 {
            return self.ret_resume(state, -errno::EFAULT);
        }
        if (flags & !(O_CLOEXEC | O_NONBLOCK)) != 0 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        if self.pipe_cap == CAP_NONE {
            return self.ret_resume(state, -errno::EPERM);
        }
        let Some(rfd) = self.fds.iter().position(|f| !f.active) else {
            return self.ret_resume(state, -errno::EMFILE);
        };
        let Some(wfd) = (rfd + 1..MAX_FDS).find(|&i| !self.fds[i].active) else {
            return self.ret_resume(state, -errno::EMFILE);
        };
        let cloexec = (flags & O_CLOEXEC) != 0;
        self.fds[rfd] = FdEntry { active: true, cap: self.pipe_cap, rights: CapRights::READ, kind: FdKind::Pipe, offset: 0, cloexec, memfs_idx: 0 };
        self.fds[wfd] = FdEntry { active: true, cap: self.pipe_cap, rights: CapRights::WRITE, kind: FdKind::Pipe, offset: 0, cloexec, memfs_idx: 0 };
        self.arch.set_return(state, 0);
        DispatchAction::PipeCreated { fds_ptr, read_fd: rfd as u32, write_fd: wfd as u32 }
    }

    fn handle_dup3(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (oldfd, newfd, flags) = (args[0] as usize, args[1] as usize, args[2]);
        if oldfd == newfd || (flags & !O_CLOEXEC) != 0 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        if oldfd >= MAX_FDS || newfd >= MAX_FDS || !self.fds[oldfd].active {
            return self.ret_resume(state, -errno::EBADF);
        }
        let mut cloned = self.fds[oldfd];
        cloned.cloexec = (flags & O_CLOEXEC) != 0;
        self.fds[newfd] = cloned;
        self.ret_resume(state, newfd as i64)
    }

    fn handle_rt_sigaction(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (sig, act_ptr, oldact_ptr, sigsetsize) = (args[0] as usize, args[1], args[2], args[3]);
        if sig == 0 || sig > MAX_SIGNALS || sig == 9 || sig == 19 || sigsetsize != 8 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        if act_ptr != 0 {
            self.sig_handlers[sig - 1] = act_ptr;
        }
        self.arch.set_return(state, 0);
        DispatchAction::SigAction { sig: sig as u32, act_ptr, oldact_ptr }
    }

    fn handle_rt_sigprocmask(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (how, set_ptr, oldset_ptr, sigsetsize) = (args[0], args[1], args[2], args[3]);
        if sigsetsize != 8 || !matches!(how, SIG_BLOCK | SIG_UNBLOCK | SIG_SETMASK) {
            return self.ret_resume(state, -errno::EINVAL);
        }
        if set_ptr == 0 && oldset_ptr == 0 {
            return self.ret_resume(state, 0);
        }
        DispatchAction::SigProcmask {
            how: how as u32,
            set_ptr,
            oldset_ptr,
            current_mask: self.sig_mask,
        }
    }

    fn handle_prlimit64(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (pid, resource, new_limit_ptr, old_limit_ptr) = (args[0], args[1] as usize, args[2], args[3]);
        if pid != 0 && pid != self.pid as u64 {
            return self.ret_resume(state, -errno::EPERM);
        }
        if resource >= RLIMIT_NLIMITS {
            return self.ret_resume(state, -errno::EINVAL);
        }
        DispatchAction::Prlimit64 { resource: resource as u32, new_limit_ptr, old_limit_ptr }
    }

    fn handle_getrandom(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (buf_ptr, len, flags) = (args[0], args[1] as usize, args[2]);
        if (flags & !(GRND_NONBLOCK | GRND_RANDOM)) != 0 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        if len > 0 && buf_ptr == 0 {
            return self.ret_resume(state, -errno::EFAULT);
        }
        DispatchAction::GetRandom { buf_ptr, len, flags: flags as u32 }
    }

    fn handle_mmap(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (len_raw, prot, fd_raw) = (args[1], args[2], args[4] as i64);
        if len_raw == 0 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        let Some(len) = align_up_page(len_raw) else {
            return self.ret_resume(state, -errno::ENOMEM);
        };
        let rights = match prot_to_rights(prot) {
            Ok(r) => r,
            Err(e) => return self.ret_resume(state, e),
        };
        let backing_cap = if fd_raw >= 0 {
            let idx = fd_raw as usize;
            let Some(entry) = self.fds.get(idx).filter(|f| f.active) else {
                return self.ret_resume(state, -errno::EBADF);
            };
            if !entry.rights.contains(rights) {
                return self.ret_resume(state, -errno::EACCES);
            }
            Some(entry.cap)
        } else {
            None
        };
        let Some(slot) = self.vmas.iter_mut().find(|v| !v.active) else {
            return self.ret_resume(state, -errno::ENOMEM);
        };
        let vaddr = self.mmap_cursor;
        let Some(next) = vaddr.checked_add(len) else {
            return self.ret_resume(state, -errno::ENOMEM);
        };
        self.mmap_cursor = next;
        *slot = VmaSlot { active: true, base: vaddr, len, rights };
        self.arch.set_return(state, vaddr as i64);
        DispatchAction::MapMemory { vaddr, len, rights, backing_cap }
    }

    fn handle_munmap(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (addr, len_raw) = (args[0], args[1]);
        if len_raw == 0 || (addr & (LINUX_PAGE_SIZE - 1)) != 0 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        let Some(len) = align_up_page(len_raw) else {
            return self.ret_resume(state, -errno::EINVAL);
        };
        let Some(slot) = self.vmas.iter_mut().find(|v| v.active && v.base == addr && v.len == len) else {
            return self.ret_resume(state, -errno::EINVAL);
        };
        *slot = VmaSlot::EMPTY;
        self.arch.set_return(state, 0);
        DispatchAction::UnmapMemory { vaddr: addr, len }
    }

    fn handle_mprotect(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (addr, len_raw, prot) = (args[0], args[1], args[2]);
        let rights = match prot_to_rights(prot) {
            Ok(r) => r,
            Err(e) => return self.ret_resume(state, e),
        };
        if (addr & (LINUX_PAGE_SIZE - 1)) != 0 || len_raw == 0 {
            return self.ret_resume(state, -errno::EINVAL);
        }
        let Some(len) = align_up_page(len_raw) else {
            return self.ret_resume(state, -errno::ENOMEM);
        };
        let Some(end) = addr.checked_add(len) else {
            return self.ret_resume(state, -errno::ENOMEM);
        };
        let Some(idx) = self
            .vmas
            .iter()
            .position(|v| v.active && addr >= v.base && end <= v.base.saturating_add(v.len))
        else {
            return self.ret_resume(state, -errno::ENOMEM);
        };
        let orig = self.vmas[idx];
        let orig_end = orig.base + orig.len;
        let need_extra = usize::from(addr > orig.base) + usize::from(end < orig_end);
        if self.vmas.iter().filter(|v| !v.active).count() < need_extra {
            return self.ret_resume(state, -errno::ENOMEM);
        }
        self.vmas[idx] = VmaSlot { active: true, base: addr, len, rights };
        if addr > orig.base {
            if let Some(slot) = self.vmas.iter_mut().find(|v| !v.active) {
                *slot = VmaSlot { active: true, base: orig.base, len: addr - orig.base, rights: orig.rights };
            }
        }
        if end < orig_end {
            if let Some(slot) = self.vmas.iter_mut().find(|v| !v.active) {
                *slot = VmaSlot { active: true, base: end, len: orig_end - end, rights: orig.rights };
            }
        }
        self.arch.set_return(state, 0);
        DispatchAction::ProtectMemory { vaddr: addr, len, rights }
    }

    fn handle_arch_prctl(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        match args[0] {
            ARCH_SET_FS => {
                state.tls = args[1];
                self.ret_resume(state, 0)
            }
            ARCH_GET_FS => {
                if args[1] == 0 {
                    return self.ret_resume(state, -errno::EFAULT);
                }
                self.arch.set_return(state, 0);
                DispatchAction::WriteTls { out_ptr: args[1], tls: state.tls }
            }
            _ => self.ret_resume(state, -errno::EINVAL),
        }
    }
}
