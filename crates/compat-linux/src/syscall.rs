pub use crate::abi::*;
pub use crate::process::LinuxProcess;
use g_0s_abi::{CapRights, RestrictedReason, RestrictedState, WaitItem, CAP_NONE};

impl LinuxProcess {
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
                let (uaddr, op, val, timeout_ptr) = (args[0], args[1] as u32, args[2], args[3]);
                if uaddr == 0 || (uaddr & 3) != 0 {
                    self.arch.set_return(state, -errno::EINVAL);
                    return DispatchAction::Resume;
                }
                if self.futex_notify_cap == CAP_NONE {
                    self.arch.set_return(state, -errno::ENOSYS);
                    return DispatchAction::Resume;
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
                if args[0] == 0 {
                    self.arch.set_return(state, -errno::EFAULT);
                    return DispatchAction::Resume;
                }
                self.arch.set_return(state, 0);
                DispatchAction::WriteUname { out_ptr: args[0], arch: self.arch }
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
                self.arch.set_return(state, self.pid as i64);
                DispatchAction::Resume
            }
            LinuxSyscall::Prlimit64 => self.handle_prlimit64(state, args),
            LinuxSyscall::Getrandom => self.handle_getrandom(state, args),
            LinuxSyscall::Nanosleep => {
                if args[0] == 0 {
                    self.arch.set_return(state, -errno::EFAULT);
                    return DispatchAction::Resume;
                }
                DispatchAction::Nanosleep { req_ptr: args[0], rem_ptr: args[1] }
            }
        }
    }

    fn handle_rw(&mut self, state: &mut RestrictedState, args: [u64; 6], is_write: bool) -> DispatchAction {
        let (fd, buf_ptr, len) = (args[0] as usize, args[1], args[2] as usize);
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            self.arch.set_return(state, -errno::EBADF);
            return DispatchAction::Resume;
        };
        let need = if is_write { CapRights::WRITE } else { CapRights::READ };
        if !entry.rights.contains(need) {
            self.arch.set_return(state, -errno::EACCES);
            return DispatchAction::Resume;
        }
        if len > 0 && buf_ptr == 0 {
            self.arch.set_return(state, -errno::EFAULT);
            return DispatchAction::Resume;
        }
        if is_write {
            DispatchAction::WriteCap { fd: fd as u32, cap: entry.cap, buf_ptr, len }
        } else {
            DispatchAction::ReadCap { fd: fd as u32, cap: entry.cap, buf_ptr, len }
        }
    }

    fn handle_ioctl(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let fd = args[0] as usize;
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            self.arch.set_return(state, -errno::EBADF);
            return DispatchAction::Resume;
        };
        if !matches!(entry.kind, FdKind::Device | FdKind::Console) {
            self.arch.set_return(state, -errno::ENOTTY);
            return DispatchAction::Resume;
        }
        let allowed = CapRights::READ.union(CapRights::WRITE).union(CapRights::CTRL);
        if entry.rights.intersect(allowed) == CapRights::NONE {
            self.arch.set_return(state, -errno::EACCES);
            return DispatchAction::Resume;
        }
        DispatchAction::IoctlCap { fd: fd as u32, cap: entry.cap, request: args[1], arg: args[2] }
    }

    fn handle_fcntl(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (fd, cmd, arg) = (args[0] as usize, args[1], args[2]);
        let Some(entry) = self.fds.get(fd).copied().filter(|f| f.active) else {
            self.arch.set_return(state, -errno::EBADF);
            return DispatchAction::Resume;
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
        self.arch.set_return(state, ret);
        DispatchAction::Resume
    }

    fn handle_fstat(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (fd, out_ptr) = (args[0] as usize, args[1]);
        if out_ptr == 0 {
            self.arch.set_return(state, -errno::EFAULT);
            return DispatchAction::Resume;
        }
        let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
            self.arch.set_return(state, -errno::EBADF);
            return DispatchAction::Resume;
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
            self.arch.set_return(state, -errno::EFAULT);
            return DispatchAction::Resume;
        }
        if (flags & AT_EMPTY_PATH) != 0 && dirfd >= 0 {
            let fd = dirfd as usize;
            let Some(entry) = self.fds.get(fd).filter(|f| f.active) else {
                self.arch.set_return(state, -errno::EBADF);
                return DispatchAction::Resume;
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
            self.arch.set_return(state, -errno::EBADF);
            return DispatchAction::Resume;
        };
        if !entry.rights.contains(CapRights::READ) {
            self.arch.set_return(state, -errno::EACCES);
            return DispatchAction::Resume;
        }
        if out_ptr == 0 {
            self.arch.set_return(state, -errno::EFAULT);
            return DispatchAction::Resume;
        }
        if count == 0 {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        DispatchAction::GetDents64 { fd: fd as u32, cap: entry.cap, out_ptr, count }
    }

    fn handle_pipe2(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (fds_ptr, flags) = (args[0], args[1]);
        if fds_ptr == 0 {
            self.arch.set_return(state, -errno::EFAULT);
            return DispatchAction::Resume;
        }
        if (flags & !(O_CLOEXEC | O_NONBLOCK)) != 0 {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        if self.pipe_cap == CAP_NONE {
            self.arch.set_return(state, -errno::EPERM);
            return DispatchAction::Resume;
        }
        let Some(rfd) = self.fds.iter().position(|f| !f.active) else {
            self.arch.set_return(state, -errno::EMFILE);
            return DispatchAction::Resume;
        };
        let Some(wfd) = (rfd + 1..MAX_FDS).find(|&i| !self.fds[i].active) else {
            self.arch.set_return(state, -errno::EMFILE);
            return DispatchAction::Resume;
        };
        let cloexec = (flags & O_CLOEXEC) != 0;
        self.fds[rfd] = FdEntry { active: true, cap: self.pipe_cap, rights: CapRights::READ, kind: FdKind::Pipe, offset: 0, cloexec };
        self.fds[wfd] = FdEntry { active: true, cap: self.pipe_cap, rights: CapRights::WRITE, kind: FdKind::Pipe, offset: 0, cloexec };
        self.arch.set_return(state, 0);
        DispatchAction::PipeCreated { fds_ptr, read_fd: rfd as u32, write_fd: wfd as u32 }
    }

    fn handle_dup3(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (oldfd, newfd, flags) = (args[0] as usize, args[1] as usize, args[2]);
        if oldfd == newfd || (flags & !O_CLOEXEC) != 0 {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        if oldfd >= MAX_FDS || newfd >= MAX_FDS || !self.fds[oldfd].active {
            self.arch.set_return(state, -errno::EBADF);
            return DispatchAction::Resume;
        }
        let mut cloned = self.fds[oldfd];
        cloned.cloexec = (flags & O_CLOEXEC) != 0;
        self.fds[newfd] = cloned;
        self.arch.set_return(state, newfd as i64);
        DispatchAction::Resume
    }

    fn handle_rt_sigaction(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (sig, act_ptr, oldact_ptr, sigsetsize) = (args[0] as usize, args[1], args[2], args[3]);
        if sig == 0 || sig > MAX_SIGNALS || sig == 9 || sig == 19 || sigsetsize != 8 {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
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
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        if set_ptr == 0 && oldset_ptr == 0 {
            self.arch.set_return(state, 0);
            return DispatchAction::Resume;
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
            self.arch.set_return(state, -errno::EPERM);
            return DispatchAction::Resume;
        }
        if resource >= RLIMIT_NLIMITS {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        DispatchAction::Prlimit64 { resource: resource as u32, new_limit_ptr, old_limit_ptr }
    }

    fn handle_getrandom(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (buf_ptr, len, flags) = (args[0], args[1] as usize, args[2]);
        if (flags & !(GRND_NONBLOCK | GRND_RANDOM)) != 0 {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        if len > 0 && buf_ptr == 0 {
            self.arch.set_return(state, -errno::EFAULT);
            return DispatchAction::Resume;
        }
        DispatchAction::GetRandom { buf_ptr, len, flags: flags as u32 }
    }

    fn handle_mmap(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (len_raw, prot, fd_raw) = (args[1], args[2], args[4] as i64);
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
        *slot = VmaSlot { active: true, base: vaddr, len, rights };
        self.arch.set_return(state, vaddr as i64);
        DispatchAction::MapMemory { vaddr, len, rights, backing_cap }
    }

    fn handle_munmap(&mut self, state: &mut RestrictedState, args: [u64; 6]) -> DispatchAction {
        let (addr, len_raw) = (args[0], args[1]);
        if len_raw == 0 || (addr & (LINUX_PAGE_SIZE - 1)) != 0 {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        }
        let Some(len) = align_up_page(len_raw) else {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        };
        let Some(slot) = self.vmas.iter_mut().find(|v| v.active && v.base == addr && v.len == len) else {
            self.arch.set_return(state, -errno::EINVAL);
            return DispatchAction::Resume;
        };
        *slot = VmaSlot::EMPTY;
        self.arch.set_return(state, 0);
        DispatchAction::UnmapMemory { vaddr: addr, len }
    }
}
