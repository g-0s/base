#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod abi;
pub mod elf;
pub mod memfs;
pub mod process;
pub mod syscall;

use g_0s_abi::CapRights;

g_0s_abi::declare_component_meta!(
    CapRights::SEND.bits() | CapRights::RECV.bits() | CapRights::WAIT.bits(),
    256
);

pub use elf::{
    build_initial_stack, init_restricted_state, load_linux_process, materialize_segment,
    parse_and_validate_elf, ElfError, ElfType, LoadSegment, LoadedElf, ProcessSpawnSpec,
};
pub use memfs::{MemFs, MemFsEntry, MAX_MEMFS_FILES, OS_RELEASE_DATA, OS_RELEASE_PATH};
pub use syscall::{
    errno, DispatchAction, FdEntry, FdKind, LinuxArch, LinuxProcess, LinuxSyscall, UtsName,
    ARCH_GET_FS, ARCH_SET_FS, AT_EMPTY_PATH, CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME,
    F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL, GRND_NONBLOCK, GRND_RANDOM,
    LINUX_PAGE_SIZE, MAX_FDS, MAX_GRANTED_PATHS, MAX_IOV, MAX_PATH_LEN, MAX_VMAS, O_ACCMODE,
    O_CLOEXEC, O_CREAT, O_NONBLOCK, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, PROT_EXEC, PROT_READ,
    PROT_WRITE, ROBUST_LIST_HEAD_SIZE, SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::tests::build_test_elf;
    use crate::elf::{EM_AARCH64, EM_X86_64, ET_DYN};
    use g_0s_abi::{CapId, RestrictedReason, RestrictedState, CAP_NONE};

    fn mk_call(state: &mut RestrictedState, arch: LinuxArch, sc: LinuxSyscall, args: [u64; 6]) {
        state.regs[0..6].copy_from_slice(&args);
        state.regs[8] = arch.encode_syscall(sc);
    }

    #[test]
    fn e2e_loads_synthetic_elf64_and_dispatches_realistic_syscall_sequence() {
        for (machine, arch) in [
            (EM_AARCH64, LinuxArch::Aarch64),
            (EM_X86_64, LinuxArch::X86_64),
        ] {
            let elf_bytes = build_test_elf(machine, ET_DYN, false);
            let mut stack = [0u8; 4096];
            let (loaded, mut proc, mut st) = load_linux_process(
                &elf_bytes,
                &mut stack,
                &ProcessSpawnSpec {
                    pie_base: 0x0040_0000,
                    pid: 101,
                    heap_size: 0x0010_0000,
                    mmap_base: 0x2000_0000,
                    futex_notify_cap: CapId(77),
                    stack_top_va: 0x00A0_1000,
                    argv: &[b"/bin/sh"],
                    envp: &[b"PATH=/bin"],
                    random_bytes: [0x42; 16],
                },
            )
            .expect("load synthetic ELF64");

            assert_eq!(proc.arch, arch);
            assert_eq!(st.pc, loaded.entry);
            assert_eq!(st.sp & 15, 0);
            proc.grant_fd(1, CapId(10), CapRights::WRITE, FdKind::Console)
                .expect("grant stdout");

            // 1. uname
            mk_call(&mut st, arch, LinuxSyscall::Uname, [0x7000, 0, 0, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::WriteUname {
                    out_ptr: 0x7000,
                    arch,
                }
            );
            assert_eq!(arch.get_return(&st), 0);

            // 2. brk (query then grow)
            mk_call(&mut st, arch, LinuxSyscall::Brk, [0; 6]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Resume
            );
            let base_brk = arch.get_return(&st) as u64;
            assert_eq!(base_brk, loaded.brk_base);

            mk_call(&mut st, arch, LinuxSyscall::Brk, [base_brk + 0x4000, 0, 0, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Resume
            );
            assert_eq!(arch.get_return(&st) as u64, base_brk + 0x4000);

            // 3. write to granted stdout
            mk_call(&mut st, arch, LinuxSyscall::Write, [1, 0x8000, 14, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::WriteCap {
                    fd: 1,
                    cap: CapId(10),
                    buf_ptr: 0x8000,
                    len: 14,
                }
            );

            // 4. denied ambient openat("/etc/shadow")
            mk_call(
                &mut st,
                arch,
                LinuxSyscall::OpenAt,
                [u64::MAX, 0x9000, O_RDONLY, 0, 0, 0],
            );
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::OpenPath {
                    dirfd: -1,
                    path_ptr: 0x9000,
                    flags: O_RDONLY,
                    mode: 0,
                }
            );
            proc.complete_openat(&mut st, b"/etc/shadow", O_RDONLY);
            assert_eq!(arch.get_return(&st), -errno::ENOENT);

            // 5. futex -> WaitMany
            mk_call(&mut st, arch, LinuxSyscall::Futex, [0xA000, 0, 1, 0, 0, 0]);
            match proc.dispatch_restricted(&mut st, RestrictedReason::Syscall) {
                DispatchAction::WaitMany { item, uaddr, .. } => {
                    assert_eq!(item.cap, CapId(77));
                    assert_eq!(item.observed, 1);
                    assert_eq!(uaddr, 0xA000);
                }
                other => panic!("expected WaitMany, got {other:?}"),
            }

            // 6. exit_group(0)
            mk_call(&mut st, arch, LinuxSyscall::ExitGroup, [0; 6]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Exit { code: 0 }
            );
            assert!(proc.has_exited());
            assert_eq!(proc.exit_code(), 0);
        }
    }

    #[test]
    fn expanded_posix_syscalls_enforce_capability_confinement_on_both_arches() {
        for arch in [LinuxArch::Aarch64, LinuxArch::X86_64] {
            let mut proc =
                LinuxProcess::new(arch, 55, 0x1000_0000, 0x1010_0000, 0x2000_0000, CapId(88));
            let mut st = RestrictedState::default();

            proc.grant_fd(0, CapId(11), CapRights::READ, FdKind::Device)
                .expect("dev fd");
            proc.grant_path(b"/dev/null", CapId(12), CapRights::READ, FdKind::Device)
                .expect("grant /dev/null");

            // ioctl on Device succeeds; ioctl on File returns -ENOTTY
            mk_call(&mut st, arch, LinuxSyscall::Ioctl, [0, 0x5401, 0x3000, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::IoctlCap {
                    fd: 0,
                    cap: CapId(11),
                    request: 0x5401,
                    arg: 0x3000,
                }
            );

            // pipe2 denied without pipe_cap, allowed once granted with R/W-split ends
            mk_call(&mut st, arch, LinuxSyscall::Pipe2, [0x4000, O_CLOEXEC, 0, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Resume
            );
            assert_eq!(arch.get_return(&st), -errno::EPERM);

            proc.grant_pipe_cap(CapId(33)).expect("grant pipe cap");
            mk_call(&mut st, arch, LinuxSyscall::Pipe2, [0x4000, O_CLOEXEC, 0, 0, 0, 0]);
            let (rfd, wfd) = match proc.dispatch_restricted(&mut st, RestrictedReason::Syscall) {
                DispatchAction::PipeCreated { read_fd, write_fd, .. } => (read_fd, write_fd),
                other => panic!("expected PipeCreated, got {other:?}"),
            };
            assert!(proc.fd(rfd as usize).unwrap().rights == CapRights::READ);
            assert!(proc.fd(wfd as usize).unwrap().rights == CapRights::WRITE);

            // dup3 + fcntl
            mk_call(&mut st, arch, LinuxSyscall::Dup3, [rfd as u64, 10, O_CLOEXEC, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Resume
            );
            assert_eq!(arch.get_return(&st), 10);
            mk_call(&mut st, arch, LinuxSyscall::Fcntl, [10, F_GETFD, 0, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), 1);

            // fstat + statx (capability-scoped)
            mk_call(&mut st, arch, LinuxSyscall::Fstat, [10, 0x5000, 0, 0, 0, 0]);
            assert!(matches!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::StatCap { fd: 10, is_statx: false, .. }
            ));
            mk_call(&mut st, arch, LinuxSyscall::Statx, [0, 0x6000, 0, 0x7ff, 0x6100, 0]);
            assert!(matches!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::StatPath { out_ptr: 0x6100, .. }
            ));
            proc.complete_statx(&mut st, b"/etc/passwd", 0x6100);
            assert_eq!(arch.get_return(&st), -errno::ENOENT);
            assert!(matches!(
                proc.complete_statx(&mut st, b"/dev/null", 0x6100),
                DispatchAction::StatCap { cap: CapId(12), is_statx: true, .. }
            ));

            // getdents64, rt_sigaction, rt_sigprocmask, set_tid_address, prlimit64, getrandom, nanosleep
            mk_call(&mut st, arch, LinuxSyscall::Getdents64, [10, 0x7000, 256, 0, 0, 0]);
            assert!(matches!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::GetDents64 { fd: 10, count: 256, .. }
            ));

            mk_call(&mut st, arch, LinuxSyscall::RtSigaction, [15, 0x8000, 0, 8, 0, 0]);
            assert!(matches!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::SigAction { sig: 15, .. }
            ));
            mk_call(&mut st, arch, LinuxSyscall::RtSigaction, [9, 0x8000, 0, 8, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EINVAL);

            mk_call(&mut st, arch, LinuxSyscall::RtSigprocmask, [SIG_BLOCK, 0x8100, 0, 8, 0, 0]);
            assert!(matches!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::SigProcmask { how: 0, .. }
            ));
            proc.complete_sigprocmask(&mut st, SIG_BLOCK as u32, Some((1 << 14) | (1 << 8)));
            assert_eq!(proc.sig_mask(), 1 << 14); // SIGKILL bit stripped

            mk_call(&mut st, arch, LinuxSyscall::SetTidAddress, [0x8200, 0, 0, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), 55);
            assert_eq!(proc.clear_child_tid(), 0x8200);

            mk_call(&mut st, arch, LinuxSyscall::Prlimit64, [999, 7, 0, 0x8300, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EPERM); // other pid denied

            mk_call(&mut st, arch, LinuxSyscall::Prlimit64, [0, 7, 0, 0x8300, 0, 0]);
            assert!(matches!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Prlimit64 { resource: 7, .. }
            ));
            proc.complete_prlimit64(&mut st, 7, Some((64, 64)));
            assert_eq!(arch.get_return(&st), -errno::EPERM); // escalation denied

            mk_call(&mut st, arch, LinuxSyscall::Getrandom, [0x8400, 32, GRND_NONBLOCK, 0, 0, 0]);
            assert!(matches!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::GetRandom { len: 32, flags: 1, .. }
            ));

            mk_call(&mut st, arch, LinuxSyscall::Nanosleep, [0x8500, 0x8510, 0, 0, 0, 0]);
            assert!(matches!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::Nanosleep { req_ptr: 0x8500, rem_ptr: 0x8510 }
            ));
        }
    }

    #[test]
    fn mmap_wx_clock_getpid_and_path_traversal_checks() {
        for arch in [LinuxArch::Aarch64, LinuxArch::X86_64] {
            let mut proc =
                LinuxProcess::new(arch, 42, 0x1000_0000, 0x1010_0000, 0x2000_0000, CapId(77));
            let mut st = RestrictedState::default();

            mk_call(&mut st, arch, LinuxSyscall::Getpid, [0; 6]);
            assert_eq!(proc.dispatch_restricted(&mut st, RestrictedReason::Syscall), DispatchAction::Resume);
            assert_eq!(arch.get_return(&st), 42);

            mk_call(&mut st, arch, LinuxSyscall::Mmap, [0, 4096, PROT_WRITE | PROT_EXEC, 0, u64::MAX, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EACCES);

            mk_call(&mut st, arch, LinuxSyscall::Mmap, [0, 4096, PROT_READ | PROT_WRITE, 0, u64::MAX, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::MapMemory {
                    vaddr: 0x2000_0000,
                    len: 4096,
                    rights: CapRights::READ.union(CapRights::WRITE),
                    backing_cap: None,
                }
            );
            mk_call(&mut st, arch, LinuxSyscall::Munmap, [0x2000_0000, 4096, 0, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::UnmapMemory { vaddr: 0x2000_0000, len: 4096 }
            );

            mk_call(&mut st, arch, LinuxSyscall::ClockGettime, [CLOCK_MONOTONIC, 0x6000, 0, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::ClockNow { clock_id: CLOCK_MONOTONIC, out_ptr: 0x6000 }
            );

            proc.grant_path(b"/etc/g-0s-release", CapId(50), CapRights::READ, FdKind::File)
                .expect("grant path");
            proc.complete_openat(&mut st, b"/etc/../etc/g-0s-release", O_RDONLY);
            assert_eq!(arch.get_return(&st), -errno::EACCES);
            proc.complete_openat(&mut st, b"/etc/g-0s-release", O_RDWR);
            assert_eq!(arch.get_return(&st), -errno::EACCES);
            proc.complete_openat(&mut st, b"/etc/g-0s-release", O_RDONLY);
            let fd = arch.get_return(&st);
            assert!(fd >= 0);

            mk_call(&mut st, arch, LinuxSyscall::Close, [fd as u64, 0, 0, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), 0);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EBADF);
        }
    }

    #[test]
    fn wave6_musl_syscalls_and_tls_and_mprotect_work() {
        for arch in [LinuxArch::Aarch64, LinuxArch::X86_64] {
            let mut proc =
                LinuxProcess::new(arch, 77, 0x1000_0000, 0x1010_0000, 0x2000_0000, CapId(88));
            let mut st = RestrictedState::default();
            proc.grant_fd(0, CapId(9), CapRights::READ, FdKind::Pipe)
                .expect("grant stdin");
            proc.grant_fd(1, CapId(10), CapRights::WRITE, FdKind::Console)
                .expect("grant stdout");

            // Identity syscalls: gettid, getuid, geteuid, getgid, getegid
            mk_call(&mut st, arch, LinuxSyscall::Gettid, [0; 6]);
            assert_eq!(proc.dispatch_restricted(&mut st, RestrictedReason::Syscall), DispatchAction::Resume);
            assert_eq!(arch.get_return(&st), 77);

            for sc in [
                LinuxSyscall::Getuid,
                LinuxSyscall::Geteuid,
                LinuxSyscall::Getgid,
                LinuxSyscall::Getegid,
            ] {
                mk_call(&mut st, arch, sc, [0; 6]);
                assert_eq!(proc.dispatch_restricted(&mut st, RestrictedReason::Syscall), DispatchAction::Resume);
                assert_eq!(arch.get_return(&st), 0);
            }

            // set_robust_list validates len == 24
            mk_call(&mut st, arch, LinuxSyscall::SetRobustList, [0x4000, 16, 0, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EINVAL);

            mk_call(&mut st, arch, LinuxSyscall::SetRobustList, [0x4000, ROBUST_LIST_HEAD_SIZE, 0, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), 0);
            assert_eq!(proc.robust_list_head(), 0x4000);

            // mprotect W^X rejection and VMA update
            mk_call(&mut st, arch, LinuxSyscall::Mmap, [0, 8192, PROT_READ | PROT_WRITE, 0, u64::MAX, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            let mapped = arch.get_return(&st) as u64;
            assert_eq!(proc.vma_rights(mapped), Some(CapRights::READ.union(CapRights::WRITE)));

            mk_call(&mut st, arch, LinuxSyscall::Mprotect, [mapped, 4096, PROT_WRITE | PROT_EXEC, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EACCES);

            mk_call(&mut st, arch, LinuxSyscall::Mprotect, [mapped + 1, 4096, PROT_READ, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EINVAL);

            mk_call(&mut st, arch, LinuxSyscall::Mprotect, [0x9000_0000, 4096, PROT_READ, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::ENOMEM);

            mk_call(&mut st, arch, LinuxSyscall::Mprotect, [mapped, 4096, PROT_READ | PROT_EXEC, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::ProtectMemory {
                    vaddr: mapped,
                    len: 4096,
                    rights: CapRights::READ.union(CapRights::EXEC),
                }
            );
            assert_eq!(arch.get_return(&st), 0);
            assert_eq!(proc.vma_rights(mapped), Some(CapRights::READ.union(CapRights::EXEC)));
            assert_eq!(proc.vma_rights(mapped + 4096), Some(CapRights::READ.union(CapRights::WRITE)));

            // writev scatter-gather + readv fail-closed checks
            mk_call(&mut st, arch, LinuxSyscall::Writev, [99, 0x5000, 2, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EBADF);

            mk_call(&mut st, arch, LinuxSyscall::Writev, [0, 0x5000, 2, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EACCES);

            mk_call(&mut st, arch, LinuxSyscall::Writev, [1, 0x5000, 2, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::WritevCap {
                    fd: 1,
                    cap: CapId(10),
                    iov_ptr: 0x5000,
                    iovcnt: 2,
                }
            );
            let mut out = [0u8; 32];
            let written = proc.writev_iov(1, &[b"hello-", b"musl\n"], &mut out).expect("writev_iov");
            assert_eq!(&out[..written], b"hello-musl\n");
            assert_eq!(proc.writev_iov(0, &[b"bad"], &mut out), Err(-errno::EACCES));
            assert_eq!(proc.writev_iov(25, &[b"bad"], &mut out), Err(-errno::EBADF));

            mk_call(&mut st, arch, LinuxSyscall::Readv, [1, 0x5000, 1, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EACCES);

            mk_call(&mut st, arch, LinuxSyscall::Readv, [0, 0x5000, -1i64 as u64, 0, 0, 0]);
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
            assert_eq!(arch.get_return(&st), -errno::EINVAL);

            mk_call(&mut st, arch, LinuxSyscall::Readv, [0, 0x5000, 3, 0, 0, 0]);
            assert_eq!(
                proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
                DispatchAction::ReadvCap {
                    fd: 0,
                    cap: CapId(9),
                    iov_ptr: 0x5000,
                    iovcnt: 3,
                }
            );
        }

        // arch_prctl on x86_64 vs ENOSYS on aarch64
        let mut x86_proc = LinuxProcess::new(LinuxArch::X86_64, 1, 0x1000, 0x2000, 0x3000, CapId(1));
        let mut st = RestrictedState::default();
        mk_call(&mut st, LinuxArch::X86_64, LinuxSyscall::ArchPrctl, [ARCH_SET_FS, 0xCAFE_BABE_1234_5678, 0, 0, 0, 0]);
        assert_eq!(x86_proc.dispatch_restricted(&mut st, RestrictedReason::Syscall), DispatchAction::Resume);
        assert_eq!(LinuxArch::X86_64.get_return(&st), 0);
        assert_eq!(st.tls, 0xCAFE_BABE_1234_5678);

        mk_call(&mut st, LinuxArch::X86_64, LinuxSyscall::ArchPrctl, [ARCH_GET_FS, 0x7000, 0, 0, 0, 0]);
        assert_eq!(
            x86_proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
            DispatchAction::WriteTls {
                out_ptr: 0x7000,
                tls: 0xCAFE_BABE_1234_5678,
            }
        );
        assert_eq!(LinuxArch::X86_64.get_return(&st), 0);

        mk_call(&mut st, LinuxArch::X86_64, LinuxSyscall::ArchPrctl, [0x9999, 0, 0, 0, 0, 0]);
        x86_proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
        assert_eq!(LinuxArch::X86_64.get_return(&st), -errno::EINVAL);

        let mut arm_proc = LinuxProcess::new(LinuxArch::Aarch64, 1, 0x1000, 0x2000, 0x3000, CapId(1));
        st.regs[8] = 158;
        arm_proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
        assert_eq!(LinuxArch::Aarch64.get_return(&st), -errno::ENOSYS);
    }

    #[test]
    fn memfs_etc_os_release_capability_gating_and_read_close_flow() {
        let mut proc =
            LinuxProcess::new(LinuxArch::Aarch64, 9, 0x1000, 0x2000, 0x3000, CapId(1));
        let mut st = RestrictedState::default();

        // Ungranted built-in /etc/os-release fails closed with -EACCES; unknown path -> -ENOENT.
        proc.complete_openat(&mut st, b"/etc/os-release", O_RDONLY);
        assert_eq!(LinuxArch::Aarch64.get_return(&st), -errno::EACCES);
        proc.complete_openat(&mut st, b"/etc/missing", O_RDONLY);
        assert_eq!(LinuxArch::Aarch64.get_return(&st), -errno::ENOENT);

        // Grant /etc/os-release explicitly.
        proc.grant_memfs(OS_RELEASE_PATH).expect("grant os-release");
        proc.complete_openat(&mut st, b"/etc/os-release", O_WRONLY);
        assert_eq!(LinuxArch::Aarch64.get_return(&st), -errno::EACCES);
        proc.complete_openat(&mut st, b"/etc/os-release", O_RDWR);
        assert_eq!(LinuxArch::Aarch64.get_return(&st), -errno::EACCES);

        proc.complete_openat(&mut st, b"/etc/os-release", O_RDONLY);
        let fd = LinuxArch::Aarch64.get_return(&st);
        assert!(fd >= 0);
        let fd = fd as u32;

        // Read in two chunks via read_memfs (verifies offset tracking + EOF).
        mk_call(&mut st, LinuxArch::Aarch64, LinuxSyscall::Read, [fd as u64, 0x8000, 12, 0, 0, 0]);
        assert_eq!(
            proc.dispatch_restricted(&mut st, RestrictedReason::Syscall),
            DispatchAction::ReadCap {
                fd,
                cap: CAP_NONE,
                buf_ptr: 0x8000,
                len: 12,
            }
        );
        let mut part1 = [0u8; 12];
        assert_eq!(proc.read_memfs(fd, &mut part1), Ok(12));
        let mut part2 = [0u8; 32];
        let n2 = proc.read_memfs(fd, &mut part2).expect("read remainder");
        assert_eq!(12 + n2, OS_RELEASE_DATA.len());
        let mut full = [0u8; 32];
        full[..12].copy_from_slice(&part1);
        full[12..12 + n2].copy_from_slice(&part2[..n2]);
        assert_eq!(&full[..OS_RELEASE_DATA.len()], OS_RELEASE_DATA);
        assert_eq!(proc.read_memfs(fd, &mut part2), Ok(0));

        // Close and verify subsequent read fails with -EBADF.
        mk_call(&mut st, LinuxArch::Aarch64, LinuxSyscall::Close, [fd as u64, 0, 0, 0, 0, 0]);
        proc.dispatch_restricted(&mut st, RestrictedReason::Syscall);
        assert_eq!(LinuxArch::Aarch64.get_return(&st), 0);
        assert_eq!(proc.read_memfs(fd, &mut part2), Err(-errno::EBADF));
    }
}
