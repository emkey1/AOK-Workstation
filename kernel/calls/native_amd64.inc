// Part of kernel/calls.c, which #includes it here: the amd64 native system call switch.
// Not compiled on its own: kept in calls.c's translation unit because the
// system call entry is hot, and a call that crossed files would not inline.

// The common calls: files, memory, sockets, signals, identity and time.
static bool amd64_native_common(struct cpu_state *cpu, qword_t syscall_num,
        const qword_t raw_args[6]) {
    switch (syscall_num) {
    // seccomp(op, flags, args): args is a 64-bit pointer (a sock_fprog or an
    // action), which the legacy marshalling cannot carry.
    case 317:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_seccomp_guest(
                (uint_t) raw_args[0], (uint_t) raw_args[1], raw_args[2]));
        return true;
    // swapon/swapoff take a PATH. Like case 2 below they must be handled here
    // with full-width args: through the legacy-marshalled table an amd64
    // guest's 64-bit pointer is refused and the guest gets SIGSYS ("Bad system
    // call"), measured -- while i386, whose pointers fit in a dword, worked
    // from the table alone. Same reason arm64/riscv64 handle them in the
    // asm-generic switch.
    case 167:
        amd64_syscall_result_dword(cpu, sys_swapon(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 168:
        amd64_syscall_result_dword(cpu, sys_swapoff(raw_args[0]));
        return true;
    // acct(path), for the same reason: a path on the heap is above 4 GiB and
    // the legacy marshalling cannot carry it.
    case 163:
        amd64_syscall_result_dword(cpu, sys_acct_guest(raw_args[0]));
        return true;
    case 2:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_open_guest(
                raw_args[0], (dword_t) raw_args[1], (mode_t_) raw_args[2]));
        return true;
    case 0:
    {
        dword_t result = sys_read_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]);
        if (syscall_result_should_restart(&result)) {
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        } else {
            amd64_syscall_result_dword(cpu, result);
        }
        return true;
    }
    case 1:
        amd64_syscall_result_dword(cpu, sys_write_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 4:
        amd64_syscall_result_dword(cpu, sys_stat_amd64_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 5:
        amd64_syscall_result_dword(cpu, sys_fstat_amd64_guest(
                (fd_t) raw_args[0], raw_args[1]));
        return true;
    case 6:
        amd64_syscall_result_dword(cpu, sys_lstat_amd64_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 9:
        amd64_syscall_result_qword(cpu, sys_mmap_guest(raw_args[0], raw_args[1],
                (dword_t) raw_args[2], (dword_t) raw_args[3], (fd_t) raw_args[4],
                raw_args[5]));
        return true;
    case 10:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_mprotect_guest(raw_args[0],
                raw_args[1], (int_t) raw_args[2]));
        return true;
    case 13:
        amd64_syscall_result_dword(cpu, sys_rt_sigaction_guest(
                (dword_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 14:
        amd64_syscall_result_dword(cpu, sys_rt_sigprocmask_guest(
                (dword_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    // Through the restart protocol, not straight into the result register.
    // These are the ERESTARTNOHAND waits: interrupted by a job-control stop
    // they return _ERESTART_NOHAND (-512), which is an INTERNAL code. The
    // caller is meant to either rewind the PC and re-execute, or -- if a
    // handler ran -- convert it to EINTR. Written directly to rax it was
    // neither, so an amd64 guest Ctrl-Z'd inside poll() and resumed got
    // errno 512 back out of poll(). Every one of these leaked it, with and
    // without a handler. arm64 never did: its legacy switch routes them
    // through this same predicate. read (case 0) above is the shape.
    case 7:
    {
        dword_t result = sys_poll_guest(
                    raw_args[0], (dword_t) raw_args[1], (int_t) raw_args[2]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 16:
        amd64_syscall_result_dword(cpu, sys_ioctl_guest(
                (fd_t) raw_args[0], (dword_t) raw_args[1], raw_args[2]));
        return true;
    case 42:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_connect_guest(
                (fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2]));
        return true;
    case 43:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_accept_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 44:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sendto_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3],
                raw_args[4], (dword_t) raw_args[5]));
        return true;
    case 8:
        amd64_syscall_result_qword(cpu, (qword_t) sys_lseek_amd64_guest(
                (fd_t) raw_args[0], (off_t_) raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 45:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_recvfrom_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3],
                raw_args[4], raw_args[5]));
        return true;
    case 17:
        amd64_syscall_result_dword(cpu, sys_pread_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (off_t_) raw_args[3]));
        return true;
    case 18:
        amd64_syscall_result_dword(cpu, sys_pwrite_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (off_t_) raw_args[3]));
        return true;
    case 19:
        amd64_syscall_result_dword(cpu, sys_readv_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 20:
        amd64_syscall_result_dword(cpu, sys_writev_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 21:
        amd64_syscall_result_dword(cpu, sys_access_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 22:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_pipe(
                raw_args[0]));
        return true;
    case 23:
    {
        dword_t result = sys_select_amd64_guest(
                    (fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 293:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_pipe2(
                raw_args[0], (int_t) raw_args[1]));
        return true;
    case 35:
        amd64_syscall_result_dword(cpu, sys_nanosleep_amd64_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 36:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getitimer_amd64_guest(
                (int_t) raw_args[0], raw_args[1]));
        return true;
    case 38:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_setitimer_amd64_guest(
                (int_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 49:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_bind_guest(
                (fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2]));
        return true;
    case 51:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getsockname_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 52:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getpeername_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 54:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_setsockopt_amd64_guest(
                (fd_t) raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2],
                raw_args[3], (dword_t) raw_args[4]));
        return true;
    case 55:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getsockopt_amd64_guest(
                (fd_t) raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2],
                raw_args[3], raw_args[4]));
        return true;
    case 46:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sendmsg_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2]));
        return true;
    case 47:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_recvmsg_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2]));
        return true;
    case 53:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_socketpair_guest(
                (dword_t) raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2], raw_args[3]));
        return true;
    case 11:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_munmap_guest(raw_args[0],
                raw_args[1]));
        return true;
    case 12:
        amd64_syscall_result_qword(cpu, sys_brk_guest(raw_args[0]));
        return true;
    case 25:
        amd64_syscall_result_qword(cpu, sys_mremap_guest(raw_args[0], raw_args[1],
                raw_args[2], (dword_t) raw_args[3], raw_args[4]));
        return true;
    case 26:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_msync_guest(raw_args[0],
                raw_args[1], (int_t) raw_args[2]));
        return true;
    case 27:
        amd64_syscall_result_dword(cpu, sys_mincore_guest(raw_args[0],
                raw_args[1], raw_args[2]));
        return true;
    case 28:
        amd64_syscall_result_dword(cpu, sys_madvise_guest(raw_args[0], raw_args[1],
                (dword_t) raw_args[2]));
        return true;
    case 76:
        amd64_syscall_result_dword(cpu, sys_truncate64_guest(
                raw_args[0], (dword_t) raw_args[1], (dword_t) (raw_args[1] >> 32)));
        return true;
    case 78:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getdents_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 79:
        amd64_syscall_result_dword(cpu, sys_getcwd_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 80:
        amd64_syscall_result_dword(cpu, sys_chdir_guest(raw_args[0]));
        return true;
    case 82:
        amd64_syscall_result_dword(cpu, sys_rename_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 83:
        amd64_syscall_result_dword(cpu, sys_mkdir_guest(
                raw_args[0], (mode_t_) raw_args[1]));
        return true;
    case 84:
        amd64_syscall_result_dword(cpu, sys_rmdir_guest(raw_args[0]));
        return true;
    case 85:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_creat_guest(
                raw_args[0], (mode_t_) raw_args[1]));
        return true;
    case 86:
        amd64_syscall_result_dword(cpu, sys_link_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 87:
        amd64_syscall_result_dword(cpu, sys_unlink_guest(raw_args[0]));
        return true;
    case 88:
        amd64_syscall_result_dword(cpu, sys_symlink_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 89:
        amd64_syscall_result_dword(cpu, sys_readlink_guest(
                raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 90:
        amd64_syscall_result_dword(cpu, sys_chmod_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 92:
        amd64_syscall_result_dword(cpu, sys_chown_amd64_guest(
                raw_args[0], (uid_t_) raw_args[1], (uid_t_) raw_args[2]));
        return true;
    case 93:
        amd64_syscall_result_dword(cpu, sys_fchown_amd64(
                (fd_t) raw_args[0], (uid_t_) raw_args[1], (uid_t_) raw_args[2]));
        return true;
    case 94:
        amd64_syscall_result_dword(cpu, sys_lchown_amd64_guest(
                raw_args[0], (uid_t_) raw_args[1], (uid_t_) raw_args[2]));
        return true;
    case 96:
        amd64_syscall_result_dword(cpu, sys_gettimeofday_amd64_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 97:
        amd64_syscall_result_dword(cpu, sys_getrlimit64_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 63:
        amd64_syscall_result_dword(cpu, sys_uname_guest(raw_args[0]));
        return true;
    case 98:
        amd64_syscall_result_dword(cpu, sys_getrusage_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 103:
        amd64_syscall_result_qword(cpu, (qword_t) sys_syslog_guest(
                (int_t) raw_args[0], raw_args[1], (int_t) raw_args[2]));
        return true;
    case 118:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getresuid_guest(
                raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 120:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getresgid_guest(
                raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 127:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_rt_sigpending_guest(raw_args[0]));
        return true;
    case 130:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_rt_sigsuspend_guest(
                raw_args[0], (uint_t) raw_args[1]));
        return true;
    case 99:
        amd64_syscall_result_dword(cpu, sys_sysinfo_guest(raw_args[0]));
        return true;
    case 100:
        amd64_syscall_result_dword(cpu, sys_times_guest(raw_args[0]));
        return true;
    case 101:
        amd64_syscall_result_dword(cpu, sys_ptrace_guest(
                (dword_t) raw_args[0], (dword_t) raw_args[1], raw_args[2], raw_args[3]));
        return true;
    case 201:
        amd64_syscall_result_qword(cpu, sys_time_amd64_guest(raw_args[0]));
        return true;
    case 131:
        amd64_syscall_result_dword(cpu, sys_sigaltstack_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 128:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_rt_sigtimedwait_guest(
                raw_args[0], raw_args[1], raw_args[2], (uint_t) raw_args[3]));
        return true;
    case 129:
        amd64_syscall_result_dword(cpu, sys_rt_sigqueueinfo_guest(
                (pid_t_) raw_args[0], (dword_t) raw_args[1], raw_args[2]));
        return true;
    case 132:
        amd64_syscall_result_dword(cpu, sys_utime_amd64_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 133:
        amd64_syscall_result_dword(cpu, sys_mknod_guest(
                raw_args[0], (mode_t_) raw_args[1], (dev_t_) raw_args[2]));
        return true;
    case 137:
        amd64_syscall_result_dword(cpu, sys_statfs_amd64_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 138:
        amd64_syscall_result_dword(cpu, sys_fstatfs_amd64_guest(
                (fd_t) raw_args[0], raw_args[1]));
        return true;
    case 149:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_mlock_guest(raw_args[0],
                raw_args[1]));
        return true;
    case 150:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_munlock_guest(raw_args[0],
                raw_args[1]));
        return true;
    default:
        return false;
    }
}

// Memory locking, scheduling and process control, mounts, timers and
// clocks, the *at calls, epoll and signalfd.
static bool amd64_native_process_and_at(struct cpu_state *cpu, qword_t syscall_num,
        const qword_t raw_args[6]) {
    switch (syscall_num) {
    // mlock2(addr, len, flags): mlock's full-width range, and an int of flags,
    // whose register's upper half Linux never reads.
    case 325:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_mlock2_guest(raw_args[0],
                raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 158:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_arch_prctl_guest(
                (int_t) raw_args[0], raw_args[1]));
        return true;
    case 157:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_prctl_guest(
                (dword_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4]));
        return true;
    case 160:
        amd64_syscall_result_dword(cpu, sys_setrlimit64_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 187:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_readahead_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 277:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sync_file_range_guest(
                (fd_t) raw_args[0], (sqword_t) raw_args[1], (sqword_t) raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 159: // adjtimex: the timex buffer is a pointer, so it needs the full
              // 64-bit addr (mirrors the asm-generic [171] case)
        amd64_syscall_result_dword(cpu, sys_adjtimex_guest(
                raw_args[0]));
        return true;
    case 125:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_capget_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 126:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_capset_guest(
                raw_args[0], raw_args[1]));
        return true;
    // 142/148 join 143/144 here rather than riding the legacy table: their
    // struct sched_param / struct timespec pointer is a full 64-bit guest
    // address, and an amd64 binary's rodata and heap sit above 4GiB (a static
    // string literal lands around 0x555555556000), so the marshaller's
    // dword-fit check would SIGSYS every call made with anything but a stack
    // buffer. Same reasoning as sethostname/170 below.
    case 142:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sched_setparam_guest(
                (pid_t_) raw_args[0], raw_args[1]));
        return true;
    case 143:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sched_getparam_guest(
                (pid_t_) raw_args[0], raw_args[1]));
        return true;
    case 148:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sched_rr_get_interval_guest(
                (pid_t_) raw_args[0], raw_args[1]));
        return true;
    case 314:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sched_setattr_guest(
                (pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 315:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sched_getattr_guest(
                (pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 144:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sched_setscheduler_guest(
                (pid_t_) raw_args[0], (int_t) raw_args[1], raw_args[2]));
        return true;
    case 202:
    {
        // 64-bit timespec; see sys_futex_amd64_guest (kernel/futex.c).
        dword_t result = sys_futex_amd64_guest(
                raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2], raw_args[3],
                raw_args[4], (dword_t) raw_args[5]);
        if (syscall_result_should_restart(&result)) {
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        } else {
            amd64_syscall_result_dword(cpu, result);
        }
        return true;
    }
    case 155: // pivot_root
        amd64_syscall_result_dword(cpu, sys_pivot_root_guest(raw_args[0], raw_args[1]));
        return true;
    case 161:
        amd64_syscall_result_dword(cpu, sys_chroot_guest(raw_args[0]));
        return true;
    case 165:
        amd64_syscall_result_dword(cpu, sys_mount_guest(
                raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3], raw_args[4]));
        return true;
    case 166: // umount2: target is a pointer, so it needs the full 64-bit addr
        amd64_syscall_result_dword(cpu, sys_umount2_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 170:
        amd64_syscall_result_dword(cpu, sys_sethostname_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 171:
        amd64_syscall_result_dword(cpu, sys_setdomainname_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 218:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_set_tid_address_guest(
                raw_args[0]));
        return true;
    case 222:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_timer_create_amd64_guest(
                (dword_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 223:
        // amd64 itimerspec is the 64-bit layout -> use the 64-bit marshalling.
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_timer_settime64_guest(
                (dword_t) raw_args[0], (int_t) raw_args[1], raw_args[2], raw_args[3]));
        return true;
    case 224:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_timer_gettime64_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 227:
        // clock_settime: handled natively like clock_gettime(228) so the
        // legacy 32-bit arg marshaller does not reject the 64-bit guest
        // timespec pointer with "needs full-width args" and raise SIGSYS
        // (observed: a process that calls clock_settime dies with "Bad system
        // call" instead of returning the EINVAL/EPERM the clock id warrants).
        //
        // The pointer is passed through. It used to be hardcoded 0 here,
        // because iSH cannot set a host clock and the implementation ignored
        // the timespec entirely -- but it now reads and range-checks it before
        // refusing, the way Linux orders EFAULT, EINVAL and EPERM, and a
        // hardcoded 0 made every well-formed call report EFAULT.
        amd64_syscall_result_dword(cpu, sys_clock_settime_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 228:
        amd64_syscall_result_dword(cpu, sys_clock_gettime_amd64_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 229:
        amd64_syscall_result_dword(cpu, sys_clock_getres_amd64_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 230:
        amd64_syscall_result_dword(cpu, sys_clock_nanosleep_amd64_guest(
                (dword_t) raw_args[0], (int_t) raw_args[1], raw_args[2], raw_args[3]));
        return true;
    case 305:
        amd64_syscall_result_dword(cpu, sys_clock_adjtime_amd64_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 217:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getdents64_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 254:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_inotify_add_watch_guest(
                (fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2]));
        return true;
    case 318:
        amd64_syscall_result_dword(cpu, sys_getrandom_guest(
                raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 232:
    {
        dword_t result = sys_epoll_wait_guest(
                    (fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2], (int_t) raw_args[3]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 233:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_epoll_ctl_guest(
                (fd_t) raw_args[0], (int_t) raw_args[1], (fd_t) raw_args[2], raw_args[3]));
        return true;
    case 235:
        amd64_syscall_result_dword(cpu, sys_utimes_amd64_guest(
                raw_args[0], raw_args[1]));
        return true;
    case 288:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_accept4_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], (int_t) raw_args[3]));
        return true;
    case 257:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_openat_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (mode_t_) raw_args[3]));
        return true;
    case 258:
        amd64_syscall_result_dword(cpu, sys_mkdirat_guest(
                (fd_t) raw_args[0], raw_args[1], (mode_t_) raw_args[2]));
        return true;
    case 259:
        amd64_syscall_result_dword(cpu, sys_mknodat_guest(
                (fd_t) raw_args[0], raw_args[1], (mode_t_) raw_args[2], (dev_t_) raw_args[3]));
        return true;
    case 260:
        amd64_syscall_result_dword(cpu, sys_fchownat_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3],
                (int) raw_args[4]));
        return true;
    case 261:
        amd64_syscall_result_dword(cpu, sys_futimesat_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 262:
        amd64_syscall_result_dword(cpu, sys_newfstatat_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 263:
        amd64_syscall_result_dword(cpu, sys_unlinkat_guest(
                (fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2]));
        return true;
    case 264:
        amd64_syscall_result_dword(cpu, sys_renameat_guest(
                (fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3]));
        return true;
    case 316:
        amd64_syscall_result_dword(cpu, sys_renameat2_guest(
                (fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3], (int_t) raw_args[4]));
        return true;
    case 265:
        amd64_syscall_result_dword(cpu, sys_linkat_guest(
                (fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3], (int_t) raw_args[4]));
        return true;
    case 266:
        amd64_syscall_result_dword(cpu, sys_symlinkat_guest(
                raw_args[0], (fd_t) raw_args[1], raw_args[2]));
        return true;
    case 267:
        amd64_syscall_result_dword(cpu, sys_readlinkat_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 268:
        amd64_syscall_result_dword(cpu, sys_fchmodat_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 308: // setns(fd, nstype): two ints; the unused argument registers hold garbage
        amd64_syscall_result_dword(cpu, sys_setns(
                (fd_t) raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 269:
        amd64_syscall_result_dword(cpu, sys_faccessat_guest(
                (fd_t) raw_args[0], raw_args[1], (mode_t_) raw_args[2], 0));
        return true;
    case 439:
        amd64_syscall_result_dword(cpu, sys_faccessat_guest(
                (fd_t) raw_args[0], raw_args[1], (mode_t_) raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 270:
    {
        dword_t result = sys_pselect_amd64_guest(
                    (fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4], raw_args[5]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 271:
    {
        dword_t result = sys_ppoll_amd64_guest(
                    raw_args[0], (dword_t) raw_args[1], raw_args[2], raw_args[3], (dword_t) raw_args[4]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 273:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_set_robust_list_amd64_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 274:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_get_robust_list_amd64_guest(
                (pid_t_) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 280:
        amd64_syscall_result_dword(cpu, sys_utimensat_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 282:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_signalfd_guest(
                (int_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 281:
    {
        dword_t result = sys_epoll_pwait_guest(
                    (fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2], (int_t) raw_args[3],
                    raw_args[4], (dword_t) raw_args[5]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 283:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_timerfd_create(
                (int_t) raw_args[0], (int_t) raw_args[1]));
        return true;
    case 289:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_signalfd4_guest(
                (int_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (int_t) raw_args[3]));
        return true;
    case 299:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_recvmmsg_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2], (int_t) raw_args[3],
                raw_args[4]));
        return true;
    case 302:
        amd64_syscall_result_dword(cpu, sys_prlimit64_guest(
                (pid_t_) raw_args[0], (dword_t) raw_args[1], raw_args[2], raw_args[3]));
        return true;
    default:
        return false;
    }
}

// Extended attributes, message queues and SysV IPC, the sendfile and
// splice family, the new mount API and aio.
static bool amd64_native_ipc_and_io(struct cpu_state *cpu, qword_t syscall_num,
        const qword_t raw_args[6]) {
    switch (syscall_num) {
    case 188: // setxattr
    case 189: // lsetxattr
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) (syscall_num == 188
                ? sys_setxattr_guest : sys_lsetxattr_guest)(
                raw_args[0], raw_args[1], raw_args[2], raw_args[3], (dword_t) raw_args[4]));
        return true;
    case 190:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_fsetxattr_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], (dword_t) raw_args[4]));
        return true;
    case 191: // getxattr
    case 192: // lgetxattr
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) (syscall_num == 191
                ? sys_getxattr_guest : sys_lgetxattr_guest)(
                raw_args[0], raw_args[1], raw_args[2], raw_args[3]));
        return true;
    case 193:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_fgetxattr_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3]));
        return true;
    case 194: // listxattr
    case 195: // llistxattr
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) (syscall_num == 194
                ? sys_listxattr_guest : sys_llistxattr_guest)(
                raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 196:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_flistxattr_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 197: // removexattr
    case 198: // lremovexattr
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) (syscall_num == 197
                ? sys_removexattr_guest : sys_lremovexattr_guest)(
                raw_args[0], raw_args[1]));
        return true;
    case 199:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_fremovexattr_guest(
                (fd_t) raw_args[0], raw_args[1]));
        return true;
    case 309: // getcpu
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_getcpu_guest(
                raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 240: // mq_open
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_mq_open_guest(
                raw_args[0], (dword_t) raw_args[1], (mode_t_) raw_args[2], raw_args[3]));
        return true;
    case 241: // mq_unlink
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_mq_unlink_guest(raw_args[0]));
        return true;
    case 242: // mq_timedsend
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_mq_timedsend_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3], raw_args[4]));
        return true;
    case 243: // mq_timedreceive
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_mq_timedreceive_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4]));
        return true;
    case 244: // mq_notify
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_mq_notify_guest(
                (fd_t) raw_args[0], raw_args[1]));
        return true;
    case 245: // mq_getsetattr
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_mq_getsetattr_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 438: // pidfd_getfd
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_pidfd_getfd(
                (fd_t) raw_args[0], (fd_t) raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 440: // process_madvise
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) sys_process_madvise_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3], (dword_t) raw_args[4]));
        return true;
    case 307:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sendmmsg_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2], (int_t) raw_args[3]));
        return true;
    case 286:
        // amd64 itimerspec is the 64-bit layout -> use the 64-bit marshalling.
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_timerfd_settime64_guest(
                (fd_t) raw_args[0], (int_t) raw_args[1], raw_args[2], raw_args[3]));
        return true;
    case 287:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_timerfd_gettime64_guest(
                (fd_t) raw_args[0], raw_args[1]));
        return true;
    case 332:
        amd64_syscall_result_dword(cpu, sys_statx_amd64_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3],
                raw_args[4]));
        return true;
    case 319:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_memfd_create_guest(
                raw_args[0], (uint_t) raw_args[1]));
        return true;
    case 334:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_rseq_guest(
                raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 237:
        amd64_syscall_result_dword(cpu, sys_mbind_guest(
                raw_args[0], raw_args[1], (int_t) raw_args[2], raw_args[3], raw_args[4],
                (uint_t) raw_args[5]));
        return true;
    case 238:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_set_mempolicy_guest(
                (int_t) raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 239:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_get_mempolicy_guest(
                raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4]));
        return true;
    case 310:
        amd64_syscall_result_dword(cpu, sys_process_vm_readv_guest(
                (pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2], raw_args[3],
                (dword_t) raw_args[4], (dword_t) raw_args[5]));
        return true;
    case 311:
        amd64_syscall_result_dword(cpu, sys_process_vm_writev_guest(
                (pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2], raw_args[3],
                (dword_t) raw_args[4], (dword_t) raw_args[5]));
        return true;
    case 72:
        amd64_syscall_result_dword(cpu, sys_fcntl_amd64_guest(
                (fd_t) raw_args[0], (dword_t) raw_args[1], raw_args[2]));
        return true;
    case 29:
    case 395:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_shmget_guest(
                (dword_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 30:
    case 397:
        amd64_syscall_result_qword(cpu, (qword_t) sys_shmat_guest(
                (int_t) raw_args[0], raw_args[1], (int_t) raw_args[2]));
        return true;
    case 67:
    case 398:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_shmdt_guest(raw_args[0]));
        return true;
    case 31:
    case 396:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_shmctl_guest(
                (int_t) raw_args[0], (int_t) raw_args[1], raw_args[2]));
        return true;
    // SysV semaphores (fakeroot); semctl's union semun rides full-width.
    case 64:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_semget_guest(
                (dword_t) raw_args[0], (int_t) raw_args[1], (int_t) raw_args[2]));
        return true;
    case 65:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_semop_guest(
                (int_t) raw_args[0], raw_args[1], (uint_t) raw_args[2]));
        return true;
    case 66:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_semctl_guest(
                (int_t) raw_args[0], (int_t) raw_args[1], (int_t) raw_args[2], raw_args[3]));
        return true;
    case 220:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_semtimedop_guest(
                (int_t) raw_args[0], raw_args[1], (uint_t) raw_args[2], raw_args[3]));
        return true;
    // SysV message queues (fakeroot); full-width msgp/msgtyp.
    case 68:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_msgget_guest(
                (dword_t) raw_args[0], (int_t) raw_args[1]));
        return true;
    case 69:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_msgsnd_guest(
                (int_t) raw_args[0], raw_args[1], raw_args[2], (int_t) raw_args[3]));
        return true;
    case 70:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_msgrcv_guest(
                (int_t) raw_args[0], raw_args[1], raw_args[2], (sqword_t) raw_args[3],
                (int_t) raw_args[4]));
        return true;
    case 71:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_msgctl_guest(
                (int_t) raw_args[0], (int_t) raw_args[1], raw_args[2]));
        return true;
    case 297:
        amd64_syscall_result_dword(cpu, sys_rt_tgsigqueueinfo_guest(
                (pid_t_) raw_args[0], (pid_t_) raw_args[1], (dword_t) raw_args[2], raw_args[3]));
        return true;
    case 56:
        // x86_64 clone syscall order is flags, stack, parent_tid, child_tid, tls.
        // sys_clone_guest uses the legacy internal order flags, stack, parent_tid, tls, child_tid.
        amd64_syscall_result_dword(cpu, sys_clone_guest(
                raw_args[0], raw_args[1], raw_args[2], raw_args[4], raw_args[3]));
        return true;
    case 61:
    {
        dword_t result = sys_wait4_guest(
                (pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2], raw_args[3]);
        if (syscall_result_should_restart(&result)) {
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, 61, raw_args[0]);
        } else {
            amd64_syscall_result_dword(cpu, result);
        }
        return true;
    }
    case 203:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sched_setaffinity_guest(
                (pid_t_) raw_args[0], (dword_t) raw_args[1], raw_args[2]));
        return true;
    case 204:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_sched_getaffinity_guest(
                (pid_t_) raw_args[0], (dword_t) raw_args[1], raw_args[2]));
        return true;
    case 247:
        amd64_syscall_result_dword(cpu, sys_waitid_guest(
                (int_t) raw_args[0], (pid_t_) raw_args[1], raw_args[2], (int_t) raw_args[3]));
        return true;
    case 59:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_execve_guest(
                raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 322:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_execveat_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], (int_t) raw_args[4]));
        return true;
    case 437:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_openat2_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 435:
        amd64_syscall_result_dword(cpu, sys_clone3_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 424:
        amd64_syscall_result_dword(cpu, sys_pidfd_send_signal_guest(
                (fd_t) raw_args[0], (dword_t) raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 436:
        amd64_syscall_result_dword(cpu, sys_close_range(
                (dword_t) raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 115:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_getgroups_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 116:
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_setgroups_guest(
                (dword_t) raw_args[0], raw_args[1]));
        return true;
    case 441:
    {
        dword_t result = sys_epoll_pwait2_guest(
                    (fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2], raw_args[3], raw_args[4],
                    (dword_t) raw_args[5]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 452:
        amd64_syscall_result_dword(cpu, sys_fchmodat2_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 40: // sendfile(out_fd, in_fd, off_t *offset, size_t count) -- native so
             // the 64-bit count and offset pointer survive the marshaller
        amd64_syscall_result_dword(cpu, sys_sendfile_guest(
                (fd_t) raw_args[0], (fd_t) raw_args[1], raw_args[2], raw_args[3]));
        return true;
    case 326: // copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)
        amd64_syscall_result_dword(cpu, sys_copy_file_range_guest(
                (fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3],
                raw_args[4], (uint_t) raw_args[5]));
        return true;
    // splice(fd_in, off_in, fd_out, off_out, len, flags) -- the third member of
    // that family and the one that was left behind. The legacy table routed it
    // to sys_splice, the i386 entry point, whose two offset arguments are
    // 32-bit addr_t and whose count is a 32-bit dword_t. A guest offset
    // pointer that does not fit a dword is exactly what the marshaller refuses,
    // so `splice(fd, &off, ...)` with `off` anywhere but the low 4 GiB
    // SIGSYS-KILLED the caller. Measured on devuan-amd64-test: the same call
    // with the offset on the stack (0xffffec78) returns 4, and with the offset
    // in an mmap'd page (0x7ffffdfc7000) dies with "Bad system call". A
    // >4 GiB count was silently truncated by the same signature.
    case 275:
        amd64_syscall_result_dword(cpu, sys_splice_guest(
                (fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3],
                raw_args[4], (dword_t) raw_args[5]));
        return true;
    // preadv/pwritev(fd, iov, iovcnt, pos_l, pos_h) -- native so the 64-bit
    // iovec pointer and a >4GiB offset survive the marshaller. On a 64-bit ABI
    // pos_l already carries the whole offset (the kernel's pos_from_hilo
    // shifts pos_h clean out of a 64-bit loff_t), same as arm64's 69/70.
    case 295:
        amd64_syscall_result_dword(cpu, sys_preadv_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2],
                (off_t_) raw_args[3]));
        return true;
    case 296:
        amd64_syscall_result_dword(cpu, sys_pwritev_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2],
                (off_t_) raw_args[3]));
        return true;
    case 327: // preadv2(fd, iov, iovcnt, pos_l, pos_h, flags) -- native so the
              // 64-bit iovec pointer and pos survive the marshaller
        amd64_syscall_result_dword(cpu, sys_preadv2_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2],
                (off_t_) raw_args[3], (uint_t) raw_args[5]));
        return true;
    case 328: // pwritev2(fd, iov, iovcnt, pos_l, pos_h, flags)
        amd64_syscall_result_dword(cpu, sys_pwritev2_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2],
                (off_t_) raw_args[3], (uint_t) raw_args[5]));
        return true;
    // vmsplice(fd, iov, iovcnt, flags). The legacy table routed this to
    // sys_vmsplice, which is the i386 entry point: it takes a 32-bit addr_t
    // and, worse, hardcodes GUEST_ABI_I386 for the iovec layout. An amd64
    // iovec is {void *64, size_t 64}; read as i386's {u32, u32}, the base and
    // length of every entry come out of the wrong halves, so the call failed
    // with EFAULT on addresses that were perfectly valid. The legacy dispatch's
    // dword-fit check could never have caught it: a guest stack address does
    // fit in 32 bits, and it was the STRUCT being misread, not the pointer.
    //
    // sys_vmsplice_guest takes the full-width address and uses current->abi,
    // which is how arm64 has always reached it (case 75 of the arm64 legacy
    // switch, which is why only amd64 failed). readv/writev above are the
    // same shape.
    case 278:
        amd64_syscall_result_dword(cpu, sys_vmsplice_guest(
                (fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    // tee(fd_in, fd_out, len, flags): the length is 64 bits wide.
    case 276:
        amd64_syscall_result_dword(cpu, sys_tee_guest(
                (fd_t) raw_args[0], (fd_t) raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    // fsopen/fsconfig/move_mount (new mount API, fs/mount.c) carry real
    // 64-bit guest pointer args (fsname/key/value/from_path/to_path) that
    // would trip the legacy marshalled dispatch's dword-fit check on a
    // typical amd64 mmap address -- native, same reasoning as sendfile/
    // copy_file_range above. fsmount has no pointer args and stays on the
    // plain legacy path (see amd64_syscall_legacy_arg_count).
    case 430: // fsopen(fsname, flags)
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_fsopen_guest(
                raw_args[0], (dword_t) raw_args[1]));
        return true;
    case 431: // fsconfig(fd, cmd, key, value, aux)
        amd64_syscall_result_dword(cpu, sys_fsconfig_guest(
                (fd_t) raw_args[0], (dword_t) raw_args[1], raw_args[2], raw_args[3],
                (int_t) raw_args[4]));
        return true;
    case 429: // move_mount(from_dfd, from_path, to_dfd, to_path, flags)
        amd64_syscall_result_dword(cpu, sys_move_mount_guest(
                (fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3],
                (dword_t) raw_args[4]));
        return true;
    case 442: // mount_setattr(dfd, path, flags, uattr, usize)
        amd64_syscall_result_dword(cpu, sys_mount_setattr_guest(
                (fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], raw_args[3],
                raw_args[4]));
        return true;
    case 428: // open_tree(dfd, path, flags)
        amd64_syscall_result_dword(cpu, sys_open_tree_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2]));
        return true;
    case 433: // fspick(dfd, path, flags)
        amd64_syscall_result_dword(cpu, sys_fspick_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2]));
        return true;
    case 301: // fanotify_mark(fd, flags, mask, dfd, path)
        amd64_syscall_result_dword(cpu, (dword_t) sys_fanotify_mark_guest((fd_t) raw_args[0],
                (dword_t) raw_args[1], raw_args[2], (fd_t) raw_args[3], raw_args[4]));
        return true;
    case 303: // name_to_handle_at(dfd, path, handle, mnt_id, flags)
        amd64_syscall_result_dword(cpu, sys_name_to_handle_at_guest((fd_t) raw_args[0], raw_args[1],
                raw_args[2], raw_args[3], (dword_t) raw_args[4]));
        return true;
    case 304: // open_by_handle_at(mountfd, handle, flags)
        amd64_syscall_result_dword(cpu, (dword_t) sys_open_by_handle_at_guest((fd_t) raw_args[0],
                raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 248: // add_key(type, desc, payload, len, keyring)
        amd64_syscall_result_dword(cpu, (dword_t) sys_add_key_guest(raw_args[0], raw_args[1],
                raw_args[2], raw_args[3], (int_t) raw_args[4]));
        return true;
    case 249: // request_key(type, desc, callout, keyring)
        amd64_syscall_result_dword(cpu, (dword_t) sys_request_key_guest(raw_args[0], raw_args[1],
                raw_args[2], (int_t) raw_args[3]));
        return true;
    case 250: // keyctl(cmd, ...)
        amd64_syscall_result_dword(cpu, (dword_t) sys_keyctl_guest((dword_t) raw_args[0], raw_args[1],
                raw_args[2], raw_args[3], raw_args[4]));
        return true;
    case 179: // quotactl(cmd, special, id, addr)
        amd64_syscall_result_dword(cpu, (dword_t) sys_quotactl_guest((dword_t) raw_args[0],
                raw_args[1], (dword_t) raw_args[2], raw_args[3]));
        return true;
    case 443: // quotactl_fd(fd, cmd, id, addr)
        amd64_syscall_result_dword(cpu, (dword_t) sys_quotactl_fd_guest((fd_t) raw_args[0],
                (dword_t) raw_args[1], (dword_t) raw_args[2], raw_args[3]));
        return true;
    case 447: // memfd_secret(flags)
        amd64_syscall_result_dword(cpu, (dword_t) sys_memfd_secret((dword_t) raw_args[0]));
        return true;
    case 323: // userfaultfd(flags)
        amd64_syscall_result_dword(cpu, (dword_t) sys_userfaultfd((dword_t) raw_args[0]));
        return true;
    case 321: // bpf(cmd, attr, size)
        amd64_syscall_result_dword(cpu, (dword_t) sys_bpf_guest((dword_t) raw_args[0],
                raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 444: // landlock_create_ruleset(attr, size, flags)
        amd64_syscall_result_dword(cpu, (dword_t) sys_landlock_create_ruleset(raw_args[0],
                raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 445: // landlock_add_rule(fd, type, attr, flags)
        amd64_syscall_result_dword(cpu, (dword_t) sys_landlock_add_rule((fd_t) raw_args[0],
                (dword_t) raw_args[1], raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 446: // landlock_restrict_self(fd, flags)
        amd64_syscall_result_dword(cpu, (dword_t) sys_landlock_restrict_self((fd_t) raw_args[0],
                (dword_t) raw_args[1]));
        return true;
    case 449: // futex_waitv(waiters, nr, flags, timeout, clockid)
    {
        dword_t result = sys_futex_waitv_guest(raw_args[0], (dword_t) raw_args[1],
                (dword_t) raw_args[2], raw_args[3], (dword_t) raw_args[4]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 451: // cachestat(fd, range, cstat, flags)
        amd64_syscall_result_dword(cpu, sys_cachestat_guest((fd_t) raw_args[0], raw_args[1],
                raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 454: // futex_wake(uaddr, mask, nr, flags)
        amd64_syscall_result_dword(cpu, sys_futex_wake2_guest(raw_args[0], raw_args[1],
                (sdword_t) raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 455: // futex_wait(uaddr, val, mask, flags, timeout, clockid)
    {
        dword_t result = sys_futex_wait2_guest(raw_args[0], raw_args[1], raw_args[2],
                (dword_t) raw_args[3], raw_args[4], (dword_t) raw_args[5]);
        if (syscall_result_should_restart(&result))
            prepare_syscall_restart(cpu, &amd64_syscall_dispatch, syscall_num, raw_args[0]);
        else
            amd64_syscall_result_dword(cpu, result);
        return true;
    }
    case 456: // futex_requeue(waiters, flags, nr_wake, nr_requeue)
        amd64_syscall_result_dword(cpu, sys_futex_requeue_guest(raw_args[0],
                (dword_t) raw_args[1], (sdword_t) raw_args[2], (sdword_t) raw_args[3]));
        return true;
    case 457: // statmount(req, buf, bufsize, flags)
        amd64_syscall_result_dword(cpu, sys_statmount_guest(raw_args[0], raw_args[1],
                raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 458: // listmount(req, ids, nr_ids, flags)
        amd64_syscall_result_dword(cpu, sys_listmount_guest(raw_args[0], raw_args[1],
                raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 462: // mseal(start, len, flags)
        amd64_syscall_result_dword(cpu, sys_mseal_guest(raw_args[0], raw_args[1], raw_args[2]));
        return true;
    case 463: // setxattrat(dfd, path, at_flags, name, args, size)
        amd64_syscall_result_dword(cpu, sys_setxattrat_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4], raw_args[5]));
        return true;
    case 464: // getxattrat(dfd, path, at_flags, name, args, size)
        amd64_syscall_result_dword(cpu, sys_getxattrat_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4], raw_args[5]));
        return true;
    case 465: // listxattrat(dfd, path, at_flags, list, size)
        amd64_syscall_result_dword(cpu, sys_listxattrat_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4]));
        return true;
    case 466: // removexattrat(dfd, path, at_flags, name)
        amd64_syscall_result_dword(cpu, sys_removexattrat_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3]));
        return true;
    case 467: // open_tree_attr(dfd, path, flags, attr, size)
        amd64_syscall_result_dword(cpu, sys_open_tree_attr_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4]));
        return true;
    case 468: // file_getattr(dfd, path, attr, size, at_flags)
        amd64_syscall_result_dword(cpu, sys_file_getattr_guest((fd_t) raw_args[0], raw_args[1],
                raw_args[2], raw_args[3], (dword_t) raw_args[4]));
        return true;
    case 469: // file_setattr(dfd, path, attr, size, at_flags)
        amd64_syscall_result_dword(cpu, sys_file_setattr_guest((fd_t) raw_args[0], raw_args[1],
                raw_args[2], raw_args[3], (dword_t) raw_args[4]));
        return true;

    // The io_* family, for the same reason again, and here it is unavoidable
    // rather than merely typical: an aio_context_t IS the address of the
    // context's ring page, so EVERY call after io_setup carries a 64-bit
    // address in arg 0. The legacy path refused to truncate it and SIGSYS'd
    // io_submit -- correctly; truncating an opaque handle would have been the
    // worse outcome. min_nr/nr are longs, hence the sqword casts.
    case 206: // io_setup(nr_events, ctx_idp)
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_io_setup_guest(
                (uint_t) raw_args[0], raw_args[1]));
        return true;
    case 207: // io_destroy(ctx)
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_io_destroy_guest(
                raw_args[0]));
        return true;
    case 208: // io_getevents(ctx, min_nr, nr, events, timeout)
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_io_getevents_guest(
                raw_args[0], (sqword_t) raw_args[1], (sqword_t) raw_args[2],
                raw_args[3], raw_args[4]));
        return true;
    case 333: // io_pgetevents(ctx, min_nr, nr, events, timeout, sig)
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_io_pgetevents_guest(
                raw_args[0], (sqword_t) raw_args[1], (sqword_t) raw_args[2],
                raw_args[3], raw_args[4], raw_args[5]));
        return true;
    case 221: // fadvise64(fd, offset, len, advice)
        amd64_syscall_result_dword(cpu, sys_fadvise((fd_t) raw_args[0], (sqword_t) raw_args[1],
                (sqword_t) raw_args[2], (dword_t) raw_args[3]));
        return true;
    case 209: // io_submit(ctx, nr, iocbpp)
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_io_submit_guest(
                raw_args[0], (sqword_t) raw_args[1], raw_args[2]));
        return true;
    case 210: // io_cancel(ctx, iocb, result)
        amd64_syscall_result_qword(cpu, (qword_t) (sqword_t) sys_io_cancel_guest(
                raw_args[0], raw_args[1], raw_args[2]));
        return true;
    default:
        return false;
    }
}

// The amd64 system calls answered here rather than through the legacy
// table, in three switches by subject. True when one of them answered.
static bool handle_amd64_native_memory_syscall(struct cpu_state *cpu, qword_t syscall_num,
        const qword_t raw_args[6]) {
    return amd64_native_common(cpu, syscall_num, raw_args) ||
        amd64_native_process_and_at(cpu, syscall_num, raw_args) ||
        amd64_native_ipc_and_io(cpu, syscall_num, raw_args);
}
