// Part of kernel/calls.c, which #includes it here: the i386 system call table, and the offset-pair wrappers it shares with amd64.
// Not compiled on its own: kept in calls.c's translation unit because the
// system call entry is hot, and a call that crossed files would not inline.

// Positioned I/O whose 64-bit offset arrives as a (low, high) dword pair.
// That is the real i386 kernel ABI (compat_sys_x86_pread and friends take
// poslo/poshi in two consecutive arg registers, because x86-32 has no
// even-register-pair alignment rule), and it is also the shape
// marshal_syscall_args_legacy hands the amd64 table after splitting the
// single 64-bit offset register. Wiring sys_pread/sys_pwrite into a table
// directly instead does not work: their 4th parameter is a 64-bit off_t_,
// but the legacy dispatcher only ever passes six dwords, so the high half
// is dropped -- an i386 guest's pwrite at 5GiB silently landed at 1GiB and
// clobbered whatever was there, with a success return and the right byte
// count. Not "_amd64" any more precisely because i386 needs it too.
static dword_t sys_pread_off_pair(fd_t f, addr_t buf_addr, dword_t size,
        dword_t off_low, dword_t off_high, dword_t UNUSED(unused)) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_pread(f, buf_addr, size, off);
}

static dword_t sys_pwrite_off_pair(fd_t f, addr_t buf_addr, dword_t size,
        dword_t off_low, dword_t off_high, dword_t UNUSED(unused)) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_pwrite(f, buf_addr, size, off);
}

// Legacy 32-bit-pointer fallback for the amd64 table slots;
// handle_amd64_native_memory_syscall intercepts 295/296/327/328 first with the
// 64-bit-safe sys_{preadv,pwritev}{,2}_guest, so these never actually run --
// they only need to exist so the table entries aren't NULL (the NULL check in
// handle_syscall_interrupt runs before the native intercept).
static dword_t sys_preadv_amd64(fd_t f, addr_t iovec_addr, dword_t iovec_count,
        dword_t off_low, dword_t off_high, dword_t UNUSED(unused)) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_preadv_guest(f, iovec_addr, iovec_count, off);
}

static dword_t sys_pwritev_amd64(fd_t f, addr_t iovec_addr, dword_t iovec_count,
        dword_t off_low, dword_t off_high, dword_t UNUSED(unused)) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_pwritev_guest(f, iovec_addr, iovec_count, off);
}

static dword_t sys_preadv2_amd64(fd_t f, addr_t iovec_addr, dword_t iovec_count,
        dword_t off_low, dword_t off_high, dword_t flags) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_preadv2_guest(f, iovec_addr, iovec_count, off, flags);
}

static dword_t sys_pwritev2_amd64(fd_t f, addr_t iovec_addr, dword_t iovec_count,
        dword_t off_low, dword_t off_high, dword_t flags) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_pwritev2_guest(f, iovec_addr, iovec_count, off, flags);
}

// i386 preadv/pwritev/preadv2/pwritev2 (333/334/378/379). Same (poslo, poshi)
// offset pair as pread/pwrite above, but the vector itself has to be read with
// the 32-bit iovec layout, so these cannot share the amd64 wrappers.
static dword_t sys_preadv_i386(fd_t f, addr_t iovec_addr, dword_t iovec_count,
        dword_t off_low, dword_t off_high, dword_t UNUSED(unused)) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_preadv_i386_guest(f, iovec_addr, iovec_count, off);
}

static dword_t sys_pwritev_i386(fd_t f, addr_t iovec_addr, dword_t iovec_count,
        dword_t off_low, dword_t off_high, dword_t UNUSED(unused)) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_pwritev_i386_guest(f, iovec_addr, iovec_count, off);
}

static dword_t sys_preadv2_i386(fd_t f, addr_t iovec_addr, dword_t iovec_count,
        dword_t off_low, dword_t off_high, dword_t flags) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_preadv2_i386_guest(f, iovec_addr, iovec_count, off, flags);
}

static dword_t sys_pwritev2_i386(fd_t f, addr_t iovec_addr, dword_t iovec_count,
        dword_t off_low, dword_t off_high, dword_t flags) {
    off_t_ off = ((off_t_) off_high << 32) | off_low;
    return sys_pwritev2_i386_guest(f, iovec_addr, iovec_count, off, flags);
}

static dword_t sys_truncate_amd64(addr_t path_addr, dword_t size_low, dword_t size_high,
        dword_t UNUSED(unused3), dword_t UNUSED(unused4), dword_t UNUSED(unused5)) {
    return sys_truncate64(path_addr, size_low, size_high);
}

static dword_t sys_ftruncate_amd64(fd_t f, dword_t size_low, dword_t size_high,
        dword_t UNUSED(unused3), dword_t UNUSED(unused4), dword_t UNUSED(unused5)) {
    return sys_ftruncate64(f, size_low, size_high);
}

static dword_t sys_fallocate_amd64(fd_t f, dword_t mode, dword_t offset_low, dword_t offset_high,
        dword_t len_low, dword_t len_high) {
    return sys_fallocate(f, mode, offset_low, offset_high, len_low, len_high);
}

// The syscall tables intentionally cast handlers with varied signatures to the
// uniform syscall_t; the dispatcher always invokes them with the correct
// arguments. clang reports __GNUC__ as 4, so the is_gcc(8) guard alone left the
// suppression disabled under clang (the actual compiler), producing hundreds of
// -Wcast-function-type-mismatch warnings.
#if is_gcc(8) || defined(__clang__)
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif
static syscall_t i386_syscall_table[] = {
    [1]   = (syscall_t) sys_exit,
    [2]   = (syscall_t) sys_fork,
    [3]   = (syscall_t) sys_read,
    [4]   = (syscall_t) sys_write,
    [5]   = (syscall_t) sys_open,
    [6]   = (syscall_t) sys_close,
    [7]   = (syscall_t) sys_waitpid,
    [8]   = (syscall_t) sys_creat, // creat
    [9]   = (syscall_t) sys_link,
    [10]  = (syscall_t) sys_unlink,
    [11]  = (syscall_t) sys_execve,
    [12]  = (syscall_t) sys_chdir,
    [13]  = (syscall_t) sys_time,
    [14]  = (syscall_t) sys_mknod,
    [15]  = (syscall_t) sys_chmod,
    [16]  = (syscall_t) sys_lchown16,
    [18]  = (syscall_t) sys_oldstat,
    [19]  = (syscall_t) sys_lseek,
    [20]  = (syscall_t) sys_getpid,
    [21]  = (syscall_t) sys_mount,
    [22]  = (syscall_t) sys_oldumount,
    [23]  = (syscall_t) sys_setuid16,
    [24]  = (syscall_t) sys_getuid16,
    [25]  = (syscall_t) sys_stime,
    [26]  = (syscall_t) sys_ptrace,
    [27]  = (syscall_t) sys_alarm,
    [28]  = (syscall_t) sys_oldfstat,
    [29]  = (syscall_t) sys_pause,
    [30]  = (syscall_t) sys_utime,
    [33]  = (syscall_t) sys_access,
    [34]  = (syscall_t) sys_nice,
    [36]  = (syscall_t) syscall_success_stub, // sync
    [37]  = (syscall_t) sys_kill,
    [38]  = (syscall_t) sys_rename,
    [39]  = (syscall_t) sys_mkdir,
    [40]  = (syscall_t) sys_rmdir,
    [41]  = (syscall_t) sys_dup,
    [42]  = (syscall_t) sys_pipe,
    [43]  = (syscall_t) sys_times,
    [45]  = (syscall_t) sys_brk,
    [46]  = (syscall_t) sys_setgid16,
    [47]  = (syscall_t) sys_getgid16,
    [48]  = (syscall_t) sys_signal,
    [49]  = (syscall_t) sys_geteuid16,
    [50]  = (syscall_t) sys_getegid16,
    [51]  = (syscall_t) sys_acct,
    [52]  = (syscall_t) sys_umount2,
    [54]  = (syscall_t) sys_ioctl,
    [55]  = (syscall_t) sys_fcntl32,
    [57]  = (syscall_t) sys_setpgid,
    [59]  = (syscall_t) sys_oldolduname,
    [60]  = (syscall_t) sys_umask,
    [61]  = (syscall_t) sys_chroot,
    [62]  = (syscall_t) sys_ustat,
    [63]  = (syscall_t) sys_dup2,
    [64]  = (syscall_t) sys_getppid,
    [65]  = (syscall_t) sys_getpgrp,
    [66]  = (syscall_t) sys_setsid,
    [67]  = (syscall_t) sys_sigaction,
    [68]  = (syscall_t) sys_sgetmask,
    [69]  = (syscall_t) sys_ssetmask,
    [70]  = (syscall_t) sys_setreuid16,
    [71]  = (syscall_t) sys_setregid16,
    [73]  = (syscall_t) sys_sigpending,
    [74]  = (syscall_t) sys_sethostname,
    [75]  = (syscall_t) sys_setrlimit32,
    [76]  = (syscall_t) sys_old_getrlimit32,
    [77]  = (syscall_t) sys_getrusage,
    [78]  = (syscall_t) sys_gettimeofday,
    [79]  = (syscall_t) sys_settimeofday,
    [80]  = (syscall_t) sys_getgroups16,
    [81]  = (syscall_t) sys_setgroups16,
    [82]  = (syscall_t) sys_old_select,
    [83]  = (syscall_t) sys_symlink,
    [84]  = (syscall_t) sys_oldlstat,
    [85]  = (syscall_t) sys_readlink,
    [87]  = (syscall_t) sys_swapon,
    [88]  = (syscall_t) sys_reboot,
    [89]  = (syscall_t) sys_old_readdir,
    [90]  = (syscall_t) sys_mmap,
    [91]  = (syscall_t) sys_munmap,
    [92]  = (syscall_t) sys_truncate,
    [93]  = (syscall_t) sys_ftruncate,
    [94]  = (syscall_t) sys_fchmod,
    [95]  = (syscall_t) sys_fchown16,
    [96]  = (syscall_t) sys_getpriority,
    [97]  = (syscall_t) sys_setpriority,
    [99]  = (syscall_t) sys_statfs,
    [100] = (syscall_t) sys_fstatfs,
    [102] = (syscall_t) sys_socketcall,
    [103] = (syscall_t) sys_syslog,
    [104] = (syscall_t) sys_setitimer,
    [105] = (syscall_t) sys_getitimer,
    [106] = (syscall_t) sys_stat,
    [107] = (syscall_t) sys_lstat,
    [108] = (syscall_t) sys_fstat,
    [109] = (syscall_t) sys_olduname,
    [111] = (syscall_t) syscall_success_stub, // vhangup (tty-cleanup no-op)
    [114] = (syscall_t) sys_wait4,
    [115] = (syscall_t) sys_swapoff,
    [116] = (syscall_t) sys_sysinfo,
    [117] = (syscall_t) sys_ipc,
    [118] = (syscall_t) sys_fsync,
    [119] = (syscall_t) sys_sigreturn,
    [120] = (syscall_t) sys_clone,
    [121] = (syscall_t) sys_setdomainname,
    [122] = (syscall_t) sys_uname,
    [124] = (syscall_t) sys_adjtimex, // adjtimex
    [125] = (syscall_t) sys_mprotect,
    [126] = (syscall_t) sys_sigprocmask,
    [131] = (syscall_t) sys_quotactl,
    [132] = (syscall_t) sys_getpgid,
    [133] = (syscall_t) sys_fchdir,
    [136] = (syscall_t) sys_personality,
    [138] = (syscall_t) sys_setfsuid16,
    [139] = (syscall_t) sys_setfsgid16,
    [140] = (syscall_t) sys__llseek,
    [141] = (syscall_t) sys_getdents,
    [142] = (syscall_t) sys_select,
    [143] = (syscall_t) sys_flock,
    [144] = (syscall_t) sys_msync,
    [145] = (syscall_t) sys_readv,
    [146] = (syscall_t) sys_writev,
    [147] = (syscall_t) sys_getsid,
    [148] = (syscall_t) sys_fsync, // fdatasync
    [150] = (syscall_t) sys_mlock,
    [151] = (syscall_t) sys_munlock,
    [152] = (syscall_t) sys_mlockall,
    [153] = (syscall_t) sys_munlockall,
    [154] = (syscall_t) sys_sched_setparam,
    [155] = (syscall_t) sys_sched_getparam,
    [156] = (syscall_t) sys_sched_setscheduler,
    [157] = (syscall_t) sys_sched_getscheduler,
    [158] = (syscall_t) sys_sched_yield,
    [159] = (syscall_t) sys_sched_get_priority_max,
    [160] = (syscall_t) sys_sched_get_priority_min,
    [161] = (syscall_t) sys_sched_rr_get_interval,
    [162] = (syscall_t) sys_nanosleep,
    [163] = (syscall_t) sys_mremap,
    [164] = (syscall_t) sys_setresuid16,
    [165] = (syscall_t) sys_getresuid16,
    [168] = (syscall_t) sys_poll,
    [170] = (syscall_t) sys_setresgid16,
    [171] = (syscall_t) sys_getresgid16,
    [172] = (syscall_t) sys_prctl,
    [173] = (syscall_t) sys_rt_sigreturn,
    [174] = (syscall_t) sys_rt_sigaction,
    [175] = (syscall_t) sys_rt_sigprocmask,
    [176] = (syscall_t) sys_rt_sigpending,
    [177] = (syscall_t) sys_rt_sigtimedwait,
    [178] = (syscall_t) sys_rt_sigqueueinfo,
    [179] = (syscall_t) sys_rt_sigsuspend,
    // NOT sys_pread/sys_pwrite: their 64-bit off_t_ cannot survive the
    // six-dword legacy dispatcher. See sys_pread_off_pair.
    [180] = (syscall_t) sys_pread_off_pair,
    [181] = (syscall_t) sys_pwrite_off_pair,
    [182] = (syscall_t) sys_chown16,
    [183] = (syscall_t) sys_getcwd,
    [184] = (syscall_t) sys_capget,
    [185] = (syscall_t) sys_capset,
    [186] = (syscall_t) sys_sigaltstack,
    [187] = (syscall_t) sys_sendfile,
    [190] = (syscall_t) sys_vfork,
    [191] = (syscall_t) sys_getrlimit32,
    [192] = (syscall_t) sys_mmap2,
    [193] = (syscall_t) sys_truncate64,
    [194] = (syscall_t) sys_ftruncate64,
    [195] = (syscall_t) sys_stat64,
    [196] = (syscall_t) sys_lstat64,
    [197] = (syscall_t) sys_fstat64,
    [198] = (syscall_t) sys_lchown,
    [199] = (syscall_t) sys_getuid32,
    [200] = (syscall_t) sys_getgid32,
    [201] = (syscall_t) sys_geteuid32,
    [202] = (syscall_t) sys_getegid32,
    [203] = (syscall_t) sys_setreuid,
    [204] = (syscall_t) sys_setregid,
    [205] = (syscall_t) sys_getgroups,
    [206] = (syscall_t) sys_setgroups,
    [207] = (syscall_t) sys_fchown32,
    [208] = (syscall_t) sys_setresuid,
    [209] = (syscall_t) sys_getresuid,
    [210] = (syscall_t) sys_setresgid,
    [211] = (syscall_t) sys_getresgid,
    [212] = (syscall_t) sys_chown32,
    [213] = (syscall_t) sys_setuid,
    [214] = (syscall_t) sys_setgid,
    [215] = (syscall_t) sys_setfsuid,
    [216] = (syscall_t) sys_setfsgid,
    [217] = (syscall_t) sys_pivot_root,
    [218] = (syscall_t) sys_mincore,
    [219] = (syscall_t) sys_madvise,
    [220] = (syscall_t) sys_getdents64,
    [221] = (syscall_t) sys_fcntl,
    [224] = (syscall_t) sys_gettid,
    [225] = (syscall_t) syscall_success_stub, // readahead
    [226] = (syscall_t) sys_setxattr,
    [227] = (syscall_t) sys_lsetxattr,
    [228] = (syscall_t) sys_fsetxattr,
    [229] = (syscall_t) sys_getxattr,
    [230] = (syscall_t) sys_lgetxattr,
    [231] = (syscall_t) sys_fgetxattr,
    [232] = (syscall_t) sys_listxattr,
    [233] = (syscall_t) sys_llistxattr,
    [234] = (syscall_t) sys_flistxattr,
    [235] = (syscall_t) sys_removexattr,
    [236] = (syscall_t) sys_lremovexattr,
    [237] = (syscall_t) sys_fremovexattr,
    [238] = (syscall_t) sys_tkill,
    [239] = (syscall_t) sys_sendfile64,
    [240] = (syscall_t) sys_futex,
    [241] = (syscall_t) sys_sched_setaffinity,
    [242] = (syscall_t) sys_sched_getaffinity,
    [243] = (syscall_t) sys_set_thread_area,
    [244] = (syscall_t) sys_get_thread_area,
    // The io_* family. 246-249 were absent rather than stubbed, and absent is
    // worse: a missing entry is a "missing syscall" SIGSYS kill instead of an
    // errno, so a 32-bit guest touching AIO died without even a log line.
    [245] = (syscall_t) sys_io_setup,
    [246] = (syscall_t) sys_io_destroy,
    [247] = (syscall_t) sys_io_getevents,
    [248] = (syscall_t) sys_io_submit,
    [249] = (syscall_t) sys_io_cancel,
    [250] = (syscall_t) sys_fadvise64,
    [252] = (syscall_t) sys_exit_group,
    [254] = (syscall_t) sys_epoll_create0,
    [255] = (syscall_t) sys_epoll_ctl,
    [256] = (syscall_t) sys_epoll_wait,
    [258] = (syscall_t) sys_set_tid_address,
    [259] = (syscall_t) sys_timer_create,
    [260] = (syscall_t) sys_timer_settime,
    [261] = (syscall_t) sys_timer_gettime,
    [262] = (syscall_t) sys_timer_getoverrun,
    [263] = (syscall_t) sys_timer_delete,
    [264] = (syscall_t) sys_clock_settime,
    [265] = (syscall_t) sys_clock_gettime,
    [266] = (syscall_t) sys_clock_getres,
    [267] = (syscall_t) sys_clock_nanosleep,
    [268] = (syscall_t) sys_statfs64,
    [269] = (syscall_t) sys_fstatfs64,
    [270] = (syscall_t) sys_tgkill,
    [271] = (syscall_t) sys_utimes,
    [272] = (syscall_t) sys_fadvise64_64,
    [274] = (syscall_t) sys_mbind,
    [275] = (syscall_t) sys_get_mempolicy,
    [276] = (syscall_t) sys_set_mempolicy,
    [277] = (syscall_t) sys_mq_open,
    [278] = (syscall_t) sys_mq_unlink,
    [279] = (syscall_t) sys_mq_timedsend,
    [280] = (syscall_t) sys_mq_timedreceive,
    [281] = (syscall_t) sys_mq_notify,
    [282] = (syscall_t) sys_mq_getsetattr,
    [284] = (syscall_t) sys_waitid,
    [286] = (syscall_t) sys_add_key,
    [287] = (syscall_t) sys_request_key,
    [288] = (syscall_t) sys_keyctl,
    [289] = (syscall_t) sys_ioprio_set,
    [290] = (syscall_t) sys_ioprio_get,
    [291] = (syscall_t) sys_inotify_init,
    [292] = (syscall_t) sys_inotify_add_watch,
    [293] = (syscall_t) sys_inotify_rm_watch,
    [295] = (syscall_t) sys_openat,
    [296] = (syscall_t) sys_mkdirat,
    [297] = (syscall_t) sys_mknodat,
    [298] = (syscall_t) sys_fchownat,
    [299] = (syscall_t) sys_futimesat,
    [300] = (syscall_t) sys_fstatat64,
    [301] = (syscall_t) sys_unlinkat,
    [302] = (syscall_t) sys_renameat,
    [303] = (syscall_t) sys_linkat,
    [304] = (syscall_t) sys_symlinkat,
    [305] = (syscall_t) sys_readlinkat,
    [306] = (syscall_t) sys_fchmodat,
    [307] = (syscall_t) sys_faccessat,
    [308] = (syscall_t) sys_pselect,
    [309] = (syscall_t) sys_ppoll,
    [310] = (syscall_t) sys_unshare,
    [311] = (syscall_t) sys_set_robust_list,
    [312] = (syscall_t) sys_get_robust_list,
    [313] = (syscall_t) sys_splice,
    [315] = (syscall_t) sys_tee,
    [316] = (syscall_t) sys_vmsplice,
    [314] = (syscall_t) syscall_success_stub, // sync_file_range
    [318] = (syscall_t) sys_getcpu,
    [319] = (syscall_t) sys_epoll_pwait,
    [320] = (syscall_t) sys_utimensat,
    [321] = (syscall_t) sys_signalfd,
    [322] = (syscall_t) sys_timerfd_create,
    [323] = (syscall_t) sys_eventfd,
    [324] = (syscall_t) sys_fallocate,
    [325] = (syscall_t) sys_timerfd_settime,
    [326] = (syscall_t) sys_timerfd_gettime,
    [327] = (syscall_t) sys_signalfd4,
    [328] = (syscall_t) sys_eventfd2,
    [329] = (syscall_t) sys_epoll_create,
    [330] = (syscall_t) sys_dup3,
    [331] = (syscall_t) sys_pipe2,
    [332] = (syscall_t) sys_inotify_init1,
    [333] = (syscall_t) sys_preadv_i386,
    [334] = (syscall_t) sys_pwritev_i386,
    [335] = (syscall_t) sys_rt_tgsigqueueinfo,
    [336] = (syscall_t) syscall_stub_silent, // perf_event_open -- see arm64 [241]
    [337] = (syscall_t) sys_recvmmsg,
    [338] = (syscall_t) sys_fanotify_init,
    [339] = (syscall_t) sys_fanotify_mark,
    [340] = (syscall_t) sys_prlimit64,
    [341] = (syscall_t) sys_name_to_handle_at,
    [342] = (syscall_t) sys_open_by_handle_at,
    [343] = (syscall_t) sys_clock_adjtime, // clock_adjtime (EPERM: iSH can't slew the iOS clock)
    [344] = (syscall_t) sys_syncfs,
    [345] = (syscall_t) sys_sendmmsg,
    [346] = (syscall_t) sys_setns,
    [347] = (syscall_t) sys_process_vm_readv,
    [348] = (syscall_t) sys_process_vm_writev,
    [349] = (syscall_t) sys_kcmp,
    [351] = (syscall_t) sys_sched_setattr,
    [352] = (syscall_t) sys_sched_getattr,
    [353] = (syscall_t) sys_renameat2,
    [354] = (syscall_t) sys_seccomp,
    [355] = (syscall_t) sys_getrandom,
    [356] = (syscall_t) sys_memfd_create,
    [358] = (syscall_t) sys_execveat,
    [359] = (syscall_t) sys_socket,
    [360] = (syscall_t) sys_socketpair,
    [361] = (syscall_t) sys_bind,
    [362] = (syscall_t) sys_connect,
    [363] = (syscall_t) sys_listen,
    [364] = (syscall_t) sys_accept4,
    [365] = (syscall_t) sys_getsockopt,
    [366] = (syscall_t) sys_setsockopt,
    [367] = (syscall_t) sys_getsockname,
    [368] = (syscall_t) sys_getpeername,
    [369] = (syscall_t) sys_sendto,
    [370] = (syscall_t) sys_sendmsg,
    [371] = (syscall_t) sys_recvfrom,
    [372] = (syscall_t) sys_recvmsg,
    [373] = (syscall_t) sys_shutdown,
    [375] = (syscall_t) sys_membarrier, // membarrier
    [376] = (syscall_t) sys_mlock2,
    [377] = (syscall_t) sys_copy_file_range,
    [378] = (syscall_t) sys_preadv2_i386,
    [379] = (syscall_t) sys_pwritev2_i386,
    [383] = (syscall_t) sys_statx,
    [384] = (syscall_t) sys_arch_prctl,
    [385] = (syscall_t) sys_io_pgetevents,
    [386] = (syscall_t) sys_rseq,
    // Direct SysV IPC syscalls, added to i386 in Linux 4.19 alongside the
    // older sys_ipc(2) multiplexer at [117]. 394 is semctl, not semtimedop:
    // semtimedop is 392 (the time32 flavour; the timeout is ignored either
    // way). Having semtimedop at 394 meant every modern-musl semctl(2) --
    // musl calls 394 directly when __NR_semctl is defined -- was interpreted
    // as a semop vector, returning EFAULT for a perfectly valid call.
    [392] = (syscall_t) sys_semtimedop,
    [393] = (syscall_t) sys_semget,
    [394] = (syscall_t) sys_semctl,
    [395] = (syscall_t) sys_shmget,
    [396] = (syscall_t) sys_shmctl,
    [397] = (syscall_t) sys_shmat,
    [398] = (syscall_t) sys_shmdt,
    [399] = (syscall_t) sys_msgget,
    [400] = (syscall_t) sys_msgsnd,
    [401] = (syscall_t) sys_msgrcv,
    [402] = (syscall_t) sys_msgctl,
    [403] = (syscall_t) sys_clock_gettime64, // clock_gettime64
    [404] = (syscall_t) sys_clock_settime64, // clock_settime64
    [405] = (syscall_t) sys_clock_adjtime64, // clock_adjtime64 (read-state -> chronyd monitor-only)
    [406] = (syscall_t) sys_clock_getres_time64, // clock_getres_time64
    [407] = (syscall_t) sys_clock_nanosleep_time64, // clock_nanosleep_time64
    [408] = (syscall_t) sys_timer_gettime64, // timer_gettime64
    [409] = (syscall_t) sys_timer_settime64, // timer_settime64
    [410] = (syscall_t) sys_timerfd_gettime64, // timerfd_gettime64
    [411] = (syscall_t) sys_timerfd_settime64, // timerfd_settime64
    [412] = (syscall_t) sys_utimensat64, // utimensat_time64
    [413] = (syscall_t) sys_pselect_time64, // pselect6_time64
    [414] = (syscall_t) sys_ppoll_time64,
    [416] = (syscall_t) sys_io_pgetevents_time64,
    [417] = (syscall_t) sys_recvmmsg_time64, // recvmmsg_time64
    [418] = (syscall_t) sys_mq_timedsend_time64,
    [419] = (syscall_t) sys_mq_timedreceive_time64,
    [420] = (syscall_t) sys_semtimedop_time64,
    [421] = (syscall_t) sys_rt_sigtimedwait_time64, // rt_sigtimedwait_time64
    [422] = (syscall_t) sys_futex_time64, // futex_time64
    [423] = (syscall_t) sys_sched_rr_get_interval_time64,
    [424] = (syscall_t) sys_pidfd_send_signal,
    [425] = (syscall_t) syscall_stub_silent, // io_uring_setup (mirror amd64: ENOSYS so liburing/cmake fall back to epoll)
    [426] = (syscall_t) syscall_stub_silent, // io_uring_enter
    [427] = (syscall_t) syscall_stub_silent, // io_uring_register
    [428] = (syscall_t) sys_open_tree,
    [429] = (syscall_t) sys_move_mount,
    [430] = (syscall_t) sys_fsopen,
    [431] = (syscall_t) sys_fsconfig,
    [432] = (syscall_t) sys_fsmount,
    [433] = (syscall_t) sys_fspick,
    [434] = (syscall_t) sys_pidfd_open,
    [435] = (syscall_t) sys_clone3, // clone3
    [436] = (syscall_t) sys_close_range,
    [437] = (syscall_t) sys_openat2,
    [438] = (syscall_t) sys_pidfd_getfd,
    [439] = (syscall_t) sys_faccessat, // faccessat2
    [440] = (syscall_t) sys_process_madvise, // 64-bit ABIs dispatch it natively
    [441] = (syscall_t) sys_epoll_pwait2, // epoll_pwait2
    // 442-448, 450, 451, 453: same post-5.x-syscall gap as the arm64 table
    // (identical syscall numbers on i386 -- Linux assigns these consistently
    // across arches). i386 doesn't need an arg-count classifier entry to go
    // with these: marshal_syscall_args_legacy only enforces the 32-bit
    // dword-fit check for the two 64-bit-register ABIs (amd64/arm64); i386
    // registers are already word-sized, so a stub here can't SIGSYS the way
    // it did on arm64 before that table also got explicit arg counts.
    [442] = (syscall_t) sys_mount_setattr,
    [443] = (syscall_t) sys_quotactl_fd,
    [444] = (syscall_t) sys_landlock_create_ruleset32,
    [445] = (syscall_t) sys_landlock_add_rule32,
    [446] = (syscall_t) sys_landlock_restrict_self,
    [447] = (syscall_t) sys_memfd_secret,
    [448] = (syscall_t) sys_process_mrelease,
    [449] = (syscall_t) sys_futex_waitv,
    [450] = (syscall_t) syscall_stub_silent, // set_mempolicy_home_node
    [451] = (syscall_t) sys_cachestat,
    [452] = (syscall_t) sys_fchmodat2,
    [453] = (syscall_t) syscall_stub_silent, // map_shadow_stack
    // 454-462: see arm64_syscall_table's matching comment (futex2 family,
    // mount API introspection, LSM self-attr API, memory sealing).
    [454] = (syscall_t) sys_futex_wake2,
    [455] = (syscall_t) sys_futex_wait2,
    [456] = (syscall_t) sys_futex_requeue,
    [457] = (syscall_t) sys_statmount,
    [458] = (syscall_t) sys_listmount,
    [459] = (syscall_t) syscall_stub_silent, // lsm_get_self_attr
    [460] = (syscall_t) syscall_stub_silent, // lsm_set_self_attr
    [461] = (syscall_t) syscall_stub_silent, // lsm_list_modules
    [462] = (syscall_t) sys_mseal,
    // 463-469: xattrat family (6.13), open_tree_attr (6.15),
    // file_getattr/file_setattr (6.17). Same silent-ENOSYS treatment as
    // 442-462 -- any pre-6.13 kernel (uname advertises 5.14) returns ENOSYS
    // for all of these, and callers fall back to the classic xattr path
    // (which reports ENOTSUP like a no-xattr filesystem). Observed: Arch
    // aarch64 useradd -m probing getxattrat/464 during the /etc/skel copy
    // got SIGSYS-killed by the out-of-table "missing syscall" path.
    [463] = (syscall_t) sys_setxattrat,
    [464] = (syscall_t) sys_getxattrat,
    [465] = (syscall_t) sys_listxattrat,
    [466] = (syscall_t) sys_removexattrat,
    [467] = (syscall_t) sys_open_tree_attr,
    [468] = (syscall_t) sys_file_getattr,
    [469] = (syscall_t) sys_file_setattr,
};
/*
SYS_MSGRCV                       = 401
SYS_MSGCTL                       = 402
SYS_CLOCK_GETTIME64              = 403
SYS_CLOCK_SETTIME64              = 404
SYS_CLOCK_ADJTIME64              = 405
SYS_CLOCK_GETRES_TIME64          = 406
SYS_CLOCK_NANOSLEEP_TIME64       = 407
SYS_TIMER_GETTIME64              = 408
SYS_TIMER_SETTIME64              = 409
SYS_TIMERFD_GETTIME64            = 410
SYS_TIMERFD_SETTIME64            = 411
SYS_UTIMENSAT_TIME64             = 412
SYS_PSELECT6_TIME64              = 413
SYS_PPOLL_TIME64                 = 414
SYS_IO_PGETEVENTS_TIME64         = 416
SYS_RECVMMSG_TIME64              = 417
SYS_MQ_TIMEDSEND_TIME64          = 418
SYS_MQ_TIMEDRECEIVE_TIME64       = 419
SYS_SEMTIMEDOP_TIME64            = 420
SYS_RT_SIGTIMEDWAIT_TIME64       = 421
SYS_FUTEX_TIME64                 = 422
SYS_SCHED_RR_GET_INTERVAL_TIME64 = 423
SYS_PIDFD_SEND_SIGNAL            = 424
SYS_IO_URING_SETUP               = 425
SYS_IO_URING_ENTER               = 426
SYS_IO_URING_REGISTER            = 427
SYS_OPEN_TREE                    = 428
SYS_MOVE_MOUNT                   = 429
SYS_FSOPEN                       = 430
SYS_FSCONFIG                     = 431
SYS_FSMOUNT                      = 432
SYS_FSPICK                       = 433
SYS_PIDFD_OPEN                   = 434
SYS_CLONE3                       = 435
SYS_CLOSE_RANGE                  = 436
SYS_OPENAT2                      = 437
SYS_PIDFD_GETFD                  = 438
SYS_FACCESSAT2                   = 439
SYS_PROCESS_MADVISE              = 440
SYS_EPOLL_PWAIT2                 = 441
 */
