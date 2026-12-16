// Part of kernel/calls.c, which #includes it here: the asm-generic table arm64 and riscv64 share, and riscv_hwprobe.
// Not compiled on its own: kept in calls.c's translation unit because the
// system call entry is hot, and a call that crossed files would not inline.

// AArch64 Linux syscall table. Numbering (asm-generic based — no
// socketcall()/ipc() multiplexers, 64-bit stat structures only) and the
// real-vs-stub curation are adapted from OpenMinis/ish-arm64's
// kernel/arch/arm64/calls.c (GPLv3, see /CREDITS-aarch64.md); the syscall
// *numbers* themselves are Linux ABI facts, not their expression, but the
// choice of which ~120 of ~450 syscalls are worth real implementations
// reflects real engineering effort (curated against what busybox/musl/
// glibc/Node/Python/git actually call) that's fair to credit even where
// not literally copyrightable.
//
// Function names are AOK-Workstation's own, not OpenMinis' (their arm64-only build
// has different function names throughout kernel/). Reused directly from
// the existing i386/amd64_syscall_table entries above wherever a name
// matches by syscall semantics — mostly the plain names (sys_read,
// sys_openat, etc.) and the `_amd64`-suffixed 64-bit-stat/time variants,
// which are named for amd64 but implement the Linux 64-bit ABI shape
// generically, not anything x86-specific; there was nothing to adapt
// there, just direct reuse (see kernel/abi.h's arm64 vm_layout fix for why
// this reuse is safe: the arm64 stack/heap are now kept low like amd64's,
// so these functions' addr_t/dword_t-narrow argument marshalling doesn't
// truncate real guest pointers).
static dword_t sys_riscv_hwprobe(void) {
    return _ENOSYS; // probe fails cleanly; callers use fallback paths
}

// riscv_hwprobe(pairs, pair_count, cpusetsize, cpus, flags) for the riscv64
// guest, reached with full-width arguments through
// handle_asm_generic_native_syscall. It answers for exactly what the JIT
// implements (jit/gen.c gen_step_riscv64): glibc's ifuncs and compilers'
// runtimes pick code paths from these bits, so a bit set here is a promise
// that those instructions run. Constants from the Linux uapi
// asm/hwprobe.h. Every CPU is the same, so the cpu set is not consulted; a
// key this does not know comes back as -1, as on a kernel that predates it.
#define RISCV_HWPROBE_KEY_MVENDORID 0
#define RISCV_HWPROBE_KEY_MARCHID 1
#define RISCV_HWPROBE_KEY_MIMPID 2
#define RISCV_HWPROBE_KEY_BASE_BEHAVIOR 3
#define RISCV_HWPROBE_KEY_IMA_EXT_0 4
#define RISCV_HWPROBE_KEY_CPUPERF_0 5
#define RISCV_HWPROBE_KEY_ZICBOZ_BLOCK_SIZE 6
#define RISCV_HWPROBE_KEY_MISALIGNED_SCALAR_PERF 9
#define RISCV_HWPROBE_BASE_BEHAVIOR_IMA (1ull << 0)
#define RISCV_HWPROBE_IMA_FD (1ull << 0)
#define RISCV_HWPROBE_IMA_C (1ull << 1)
#define RISCV_HWPROBE_IMA_V (1ull << 2)
#define RISCV_HWPROBE_EXT_ZVBB (1ull << 17)
#define RISCV_HWPROBE_EXT_ZVKB (1ull << 19)
#define RISCV_HWPROBE_EXT_ZVKT (1ull << 26)
#define RISCV_HWPROBE_EXT_ZVFHMIN (1ull << 31)
#define RISCV_HWPROBE_KEY_MISALIGNED_VECTOR_PERF 10
#define RISCV_HWPROBE_EXT_ZBA (1ull << 3)
#define RISCV_HWPROBE_EXT_ZBB (1ull << 4)
#define RISCV_HWPROBE_EXT_ZBS (1ull << 5)
#define RISCV_HWPROBE_EXT_ZICOND (1ull << 35)
#define RISCV_HWPROBE_EXT_ZCA (1ull << 43)
#define RISCV_HWPROBE_EXT_ZCB (1ull << 44)
#define RISCV_HWPROBE_EXT_ZCD (1ull << 45)
#define RISCV_HWPROBE_EXT_ZICBOZ (1ull << 6)
#define RISCV_HWPROBE_EXT_ZFHMIN (1ull << 28)
#define RISCV_HWPROBE_EXT_ZFA (1ull << 32)
#define RISCV_HWPROBE_EXT_ZIHINTNTL (1ull << 29)
#define RISCV_HWPROBE_EXT_ZIHINTPAUSE (1ull << 36)
#define RISCV_HWPROBE_EXT_ZIMOP (1ull << 42)
#define RISCV_HWPROBE_EXT_ZCMOP (1ull << 47)
#define RISCV_HWPROBE_EXT_ZAWRS (1ull << 48)
#define RISCV_HWPROBE_EXT_ZICNTR (1ull << 50)
#define RISCV_HWPROBE_EXT_ZICBOM (1ull << 55)
#define RISCV_HWPROBE_EXT_ZICBOP (1ull << 60)
#define RISCV_HWPROBE_KEY_ZICBOM_BLOCK_SIZE 12
#define RISCV_HWPROBE_KEY_ZICBOP_BLOCK_SIZE 15
static dword_t sys_riscv_hwprobe_guest(guest_addr_t pairs, qword_t pair_count,
        qword_t UNUSED(cpusetsize), guest_addr_t UNUSED(cpus), dword_t flags) {
    if (flags != 0)
        return _EINVAL; // RISCV_HWPROBE_WHICH_CPUS is not offered
    for (qword_t i = 0; i < pair_count; i++) {
        struct { sqword_t key; qword_t value; } pair;
        guest_addr_t addr = pairs + i * sizeof(pair);
        if (user_get(addr, pair))
            return _EFAULT;
        pair.value = 0;
        switch (pair.key) {
        case RISCV_HWPROBE_KEY_MVENDORID:
        case RISCV_HWPROBE_KEY_MARCHID:
        case RISCV_HWPROBE_KEY_MIMPID:
        case RISCV_HWPROBE_KEY_CPUPERF_0:            // MISALIGNED_UNKNOWN
        case RISCV_HWPROBE_KEY_MISALIGNED_SCALAR_PERF: // ..._SCALAR_UNKNOWN
        case RISCV_HWPROBE_KEY_MISALIGNED_VECTOR_PERF: // ..._VECTOR_UNKNOWN
            break;
        case RISCV_HWPROBE_KEY_ZICBOZ_BLOCK_SIZE:    // cbo.zero's block (Zic64b)
        case RISCV_HWPROBE_KEY_ZICBOM_BLOCK_SIZE:
        case RISCV_HWPROBE_KEY_ZICBOP_BLOCK_SIZE:
            pair.value = 64;
            break;
        case RISCV_HWPROBE_KEY_BASE_BEHAVIOR:
            pair.value = RISCV_HWPROBE_BASE_BEHAVIOR_IMA;
            break;
        case RISCV_HWPROBE_KEY_IMA_EXT_0:
            pair.value = RISCV_HWPROBE_IMA_FD | RISCV_HWPROBE_IMA_C | RISCV_HWPROBE_EXT_ZBA |
                    RISCV_HWPROBE_EXT_ZBB | RISCV_HWPROBE_EXT_ZBS | RISCV_HWPROBE_EXT_ZICOND |
                    RISCV_HWPROBE_EXT_ZCA | RISCV_HWPROBE_EXT_ZCB | RISCV_HWPROBE_EXT_ZCD |
                    RISCV_HWPROBE_EXT_ZICBOZ | RISCV_HWPROBE_EXT_ZICBOM | RISCV_HWPROBE_EXT_ZICBOP |
                    RISCV_HWPROBE_EXT_ZIHINTNTL | RISCV_HWPROBE_EXT_ZIHINTPAUSE |
                    RISCV_HWPROBE_EXT_ZIMOP | RISCV_HWPROBE_EXT_ZCMOP | RISCV_HWPROBE_EXT_ZAWRS |
                    RISCV_HWPROBE_EXT_ZICNTR | RISCV_HWPROBE_EXT_ZFA | RISCV_HWPROBE_EXT_ZFHMIN |
                    // V (jit/guest-riscv64/vector.S) with Zvbb, which includes Zvkb,
                    // Zvfhmin and Zvkt
                    RISCV_HWPROBE_IMA_V | RISCV_HWPROBE_EXT_ZVBB | RISCV_HWPROBE_EXT_ZVKB |
                    RISCV_HWPROBE_EXT_ZVKT | RISCV_HWPROBE_EXT_ZVFHMIN;
            break;
        default:
            pair.key = -1;
            break;
        }
        if (user_put(addr, pair))
            return _EFAULT;
    }
    return 0;
}
static dword_t sys_riscv_flush_icache(void) {
    return 0; // translated blocks are invalidated on guest code writes
}

static syscall_t arm64_syscall_table[470] = {
    // I/O
    [2] = (syscall_t) sys_io_submit,
    [5] = (syscall_t) sys_setxattr,
    [6] = (syscall_t) sys_lsetxattr,
    [7] = (syscall_t) sys_fsetxattr,
    [8] = (syscall_t) sys_getxattr,
    [9] = (syscall_t) sys_lgetxattr,
    [10] = (syscall_t) sys_fgetxattr,
    [11] = (syscall_t) sys_listxattr,
    [12] = (syscall_t) sys_llistxattr,
    [13] = (syscall_t) sys_flistxattr,
    [14] = (syscall_t) sys_removexattr,
    [15] = (syscall_t) sys_lremovexattr,
    [16] = (syscall_t) sys_fremovexattr,
    [17]  = (syscall_t) sys_getcwd,
    [19]  = (syscall_t) sys_eventfd2,
    [20]  = (syscall_t) sys_epoll_create,
    [21]  = (syscall_t) sys_epoll_ctl,
    [22]  = (syscall_t) sys_epoll_pwait,
    [23]  = (syscall_t) sys_dup,
    [24]  = (syscall_t) sys_dup3,
    [25]  = (syscall_t) sys_fcntl,
    [26]  = (syscall_t) sys_inotify_init1,
    [27]  = (syscall_t) sys_inotify_add_watch,
    [28]  = (syscall_t) sys_inotify_rm_watch,
    [29]  = (syscall_t) sys_ioctl,
    [30]  = (syscall_t) sys_ioprio_set,
    [31]  = (syscall_t) sys_ioprio_get,
    [32]  = (syscall_t) sys_flock,
    [33]  = (syscall_t) sys_mknodat,
    [34]  = (syscall_t) sys_mkdirat,
    [35]  = (syscall_t) sys_unlinkat,
    [36]  = (syscall_t) sys_symlinkat,
    [37]  = (syscall_t) sys_linkat,
    [38]  = (syscall_t) sys_renameat,
    [39]  = (syscall_t) sys_umount2,
    [40]  = (syscall_t) sys_mount,
    [43]  = (syscall_t) sys_statfs_amd64,
    [44]  = (syscall_t) sys_fstatfs_amd64,
    [45]  = (syscall_t) sys_truncate_amd64,
    [46]  = (syscall_t) sys_ftruncate_amd64,
    [47]  = (syscall_t) sys_fallocate_amd64,
    [48]  = (syscall_t) sys_faccessat,
    [49]  = (syscall_t) sys_chdir,
    [50]  = (syscall_t) sys_fchdir,
    [51]  = (syscall_t) sys_chroot,
    [52]  = (syscall_t) sys_fchmod,
    [53]  = (syscall_t) sys_fchmodat,
    [54]  = (syscall_t) sys_fchownat,
    [55]  = (syscall_t) sys_fchown_amd64,
    [56]  = (syscall_t) sys_openat,
    [57]  = (syscall_t) sys_close,
    [58]  = (syscall_t) syscall_success_stub, // vhangup (tty-cleanup no-op, matches i386/amd64 tables)
    [59]  = (syscall_t) sys_pipe2,
    [61]  = (syscall_t) sys_getdents_amd64,
    [62]  = (syscall_t) sys_lseek_amd64,
    [63]  = (syscall_t) sys_read,
    [64]  = (syscall_t) sys_write,
    [65]  = (syscall_t) sys_readv_amd64,
    [66]  = (syscall_t) sys_writev_amd64,
    [67]  = (syscall_t) sys_pread_off_pair,
    [68]  = (syscall_t) sys_pwrite_off_pair,
    [71]  = (syscall_t) sys_sendfile64,
    [72]  = (syscall_t) sys_pselect_amd64,
    [73]  = (syscall_t) sys_ppoll_amd64,
    [75]  = (syscall_t) sys_vmsplice,
    [76]  = (syscall_t) sys_splice,
    [77]  = (syscall_t) sys_tee,
    [78]  = (syscall_t) sys_readlinkat,
    [79]  = (syscall_t) sys_newfstatat_amd64,
    [80]  = (syscall_t) sys_fstat_amd64,
    [81]  = (syscall_t) syscall_success_stub, // sync
    [82]  = (syscall_t) sys_fsync,
    [83]  = (syscall_t) sys_fsync, // fdatasync (matches i386/amd64 tables' treatment)
    [85]  = (syscall_t) sys_timerfd_create,
    [86]  = (syscall_t) sys_timerfd_settime,
    [87]  = (syscall_t) sys_timerfd_gettime,
    [88]  = (syscall_t) sys_utimensat,
    [90]  = (syscall_t) sys_capget,
    [91]  = (syscall_t) sys_capset,
    [92]  = (syscall_t) sys_personality,
    [93]  = (syscall_t) sys_exit,
    [94]  = (syscall_t) sys_exit_group,
    [95]  = (syscall_t) sys_waitid,
    [96]  = (syscall_t) sys_set_tid_address,
    [97]  = (syscall_t) sys_unshare,
    [98]  = (syscall_t) sys_futex_amd64_guest,
    [99]  = (syscall_t) sys_set_robust_list_amd64,
    [100] = (syscall_t) sys_get_robust_list_amd64,
    [101] = (syscall_t) sys_nanosleep_amd64,
    [102] = (syscall_t) sys_getitimer_amd64, // dispatched natively (full-width); entry needed to pass the NULL check
    [103] = (syscall_t) sys_setitimer_amd64,
    [107] = (syscall_t) sys_timer_create_amd64,
    [108] = (syscall_t) sys_timer_gettime,
    [109] = (syscall_t) sys_timer_getoverrun,
    [110] = (syscall_t) sys_timer_settime,
    [111] = (syscall_t) sys_timer_delete,
    [112] = (syscall_t) sys_clock_settime,
    [113] = (syscall_t) sys_clock_gettime_amd64,
    [114] = (syscall_t) sys_clock_getres_amd64,
    [115] = (syscall_t) sys_clock_nanosleep_amd64,
    [116] = (syscall_t) sys_syslog,
    [117] = (syscall_t) sys_ptrace,
    [119] = (syscall_t) sys_sched_setscheduler,
    [120] = (syscall_t) sys_sched_getscheduler,
    [121] = (syscall_t) sys_sched_getparam,
    [122] = (syscall_t) sys_sched_setaffinity,
    [123] = (syscall_t) sys_sched_getaffinity,
    [124] = (syscall_t) sys_sched_yield,
    [125] = (syscall_t) sys_sched_get_priority_max,
    [126] = (syscall_t) sys_sched_get_priority_min,
    [129] = (syscall_t) sys_kill,
    [130] = (syscall_t) sys_tkill,
    [131] = (syscall_t) sys_tgkill,
    [132] = (syscall_t) sys_sigaltstack,
    [133] = (syscall_t) sys_rt_sigsuspend,
    [134] = (syscall_t) sys_rt_sigaction,
    [135] = (syscall_t) sys_rt_sigprocmask,
    [136] = (syscall_t) sys_rt_sigpending,
    [137] = (syscall_t) sys_rt_sigtimedwait,
    [138] = (syscall_t) sys_rt_sigqueueinfo,
    [139] = (syscall_t) sys_rt_sigreturn,
    [140] = (syscall_t) sys_setpriority,
    [141] = (syscall_t) sys_getpriority,
    [142] = (syscall_t) sys_reboot,
    [143] = (syscall_t) sys_setregid,
    [144] = (syscall_t) sys_setgid,
    [145] = (syscall_t) sys_setreuid,
    [146] = (syscall_t) sys_setuid,
    [147] = (syscall_t) sys_setresuid,
    [148] = (syscall_t) sys_getresuid,
    [149] = (syscall_t) sys_setresgid,
    [150] = (syscall_t) sys_getresgid,
    [151] = (syscall_t) sys_setfsuid,
    [152] = (syscall_t) sys_setfsgid,
    [153] = (syscall_t) sys_times,
    [154] = (syscall_t) sys_setpgid,
    [155] = (syscall_t) sys_getpgid,
    [156] = (syscall_t) sys_getsid,
    [157] = (syscall_t) sys_setsid,
    [158] = (syscall_t) sys_getgroups,
    [159] = (syscall_t) sys_setgroups,
    [160] = (syscall_t) sys_uname,
    [161] = (syscall_t) sys_sethostname,
    [163] = (syscall_t) sys_getrlimit64,
    [164] = (syscall_t) sys_setrlimit64,
    [165] = (syscall_t) sys_getrusage,
    [166] = (syscall_t) sys_umask,
    [167] = (syscall_t) sys_prctl,
    [169] = (syscall_t) sys_gettimeofday_amd64,
    [170] = (syscall_t) sys_settimeofday,
    [172] = (syscall_t) sys_getpid,
    [173] = (syscall_t) sys_getppid,
    [174] = (syscall_t) sys_getuid32,
    [175] = (syscall_t) sys_geteuid32,
    [176] = (syscall_t) sys_getgid32,
    [177] = (syscall_t) sys_getegid32,
    [178] = (syscall_t) sys_gettid,
    [179] = (syscall_t) sys_sysinfo,
    // Socket syscalls: aarch64 has no socketcall() multiplexer, unlike i386
    [223] = (syscall_t) syscall_success_stub, // fadvise64 (advisory; ignored)
    // SysV shm (aarch64 direct syscalls; i386 only has ipc(2)). All four
    // dispatch natively (full-width); entries needed to pass the NULL check.
    [194] = (syscall_t) sys_shmget,
    [195] = (syscall_t) sys_shmctl,
    [196] = (syscall_t) sys_shmat,
    [197] = (syscall_t) sys_shmdt,
    // OpenMinis-parity sweep: every aarch64 syscall their table covers
    // (plus fchmodat2), so guests get a real implementation or a clean
    // errno instead of a "missing syscall" SIGSYS kill. All of these
    // dispatch natively (full-width); the entries exist to pass the
    // NULL check. syscall_stub entries keep the "stub" log visible.
    [0] = (syscall_t) sys_io_setup,
    [1] = (syscall_t) sys_io_destroy,
    [3] = (syscall_t) sys_io_cancel,
    [4] = (syscall_t) sys_io_getevents,
    [18] = (syscall_t) syscall_stub, // lookup_dcookie
    [41] = (syscall_t) sys_pivot_root, // (its paths go through the 64-bit switch)
    [42] = (syscall_t) syscall_stub, // nfsservctl
    [60] = (syscall_t) syscall_stub, // quotactl
    [69] = (syscall_t) sys_preadv_guest, // preadv
    [70] = (syscall_t) sys_pwritev_guest, // pwritev
    [74] = (syscall_t) syscall_stub_silent, // signalfd4
    // 75 (vmsplice), 76 (splice) and 77 (tee) are NOT listed here: they are
    // already at the top of this table with their real implementations, and
    // all three are dispatched by handle_asm_generic_native_syscall, which
    // runs before the table is ever called. The parity sweep re-listed 75 and
    // 77 as syscall_stub, and because a later designated initializer wins,
    // the sweep's entries replaced the real ones.
    //
    // That did not break either call -- the dispatcher had already answered
    // them -- but the table is read for one thing before the dispatcher runs:
    // syscall_is_logged_stub. So every working vmsplice announced itself as
    // "arm64 stub syscall 75" at ERROR level, on a guest where log_stub_syscall
    // does not even rate-limit (its budget only covers abi < 2, and arm64 is 2,
    // riscv64 3). Measured on an aarch64 guest: tests/manual/splice_vmsplice
    // passed every transfer check -- 10 bytes gathered, "abc"/"def" scattered
    // back out -- and logged three of those lines while doing it.
    //
    // tee's ENOSYS is sys_tee's own documented decision (AOK pipes are host
    // pipes, which cannot be read without consuming), not a missing entry.
    [84] = (syscall_t) syscall_stub_silent, // sync_file_range
    [89] = (syscall_t) sys_acct, // acct
    [104] = (syscall_t) syscall_stub, // kexec_load
    [105] = (syscall_t) syscall_stub, // init_module
    [106] = (syscall_t) syscall_stub, // delete_module
    [118] = (syscall_t) sys_sched_setparam, // sched_setparam
    [127] = (syscall_t) sys_sched_rr_get_interval, // sched_rr_get_interval
    [128] = (syscall_t) syscall_stub, // restart_syscall
    [162] = (syscall_t) sys_setdomainname, // setdomainname
    [168] = (syscall_t) sys_getcpu, // dispatched natively (full-width pointers)
    [171] = (syscall_t) sys_adjtimex, // adjtimex
    // mq_* (180-185): dispatched natively (full-width pointers); these pass
    // the NULL check.
    [180] = (syscall_t) sys_mq_open,
    [181] = (syscall_t) sys_mq_unlink,
    [182] = (syscall_t) sys_mq_timedsend,
    [183] = (syscall_t) sys_mq_timedreceive,
    [184] = (syscall_t) sys_mq_notify,
    [185] = (syscall_t) sys_mq_getsetattr,
    // SysV message queues (fakeroot's faked<->libfakeroot IPC, so every
    // makepkg/dpkg-buildpackage package() stage). Dispatch natively
    // (full-width) like shm above; entries pass the NULL check.
    [186] = (syscall_t) sys_msgget,
    [187] = (syscall_t) sys_msgctl,
    [188] = (syscall_t) sys_msgrcv,
    [189] = (syscall_t) sys_msgsnd,
    // SysV semaphores (fakeroot again); native dispatch like msg above.
    [190] = (syscall_t) sys_semget,
    [191] = (syscall_t) sys_semctl,
    [192] = (syscall_t) sys_semtimedop,
    [193] = (syscall_t) sys_semtimedop, // semop = semtimedop without timeout
    [213] = (syscall_t) syscall_stub_silent, // readahead
    // add_key: PAM's pam_keyinit (and other keyutils-linked libs) call this
    // during ordinary process startup for session-keyring setup; every
    // caller treats ENOSYS as "keyrings unsupported" and continues, so this
    // is one of the benign-fallback stubs from the comment above, not a
    // functionality gap -- seen spamming "ERROR: arm64 stub syscall 217" on
    // every single spawned process (mount/udevadm/journalctl/userdbctl) during
    // a systemd boot.
    [217] = (syscall_t) syscall_stub_silent, // add_key
    [218] = (syscall_t) syscall_stub, // request_key
    [219] = (syscall_t) sys_keyctl, // keyctl -- matches i386 (288)/amd64 (250)
    // 224/225 (swapon/swapoff) are dispatched natively above with full-width
    // args; entries kept so the NULL check passes, as munlock does.
    [224] = (syscall_t) sys_swapon,
    [225] = (syscall_t) sys_swapoff,
    [234] = (syscall_t) syscall_stub, // remap_file_pages
    [236] = (syscall_t) syscall_stub_silent, // get_mempolicy
    [237] = (syscall_t) syscall_stub_silent, // set_mempolicy
    [238] = (syscall_t) syscall_stub, // migrate_pages
    [239] = (syscall_t) syscall_stub, // move_pages
    [240] = (syscall_t) syscall_stub_silent, // rt_tgsigqueueinfo
    // perf_event_open: atop opens it per sample interval for per-process PMU
    // counters and carries on without them when it fails -- as it must on any
    // kernel with CONFIG_PERF_EVENTS=n, perf_event_paranoid=3, or a container
    // that blocks it. Verified on an aarch64 guest: with ENOSYS, `atop -P CPU
    // 1 1` still produced a complete CPU record and exited 0. A benign-
    // fallback stub like add_key and bpf above, and a noisy one, because the
    // probe repeats for as long as atop runs: reported from a device as an
    // ERROR line every few seconds.
    [241] = (syscall_t) syscall_stub_silent, // perf_event_open
    [262] = (syscall_t) syscall_stub, // fanotify_init
    [263] = (syscall_t) syscall_stub, // fanotify_mark
    [264] = (syscall_t) syscall_stub_silent, // name_to_handle_at
    [265] = (syscall_t) syscall_stub_silent, // open_by_handle_at
    [266] = (syscall_t) syscall_stub_silent, // clock_adjtime
    [267] = (syscall_t) sys_syncfs,
    [268] = (syscall_t) sys_setns,
    [270] = (syscall_t) syscall_stub_silent, // process_vm_readv
    [271] = (syscall_t) syscall_stub, // process_vm_writev
    [272] = (syscall_t) sys_kcmp,
    [273] = (syscall_t) syscall_stub, // finit_module
    [274] = (syscall_t) syscall_stub, // sched_setattr
    [275] = (syscall_t) syscall_stub, // sched_getattr
    [277] = (syscall_t) sys_seccomp, // really handle_asm_generic_native_syscall
    // bpf: systemd probes this at unit-start time for cgroup BPF device/IP
    // accounting programs and explicitly falls back (logging its own
    // "BPF firewalling not supported by kernel" diagnostic) on ENOSYS --
    // another benign-fallback stub, not a functionality gap. Seen as PID 1
    // spamming "ERROR: arm64 stub syscall 280" 8x in a row during boot.
    [280] = (syscall_t) syscall_stub_silent, // bpf
    [282] = (syscall_t) syscall_stub, // userfaultfd
    [284] = (syscall_t) sys_mlock2, // dispatched natively (full-width); entry needed to pass the NULL check
    [286] = (syscall_t) sys_preadv2_guest, // preadv2
    [287] = (syscall_t) sys_pwritev2_guest, // pwritev2
    [288] = (syscall_t) syscall_stub, // pkey_mprotect
    [289] = (syscall_t) syscall_stub, // pkey_alloc
    [290] = (syscall_t) syscall_stub, // pkey_free
    // rseq (293) and kexec_file_load (294) are covered by the [292 ... 423]
    // silent-stub range below; not listed individually (it would re-init them).
    // pidfd/io_uring/process_madvise: handle_asm_generic_native_syscall already
    // returns a clean ENOSYS for every one of these (its "clean ENOSYS" case
    // group shadows the table before the entry is ever called), so the table
    // slot here governs *logging only*. Use the SILENT stub to match the
    // amd64/i386 tables: these are deliberate ENOSYS returns that real
    // software falls back from (pidfd → classic wait4/kill, io_uring → epoll,
    // process_madvise → best-effort no-op), so a benign call must not spew
    // "ERROR: arm64 stub syscall N" on every invocation. go build's os/exec
    // subprocess-wait hit 434 (pidfd_open) and logged an ERROR per child even
    // though the build/run completes correctly via the wait4 fallback.
    [424] = (syscall_t) sys_pidfd_send_signal,
    [425] = (syscall_t) syscall_stub_silent, // io_uring_setup
    [426] = (syscall_t) syscall_stub_silent, // io_uring_enter
    [427] = (syscall_t) syscall_stub_silent, // io_uring_register
    [428] = (syscall_t) syscall_stub_silent, // open_tree (new mount API; util-linux falls back to mount(2) on ENOSYS)
    [429] = (syscall_t) sys_move_mount,
    [430] = (syscall_t) sys_fsopen,
    [431] = (syscall_t) sys_fsconfig,
    [432] = (syscall_t) sys_fsmount,
    [433] = (syscall_t) syscall_stub_silent, // fspick
    [434] = (syscall_t) sys_pidfd_open,
    [438] = (syscall_t) sys_pidfd_getfd,
    [440] = (syscall_t) sys_process_madvise, // 64-bit ABIs dispatch it natively
    [452] = (syscall_t) syscall_stub_silent, // fchmodat2
    [198] = (syscall_t) sys_socket,
    [199] = (syscall_t) sys_socketpair,
    [200] = (syscall_t) sys_bind,
    [201] = (syscall_t) sys_listen,
    [202] = (syscall_t) sys_accept,
    [203] = (syscall_t) sys_connect,
    [204] = (syscall_t) sys_getsockname,
    [205] = (syscall_t) sys_getpeername,
    [206] = (syscall_t) sys_sendto,
    [207] = (syscall_t) sys_recvfrom,
    [208] = (syscall_t) sys_setsockopt_amd64,
    [209] = (syscall_t) sys_getsockopt_amd64,
    [210] = (syscall_t) sys_shutdown,
    [211] = (syscall_t) sys_sendmsg_amd64,
    [212] = (syscall_t) sys_recvmsg_amd64,
    [214] = (syscall_t) sys_brk,
    [215] = (syscall_t) sys_munmap,
    [216] = (syscall_t) sys_mremap,
    [220] = (syscall_t) sys_clone,
    [221] = (syscall_t) sys_execve,
    [222] = (syscall_t) sys_mmap_amd64,
    [226] = (syscall_t) sys_mprotect,
    [227] = (syscall_t) sys_msync,
    [228] = (syscall_t) sys_mlock,
    [229] = (syscall_t) sys_munlock, // dispatched natively (full-width); entry needed to pass the NULL check
    [230] = (syscall_t) sys_mlockall,
    [231] = (syscall_t) sys_munlockall,
    [232] = (syscall_t) sys_mincore,
    [233] = (syscall_t) sys_madvise,
    [235] = (syscall_t) sys_mbind,
    [242] = (syscall_t) sys_accept4,
    [243] = (syscall_t) sys_recvmmsg_amd64,
    // riscv-arch-specific range (244-259; unallocated on aarch64, so these
    // entries are safe in the shared asm-generic table — only a riscv64
    // task can ever reach them). Real functions, not NULL: a NULL entry
    // takes the missing-syscall path before the native handler runs.
    [258] = (syscall_t) sys_riscv_hwprobe,      // ENOSYS: glibc/apk fall back
    [259] = (syscall_t) sys_riscv_flush_icache, // JIT invalidates on guest writes: no-op
    [260] = (syscall_t) sys_wait4,
    [261] = (syscall_t) sys_prlimit64,
    [269] = (syscall_t) sys_sendmmsg_amd64,
    [276] = (syscall_t) sys_renameat2,
    [278] = (syscall_t) sys_getrandom,
    [279] = (syscall_t) syscall_stub_silent, // memfd_create — matches i386/amd64 tables' treatment (see sys_memfd_create's own callers elsewhere for why it's silenced)
    [281] = (syscall_t) sys_execveat,
    [283] = (syscall_t) syscall_stub_silent, // membarrier
    [285] = (syscall_t) sys_copy_file_range,
    [291] = (syscall_t) sys_statx_amd64,
    // Linux 5.x+ syscalls — mostly stubbed, letting glibc/musl fall back to
    // older ABI paths, matching this file's existing amd64 table policy.
    [292 ... 423] = (syscall_t) syscall_stub_silent,
    // 424-434 (io_uring_*, pidfd_*, new-mount-API) are set individually above;
    // no [425 ... 427] range here -- it would redundantly re-init those slots.
    [435] = (syscall_t) sys_clone3,
    [436] = (syscall_t) sys_close_range,
    [437] = (syscall_t) sys_openat2,
    [439] = (syscall_t) sys_faccessat, // faccessat2 reuses sys_faccessat, matches i386/amd64 tables
    [441] = (syscall_t) sys_epoll_pwait2,
    [449] = (syscall_t) syscall_stub_silent, // futex_waitv (native ENOSYS; glibc/musl fall back to plain FUTEX_WAIT)
    // 442-448, 450, 451, 453: real modern syscalls (mount_setattr, quotactl_fd,
    // landlock_*, memfd_secret, process_mrelease, set_mempolicy_home_node,
    // cachestat, map_shadow_stack) with no table entry at all -- falling
    // through to the generic "missing syscall" path, which is a clean ENOSYS
    // but logs a loud ERROR per call (stress-ng's landlock/pidfd/mem stressors
    // hit these routinely). Give them explicit silent-stub slots so callers
    // that already handle ENOSYS (all of the above are optional/best-effort
    // in real userspace) get it quietly, matching the rest of this table's
    // policy for post-5.x syscalls.
    [442] = (syscall_t) sys_mount_setattr,
    [443] = (syscall_t) syscall_stub_silent, // quotactl_fd
    [444] = (syscall_t) syscall_stub_silent, // landlock_create_ruleset
    [445] = (syscall_t) syscall_stub_silent, // landlock_add_rule
    [446] = (syscall_t) syscall_stub_silent, // landlock_restrict_self
    [447] = (syscall_t) syscall_stub_silent, // memfd_secret
    [448] = (syscall_t) syscall_stub_silent, // process_mrelease
    [450] = (syscall_t) syscall_stub_silent, // set_mempolicy_home_node
    [451] = (syscall_t) syscall_stub_silent, // cachestat
    [453] = (syscall_t) syscall_stub_silent, // map_shadow_stack
    // 454-462: next batch of post-6.x syscalls (futex2 family, mount API
    // introspection, LSM self-attr API, memory sealing). Same treatment as
    // 442-453 above -- silent ENOSYS stubs with 0-arg classifier entries
    // below, not the "way out of table bounds" SIGSYS path (observed:
    // stress-ng's landlock/security probes hit mseal/462 this way).
    [454] = (syscall_t) syscall_stub_silent, // futex_wake
    [455] = (syscall_t) syscall_stub_silent, // futex_wait
    [456] = (syscall_t) syscall_stub_silent, // futex_requeue
    [457] = (syscall_t) syscall_stub_silent, // statmount
    [458] = (syscall_t) syscall_stub_silent, // listmount
    [459] = (syscall_t) syscall_stub_silent, // lsm_get_self_attr
    [460] = (syscall_t) syscall_stub_silent, // lsm_set_self_attr
    [461] = (syscall_t) syscall_stub_silent, // lsm_list_modules
    [462] = (syscall_t) syscall_stub_silent, // mseal
    // 463-469: see the i386 table's matching comment (xattrat family,
    // open_tree_attr, file_getattr/file_setattr). This is the table that
    // took the observed hit: Arch aarch64 useradd -m probing getxattrat/464
    // fell off the old [463] bound into the SIGSYS "missing syscall" path.
    // 0-arg classifier entries below as usual for this ABI (riscv64 shares
    // both this table and the classifier).
    [463] = (syscall_t) syscall_stub_silent, // setxattrat
    [464] = (syscall_t) syscall_stub_silent, // getxattrat
    [465] = (syscall_t) syscall_stub_silent, // listxattrat
    [466] = (syscall_t) syscall_stub_silent, // removexattrat
    [467] = (syscall_t) syscall_stub_silent, // open_tree_attr
    [468] = (syscall_t) syscall_stub_silent, // file_getattr
    [469] = (syscall_t) syscall_stub_silent, // file_setattr
};
