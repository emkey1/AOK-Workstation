// Part of kernel/calls.c, which #includes it here: how many arguments each legacy-dispatched call takes.
// Not compiled on its own: kept in calls.c's translation unit because the
// system call entry is hot, and a call that crossed files would not inline.

static unsigned amd64_syscall_legacy_arg_count(qword_t syscall_num) {
    switch (syscall_num) {
    // Corrected arg counts: these handlers read fewer/more args than the grouped
    // fall-through below would validate. An over-count makes the marshaller check
    // unused upper arg registers (which hold caller garbage) and SIGSYS; an
    // under-count zero-fills a real arg. Same bug class as fchmod(91)/keyctl(250).
    case 200: // tkill(tid, sig) -- was grouped as 1, dropping the signal number
    case 324: // membarrier -- base ABI is (cmd, flags); the optional 3rd arg cpuid is
              // unset garbage in liburcu's 2-arg syscall(__NR_membarrier, cmd, flags)
              // calls (glibc's syscall() varargs leaves rdx untouched), and
              // sys_membarrier ignores flags+cpuid anyway. Over-counting to 3 made the
              // marshaller validate the garbage rdx and SIGSYS syslog-ng.
        return 2;
    // The io_* family (206-210) is absent on purpose: it is dispatched
    // natively in handle_amd64_native_memory_syscall and never reaches this
    // classifier. It cannot -- an aio_context_t is the ring page's address,
    // so arg 0 is a real 64-bit pointer and no arity would make it fit a
    // dword. Narrowing the count here was the first attempt and it did not
    // help; the marshaller was right to refuse.
    case 145: // sched_getscheduler(pid)
    case 146: // sched_get_priority_max(policy)
    case 147: // sched_get_priority_min(policy)
    case 213: // epoll_create(size) -- handler ignores size
    case 306: // syncfs(fd) -- single fd arg; upper regs are garbage
        return 1;
    case 277: // sync_file_range -- success stub ignores all args
    case 152: // munlockall() -- no args at all
    case 164: // settimeofday(tv, tz) -- an EPERM stub that dereferences
              // NEITHER pointer (kernel/time.c). Validating them therefore
              // decided nothing and, on a guest whose timeval is anywhere but
              // the low 4 GiB, SIGSYS-KILLED a caller that should simply have
              // been told EPERM. Measured with an mmap'd timeval on
              // devuan-amd64-test: "Bad system call" before the handler ran.
              // Named as a remaining candidate for this treatment in the
              // comment on syscall_legacy_args_are_scalars; this is it.
        return 0;
    case 15:  // rt_sigreturn
    case 24:  // sched_yield
    case 34:  // pause
    case 39:  // getpid
    case 57:  // fork
    case 58:  // vfork
    case 102: // getuid
    case 104: // getgid
    case 107: // geteuid
    case 108: // getegid
    case 110: // getppid
    case 111: // getpgrp
    case 112: // setsid
    case 153: // vhangup (no args; tty-cleanup no-op stub)
    case 162: // sync
    case 186: // gettid
    case 187: // readahead stubbed
    case 221: // fadvise64 stubbed (advisory; args ignored)
    case 253: // inotify_init
    case 303: // name_to_handle_at (EOPNOTSUPP stub; args ignored, and its
    case 304: // open_by_handle_at  pointer args are 64-bit guest addresses)
    case 317: // seccomp: handled with full-width args by
              // handle_amd64_native_memory_syscall before this is consulted;
              // 0-arg here so nothing ever marshals its pointer
    case 309: // getcpu: handled with full-width args by
              // handle_amd64_native_memory_syscall before this is consulted
    case 425: // io_uring_setup    (ENOSYS stub; callers use ordinary syscalls)
    case 426: // io_uring_enter
    case 427: // io_uring_register
    case 428: // open_tree   (silent ENOSYS stub; args ignored, so skip full-width arg validation)
    // move_mount/fsopen/fsconfig/fsmount (429-432) are now real implementations
    // (fs/mount.c) taking genuine pointer args -- removed from this 0-arg
    // group so the default full-width classification below validates them.
    case 433: // fspick
    // Same reasoning: silent ENOSYS stubs whose args are never read, several
    // of which take real 64-bit guest pointers (mount_setattr's uattr,
    // landlock's ruleset/rule attr, cachestat's range/result structs) that
    // would otherwise trip the dword-fit check and SIGSYS the caller (the
    // arm64 table hit this exact bug with process_mrelease/448).
    case 443: // quotactl_fd
    case 444: // landlock_create_ruleset
    case 445: // landlock_add_rule
    case 446: // landlock_restrict_self
    case 447: // memfd_secret
    case 448: // process_mrelease
    case 449: // futex_waitv
    case 450: // set_mempolicy_home_node
    case 451: // cachestat
    case 453: // map_shadow_stack
    // 454-462: see arm64's matching comment -- same 0-arg treatment.
    case 454: // futex_wake
    case 455: // futex_wait
    case 456: // futex_requeue
    case 457: // statmount
    case 458: // listmount
    case 459: // lsm_get_self_attr
    case 460: // lsm_set_self_attr
    case 461: // lsm_list_modules
    case 462: // mseal
    // 463-469: xattrat family / open_tree_attr / file_[gs]etattr silent
    // stubs -- path/name/args pointers are full 64-bit guest addresses.
    case 463: case 464: case 465: case 466: case 467: case 468: case 469:
        return 0;
    case 3:   // close
    case 12:  // brk
    case 22:  // pipe
    case 32:  // dup
    case 37:  // alarm
    case 60:  // exit
    case 63:  // uname
    case 74:  // fsync
    case 75:  // fdatasync
    case 80:  // chdir
    case 81:  // fchdir
    case 84:  // rmdir
    case 87:  // unlink
    case 95:  // umask
    case 97:  // getrlimit
    case 98:  // getrusage
    case 99:  // sysinfo
    case 100: // times
    case 105: // setuid
    case 106: // setgid
    case 121: // getpgid
    case 124: // getsid
    case 122: // setfsuid
    case 123: // setfsgid
    case 125: // capget
    case 126: // capset
    case 127: // rt_sigpending
    case 130: // rt_sigsuspend
    case 135: // personality
    case 149: // mlock
    case 150: // munlock
    case 151: // mlockall(flags) -- x86-64 rsi-rbp are caller garbage here
    case 161: // chroot
    case 166: // umount2
    case 170: // sethostname
    case 201: // time
    case 218: // set_tid_address
    case 231: // exit_group
    case 272: // unshare
    case 273: // set_robust_list
    case 284: // eventfd
    case 291: // epoll_create
    case 294: // inotify_init1
    case 225: // timer_getoverrun
    case 226: // timer_delete
    case 250: // keyctl (sys_keyctl stub only switches on cmd; arg2-arg5 are ignored)
        return 1;
    case 4:   // stat
    case 5:   // fstat
    case 6:   // lstat
    case 132: // utime
    case 21:  // access
    case 33:  // dup2
    case 48:  // shutdown
    case 50:  // listen
    case 62:  // kill
    case 73:  // flock
    case 79:  // getcwd
    case 82:  // rename
    case 85:  // creat
    case 86:  // link
    case 88:  // symlink
    case 90:  // chmod
    case 91:  // fchmod
    case 109: // setpgid
    case 113: // setreuid
    case 114: // setregid
    case 115: // getgroups
    case 116: // setgroups
    case 35:  // nanosleep
    case 36:  // getitimer
    case 96:  // gettimeofday
    case 131: // sigaltstack
    case 140: // getpriority
    case 142: // sched_setparam
    case 143: // sched_getparam
    case 144: // sched_setscheduler
    case 148: // sched_rr_get_interval(pid, tp)
    case 171: // setdomainname(name, len)
    case 160: // setrlimit
    case 158: // arch_prctl
    case 229: // clock_getres
    case 235: // utimes
    case 252: // ioprio_get
    case 255: // inotify_rm_watch
    case 283: // timerfd_create
    case 287: // timerfd_gettime
    case 228: // clock_gettime
    case 290: // eventfd2
    case 293: // pipe2
    case 435: // clone3
    case 319: // memfd_create
    case 434: // pidfd_open(pid, flags)
        return 2;
    case 0:   // read
    case 1:   // write
    case 2:   // open
    case 7:   // poll
    case 8:   // lseek
    case 10:  // mprotect
    case 16:  // ioctl
    case 19:  // readv
    case 20:  // writev
    case 26:  // msync
    case 28:  // madvise
    case 31:  // shmctl
    case 41:  // socket
    case 42:  // connect
    case 43:  // accept
    case 46:  // sendmsg
    case 47:  // recvmsg
    case 49:  // bind
    case 51:  // getsockname
    case 52:  // getpeername
    case 72:  // fcntl
    case 83:  // mkdir
    case 89:  // readlink
    case 92:  // chown
    case 93:  // fchown
    case 94:  // lchown
    case 101: // ptrace
    case 117: // setresuid
    case 118: // getresuid
    case 119: // setresgid
    case 120: // getresgid
    case 133: // mknod
    case 141: // setpriority
    case 165: // mount
    case 203: // sched_setaffinity
    case 204: // sched_getaffinity
    case 217: // getdents64
    case 227: // clock_settime
    case 230: // clock_nanosleep
    case 234: // tgkill
    case 129: // rt_sigqueueinfo
    case 178: // rt_sigqueueinfo
    case 297: // rt_tgsigqueueinfo
    case 251: // ioprio_set
    case 254: // inotify_add_watch
    case 258: // mkdirat
    case 261: // futimesat
    case 263: // unlinkat
    case 266: // symlinkat
    case 268: // fchmodat
    case 269: // faccessat
    case 103: // syslog
    case 38:  // setitimer
    case 59:  // execve
    case 169: // reboot
    case 292: // dup3
    case 274: // get_robust_list
    case 282: // signalfd
    case 334: // rseq
    case 222: // timer_create
    case 436: // close_range
        return 3;
    case 13:  // rt_sigaction
    case 14:  // rt_sigprocmask
    case 78:  // getdents
    case 128: // rt_sigtimedwait
    case 232: // epoll_wait
    case 233: // epoll_ctl
    case 53:  // socketpair
    case 54:  // setsockopt
    case 61:  // wait4
    case 257: // openat
    case 259: // mknodat
    case 262: // newfstatat
    case 264: // renameat
    case 267: // readlinkat
    case 280: // utimensat
    case 288: // accept4
    case 289: // signalfd4
    case 302: // prlimit64
    case 307: // sendmmsg
    case 223: // timer_settime
    case 437: // openat2
    case 439: // faccessat2 wired to faccessat for now
    case 452: // fchmodat2
    case 424: // pidfd_send_signal(pidfd, sig, info, flags) -- info is ignored
              // (UNUSED, never dereferenced), so the raw pointer arg is safe here
    case 276: // tee(fd_in, fd_out, len, flags) -- four, not the default six.
              // Over-counting made the marshaller validate r8/r9, which a
              // four-argument syscall() never writes, so the verdict came from
              // whatever the caller happened to leave in them. On glibc that is
              // reliably a >4 GiB address, and `syscall(SYS_tee, a, b, 7, 0)`
              // was SIGSYS-KILLED every time; on musl it usually is not, so the
              // same source passed on Alpine and died on Devuan -- and passed
              // or died in the suite depending on what ran before it. AOK
              // answers tee with ENOSYS on purpose (kernel/fs.c), and a caller
              // has to survive the call to receive it. Same bug class as
              // tkill(200)/membarrier(324) above. arm64 is unaffected: its tee
              // (77) is dispatched natively and never reaches this classifier.
        return 4;
    case 56:  // clone
    case 25:  // mremap
    case 55:  // getsockopt
    case 157: // prctl
    case 23:  // select
    case 260: // fchownat
    case 265: // linkat
    case 271: // ppoll
    case 286: // timerfd_settime
    case 299: // recvmmsg
    case 316: // renameat2
    case 332: // statx
    case 322: // execveat
    case 247: // waitid
    case 312: // kcmp(pid1, pid2, type, idx1, idx2)
        return 5;
    // fsopen/fsconfig/move_mount (429-431) are handled natively in
    // handle_amd64_native_memory_syscall (their pointer args need full
    // width) and never reach this classifier. fsmount (432, no pointer
    // args) is the one new-mount-API syscall still on this legacy path.
    case 432: // fsmount(fd, flags, attr_flags)
        return 3;
    case 9:   // mmap
    case 44:  // sendto
    case 45:  // recvfrom
    case 202: // futex
    case 275: // splice
    case 310: // process_vm_readv
    case 441: // epoll_pwait2
        return 6;
    default:
        return 6;
    }
}


// Argument count for the AArch64 syscalls still dispatched through the
// legacy 32-bit-marshalled table. Everything listed takes only ints/fds
// that fit in 32 bits; unused arg registers hold caller garbage (the
// raw-syscall() lesson from the amd64 port), so validation must only
// look at the args a syscall actually has. Any number NOT listed
// defaults to 6 = validate everything, so a pointer-taking syscall
// added to the legacy table by mistake fails loudly with SIGSYS
// instead of silently truncating (how dmesg broke).
static unsigned arm64_syscall_legacy_arg_count(qword_t syscall_num) {
    switch (syscall_num) {
    case 258: // riscv_hwprobe on riscv64 is handled natively (full-width
              // args); here only arm64's unused 258 arrives, ENOSYS, args
              // unread -- classify 0-arg so it can't SIGSYS
    case 259: // riscv_flush_icache: no-op stub; start/end args are 64-bit
    case 124: // sched_yield
    case 157: // setsid
    case 172: // getpid
    case 173: // getppid
    case 174: // getuid
    case 175: // geteuid
    case 176: // getgid
    case 177: // getegid
    case 178: // gettid
    case 231: // munlockall
    // New mount API family: silent ENOSYS stubs (arm64_syscall_table) whose
    // args are entirely ignored, so classify 0-arg to skip validating their
    // filename/path pointers -- ordinary 64-bit guest addresses that would
    // otherwise trip the legacy dword-fit check and SIGSYS the caller
    // instead of the intended silent ENOSYS (mount(8) probing the new API).
    // move_mount/fsopen/fsconfig/fsmount (429-432) are now real
    // implementations (fs/mount.c) taking genuine pointer args -- removed
    // from this 0-arg group so the default full-width classification below
    // validates them.
    case 428: // open_tree
    case 433: // fspick
    // Same reasoning: silent ENOSYS stubs (arm64_syscall_table) that never
    // read their args, several of which take real 64-bit guest pointers
    // (mount_setattr's uattr, landlock's ruleset/rule attr, cachestat's
    // range/result structs) that would otherwise trip the dword-fit check
    // and SIGSYS the caller instead of the intended silent ENOSYS (observed:
    // stress-ng's process_mrelease (448) probe got SIGSYS'd this way).
    case 443: // quotactl_fd
    case 444: // landlock_create_ruleset
    case 445: // landlock_add_rule
    case 446: // landlock_restrict_self
    case 447: // memfd_secret
    case 448: // process_mrelease
    case 450: // set_mempolicy_home_node
    case 451: // cachestat
    case 453: // map_shadow_stack
    // 454-462: next batch of post-6.x syscalls (see arm64_syscall_table's
    // matching comment) -- same 0-arg treatment for the same reason.
    case 454: // futex_wake
    case 455: // futex_wait
    case 456: // futex_requeue
    case 457: // statmount
    case 458: // listmount
    case 459: // lsm_get_self_attr
    case 460: // lsm_set_self_attr
    case 461: // lsm_list_modules
    case 462: // mseal
    // 463-469: xattrat family / open_tree_attr / file_[gs]etattr silent
    // stubs -- path/name/args pointers are full 64-bit guest addresses
    // (getxattrat/464 is the one Arch useradd's skel copy actually probes).
    case 463: case 464: case 465: case 466: case 467: case 468: case 469:
        return 0;
    case 20:  // epoll_create1
    case 23:  // dup
    case 26:  // inotify_init1
    case 50:  // fchdir
    case 57:  // close
    case 82:  // fsync
    case 83:  // fdatasync
    case 267: // syncfs(fd) -- single fd arg; upper regs are caller garbage
    case 92:  // personality
    case 93:  // exit
    case 94:  // exit_group
    case 97:  // unshare(flags) -- x1-x5 are caller garbage (only x0 is set),
              // which would otherwise fail the dword-fit check and SIGSYS
              // (e.g. dpkg/apt maintainer scripts sandboxing via unshare)
    case 109: // timer_getoverrun
    case 111: // timer_delete
    case 120: // sched_getscheduler
    case 125: // sched_get_priority_max
    case 126: // sched_get_priority_min
    case 144: // setgid
    case 146: // setuid
    case 151: // setfsuid
    case 152: // setfsgid
    case 155: // getpgid
    case 156: // getsid
    case 166: // umask
    case 219: // keyctl (sys_keyctl only switches on cmd; arg2-arg5 are ignored --
              // arg2 is a pointer for KEYCTL_JOIN_SESSION_KEYRING/etc, so
              // over-counting would validate a real 64-bit guest address the
              // function never reads and SIGSYS login's pam_keyinit)
    case 230: // mlockall
        return 1;
    case 19:  // eventfd2
    case 28:  // inotify_rm_watch
    case 31:  // ioprio_get
    case 32:  // flock
    case 52:  // fchmod
    case 85:  // timerfd_create
    case 129: // kill
    case 130: // tkill
    case 141: // getpriority
    case 143: // setregid
    case 145: // setreuid
    case 154: // setpgid
    case 201: // listen
    case 210: // shutdown
    case 434: // pidfd_open(pid, flags)
    case 430: // fsopen(fsname, flags) -- real implementation (fs/mount.c); must
              // classify its true arg count, not fall to the default(6) below,
              // or an unused upper register full of caller garbage SIGSYS's
              // the marshaller.
        return 2;
    case 24:  // dup3
    case 30:  // ioprio_set
    case 55:  // fchown
    case 131: // tgkill
    case 140: // setpriority
    case 142: // reboot (4th arg is a pointer sys_reboot never reads)
    case 147: // setresuid
    case 149: // setresgid
    case 198: // socket
    case 436: // close_range
    case 432: // fsmount(fd, flags, attr_flags) -- same reasoning as fsopen above
        return 3;
    case 424: // pidfd_send_signal(pidfd, sig, info, flags) -- info is ignored
              // (UNUSED, never dereferenced), so the raw pointer arg is safe here
        return 4;
    case 272: // kcmp(pid1, pid2, type, idx1, idx2)
    case 286: // preadv2(fd, iov, iovcnt, offset, flags)
    case 287: // pwritev2(fd, iov, iovcnt, offset, flags)
    case 429: // move_mount(from_dfd, from_path, to_dfd, to_path, flags) -- same
              // reasoning as fsopen above
    case 431: // fsconfig(fd, cmd, key, value, aux) -- same reasoning
        return 5;
    default:
        return 6;
    }
}

// True when every argument this syscall actually uses is a 32-bit scalar (fd,
// flag, mode, pid, signal, uid, ...) rather than a pointer or a 64-bit value.
//
// Both 64-bit psABIs leave the UPPER HALF of an argument register undefined
// when the argument's declared type is 32 bits, and real Linux truncates
// accordingly (SYSCALL_DEFINEn casts each arg to its declared type before the
// handler sees it). So the dword-fit check in marshal_syscall_args_legacy must
// not run for these: a caller that legally left junk above bit 31 of a 32-bit
// argument would be killed for making a perfectly valid syscall. Observed: uv
// (Rust) calls fchmod(fd, 0666) with the fd loaded as a whole 64-bit stack
// word -- LLVM knows only w0 is architecturally meaningful, so the neighbouring
// struct field rides along in the upper half -- and `uv venv` died with "Bad
// system call" on an aarch64 guest.
//
// The lists are exhaustive for what actually reaches the legacy marshaller:
// every other syscall is either dispatched full-width by
// handle_asm_generic_native_syscall / handle_amd64_native_memory_syscall, or
// is a stub classified 0-arg by the arg-count tables above. Anything NOT
// listed keeps the old validate-everything behaviour, so a pointer-taking
// syscall added to a legacy table by mistake still fails loudly instead of
// silently truncating a guest address (how arm64 dmesg broke).
static bool syscall_legacy_args_are_scalars(enum guest_abi abi, qword_t syscall_num) {
    // riscv64 shares arm64's numbering and its legacy table (see
    // riscv64_syscall_dispatch), so it shares this list too.
    if (abi == GUEST_ABI_ARM64 || abi == GUEST_ABI_RISCV64) {
        switch (syscall_num) {
        case 19:  // eventfd2
        case 20:  // epoll_create
        case 23:  // dup
        case 24:  // dup3
        case 26:  // inotify_init1
        case 28:  // inotify_rm_watch
        case 30:  // ioprio_set
        case 31:  // ioprio_get
        case 32:  // flock
        case 50:  // fchdir
        case 52:  // fchmod
        case 55:  // fchown
        case 57:  // close
        case 82:  // fsync
        case 83:  // fdatasync
        case 85:  // timerfd_create
        case 92:  // personality
        case 93:  // exit
        case 94:  // exit_group
        case 97:  // unshare
        case 109: // timer_getoverrun
        case 111: // timer_delete
        case 120: // sched_getscheduler
        case 124: // sched_yield
        case 125: // sched_get_priority_max
        case 126: // sched_get_priority_min
        case 129: // kill
        case 130: // tkill
        case 131: // tgkill
        case 140: // setpriority
        case 141: // getpriority
        case 142: // reboot (the 4th arg is a pointer sys_reboot never reads)
        case 143: // setregid
        case 144: // setgid
        case 145: // setreuid
        case 146: // setuid
        case 147: // setresuid
        case 149: // setresgid
        case 151: // setfsuid
        case 152: // setfsgid
        case 154: // setpgid
        case 155: // getpgid
        case 156: // getsid
        case 157: // setsid
        case 166: // umask
        case 172: // getpid
        case 173: // getppid
        case 174: // getuid
        case 175: // geteuid
        case 176: // getgid
        case 177: // getegid
        case 178: // gettid
        case 198: // socket
        case 201: // listen
        case 210: // shutdown
        case 219: // keyctl (sys_keyctl only switches on cmd; arg2-arg5 unread)
        case 230: // mlockall
        case 231: // munlockall
        case 258: // arm64's unused 258 (ENOSYS; riscv_hwprobe is native)
        case 259: // riscv_flush_icache (no-op stub; args unread)
        case 267: // syncfs
        case 424: // pidfd_send_signal (the siginfo pointer is never dereferenced)
        case 432: // fsmount
        case 434: // pidfd_open
        case 436: // close_range
            return true;
        }
        return false;
    }

    if (abi == GUEST_ABI_AMD64) {
        switch (syscall_num) {
        // Deliberately absent, and the reason this is a list rather than a
        // blanket "the legacy path is scalars-only" rule: settimeofday (164),
        // splice (275) and clock_settime64 (404) reach the legacy marshaller
        // WITH real pointer args, so they must keep failing loudly until they
        // get full-width dispatch.
        case 3:   // close
        case 15:  // rt_sigreturn
        case 24:  // sched_yield
        case 32:  // dup
        case 33:  // dup2
        case 34:  // pause
        case 37:  // alarm
        case 39:  // getpid
        case 41:  // socket
        case 48:  // shutdown
        case 50:  // listen
        case 57:  // fork
        case 58:  // vfork
        case 60:  // exit
        case 62:  // kill
        case 73:  // flock
        case 74:  // fsync
        case 75:  // fdatasync
        case 81:  // fchdir
        case 91:  // fchmod
        case 95:  // umask
        case 102: // getuid
        case 104: // getgid
        case 105: // setuid
        case 106: // setgid
        case 107: // geteuid
        case 108: // getegid
        case 109: // setpgid
        case 110: // getppid
        case 111: // getpgrp
        case 112: // setsid
        case 113: // setreuid
        case 114: // setregid
        case 117: // setresuid
        case 119: // setresgid
        case 121: // getpgid
        case 122: // setfsuid
        case 123: // setfsgid
        case 124: // getsid
        case 135: // personality
        case 140: // getpriority
        case 141: // setpriority
        case 145: // sched_getscheduler
        case 146: // sched_get_priority_max
        case 147: // sched_get_priority_min
        case 151: // mlockall
        case 152: // munlockall
        case 169: // reboot (4th arg is a pointer sys_reboot never reads)
        case 186: // gettid
        case 200: // tkill
        case 213: // epoll_create
        case 225: // timer_getoverrun
        case 226: // timer_delete
        case 231: // exit_group
        case 234: // tgkill
        case 250: // keyctl (arg2-arg5 unread, as on arm64)
        case 251: // ioprio_set
        case 252: // ioprio_get
        case 253: // inotify_init
        case 255: // inotify_rm_watch
        case 272: // unshare
        case 284: // eventfd
        case 290: // eventfd2
        case 291: // epoll_create1
        case 292: // dup3
        case 294: // inotify_init1
        case 306: // syncfs
        case 312: // kcmp
        case 324: // membarrier
        case 424: // pidfd_send_signal (siginfo pointer never dereferenced)
        case 432: // fsmount
        case 434: // pidfd_open
            return true;
        }
        return false;
    }

    return false;
}
