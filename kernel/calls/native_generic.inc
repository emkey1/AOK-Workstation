// Part of kernel/calls.c, which #includes it here: the asm-generic (arm64, riscv64) native system call switch.
// Not compiled on its own: kept in calls.c's translation unit because the
// system call entry is hot, and a call that crossed files would not inline.

// AArch64 full-width syscall dispatch: the arm64 counterpart of
// handle_amd64_native_memory_syscall below, for the same reason — the
// legacy syscall_t signature marshals every argument through dword_t,
// silently truncating 64-bit guest pointers, and arm64 binaries live
// well above 4 GiB (the loader places PIEs high in the 47-bit mmap
// window; kernel/abi.h). Same sys_*_guest implementations the amd64
// path uses (they're 64-bit-ABI-shaped, not x86-shaped — see the
// arm64_syscall_table comment), keyed by AArch64 (asm-generic) syscall
// numbers. Note clone's argument order: AArch64 follows the generic
// (flags, stack, parent_tid, tls, child_tid) order — tls and child_tid
// are SWAPPED relative to amd64's — so the sys_clone_guest call below
// deliberately differs from the amd64 case's argument positions.
//
// dword-returning cases funnel through the shared restart/sign-extend
// tail; the three address-returning calls (brk/mmap/mremap) and lseek
// set the full 64-bit result directly.
static bool handle_asm_generic_native_syscall(struct cpu_state *cpu, qword_t syscall_num,
        const qword_t raw_args[6]) {
    dword_t result;
    switch (syscall_num) {
    // -- full-width results --
    case 139: { // rt_sigreturn: restores the whole register file; only
                // overwrite X0 on error (mirrors amd64's case-15 handling)
        qword_t sigreturn_result;
        if (current->abi == GUEST_ABI_RISCV64)
            sigreturn_result = sys_rt_sigreturn_riscv64();
        else
            sigreturn_result = sys_rt_sigreturn_arm64();
        if (sigreturn_result != 0)
            asm_generic_syscall_result_qword(cpu, sigreturn_result);
        return true;
    }
    case 62: // lseek
        asm_generic_syscall_result_qword(cpu, (qword_t) sys_lseek_amd64_guest(
                (fd_t) raw_args[0], (off_t_) raw_args[1], (dword_t) raw_args[2]));
        return true;
    case 214: // brk
        asm_generic_syscall_result_qword(cpu, sys_brk_guest(raw_args[0]));
        return true;
    case 196: // shmat: returns an address
        asm_generic_syscall_result_qword(cpu, (qword_t) sys_shmat_guest(
                (int_t) raw_args[0], raw_args[1], (int_t) raw_args[2]));
        return true;
    case 216: // mremap
        asm_generic_syscall_result_qword(cpu, sys_mremap_guest(raw_args[0], raw_args[1],
                raw_args[2], (dword_t) raw_args[3], raw_args[4]));
        return true;
    case 222: // mmap
        asm_generic_syscall_result_qword(cpu, sys_mmap_guest(raw_args[0], raw_args[1],
                (dword_t) raw_args[2], (dword_t) raw_args[3], (fd_t) raw_args[4],
                raw_args[5]));
        return true;

    // -- dword results (shared restart/sign-extend tail below) --
    case 17: result = sys_getcwd_guest(raw_args[0], (dword_t) raw_args[1]); break;
    // fsopen/fsconfig/move_mount (new mount API, fs/mount.c) carry real
    // 64-bit guest pointer args (fsname/key/value/from_path/to_path) that
    // the legacy marshalled dispatch's dword-fit check would reject on a
    // typical arm64 mmap address (e.g. 0x7fff...) -- route them natively,
    // same reasoning as getcwd's path buffer above. fsmount has no pointer
    // args and stays on the plain legacy path (see its arg-count entries).
    case 430: // fsopen(fsname, flags)
        result = (dword_t) sys_fsopen_guest(raw_args[0], (dword_t) raw_args[1]); break;
    case 431: // fsconfig(fd, cmd, key, value, aux)
        result = (dword_t) sys_fsconfig_guest((fd_t) raw_args[0], (dword_t) raw_args[1],
                raw_args[2], raw_args[3], (int_t) raw_args[4]); break;
    case 429: // move_mount(from_dfd, from_path, to_dfd, to_path, flags)
        result = (dword_t) sys_move_mount_guest((fd_t) raw_args[0], raw_args[1],
                (fd_t) raw_args[2], raw_args[3], (dword_t) raw_args[4]); break;
    case 442: // mount_setattr(dfd, path, flags, uattr, usize)
        result = (dword_t) sys_mount_setattr_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4]); break;
    case 428: // open_tree(dfd, path, flags)
        result = (dword_t) sys_open_tree_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2]); break;
    case 433: // fspick(dfd, path, flags)
        result = (dword_t) sys_fspick_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2]); break;
    case 217: // add_key(type, desc, payload, len, keyring)
        result = (dword_t) sys_add_key_guest(raw_args[0], raw_args[1], raw_args[2], raw_args[3],
                (int_t) raw_args[4]); break;
    case 218: // request_key(type, desc, callout, keyring)
        result = (dword_t) sys_request_key_guest(raw_args[0], raw_args[1], raw_args[2], (int_t) raw_args[3]); break;
    case 219: // keyctl(cmd, ...)
        result = (dword_t) sys_keyctl_guest((dword_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3],
                raw_args[4]); break;
    case 60: // quotactl(cmd, special, id, addr)
        result = (dword_t) sys_quotactl_guest((dword_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3]); break;
    case 443: // quotactl_fd(fd, cmd, id, addr)
        result = (dword_t) sys_quotactl_fd_guest((fd_t) raw_args[0], (dword_t) raw_args[1],
                (dword_t) raw_args[2], raw_args[3]); break;
    case 447: // memfd_secret(flags)
        result = (dword_t) sys_memfd_secret((dword_t) raw_args[0]); break;
    case 282: // userfaultfd(flags)
        result = (dword_t) sys_userfaultfd((dword_t) raw_args[0]); break;
    case 280: // bpf(cmd, attr, size)
        result = (dword_t) sys_bpf_guest((dword_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break;
    case 444: // landlock_create_ruleset(attr, size, flags)
        result = (dword_t) sys_landlock_create_ruleset(raw_args[0], raw_args[1],
                (dword_t) raw_args[2]); break;
    case 445: // landlock_add_rule(fd, type, attr, flags)
        result = (dword_t) sys_landlock_add_rule((fd_t) raw_args[0], (dword_t) raw_args[1],
                raw_args[2], (dword_t) raw_args[3]); break;
    case 446: // landlock_restrict_self(fd, flags)
        result = (dword_t) sys_landlock_restrict_self((fd_t) raw_args[0],
                (dword_t) raw_args[1]); break;
    case 449: // futex_waitv(waiters, nr, flags, timeout, clockid)
        result = (dword_t) sys_futex_waitv_guest(raw_args[0], (dword_t) raw_args[1],
                (dword_t) raw_args[2], raw_args[3], (dword_t) raw_args[4]); break;
    case 451: // cachestat(fd, range, cstat, flags)
        result = (dword_t) sys_cachestat_guest((fd_t) raw_args[0], raw_args[1], raw_args[2],
                (dword_t) raw_args[3]); break;
    case 454: // futex_wake(uaddr, mask, nr, flags)
        result = (dword_t) sys_futex_wake2_guest(raw_args[0], raw_args[1],
                (sdword_t) raw_args[2], (dword_t) raw_args[3]); break;
    case 455: // futex_wait(uaddr, val, mask, flags, timeout, clockid)
        result = (dword_t) sys_futex_wait2_guest(raw_args[0], raw_args[1], raw_args[2],
                (dword_t) raw_args[3], raw_args[4], (dword_t) raw_args[5]); break;
    case 456: // futex_requeue(waiters, flags, nr_wake, nr_requeue)
        result = (dword_t) sys_futex_requeue_guest(raw_args[0], (dword_t) raw_args[1],
                (sdword_t) raw_args[2], (sdword_t) raw_args[3]); break;
    case 457: // statmount(req, buf, bufsize, flags)
        result = (dword_t) sys_statmount_guest(raw_args[0], raw_args[1], raw_args[2],
                (dword_t) raw_args[3]); break;
    case 458: // listmount(req, ids, nr_ids, flags)
        result = (dword_t) sys_listmount_guest(raw_args[0], raw_args[1], raw_args[2],
                (dword_t) raw_args[3]); break;
    case 462: // mseal(start, len, flags)
        result = (dword_t) sys_mseal_guest(raw_args[0], raw_args[1], raw_args[2]); break;
    case 463: // setxattrat(dfd, path, at_flags, name, args, size)
        result = (dword_t) sys_setxattrat_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4], raw_args[5]); break;
    case 464: // getxattrat(dfd, path, at_flags, name, args, size)
        result = (dword_t) sys_getxattrat_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4], raw_args[5]); break;
    case 465: // listxattrat(dfd, path, at_flags, list, size)
        result = (dword_t) sys_listxattrat_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4]); break;
    case 466: // removexattrat(dfd, path, at_flags, name)
        result = (dword_t) sys_removexattrat_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3]); break;
    case 467: // open_tree_attr(dfd, path, flags, attr, size)
        result = (dword_t) sys_open_tree_attr_guest((fd_t) raw_args[0], raw_args[1],
                (dword_t) raw_args[2], raw_args[3], raw_args[4]); break;
    case 468: // file_getattr(dfd, path, attr, size, at_flags)
        result = (dword_t) sys_file_getattr_guest((fd_t) raw_args[0], raw_args[1], raw_args[2],
                raw_args[3], (dword_t) raw_args[4]); break;
    case 469: // file_setattr(dfd, path, attr, size, at_flags)
        result = (dword_t) sys_file_setattr_guest((fd_t) raw_args[0], raw_args[1], raw_args[2],
                raw_args[3], (dword_t) raw_args[4]); break;

    // The io_* family. An aio_context_t is the address of the context's ring
    // page, so arg 0 is a full 64-bit guest address on every call after
    // io_setup -- the legacy marshalled path would have to truncate it, and
    // refuses (SIGSYS). Results are counts or -errno, so the dword sign-
    // extension at the bottom of this function is the right writeback.
    case 0: // io_setup(nr_events, ctx_idp)
        result = (dword_t) sys_io_setup_guest((uint_t) raw_args[0], raw_args[1]); break;
    case 1: // io_destroy(ctx)
        result = (dword_t) sys_io_destroy_guest(raw_args[0]); break;
    case 2: // io_submit(ctx, nr, iocbpp)
        result = (dword_t) sys_io_submit_guest(raw_args[0], (sqword_t) raw_args[1],
                raw_args[2]); break;
    case 3: // io_cancel(ctx, iocb, result)
        result = (dword_t) sys_io_cancel_guest(raw_args[0], raw_args[1], raw_args[2]); break;
    case 4: // io_getevents(ctx, min_nr, nr, events, timeout)
        result = (dword_t) sys_io_getevents_guest(raw_args[0], (sqword_t) raw_args[1],
                (sqword_t) raw_args[2], raw_args[3], raw_args[4]); break;
    case 25: { // fcntl — F_SETFL takes, and F_GETFL returns, open flags in the
               // aarch64 encoding; translate both directions at this boundary
               // (same four relocated O_ constants as openat's flags, above).
        dword_t fcntl_cmd = (dword_t) raw_args[1];
        qword_t fcntl_arg = raw_args[2];
        // riscv64 does NOT relocate the O_ constants: unlike arm64 (which
        // overrides asm-generic fcntl.h), riscv uses the plain asm-generic
        // values, which are bit-identical to this codebase's internal/i386
        // ones — translating them here MIS-translates (riscv O_LARGEFILE
        // 0x8000 is arm64's O_NOFOLLOW; musl ORs O_LARGEFILE into every
        // open, so every open through a final symlink returned ELOOP: apk
        // "Error loading shared library libz.so.1: Symbolic link loop",
        // the same symptom the arm64 port hit for the opposite reason).
        bool relocate = current->abi == GUEST_ABI_ARM64;
        if (fcntl_cmd == F_SETFL_ && relocate)
            fcntl_arg = arm64_open_flags_to_internal(fcntl_arg);
        result = sys_fcntl_amd64_guest((fd_t) raw_args[0], fcntl_cmd, fcntl_arg);
        if (fcntl_cmd == F_GETFL_ && relocate && !syscall_result_is_errno(result))
            result = internal_to_arm64_open_flags(result);
        break;
    }
    case 29: result = sys_ioctl_guest((fd_t) raw_args[0], (dword_t) raw_args[1], raw_args[2]); break;
    case 34: result = sys_mkdirat_guest((fd_t) raw_args[0], raw_args[1], (mode_t_) raw_args[2]); break;
    case 35: result = sys_unlinkat_guest((fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2]); break;
    case 37: result = sys_linkat_guest((fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3], (int_t) raw_args[4]); break;
    case 38: result = sys_renameat_guest((fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3]); break;
    case 43: result = sys_statfs_amd64_guest(raw_args[0], raw_args[1]); break;
    case 44: result = sys_fstatfs_amd64_guest((fd_t) raw_args[0], raw_args[1]); break;
    // faccessat (48) is a THREE-argument syscall on aarch64 (flags belong
    // to faccessat2, 439); x3 is whatever garbage the caller left in the
    // register — the amd64 port's "classify by MIN arity" lesson. Passing
    // it through made gcc's access(cc1, X_OK) fail EINVAL, so the driver
    // concluded cc1 didn't exist ("cannot execute 'cc1'").
    case 48: result = sys_faccessat_guest((fd_t) raw_args[0], raw_args[1], (mode_t_) raw_args[2], 0); break;
    case 439: result = sys_faccessat_guest((fd_t) raw_args[0], raw_args[1], (mode_t_) raw_args[2], (dword_t) raw_args[3]); break;
    case 49: result = sys_chdir_guest(raw_args[0]); break;
    // syslog's buffer pointer must come through full-width: the legacy
    // table truncated it to 32 bits, so dmesg read into a garbage address
    // and printed an empty/blank buffer.
    case 116: result = (dword_t) sys_syslog_guest((int_t) raw_args[0], raw_args[1], (int_t) raw_args[2]); break;
    case 53: result = sys_fchmodat_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break;
    case 54: result = sys_fchownat_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3], (int) raw_args[4]); break;
    // xattr family (5-16), dispatched here rather than through the legacy
    // table: its 32-bit marshal would SIGSYS-kill a caller passing 64-bit
    // path/name/value pointers (cp -p, rsync, tar --xattrs). Sizes are full
    // width -- a size past 4 GiB is E2BIG, not whatever its low half says.
    case 5: result = sys_setxattr_guest(raw_args[0], raw_args[1], raw_args[2], raw_args[3], (dword_t) raw_args[4]); break;
    case 6: result = sys_lsetxattr_guest(raw_args[0], raw_args[1], raw_args[2], raw_args[3], (dword_t) raw_args[4]); break;
    case 7: result = sys_fsetxattr_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], (dword_t) raw_args[4]); break;
    case 8: result = sys_getxattr_guest(raw_args[0], raw_args[1], raw_args[2], raw_args[3]); break;
    case 9: result = sys_lgetxattr_guest(raw_args[0], raw_args[1], raw_args[2], raw_args[3]); break;
    case 10: result = sys_fgetxattr_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3]); break;
    case 11: result = sys_listxattr_guest(raw_args[0], raw_args[1], raw_args[2]); break;
    case 12: result = sys_llistxattr_guest(raw_args[0], raw_args[1], raw_args[2]); break;
    case 13: result = sys_flistxattr_guest((fd_t) raw_args[0], raw_args[1], raw_args[2]); break;
    case 14: result = sys_removexattr_guest(raw_args[0], raw_args[1]); break;
    case 15: result = sys_lremovexattr_guest(raw_args[0], raw_args[1]); break;
    case 16: result = sys_fremovexattr_guest((fd_t) raw_args[0], raw_args[1]); break;
    // truncate/ftruncate/fallocate carry 64-bit sizes in SINGLE registers
    // on aarch64; the legacy table routed them to the *_amd64 shims, which
    // expect the amd64 marshal's SPLIT low/high convention — so size_high
    // was the next (garbage) argument register, the size became gigantic,
    // and the host returned EFBIG. On device: apk failing to install gcc
    // ("Failed to create usr/libexec/.../cc1: File too large").
    case 45: result = sys_truncate64_guest(raw_args[0],
                     (dword_t) raw_args[1], (dword_t) (raw_args[1] >> 32)); break;
    case 46: result = sys_ftruncate64((fd_t) raw_args[0],
                     (dword_t) raw_args[1], (dword_t) (raw_args[1] >> 32)); break;
    case 47: result = sys_fallocate((fd_t) raw_args[0], (dword_t) raw_args[1],
                     (dword_t) raw_args[2], (dword_t) (raw_args[2] >> 32),
                     (dword_t) raw_args[3], (dword_t) (raw_args[3] >> 32)); break;
    case 56: result = sys_openat_guest((fd_t) raw_args[0], raw_args[1],
                     current->abi == GUEST_ABI_ARM64
                         ? arm64_open_flags_to_internal(raw_args[2])
                         : (dword_t) raw_args[2], // riscv64: asm-generic == internal, see case 25
                     (mode_t_) raw_args[3]); break;
    case 71: result = sys_sendfile_guest((fd_t) raw_args[0], (fd_t) raw_args[1],
                     raw_args[2], raw_args[3]); break;
    case 101: result = sys_nanosleep_amd64_guest(raw_args[0], raw_args[1]); break;
    case 61: result = sys_getdents64_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break;
    case 63: result = sys_read_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break;
    case 64: result = sys_write_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break;
    case 65: result = sys_readv_amd64_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break;
    case 66: result = sys_writev_amd64_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break;
    case 67: result = sys_pread_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (off_t_) raw_args[3]); break;
    case 68: result = sys_pwrite_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (off_t_) raw_args[3]); break;
    case 72: result = sys_pselect_amd64_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4], raw_args[5]); break;
    case 73: result = sys_ppoll_amd64_guest(raw_args[0], (dword_t) raw_args[1], raw_args[2], raw_args[3], (dword_t) raw_args[4]); break;
    case 78: result = sys_readlinkat_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]); break;
    // stat family: arm64-layout marshalling, NOT the amd64 struct — the
    // asm-generic struct stat swaps mode/nlink and resizes fields
    // (fs/stat.h's arm64_stat_ comment; found via busybox ls treating
    // every directory as a file).
    case 79: result = sys_newfstatat_arm64_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]); break;
    case 80: result = sys_fstat_arm64_guest((fd_t) raw_args[0], raw_args[1]); break;
    case 88: result = sys_utimensat_amd64_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]); break;
    case 96: result = (dword_t) sys_set_tid_address_guest(raw_args[0]); break;
    // 64-bit guest: its struct timespec is 16 bytes, so the timeout must be
    // read with the time64 layout. See sys_futex_amd64_guest (kernel/futex.c).
    case 98: result = sys_futex_amd64_guest(raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2], raw_args[3], raw_args[4], (dword_t) raw_args[5]); break;
    case 99: result = (dword_t) sys_set_robust_list_amd64_guest(raw_args[0], (dword_t) raw_args[1]); break;
    case 100: result = (dword_t) sys_get_robust_list_amd64_guest((pid_t_) raw_args[0], raw_args[1], raw_args[2]); break;
    case 113: result = sys_clock_gettime_amd64_guest((dword_t) raw_args[0], raw_args[1]); break;
    case 134: result = sys_rt_sigaction_guest((dword_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]); break;
    case 135: result = sys_rt_sigprocmask_guest((dword_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]); break;
    case 160: result = sys_uname_guest(raw_args[0]); break;
    case 215: result = (dword_t) sys_munmap_guest(raw_args[0], raw_args[1]); break;
    case 220: // clone — AArch64 argument order, see the function comment
        result = sys_clone_guest(raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4]);
        break;
    case 221: result = (dword_t) sys_execve_guest(raw_args[0], raw_args[1], raw_args[2]); break;
    // swapon/swapoff take a PATH, so they must be handled here with full-width
    // args and not left to the legacy-marshalled table: a 64-bit guest pointer
    // does not survive the dword marshal, which refuses it and delivers SIGSYS
    // ("Bad system call"), measured.
    case 224: result = (dword_t) sys_swapon(raw_args[0], (dword_t) raw_args[1]); break;
    case 225: result = (dword_t) sys_swapoff(raw_args[0]); break;
    case 226: result = (dword_t) sys_mprotect_guest(raw_args[0], raw_args[1], (int_t) raw_args[2]); break;
    case 233: result = sys_madvise_guest(raw_args[0], raw_args[1], (dword_t) raw_args[2]); break;
    case 260: result = sys_wait4_guest((pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2], raw_args[3]); break;
    case 278: result = sys_getrandom_guest(raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2]); break;
    case 258: // riscv_hwprobe: riscv-only (an unused arch-specific number on arm64)
        result = current->abi == GUEST_ABI_RISCV64
            ? sys_riscv_hwprobe_guest(raw_args[0], raw_args[1], raw_args[2], raw_args[3],
                    (dword_t) raw_args[4])
            : (dword_t) _ENOSYS;
        break;
    case 259: // riscv_flush_icache: likewise
        result = current->abi == GUEST_ABI_RISCV64
            ? sys_riscv_flush_icache_guest(raw_args[0], raw_args[1], raw_args[2])
            : (dword_t) _ENOSYS;
        break;
    case 291: result = sys_statx_amd64_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3], raw_args[4]); break;
    // Socket family: all pointer-bearing (sockaddr/msghdr/optval), so the
    // legacy dword marshalling truncates the 64-bit guest pointers — which
    // is exactly why busybox login's NSS group lookup failed on device
    // ("can't set groups": a high-stack sockaddr connect() truncated to a
    // garbage 32-bit address returned EINVAL). Same *_guest implementations
    // the amd64 native path uses (64-bit-pointer-safe), keyed by AArch64
    // numbers. socket/listen/shutdown are all-integer and handled fine by
    // the legacy table, so they're omitted here.
    case 199: result = sys_socketpair_guest((dword_t) raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2], raw_args[3]); break;
    case 200: result = sys_bind_guest((fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2]); break;
    case 202: result = sys_accept_guest((fd_t) raw_args[0], raw_args[1], raw_args[2]); break;
    case 203: result = sys_connect_guest((fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2]); break;
    case 204: result = sys_getsockname_guest((fd_t) raw_args[0], raw_args[1], raw_args[2]); break;
    case 205: result = sys_getpeername_guest((fd_t) raw_args[0], raw_args[1], raw_args[2]); break;
    case 206: result = sys_sendto_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3], raw_args[4], (dword_t) raw_args[5]); break;
    case 207: result = sys_recvfrom_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3], raw_args[4], raw_args[5]); break;
    // the plain sockopt wrappers hardcode the I386 struct layouts
    // (timeval &c); aarch64 uses the generic 64-bit ones == amd64's.
    case 208: result = sys_setsockopt_amd64_guest((fd_t) raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2], raw_args[3], (dword_t) raw_args[4]); break;
    case 209: result = sys_getsockopt_amd64_guest((fd_t) raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2], raw_args[3], raw_args[4]); break;
    case 211: result = sys_sendmsg_amd64_guest((fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2]); break;
    case 212: result = sys_recvmsg_amd64_guest((fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2]); break;
    case 242: result = sys_accept4_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], (int_t) raw_args[3]); break;
    case 269: result = sys_sendmmsg_amd64_guest((fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2], (int_t) raw_args[3]); break;
    // -- audit batch: every remaining pointer-taking syscall in the arm64
    // legacy table, routed through the same 64-bit-shaped sys_*_guest
    // wrappers the amd64 native dispatch uses (bodies mirror those cases;
    // the *_amd64_/*64_ variants are the generic 64-bit ABI layouts, which
    // aarch64 shares). Before this, dmesg-style silent pointer truncation
    // applied to all of them.
    case 21: result = (dword_t) sys_epoll_ctl_guest( (fd_t) raw_args[0], (int_t) raw_args[1], (fd_t) raw_args[2], raw_args[3]); break; // epoll_ctl
    case 22: result = (dword_t) sys_epoll_pwait_guest( (fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2], (int_t) raw_args[3], raw_args[4], (dword_t) raw_args[5]); break; // epoll_pwait
    case 27: result = (dword_t) sys_inotify_add_watch_guest( (fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2]); break; // inotify_add_watch
    case 33: result = (dword_t) sys_mknodat_guest( (fd_t) raw_args[0], raw_args[1], (mode_t_) raw_args[2], (dev_t_) raw_args[3]); break; // mknodat
    case 36: result = (dword_t) sys_symlinkat_guest( raw_args[0], (fd_t) raw_args[1], raw_args[2]); break; // symlinkat
    case 39: result = (dword_t) sys_umount2_guest( raw_args[0], (dword_t) raw_args[1]); break; // umount2
    case 40: result = (dword_t) sys_mount_guest( raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3], raw_args[4]); break; // mount
    case 41: result = (dword_t) sys_pivot_root_guest(raw_args[0], raw_args[1]); break; // pivot_root
    case 51: result = (dword_t) sys_chroot_guest(raw_args[0]); break; // chroot
    case 59: result = (dword_t) sys_pipe2( raw_args[0], (int_t) raw_args[1]); break; // pipe2
    case 86: result = (dword_t) sys_timerfd_settime64_guest( (fd_t) raw_args[0], (int_t) raw_args[1], raw_args[2], raw_args[3]); break; // timerfd_settime
    case 87: result = (dword_t) sys_timerfd_gettime64_guest( (fd_t) raw_args[0], raw_args[1]); break; // timerfd_gettime
    case 90: result = (dword_t) sys_capget_guest( raw_args[0], raw_args[1]); break; // capget
    case 91: result = (dword_t) sys_capset_guest( raw_args[0], raw_args[1]); break; // capset
    case 95: result = (dword_t) sys_waitid_guest( (int_t) raw_args[0], (pid_t_) raw_args[1], raw_args[2], (int_t) raw_args[3]); break; // waitid
    case 103: result = (dword_t) sys_setitimer_amd64_guest( (int_t) raw_args[0], raw_args[1], raw_args[2]); break; // setitimer
    case 102: result = (dword_t) sys_getitimer_amd64_guest((int_t) raw_args[0], raw_args[1]); break; // getitimer (was entirely missing)
    case 107: result = (dword_t) sys_timer_create_amd64_guest( (dword_t) raw_args[0], raw_args[1], raw_args[2]); break; // timer_create
    case 108: result = (dword_t) sys_timer_gettime64_guest( (dword_t) raw_args[0], raw_args[1]); break; // timer_gettime
    case 110: result = (dword_t) sys_timer_settime64_guest( (dword_t) raw_args[0], (int_t) raw_args[1], raw_args[2], raw_args[3]); break; // timer_settime
    case 112: result = (dword_t) sys_clock_settime_guest( (dword_t) raw_args[0], raw_args[1]); break; // clock_settime
    case 114: result = (dword_t) sys_clock_getres_amd64_guest( (dword_t) raw_args[0], raw_args[1]); break; // clock_getres
    case 115: result = (dword_t) sys_clock_nanosleep_amd64_guest( (dword_t) raw_args[0], (int_t) raw_args[1], raw_args[2], raw_args[3]); break; // clock_nanosleep
    case 117: result = (dword_t) sys_ptrace_guest( (dword_t) raw_args[0], (dword_t) raw_args[1], raw_args[2], raw_args[3]); break; // ptrace
    case 119: result = (dword_t) sys_sched_setscheduler_guest( (pid_t_) raw_args[0], (int_t) raw_args[1], raw_args[2]); break; // sched_setscheduler
    // case 121 (sched_getparam) is handled below, grouped with the other
    // sched_*/setdomainname/adjtimex entries added together.
    case 122: result = (dword_t) sys_sched_setaffinity_guest( (pid_t_) raw_args[0], (dword_t) raw_args[1], raw_args[2]); break; // sched_setaffinity
    case 123: result = (dword_t) sys_sched_getaffinity_guest( (pid_t_) raw_args[0], (dword_t) raw_args[1], raw_args[2]); break; // sched_getaffinity
    case 132: result = (dword_t) sys_sigaltstack_guest( raw_args[0], raw_args[1]); break; // sigaltstack
    case 133: result = (dword_t) sys_rt_sigsuspend_guest( raw_args[0], (uint_t) raw_args[1]); break; // rt_sigsuspend
    case 136: result = (dword_t) sys_rt_sigpending_guest(raw_args[0]); break; // rt_sigpending
    case 137: result = (dword_t) sys_rt_sigtimedwait_guest( raw_args[0], raw_args[1], raw_args[2], (uint_t) raw_args[3]); break; // rt_sigtimedwait
    case 138: result = (dword_t) sys_rt_sigqueueinfo_guest( (pid_t_) raw_args[0], (dword_t) raw_args[1], raw_args[2]); break; // rt_sigqueueinfo
    case 153: result = (dword_t) sys_times_guest(raw_args[0]); break; // times
    case 158: result = (dword_t) sys_getgroups_guest( (dword_t) raw_args[0], raw_args[1]); break; // getgroups
    case 159: result = (dword_t) sys_setgroups_guest( (dword_t) raw_args[0], raw_args[1]); break; // setgroups
    case 161: result = (dword_t) sys_sethostname_guest( raw_args[0], (dword_t) raw_args[1]); break; // sethostname
    case 163: result = (dword_t) sys_getrlimit64_guest( (dword_t) raw_args[0], raw_args[1]); break; // getrlimit (64-bit layout)
    case 164: result = (dword_t) sys_setrlimit64_guest( (dword_t) raw_args[0], raw_args[1]); break; // setrlimit
    case 165: result = (dword_t) sys_getrusage_guest( (dword_t) raw_args[0], raw_args[1]); break; // getrusage
    case 167: result = (dword_t) sys_prctl_guest( (dword_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4]); break; // prctl
    case 169: result = (dword_t) sys_gettimeofday_amd64_guest( raw_args[0], raw_args[1]); break; // gettimeofday
    case 179: result = (dword_t) sys_sysinfo_guest(raw_args[0]); break; // sysinfo
    case 227: result = (dword_t) sys_msync_guest(raw_args[0], raw_args[1], (int_t) raw_args[2]); break; // msync
    case 228: result = (dword_t) sys_mlock_guest(raw_args[0], raw_args[1]); break; // mlock
    case 229: result = (dword_t) sys_munlock_guest(raw_args[0], raw_args[1]); break; // munlock
    // mlock2(addr, len, flags): as mlock, and flags is an int, so the low half
    // of its register is all Linux reads. It was on the clean-ENOSYS list below.
    case 284: result = (dword_t) sys_mlock2_guest(raw_args[0], raw_args[1], (dword_t) raw_args[2]); break; // mlock2
    case 232: result = (dword_t) sys_mincore_guest(raw_args[0], raw_args[1], raw_args[2]); break; // mincore
    case 235: result = (dword_t) sys_mbind_guest( raw_args[0], raw_args[1], (int_t) raw_args[2], raw_args[3], raw_args[4], (uint_t) raw_args[5]); break; // mbind
    case 243: result = (dword_t) sys_recvmmsg_amd64_guest( (fd_t) raw_args[0], raw_args[1], (uint_t) raw_args[2], (int_t) raw_args[3], raw_args[4]); break; // recvmmsg
    case 261: result = (dword_t) sys_prlimit64_guest( (pid_t_) raw_args[0], (dword_t) raw_args[1], raw_args[2], raw_args[3]); break; // prlimit64
    case 276: result = (dword_t) sys_renameat2_guest( (fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3], (int_t) raw_args[4]); break; // renameat2
    case 281: result = (dword_t) sys_execveat_guest( (fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], (int_t) raw_args[4]); break; // execveat
    case 285: result = (dword_t) sys_copy_file_range_guest( (fd_t) raw_args[0], raw_args[1], (fd_t) raw_args[2], raw_args[3], raw_args[4], (uint_t) raw_args[5]); break; // copy_file_range
    case 424: result = (dword_t) sys_pidfd_send_signal_guest((fd_t) raw_args[0], (dword_t) raw_args[1], raw_args[2], (dword_t) raw_args[3]); break; // pidfd_send_signal
    case 435: result = (dword_t) sys_clone3_guest( raw_args[0], (dword_t) raw_args[1]); break; // clone3
    case 437: result = (dword_t) sys_openat2_guest( (fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3]); break; // openat2
    case 441: result = (dword_t) sys_epoll_pwait2_guest( (fd_t) raw_args[0], raw_args[1], (int_t) raw_args[2], raw_args[3], raw_args[4], (dword_t) raw_args[5]); break; // epoll_pwait2
    // splice takes two 64-bit loff_t pointers and a 64-bit count, so it has to
    // be dispatched natively rather than through the legacy marshaller -- and
    // with the REAL arguments. It used to be called with zeros here because it
    // was a stub that read none of them; leaving that in place after
    // implementing it would have made every arm64 and riscv64 splice an EINVAL
    // on a null pipe fd, with nothing to say why.
    case 76: result = (dword_t) sys_splice_guest((fd_t) raw_args[0], raw_args[1],
                 (fd_t) raw_args[2], raw_args[3], raw_args[4], (dword_t) raw_args[5]); break; // splice
    case 75: result = (dword_t) sys_vmsplice_guest((fd_t) raw_args[0], raw_args[1],
                 raw_args[2], (dword_t) raw_args[3]); break; // vmsplice
    case 77: result = (dword_t) sys_tee_guest((fd_t) raw_args[0], (fd_t) raw_args[1],
                 raw_args[2], (dword_t) raw_args[3]); break; // tee
    // settimeofday is an argument-ignoring stub (EPERM); dispatch natively
    // with zeros so 64-bit pointers can't be rejected or truncated on the way
    // to code that never reads them.
    case 170: result = sys_settimeofday(0, 0); break; // settimeofday (stub)
    case 148: result = (dword_t) sys_getresuid_guest(raw_args[0], raw_args[1], raw_args[2]); break; // getresuid
    case 150: result = (dword_t) sys_getresgid_guest(raw_args[0], raw_args[1], raw_args[2]); break; // getresgid
    case 194: result = (dword_t) sys_shmget_guest((dword_t) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break; // shmget
    case 195: result = (dword_t) sys_shmctl_guest((int_t) raw_args[0], (int_t) raw_args[1], raw_args[2]); break; // shmctl (64-bit shmid_ds)
    case 197: result = (dword_t) sys_shmdt_guest(raw_args[0]); break; // shmdt
    // SysV message queues (fakeroot). msgrcv's msgtyp is a signed long in
    // its own register; full-width so 64-bit msgp/msgtyp survive.
    case 186: result = (dword_t) sys_msgget_guest((dword_t) raw_args[0], (int_t) raw_args[1]); break; // msgget
    case 187: result = (dword_t) sys_msgctl_guest((int_t) raw_args[0], (int_t) raw_args[1], raw_args[2]); break; // msgctl (64-bit msqid_ds)
    case 188: result = (dword_t) sys_msgrcv_guest((int_t) raw_args[0], raw_args[1], raw_args[2], (sqword_t) raw_args[3], (int_t) raw_args[4]); break; // msgrcv
    case 189: result = (dword_t) sys_msgsnd_guest((int_t) raw_args[0], raw_args[1], raw_args[2], (int_t) raw_args[3]); break; // msgsnd
    case 190: result = (dword_t) sys_semget_guest((dword_t) raw_args[0], (int_t) raw_args[1], (int_t) raw_args[2]); break; // semget
    case 191: result = (dword_t) sys_semctl_guest((int_t) raw_args[0], (int_t) raw_args[1], (int_t) raw_args[2], raw_args[3]); break; // semctl (union semun in register)
    case 192: result = (dword_t) sys_semtimedop_guest((int_t) raw_args[0], raw_args[1], (uint_t) raw_args[2], raw_args[3]); break; // semtimedop
    case 193: result = (dword_t) sys_semop_guest((int_t) raw_args[0], raw_args[1], (uint_t) raw_args[2]); break; // semop
    case 223: result = sys_fadvise((fd_t) raw_args[0], (sqword_t) raw_args[1], (sqword_t) raw_args[2], (dword_t) raw_args[3]); break; // fadvise64
    case 292: result = (dword_t) sys_io_pgetevents_guest(raw_args[0], (sqword_t) raw_args[1], (sqword_t) raw_args[2], raw_args[3], raw_args[4], raw_args[5]); break; // io_pgetevents
    // -- OpenMinis-parity sweep (see the table comment) --
    // real implementations
    case 69: result = (dword_t) sys_preadv_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (off_t_) raw_args[3]); break; // preadv (arm64: 64-bit offset in single register)
    case 70: result = (dword_t) sys_pwritev_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (off_t_) raw_args[3]); break; // pwritev (arm64: 64-bit offset in single register)
    case 74: result = (dword_t) sys_signalfd4_guest((int_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (int_t) raw_args[3]); break; // signalfd4
    case 236: result = (dword_t) sys_get_mempolicy_guest(raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4]); break; // get_mempolicy
    case 237: result = (dword_t) sys_set_mempolicy_guest((int) raw_args[0], raw_args[1], raw_args[2]); break; // set_mempolicy
    case 240: result = (dword_t) sys_rt_tgsigqueueinfo_guest((pid_t_) raw_args[0], (pid_t_) raw_args[1], (dword_t) raw_args[2], raw_args[3]); break; // rt_tgsigqueueinfo
    case 266: result = (dword_t) sys_clock_adjtime_amd64_guest((dword_t) raw_args[0], raw_args[1]); break; // clock_adjtime (EPERM inside)
    case 270: result = (dword_t) sys_process_vm_readv_guest((pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2], raw_args[3], (dword_t) raw_args[4], (dword_t) raw_args[5]); break; // process_vm_readv
    case 271: result = (dword_t) sys_process_vm_writev_guest((pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2], raw_args[3], (dword_t) raw_args[4], (dword_t) raw_args[5]); break; // process_vm_writev
    case 279: result = (dword_t) sys_memfd_create_guest(raw_args[0], (uint_t) raw_args[1]); break; // memfd_create (was a silent stub)
    case 283: result = (dword_t) sys_membarrier((dword_t) raw_args[0], (dword_t) raw_args[1], 0); break; // membarrier (2-arg base ABI; 3rd reg is caller garbage)
    case 293: result = (dword_t) sys_rseq_guest(raw_args[0], (dword_t) raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3]); break; // rseq
    case 452: result = (dword_t) sys_fchmodat2_guest((fd_t) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3]); break; // fchmodat2 (tar)
    case 118: result = (dword_t) sys_sched_setparam_guest((pid_t_) raw_args[0], raw_args[1]); break; // sched_setparam
    case 121: result = (dword_t) sys_sched_getparam_guest((pid_t_) raw_args[0], raw_args[1]); break; // sched_getparam
    case 274: result = (dword_t) sys_sched_setattr_guest((pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2]); break; // sched_setattr
    case 275: result = (dword_t) sys_sched_getattr_guest((pid_t_) raw_args[0], raw_args[1], (dword_t) raw_args[2], (dword_t) raw_args[3]); break; // sched_getattr
    case 127: result = (dword_t) sys_sched_rr_get_interval_guest((pid_t_) raw_args[0], raw_args[1]); break; // sched_rr_get_interval
    case 162: result = (dword_t) sys_setdomainname_guest(raw_args[0], (dword_t) raw_args[1]); break; // setdomainname
    case 171: result = (dword_t) sys_adjtimex_guest(raw_args[0]); break; // adjtimex
    // Here and not by the table, whose marshalling looks at the registers of
    // arguments these do not have.
    case 58: result = (dword_t) sys_vhangup(); break;
    case 81: result = 0; break; // sync
    case 84: result = (dword_t) sys_sync_file_range_guest((fd_t) raw_args[0], (sqword_t) raw_args[1],
                     (sqword_t) raw_args[2], (dword_t) raw_args[3]); break;
    case 213: result = (dword_t) sys_readahead_guest((fd_t) raw_args[0], raw_args[1], raw_args[2]); break;
    // Not in the no-op group above: it writes through its pointers, and the
    // group's calls, falling into it, would have had theirs taken for
    // pointers -- vhangup came back EFAULT on riscv64, and sync handed
    // getcpu whatever its argument registers held.
    case 168: result = sys_getcpu_guest(raw_args[0], raw_args[1], raw_args[2]); break; // getcpu
    case 262: // fanotify_init(flags, event_f_flags)
        result = (dword_t) sys_fanotify_init((dword_t) raw_args[0],
                current->abi == GUEST_ABI_ARM64 ? arm64_open_flags_to_internal(raw_args[1])
                                                : (dword_t) raw_args[1]); break;
    case 263: // fanotify_mark(fd, flags, mask, dfd, path)
        result = (dword_t) sys_fanotify_mark_guest((fd_t) raw_args[0], (dword_t) raw_args[1],
                raw_args[2], (fd_t) raw_args[3], raw_args[4]); break;
    case 264: // name_to_handle_at(dfd, path, handle, mnt_id, flags)
        result = sys_name_to_handle_at_guest((fd_t) raw_args[0], raw_args[1], raw_args[2],
                raw_args[3], (dword_t) raw_args[4]); break;
    case 265: // open_by_handle_at(mountfd, handle, flags)
        result = (dword_t) sys_open_by_handle_at_guest((fd_t) raw_args[0], raw_args[1],
                current->abi == GUEST_ABI_ARM64 ? arm64_open_flags_to_internal(raw_args[2])
                                                : (dword_t) raw_args[2]); break;
    case 277: // seccomp(op, flags, args): args is a full-width pointer
        result = (dword_t) sys_seccomp_guest((uint_t) raw_args[0], (uint_t) raw_args[1],
                raw_args[2]); break;
    // preadv2/pwritev2: iov pointer and offset are full 64-bit values that
    // trip the legacy marshal's dword-fit check (SIGSYS). Route natively,
    // same pattern as the amd64 intercept in handle_amd64_native_memory_syscall.
    // The raw call is (fd, iov, iovcnt, pos_l, pos_h, flags) on every ABI;
    // on a 64-bit one pos_l is the whole offset (Linux's pos_from_hilo shifts
    // pos_h out) and musl passes the offset's high half there. Reading the
    // flags from pos_h lost them: RWF_NOAPPEND and RWF_APPEND did nothing.
    case 286: // preadv2(fd, iov, iovcnt, pos_l, pos_h, flags)
        result = (dword_t) sys_preadv2_guest((fd_t) raw_args[0], raw_args[1],
                     (dword_t) raw_args[2], (off_t_) raw_args[3], (uint_t) raw_args[5]); break;
    case 287: // pwritev2(fd, iov, iovcnt, pos_l, pos_h, flags)
        result = (dword_t) sys_pwritev2_guest((fd_t) raw_args[0], raw_args[1],
                      (dword_t) raw_args[2], (off_t_) raw_args[3], (uint_t) raw_args[5]); break;
    case 272: // kcmp(pid1, pid2, type, idx1, idx2)
        result = (dword_t) sys_kcmp((pid_t_) raw_args[0], (pid_t_) raw_args[1],
                      (dword_t) raw_args[2], (dword_t) raw_args[3], (dword_t) raw_args[4]); break;
    // acct takes a PATH, so full-width here like swapon/swapoff -- and it has
    // to be here at ALL because 89 was on the clean-ENOSYS list below. Wiring
    // arm64_syscall_table alone changed nothing, exactly as that list's own
    // comment warns for the io_* family and swapon: this switch runs first and
    // answered ENOSYS, so a guest still saw "cannot switch on process
    // accounting: Function not implemented" with the implementation present.
    case 89:
        result = (dword_t) sys_acct_guest(raw_args[0]); break;
    // clean ENOSYS: known syscalls with no implementation; native so
    // 64-bit pointer args never trip the legacy-marshal validation
    // (0-4 are the io_* family, implemented above -- they were on this
    // ENOSYS list, which is why wiring arm64_syscall_table alone changed
    // nothing: this native list runs first and answered for them.)
    case 18: case 42: // (41, pivot_root, is implemented above)
    case 104: case 105: case 106: // (60, quotactl, is implemented above)
    case 128:
    // (186-193 are the real SysV msg/sem implementations above)
    // 224/225 (swapon/swapoff) are gone from this list and implemented in
    // arm64_syscall_table -- and the comment above is why that alone was not
    // enough: this native list runs first and answered for them, so the table
    // entry looked wired and did nothing.
    case 234: case 238: case 239: case 241:
    case 273:
    case 288: case 289: case 290: case 294:
    case 425: case 426: case 427:
        result = _ENOSYS; break;
    case 268: result = (dword_t) sys_setns((fd_t) raw_args[0], (dword_t) raw_args[1]); break; // setns
    case 438: result = (dword_t) sys_pidfd_getfd((fd_t) raw_args[0], (fd_t) raw_args[1], (dword_t) raw_args[2]); break; // pidfd_getfd
    // POSIX message queues (kernel/mqueue.c).
    case 180: result = (dword_t) sys_mq_open_guest(raw_args[0], (dword_t) raw_args[1], (mode_t_) raw_args[2], raw_args[3]); break;
    case 181: result = sys_mq_unlink_guest(raw_args[0]); break;
    case 182: result = sys_mq_timedsend_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3], raw_args[4]); break;
    case 183: result = sys_mq_timedreceive_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], raw_args[3], raw_args[4]); break;
    case 184: result = sys_mq_notify_guest((fd_t) raw_args[0], raw_args[1]); break;
    case 185: result = sys_mq_getsetattr_guest((fd_t) raw_args[0], raw_args[1], raw_args[2]); break;
    case 440: result = sys_process_madvise_guest((fd_t) raw_args[0], raw_args[1], raw_args[2], (dword_t) raw_args[3], (dword_t) raw_args[4]); break; // process_madvise
    case 0xacc0: // iSH crypto accelerator: AEAD seal/open (ISH_SYS_AEAD)
        result = sys_ish_aead_guest(raw_args[0]); break;
    case 0xacc1: // iSH pixman accelerator: FILL/COPY/OVER (ISH_SYS_PIXOP)
        result = sys_ish_pixop_guest(raw_args[0]); break;
    default:
        return false; // not handled here: fall through to the legacy-marshalled table
    }
    if (syscall_result_should_restart(&result)) {
        // A native caller has no PC to rewind: it gets the restart code back
        // and re-issues the call itself (kernel/native_syscall.c).
        if (native_syscall_active) {
            native_syscall_value = (qword_t) (sqword_t) (sdword_t) result;
            return true;
        }
        // handle_asm_generic_native_syscall is shared by both arm64 and
        // riscv64 guests; prepare_syscall_restart's PC-rewind and
        // syscall-number/first-arg restore are register-file-specific
        // (arm64_regs/arm64_pc vs riscv64_regs/riscv64_pc), so the dispatch
        // table passed here must match the actual guest ABI, not be
        // hardcoded to arm64 -- otherwise a riscv64 syscall interrupted by
        // an SA_RESTART signal never gets its real PC rewound over the
        // ecall (the write lands in the unused arm64 register shadow
        // instead), and resumes with garbage in a0 (signal_restart,
        // eventfd_interrupt, futex_core device failures).
        prepare_syscall_restart(cpu, current->abi == GUEST_ABI_RISCV64 ?
                &riscv64_syscall_dispatch : &arm64_syscall_dispatch, syscall_num, raw_args[0]);
        return true;
    }
    // Sign-extend: a dword -errno (or any negative 32-bit result, e.g.
    // wait4's -1... which IS an errno encoding here) widens to the 64-bit
    // negative X0 the guest's errno check expects.
    asm_generic_syscall_result_qword(cpu, (qword_t) (sqword_t) (sdword_t) result);
    return true;
}
