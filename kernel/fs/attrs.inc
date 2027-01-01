// Part of kernel/fs.c, which #includes it here: timestamps, modes, owners, truncate, fallocate.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

static bool utime_nsec_valid(struct timespec ts) {
    return ts.tv_nsec == UTIME_NOW_ || ts.tv_nsec == UTIME_OMIT_ ||
        (ts.tv_nsec >= 0 && ts.tv_nsec < 1000000000L);
}

static dword_t sys_utime_common(fd_t at_f, guest_addr_t path_addr, struct timespec atime, struct timespec mtime, dword_t flags) {
    // Linux's do_utimensat validates before touching anything: only
    // AT_SYMLINK_NOFOLLOW and AT_EMPTY_PATH are legal flags, and each tv_nsec must be in range
    // or one of the two sentinels. The older utime/utimes/futimesat entry
    // points all pass flags == 0 and microsecond-derived nanoseconds, so this
    // is a no-op for them.
    if (flags & ~(dword_t) (AT_SYMLINK_NOFOLLOW_ | AT_EMPTY_PATH_))
        return _EINVAL;
    if (!utime_nsec_valid(atime) || !utime_nsec_valid(mtime))
        return _EINVAL;
    bool omit_atime = atime.tv_nsec == UTIME_OMIT_;
    bool omit_mtime = mtime.tv_nsec == UTIME_OMIT_;
    // Which permission rule applies is decided by the caller's REQUEST, not by
    // the values, so it has to be recorded before the sentinels are resolved
    // to a concrete time just below.
    bool times_are_now = (atime.tv_nsec == UTIME_NOW_ || omit_atime) &&
                         (mtime.tv_nsec == UTIME_NOW_ || omit_mtime);
    if (atime.tv_nsec == UTIME_NOW_)
        atime = timespec_now(CLOCK_REALTIME);
    if (mtime.tv_nsec == UTIME_NOW_)
        mtime = timespec_now(CLOCK_REALTIME);
    char path[MAX_PATH];
    if (path_addr != 0) {
        int path_err = user_read_path(path_addr, path, sizeof(path));
        if (path_err)
            return path_err;
    } else {
        path[0] = '\0';
    }
    STRACE("utimensat(%d, %s, {{%d, %d}, {%d, %d}}, %d)", at_f, path,
            atime.tv_sec, atime.tv_nsec, mtime.tv_sec, mtime.tv_nsec, flags);
    struct fd *at = at_fd_for_path(at_f, path);
    if (at == NULL)
        return _EBADF;
    // No path at all is futimens: the descriptor is the file, and an O_PATH
    // one is not one (f_get_io). utimensat(fd, "", AT_EMPTY_PATH) is the
    // way to say it by handle.
    if (path_addr == 0 && at != AT_PWD && (at->flags & O_PATH_))
        return _EBADF;
    bool by_handle = path_addr != 0 && path[0] == '\0' && (flags & AT_EMPTY_PATH_);
    if (by_handle && at == AT_PWD) {
        strcpy(path, ".");
        by_handle = false;
    }
    if (by_handle)
        path_addr = flags = 0; // the descriptor's own file, below

    // Fill an omitted timestamp in from the file's current one. The mount ops
    // below take both values or neither, so "leave this one alone" has to be
    // expressed as "set it to what it already is". Not atomic the way Linux's
    // single setattr is -- a concurrent write between the stat and the set
    // would be overwritten -- but the alternative is threading an omit mask
    // through every filesystem's utime op.
    if (omit_atime || omit_mtime) {
        struct statbuf cur = {};
        int stat_err;
        if (path_addr == 0)
            stat_err = at == AT_PWD ? _EFAULT : generic_fstat(at, &cur);
        else
            stat_err = generic_statat(at, path, &cur,
                    (flags & AT_SYMLINK_NOFOLLOW_) ? AT_SYMLINK_NOFOLLOW_ : 0);
        if (stat_err < 0)
            return stat_err;
        if (omit_atime)
            atime = (struct timespec) { .tv_sec = cur.atime, .tv_nsec = cur.atime_nsec };
        if (omit_mtime)
            mtime = (struct timespec) { .tv_sec = cur.mtime, .tv_nsec = cur.mtime_nsec };
        // Both omitted is a legal call that changes nothing; Linux returns
        // after the same permission check the stat above already did.
        if (omit_atime && omit_mtime)
            return 0;
    }

    // Timestamps are file metadata and are protected like any other, and
    // nothing checked them at all -- generic_utime went straight to the
    // filesystem, unlike generic_setattrat beside it. Any user could restamp
    // any file on the system, including root-owned ones they could not write,
    // which is enough on its own to mislead make, rsync, tar and every backup
    // tool that trusts an mtime.
    //
    // Linux (setattr_prepare): setting EXPLICIT times requires ownership or
    // CAP_FOWNER, and is EPERM otherwise; setting them to "now" requires
    // ownership OR write permission, and is EACCES otherwise. Both measured.
    if (!current_capable(CAP_FOWNER_) || file_flags_in_use()) {
        struct statbuf owner = {};
        int owner_err;
        if (path_addr == 0)
            owner_err = at == AT_PWD ? _EFAULT : generic_fstat(at, &owner);
        else
            owner_err = generic_statat(at, path, &owner,
                    (flags & AT_SYMLINK_NOFOLLOW_) ? AT_SYMLINK_NOFOLLOW_ : 0);
        if (owner_err < 0)
            return owner_err;
        if (file_flags_in_use()) {
            int check = times_are_now ? AC_TIMES | AC_W : AC_TIMES;
            int flags_err = path_addr == 0 ? access_check_file(&owner, check, at->mount, NULL, at) :
                    access_check_at(&owner, check, at, path, !(flags & AT_SYMLINK_NOFOLLOW_));
            if (flags_err < 0)
                return flags_err;
        }
        if (current->fsuid != owner.uid && !capable_wrt_inode(&owner, CAP_FOWNER_)) {
            int check = times_are_now ? AC_W : AC_OWNER;
            int perm_err = path_addr == 0 ? access_check_file(&owner, check, at->mount, NULL, at) :
                    access_check_at(&owner, check, at, path, !(flags & AT_SYMLINK_NOFOLLOW_));
            if (perm_err < 0)
                return perm_err;
        }
    }

    // One time set alone passes for what would have set it.
    uint32_t told = omit_atime ? FAN_MODIFY_ : omit_mtime ? FAN_ACCESS_ : FAN_ATTRIB_;
    if (path_addr == 0) {
        // The futimens(fd) form: utimensat(fd, NULL, times, 0). Linux does no
        // path resolution here -- it operates on the open fd itself -- so it
        // works on unlinked-but-open files and on fds with no path at all
        // (sockets, pipes; stress-ng --sockabuse futimens()es a socket).
        // Linux's do_utimes() rejects any flags in this form, and a NULL path
        // with AT_FDCWD faults in getname().
        if (at == AT_PWD)
            return _EFAULT;
        if (flags != 0)
            return _EINVAL;
        int err;
        if (fd_is_opath_link(at))
            err = opath_link_utime(at, atime, mtime);
        else if (at->mount != NULL && at->mount->fs->futime != NULL)
            err = at->mount->fs->futime(at, atime, mtime);
        else
            err = 1;
        if (err <= 0) {
            if (err == 0)
                notify_fd_changed(at, told);
            return err;
        }
        // No fd-direct support on this fs: fall back to resolving the fd's
        // own path (the historical behavior).
        return generic_utime(at, ".", atime, mtime, true, told);
    }

    bool follow_links = flags & AT_SYMLINK_NOFOLLOW_ ? false : true;
    return generic_utime(at, path, atime, mtime, follow_links, told);
}

dword_t sys_utimensat64(fd_t at_f, addr_t path_addr, addr_t times_addr, dword_t flags) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        size_t stride = sizeof(struct timespec64_);
        if (read_guest_timespec_abi(GUEST_ABI_AMD64, times_addr, &atime) ||
                read_guest_timespec_abi(GUEST_ABI_AMD64, times_addr + stride, &mtime))
            return _EFAULT;
    }
    return sys_utime_common(at_f, path_addr, atime, mtime, flags);
}

dword_t sys_utimensat_amd64_guest(fd_t at_f, guest_addr_t path_addr, guest_addr_t times_addr, dword_t flags) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        size_t stride = guest_timespec_size(GUEST_ABI_AMD64);
        if (read_guest_timespec_abi(GUEST_ABI_AMD64, times_addr, &atime) ||
                read_guest_timespec_abi(GUEST_ABI_AMD64, times_addr + stride, &mtime))
            return _EFAULT;
    }
    return sys_utime_common(at_f, path_addr, atime, mtime, flags);
}

dword_t sys_utimensat_amd64(fd_t at_f, addr_t path_addr, addr_t times_addr, dword_t flags) {
    return sys_utimensat_amd64_guest(at_f, path_addr, times_addr, flags);
}

dword_t sys_utimensat_guest(fd_t at_f, guest_addr_t path_addr, guest_addr_t times_addr, dword_t flags) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        size_t stride = guest_timespec_size(GUEST_ABI_I386);
        if (read_guest_timespec_abi(GUEST_ABI_I386, times_addr, &atime) ||
                read_guest_timespec_abi(GUEST_ABI_I386, times_addr + stride, &mtime))
            return _EFAULT;
    }
    return sys_utime_common(at_f, path_addr, atime, mtime, flags);
}
dword_t sys_utimensat(fd_t at_f, addr_t path_addr, addr_t times_addr, dword_t flags) {
    return sys_utimensat_guest(at_f, path_addr, times_addr, flags);
}

dword_t sys_utimes_amd64_guest(guest_addr_t path_addr, guest_addr_t times_addr) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        size_t stride = guest_timeval_size(GUEST_ABI_AMD64);
        struct timeval time_a;
        struct timeval time_m;
        if (read_guest_timeval_abi(GUEST_ABI_AMD64, times_addr, &time_a) ||
                read_guest_timeval_abi(GUEST_ABI_AMD64, times_addr + stride, &time_m))
            return _EFAULT;
        atime.tv_sec = time_a.tv_sec;
        atime.tv_nsec = time_a.tv_usec * 1000;
        mtime.tv_sec = time_m.tv_sec;
        mtime.tv_nsec = time_m.tv_usec * 1000;
    }
    return sys_utime_common(AT_FDCWD_, path_addr, atime, mtime, 0);
}

dword_t sys_utimes_amd64(addr_t path_addr, addr_t times_addr) {
    return sys_utimes_amd64_guest(path_addr, times_addr);
}

dword_t sys_utimes_guest(guest_addr_t path_addr, guest_addr_t times_addr) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        size_t stride = guest_timeval_size(GUEST_ABI_I386);
        struct timeval time_a;
        struct timeval time_m;
        if (read_guest_timeval_abi(GUEST_ABI_I386, times_addr, &time_a) ||
                read_guest_timeval_abi(GUEST_ABI_I386, times_addr + stride, &time_m))
            return _EFAULT;
        atime.tv_sec = time_a.tv_sec;
        atime.tv_nsec = time_a.tv_usec * 1000;
        mtime.tv_sec = time_m.tv_sec;
        mtime.tv_nsec = time_m.tv_usec * 1000;
    }
    return sys_utime_common(AT_FDCWD_, path_addr, atime, mtime, 0);
}
dword_t sys_utimes(addr_t path_addr, addr_t times_addr) {
    return sys_utimes_guest(path_addr, times_addr);
}

dword_t sys_futimesat_amd64_guest(fd_t at_f, guest_addr_t path_addr, guest_addr_t times_addr) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        size_t stride = guest_timeval_size(GUEST_ABI_AMD64);
        struct timeval time_a;
        struct timeval time_m;
        if (read_guest_timeval_abi(GUEST_ABI_AMD64, times_addr, &time_a) ||
                read_guest_timeval_abi(GUEST_ABI_AMD64, times_addr + stride, &time_m))
            return _EFAULT;
        atime.tv_sec = time_a.tv_sec;
        atime.tv_nsec = time_a.tv_usec * 1000;
        mtime.tv_sec = time_m.tv_sec;
        mtime.tv_nsec = time_m.tv_usec * 1000;
    }
    return sys_utime_common(at_f, path_addr, atime, mtime, 0);
}

dword_t sys_futimesat_amd64(fd_t at_f, addr_t path_addr, addr_t times_addr) {
    return sys_futimesat_amd64_guest(at_f, path_addr, times_addr);
}

dword_t sys_futimesat_guest(fd_t at_f, guest_addr_t path_addr, guest_addr_t times_addr) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        size_t stride = guest_timeval_size(GUEST_ABI_I386);
        struct timeval time_a;
        struct timeval time_m;
        if (read_guest_timeval_abi(GUEST_ABI_I386, times_addr, &time_a) ||
                read_guest_timeval_abi(GUEST_ABI_I386, times_addr + stride, &time_m))
            return _EFAULT;
        atime.tv_sec = time_a.tv_sec;
        atime.tv_nsec = time_a.tv_usec * 1000;
        mtime.tv_sec = time_m.tv_sec;
        mtime.tv_nsec = time_m.tv_usec * 1000;
    }
    return sys_utime_common(at_f, path_addr, atime, mtime, 0);
}
dword_t sys_futimesat(fd_t at_f, addr_t path_addr, addr_t times_addr) {
    return sys_futimesat_guest(at_f, path_addr, times_addr);
}

dword_t sys_utime_amd64_guest(guest_addr_t path_addr, guest_addr_t times_addr) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        struct amd64_utimbuf_ {
            qword_t actime;
            qword_t modtime;
        } times;
        if (user_get(times_addr, times))
            return _EFAULT;
        atime.tv_sec = times.actime;
        atime.tv_nsec = 0;
        mtime.tv_sec = times.modtime;
        mtime.tv_nsec = 0;
    }
    return sys_utime_common(AT_FDCWD_, path_addr, atime, mtime, 0);
}

dword_t sys_utime_amd64(addr_t path_addr, addr_t times_addr) {
    return sys_utime_amd64_guest(path_addr, times_addr);
}

dword_t sys_utime_guest(guest_addr_t path_addr, guest_addr_t times_addr) {
    struct timespec atime;
    struct timespec mtime;
    if (times_addr == 0) {
        atime = mtime = (struct timespec) { .tv_nsec = UTIME_NOW_ };
    } else {
        struct utimbuf_ {
            time_t_ actime;
            time_t_ modtime;
        } times;
        if (user_get(times_addr, times))
            return _EFAULT;
        atime.tv_sec = (sdword_t) times.actime;    // a 32-bit time_t is signed
        atime.tv_nsec = 0;
        mtime.tv_sec = (sdword_t) times.modtime;
        mtime.tv_nsec = 0;
    }
    return sys_utime_common(AT_FDCWD_, path_addr, atime, mtime, 0);
}
dword_t sys_utime(addr_t path_addr, addr_t times_addr) {
    return sys_utime_guest(path_addr, times_addr);
}

// generic_fsetattr, but for telling whoever watches.
static int fsetattr_untold(struct fd *fd, struct attr attr) {
    if (fd_is_opath_link(fd))
        return opath_link_setattr(fd, attr);
    if (fd->mount->fs->fsetattr == NULL)
        return _EPERM;
    struct statbuf stat = {};
    int err = fd->mount->fs->fstat(fd, &stat);
    if (err < 0)
        return err;
    if (attr.type == attr_size) {
        // ftruncate(2) takes its permission from the DESCRIPTOR, not the
        // inode: Linux's do_sys_ftruncate checks only FMODE_WRITE, and returns
        // EINVAL (not EACCES) when the file was not opened for writing. The
        // inode check belongs to path-based truncate(2), which still gets it
        // via generic_setattrat.
        //
        // Running access_check(AC_W) here as well broke the legitimate pattern
        // of holding a writable fd to a file whose mode bits deny writing.
        // wlroots does exactly that for every keymap: it creates a /dev/shm
        // file 0600, reopens it read-only, fchmod()s it to 000 so nobody can
        // reopen it writable, then ftruncate()s through the descriptor it
        // still holds. That returned EACCES, so wlr_keyboard_set_keymap
        // failed, the keyboard kept a NULL keymap, and labwc later called
        // xkb_state_get_keymap(NULL) and died before it ever created its
        // Wayland socket -- i.e. the whole desktop failed to start.
        // Nor has anything but a regular file a length to set.
        int accmode = fd_getflags(fd) & O_ACCMODE_;
        if ((accmode != O_WRONLY_ && accmode != O_RDWR_) || !S_ISREG(stat.mode))
            return _EINVAL;
        if (fd->landlock_no_truncate)
            return _EACCES;
        err = fsize_limit_grow(&stat, attr.size);
        if (err < 0)
            return err;
    } else {
        err = setattr_check(&stat, &attr, fd->mount, NULL, fd);
        if (err < 0)
            return err;
    }
    err = fd->mount->fs->fsetattr(fd, attr);
    return err;
}

static int generic_fsetattr(struct fd *fd, struct attr attr) {
    int err = fsetattr_untold(fd, attr);
    if (err >= 0)
        notify_fd_changed(fd, attr.type == attr_size ? FAN_MODIFY_ : FAN_ATTRIB_);
    return err;
}

dword_t sys_fchmod(fd_t f, dword_t mode) {
    STRACE("fchmod(%d, %o)", f, mode);
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    mode &= ~S_IFMT;
    return generic_fsetattr(fd, make_attr(mode, mode));
}

static dword_t sys_fchmodat_common(fd_t at_f, guest_addr_t path_addr, dword_t mode, dword_t flags, bool is_fchmodat2) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    if (is_fchmodat2) {
        STRACE("fchmodat2(%d, \"%s\", %o, 0x%x)", at_f, path, mode, flags);
        if (flags & ~FCHMODAT2_ALLOWED_FLAGS_)
            return _EINVAL;
    } else {
        STRACE("fchmodat(%d, \"%s\", %o)", at_f, path, mode);
    }
    struct fd *at = at_fd_for_path(at_f, path);
    if (at == NULL)
        return _EBADF;
    mode &= ~S_IFMT;

    if (path[0] == '\0') {
        if (!(flags & AT_EMPTY_PATH_))
            return _ENOENT;
        if (at_f == AT_FDCWD_)
            return generic_setattrat(AT_PWD, ".", make_attr(mode, mode), true);
        return generic_fsetattr(at, make_attr(mode, mode));
    }

    bool follow_links = !(flags & AT_SYMLINK_NOFOLLOW_);
    if (!follow_links) {
        struct statbuf statbuf = {};
        int err = generic_statat(at, path, &statbuf, AT_SYMLINK_NOFOLLOW_);
        if (err < 0)
            return err;
        if (S_ISLNK(statbuf.mode))
            return _EOPNOTSUPP;
    }
    return generic_setattrat(at, path, make_attr(mode, mode), follow_links);
}

dword_t sys_fchmodat(fd_t at_f, addr_t path_addr, dword_t mode) {
    return sys_fchmodat_common(at_f, path_addr, mode, 0, false);
}

dword_t sys_fchmodat_guest(fd_t at_f, guest_addr_t path_addr, dword_t mode) {
    return sys_fchmodat_common(at_f, path_addr, mode, 0, false);
}
dword_t sys_fchmodat2(fd_t at_f, addr_t path_addr, dword_t mode, dword_t flags) {
    return sys_fchmodat_common(at_f, path_addr, mode, flags, true);
}
dword_t sys_fchmodat2_guest(fd_t at_f, guest_addr_t path_addr, dword_t mode, dword_t flags) {
    return sys_fchmodat_common(at_f, path_addr, mode, flags, true);
}

dword_t sys_chmod(addr_t path_addr, dword_t mode) {
    return sys_fchmodat(AT_FDCWD_, path_addr, mode);
}
dword_t sys_chmod_guest(guest_addr_t path_addr, dword_t mode) {
    return sys_fchmodat_guest(AT_FDCWD_, path_addr, mode);
}

// Linux's chown_common(): a successful chown drops the file's setuid bit, and
// usually its setgid bit with it. A chown is how a setuid binary changes hands,
// and the bits cannot survive the handover -- the program would go on running
// as whoever owns it now. Nothing did this, so a user could hand a setuid-root
// binary to themselves and keep the bit.
//
// Measured on Linux 6.12.101, ext4 and tmpfs, 64-bit and -m32, unprivileged and
// as root -- every leg identical. chown(f, -1, -1), which sets no id at all,
// strips exactly as much as a chown with real ids: chown_common() adds
// ATTR_KILL_SUID for any non-directory before it has looked at the ids.
//
//   4755 -> 0755   suid always goes...
//   4644 -> 0644   ...with no execute bit anywhere, too
//   2711 -> 0711   sgid goes when the group-execute bit is set
//   2644 -> 2644   ...but not without it: that combination is a mandatory
//                  locking marker rather than a privilege
//   6644 -> 2644   the two bits are decided separately
//   7755 -> 1755   the sticky bit is not a privilege and is never touched
//   DIR            exempt whatever it is set to, 4755/2755/6755 all survive
//   FIFO 4644 -> 0644   "not a directory" is the whole test, not "regular"
//
// Root is NOT exempt, and that is the trap here. The CAP_FSETID exemption
// everybody remembers is in the WRITE path -- file_remove_privs() above --
// not in this one: chown_common() sets the kill flags with no capability test,
// and a root chown of /usr/bin/passwd really does clear its setuid bit
// (measured, on the real file). Capability decides one narrow case only, the
// sgid-without-group-x below.
//
// That case is not simply "keep it". setattr_should_drop_sgid() keeps the
// marker only for a caller who is in the file's group or privileged; for
// anyone else it goes. Measured: a 2644 file owned by me in a group I am not
// in comes back 0644, where the same file in my own group stays 2644.
//
// The gid it asks about is the file's gid BEFORE the chown, which is the one
// thing here that cannot be reconstructed afterwards -- a chgrp is exactly
// what moves a file out of the group being asked about. Measured: a 2644 file
// owned by me with group daemon, which I am not in, comes back 0644 when I
// chgrp it to my own group; decided from the new gid it would have kept the
// bit. So every caller below takes this from a stat made before it sets
// anything.
//
// No permission check here: dropping the bits turns the call into a mode
// change, and the callers apply it through the ordinary setattr path, so
// setattr_check()'s chmod arm raises the EPERM at the right point and after
// the errors that outrank it. That EPERM is the whole reason an unprivileged
// chown(-1, -1) answers 0 on a plain root-owned file and EPERM on a setuid
// one -- with no id set there is nothing else left to check.
static mode_t_ chown_privs_to_drop(struct statbuf *stat) {
    if (S_ISDIR(stat->mode))
        return 0;
    mode_t_ drop = 0;
    if (stat->mode & S_ISUID)
        drop |= S_ISUID;
    if ((stat->mode & S_ISGID) &&
            ((stat->mode & S_IXGRP) ||
             (!current_in_group(stat->gid) && !current_capable(CAP_FSETID_))))
        drop |= S_ISGID;
    return drop;
}

// The ids a chown was given, as kernel ids. -1 is "leave it"; an id the
// caller's user namespace does not map is EINVAL (Linux's chown_common).
static bool chown_ids_to_kernel(uid_t_ *owner, uid_t_ *group) {
    if (*owner != (uid_t_) -1 && (*owner = current_make_kuid(*owner)) == USER_NS_INVALID_ID)
        return false;
    if (*group != (uid_t_) -1 && (*group = current_make_kgid(*group)) == USER_NS_INVALID_ID)
        return false;
    return true;
}

static dword_t sys_fchown_common(fd_t f, uid_t_ owner, uid_t_ group) {
    STRACE("fchown(%d, %d, %d)", f, owner, group);
    if (!chown_ids_to_kernel(&owner, &group))
        return _EINVAL;
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    // Before anything is set; see chown_privs_to_drop(). A file we cannot stat
    // has no mode for us to strip anything from, and leaving drop at 0 keeps
    // the call exactly as it behaved before rather than inventing an error.
    struct statbuf pre = {};
    mode_t_ drop = generic_fstat(fd, &pre) < 0 ? 0 : chown_privs_to_drop(&pre);
    int err;
    if (owner != (uid_t) -1) {
        err = generic_fsetattr(fd, make_attr(uid, owner));
        if (err < 0)
            return err;
    }
    if (group != (uid_t) -1) {
        err = generic_fsetattr(fd, make_attr(gid, group));
        if (err < 0)
            return err;
    }
    // chown_common's ATTR_KILL_PRIV: a non-directory loses its capabilities
    // on any chown that is allowed, even one to the owner it already has.
    if (!S_ISDIR(pre.mode))
        xattr_kill_caps_fd(fd);
    if (drop != 0)
        return generic_fsetattr(fd, make_attr(mode, pre.mode & ~drop & ~S_IFMT));
    return 0;
}

dword_t sys_fchown32(fd_t f, uid_t_ owner, uid_t_ group) {
    return sys_fchown_common(f, owner, group);
}

dword_t sys_fchown_amd64(fd_t f, uid_t_ owner, uid_t_ group) {
    return sys_fchown_common(f, owner, group);
}

static dword_t sys_fchownat_common(fd_t at_f, guest_addr_t path_addr, dword_t owner, dword_t group, int flags) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    STRACE("fchownat(%d, \"%s\", %d, %d, %d)", at_f, path, owner, group, flags);
    if (!chown_ids_to_kernel(&owner, &group))
        return _EINVAL;
    // Linux: only these two flags exist here, and anything else is EINVAL
    // before any lookup. Accepting an unknown bit and ignoring it tells a
    // caller its request was honoured when it was not.
    if (flags & ~(AT_SYMLINK_NOFOLLOW_ | AT_EMPTY_PATH_))
        return _EINVAL;
    struct fd *at = at_fd_for_path(at_f, path);
    if (at == NULL)
        return _EBADF;
    int err;
    bool follow_links = flags & AT_SYMLINK_NOFOLLOW_ ? false : true;

    // AT_EMPTY_PATH: an empty pathname operates on the at fd itself -- the
    // fchownat(fd, "", ..., AT_EMPTY_PATH) idiom glibc/systemd use as
    // fchown-by-fd (AT_FDCWD means the current directory). Without this the
    // empty path is resolved relative to `at` and returns ENOENT, which broke
    // systemd-sysusers copying /etc/gshadow's permissions onto its temp file
    // (openssh-server / polkitd user creation). Mirrors sys_fchmodat_common.
    if (path[0] == '\0') {
        if (!(flags & AT_EMPTY_PATH_))
            return _ENOENT;
        // Before anything is set; see chown_privs_to_drop(). AT_FDCWD_ here
        // names the current directory, which is exempt, but it costs nothing
        // to ask the same question about it as about any other target.
        struct statbuf pre = {};
        int pre_err = at_f == AT_FDCWD_ ? generic_statat(AT_PWD, ".", &pre, 0)
                                        : generic_fstat(at, &pre);
        mode_t_ drop = pre_err < 0 ? 0 : chown_privs_to_drop(&pre);
        if (owner != (uid_t) -1) {
            err = at_f == AT_FDCWD_ ? generic_setattrat(AT_PWD, ".", make_attr(uid, owner), true)
                                    : generic_fsetattr(at, make_attr(uid, owner));
            if (err < 0)
                return err;
        }
        if (group != (uid_t) -1) {
            err = at_f == AT_FDCWD_ ? generic_setattrat(AT_PWD, ".", make_attr(gid, group), true)
                                    : generic_fsetattr(at, make_attr(gid, group));
            if (err < 0)
                return err;
        }
        // See sys_fchown_common. AT_FDCWD names a directory, which keeps them.
        if (at_f != AT_FDCWD_ && pre_err >= 0 && !S_ISDIR(pre.mode))
            xattr_kill_caps_fd(at);
        if (drop != 0) {
            struct attr attr = make_attr(mode, pre.mode & ~drop & ~S_IFMT);
            return at_f == AT_FDCWD_ ? generic_setattrat(AT_PWD, ".", attr, true)
                                     : generic_fsetattr(at, attr);
        }
        return 0;
    }

    // Before anything is set; see chown_privs_to_drop(). When the stat fails
    // the calls below raise the real error, so the lookup's own errors keep
    // beating anything this could have decided.
    struct statbuf pre = {};
    int pre_err = generic_statat(at, path, &pre, follow_links ? 0 : AT_SYMLINK_NOFOLLOW_);
    mode_t_ drop = pre_err < 0 ? 0 : chown_privs_to_drop(&pre);
    struct attr strip = make_attr(mode, pre.mode & ~drop & ~S_IFMT);

    // Both ids -1 is "change nothing", and it used to fall straight out of
    // here with 0 -- the two blocks below are the only thing that ever
    // resolved the path, so chown("does-not-exist", -1, -1) succeeded and
    // lchown("file/", -1, -1) never spent its trailing slash. Linux runs the
    // whole lookup first and reports what it finds; it just has nothing to set
    // once it gets there. The shape falls out of any caller that decides the
    // two ids separately and passes -1 for "leave this one alone" -- when
    // neither turns out to need changing, the call is still made, and it was
    // answering 0 for a path that does not exist.
    //
    // It still strips, though: the kill flags do not depend on the ids. The
    // lookup goes first so a read-only mount answers EROFS rather than the
    // EPERM the strip would raise on the same file.
    if (owner == (uid_t) -1 && group == (uid_t) -1) {
        err = generic_setattrat_nochange(at, path, follow_links);
        if (err < 0)
            return err;
        // Even chown(f, -1, -1) takes the capabilities away (measured on
        // 6.12): the kill does not depend on the ids either.
        if (pre_err >= 0 && !S_ISDIR(pre.mode))
            xattr_kill_caps_at(at, path, follow_links);
        if (drop == 0)
            return err;
        return generic_setattrat(at, path, strip, follow_links);
    }

    if (owner != (uid_t) -1) {
        err = generic_setattrat(at, path, make_attr(uid, owner), follow_links);
        if (err < 0)
            return err;
    }
    if (group != (uid_t) -1) {
        err = generic_setattrat(at, path, make_attr(gid, group), follow_links);
        if (err < 0)
            return err;
    }
    if (pre_err >= 0 && !S_ISDIR(pre.mode))
        xattr_kill_caps_at(at, path, follow_links);
    if (drop != 0)
        return generic_setattrat(at, path, strip, follow_links);
    return 0;
}

dword_t sys_fchownat_guest(fd_t at_f, guest_addr_t path_addr, dword_t owner, dword_t group, int flags) {
    return sys_fchownat_common(at_f, path_addr, owner, group, flags);
}
dword_t sys_fchownat(fd_t at_f, addr_t path_addr, dword_t owner, dword_t group, int flags) {
    return sys_fchownat_common(at_f, path_addr, owner, group, flags);
}
dword_t sys_chown32(addr_t path_addr, uid_t_ owner, uid_t_ group) {
    return sys_fchownat_common(AT_FDCWD_, path_addr, owner, group, 0);
}

dword_t sys_chown_amd64(addr_t path_addr, uid_t_ owner, uid_t_ group) {
    return sys_fchownat_common(AT_FDCWD_, path_addr, owner, group, 0);
}
dword_t sys_chown_amd64_guest(guest_addr_t path_addr, uid_t_ owner, uid_t_ group) {
    return sys_fchownat_common(AT_FDCWD_, path_addr, owner, group, 0);
}

dword_t sys_lchown(addr_t path_addr, uid_t_ owner, uid_t_ group) {
    return sys_fchownat_common(AT_FDCWD_, path_addr, owner, group, AT_SYMLINK_NOFOLLOW_);
}

dword_t sys_lchown_amd64(addr_t path_addr, uid_t_ owner, uid_t_ group) {
    return sys_fchownat_common(AT_FDCWD_, path_addr, owner, group, AT_SYMLINK_NOFOLLOW_);
}
dword_t sys_lchown_amd64_guest(guest_addr_t path_addr, uid_t_ owner, uid_t_ group) {
    return sys_fchownat_common(AT_FDCWD_, path_addr, owner, group, AT_SYMLINK_NOFOLLOW_);
}

dword_t sys_truncate64_guest(guest_addr_t path_addr, dword_t size_low, dword_t size_high) {
    off_t_ size = ((qword_t) size_high << 32) | size_low;
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    // AT_PWD, not NULL: since path_normalize started treating a genuinely-NULL
    // dirfd as "bad/closed dirfd" and returning EBADF, passing NULL here made
    // every truncate(2) fail with EBADF on all ABIs. truncate takes no dirfd,
    // so a relative path resolves against the cwd.
    int err = generic_setattrat(AT_PWD, path, make_attr(size, size), true);
    // (Interrupted as it waited for a lease.)
    if (err < 0)
        return signal_restart_or_eintr(err);
    // Linux's do_truncate drops what a write drops: the capabilities always,
    // the set-id bits for a caller without CAP_FSETID. Measured on 6.12 as
    // uid 1000: truncate() of a 4755 file leaves it 0755. Only ftruncate did.
    path_remove_privs(AT_PWD, path);
    return 0;
}
dword_t sys_truncate64(addr_t path_addr, dword_t size_low, dword_t size_high) {
    return sys_truncate64_guest(path_addr, size_low, size_high);
}

// ftruncate(2) once its descriptor and length are read.
static int ftruncate_fd(struct fd *fd, off_t_ size) {
    int accmode = fd_getflags(fd) & O_ACCMODE_;
    if (accmode != O_RDONLY_ && (file_flags(fd->mount, NULL, fd) & FILE_APPEND_))
        return _EPERM;
    // Truncation changes the contents too, so it drops the privilege bits the
    // same way a write does.
    file_remove_privs(fd);
    return generic_fsetattr(fd, make_attr(size, size));
}

dword_t sys_ftruncate64(fd_t f, dword_t size_low, dword_t size_high) {
    off_t_ size = ((qword_t) size_high << 32) | size_low;
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    return ftruncate_fd(fd, size);
}

dword_t sys_truncate(addr_t path_addr, dword_t size) {
    // The 32-bit truncate(2) takes a signed long length. Linux rejects a
    // negative one with EINVAL rather than reading it as a huge unsigned size,
    // which is what widening it into the 64-bit path would do.
    if ((sdword_t) size < 0)
        return _EINVAL;
    return sys_truncate64(path_addr, size, 0);
}

dword_t sys_ftruncate(fd_t f, dword_t size) {
    // A signed long, as truncate's is, and a negative one is EINVAL before
    // the descriptor is looked at. Read as unsigned, ftruncate(fd, -1) made
    // the file four gigabytes long.
    if ((sdword_t) size < 0)
        return _EINVAL;
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    return ftruncate_fd(fd, size);
}

#define FALLOC_FL_KEEP_SIZE_      0x01
#define FALLOC_FL_PUNCH_HOLE_     0x02
#define FALLOC_FL_COLLAPSE_RANGE_ 0x08
#define FALLOC_FL_ZERO_RANGE_     0x10
#define FALLOC_FL_INSERT_RANGE_   0x20

// Overwrite [offset, offset+len) with zeros. The file already extends that
// far; this is the "make it read as a hole" half of PUNCH_HOLE and ZERO_RANGE.
// AOK stores every regular file densely, so a hole is written zeros rather
// than unallocated space -- indistinguishable through read(2), which is the
// only thing the caller can observe.
static int fallocate_zero_range(struct fd *fd, off_t_ offset, off_t_ len) {
    static const size_t CHUNK = 64 * 1024;
    char *zeros = calloc(1, CHUNK);
    if (zeros == NULL)
        return _ENOMEM;
    int err = 0;
    off_t_ pos = offset;
    off_t_ end = offset + len;
    while (pos < end) {
        size_t n = (size_t) (end - pos);
        if (n > CHUNK)
            n = CHUNK;
        ssize_t wrote;
        if (fd->ops->pwrite != NULL) {
            wrote = fd->ops->pwrite(fd, zeros, n, pos);
        } else {
            // No pwrite: seek and write, restoring the position afterwards so
            // fallocate stays the side-effect-free call it is documented to be.
            if (fd->ops->lseek == NULL) {
                err = _EOPNOTSUPP;
                break;
            }
            off_t_ saved = fd->ops->lseek(fd, 0, LSEEK_CUR);
            if (saved < 0) { err = (int) saved; break; }
            off_t_ sought = fd->ops->lseek(fd, pos, LSEEK_SET);
            if (sought < 0) { err = (int) sought; break; }
            wrote = fd->ops->write(fd, zeros, n);
            fd->ops->lseek(fd, saved, LSEEK_SET);
        }
        if (wrote < 0) { err = (int) wrote; break; }
        if (wrote == 0) { err = _EIO; break; }
        pos += wrote;
    }
    free(zeros);
    return err;
}

static int fallocate_do(struct fd *fd, dword_t mode, off_t_ offset, off_t_ len) {
    struct statbuf statbuf;
    int err = fd->mount->fs->fstat(fd, &statbuf);
    if (err < 0)
        return err;

    if (mode & FALLOC_FL_PUNCH_HOLE_) {
        // Entirely past the end: there is nothing to punch, and the size must
        // not move. Linux returns 0.
        if ((uint64_t) offset >= statbuf.size)
            return 0;
        uint64_t end = (uint64_t) offset + (uint64_t) len;
        if (end > statbuf.size)
            end = statbuf.size;
        return fallocate_zero_range(fd, offset, (off_t_) (end - (uint64_t) offset));
    }

    if (mode & FALLOC_FL_ZERO_RANGE_) {
        // Unlike a punch, this one may extend the file -- unless KEEP_SIZE.
        uint64_t end = (uint64_t) offset + (uint64_t) len;
        if (end > statbuf.size && !(mode & FALLOC_FL_KEEP_SIZE_)) {
            err = fsetattr_untold(fd, make_attr(size, (off_t_) end));
            if (err < 0)
                return err;
        }
        uint64_t zero_end = end;
        if (mode & FALLOC_FL_KEEP_SIZE_) {
            if ((uint64_t) offset >= statbuf.size)
                return 0;
            if (zero_end > statbuf.size)
                zero_end = statbuf.size;
        }
        return fallocate_zero_range(fd, offset, (off_t_) (zero_end - (uint64_t) offset));
    }

    // Plain allocation. AOK reserves nothing, so the only observable part is
    // the size -- which KEEP_SIZE says to leave alone.
    if (mode & FALLOC_FL_KEEP_SIZE_)
        return 0;
    if ((uint64_t) offset + (uint64_t) len > statbuf.size)
        return fsetattr_untold(fd, make_attr(size, offset + len));
    return 0;
}

// mode was UNUSED: every fallocate did the same thing, which is "extend the
// file if the range runs past the end". So FALLOC_FL_PUNCH_HOLE -- whose whole
// purpose is to zero a range -- left the old bytes in place and reported
// success, and FALLOC_FL_KEEP_SIZE, whose entire meaning is "do not change the
// size", grew the file. Both are silent data bugs: a caller punching a hole to
// erase something still had it, and a caller preallocating with KEEP_SIZE
// found its file the wrong length.
//
// Argument order follows Linux's vfs_fallocate: range first, then the mode
// combinations, then the fd's own capabilities.
dword_t sys_fallocate(fd_t f, dword_t mode, dword_t offset_low, dword_t offset_high, dword_t len_low, dword_t len_high) {
    off_t_ offset = (off_t_) (((qword_t) offset_high << 32) | offset_low);
    off_t_ len = (off_t_) (((qword_t) len_high << 32) | len_low);
    STRACE("fallocate(%d, %#x, %lld, %lld)", f, mode, (long long) offset, (long long) len);
    if (offset < 0 || len <= 0)
        return _EINVAL;

    // Linux 6.12's vfs_fallocate treats the mode bits as an enum with
    // KEEP_SIZE as the one modifier flag, and answers EOPNOTSUPP for every
    // combination outside that -- EINVAL is reserved for the range above.
    // (Measured, not assumed: older kernels used EINVAL for some of these and
    // 6.12 does not.)
    switch (mode & ~FALLOC_FL_KEEP_SIZE_) {
        case 0:                        // plain allocation
        case FALLOC_FL_ZERO_RANGE_:
            break;
        case FALLOC_FL_PUNCH_HOLE_:
            // A punch that does not keep the size is not a punch.
            if (!(mode & FALLOC_FL_KEEP_SIZE_))
                return _EOPNOTSUPP;
            break;
        case FALLOC_FL_COLLAPSE_RANGE_:
        case FALLOC_FL_INSERT_RANGE_:
            // These move the file's contents; keeping the size is meaningless.
            if (mode & FALLOC_FL_KEEP_SIZE_)
                return _EOPNOTSUPP;
            break;
        default:
            // Unknown bits, and any two modes at once.
            return _EOPNOTSUPP;
    }

    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    // An fd opened for reading cannot be fallocated however valid the range.
    if ((fd_getflags(fd) & O_ACCMODE_) == O_RDONLY_)
        return _EBADF;
    if (S_ISFIFO(fd->type))
        return _ESPIPE;
    if (S_ISDIR(fd->type))
        return _EISDIR;
    if (!S_ISREG(fd->type))
        return _ENODEV;
    if (memfd_secret_fd_is(fd))
        return _EOPNOTSUPP;
    // An end past the last offset there is.
    if ((uint64_t) offset + (uint64_t) len > INT64_MAX)
        return _EFBIG;

    // Shifting the file's contents around. Real filesystems disagree about
    // these -- ext4 and xfs implement them, most others answer EOPNOTSUPP --
    // so refusing is a state callers already handle, and far better than the
    // silent wrong answer of treating them as a plain allocation.
    if (mode & (FALLOC_FL_COLLAPSE_RANGE_ | FALLOC_FL_INSERT_RANGE_))
        return _EOPNOTSUPP;
    dword_t flags = file_flags(fd->mount, NULL, fd);
    if ((flags & FILE_IMMUTABLE_) || ((flags & FILE_APPEND_) && (mode & ~FALLOC_FL_KEEP_SIZE_)))
        return _EPERM;
    // An allocation is a modification (Linux's file_modified).
    file_remove_privs(fd);

    int err = fallocate_do(fd, mode, offset, len);
    if (err >= 0)
        notify_fd(fd, FAN_MODIFY_);
    return err;
}

// Advice about a file's pages, which the host reads ahead and writes back as it
// sees fit: only what is wrong with the call is said. Both were a bare success.
int_t sys_readahead_guest(fd_t f, qword_t UNUSED(offset), qword_t UNUSED(count)) {
    STRACE("readahead(%d)", f);
    struct fd *fd = f_get_io(f);
    if (fd == NULL || (fd_getflags(fd) & O_ACCMODE_) == O_WRONLY_)
        return _EBADF;
    return S_ISREG(fd->type) || S_ISBLK(fd->type) ? 0 : _EINVAL;
}

int_t sys_readahead(fd_t f, dword_t offset_low, dword_t offset_high, dword_t count) {
    return sys_readahead_guest(f, (qword_t) offset_high << 32 | offset_low, count);
}

int_t sys_sync_file_range_guest(fd_t f, sqword_t offset, sqword_t len, dword_t flags) {
    STRACE("sync_file_range(%d, %lld, %lld, %#x)", f, (long long) offset, (long long) len, flags);
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    // WAIT_BEFORE, WRITE and WAIT_AFTER.
    if ((flags & ~7u) || offset < 0 || len < 0 || (uint64_t) offset + (uint64_t) len > INT64_MAX)
        return _EINVAL;
    if (!S_ISREG(fd->type) && !S_ISBLK(fd->type) && !S_ISDIR(fd->type) && !S_ISLNK(fd->type))
        return _ESPIPE;
    return 0;
}

int_t sys_sync_file_range(fd_t f, dword_t offset_low, dword_t offset_high, dword_t len_low, dword_t len_high,
        dword_t flags) {
    return sys_sync_file_range_guest(f, (sqword_t) ((qword_t) offset_high << 32 | offset_low),
            (sqword_t) ((qword_t) len_high << 32 | len_low), flags);
}
