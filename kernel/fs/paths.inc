// Part of kernel/fs.c, which #includes it here: permission checks, and the calls that name a path -- access, open, readlink, link, unlink, rename, symlink, mknod.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// The umask comes off the mode here, and what it took is left for the
// filesystem, which creates with a directory's default ACL instead where there
// is one (kernel/posix_acl.h). The caller clears that once it has created.
static void apply_umask(mode_t_ *mode) {
    struct fs_info *fs = current->fs;
    lock(&fs->lock, 0);
    posix_acl_umasked = *mode & fs->umask;
    unlock(&fs->lock);
    *mode &= ~posix_acl_umasked;
}

// Linux's in_group_p(): the group class applies if the file's group is the
// caller's primary group OR any of its supplementary groups. We only compared
// the primary fsgid, so a user in a file's group via the supplementary set --
// which is how group membership normally works, `usermod -aG` and friends --
// fell through to the "other" bits and was denied. That breaks the ordinary
// shared-group setup for both file access and directory search.
bool current_in_group(uid_t_ gid) {
    if (current->fsgid == gid)
        return true;
    for (unsigned i = 0; current->groups != NULL && i < current->ngroups; i++)
        if (current->groups[i] == gid)
            return true;
    return false;
}

int access_check(struct statbuf *stat, int check) {
    return access_check_file(stat, check, NULL, NULL, NULL);
}

static int access_check_once(struct statbuf *stat, int check, struct mount *mount, const char *path, struct fd *fd) {
    // The override is a capability, never a uid: root has it until it drops
    // it. The filesystem uid moves it (setfsuid, and access(2), which asks as
    // the REAL uid so that a setuid-root program can find out "could the user
    // who ran me read this?": cred_override_real).
    //
    // In a user namespace it is held there, and reaches only files whose owner
    // and group that namespace maps (kernel/user_ns.h).
    if (capable_wrt_inode(stat, CAP_DAC_OVERRIDE_)) {
        // Linux's generic_permission(): CAP_DAC_OVERRIDE does not conjure
        // execute permission out of nothing. Root may read or write anything,
        // but X_OK on a regular file still needs at least one execute bit --
        // otherwise every file in the tree looks executable to root, and
        // `test -x`, configure scripts and PATH searches all believe it.
        // Directories are exempt: search permission is always root's.
        // exec() enforces the same rule separately (kernel/exec.c), which is
        // why this gap showed up in access(2) rather than as a way to run
        // non-executable files.
        if ((check & AC_X) && !S_ISDIR(stat->mode) && !(stat->mode & 0111))
            return _EACCES;
        return 0;
    }
    if (check == 0) return 0;
    // CAP_DAC_READ_SEARCH: read any file, and list or search any directory.
    if ((S_ISDIR(stat->mode) ? !(check & AC_W) : check == AC_R) &&
            capable_wrt_inode(stat, CAP_DAC_READ_SEARCH_))
        return 0;
    // Align check with the correct bits in mode
    if (current->fsuid == stat->uid) {
        check <<= 6;
    } else if ((stat->mode & 070) && mount != NULL) {
        // An ACL says it for everyone but the owner. With no group bits set it
        // is not asked, as on Linux: they are its mask, and grant nothing.
        int err = posix_acl_permission(mount, path, fd, stat, check);
        if (err != _EAGAIN)
            return err;
        if (current_in_group(stat->gid))
            check <<= 3;
    } else if (current_in_group(stat->gid)) {
        check <<= 3;
    }
    // All requested bits must be set, not merely overlap one of them: with a
    // combined check like AC_W|AC_X, "other" permission bits of e.g. 5 (r-x)
    // must be rejected for missing AC_W, but (mode & check) != 0 was true
    // because AC_X alone overlapped -- silently granting write access. This
    // was invisible for the common single-bit checks (AC_R or AC_W or AC_X
    // alone, where "any overlap" and "all bits present" coincide) but wrong
    // for any caller passing a combined mask, e.g. O_RDWR's AC_R|AC_W here
    // and the parent-directory AC_W|AC_X check in fs/generic.c / fs/path.c.
    if (((int) stat->mode & check) != check)
        return _EACCES;
    return 0;
}

static int access_check_modes(struct statbuf *stat, int check, struct mount *mount, const char *path, struct fd *fd);
int access_check_file(struct statbuf *stat, int check, struct mount *mount, const char *path, struct fd *fd) {
    int err = access_check_modes(stat, check, mount, path, fd);
    // The file's own say comes first, then the cgroup's of a device
    // (devcgroup_inode_permission), whatever is wanted of it, even nothing.
    if (err == 0 && (S_ISCHR(stat->mode) || S_ISBLK(stat->mode)) && !(check & (AC_OWNER | AC_TIMES)))
        err = cgroup_device_check(S_ISBLK(stat->mode), stat->rdev,
                (check & AC_R ? DEVICE_READ : 0) | (check & AC_W ? DEVICE_WRITE : 0));
    return err;
}

static int access_check_modes(struct statbuf *stat, int check, struct mount *mount, const char *path, struct fd *fd) {
    if (fusefs_decides(mount))
        return fusefs_permission(mount, path, fd, stat, check);
    if (check & (AC_W | AC_TIMES)) {
        dword_t flags = file_flags(mount, path, fd);
        if ((flags & FILE_IMMUTABLE_) || ((flags & FILE_APPEND_) && !(check & AC_W)))
            return _EPERM;
        if (check & AC_TIMES)
            return 0;
    }
    if (check & AC_OWNER)
        return current->fsuid == stat->uid || capable_wrt_inode(stat, CAP_FOWNER_) ? 0 : _EPERM;
    check &= ~AC_ASKED;
    int err = access_check_once(stat, check, mount, path, fd);
    // Nobody is refused by what a FUSE daemon said a while ago.
    if (err == _EACCES && fusefs_recheck(mount, path, fd, stat))
        err = access_check_once(stat, check, mount, path, fd);
    if (err == _EACCES && proc_permits_own(mount, path, fd))
        err = 0;
    return err;
}

// RLIMIT_FSIZE is for a file made longer without a write, too: truncate, ftruncate
// and fallocate.
static int fsize_limit_grow(const struct statbuf *stat, off_t_ size) {
    if (size < 0 || (uint64_t) size <= stat->size || (uint64_t) size <= rlimit(RLIMIT_FSIZE_))
        return 0;
    send_signal(current, SIGXFSZ_, SIGINFO_NIL);
    return _EFBIG;
}

// Linux's setattr_prepare(): chmod and chown are owner-or-privileged
// operations regardless of the file's mode bits, while a size change is an
// ordinary write. We used to apply no check at all here, so any process could
// chmod/chown/truncate a file it did not own.
//
// Takes the attr by pointer because a chmod can be ALLOWED and still changed:
// see the S_ISGID rule in the mode arm.
int setattr_check(struct statbuf *stat, struct attr *attr, struct mount *mount, const char *path, struct fd *fd) {
    if (fusefs_decides(mount))
        return fusefs_permission(mount, path, fd, stat, attr->type == attr_size ? AC_W : AC_OWNER);
    dword_t flags = file_flags(mount, path, fd);
    if (flags & (attr->type == attr_size ? FILE_APPEND_ : FILE_IMMUTABLE_ | FILE_APPEND_))
        return _EPERM;
    switch (attr->type) {
        case attr_mode:
            // Linux's inode_owner_or_capable(): the owner, or CAP_FOWNER.
            if (current->fsuid != stat->uid && !capable_wrt_inode(stat, CAP_FOWNER_))
                return _EPERM;
            // setattr_prepare()'s "Also check the setgid bit!": a caller
            // outside the file's group, without CAP_FSETID, cannot set
            // S_ISGID. The bit is dropped and the chmod still succeeds --
            // Linux does not fail it. Without this, the owner of a file that
            // belongs to a group it is not in (root chowned it over) could
            // make it a program that runs as that group.
            if ((attr->mode & S_ISGID) && !current_in_group(stat->gid) &&
                    !capable_wrt_inode(stat, CAP_FSETID_))
                attr->mode &= ~S_ISGID;
            return 0;
        case attr_uid:
            // -1 is "leave the owner alone", and Linux runs no ownership check
            // for it at all: an unprivileged chown(path, -1, -1) on a
            // root-owned file succeeds. sys_fchownat_common answers that
            // without a setattr (generic_setattrat_nochange), so nothing
            // should reach here with -1 -- but if it ever does, refusing it
            // would be the wrong answer, not a safe one.
            if (attr->uid == (uid_t_) -1)
                return 0;
            // Linux's chown_ok(): CAP_CHOWN may hand a file to anyone -- in a
            // user namespace, a file it maps to anyone it maps (the new id
            // arrived here through its map already).
            if (capable_wrt_inode(stat, CAP_CHOWN_))
                return 0;
            // Handing a file to another user needs privilege; "changing" it to
            // the current owner is a no-op Linux permits.
            if (attr->uid == stat->uid)
                return current->fsuid == stat->uid ? 0 : _EPERM;
            return _EPERM;
        case attr_gid:
            if (attr->gid == (uid_t_) -1)
                return 0;
            // Linux's chgrp_ok(): CAP_CHOWN may give a file any group. The
            // owner may give it only a group the owner is itself in -- its
            // fsgid or a supplementary group -- or leave it where it is.
            //
            // This allowed the owner ANY group, which is a privilege
            // escalation with one extra step: copy a program, chgrp it to
            // shadow, chmod g+s, and it runs with egid shadow and reads
            // /etc/shadow. Measured on Linux 6.12 as an unprivileged user:
            // chgrp to a group it is not in is EPERM, to its own is 0.
            if (capable_wrt_inode(stat, CAP_CHOWN_))
                return 0;
            if (current->fsuid != stat->uid)
                return _EPERM;
            if (attr->gid == stat->gid || current_in_group(attr->gid))
                return 0;
            return _EPERM;
        case attr_size:
        {
            int err = access_check_file(stat, AC_W, mount, path, fd);
            return err < 0 ? err : fsize_limit_grow(stat, attr->size);
        }
    }
    return 0;
}

#define AT_EACCESS_ 0x200
#define FACCESSAT_ALLOWED_FLAGS_ (AT_EACCESS_ | AT_SYMLINK_NOFOLLOW_ | AT_EMPTY_PATH_)
#define FCHMODAT2_ALLOWED_FLAGS_ (AT_SYMLINK_NOFOLLOW_ | AT_EMPTY_PATH_)

struct open_how_ {
    qword_t flags;
    qword_t mode;
    qword_t resolve;
};

static dword_t sys_faccessat_common(fd_t at_f, guest_addr_t path_addr, mode_t_ mode, dword_t flags) {
    char path[MAX_PATH];
    struct fd *at;
    // Before the path, as Linux has it.
    if ((mode & ~7u) || (flags & ~FACCESSAT_ALLOWED_FLAGS_))
        return _EINVAL;
    int path_err = at_path_read(at_f, path_addr, path, &at);
    if (path_err)
        return path_err;
    STRACE("faccessat(%d, \"%s\", 0x%x, %d)", at_f, path, mode, flags);

    static int trace_dpkg_enabled = -1;
    if (trace_dpkg_enabled < 0)
        trace_dpkg_enabled = getenv("ISH_TRACE_DPKG_STAT") != NULL ? 1 : 0;

    bool trace_dpkg = trace_dpkg_enabled &&
        current != NULL &&
        (strncmp(current->comm, "dpkg", 4) == 0 ||
         strcmp(current->comm, "apt") == 0 ||
         strcmp(current->comm, "apt-get") == 0) &&
        strncmp(path, "/var/lib/dpkg/", 14) == 0;

    int stat_flags = 0;
    if (flags & AT_SYMLINK_NOFOLLOW_)
        stat_flags |= AT_SYMLINK_NOFOLLOW_;
    if (flags & AT_EMPTY_PATH_)
        stat_flags |= AT_EMPTY_PATH_;

    if (flags & AT_EACCESS_) {
        if (stat_flags != 0) {
            struct statbuf stat = {};
            int err = generic_statat(at, path, &stat, stat_flags);
            if (trace_dpkg) {
                fprintf(stderr,
                        "ish-dpkgstat:faccessat pid=%d comm=%s abi=%d at=%d path=%s mode=%#x flags=%#x phase=stat result=%d\n",
                        current->pid, current->comm, current->abi, at_f, path, mode, flags, err);
            }
            if (err < 0)
                return err;
            err = access_check_at(&stat, mode | AC_ASKED, at, path, !(flags & AT_SYMLINK_NOFOLLOW_));
            if (trace_dpkg) {
                fprintf(stderr,
                        "ish-dpkgstat:faccessat pid=%d comm=%s abi=%d at=%d path=%s mode=%#x flags=%#x phase=check result=%d dev=%llu ino=%llu\n",
                        current->pid, current->comm, current->abi, at_f, path, mode, flags, err,
                        (unsigned long long) stat.dev, (unsigned long long) stat.inode);
            }
            return err;
        }
        int err = generic_accessat(at, path, mode | AC_ASKED);
        if (trace_dpkg) {
            fprintf(stderr,
                    "ish-dpkgstat:faccessat pid=%d comm=%s abi=%d at=%d path=%s mode=%#x flags=%#x phase=generic result=%d\n",
                    current->pid, current->comm, current->abi, at_f, path, mode, flags, err);
        }
        return err;
    }

    struct cred_override saved = cred_override_real();
    int err;
    if (stat_flags != 0) {
        struct statbuf stat = {};
        err = generic_statat(at, path, &stat, stat_flags);
        if (trace_dpkg) {
            fprintf(stderr,
                    "ish-dpkgstat:faccessat pid=%d comm=%s abi=%d at=%d path=%s mode=%#x flags=%#x phase=stat result=%d\n",
                    current->pid, current->comm, current->abi, at_f, path, mode, flags, err);
        }
        if (err >= 0)
            err = access_check_at(&stat, mode | AC_ASKED, at, path, !(flags & AT_SYMLINK_NOFOLLOW_));
        if (trace_dpkg) {
            fprintf(stderr,
                    "ish-dpkgstat:faccessat pid=%d comm=%s abi=%d at=%d path=%s mode=%#x flags=%#x phase=check result=%d dev=%llu ino=%llu\n",
                    current->pid, current->comm, current->abi, at_f, path, mode, flags, err,
                    (unsigned long long) stat.dev, (unsigned long long) stat.inode);
        }
    } else {
        err = generic_accessat(at, path, mode | AC_ASKED);
        if (trace_dpkg) {
            fprintf(stderr,
                    "ish-dpkgstat:faccessat pid=%d comm=%s abi=%d at=%d path=%s mode=%#x flags=%#x phase=generic result=%d\n",
                    current->pid, current->comm, current->abi, at_f, path, mode, flags, err);
        }
    }
    cred_override_end(&saved);
    return err;
}

dword_t sys_access_guest(guest_addr_t path_addr, dword_t mode) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    dword_t err = sys_faccessat_common(AT_FDCWD_, path_addr, mode, 0);
    http_resolver_trace_path_result("access", AT_FDCWD_, path, err, mode);
    return err;
}
dword_t sys_access(addr_t path_addr, dword_t mode) {
    return sys_access_guest(path_addr, mode);
}
dword_t sys_faccessat_guest(fd_t at_f, guest_addr_t path_addr, mode_t_ mode, dword_t flags) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    dword_t err = sys_faccessat_common(at_f, path_addr, mode, flags);
    http_resolver_trace_path_result("faccessat", at_f, path, err, ((unsigned long) flags << 16) | mode);
    return err;
}
dword_t sys_faccessat(fd_t at_f, addr_t path_addr, mode_t_ mode, dword_t flags) {
    return sys_faccessat_guest(at_f, path_addr, mode, flags);
}

static fd_t sys_openat_norm(fd_t at_f, guest_addr_t path_addr, dword_t flags, mode_t_ mode, int extra_norm);
static void file_remove_privs(struct fd *fd);
static void file_remove_privs_now(struct fd *fd);
static void path_remove_privs(struct fd *at, const char *path);

fd_t sys_openat_guest(fd_t at_f, guest_addr_t path_addr, dword_t flags, mode_t_ mode) {
    return sys_openat_norm(at_f, path_addr, flags, mode, 0);
}

static fd_t sys_openat_norm(fd_t at_f, guest_addr_t path_addr, dword_t flags, mode_t_ mode, int extra_norm) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    STRACE("openat(%d, \"%s\", 0x%x, 0x%x)", at_f, path, flags, mode);

    // First of all, what is no flag. Two of those bits are AOK's own, and the
    // open they ask for checks no permission: until December 2026 any program
    // could set 1 << 30 and read any file.
    flags &= O_VALID_FLAGS_;

    // O_PATH beats everything else (Linux's build_open_how). The open skips
    // the permission check, and kept the other flags: an unprivileged
    // open(f, O_PATH|O_WRONLY|O_TRUNC) emptied a root-owned 0644 file.
    if (flags & O_PATH_)
        flags &= O_PATH_FLAGS_;
    else if (task_is_64bit(current))
        flags |= O_LARGEFILE_; // force_o_largefile(); not on O_PATH, as on Linux

    // RESOLVE_IN_ROOT starts every path at the dirfd, absolute ones included.
    struct fd *at = (extra_norm & N_IN_ROOT) ? at_fd(at_f) : at_fd_for_path(at_f, path);
    if (at == NULL)
        return _EBADF;
    struct fd *fd;
    // Only permissions: the type bits went along until December 2026, and an
    // open with no mode argument, which passes whatever is in the register,
    // could make a symlink, a FIFO or a device.
    mode &= 07777;
    if (flags & (O_CREAT_ | O_TMPFILE_))
        apply_umask(&mode);
    TASK_MAY_BLOCK {
        fd = generic_openat_norm(at, path, flags, mode, extra_norm);
    }
    posix_acl_umasked = 0;
    // SA_RESTART: open() is restartable, which matters for the one open that
    // blocks -- a FIFO waiting to rendezvous with its opposite end.
    if (IS_ERR(fd) && PTR_ERR(fd) == _EINTR && signal_should_restart_syscall())
        fd = ERR_PTR(_ERESTART);
    if (IS_ERR(fd))
        goto out;
    // open(O_TRUNC) truncates, and so drops what a truncate drops -- measured
    // on 6.12, a 4755 file opened O_TRUNC by uid 1000 is 0755 before anything
    // is written. Not of a file this open made: creat(path, 02755) keeps the bit.
    if ((flags & O_TRUNC_) && !fd->created && S_ISREG(fd->type))
        file_remove_privs_now(fd);
    fd_t installed = f_install(fd, flags);
    amd64_as_source_trace_open(installed, path, flags);
    http_resolver_trace_path_result("openat", at_f, path, installed, flags);
    ldconfig_trace_path_result("openat", at_f, path, installed, flags, NULL);
    return installed;
out:
    http_resolver_trace_path_result("openat", at_f, path, PTR_ERR(fd), flags);
    ldconfig_trace_path_result("openat", at_f, path, PTR_ERR(fd), flags, NULL);
    return PTR_ERR(fd);
}

fd_t sys_openat(fd_t at_f, addr_t path_addr, dword_t flags, mode_t_ mode) {
    return sys_openat_guest(at_f, path_addr, flags, mode);
}

fd_t sys_open_guest(guest_addr_t path_addr, dword_t flags, mode_t_ mode) {
    return sys_openat_guest(AT_FDCWD_, path_addr, flags, mode);
}

fd_t sys_open(addr_t path_addr, dword_t flags, mode_t_ mode) {
    return sys_open_guest(path_addr, flags, mode);
}

fd_t sys_openat2_guest(fd_t at_f, guest_addr_t path_addr, guest_addr_t how_addr, dword_t size) {
    STRACE("openat2(%d, %#x, %#x, %u)", at_f, path_addr, how_addr, size);

    if (size < sizeof(struct open_how_))
        return _EINVAL;

    struct open_how_ how = {};
    if (user_read(how_addr, &how, sizeof(how)))
        return _EFAULT;

    if (size > sizeof(how)) {
        char extra[64];
        size_t offset = sizeof(how);
        while (offset < size) {
            size_t chunk = sizeof(extra);
            if (chunk > size - offset)
                chunk = size - offset;
            if (user_read(how_addr + offset, extra, chunk))
                return _EFAULT;
            for (size_t i = 0; i < chunk; i++) {
                if (extra[i] != 0)
                    return _E2BIG;
            }
            offset += chunk;
        }
    }

    if ((how.flags >> 32) != 0 || (how.mode >> 32) != 0)
        return _EINVAL;

    // How the path is allowed to resolve, which is openat2's whole reason for
    // existing over openat.
    //
    // NO_SYMLINKS, NO_MAGICLINKS and IN_ROOT are answered inside path
    // resolution itself (fs/path.c). IN_ROOT is Linux's "as if the caller had
    // chroot()ed to dirfd", and it is implemented as exactly that: the walk
    // that confines a chrooted task, with dirfd as its root. It therefore
    // holds as well as chroot does here and no better. The walk produces a
    // path with no symlink and no `..` left in it, and the open that follows
    // is of that path: on fakefs a guest symlink is a regular file to the
    // host, so a component swapped for a link between the two fails the open
    // rather than redirecting it.
    //
    // CACHED's "only if this is already cached, else EAGAIN" is a promise
    // about speed that is honest to decline: every caller of it has a slow
    // path, because on Linux the answer depends on what is in the dcache.
    //
    // BENEATH and NO_XDEV stay refused with EINVAL, which is what a kernel
    // without them says and what every caller handles -- openat2 is Linux
    // 5.6+, so nothing may assume it. A confinement reported and not held is
    // worse than one reported as unavailable.
#define RESOLVE_NO_XDEV_       0x01
#define RESOLVE_NO_MAGICLINKS_ 0x02
#define RESOLVE_NO_SYMLINKS_   0x04
#define RESOLVE_BENEATH_       0x08
#define RESOLVE_IN_ROOT_       0x10
#define RESOLVE_CACHED_        0x20
    static const qword_t resolve_implemented =
        RESOLVE_NO_SYMLINKS_ | RESOLVE_CACHED_ | RESOLVE_NO_MAGICLINKS_ | RESOLVE_IN_ROOT_ |
        RESOLVE_BENEATH_ | RESOLVE_NO_XDEV_;
    if (how.resolve & ~resolve_implemented)
        return _EINVAL;
    // One or the other: they are two answers to the same question.
    if ((how.resolve & RESOLVE_BENEATH_) && (how.resolve & RESOLVE_IN_ROOT_))
        return _EINVAL;
    if (how.resolve & RESOLVE_CACHED_)
        return _EAGAIN;
    int extra_norm = 0;
    if (how.resolve & RESOLVE_NO_SYMLINKS_)
        extra_norm |= N_NO_SYMLINKS;
    if (how.resolve & RESOLVE_NO_MAGICLINKS_)
        extra_norm |= N_NO_MAGICLINKS;
    if (how.resolve & RESOLVE_IN_ROOT_)
        extra_norm |= N_IN_ROOT;
    if (how.resolve & RESOLVE_BENEATH_)
        extra_norm |= N_BENEATH;
    if (how.resolve & RESOLVE_NO_XDEV_)
        extra_norm |= N_NO_XDEV;

    if (how.flags & ~(qword_t) O_VALID_FLAGS_)
        return _EINVAL;
    dword_t flags = (dword_t) how.flags;
    // The struct is read here rather than at the dispatch site, so plain
    // openat's arm64 flag translation (calls.c) can't cover openat2: an
    // aarch64 guest's open_how.flags arrive in the aarch64 encoding (e.g.
    // O_LARGEFILE 0x20000 reads as internal O_NOFOLLOW -> spurious ELOOP).
    // amd64 needs no translation: x86-64's O_ constants match the internal
    // (i386-derived) values.
    if (current->abi == GUEST_ABI_ARM64)
        flags = arm64_open_flags_to_internal(flags);
    else if (current->abi == GUEST_ABI_PPC64)
        flags = ppc64_open_flags_to_internal(flags);
    // openat2 is strict where openat drops: O_PATH with any flag it does not
    // keep is EINVAL.
    if ((flags & O_PATH_) && (flags & ~O_PATH_FLAGS_))
        return _EINVAL;
    // So with the mode: more than permissions, or any with nothing to create.
    if (how.mode & ~(qword_t) ((flags & (O_CREAT_ | (O_TMPFILE_ & ~O_DIRECTORY_))) ? 07777 : 0))
        return _EINVAL;

    return sys_openat_norm(at_f, path_addr, flags, (mode_t_) how.mode, extra_norm);
}

fd_t sys_openat2(fd_t at_f, addr_t path_addr, addr_t how_addr, dword_t size) {
    return sys_openat2_guest(at_f, path_addr, how_addr, size);
}

fd_t sys_creat_guest(guest_addr_t path_addr, mode_t_ mode) {
    isGlibC = true; // In theory, musl should never call creat  -mk
    dword_t flags = 0;
    flags |= O_CREAT_;
    flags |= O_WRONLY_;
    flags |= O_TRUNC_;
    return sys_openat_guest(AT_FDCWD_, path_addr, flags, mode);
}

fd_t sys_creat(addr_t path_addr, mode_t_ mode) {
    return sys_creat_guest(path_addr, mode);
}



static dword_t sys_readlinkat_common(fd_t at_f, guest_addr_t path_addr, guest_addr_t buf_addr, dword_t bufsize) {
    char path[MAX_PATH];
    struct fd *at;
    int path_err = at_path_read(at_f, path_addr, path, &at);
    if (path_err)
        return path_err;
    STRACE("readlinkat(%d, \"%s\", %#x, %#x)", at_f, path, buf_addr, bufsize);
    // Linux: bufsiz <= 0 is EINVAL, and nothing is written. The parameter
    // arrives unsigned, so a negative size read as an enormous one, got
    // clamped to MAX_PATH, and the whole target was written into a buffer the
    // caller had said was not there -- past the end of whatever it did have.
    if ((int) bufsize <= 0)
        return _EINVAL;
    if (bufsize > MAX_PATH)
        bufsize = MAX_PATH;
    char buf[bufsize];
    ssize_t size;
    // readlinkat(fd, "", ...) is valid on exactly one kind of fd: an
    // O_PATH|O_NOFOLLOW fd referring to a symlink (how systemd's chase()
    // reads each link it walks). Anything else keeps returning ENOENT.
    if (path[0] == '\0' && fd_is_opath_link(at))
        size = opath_link_readlink(at, buf, bufsize);
    else
        size = generic_readlinkat_shown(at, path, buf, bufsize);
    if (size >= 0) {
        STRACE(" \"%.*s\"", size, buf);
        if (user_write(buf_addr, buf, size))
            return _EFAULT;
    }
    http_resolver_trace_path_result("readlinkat", at_f, path, size, bufsize);
    if (size >= 0) {
        char target[MAX_PATH + 32];
        snprintf(target, sizeof(target), "target=\"%.*s\"", (int) size, buf);
        ldconfig_trace_path_result("readlinkat", at_f, path, size, bufsize, target);
    } else {
        ldconfig_trace_path_result("readlinkat", at_f, path, size, bufsize, NULL);
    }
    return (dword_t)size;
}

dword_t sys_readlinkat_guest(fd_t at_f, guest_addr_t path_addr, guest_addr_t buf_addr, dword_t bufsize) {
    return sys_readlinkat_common(at_f, path_addr, buf_addr, bufsize);
}
dword_t sys_readlink(addr_t path_addr, addr_t buf_addr, dword_t bufsize) {
    return sys_readlinkat_common(AT_FDCWD_, path_addr, buf_addr, bufsize);
}
dword_t sys_readlink_guest(guest_addr_t path_addr, guest_addr_t buf_addr, dword_t bufsize) {
    return sys_readlinkat_common(AT_FDCWD_, path_addr, buf_addr, bufsize);
}
dword_t sys_readlinkat(fd_t at_f, addr_t path_addr, addr_t buf_addr, dword_t bufsize) {
    return sys_readlinkat_common(at_f, path_addr, buf_addr, bufsize);
}

// Linux's do_linkat() takes these two and rejects every other bit.
#define LINKAT_ALLOWED_FLAGS_ (AT_SYMLINK_FOLLOW_ | AT_EMPTY_PATH_)

// linkat(fd, "", dst_at, dst, AT_EMPTY_PATH): give a second name to the object
// a descriptor already names, without a path for it. The canonical caller gives
// an O_TMPFILE file its name (tests/manual/open_tmpfile.c), but the idiom stands
// on its own -- it is how a caller links what it holds open without racing a
// rename of the path it came from.
static dword_t sys_linkat_empty_path(fd_t src_at_f, struct fd *src_at, struct fd *dst_at, const char *dst, int_t flags) {
    // getname_uflags(): the flag is what makes an empty name legal at all, and
    // without it the name is rejected before do_linkat sees it.
    if (!(flags & AT_EMPTY_PATH_))
        return _ENOENT;
    // AT_FDCWD is not a descriptor, so there are no open-time credentials to
    // compare and Linux applies no rule: the empty name is simply the current
    // directory, and a hard link to a directory is EPERM.
    if (src_at_f == AT_FDCWD_)
        return generic_linkat(AT_PWD, ".", dst_at, dst, N_SYMLINK_FOLLOW);
    // LOOKUP_LINKAT_EMPTY's gate. See struct fd's open_creds for what AOK can
    // and cannot see of Linux's cred-object comparison.
    if (!current_capable(CAP_DAC_READ_SEARCH_) && !fd_open_creds_match(src_at))
        return _ENOENT;
    char src[MAX_PATH];
    int err = generic_getpath(src_at, src);
    if (err < 0)
        return err;
    // A descriptor that names no filesystem object at all -- a pipe, a socket,
    // an eventfd, which adhoc_getpath renders as "pipe:[N]" and friends. Its
    // inode lives on pipefs/sockfs/anon_inodefs, never on the filesystem the
    // new name would go on, so Linux answers what it answers for any other
    // cross-filesystem link; measured EXDEV for all three on Linux 6.12.
    if (!path_is_normalized(src))
        return _EXDEV;
    // The path of an unlinked file is the name it had, so it may be another
    // file's now; linking by it linked that one. Linux will not name an inode
    // that has no links left at all (vfs_link), which is ENOENT, unless it was
    // made with none to be given one (O_TMPFILE).
    if (!generic_path_names_fd(src, src_at))
        return generic_link_pathless(src_at, dst_at, dst);
    // generic_getpath's answer already carries any chroot prefix, so it has to
    // be re-anchored at the REAL root -- see generic_open_realroot -- and for
    // a file in a mount `umount -l` detached it is a staging point, which the
    // walk may enter because it is this descriptor's own path
    // (N_DETACHED_OK). Without that it was ENOENT. NOFOLLOW because the
    // descriptor already IS the object it names: an O_PATH|O_NOFOLLOW
    // descriptor on a symlink links the symlink itself.
    return generic_linkat(AT_PWD, src, dst_at, dst,
            N_SYMLINK_NOFOLLOW | N_REALROOT | N_DETACHED_OK | N_IN_HAND);
}

static dword_t sys_linkat_common(fd_t src_at_f, guest_addr_t src_addr, fd_t dst_at_f, guest_addr_t dst_addr, int_t flags) {
    // do_linkat() decides the flags before it looks at either name it was
    // handed, so an unknown bit is EINVAL even when the source does not exist,
    // the destination already does, the dirfd is not a descriptor, a name is
    // empty, or a name's pointer is unreadable -- all six measured EINVAL on
    // Linux 6.12. AOK carried no flags parameter at all: AT_SYMLINK_FOLLOW was
    // dropped on the floor, and AT_SYMLINK_NOFOLLOW -- which linkat has never
    // had -- was accepted as though it meant something.
    if (flags & ~LINKAT_ALLOWED_FLAGS_)
        return _EINVAL;
    char src[MAX_PATH];
    int path_err = user_read_path(src_addr, src, sizeof(src));
    if (path_err)
        return path_err;
    char dst[MAX_PATH];
    path_err = user_read_path(dst_addr, dst, sizeof(dst));
    if (path_err)
        return path_err;
    STRACE("linkat(%d, \"%s\", %d, \"%s\", %#x)", src_at_f, src, dst_at_f, dst, flags);
    struct fd *src_at = at_fd_for_path(src_at_f, src);
    if (src_at == NULL)
        return _EBADF;
    struct fd *dst_at = at_fd_for_path(dst_at_f, dst);
    if (dst_at == NULL)
        return _EBADF;
    if (src[0] == '\0')
        return sys_linkat_empty_path(src_at_f, src_at, dst_at, dst, flags);
    // AT_SYMLINK_FOLLOW: link what the source POINTS AT rather than the link.
    // link() is the one member of the family that stops at a final symlink,
    // and that stays the default -- link("l2f", new) makes a second symlink --
    // but the flag is how a caller asks for the other thing, and dropping it
    // meant `linkat("/proc/self/fd/N", ..., AT_SYMLINK_FOLLOW)`, the way a
    // caller links an inode it holds open, linked the magic symlink instead.
    int src_norm = flags & AT_SYMLINK_FOLLOW_ ? N_SYMLINK_FOLLOW : N_SYMLINK_NOFOLLOW;
    return generic_linkat(src_at, src, dst_at, dst, src_norm);
}

dword_t sys_linkat_guest(fd_t src_at_f, guest_addr_t src_addr, fd_t dst_at_f, guest_addr_t dst_addr, int_t flags) {
    return sys_linkat_common(src_at_f, src_addr, dst_at_f, dst_addr, flags);
}
dword_t sys_link(addr_t src_addr, addr_t dst_addr) {
    return sys_linkat_common(AT_FDCWD_, src_addr, AT_FDCWD_, dst_addr, 0);
}
dword_t sys_link_guest(guest_addr_t src_addr, guest_addr_t dst_addr) {
    return sys_linkat_common(AT_FDCWD_, src_addr, AT_FDCWD_, dst_addr, 0);
}
dword_t sys_linkat(fd_t src_at_f, addr_t src_addr, fd_t dst_at_f, addr_t dst_addr, int_t flags) {
    return sys_linkat_common(src_at_f, src_addr, dst_at_f, dst_addr, flags);
}

#define AT_REMOVEDIR_ 0x200
static dword_t sys_unlinkat_common(fd_t at_f, guest_addr_t path_addr, int_t flags) {
    // A flag nobody knows removes nothing. (It was passed over, and the file
    // was gone.)
    if (flags & ~AT_REMOVEDIR_)
        return _EINVAL;
    char path[MAX_PATH];
    struct fd *at;
    int path_err = at_path_read(at_f, path_addr, path, &at);
    if (path_err)
        return path_err;
    STRACE("unlinkat(%d, \"%s\", %d)", at_f, path, flags);
    if (flags & AT_REMOVEDIR_)
        return generic_rmdirat(at, path);
    else
        return generic_unlinkat(at, path);
}

dword_t sys_unlinkat_guest(fd_t at_f, guest_addr_t path_addr, int_t flags) {
    return sys_unlinkat_common(at_f, path_addr, flags);
}
dword_t sys_unlink(addr_t path_addr) {
    return sys_unlinkat_common(AT_FDCWD_, path_addr, 0);
}
dword_t sys_unlink_guest(guest_addr_t path_addr) {
    return sys_unlinkat_common(AT_FDCWD_, path_addr, 0);
}
dword_t sys_unlinkat(fd_t at_f, addr_t path_addr, int_t flags) {
    return sys_unlinkat_common(at_f, path_addr, flags);
}

static dword_t sys_renameat2_common(fd_t src_at_f, guest_addr_t src_addr, fd_t dst_at_f, guest_addr_t dst_addr, int_t flags) {
    char src[MAX_PATH];
    int path_err = user_read_path(src_addr, src, sizeof(src));
    if (path_err)
        return path_err;
    char dst[MAX_PATH];
    path_err = user_read_path(dst_addr, dst, sizeof(dst));
    if (path_err)
        return path_err;
    STRACE("renameat2(%d, \"%s\", %d, \"%s\", %#x)", src_at_f, src, dst_at_f, dst, flags);
    struct fd *src_at = at_fd_for_path(src_at_f, src);
    if (src_at == NULL)
        return _EBADF;
    struct fd *dst_at = at_fd_for_path(dst_at_f, dst);
    if (dst_at == NULL)
        return _EBADF;
    return generic_renameat(src_at, src, dst_at, dst, flags);
}

dword_t sys_renameat2_guest(fd_t src_at_f, guest_addr_t src_addr, fd_t dst_at_f, guest_addr_t dst_addr, int_t flags) {
    return sys_renameat2_common(src_at_f, src_addr, dst_at_f, dst_addr, flags);
}
dword_t sys_renameat(fd_t src_at_f, addr_t src_addr, fd_t dst_at_f, addr_t dst_addr) {
    return sys_renameat2_common(src_at_f, src_addr, dst_at_f, dst_addr, 0);
}

dword_t sys_rename(addr_t src_addr, addr_t dst_addr) {
    return sys_renameat2_common(AT_FDCWD_, src_addr, AT_FDCWD_, dst_addr, 0);
}
dword_t sys_renameat_guest(fd_t src_at_f, guest_addr_t src_addr, fd_t dst_at_f, guest_addr_t dst_addr) {
    return sys_renameat2_common(src_at_f, src_addr, dst_at_f, dst_addr, 0);
}
dword_t sys_rename_guest(guest_addr_t src_addr, guest_addr_t dst_addr) {
    return sys_renameat2_common(AT_FDCWD_, src_addr, AT_FDCWD_, dst_addr, 0);
}
dword_t sys_renameat2(fd_t src_at_f, addr_t src_addr, fd_t dst_at_f, addr_t dst_addr, int_t flags) {
    return sys_renameat2_common(src_at_f, src_addr, dst_at_f, dst_addr, flags);
}

static dword_t sys_symlinkat_common(guest_addr_t target_addr, fd_t at_f, guest_addr_t link_addr) {
    char target[MAX_PATH];
    int path_err = user_read_path(target_addr, target, sizeof(target));
    if (path_err)
        return path_err;
    char link[MAX_PATH];
    path_err = user_read_path(link_addr, link, sizeof(link));
    if (path_err)
        return path_err;
    STRACE("symlinkat(\"%s\", %d, \"%s\")", target, at_f, link);
    struct fd *at = at_fd_for_path(at_f, link);
    if (at == NULL)
        return _EBADF;
    return generic_symlinkat(target, at, link);
}

dword_t sys_symlinkat_guest(guest_addr_t target_addr, fd_t at_f, guest_addr_t link_addr) {
    return sys_symlinkat_common(target_addr, at_f, link_addr);
}
dword_t sys_symlink(addr_t target_addr, addr_t link_addr) {
    return sys_symlinkat_common(target_addr, AT_FDCWD_, link_addr);
}
dword_t sys_symlink_guest(guest_addr_t target_addr, guest_addr_t link_addr) {
    return sys_symlinkat_common(target_addr, AT_FDCWD_, link_addr);
}
dword_t sys_symlinkat(addr_t target_addr, fd_t at_f, addr_t link_addr) {
    return sys_symlinkat_common(target_addr, at_f, link_addr);
}

static dword_t sys_mknodat_common(fd_t at_f, guest_addr_t path_addr, mode_t_ mode, dev_t_ dev) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    STRACE("mknodat(%d, \"%s\", %#x, %#x)", at_f, path, mode, dev);
    // A mode with NO type bits means a regular file. Linux says so explicitly
    // -- sys_mknod's switch runs `case 0:' into `case S_IFREG:' -- and it is a
    // normal way to create one. Passing the bare mode through instead built a
    // tmpfs inode that was of no type at all, and the first write() to it hit
    // an assert and took the whole app down with it. Five crash reports from
    // build 548, two device families, two iOS versions, all this one thing.
    if ((mode & S_IFMT) == 0)
        mode |= S_IFREG;
    // ...and a mode with a type that is not one of Linux's five is not a file
    // of any kind. Linux checks this at the syscall boundary (may_mknod, called
    // from do_mknodat) and returns EINVAL; without the same check a value like
    // 0x3000 walks straight through generic_mknodat, which only rejects DIR and
    // LNK, and builds a tmpfs inode whose type answers no S_IS*() question.
    // Every later operation on it then hits an assert -- read, pread, pwrite and
    // ftruncate each abort the WHOLE app, not just the caller, and mknod is not
    // privileged for these types, so any guest process could do it. Closing it
    // here means such an inode can no longer be created at all; the asserts
    // those paths still carry became errno returns as well, on the principle
    // that an assert reachable from a syscall argument is the wrong tool.
    switch (mode & S_IFMT) {
        case S_IFREG: case S_IFCHR: case S_IFBLK: case S_IFIFO: case S_IFSOCK:
            break;
        default:
            // S_IFDIR and S_IFLNK reach generic_mknodat, which has said EINVAL
            // to both since before this check existed; leaving them to it keeps
            // one answer per type in one place.
            if (!S_ISDIR(mode) && !S_ISLNK(mode))
                return _EINVAL;
    }
    struct fd *at = at_fd_for_path(at_f, path);
    if (at == NULL)
        return _EBADF;
    apply_umask(&mode);
    int err = generic_mknodat(at, path, mode, dev);
    posix_acl_umasked = 0;
    return err;
}

dword_t sys_mknodat_guest(fd_t at_f, guest_addr_t path_addr, mode_t_ mode, dev_t_ dev) {
    return sys_mknodat_common(at_f, path_addr, mode, dev);
}
dword_t sys_mknod(addr_t path_addr, mode_t_ mode, dev_t_ dev) {
    return sys_mknodat_common(AT_FDCWD_, path_addr, mode, dev);
}
dword_t sys_mknod_guest(guest_addr_t path_addr, mode_t_ mode, dev_t_ dev) {
    return sys_mknodat_common(AT_FDCWD_, path_addr, mode, dev);
}
dword_t sys_mknodat(fd_t at_f, addr_t path_addr, mode_t_ mode, dev_t_ dev) {
    return sys_mknodat_common(at_f, path_addr, mode, dev);
}
