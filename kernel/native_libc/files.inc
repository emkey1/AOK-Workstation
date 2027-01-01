// Part of kernel/native_libc.c, which #includes it here: files and directories: flag translation, descriptors, stat, directories, mutation, the *at family, cwd.
// Not compiled on its own: every family uses the file's static helpers, and
// nlibc_fail folds a constant errno only where it can see nlibc_host_errno.

// ------------------------------------------------------------ flag translation
//
// Host and guest constants are different numbers for the same ideas, so every
// flag word crossing the shim has to be mapped rather than passed through. An
// unmapped bit is DROPPED, which shows up as "that option did not take"
// instead of the guest acting on some unrelated flag.
struct nlibc_flagmap { unsigned long host; dword_t guest; };

#define NLIBC_MAP_COUNT(a) (sizeof(a) / sizeof((a)[0]))

static dword_t nlibc_flags_to_guest(unsigned long host, const struct nlibc_flagmap *map, size_t n) {
    dword_t out = 0;
    for (size_t i = 0; i < n; i++)
        if (host & map[i].host)
            out |= map[i].guest;
    return out;
}
static unsigned long nlibc_flags_to_host(dword_t guest, const struct nlibc_flagmap *map, size_t n) {
    unsigned long out = 0;
    for (size_t i = 0; i < n; i++)
        if (guest & map[i].guest)
            out |= map[i].host;
    return out;
}

// open(2) flags. Only the two access-mode bits agree; everything else moves.
// SmallCLUE's O_CREAT is Darwin's 0x0200, which in the guest's numbering is
// O_NOCTTY|O_NONBLOCK -- so a create quietly became an open-existing before
// this table, and every applet that writes a new file failed with ENOENT
// against a rootfs that did not already have the target.
//
// The guest column is the fs layer's own numbering. A call takes the numbers of the
// architecture the task is (kernel/calls/native_generic.inc maps an arm64 task's
// onward), so they are turned into arm64's for one of those and for no other. The
// column was arm64's for all until 2027-01-01: O_DIRECTORY read as O_DIRECT and
// O_NOFOLLOW as O_LARGEFILE in a native program that any other guest had started.
static const struct nlibc_flagmap nlibc_open_flags[] = {
    { O_CREAT,     0x40 },     { O_EXCL,      0x80 },
    { O_NOCTTY,    0x100 },    { O_TRUNC,     0x200 },
    { O_APPEND,    0x400 },    { O_NONBLOCK,  0x800 },
    { O_DIRECTORY, O_DIRECTORY_ }, { O_NOFOLLOW, O_NOFOLLOW_ },
    { O_CLOEXEC,   0x80000 },  { O_SYNC,      0x101000 },
    { O_ASYNC,     0x2000 },
};

// For what calls into the fs layer itself.
static dword_t nlibc_open_flags_internal(int flags) {
    // O_RDONLY/O_WRONLY/O_RDWR are 0/1/2 on both sides.
    return (dword_t) (flags & O_ACCMODE) | nlibc_flags_to_guest((unsigned long) flags,
            nlibc_open_flags, NLIBC_MAP_COUNT(nlibc_open_flags));
}

static dword_t nlibc_open_flags_to_guest(int flags) {
    dword_t internal = nlibc_open_flags_internal(flags);
    return current->abi == GUEST_ABI_ARM64 ? internal_to_arm64_open_flags(internal) : internal;
}

static int nlibc_open_flags_from_guest(dword_t flags) {
    if (current->abi == GUEST_ABI_ARM64)
        flags = arm64_open_flags_to_internal(flags);
    return (int) ((flags & 3) | (dword_t) nlibc_flags_to_host(flags,
            nlibc_open_flags, NLIBC_MAP_COUNT(nlibc_open_flags)));
}

// Darwin's AT_FDCWD is -2, the guest's is -100. Any other value is a real
// descriptor, and the shim's descriptors ARE the guest's, so it passes through.
static int nlibc_at_fd(int dirfd) {
    return dirfd == AT_FDCWD ? AT_FDCWD_ : dirfd;
}

// Marshals a path and reports the two ways it can fail apart: a NULL path is
// the caller's EFAULT, an empty scratch is ENOMEM.
#define NLIBC_PATH(name, path) \
    guest_addr_t name = native_scratch_str(path); \
    if (name == 0) \
        return nlibc_fail((path) == NULL ? _EFAULT : _ENOMEM)

// Signal numbers. The two agree through SIGABRT and then diverge completely:
// Linux's SIGUSR1 is 10, which on Darwin is SIGBUS; Linux's SIGCHLD is 17,
// which on Darwin is SIGSTOP. A raw number passed through would have `timeout`
// stopping its child where it meant to reap it, and `kill -USR1` hitting
// something else entirely.
struct nlibc_signalmap { int host; int guest; };
static const struct nlibc_signalmap nlibc_signals[] = {
    { SIGHUP, SIGHUP_ },   { SIGINT, SIGINT_ },     { SIGQUIT, SIGQUIT_ },
    { SIGILL, SIGILL_ },   { SIGTRAP, SIGTRAP_ },   { SIGABRT, SIGABRT_ },
    { SIGBUS, SIGBUS_ },   { SIGFPE, SIGFPE_ },     { SIGKILL, SIGKILL_ },
    { SIGUSR1, SIGUSR1_ }, { SIGSEGV, SIGSEGV_ },   { SIGUSR2, SIGUSR2_ },
    { SIGPIPE, SIGPIPE_ }, { SIGALRM, SIGALRM_ },   { SIGTERM, SIGTERM_ },
    { SIGCHLD, SIGCHLD_ }, { SIGCONT, SIGCONT_ },   { SIGSTOP, SIGSTOP_ },
    { SIGTSTP, SIGTSTP_ }, { SIGTTIN, SIGTTIN_ },   { SIGTTOU, SIGTTOU_ },
    { SIGURG, SIGURG_ },   { SIGXCPU, SIGXCPU_ },   { SIGXFSZ, SIGXFSZ_ },
    { SIGVTALRM, SIGVTALRM_ }, { SIGPROF, SIGPROF_ }, { SIGWINCH, SIGWINCH_ },
    { SIGIO, SIGIO_ },     { SIGSYS, SIGSYS_ },
    // The two of each side that the other has no name for, paired so that every
    // number from 1 to 31 has a partner. A child ended by SIGPWR was reported
    // under its Linux number, 30, which a native program reads as SIGUSR1.
#if defined(SIGEMT) && defined(SIGINFO)
    { SIGEMT, SIGSTKFLT_ }, { SIGINFO, SIGPWR_ },
#elif defined(SIGSTKFLT) && defined(SIGPWR)
    { SIGSTKFLT, SIGSTKFLT_ }, { SIGPWR, SIGPWR_ },
#endif
};

// 0 for a number that is no signal of the other side's: a real-time one, or
// nonsense. rt_sigaction rejects 0 with EINVAL, which is the honest answer; for
// kill(), where 0 means "send nothing", see nlibc_kill.
static int nlibc_signal_to_guest(int host_sig) {
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_signals); i++)
        if (nlibc_signals[i].host == host_sig)
            return nlibc_signals[i].guest;
    return 0;
}
static int nlibc_signal_to_host(int guest_sig) {
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_signals); i++)
        if (nlibc_signals[i].guest == guest_sig)
            return nlibc_signals[i].host;
    return 0;
}

// The numbers people see and type are Linux's: `$?` of a child that SIGUSR1
// ended is 138, `kill -19` stops, `trap ... 10` catches SIGUSR1. A native
// program is compiled with the host's constants, so it asks here wherever a
// number leaves it or comes in as text. A real-time signal has the same number
// on both sides, and 0 stays 0.
int nlibc_signal_number(int sig) {
    int guest = nlibc_signal_to_guest(sig);
    return guest != 0 ? guest : sig;
}
int nlibc_signal_from_number(int number) {
    int host = nlibc_signal_to_host(number);
    return host != 0 ? host : number;
}

// The host's own says "User defined signal 1: 30". These are glibc's words.
char *nlibc_strsignal(int sig) {
    static const char *const words[] = {
        NULL, "Hangup", "Interrupt", "Quit", "Illegal instruction",
        "Trace/breakpoint trap", "Aborted", "Bus error", "Floating point exception",
        "Killed", "User defined signal 1", "Segmentation fault", "User defined signal 2",
        "Broken pipe", "Alarm clock", "Terminated", "Stack fault", "Child exited",
        "Continued", "Stopped (signal)", "Stopped", "Stopped (tty input)",
        "Stopped (tty output)", "Urgent I/O condition", "CPU time limit exceeded",
        "File size limit exceeded", "Virtual timer expired", "Profiling timer expired",
        "Window changed", "I/O possible", "Power failure", "Bad system call",
    };
    static __thread char other[32];
    int number = nlibc_signal_number(sig);
    if (number > 0 && (size_t) number < NLIBC_MAP_COUNT(words))
        return (char *) words[number];
    if (number >= 34 && number <= 64)
        snprintf(other, sizeof(other), "Real-time signal %d", number - 34);
    else
        snprintf(other, sizeof(other), "Unknown signal %d", number);
    return other;
}

// ------------------------------------------------------------ descriptors

int nlibc_openat(int dirfd, const char *path, int flags, ...) {
    NATIVE_FRAME;
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t) va_arg(ap, int);
        va_end(ap);
    }
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_openat, nlibc_at_fd(dirfd),
            guest_path, nlibc_open_flags_to_guest(flags), mode));
}

int nlibc_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t) va_arg(ap, int);
        va_end(ap);
    }
    return nlibc_openat(AT_FDCWD, path, flags, mode);
}

// close() without the kqueue bookkeeping, for the bookkeeping itself.
int nlibc_close_raw(int fd_no) {
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_close, fd_no));
}

int nlibc_close(int fd_no) {
    // A kqueue descriptor is a pipe end with a table behind it, and the table
    // has to go first -- otherwise the number is recycled by the guest while
    // this side still believes it names a queue, and the next kqueue() to be
    // handed the same number inherits someone else's registrations. The hook
    // closes both pipe ends itself, so there is nothing left to do here.
    if (nlibc_kqueue_close_hook(fd_no))
        return 0;
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_close, fd_no));
}

// A read or write that came back with less than was asked, or with EAGAIN,
// has drained the descriptor (or filled it): the program will now wait for
// the next edge, and a kqueue registration held back as already reported has
// to be watched again -- kernel/native_kqueue.h's nlibc_kqueue_io_hook, which
// costs one load when the program has no queue. `res` is the syscall's own
// result, before translation.
static void nlibc_note_io(int fd_no, sqword_t res, size_t asked, bool write) {
    if (res == _EAGAIN || (res > 0 && (size_t) res < asked))
        nlibc_kqueue_io_hook(fd_no, write);
}

ssize_t nlibc_read(int fd_no, void *buf, size_t n) {
    NATIVE_FRAME;
    guest_addr_t guest_buf = native_scratch_alloc(n);
    if (guest_buf == 0 && n > 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_read, fd_no, guest_buf, n);
    nlibc_note_io(fd_no, res, n, false);
    if (res > 0 && native_scratch_get(buf, guest_buf, (size_t) res) < 0)
        return nlibc_fail(_EFAULT);
    return nlibc_ret(res);
}

ssize_t nlibc_write(int fd_no, const void *buf, size_t n) {
    NATIVE_FRAME;
    guest_addr_t guest_buf = native_scratch_put(buf, n);
    if (guest_buf == 0 && n > 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_write, fd_no, guest_buf, n);
    nlibc_note_io(fd_no, res, n, true);
    return nlibc_ret(res);
}

off_t nlibc_lseek(int fd_no, off_t off, int whence) {
    // SEEK_SET/SEEK_CUR/SEEK_END are 0/1/2 on both sides.
    return (off_t) nlibc_ret(native_syscall(NATIVE_SYS_lseek, fd_no, off, whence));
}

int nlibc_access(const char *path, int mode) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    // F_OK/R_OK/W_OK/X_OK are 0/4/2/1 on both sides.
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_faccessat, AT_FDCWD_,
            guest_path, mode, 0));
}

// ------------------------------------------------------------------- stat

// By statx(2), which alone says when a file was made (st_birthtime: `ls --time=birth`,
// `find -newerBt`, `stat`). fs/stat.h's own struct, rather than a second copy here that
// could drift from the one the kernel writes.
static int nlibc_statx(int dirfd, guest_addr_t guest_path, struct stat *out, dword_t at_flags) {
    guest_addr_t guest_st = native_scratch_alloc(sizeof(struct statx_));
    if (guest_path == 0 || guest_st == 0)
        return nlibc_fail(_ENOMEM);
    // STATX_BASIC_STATS | STATX_BTIME
    sqword_t res = native_syscall(NATIVE_SYS_statx, dirfd, guest_path, at_flags, 0xfff, guest_st);
    if (res < 0)
        return nlibc_fail((int) res);
    struct statx_ in;
    if (native_scratch_get(&in, guest_st, sizeof(in)) < 0)
        return nlibc_fail(_EFAULT);
    memset(out, 0, sizeof(*out));
    // As a guest's stat gives it, in one number.
    out->st_dev = (dev_t) dev_make((int) in.stx_dev_major, (int) in.stx_dev_minor);
    out->st_ino = (ino_t) in.stx_ino;
    out->st_mode = (mode_t) in.stx_mode;
    out->st_nlink = (nlink_t) in.stx_nlink;
    out->st_uid = (uid_t) in.stx_uid;
    out->st_gid = (gid_t) in.stx_gid;
    // Linux's packing, repacked for the host: native `ls -l /dev/null` read
    // the raw number with Darwin's major()/minor() and showed "0, 259".
    out->st_rdev = dev_real_from_fake(dev_make((int) in.stx_rdev_major, (int) in.stx_rdev_minor));
    out->st_size = (off_t) in.stx_size;
    out->st_blksize = (blksize_t) in.stx_blksize;
    out->st_blocks = (blkcnt_t) in.stx_blocks;
    // The nanoseconds too: without them every native program saw whole
    // seconds, so find -newer called a file made in the same second as its
    // reference "not newer", and -printf %T@ printed .0000000000.
#if defined(__APPLE__)
#define NLIBC_TIME(to, from) out->to##timespec = (struct timespec) \
        {.tv_sec = (time_t) in.from.tv_sec, .tv_nsec = (long) in.from.tv_nsec}
    // (0 where the filesystem does not know.)
    NLIBC_TIME(st_birth, stx_btime);
#else
#define NLIBC_TIME(to, from) out->to##tim = (struct timespec) \
        {.tv_sec = (time_t) in.from.tv_sec, .tv_nsec = (long) in.from.tv_nsec}
#endif
    NLIBC_TIME(st_a, stx_atime);
    NLIBC_TIME(st_m, stx_mtime);
    NLIBC_TIME(st_c, stx_ctime);
#undef NLIBC_TIME
    return 0;
}

static int nlibc_statat(int dirfd, const char *path, struct stat *st, dword_t at_flags) {
    NATIVE_FRAME;
    if (st == NULL)
        return nlibc_fail(_EFAULT);
    NLIBC_PATH(guest_path, path);
    return nlibc_statx(nlibc_at_fd(dirfd), guest_path, st, at_flags);
}

int nlibc_stat(const char *path, struct stat *st) { return nlibc_statat(AT_FDCWD, path, st, 0); }
int nlibc_lstat(const char *path, struct stat *st) {
    return nlibc_statat(AT_FDCWD, path, st, AT_SYMLINK_NOFOLLOW_);
}

// Darwin's AT_SYMLINK_NOFOLLOW is 0x0020 and the guest's is 0x100, so the flag
// cannot be passed through: the raw 0x20 is the guest's AT_EACCESS bit for a
// different call entirely. Nothing else in Darwin's AT_ set has a meaning here
// -- AT_SYMLINK_FOLLOW is the default, and there is no AT_EMPTY_PATH on Darwin
// for a caller to have passed.
int nlibc_fstatat(int dirfd, const char *path, struct stat *st, int flags) {
    dword_t guest_flags = (flags & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW_ : 0;
    return nlibc_statat(dirfd, path, st, guest_flags);
}

int nlibc_fstat(int fd_no, struct stat *st) {
    NATIVE_FRAME;
    if (st == NULL)
        return nlibc_fail(_EFAULT);
    // (To statx a negative number may be AT_FDCWD.)
    if (fd_no < 0)
        return nlibc_fail(_EBADF);
    NLIBC_PATH(itself, "");
    return nlibc_statx(fd_no, itself, st, AT_EMPTY_PATH_);
}

ssize_t nlibc_readlink(const char *path, char *buf, size_t bufsize) {
    NATIVE_FRAME;
    if (buf == NULL)
        return nlibc_fail(_EFAULT);
    NLIBC_PATH(guest_path, path);
    guest_addr_t guest_buf = native_scratch_alloc(bufsize);
    if (guest_buf == 0 && bufsize > 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_readlinkat, AT_FDCWD_, guest_path,
            guest_buf, bufsize);
    if (res > 0 && native_scratch_get(buf, guest_buf, (size_t) res) < 0)
        return nlibc_fail(_EFAULT);
    return nlibc_ret(res);
}

char *nlibc_realpath(const char *path, char *resolved) {
    // realpath(3)'s contract is that the caller's buffer holds PATH_MAX bytes
    // -- 1024 on Darwin. AOK's MAX_PATH is 4096, and writing that much into a
    // caller's PATH_MAX buffer smashed its stack on EVERY call: df's
    //     char resolved[PATH_MAX]; realpath(query_path, resolved)
    // aborted in __stack_chk_fail before printing a single row. The two
    // constants are not interchangeable and the caller's one governs.
    //
    // Canonicalisation goes through AOK rather than string-joining: opening
    // the path and asking for its path is the same resolution the guest gets,
    // symlinks and mounts included.
    struct fd *fd = NULL;
    int err = native_open(path, O_RDONLY_, &fd);
    if (err < 0) {
        nlibc_fail(err);
        return NULL;
    }
    char canonical[MAX_PATH];
    // The path a reader is shown. In a lazily unmounted mount no path names
    // the file -- the lookup path is a private staging point (kernel/fs.h) --
    // so this fails as getcwd there does, which is where a Linux realpath(3)
    // of a relative name fails too.
    bool unreachable = false;
    err = generic_getpath_shown(fd, canonical, &unreachable);
    native_close(fd);
    if (err >= 0 && unreachable)
        err = _ENOENT;
    if (err < 0) {
        nlibc_fail(err);
        return NULL;
    }
    if (canonical[0] == '\0')
        strcpy(canonical, "/");

    size_t need = strlen(canonical) + 1;
    if (resolved == NULL) {
        char *out = malloc(need);
        if (out == NULL) {
            errno = ENOMEM;
            return NULL;
        }
        memcpy(out, canonical, need);
        return out;
    }
    if (need > PATH_MAX) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    memcpy(resolved, canonical, need);
    return resolved;
}

// ------------------------------------------------------------- directories

// getdents64's record layout, which is syscall ABI rather than an internal
// detail -- fs/dir.c writes exactly this. Mirrored rather than shared because
// the definition there is private to that file; if the ABI ever moved, both
// would have to move together anyway.
struct nlibc_dirent64 {
    uint64_t inode;
    uint64_t offset;
    uint16_t reclen;
    uint8_t type;
    char name[];
} __attribute__((packed));

// DIR is opaque to callers -- they only ever hand it back to readdir/closedir
// -- so a private struct behind the same pointer is safe and avoids trying to
// synthesize a host DIR. The buffer is what makes this one syscall per batch
// of entries rather than one per entry.
struct nlibc_dir {
    int fd;
    size_t filled;
    size_t pos;
    struct dirent ent;
    char buf[8192];
};

DIR *nlibc_opendir(const char *path) {
    int fd = nlibc_open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return NULL;
    struct nlibc_dir *dir = calloc(1, sizeof(*dir));
    if (dir == NULL) {
        nlibc_close(fd);
        errno = ENOMEM;
        return NULL;
    }
    dir->fd = fd;
    return (DIR *) dir;
}

// fdopendir and readdir_r, the two of the directory family that were missing.
//
// They were not missed while the shim only served code AOK compiles, because
// nothing here calls them. They matter now that a foreign toolchain's objects
// are routed by symbol rewriting (tools/gen-nlibc-renames.py): Rust's
// std::fs::read_dir uses fdopendir and readdir_r, so on a build without these
// its directory listing went to the HOST -- against a guest fd, which is the
// exact silent-wrongness the shim exists to prevent. It showed up as an empty
// listing rather than an error, which is the worst way for it to show up.
DIR *nlibc_fdopendir(int fd) {
    // Takes ownership of fd, as the real fdopendir does: closedir closes it.
    if (fd < 0) {
        errno = EBADF;
        return NULL;
    }
    struct nlibc_dir *dir = calloc(1, sizeof(*dir));
    if (dir == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    dir->fd = fd;
    return (DIR *) dir;
}

// The reentrant readdir. POSIX deprecated it and Rust still uses it on Darwin,
// so it is here rather than argued with. Contract: *result is the entry on
// success and NULL at end of directory, and the return value is an errno (0 on
// success), NOT -1 -- getting that backwards makes every caller see an
// immediate end of directory.
int nlibc_readdir_r(DIR *handle, struct dirent *entry, struct dirent **result) {
    if (handle == NULL || entry == NULL || result == NULL)
        return EINVAL;
    errno = 0;
    struct dirent *found = nlibc_readdir(handle);
    if (found == NULL) {
        *result = NULL;
        return errno;   // 0 at end of directory, the error otherwise
    }
    memcpy(entry, found, sizeof(*entry));
    *result = entry;
    return 0;
}

struct dirent *nlibc_readdir(DIR *handle) {
    struct nlibc_dir *dir = (struct nlibc_dir *) handle;
    if (dir == NULL) {
        errno = EBADF;
        return NULL;
    }
    if (dir->pos >= dir->filled) {
        NATIVE_FRAME;
        guest_addr_t guest_buf = native_scratch_alloc(sizeof(dir->buf));
        if (guest_buf == 0) {
            errno = ENOMEM;
            return NULL;
        }
        sqword_t res = native_syscall(NATIVE_SYS_getdents64, dir->fd, guest_buf,
                sizeof(dir->buf));
        if (res <= 0) {
            if (res < 0)
                nlibc_fail((int) res);
            return NULL;   // end of directory, or error
        }
        if (native_scratch_get(dir->buf, guest_buf, (size_t) res) < 0) {
            nlibc_fail(_EFAULT);
            return NULL;
        }
        dir->filled = (size_t) res;
        dir->pos = 0;
    }

    const struct nlibc_dirent64 *entry = (const void *) (dir->buf + dir->pos);
    // A record short enough to overlap its own header, or one claiming to run
    // past what was read, would walk this loop off the buffer.
    if (entry->reclen < sizeof(*entry) + 1 ||
            dir->pos + entry->reclen > dir->filled) {
        nlibc_fail(_EIO);
        return NULL;
    }
    dir->pos += entry->reclen;

    memset(&dir->ent, 0, sizeof(dir->ent));
    dir->ent.d_ino = (ino_t) entry->inode;
    dir->ent.d_type = entry->type;
    size_t name_max = entry->reclen - sizeof(*entry);
    if (name_max > sizeof(dir->ent.d_name) - 1)
        name_max = sizeof(dir->ent.d_name) - 1;
    memcpy(dir->ent.d_name, entry->name, name_max);
    dir->ent.d_name[name_max] = '\0';
    dir->ent.d_reclen = sizeof(dir->ent);
    // d_namlen is a Darwin field with no Linux counterpart, so nothing in the
    // getdents64 record above supplies it and the memset left it zero. That is
    // not a cosmetic omission: it is a field the HOST's struct dirent declares,
    // so host code is entitled to trust it, and portable code reaches it
    // through configure. bash's glob does exactly that --
    // HAVE_STRUCT_DIRENT_D_NAMLEN, then `bcopy (dp->d_name, nextname,
    // D_NAMLEN (dp) + 1)` -- so every glob returned one character per file:
    // `echo *.txt` printed "f f" for f1.txt and f2.txt. Fill in every field of
    // the host's structure, not only the ones the guest's record names.
#if !defined(__linux__)
    // BSD/Darwin only: glibc's struct dirent has no d_namlen, and its D_NAMLEN
    // falls back to strlen(d_name), which is already correct.
    dir->ent.d_namlen = (__uint16_t) strlen(dir->ent.d_name);
#endif
    return &dir->ent;
}

int nlibc_closedir(DIR *handle) {
    struct nlibc_dir *dir = (struct nlibc_dir *) handle;
    if (dir == NULL)
        return nlibc_fail(_EBADF);
    int fd = dir->fd;
    free(dir);
    return nlibc_close(fd);
}

// The descriptor a DIR was opened over. This is the fileno() case again, and
// the reason it cannot be waved through as "pure": a native program's DIR is
// the struct above, not a host DIR, so the host's dirfd() would read whatever
// lies at its own layout's offset -- here, the fd field only by accident, and
// nothing at all if either struct ever changes.
int nlibc_dirfd(DIR *handle) {
    struct nlibc_dir *dir = (struct nlibc_dir *) handle;
    if (dir == NULL)
        return nlibc_fail(_EBADF);
    return dir->fd;
}

// ---------------------------------------------------------------- mutation

// AT_REMOVEDIR, which fs/dir.c's unlinkat reads. Named here because kernel/fs.c
// keeps its own private copy rather than exporting one.
#define NLIBC_AT_REMOVEDIR 0x200

int nlibc_unlink(const char *path) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_unlinkat, AT_FDCWD_, guest_path, 0));
}
// mount(2) and umount2(2) as Linux defines them -- arguments, flag values and
// all -- for SmallCLUE's mount and umount (SMALLCLUE_HOST_LINUX_MOUNT, meson).
// Darwin's mount() takes different arguments and its MNT_FORCE is another
// number, so these are not the host names redirected: SmallCLUE calls them
// through smallclueHostMount/smallclueHostUmount2 (kernel/smallclue_glue.c).
// The source, type and data of a mount may each be NULL, as on Linux.
int nlibc_linux_mount(const char *source, const char *target, const char *type,
                      unsigned long flags, const void *data) {
    NATIVE_FRAME;
    guest_addr_t guest_source = 0, guest_type = 0, guest_data = 0;
    if (source != NULL && (guest_source = native_scratch_str(source)) == 0)
        return nlibc_fail(_ENOMEM);
    NLIBC_PATH(guest_target, target);
    if (type != NULL && (guest_type = native_scratch_str(type)) == 0)
        return nlibc_fail(_ENOMEM);
    if (data != NULL && (guest_data = native_scratch_str((const char *) data)) == 0)
        return nlibc_fail(_ENOMEM);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_mount, guest_source, guest_target,
            guest_type, (dword_t) flags, guest_data));
}
int nlibc_linux_umount2(const char *target, int flags) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_target, target);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_umount2, guest_target, flags));
}

// remove(3): unlink, or rmdir for a directory -- on the GUEST. Unrouted it was
// the host's, and libgit2 calls it (repository.c) on a path inside the repo.
int nlibc_remove(const char *path) {
    int r = nlibc_unlink(path);
    if (r < 0 && (errno == EISDIR || errno == EPERM))
        r = nlibc_rmdir(path);
    return r;
}
int nlibc_rmdir(const char *path) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_unlinkat, AT_FDCWD_, guest_path,
            NLIBC_AT_REMOVEDIR));
}
// Darwin's AT_REMOVEDIR is 0x80 where the guest's is 0x200, so this is another
// flag that must be translated rather than forwarded.
int nlibc_unlinkat(int dirfd, const char *path, int flags) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    dword_t guest_flags = (flags & AT_REMOVEDIR) ? NLIBC_AT_REMOVEDIR : 0;
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_unlinkat, nlibc_at_fd(dirfd),
            guest_path, guest_flags));
}
int nlibc_mkdir(const char *path, mode_t mode) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_mkdirat, AT_FDCWD_, guest_path, mode));
}
int nlibc_rename(const char *from, const char *to) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_from, from);
    NLIBC_PATH(guest_to, to);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_renameat, AT_FDCWD_, guest_from,
            AT_FDCWD_, guest_to));
}
int nlibc_symlink(const char *target, const char *linkpath) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_target, target);
    NLIBC_PATH(guest_link, linkpath);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_symlinkat, guest_target,
            AT_FDCWD_, guest_link));
}
int nlibc_link(const char *from, const char *to) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_from, from);
    NLIBC_PATH(guest_to, to);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_linkat, AT_FDCWD_, guest_from,
            AT_FDCWD_, guest_to));
}

int nlibc_chmod(const char *path, mode_t mode) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fchmodat, AT_FDCWD_, guest_path, mode));
}
static int nlibc_chown_common(const char *path, uid_t uid, gid_t gid, dword_t at_flags) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fchownat, AT_FDCWD_, guest_path,
            uid, gid, at_flags));
}
int nlibc_chown(const char *path, uid_t uid, gid_t gid) {
    return nlibc_chown_common(path, uid, gid, 0);
}

// ------------------------------------------------------ the *at family
//
// The forms that take a directory descriptor, which the bare ones above are
// already implemented in terms of -- every one of these guest syscalls takes
// an at-fd, and AT_FDCWD_ was simply being passed for it. So these are the
// same calls with nlibc_at_fd(dirfd) where the constant was.
//
// Reached by Rust rather than by the shells: std and rustix prefer the *at
// forms because they are the ones without a race between resolving a path and
// acting on it. Unrouted they were resolving against the HOST's directories.

int nlibc_mkdirat(int dirfd, const char *path, mode_t mode) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_mkdirat, nlibc_at_fd(dirfd),
            guest_path, mode));
}

int nlibc_symlinkat(const char *target, int dirfd, const char *linkpath) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_target, target);
    NLIBC_PATH(guest_link, linkpath);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_symlinkat, guest_target,
            nlibc_at_fd(dirfd), guest_link));
}

ssize_t nlibc_readlinkat(int dirfd, const char *path, char *buf, size_t bufsize) {
    NATIVE_FRAME;
    if (buf == NULL)
        return nlibc_fail(_EFAULT);
    NLIBC_PATH(guest_path, path);
    guest_addr_t guest_buf = native_scratch_alloc(bufsize);
    if (guest_buf == 0 && bufsize > 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_readlinkat, nlibc_at_fd(dirfd),
            guest_path, guest_buf, bufsize);
    if (res > 0 && native_scratch_get(buf, guest_buf, (size_t) res) < 0)
        return nlibc_fail(_EFAULT);
    return nlibc_ret(res);
}

// AT_SYMLINK_NOFOLLOW is 0x0020 on Darwin and 0x100 on the guest, the same
// disagreement fstatat has to translate.
int nlibc_fchmodat(int dirfd, const char *path, mode_t mode, int flags) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    dword_t guest_flags = (flags & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW_ : 0;
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fchmodat, nlibc_at_fd(dirfd),
            guest_path, mode, guest_flags));
}

int nlibc_fchownat(int dirfd, const char *path, uid_t uid, gid_t gid, int flags) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    dword_t guest_flags = (flags & AT_SYMLINK_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW_ : 0;
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_fchownat, nlibc_at_fd(dirfd),
            guest_path, uid, gid, guest_flags));
}
int nlibc_lchown(const char *path, uid_t uid, gid_t gid) {
    return nlibc_chown_common(path, uid, gid, AT_SYMLINK_NOFOLLOW_);
}
int nlibc_truncate(const char *path, off_t len) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_truncate, guest_path, len));
}

// --------------------------------------------------------------------- cwd

char *nlibc_getcwd(char *buf, size_t size) {
    NATIVE_FRAME;
    char path[MAX_PATH];
    guest_addr_t guest_path = native_scratch_alloc(sizeof(path));
    if (guest_path == 0) {
        errno = ENOMEM;
        return NULL;
    }
    sqword_t res = native_syscall(NATIVE_SYS_getcwd, guest_path, sizeof(path));
    if (res < 0 || native_scratch_get(path, guest_path, sizeof(path)) < 0) {
        nlibc_fail(res < 0 ? (int) res : _EFAULT);
        return NULL;
    }
    path[sizeof(path) - 1] = '\0';
    if (path[0] == '\0')
        strcpy(path, "/");
    if (buf == NULL) {
        char *out = strdup(path);
        if (out == NULL)
            errno = ENOMEM;
        return out;
    }
    // The caller's buffer governs, and it is usually Darwin's PATH_MAX (1024)
    // against AOK's MAX_PATH (4096) -- see the note in nlibc_realpath, where
    // confusing the two smashed df's stack on every call.
    if (strlen(path) + 1 > size) {
        errno = ERANGE;
        return NULL;
    }
    strcpy(buf, path);
    return buf;
}

int nlibc_chdir(const char *path) {
    NATIVE_FRAME;
    NLIBC_PATH(guest_path, path);
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_chdir, guest_path));
}
