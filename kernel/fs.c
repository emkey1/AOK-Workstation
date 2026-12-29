#include "debug.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "kernel/user_ns.h"
#include "kernel/bpf.h"
#include "kernel/calls.h"
#include "kernel/checkpoint.h"
#include "kernel/errno.h"
#include "kernel/task.h"
#include "kernel/fs.h"
#include "kernel/ppc64_termios.h"
#include "kernel/notify.h"
#include "kernel/random.h"
#include "kernel/posix_acl.h"
#include "kernel/xattr.h"
#include "kernel/anonfd_ckpt.h"
#include "fs/mem.h"
#include "fs/fd.h"
#include "fs/fasync.h"
#include "fs/fifo.h"
#include "fs/fuse.h"
#include "fs/inode.h"
#include "fs/overlay.h"
#include "fs/real.h"
#include "fs/path.h"
#include "fs/poll.h"
#include "fs/dev.h"
#include "fs/devices.h"
#include "fs/tty.h"

#define MAX_RW_COUNT (16 * 1024 * 1024)
// sendfile, splice and copy_file_range hold no more than a buffer of it at a
// time, so they move what Linux's do in one call, its MAX_RW_COUNT.
#define MAX_COPY_COUNT 0x7ffff000

// Per-task I/O accounting (surfaced via /proc/<pid>/io). syscr/syscw count
// read/write-family syscalls that reached an fd; rchar/wchar count bytes
// actually returned. read_bytes/write_bytes only count bytes moved through
// file-backed fds (realfs/fakefs), approximating Linux's "hit the storage
// layer" semantics — tmpfs/pipes/sockets/ttys don't reach storage, same as
// Linux, where these two fields track block-layer I/O. The globals aggregate
// disk bytes system-wide for /proc/vmstat's pgpgin/pgpgout.
_Atomic qword_t io_disk_read_bytes;
_Atomic qword_t io_disk_write_bytes;

static bool fd_is_disk_backed(struct fd *fd) {
    // Regular files only: device nodes (/dev/zero etc.) live on the same
    // fakefs mount but their traffic never reaches storage.
    return S_ISREG(fd->type) && fd->mount != NULL &&
        (fd->mount->fs == &realfs || fd->mount->fs == &fakefs);
}

static void io_account_read(struct fd *fd, ssize_t res) {
    atomic_fetch_add_explicit(&current->io.syscr, 1, memory_order_relaxed);
    if (res <= 0)
        return;
    atomic_fetch_add_explicit(&current->io.rchar, (qword_t) res, memory_order_relaxed);
    if (fd_is_disk_backed(fd)) {
        atomic_fetch_add_explicit(&current->io.read_bytes, (qword_t) res, memory_order_relaxed);
        atomic_fetch_add_explicit(&io_disk_read_bytes, (qword_t) res, memory_order_relaxed);
    }
}

// Block-I/O delay accounting for taskstats (iotop's IO> percentage): wall
// time spent inside a file-backed read/write op. io_delay_start returns 0
// for fds that aren't disk-backed so pipes/ttys don't pay the clock reads.
static uint64_t io_delay_start(struct fd *fd) {
    if (fd == NULL || !fd_is_disk_backed(fd))
        return 0;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    uint64_t now = (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
    return now != 0 ? now : 1;
}

static void io_delay_end(uint64_t start) {
    if (start == 0)
        return;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return;
    uint64_t now = (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
    atomic_fetch_add_explicit(&current->io.blkio_count, 1, memory_order_relaxed);
    if (now > start)
        atomic_fetch_add_explicit(&current->io.blkio_delay_ns, now - start, memory_order_relaxed);
}

static void io_account_write(struct fd *fd, ssize_t res) {
    atomic_fetch_add_explicit(&current->io.syscw, 1, memory_order_relaxed);
    if (res <= 0)
        return;
    atomic_fetch_add_explicit(&current->io.wchar, (qword_t) res, memory_order_relaxed);
    if (fd_is_disk_backed(fd)) {
        atomic_fetch_add_explicit(&current->io.write_bytes, (qword_t) res, memory_order_relaxed);
        atomic_fetch_add_explicit(&io_disk_write_bytes, (qword_t) res, memory_order_relaxed);
    }
}

extern bool isGlibC;

static struct fd *at_fd(fd_t f) {
    if (f == AT_FDCWD_)
        return AT_PWD;
    return f_get(f);
}

// Linux answers EBADF for I/O on an O_PATH descriptor: it is a handle to a
// location, not to an open file. We were handing regular-file O_PATH opens a
// fully working fd, and since generic_openat deliberately skips the access
// check for O_PATH (correctly -- Linux skips it too), that made O_PATH the way
// to read and write a file whose permissions had just refused a normal open.
// Everything that uses the FILE resolves through this -- read, write, seek
// and getdents at first, and since 2026-12 the rest of what Linux refuses
// (its fdget, as against fdget_raw): mmap, sendfile, splice, tee,
// copy_file_range, ioctl, ftruncate, fallocate, fsync, syncfs, fchmod,
// fchown, flock, futimens, aio, epoll_ctl and poll. Until then those read,
// mapped, truncated and re-moded a file through a descriptor whose open had
// asked no permission. fstat, fstatfs, dup, fchdir and the *at() dirfd uses
// keep plain f_get, because Linux allows those. tests/manual/opath_fd_calls.c
// holds the list, measured on Linux 6.12.
struct fd *f_get_io(fd_t f) {
    struct fd *fd = f_get(f);
    if (fd != NULL && (fd->flags & O_PATH_))
        return NULL;
    return fd;
}

// The *at() rule everyone forgets: "If the pathname given in pathname is
// absolute, then dirfd is ignored" (openat(2), and POSIX says the same). So an
// absolute path must NOT make us validate dirfd at all -- it can be -1, or a
// descriptor closed long ago, and the call is still perfectly legal.
//
// Validating it anyway turned such calls into EBADF, and that is not a corner
// case: it is how mariadbd died. glibc canonicalising an Aria temp table did
// openat(-1, "/tmp", O_PATH|O_CLOEXEC|O_NOFOLLOW), got EBADF where Linux gives
// a descriptor, and Aria carried the failure as far as ha_maria::drop_table
// before dereferencing the NULL it had left behind -- a SIGSEGV three frames
// away from the actual mistake, which is why it read as a MariaDB bug. It also
// broke mysql_install_db, so no MariaDB install ever completed.
//
// AT_PWD is handed back for the absolute case because the resolver ignores the
// base for a leading '/' -- it only has to be a valid pointer.
struct fd *at_fd_for_path(fd_t f, const char *path) {
    if (path != NULL && path[0] == '/')
        return AT_PWD;
    return at_fd(f);
}

int at_path_read(fd_t at_f, guest_addr_t path_addr, char *path, struct fd **at) {
    int path_err = user_read_path(path_addr, path, MAX_PATH);
    if (path_err)
        return path_err;
    *at = at_fd_for_path(at_f, path);
    if (*at == NULL)
        return _EBADF;
    return 0;
}

static bool http_resolver_trace_enabled(void) {
    if (!ENV_SWITCH("ISH_TRACE_HTTPFS"))
        return false;
    return current != NULL && strncmp(current->comm, "http", 4) == 0;
}

static bool ldconfig_trace_enabled(void) {
    if (!ENV_SWITCH("ISH_TRACE_LDCONFIG_FS"))
        return false;
    return current != NULL && strcmp(current->comm, "ldconfig") == 0;
}

static bool ldconfig_trace_path(const char *path) {
    static const char *prefixes[] = {
        "/lib/i386-linux-gnu",
        "/usr/lib/i386-linux-gnu",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d/",
        "/usr/local/lib/i386-linux-gnu",
        "/usr/local/lib/i686-linux-gnu",
        "/lib/i686-linux-gnu",
        "/usr/lib/i686-linux-gnu",
    };
    if (path == NULL)
        return false;
    for (unsigned i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t len = strlen(prefixes[i]);
        if (strncmp(path, prefixes[i], len) == 0)
            return true;
    }
    return false;
}

static void http_resolver_trace_path_result(const char *op, fd_t at_f, const char *path, long result, unsigned long arg) {
    if (!http_resolver_trace_enabled() || path == NULL)
        return;
    fprintf(stderr, "ish-httpfs:%s pid=%d comm=%s at=%d path=%s arg=%#lx result=%ld\n",
            op, current->pid, current->comm, at_f, path, arg, result);
}

static void ldconfig_trace_path_result(const char *op, fd_t at_f, const char *path, long result,
        unsigned long arg, const char *extra) {
    if (!ldconfig_trace_enabled() || !ldconfig_trace_path(path))
        return;
    fprintf(stderr,
            "ish-ldconfig-fs:%s pid=%d at=%d path=%s arg=%#lx result=%ld%s%s\n",
            op, current->pid, at_f, path, arg, result,
            extra != NULL ? " " : "",
            extra != NULL ? extra : "");
}

static struct tty *amd64_tty_stdio_trace_tty(fd_t fd_no) {
    if (!ENV_SWITCH("ISH_TRACE_AMD64_TTY_STDIO"))
        return NULL;
    if (current == NULL || current->abi != GUEST_ABI_AMD64 || fd_no > 2)
        return NULL;
    if (strcmp(current->comm, "sh") != 0)
        return NULL;
    struct fd *fd = f_get(fd_no);
    // Same union hazard as the checkpoint had: ->tty is only a tty on a
    // descriptor that is one (fs/tty.h).
    struct tty *tty = fd_tty(fd);
    if (tty == NULL)
        return NULL;
    if (tty->type != TTY_CONSOLE_MAJOR || tty->num != 2)
        return NULL;
    return tty;
}

static void amd64_tty_stdio_trace(const char *op, fd_t fd_no, guest_addr_t addr,
        dword_t size, ssize_t res, const void *buf, size_t buf_len) {
    enum { AMD64_TTY_STDIO_LOG_BUDGET = 128, AMD64_TTY_STDIO_PREVIEW = 48 };
    static unsigned amd64_tty_stdio_log_count;
    struct tty *tty = amd64_tty_stdio_trace_tty(fd_no);
    if (tty == NULL)
        return;
    if (amd64_tty_stdio_log_count >= AMD64_TTY_STDIO_LOG_BUDGET)
        return;
    amd64_tty_stdio_log_count++;

    char preview[AMD64_TTY_STDIO_PREVIEW + 1];
    size_t preview_len = buf_len > AMD64_TTY_STDIO_PREVIEW ? AMD64_TTY_STDIO_PREVIEW : buf_len;
    for (size_t i = 0; i < preview_len; i++) {
        unsigned char ch = ((const unsigned char *) buf)[i];
        preview[i] = (ch >= 0x20 && ch <= 0x7e) ? (char) ch : '.';
    }
    preview[preview_len] = '\0';

    printk("amd64 tty io: tty=%d pid=%d comm=%s %s fd=%d addr=%#llx size=%u res=%zd data=\"%s\"\n",
           tty->num, current->pid, current->comm, op, fd_no,
           (unsigned long long) addr, size, res, preview);
}

static bool amd64_as_source_trace_enabled(void) {
    if (!ENV_SWITCH("ISH_TRACE_AMD64_AS_SOURCE"))
        return false;
    return current != NULL &&
        current->abi == GUEST_ABI_AMD64 &&
        strcmp(current->comm, "as") == 0;
}

static bool amd64_as_source_trace_path(const char *path) {
    size_t len;
    if (path == NULL)
        return false;
    if (strncmp(path, "/tmp/", 5) != 0)
        return false;
    len = strlen(path);
    return len >= 3 && strcmp(path + len - 2, ".s") == 0;
}

static void amd64_as_source_trace_open(fd_t fd_no, const char *path, dword_t flags) {
    enum { AMD64_AS_SOURCE_OPEN_BUDGET = 16 };
    static unsigned amd64_as_source_open_count;

    if (!amd64_as_source_trace_enabled() || !amd64_as_source_trace_path(path))
        return;
    if (amd64_as_source_open_count >= AMD64_AS_SOURCE_OPEN_BUDGET)
        return;
    amd64_as_source_open_count++;
    printk("amd64 as source open: pid=%d tgid=%d fd=%d flags=%#x path=%s\n",
           current->pid, current->tgid, fd_no, flags, path);
}

static void amd64_as_source_trace_read(fd_t fd_no, const char *path, const void *buf, size_t buf_len) {
    enum {
        AMD64_AS_SOURCE_READ_BUDGET = 8,
        AMD64_AS_SOURCE_MAX_BYTES = 4096,
        AMD64_AS_SOURCE_MAX_LINES = 80,
        AMD64_AS_SOURCE_LINE_MAX = 192
    };
    static unsigned amd64_as_source_read_count;
    static pid_t_ amd64_as_source_last_pid;
    static fd_t amd64_as_source_last_fd;
    const unsigned char *src = buf;
    size_t limit, i = 0;
    unsigned line_no = 1;

    if (!amd64_as_source_trace_enabled() || !amd64_as_source_trace_path(path))
        return;
    if (amd64_as_source_read_count >= AMD64_AS_SOURCE_READ_BUDGET)
        return;
    if (amd64_as_source_last_pid == current->pid && amd64_as_source_last_fd == fd_no)
        return;

    amd64_as_source_last_pid = current->pid;
    amd64_as_source_last_fd = fd_no;
    amd64_as_source_read_count++;

    limit = buf_len;
    if (limit > AMD64_AS_SOURCE_MAX_BYTES)
        limit = AMD64_AS_SOURCE_MAX_BYTES;

    printk("amd64 as source read: pid=%d tgid=%d fd=%d path=%s bytes=%zu\n",
           current->pid, current->tgid, fd_no, path, limit);

    while (i < limit && line_no <= AMD64_AS_SOURCE_MAX_LINES) {
        char line[AMD64_AS_SOURCE_LINE_MAX];
        size_t li = 0;

        while (i < limit) {
            unsigned char ch = src[i++];
            if (ch == '\n')
                break;
            if (li + 1 >= sizeof(line))
                continue;
            if (ch == '\t') {
                if (li + 2 < sizeof(line)) {
                    line[li++] = '\\';
                    line[li++] = 't';
                }
                continue;
            }
            line[li++] = (ch >= 0x20 && ch <= 0x7e) ? (char) ch : '.';
        }
        line[li] = '\0';
        printk("amd64 as source:%4u | %s\n", line_no, line);
        line_no++;
    }

    if (i < buf_len)
        printk("amd64 as source: ... truncated after %zu bytes\n", limit);
}

#include "kernel/fs/paths.inc"

#include "kernel/fs/io.inc"

#include "kernel/fs/dirs.inc"

#include "kernel/fs/attrs.inc"

static dword_t sys_mkdirat_common(fd_t at_f, guest_addr_t path_addr, mode_t_ mode) {
    char path[MAX_PATH];
    struct fd *at;
    int path_err = at_path_read(at_f, path_addr, path, &at);
    if (path_err)
        return path_err;
    STRACE("mkdirat(%d, %s, 0%o)", at_f, path, mode);
    apply_umask(&mode);
    // Keep S_ISVTX: mkdir("/tmp/x", 01777) must produce a sticky directory,
    // as it does on Linux (verified). Masking to 0777 silently dropped it, so
    // any single-call creation of a sticky directory produced a world-writable
    // one instead. setuid/setgid stay masked off -- Linux clears S_ISGID here
    // too (verified: mkdir 02755 gives 0755).
    mode &= 0777 | S_ISVTX_;
    int err = generic_mkdirat(at, path, mode);
    posix_acl_umasked = 0;
    return err;
}

dword_t sys_mkdirat_guest(fd_t at_f, guest_addr_t path_addr, mode_t_ mode) {
    return sys_mkdirat_common(at_f, path_addr, mode);
}
dword_t sys_mkdir(addr_t path_addr, mode_t_ mode) {
    return sys_mkdirat_common(AT_FDCWD_, path_addr, mode);
}
dword_t sys_mkdir_guest(guest_addr_t path_addr, mode_t_ mode) {
    return sys_mkdirat_common(AT_FDCWD_, path_addr, mode);
}
dword_t sys_mkdirat(fd_t at_f, addr_t path_addr, mode_t_ mode) {
    return sys_mkdirat_common(at_f, path_addr, mode);
}

dword_t sys_rmdir_guest(guest_addr_t path_addr) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    STRACE("rmdir(%s)", path);
    return generic_rmdirat(AT_PWD, path);
}
dword_t sys_rmdir(addr_t path_addr) {
    return sys_rmdir_guest(path_addr);
}

dword_t sys_fsync(fd_t f) {
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    int err = 0;
    TASK_MAY_BLOCK {
        if (fd->ops->anon_inode_class != NULL || S_ISSOCK(fd->type) || S_ISFIFO(fd->type))
            err = _EINVAL; // nothing behind it to be written out
        else if (fd->ops->fsync)
            err = fd->ops->fsync(fd);
        // A character device is written as it is written to, and what procfs,
        // sysfs and cgroup2 show is not written anywhere.
        else if (S_ISCHR(fd->type) || (fd->mount != NULL && (fd->mount->fs == &procfs ||
                fd->mount->fs == &sysfs || fd->mount->fs == &cgroup2fs)))
            err = _EINVAL;
    }
    return err;
}

dword_t sys_syncfs(fd_t f) {
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    return 0;
}

#include "kernel/fs/copy.inc"

#include "kernel/fs/cachestat.inc"
