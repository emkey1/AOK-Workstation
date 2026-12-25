// Implementation of the SmallCLUE libc shim. See kernel/native_libc.h for
// why every one of these exists.
//
// This file must NOT be compiled with the shim force-included -- it is the
// thing the shim redirects *to*, and needs the real libc.

#define NATIVE_LIBC_NO_REDIRECT

#ifdef __APPLE__
#include <net/if_dl.h>
#endif
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#if !defined(__linux__)
#include <sys/sysctl.h>   // BSD-only; glibc dropped it and musl never had it
#endif
#include <syslog.h>
#include <spawn.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <utmpx.h>

#include "fs/net_route.h"
#include "fs/net_vif.h"
#include "kernel/net_ns.h"
#include "kernel/user_ns.h"
#include "kernel/calls.h"
#include "kernel/nlibc_shadow.h"
#include "kernel/sha_crypt.h"
#include "platform/platform.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "fs/dev.h"
#include "kernel/native.h"
#include "kernel/native_io.h"
#include "kernel/native_kqueue.h"
#include "kernel/native_libc.h"
#include "kernel/native_syscall.h"
#include "kernel/task.h"
#include "fs/tty.h"
#include "fs/tty-real.h"
#include "kernel/uts.h"
#include "util/list.h"
#include "fs/fd.h"
#include "fs/path.h"

// AOK's errno values are negative LINUX errnos, and the numbering is not the
// host's. Flipping the sign and storing that in `errno` is wrong the moment
// the two disagree: SmallCLUE formats its messages with the HOST's strerror,
// so Linux ENOSYS (38) came out as macOS ENOTSOCK -- which is exactly the
// "df: /: Socket operation on non-socket" that surfaced this. ENOENT and a
// handful of others happen to share a number, which is why most errors looked
// fine and only the unusual ones were nonsense.
//
// Anything not listed maps to EINVAL rather than being passed through, so a
// new guest errno produces a wrong-but-plausible message instead of a wildly
// misleading one from an unrelated part of the host's table.
static int nlibc_host_errno(int guest_err) {
    switch (guest_err < 0 ? -guest_err : guest_err) {
        case 1:  return EPERM;
        case 2:  return ENOENT;
        case 3:  return ESRCH;
        case 4:  return EINTR;
        case 5:  return EIO;
        case 6:  return ENXIO;
        case 7:  return E2BIG;
        case 8:  return ENOEXEC;
        case 9:  return EBADF;
        case 10: return ECHILD;
        case 11: return EAGAIN;
        case 12: return ENOMEM;
        case 13: return EACCES;
        case 14: return EFAULT;
        case 16: return EBUSY;
        case 17: return EEXIST;
        case 18: return EXDEV;
        case 19: return ENODEV;
        case 20: return ENOTDIR;
        case 21: return EISDIR;
        case 22: return EINVAL;
        case 23: return ENFILE;
        case 24: return EMFILE;
        case 25: return ENOTTY;
        case 26: return ETXTBSY;
        case 27: return EFBIG;
        case 28: return ENOSPC;
        case 29: return ESPIPE;
        case 30: return EROFS;
        case 31: return EMLINK;
        case 32: return EPIPE;
        case 33: return EDOM;
        case 34: return ERANGE;
        case 36: return ENAMETOOLONG;
        case 38: return ENOSYS;   // Linux 38 is macOS 78; this is the one that bit
        case 39: return ENOTEMPTY;
        case 40: return ELOOP;
        case 61: return ENODATA;

        // The socket errnos. Every one of these used to land on the default
        // and come out as EINVAL, which is how a perfectly ordinary
        // non-blocking connect() -- EINPROGRESS, the expected answer, not an
        // error -- turned into "ssh: connect to host ...: Invalid argument"
        // and stopped ssh dead before it sent a byte. A refused connection, an
        // unreachable host and a timeout were all the same "Invalid argument"
        // too. Linux numbers on the left, host names on the right; they
        // disagree from 41 up, so nothing here can be passed through.
        case 42: return ENOMSG;
        case 43: return EIDRM;
        case 71: return EPROTO;
        case 74: return EBADMSG;
        case 75: return EOVERFLOW;
        case 84: return EILSEQ;
        case 87: return EUSERS;
        case 88: return ENOTSOCK;
        case 89: return EDESTADDRREQ;
        case 90: return EMSGSIZE;
        case 91: return EPROTOTYPE;
        case 92: return ENOPROTOOPT;
        case 93: return EPROTONOSUPPORT;
        case 94: return ESOCKTNOSUPPORT;
        case 95: return EOPNOTSUPP;
        case 96: return EPFNOSUPPORT;
        case 97: return EAFNOSUPPORT;
        case 98: return EADDRINUSE;
        case 99: return EADDRNOTAVAIL;
        case 100: return ENETDOWN;
        case 101: return ENETUNREACH;
        case 102: return ENETRESET;
        case 103: return ECONNABORTED;
        case 104: return ECONNRESET;
        case 105: return ENOBUFS;
        case 106: return EISCONN;
        case 107: return ENOTCONN;
        case 108: return ESHUTDOWN;
        case 109: return ETOOMANYREFS;
        case 110: return ETIMEDOUT;
        case 111: return ECONNREFUSED;
        case 112: return EHOSTDOWN;
        case 113: return EHOSTUNREACH;
        case 114: return EALREADY;
        case 115: return EINPROGRESS;
        case 116: return ESTALE;
        case 122: return EDQUOT;
        case 125: return ECANCELED;

        default: return EINVAL;
    }
}

static int nlibc_tty_ioctl(int fd_no, dword_t cmd, void *arg, size_t size, bool out);

// Same reason as native_have_task: refuse rather than dereference NULL.
#define NLIBC_NEED_TASK() do { if (!native_have_task()) return nlibc_fail(_EFAULT); } while (0)

static int nlibc_fail(int guest_err) {
    errno = nlibc_host_errno(guest_err);
    return -1;
}

// The tail nearly every entry point shares: a negative guest errno becomes -1
// with a translated `errno`; anything else is the result. Widened to long so
// the same helper serves lseek's off_t and read's ssize_t.
static long nlibc_ret(sqword_t res) {
    return res < 0 ? nlibc_fail((int) res) : (long) res;
}

#include "kernel/native_libc/files.inc"

#include "kernel/native_libc/stdio.inc"

#include "kernel/native_libc/process.inc"

#include "kernel/native_libc/terminal.inc"

#include "kernel/native_libc/net.inc"

#include "kernel/native_libc/signals.inc"

#include "kernel/native_libc/options.inc"

#include "kernel/native_libc/system.inc"

#include "kernel/native_libc/misc.inc"
