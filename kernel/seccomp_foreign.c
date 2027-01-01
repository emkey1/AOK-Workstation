// See seccomp_foreign.h. In two steps: the caller's call becomes the
// asm-generic one (arm64's name for it, 64-bit arguments, x86's open flags),
// and that becomes the filter's architecture's. What qemu-user makes of each
// was read off a real one (tests/manual/seccomp_foreign.c).
#include <pthread.h>
#include <string.h>
#include "kernel/calls.h"
#include "kernel/seccomp_foreign.h"
#include "kernel/syscall_names.h"

#define AT_FDCWD_ARG ((qword_t) -100)
#define AT_SYMLINK_NOFOLLOW_ARG 0x100
#define AT_REMOVEDIR_ARG 0x200
#define F_SETFL_CMD 4
#define SIGCHLD_ARG 17
#define CLONE_VM_VFORK_ARG 0x4100

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

// How the arguments move on the way to the asm-generic call. Letters are the
// caller's arguments in order.
enum shape {
    SAME,
    INTERNAL,   // no call at all
    AT1, AT2, AT3,  // (AT_FDCWD, the first one, two or three)
    KEEP1, KEEP3, // the first one or three, and zeros
    CREAT,      // openat(AT_FDCWD, a, O_CREAT|O_WRONLY|O_TRUNC, b)
    LCHOWN,     // fchownat(AT_FDCWD, a, b, c, AT_SYMLINK_NOFOLLOW)
    AT_PAIR,    // linkat, renameat(AT_FDCWD, a, AT_FDCWD, b)
    SYMLINK,    // symlinkat(a, AT_FDCWD, b)
    RMDIR,      // unlinkat(AT_FDCWD, a, AT_REMOVEDIR)
    LSTAT,      // newfstatat(AT_FDCWD, a, b, AT_SYMLINK_NOFOLLOW)
    DUP2,       // dup3(a, b, 0), or fcntl(a, F_GETFL) when they are one
    EPOLL_WAIT, // epoll_pwait(a, b, c, d, NULL, 8)
    POLL,       // ppoll(a, b, NULL, NULL, 8)
    ZERO,       // zeros
    ALARM,      // setitimer(ITIMER_REAL, a, 0)
    FORK, VFORK, // clone
    CLONE_X86,  // clone, whose last two are the other way round on amd64
    // 32-bit x86's: 64-bit values in two registers, and calls that carry
    // others inside them.
    STATFS64,   // (a, c)
    HILO_LSEEK, // lseek(a, b:c, e)
    OFF1,       // (a, c:b)
    OFF1_1,     // (a, c:b, d)
    OFF1_2,     // (a, c:b, d, e)
    OFF1_LEN1,  // (a, c:b, e:d, f)
    OFF2,       // (a, b, d:c, e, f)
    OFF2_LEN,   // (a, b, d:c, f:e)
    OFF3,       // (a, b, c, e:d)
    MMAP2,      // the offset is in pages
    OLD_MMAP, OLD_SELECT, // the arguments are in memory, at a
    SIGNAL,     // rt_sigaction(a, b, c, 8)
    STIME,      // clock_settime(CLOCK_REALTIME, a)
    NICE,       // setpriority(PRIO_PROCESS, 0, a)
    SOCKETCALL, IPC,
};

struct legacy {
    const char *name;    // what the caller's architecture calls it
    const char *generic; // and arm64
    enum shape shape;
};

// Calls whose name amd64 has too, with other arguments.
static const struct legacy legacy_i386[] = {
    {"select", "pselect6", OLD_SELECT}, {"mmap", "mmap", OLD_MMAP},
    {"readahead", "readahead", OFF1_1}, {"fadvise64", "fadvise64", OFF1_2},
    {"sync_file_range", "sync_file_range", OFF1_LEN1}, {"fanotify_mark", "fanotify_mark", OFF2},
    {"fallocate", "fallocate", OFF2_LEN}, {"pread64", "pread64", OFF3},
    {"pwrite64", "pwrite64", OFF3},
};

static const struct legacy legacy[] = {
    {"open", "openat", AT3}, {"creat", "openat", CREAT},
    {"access", "faccessat", AT2}, {"mkdir", "mkdirat", AT2},
    {"mknod", "mknodat", AT3}, {"chmod", "fchmodat", AT2},
    {"chown", "fchownat", AT3}, {"lchown", "fchownat", LCHOWN},
    {"readlink", "readlinkat", AT3}, {"link", "linkat", AT_PAIR},
    {"rename", "renameat", AT_PAIR}, {"symlink", "symlinkat", SYMLINK},
    {"unlink", "unlinkat", AT1}, {"rmdir", "unlinkat", RMDIR},
    {"stat", "newfstatat", AT2}, {"lstat", "newfstatat", LSTAT},
    {"utime", "utimensat", AT2}, {"utimes", "utimensat", AT2},
    {"futimesat", "utimensat", KEEP3},
    {"pipe", "pipe2", KEEP1}, {"dup2", "dup3", DUP2},
    {"epoll_create", "epoll_create1", ZERO}, {"epoll_wait", "epoll_pwait", EPOLL_WAIT},
    {"inotify_init", "inotify_init1", ZERO}, {"eventfd", "eventfd2", KEEP1},
    {"signalfd", "signalfd4", KEEP3}, {"getdents", "getdents64", KEEP3},
    {"poll", "ppoll", POLL}, {"pause", "ppoll", ZERO},
    {"select", "pselect6", SAME},
    {"alarm", "setitimer", ALARM}, {"getpgrp", "getpgid", ZERO},
    {"fork", "clone", FORK}, {"vfork", "clone", VFORK},
    {"time", NULL, INTERNAL}, {"arch_prctl", NULL, INTERNAL},
    {"get_thread_area", NULL, INTERNAL}, {"set_thread_area", NULL, INTERNAL},
    {"modify_ldt", NULL, INTERNAL},
    {"riscv_flush_icache", NULL, INTERNAL}, {"riscv_hwprobe", NULL, INTERNAL},

    {"_newselect", "pselect6", SAME}, {"readdir", "getdents64", KEEP3},
    {"waitpid", "wait4", KEEP3}, {"umount", "umount2", KEEP1},
    {"mmap2", "mmap", MMAP2},
    {"_llseek", "lseek", HILO_LSEEK}, {"fstatat64", "newfstatat", SAME},
    {"statfs64", "statfs", STATFS64}, {"fstatfs64", "fstatfs", STATFS64},
    {"truncate64", "truncate", OFF1}, {"ftruncate64", "ftruncate", OFF1},
    {"fadvise64_64", "fadvise64", OFF1_LEN1},
    {"ugetrlimit", "getrlimit", SAME},
    {"oldstat", "newfstatat", AT2}, {"oldlstat", "newfstatat", LSTAT},
    {"oldfstat", "fstat", SAME},
    {"olduname", "uname", SAME}, {"oldolduname", "uname", SAME},
    {"signal", "rt_sigaction", SIGNAL}, {"sigaction", "rt_sigaction", SIGNAL},
    {"sigprocmask", "rt_sigprocmask", SIGNAL}, {"sigpending", "rt_sigpending", KEEP1},
    {"sgetmask", "rt_sigprocmask", ZERO}, {"ssetmask", "rt_sigprocmask", ZERO},
    {"sigsuspend", "rt_sigsuspend", SAME}, {"sigreturn", "rt_sigreturn", SAME},
    {"stime", "clock_settime", STIME}, {"nice", "setpriority", NICE},
    {"socketcall", "socket", SOCKETCALL}, {"ipc", "semget", IPC},
};

// What a filter's architecture calls an asm-generic call it has under another
// name, and how the arguments move. The rest have the same name, or on 32-bit
// x86 that name with 32, 64 or _time64 after it.
enum to_shape {
    TO_SAME, TO_ACCEPT4, TO_RENAMEAT2, TO_SYNC_FILE_RANGE2, TO_SEMOP_IPC,
    TO_LLSEEK, TO_MMAP2, TO_STATFS64, TO_OFF1, TO_OFF1_1, TO_OFF1_LEN1,
    TO_OFF2, TO_OFF2_LEN, TO_OFF3,
};

struct renamed {
    enum guest_abi abi;
    const char *generic, *name;
    enum to_shape shape;
};

static const struct renamed renamed[] = {
    {GUEST_ABI_RISCV64, "renameat", "renameat2", TO_RENAMEAT2},
    {GUEST_ABI_PPC64, "sync_file_range", "sync_file_range2", TO_SYNC_FILE_RANGE2},
    {GUEST_ABI_PPC64, "semop", "ipc", TO_SEMOP_IPC},
    {GUEST_ABI_I386, "semop", "ipc", TO_SEMOP_IPC},
    {GUEST_ABI_I386, "accept", "accept4", TO_ACCEPT4},
    {GUEST_ABI_I386, "newfstatat", "fstatat64", TO_SAME},
    {GUEST_ABI_I386, "getrlimit", "ugetrlimit", TO_SAME},
    {GUEST_ABI_I386, "lseek", "_llseek", TO_LLSEEK},
    {GUEST_ABI_I386, "mmap", "mmap2", TO_MMAP2},
    {GUEST_ABI_I386, "statfs", "statfs64", TO_STATFS64},
    {GUEST_ABI_I386, "fstatfs", "fstatfs64", TO_STATFS64},
    {GUEST_ABI_I386, "truncate", "truncate64", TO_OFF1},
    {GUEST_ABI_I386, "ftruncate", "ftruncate64", TO_OFF1},
    {GUEST_ABI_I386, "readahead", "readahead", TO_OFF1_1},
    {GUEST_ABI_I386, "fadvise64", "fadvise64_64", TO_OFF1_LEN1},
    {GUEST_ABI_I386, "sync_file_range", "sync_file_range", TO_OFF1_LEN1},
    {GUEST_ABI_I386, "fanotify_mark", "fanotify_mark", TO_OFF2},
    {GUEST_ABI_I386, "fallocate", "fallocate", TO_OFF2_LEN},
    {GUEST_ABI_I386, "pread64", "pread64", TO_OFF3},
    {GUEST_ABI_I386, "pwrite64", "pwrite64", TO_OFF3},
};

// Both steps as tables, one entry a call number, made at the first use.
#define NR_MAX 512
struct step {
    short nr;       // -1: none
    unsigned char shape;
};
static struct step generic_of[GUEST_ABI_PPC64 + 1][NR_MAX];
static struct step call_of[GUEST_ABI_PPC64 + 1][NR_MAX];
_Static_assert(COUNT(syscall_names_i386) <= NR_MAX && COUNT(syscall_names_amd64) <= NR_MAX &&
        COUNT(syscall_names_arm64) <= NR_MAX && COUNT(syscall_names_riscv64) <= NR_MAX &&
        COUNT(syscall_names_ppc64) <= NR_MAX, "a call number past the tables");

static const char *const *names_of(enum guest_abi abi, int *count) {
    switch (abi) {
        case GUEST_ABI_AMD64: *count = COUNT(syscall_names_amd64); return syscall_names_amd64;
        case GUEST_ABI_ARM64: *count = COUNT(syscall_names_arm64); return syscall_names_arm64;
        case GUEST_ABI_RISCV64: *count = COUNT(syscall_names_riscv64); return syscall_names_riscv64;
        case GUEST_ABI_PPC64: *count = COUNT(syscall_names_ppc64); return syscall_names_ppc64;
        case GUEST_ABI_I386:
        default: *count = COUNT(syscall_names_i386); return syscall_names_i386;
    }
}

static int number_of(enum guest_abi abi, const char *name) {
    int count;
    const char *const *names = names_of(abi, &count);
    for (int i = 0; i < count; i++)
        if (names[i] != NULL && strcmp(names[i], name) == 0)
            return i;
    return -1;
}

static int generic_number(const char *name) {
    return number_of(GUEST_ABI_ARM64, name);
}

static struct step find_generic(enum guest_abi abi, const char *name) {
    const struct legacy *l = NULL;
    for (size_t i = 0; l == NULL && abi == GUEST_ABI_I386 && i < COUNT(legacy_i386); i++)
        if (strcmp(legacy_i386[i].name, name) == 0)
            l = &legacy_i386[i];
    for (size_t i = 0; l == NULL && i < COUNT(legacy); i++)
        if (strcmp(legacy[i].name, name) == 0)
            l = &legacy[i];
    if (l != NULL)
        return (struct step) {
            (short) (l->generic != NULL ? generic_number(l->generic) : -1), l->shape,
        };
    if (strcmp(name, "clone") == 0 && abi == GUEST_ABI_AMD64)
        return (struct step) {(short) generic_number(name), CLONE_X86};
    int nr = generic_number(name);
    if (nr >= 0)
        return (struct step) {(short) nr, SAME};
    // 32-bit x86's wider calls: getuid32, fcntl64, futex_time64, chown32.
    static const char *const wider[] = {"_time64", "64", "32"};
    size_t len = strlen(name);
    char base[64];
    for (size_t i = 0; i < COUNT(wider); i++) {
        size_t tail = strlen(wider[i]);
        if (len <= tail || len - tail >= sizeof(base) || strcmp(name + len - tail, wider[i]) != 0)
            continue;
        memcpy(base, name, len - tail);
        base[len - tail] = '\0';
        return find_generic(abi, base);
    }
    return (struct step) {-1, SAME};
}

static struct step find_call(enum guest_abi abi, const char *generic) {
    for (size_t i = 0; i < COUNT(renamed); i++)
        if (renamed[i].abi == abi && strcmp(renamed[i].generic, generic) == 0)
            return (struct step) {(short) number_of(abi, renamed[i].name), renamed[i].shape};
    if (abi == GUEST_ABI_I386) {
        static const char *const wider[] = {"32", "64", "_time64"};
        for (size_t i = 0; i < COUNT(wider); i++) {
            char name[64];
            if (strlen(generic) + strlen(wider[i]) >= sizeof(name))
                continue;
            strcpy(name, generic);
            strcat(name, wider[i]);
            int nr = number_of(abi, name);
            if (nr >= 0)
                return (struct step) {(short) nr, TO_SAME};
        }
    }
    return (struct step) {(short) number_of(abi, generic), TO_SAME};
}

// Calls the shapes below name by number.
static int nr_openat, nr_open_by_handle_at, nr_mq_open, nr_fanotify_init, nr_pipe2, nr_fcntl,
        nr_clone, nr_mmap, nr_mlockall, nr_setsockopt, nr_getsockopt, nr_ioctl;
static int nr_socketcall[21], nr_ipc[25];

static void make_tables(void) {
    for (enum guest_abi abi = GUEST_ABI_I386; abi <= GUEST_ABI_PPC64; abi++) {
        int count;
        const char *const *names = names_of(abi, &count);
        for (int i = 0; i < NR_MAX; i++)
            generic_of[abi][i] = i < count && names[i] != NULL ?
                find_generic(abi, names[i]) : (struct step) {-1, SAME};
        names = names_of(GUEST_ABI_ARM64, &count);
        for (int i = 0; i < NR_MAX; i++)
            call_of[abi][i] = i < count && names[i] != NULL ?
                find_call(abi, names[i]) : (struct step) {-1, TO_SAME};
    }
    nr_openat = generic_number("openat");
    nr_open_by_handle_at = generic_number("open_by_handle_at");
    nr_mq_open = generic_number("mq_open");
    nr_fanotify_init = generic_number("fanotify_init");
    nr_pipe2 = generic_number("pipe2");
    nr_fcntl = generic_number("fcntl");
    nr_clone = generic_number("clone");
    nr_mmap = generic_number("mmap");
    nr_mlockall = generic_number("mlockall");
    nr_ioctl = generic_number("ioctl");
    nr_setsockopt = generic_number("setsockopt");
    nr_getsockopt = generic_number("getsockopt");
    // <linux/net.h>'s SYS_*, and <linux/ipc.h>'s.
    static const char *const sockets[] = {
        NULL, "socket", "bind", "connect", "listen", "accept", "getsockname", "getpeername",
        "socketpair", "sendto", "recvfrom", "sendto", "recvfrom", "shutdown", "setsockopt",
        "getsockopt", "sendmsg", "recvmsg", "accept4", "recvmmsg", "sendmmsg",
    };
    for (size_t i = 0; i < COUNT(nr_socketcall); i++)
        nr_socketcall[i] = sockets[i] != NULL ? generic_number(sockets[i]) : -1;
    static const char *const ipcs[25] = {
        [1] = "semop", [2] = "semget", [3] = "semctl", [4] = "semtimedop",
        [11] = "msgsnd", [12] = "msgrcv", [13] = "msgget", [14] = "msgctl",
        [21] = "shmat", [22] = "shmdt", [23] = "shmget", [24] = "shmctl",
    };
    for (size_t i = 0; i < COUNT(nr_ipc); i++)
        nr_ipc[i] = ipcs[i] != NULL ? generic_number(ipcs[i]) : -1;
}

// 32-bit x86 keeps the arguments of some calls in memory. Another thread can
// change them between this and the call itself, as it can those of any call
// that takes a pointer; a filter on real 32-bit x86 sees only the pointer.
static enum seccomp_foreign read_words(qword_t addr, qword_t *out, unsigned n) {
    dword_t words[6];
    if (user_read((guest_addr_t) addr, words, n * sizeof(words[0])))
        return SECCOMP_FOREIGN_FAULT;
    for (unsigned i = 0; i < n; i++)
        out[i] = words[i];
    return SECCOMP_FOREIGN_CALL;
}

static qword_t pair(qword_t lo, qword_t hi) {
    return (dword_t) lo | (hi << 32);
}

// The arguments of the asm-generic call, and for socketcall and ipc its number.
static enum seccomp_foreign to_generic(enum shape shape, int *nr, qword_t v[6]) {
    qword_t a = v[0], b = v[1], c = v[2], d = v[3], e = v[4], f = v[5];
#define SET(...) do { \
        const qword_t set[6] = {__VA_ARGS__}; \
        memcpy(v, set, sizeof(set)); \
    } while (0)
    switch (shape) {
        case SAME: case INTERNAL: break;
        case AT1: SET(AT_FDCWD_ARG, a); break;
        case AT2: SET(AT_FDCWD_ARG, a, b); break;
        case AT3: SET(AT_FDCWD_ARG, a, b, c); break;
        case KEEP1: SET(a); break;
        case KEEP3: SET(a, b, c); break;
        case CREAT: SET(AT_FDCWD_ARG, a, 01101, b); break;
        case LCHOWN: SET(AT_FDCWD_ARG, a, b, c, AT_SYMLINK_NOFOLLOW_ARG); break;
        case AT_PAIR: SET(AT_FDCWD_ARG, a, AT_FDCWD_ARG, b); break;
        case SYMLINK: SET(a, AT_FDCWD_ARG, b); break;
        case RMDIR: SET(AT_FDCWD_ARG, a, AT_REMOVEDIR_ARG); break;
        case LSTAT: SET(AT_FDCWD_ARG, a, b, AT_SYMLINK_NOFOLLOW_ARG); break;
        case DUP2:
            if ((dword_t) a == (dword_t) b) {
                *nr = nr_fcntl;
                SET(a, 3);
            } else {
                SET(a, b);
            }
            break;
        case EPOLL_WAIT: SET(a, b, c, d, 0, 8); break;
        case POLL: SET(a, b, 0, 0, 8); break;
        case ZERO: SET(0); break;
        case ALARM: SET(0, a); break;
        case FORK: SET(SIGCHLD_ARG); break;
        case VFORK: SET(CLONE_VM_VFORK_ARG | SIGCHLD_ARG); break;
        case CLONE_X86: SET(a, b, c, e, d); break;
        case STATFS64: SET(a, c); break;
        case HILO_LSEEK: SET(a, pair(c, b), e); break;
        case OFF1: SET(a, pair(b, c)); break;
        case OFF1_1: SET(a, pair(b, c), d); break;
        case OFF1_2: SET(a, pair(b, c), d, e); break;
        case OFF1_LEN1: SET(a, pair(b, c), pair(d, e), f); break;
        case OFF2: SET(a, b, pair(c, d), e, f); break;
        case OFF2_LEN: SET(a, b, pair(c, d), pair(e, f)); break;
        case OFF3: SET(a, b, c, pair(d, e)); break;
        case MMAP2: v[5] = f << 12; break;
        case OLD_MMAP: return read_words(a, v, 6);
        case OLD_SELECT: SET(0); return read_words(a, v, 5);
        case SIGNAL: SET(a, b, c, 8); break;
        case STIME: SET(0, a); break;
        case NICE: SET(0, 0, a); break;
        case SOCKETCALL: {
            // Each one's number of arguments, as Linux's net/socket.c has it.
            static const unsigned char counts[COUNT(nr_socketcall)] = {
                0, 3, 3, 3, 2, 3, 3, 3, 4, 4, 4, 6, 6, 2, 5, 5, 3, 3, 4, 5, 4,
            };
            if ((dword_t) a >= COUNT(counts) || counts[a] == 0)
                return SECCOMP_FOREIGN_UNKNOWN;
            *nr = nr_socketcall[a];
            SET(0);
            return read_words(b, v, counts[a]);
        }
        case IPC: {
            // ipc(call, first, second, third, ptr, fifth).
            unsigned op = (dword_t) a & 0xffff;
            if (op >= COUNT(nr_ipc) || nr_ipc[op] < 0)
                return SECCOMP_FOREIGN_UNKNOWN;
            *nr = nr_ipc[op];
            switch (op) {
                case 1: SET(b, e, c); break;            // semop
                case 2: case 23: SET(b, c, d); break;   // semget, shmget
                case 3: SET(b, c, d); return read_words(e, &v[3], 1);
                case 4: SET(b, e, c, f); break;         // semtimedop
                case 11: SET(b, e, c, d); break;        // msgsnd
                case 12:                                // msgrcv
                    if ((dword_t) a >> 16 != 0) {
                        SET(b, e, c, f, d);
                    } else {
                        qword_t kludge[2];
                        if (read_words(e, kludge, 2) != SECCOMP_FOREIGN_CALL)
                            return SECCOMP_FOREIGN_FAULT;
                        SET(b, kludge[0], c, kludge[1], d);
                    }
                    break;
                case 13: SET(b, c); break;              // msgget
                case 14: case 24: SET(b, c, e); break;  // msgctl, shmctl
                case 21: SET(b, e, c); break;           // shmat
                case 22: SET(e); break;                 // shmdt
            }
            break;
        }
    }
    return SECCOMP_FOREIGN_CALL;
}

static void from_generic(enum to_shape shape, qword_t v[6]) {
    qword_t a = v[0], b = v[1], c = v[2], d = v[3], e = v[4];
    switch (shape) {
        case TO_SAME: break;
        case TO_ACCEPT4: v[3] = 0; break;
        case TO_RENAMEAT2: v[4] = 0; break;
        case TO_SYNC_FILE_RANGE2: SET(a, d, b, c); break;
        case TO_SEMOP_IPC: SET(1, a, c, 0, b); break;
        case TO_LLSEEK: SET(a, b >> 32, b, 0, c); break;
        case TO_MMAP2: v[5] >>= 12; break;
        case TO_STATFS64: SET(a, 84, b); break; // sizeof(struct statfs64)
        case TO_OFF1: SET(a, b, b >> 32); break;
        case TO_OFF1_1: SET(a, b, b >> 32, c); break;
        case TO_OFF1_LEN1: SET(a, b, b >> 32, c, c >> 32, d); break;
        case TO_OFF2: SET(a, b, c, c >> 32, d, e); break;
        case TO_OFF2_LEN: SET(a, b, c, c >> 32, d, d >> 32); break;
        case TO_OFF3: SET(a, b, c, d, d >> 32); break;
    }
}
#undef SET

// Where the asm-generic call takes open(2)'s flags, or NULL.
static qword_t *open_flags_arg(int nr, qword_t v[6]) {
    if (nr == nr_openat || nr == nr_open_by_handle_at)
        return &v[2];
    if (nr == nr_mq_open || nr == nr_fanotify_init || nr == nr_pipe2)
        return &v[1];
    if (nr == nr_fcntl && (dword_t) v[1] == F_SETFL_CMD)
        return &v[2];
    return NULL;
}

bool seccomp_same_machine(enum guest_abi a, enum guest_abi b) {
    bool x86_a = a == GUEST_ABI_I386 || a == GUEST_ABI_AMD64;
    bool x86_b = b == GUEST_ABI_I386 || b == GUEST_ABI_AMD64;
    return a == b || (x86_a && x86_b);
}

enum seccomp_foreign seccomp_foreign_call(enum guest_abi from, enum guest_abi to,
        enum guest_abi flags_abi, int *nr, qword_t args[6]) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, make_tables);

    if (*nr < 0 || *nr >= NR_MAX)
        return SECCOMP_FOREIGN_UNKNOWN;
    struct step in = generic_of[from][*nr];
    if (in.shape == INTERNAL)
        return SECCOMP_FOREIGN_INTERNAL;
    int generic = in.nr;
    if (generic < 0)
        return SECCOMP_FOREIGN_UNKNOWN;
    enum seccomp_foreign got = to_generic(in.shape, &generic, args);
    if (got != SECCOMP_FOREIGN_CALL)
        return got;
    struct step out = call_of[to][generic];
    if (out.nr < 0)
        return SECCOMP_FOREIGN_UNKNOWN;

    qword_t *flags = open_flags_arg(generic, args);
    // creat's flags are this file's, not the caller's.
    if (flags != NULL && in.shape != CREAT && flags_abi == GUEST_ABI_ARM64)
        *flags = arm64_open_flags_to_internal(*flags);
    if (flags != NULL && to == GUEST_ABI_ARM64)
        *flags = internal_to_arm64_open_flags((dword_t) *flags);
    if (flags != NULL && to == GUEST_ABI_PPC64)
        *flags = internal_to_ppc64_open_flags((dword_t) *flags);
    if (generic == nr_clone && to == GUEST_ABI_AMD64) {
        qword_t tls = args[3];
        args[3] = args[4];
        args[4] = tls;
    }
    if (to == GUEST_ABI_PPC64) {
        if (generic == nr_mmap)
            args[3] = ppc64_mmap_flags_from_internal(args[3]);
        else if (generic == nr_mlockall)
            args[0] = (args[0] & 7) << 13;
        else if (generic == nr_setsockopt || generic == nr_getsockopt)
            args[2] = ppc64_sockopt_from_internal(args[1], args[2]);
        else if (generic == nr_ioctl)
            args[1] = ppc64_ioctl_from_gen((dword_t) args[1]);
    }

    from_generic(out.shape, args);
    if (to == GUEST_ABI_I386)
        for (int i = 0; i < 6; i++)
            args[i] = (dword_t) args[i];
    *nr = out.nr;
    return SECCOMP_FOREIGN_CALL;
}
