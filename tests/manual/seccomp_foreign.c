// A seccomp filter written for one architecture and a program of another:
// what an arm64 container runtime's filter is asked about an amd64 image.
//
// Linux runs the foreign program under qemu-user, which makes its calls for it
// as the host's own, so the filter sees the host's calls: amd64's open() is
// openat() to an arm64 filter, with arm64's values for the flags. AOK showed
// the filter amd64's numbers under amd64's architecture; every container
// runtime's filter kills on an architecture it does not know, and so every
// amd64 image died of SIGSYS under Podman's own.
//
// The programs are built in (seccomp_foreign_elf.h, made from
// foreign_calls/payload.c), one for each of amd64, i386, arm64, riscv64 and
// ppc64le. Each makes about twenty-five calls with arguments this test's filter knows them
// by. The filter is compiled from this architecture's own headers, kills on
// any other architecture, and answers each call with an errno of its own, so
// a call shown under a wrong number or with a wrong argument shows.
//
// Checked on Linux 6.8 arm64 with qemu-x86_64 and qemu-i386, and on Linux 6.12
// amd64 with qemu-aarch64 and qemu-riscv64. A program the machine cannot start is left out, but
// never on AOK, which starts them all. FOREIGN_RUNNER_arm64=qemu-aarch64 in the
// environment names an emulator the kernel does not know of.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"
#include "seccomp_foreign_elf.h"

struct sf { unsigned short code; unsigned char jt, jf; unsigned int k; };
struct sfprog { unsigned short len; struct sf *filter; };
#define LD_W_ABS 0x20
#define JEQ_K 0x15
#define RET_K 0x06
#define OFF_NR 0
#define OFF_ARCH 4
#define OFF_ARG(i) (16 + 8 * (i))
#define RET_KILL_PROCESS 0x80000000u
#define RET_ERRNO 0x00050000u
#define RET_ALLOW 0x7fff0000u

#define AMD64 0xc000003eu
#define I386 0x40000003u
#define ARM64 0xc00000b7u
#define RISCV64 0xc00000f3u
#define PPC64 0xc0000015u
#if defined(__x86_64__)
# define ARCH_NATIVE AMD64
#elif defined(__i386__)
# define ARCH_NATIVE I386
#elif defined(__aarch64__)
# define ARCH_NATIVE ARM64
#elif defined(__riscv)
# define ARCH_NATIVE RISCV64
#elif defined(__powerpc64__) && defined(__LITTLE_ENDIAN__)
# define ARCH_NATIVE PPC64
#else
# error "unknown architecture"
#endif

#ifdef SYS_renameat
# define NR_RENAME SYS_renameat
#else
# define NR_RENAME SYS_renameat2
#endif
#ifdef __i386__
# define NR_FCNTL SYS_fcntl64
#else
# define NR_FCNTL SYS_fcntl
#endif

#define SYS_faccessat2_ 439

#define BASE 200
// What the filter knows each call by. The errno is BASE and the rule's index.
struct rule {
    const char *name;
    int nr;
    struct { int arg; unsigned value; } want[3];
    int wants;
};
static const struct rule rules[] = {
    {"open", SYS_openat, {{2, O_DIRECTORY | O_NOFOLLOW | O_DIRECT}}, 1},
    {"creat", SYS_openat, {{0, (unsigned) AT_FDCWD}, {3, 01234}}, 2},
    {"mkdir", SYS_mkdirat, {{0, (unsigned) AT_FDCWD}, {2, 01234}}, 2},
    {"rmdir", SYS_unlinkat, {{2, AT_REMOVEDIR}}, 1},
    {"unlink", SYS_unlinkat, {{2, 0}}, 1},
    {"rename", NR_RENAME, {{0, (unsigned) AT_FDCWD}, {2, (unsigned) AT_FDCWD}}, 2},
    {"renameat2", SYS_renameat2, {{0, (unsigned) AT_FDCWD}, {2, (unsigned) AT_FDCWD}}, 2},
    {"link", SYS_linkat, {{0, (unsigned) AT_FDCWD}, {2, (unsigned) AT_FDCWD}, {4, 0}}, 3},
    {"symlink", SYS_symlinkat, {{1, (unsigned) AT_FDCWD}}, 1},
    {"readlink", SYS_readlinkat, {{0, (unsigned) AT_FDCWD}, {3, 77}}, 2},
    {"chmod", SYS_fchmodat, {{0, (unsigned) AT_FDCWD}, {2, 01234}}, 2},
    {"chown", SYS_fchownat, {{2, 1234}, {3, 5678}, {4, 0}}, 3},
    {"lchown", SYS_fchownat, {{2, 1235}, {3, 5678}, {4, AT_SYMLINK_NOFOLLOW}}, 3},
    {"access", SYS_faccessat, {{0, (unsigned) AT_FDCWD}, {2, R_OK | X_OK}}, 2},
    // qemu's own C library asks with the newer call on amd64.
    {"access", SYS_faccessat2_, {{0, (unsigned) AT_FDCWD}, {2, R_OK | X_OK}}, 2},
    {"mknod", SYS_mknodat, {{0, (unsigned) AT_FDCWD}, {2, 010644}}, 2},
    {"dup2", SYS_dup3, {{0, 1}, {1, 55}, {2, 0}}, 3},
    {"epoll_wait", SYS_epoll_pwait, {{0, 99}, {2, 1}}, 2},
#ifdef __i386__
    {"lseek", SYS__llseek, {{0, 97}, {1, 1}, {2, 0x23456789}}, 3},
#else
    {"lseek", SYS_lseek, {{0, 97}, {1, 0x23456789}}, 2},
#endif
    {"getppid", SYS_getppid, {{0, 0}}, 0},
    {"socket", SYS_socket, {{0, 40}, {1, 1}}, 2},
    {"socketcall", SYS_socket, {{0, 40}, {1, 1}}, 2},
    // powerpc has numbers of its own for most requests.
    {"tcgets", SYS_ioctl, {{0, 96}, {1, (unsigned) TCGETS}}, 2},
    {"winsize", SYS_ioctl, {{0, 96}, {1, (unsigned) TIOCGWINSZ}}, 2},
    {"blkrrpart", SYS_ioctl, {{0, 96}, {1, (unsigned) _IO(0x12, 95)}}, 2},
    {"tunsetiff", SYS_ioctl, {{0, 96}, {1, (unsigned) _IOW('T', 202, int)}}, 2},
    {"hwaddr", SYS_ioctl, {{0, 96}, {1, 0x8927}}, 2},
    {"setfl", NR_FCNTL, {{0, 98}, {1, F_SETFL}, {2, O_DIRECT | O_APPEND}}, 3},
    {"unshare", SYS_unshare, {{0, 0x10000000}}, 1},
};
#define RULES (int) (sizeof(rules) / sizeof(rules[0]))

// Two rules of one name answer alike.
static int rule_errno(int i) {
    int first = 0;
    while (strcmp(rules[first].name, rules[i].name) != 0)
        first++;
    return BASE + first;
}

// The filter: `foreign_arch` 0 for the one above, or the other x86's
// architecture, whose getppid (`foreign_getppid`) it refuses by its own number.
static int install(unsigned foreign_arch, int foreign_getppid, const char *kill_on) {
    struct sf f[256];
    int n = 0;
#define EMIT(c, t, e, v) (f[n++] = (struct sf) {(c), (t), (e), (unsigned) (v)})
    EMIT(LD_W_ABS, 0, 0, OFF_ARCH);
    if (foreign_arch != 0) {
        EMIT(JEQ_K, 1, 0, foreign_arch);
        EMIT(RET_K, 0, 0, RET_ALLOW);
        EMIT(LD_W_ABS, 0, 0, OFF_NR);
        EMIT(JEQ_K, 0, 1, foreign_getppid);
        EMIT(RET_K, 0, 0, RET_ERRNO | (BASE + 99));
    } else {
        EMIT(JEQ_K, 1, 0, ARCH_NATIVE);
        EMIT(RET_K, 0, 0, RET_KILL_PROCESS);
        for (int i = 0; i < RULES; i++) {
            const struct rule *r = &rules[i];
            int left = 2 * r->wants + 1; // instructions to skip to the next rule
            EMIT(LD_W_ABS, 0, 0, OFF_NR);
            EMIT(JEQ_K, 0, left, r->nr);
            for (int w = 0; w < r->wants; w++) {
                left -= 2;
                EMIT(LD_W_ABS, 0, 0, OFF_ARG(r->want[w].arg));
                EMIT(JEQ_K, 0, left, r->want[w].value);
            }
            EMIT(RET_K, 0, 0, kill_on != NULL && strcmp(r->name, kill_on) == 0 ?
                    RET_KILL_PROCESS : RET_ERRNO | (unsigned) rule_errno(i));
        }
    }
    EMIT(RET_K, 0, 0, RET_ALLOW);
    struct sfprog prog = {(unsigned short) n, f};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        return -1;
    return prctl(PR_SET_SECCOMP, 2, &prog, 0, 0);
}

struct payload {
    const char *name;
    unsigned arch;
    int getppid_nr;
    const unsigned char *elf;
    size_t size;
};
static const struct payload payloads[] = {
    {"amd64", AMD64, 110, payload_amd64, sizeof(payload_amd64)},
    {"i386", I386, 64, payload_i386, sizeof(payload_i386)},
    {"arm64", ARM64, 173, payload_arm64, sizeof(payload_arm64)},
    {"riscv64", RISCV64, 173, payload_riscv64, sizeof(payload_riscv64)},
    {"ppc64", PPC64, 64, payload_ppc64, sizeof(payload_ppc64)},
};

static int on_aok(void) {
    return access("/proc/ish", F_OK) == 0;
}

// Runs the program under a filter, or none; its output, and its wait status.
static int run(const struct payload *p, int filter, unsigned foreign_arch, const char *kill_on,
        char *out, size_t size) {
    char path[] = "/tmp/seccomp_foreign.XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0 || write(fd, p->elf, p->size) != (ssize_t) p->size || fchmod(fd, 0755) < 0) {
        printf("%s: cannot write %s: %s\n", p->name, path, strerror(errno));
        exit(2);
    }
    close(fd);
    int fds[2];
    if (pipe(fds) < 0)
        exit(2);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        dup2(fds[1], 1);
        close(fds[0]);
        close(fds[1]);
        alarm(20);
        if (filter && install(foreign_arch, p->getppid_nr, kill_on) < 0)
            _exit(101);
        char runner[64];
        snprintf(runner, sizeof(runner), "FOREIGN_RUNNER_%s", p->name);
        if (getenv(runner) != NULL)
            execlp(getenv(runner), getenv(runner), path, (char *) NULL);
        else
            execl(path, path, (char *) NULL);
        _exit(100);
    }
    close(fds[1]);
    size_t got = 0;
    ssize_t n;
    while (got < size - 1 && (n = read(fds[0], out + got, size - 1 - got)) > 0)
        got += (size_t) n;
    out[got] = '\0';
    close(fds[0]);
    int status = 0;
    waitpid(child, &status, 0);
    unlink(path);
    return status;
}

// The result the program printed for a call; 0 and *found false when none.
static long result(const char *out, const char *name, int *found) {
    size_t len = strlen(name);
    *found = 0;
    for (const char *line = out; line != NULL && *line != '\0';) {
        if (strncmp(line, name, len) == 0 && line[len] == ' ') {
            *found = 1;
            return atol(line + len + 1);
        }
        line = strchr(line, '\n');
        if (line != NULL)
            line++;
    }
    return 0;
}

static void expect(const char *who, const char *out, const char *name, long want) {
    int found;
    long got = result(out, name, &found);
    if (!found || got != want) {
        printf("%s: %s gave %ld%s, not %ld\n", who, name, got, found ? "" : " (not made)", want);
        failures_total++;
    } else if (test_verbose) {
        printf("%s: %s %ld\n", who, name, got);
    }
}

static int is_x86(unsigned arch) {
    return arch == AMD64 || arch == I386;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    int foreign = 0;
    for (size_t i = 0; i < sizeof(payloads) / sizeof(payloads[0]); i++) {
        const struct payload *p = &payloads[i];
        static char out[4096];
        int found;
        if (p->arch == ARCH_NATIVE)
            continue;
        // Without a filter: does it run here at all?
        int status = run(p, 0, 0, NULL, out, sizeof(out));
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || strstr(out, "end 0") == NULL) {
            printf("%s: does not run here (status %#x)\n", p->name, status);
            if (on_aok())
                failures_total++;
            continue;
        }
        foreign++;
        expect(p->name, out, "mkdir", -ENOENT);

        if (is_x86(p->arch) && is_x86(ARCH_NATIVE)) {
            // One machine: a 64-bit x86 kernel runs both, and shows each as it is.
            status = run(p, 1, p->arch, NULL, out, sizeof(out));
            if (status != 0) {
                printf("%s beside its other half: status %#x\n", p->name, status);
                failures_total++;
            }
            expect(p->name, out, "getppid", -(BASE + 99));
            expect(p->name, out, "mkdir", -ENOENT);
            continue;
        }

        const int as_old = p->arch == PPC64 && is_x86(ARCH_NATIVE) && !on_aok();
        status = run(p, 1, 0, NULL, out, sizeof(out));
        if (status != 0) {
            printf("%s under a filter: status %#x, after:\n%s", p->name, status, out);
            failures_total++;
            continue;
        }
        for (int r = 0; r < RULES; r++) {
            // riscv64 has renameat2 and no renameat.
            if (strcmp(rules[r].name, p->arch == RISCV64 ? "rename" : "renameat2") == 0)
                continue;
            // Only 32-bit x86 has socketcall; it is the same call as socket.
            if (strcmp(rules[r].name, "socketcall") == 0) {
                if (p->arch == I386)
                    expect(p->name, out, "socketcall", -rule_errno(r - 1));
                continue;
            }
            // powerpc has the old calls by name, and so has x86: qemu makes those
            // there, which the filter lets through.
            long made = result(out, rules[r].name, &found);
            if (as_old && found && (made == -ENOENT || made == 55))
                continue;
            expect(p->name, out, rules[r].name, -rule_errno(r));
        }
        // What no rule names is let through, and works.
        expect(p->name, out, "pipe", 0);
        expect(p->name, out, "child", 7);
        expect(p->name, out, "unknown", -ENOSYS);
        if (is_x86(p->arch)) {
            expect(p->name, out, "getpgrp", 1);
            expect(p->name, out, "time", 1);
        }
        if (p->arch == AMD64)
            expect(p->name, out, "arch_prctl", 0);

        // And a filter that kills still does.
        status = run(p, 1, 0, as_old ? "mknod" : "mkdir", out, sizeof(out));
        if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSYS) {
            printf("%s: a refused mkdir or mknod gave status %#x, not SIGSYS\n", p->name, status);
            failures_total++;
        }
        result(out, "creat", &found);
        if (!found) {
            printf("%s: was killed before the call the filter kills on\n", p->name);
            failures_total++;
        }
    }
    if (foreign == 0 && !on_aok()) {
        printf("seccomp_foreign: SKIP (no other architecture's program runs here)\n");
        return 0;
    }
    if (failures_total != 0) {
        printf("seccomp_foreign: FAIL (%u)\n", failures_total);
        return 1;
    }
    printf("seccomp_foreign: PASS (%d other architectures)\n", foreign);
    return 0;
}
