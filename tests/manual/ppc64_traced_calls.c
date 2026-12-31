// What a tracer and a seccomp filter see of the ppc64 calls that AOK turns
// into others: ipc and _llseek, by which musl makes every System V IPC call
// and every lseek, and fcntl(F_GETFL), whose flags are powerpc's own. They must
// see the call as the program made it and its answer as the program gets it,
// and what a tracer writes to an argument register at the exit stays.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#if !defined(__powerpc64__)
int main(int argc, char **argv) {
    test_init(argc, argv);
    printf("ppc64_traced_calls: SKIP (powerpc only)\n");
    return 0;
}
#else

#define NR_IPC 117
#define NR_LLSEEK 140
#define SHMAT 21
#define SHMGET 23
#define SEMCTL 3

struct answer { uint64_t r[9]; uint64_t cr; };  // r0, r3-r8 in 3..8, after `sc`

static struct answer call(long nr, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    register uint64_t r0 __asm__("r0") = nr, r3 __asm__("r3") = a, r4 __asm__("r4") = b, r5 __asm__("r5") = c;
    register uint64_t r6 __asm__("r6") = d, r7 __asm__("r7") = e, r8 __asm__("r8") = f;
    uint64_t cr;
    __asm__ volatile("sc; mfcr %7" : "+r"(r0), "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7), "+r"(r8), "=&r"(cr)
        : : "r9", "r10", "r11", "r12", "cr0", "ctr", "memory");
    return (struct answer) {{r0, 0, 0, r3, r4, r5, r6, r7, r8}, cr >> 28 & 1};
}

static uint64_t attached, where;        // what the calls store
static int shm, file, dir;

static void traced_child(void) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    call(NR_IPC, SHMAT, shm, 0, (uint64_t) &attached, 0, 0x88);
    struct answer a = call(NR_LLSEEK, file, 1, 0x2345, (uint64_t) &where, SEEK_SET, 0x99);
    int changed = a.r[8] == 0x7777 && a.r[4] == 1;
    a = call(SYS_fcntl, dir, F_GETFL, 0, 0, 0, 0);
    call(NR_IPC, 99, 1, 2, 3, 4, 5);
    _exit(!changed ? 1 : attached == 0 || *(volatile int *) attached != 0x1234 ? 2 :
        where != 0x100002345ULL ? 3 : (a.r[3] & O_DIRECTORY) == 0 ? 4 : 42);
}

// The next stop's registers: r0-r8 in [0..8], CCR in [38].
static int stop(pid_t pid, uint64_t regs[48]) {
    int status;
    ptrace(PTRACE_SYSCALL, pid, 0, 0);
    if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status))
        return 0;
    struct iovec io = {regs, 48 * sizeof(regs[0])};
    return ptrace(PTRACE_GETREGSET, pid, (void *) 1, &io) == 0;
}

static void check_tracer(void) {
    uint64_t in[48], out[48];
    int status;
    pid_t pid = fork();
    if (pid == 0)
        traced_child();
    waitpid(pid, &status, 0);
    // raise may have a call or two of its own left
    do {
        if (!stop(pid, in)) {
            test_check(0, "no ipc call was seen");
            return;
        }
    } while (in[0] != NR_IPC);
    test_check(in[3] == SHMAT && in[4] == (uint64_t) shm && in[6] == (uint64_t) &attached && in[7] == 0 && in[8] == 0x88,
        "ipc(SHMAT) going in: r0 %llu, r3 %llu, r4 %llu", (unsigned long long) in[0], (unsigned long long) in[3], (unsigned long long) in[4]);
    stop(pid, out);
    test_check(out[0] == NR_IPC && out[3] == 0 && out[4] == in[4] && out[6] == in[6] && out[8] == 0x88 && !(out[38] >> 28 & 1),
        "and coming out: r0 %llu, r3 %#llx, r4 %llu", (unsigned long long) out[0], (unsigned long long) out[3], (unsigned long long) out[4]);
    long at = ptrace(PTRACE_PEEKDATA, pid, &attached, 0);
    test_check(at != 0 && at != -1, "the address is in memory by then: %#lx", at);

    stop(pid, in);
    test_check(in[0] == NR_LLSEEK && in[3] == (uint64_t) file && in[4] == 1 && in[5] == 0x2345 && in[6] == (uint64_t) &where && in[7] == SEEK_SET,
        "_llseek going in: r0 %llu, r4 %#llx, r5 %#llx", (unsigned long long) in[0], (unsigned long long) in[4], (unsigned long long) in[5]);
    stop(pid, out);
    test_check(out[0] == NR_LLSEEK && out[3] == 0 && out[4] == 1 && out[5] == 0x2345,
        "and coming out: r3 %#llx, r4 %#llx", (unsigned long long) out[3], (unsigned long long) out[4]);
    test_check(ptrace(PTRACE_PEEKDATA, pid, &where, 0) == 0x100002345L, "the offset is in memory by then");
    out[8] = 0x7777;
    struct iovec io = {out, sizeof(out)};
    test_check(ptrace(PTRACE_SETREGSET, pid, (void *) 1, &io) == 0, "r8 is set at the exit");

    stop(pid, in);
    stop(pid, out);
    test_check(in[0] == SYS_fcntl && (out[3] & O_DIRECTORY) != 0, "fcntl(F_GETFL) coming out: %#llx", (unsigned long long) out[3]);

    stop(pid, in);
    stop(pid, out);
    test_check(in[0] == NR_IPC && in[3] == 99 && out[0] == NR_IPC && out[3] == ENOSYS && (out[38] >> 28 & 1),
        "an ipc call there is not: r3 %llu", (unsigned long long) out[3]);
    // and one with no number at all has an exit too: the next stop is exit_group's entry
    stop(pid, in);
    test_check(in[0] == SYS_exit_group || in[0] == SYS_exit, "the stops are in step: r0 %llu", (unsigned long long) in[0]);
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &status, 0);
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 42, "the program got what the tracer saw: %#x", status);
}

// A filter that refuses `nr`, with errno 77.
static int refuse(int nr) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 77),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {4, f};
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p) == 0;
}

static void check_filter(void) {
    static const struct { int refused; const char *name; } c[] = {
        {NR_IPC, "ipc"}, {NR_LLSEEK, "_llseek"}, {395, "shmget"}, {SYS_lseek, "lseek"}};
    for (int i = 0; i < 4; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            if (!refuse(c[i].refused))
                _exit(1);
            struct answer a = call(NR_IPC, SHMGET, IPC_PRIVATE, 4096, 0600, 0, 0);
            struct answer b = call(NR_LLSEEK, file, 0, 5, (uint64_t) &where, SEEK_SET, 0);
            if (!a.cr)
                call(NR_IPC, 24, a.r[3], IPC_RMID, 0, 0, 0);
            int no_ipc = a.cr && a.r[3] == 77, no_seek = b.cr && b.r[3] == 77;
            _exit(no_ipc == (c[i].refused == NR_IPC) && no_seek == (c[i].refused == NR_LLSEEK) ? 42 : 2);
        }
        int status;
        waitpid(pid, &status, 0);
        test_check(WIFEXITED(status) && WEXITSTATUS(status) == 42, "a filter that refuses %s: %#x", c[i].name, status);
    }
}

static void check_errors(void) {
    struct answer a = call(NR_IPC, SEMCTL, 0, 0, 0, 0, 0);
    test_check(a.cr && a.r[3] == EINVAL, "ipc(SEMCTL) with no argument: %llu", (unsigned long long) a.r[3]);
    a = call(NR_IPC, SEMCTL, 0, 0, 0, 16, 0);
    test_check(a.cr && a.r[3] == EFAULT, "and one that cannot be read: %llu", (unsigned long long) a.r[3]);
    a = call(NR_IPC, 1 << 16 | SHMAT, shm, 0, (uint64_t) &attached, 0, 0);
    test_check(a.cr && a.r[3] == EINVAL, "ipc(SHMAT) of version 1: %llu", (unsigned long long) a.r[3]);
    a = call(NR_LLSEEK, file, 0, 9, 16, SEEK_SET, 0);
    test_check(a.cr && a.r[3] == EFAULT, "_llseek with nowhere to put the offset: %llu", (unsigned long long) a.r[3]);
    a = call(NR_LLSEEK, 999, 0, 9, (uint64_t) &where, SEEK_SET, 0);
    test_check(a.cr && a.r[3] == EBADF, "_llseek of no file: %llu", (unsigned long long) a.r[3]);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    char name[] = "/tmp/ppc64_traced.XXXXXX";
    file = mkstemp(name);
    unlink(name);
    dir = open("/", O_RDONLY | O_DIRECTORY);
    shm = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    int *p = shmat(shm, NULL, 0);
    test_check(file >= 0 && dir >= 0 && shm >= 0 && p != (void *) -1, "a file, a directory and a segment");
    if (failures_total == 0) {
        *p = 0x1234;
        check_errors();
        check_tracer();
        check_filter();
    }
    shmctl(shm, IPC_RMID, NULL);
    return finish_suite("ppc64_traced_calls");
}
#endif
