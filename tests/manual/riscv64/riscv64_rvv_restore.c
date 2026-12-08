// riscv64_rvv_restore.c -- vector control state that comes back from memory
// is state a vsetvl could have left. Linux puts vl and vtype back with a
// vsetvl instruction, at sigreturn and after a tracer's PTRACE_SETREGSET, so
// the processor applies its own rule whatever the frame or the tracer said:
// vl is at most VLMAX, a vtype that is not legal reads back as vill with vl
// 0, and vstart keeps the bits a VLEN of 128 has. This reads the CSRs after
// each and checks that rule; it runs no vector instruction on the result.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef NT_RISCV_VECTOR
#define NT_RISCV_VECTOR 0x901
#endif

struct vctl { unsigned long vstart, vl, vtype, vcsr, vlenb; };

static int fails;
#define CHECK(cond, ...) do { if (!(cond)) { fails++; printf("  FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

// what the handler writes into the frame's V record, and whether it found one
static unsigned long set_vl, set_vtype, set_vstart;
static int saw_magic;

static void handler(int sig, siginfo_t *si, void *uc_) {
    ucontext_t *uc = uc_;
    uint32_t *hdr = (uint32_t *) ((char *) &uc->uc_mcontext + sizeof(uc->uc_mcontext) - 8);
    saw_magic = hdr[0] == 0x53465457;
    if (!saw_magic)
        return;
    struct vctl *v = (struct vctl *) (hdr + 2);
    v->vl = set_vl;
    v->vtype = set_vtype;
    v->vstart = set_vstart;
}

// Take a signal with e32/m1 state live (VLMAX 4), let the handler rewrite
// the record, and read the three CSRs straight after the return.
static void through_a_frame(unsigned long vl, unsigned long vtype, unsigned long vstart, struct vctl *got) {
    set_vl = vl; set_vtype = vtype; set_vstart = vstart;
    saw_magic = 0;
    register long a0 __asm__("a0") = getpid();
    unsigned long rvl, rvt, rvs;
    __asm__ volatile(".option push\n.option arch, +v\n"
                     "vsetivli zero, 4, e32, m1, ta, ma\n"
                     "li a1, %[sig]\n li a7, 129\n ecall\n"   // kill(getpid(), SIGUSR1)
                     "csrr %[vs], vstart\n csrr %[vl], vl\n csrr %[vt], vtype\n"
                     "vsetivli zero, 4, e32, m1, ta, ma\n.option pop"
                     : [vl] "=&r"(rvl), [vt] "=&r"(rvt), [vs] "=&r"(rvs), "+r"(a0)
                     : [sig] "i"(SIGUSR1)
                     : "a1", "a7", "memory");
    got->vl = rvl; got->vtype = rvt; got->vstart = rvs;
}

static void signal_cases(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    struct vctl g;

    // a frame left alone comes back as it was
    through_a_frame(4, 0xd0, 0, &g);
    CHECK(saw_magic, "no V record in the signal frame");
    CHECK(g.vl == 4 && g.vtype == 0xd0 && g.vstart == 0, "untouched frame: vl %lu vtype %#lx vstart %lu", g.vl, g.vtype, g.vstart);

    // a smaller vl and another legal vtype are taken: e8/m2, VLMAX 32
    through_a_frame(20, 0xc1, 0, &g);
    CHECK(g.vl == 20 && g.vtype == 0xc1, "legal rewrite: vl %lu vtype %#lx, want 20 0xc1", g.vl, g.vtype);

    // vl over VLMAX: vsetvl gives at most VLMAX (e32/m1: 4; e8/m8: 128)
    through_a_frame(4096, 0xd0, 0, &g);
    CHECK(g.vl <= 4 && g.vtype == 0xd0, "vl 4096 at e32/m1: vl %lu vtype %#lx", g.vl, g.vtype);
    through_a_frame(~0ul, 0xc3, 0, &g);
    CHECK(g.vl <= 128 && g.vtype == 0xc3, "vl ~0 at e8/m8: vl %lu vtype %#lx", g.vl, g.vtype);

    // a vtype that is not legal: vill, and vl 0
    static const unsigned long bad[] = {0x104, 0xe0, 0x100, 0xdf, 1ul << 62};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        through_a_frame(4, bad[i], 0, &g);
        CHECK(g.vl == 0 && g.vtype == 1ul << 63, "vtype %#lx: vl %lu vtype %#lx, want 0 and vill", bad[i], g.vl, g.vtype);
    }

    // vstart keeps log2(VLEN) bits
    through_a_frame(4, 0xd0, 5000, &g);
    CHECK(g.vstart < 128, "vstart 5000: reads %lu", g.vstart);
}

struct vstate { struct vctl c; uint8_t v[32 * 16]; };

// The tracer's side: what SETREGSET is given either is refused or reads back
// (GETREGSET) as legal state.
static void ptrace_case(const char *what, unsigned long vl, unsigned long vtype, unsigned long vlmax, int legal) {
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        __asm__ volatile(".option push\n.option arch, +v\n vsetivli zero, 4, e32, m1, ta, ma\n.option pop");
        raise(SIGSTOP);
        _exit(0);
    }
    int st;
    waitpid(pid, &st, 0);
    struct vstate vs;
    struct iovec iov = {&vs, sizeof(vs)};
    long r = ptrace(PTRACE_GETREGSET, pid, (void *) NT_RISCV_VECTOR, &iov);
    CHECK(r == 0 && vs.c.vl == 4, "%s: GETREGSET %ld vl %lu", what, r, vs.c.vl);
    vs.c.vl = vl;
    vs.c.vtype = vtype;
    iov.iov_len = sizeof(vs);
    errno = 0;
    r = ptrace(PTRACE_SETREGSET, pid, (void *) NT_RISCV_VECTOR, &iov);
    if (legal)
        CHECK(r == 0, "%s: SETREGSET of legal state failed, errno %d", what, errno);
    else
        CHECK(r == 0 || errno == EINVAL, "%s: SETREGSET errno %d", what, errno);
    struct vstate back;
    iov = (struct iovec) {&back, sizeof(back)};
    r = ptrace(PTRACE_GETREGSET, pid, (void *) NT_RISCV_VECTOR, &iov);
    CHECK(r == 0, "%s: second GETREGSET failed", what);
    if (legal)
        CHECK(back.c.vl == vl && back.c.vtype == vtype, "%s: read back vl %lu vtype %#lx", what, back.c.vl, back.c.vtype);
    else if (back.c.vtype >> 63)
        CHECK(back.c.vl == 0, "%s: vill with vl %lu", what, back.c.vl);
    else
        CHECK(back.c.vl <= vlmax, "%s: read back vl %lu over VLMAX %lu (vtype %#lx)", what, back.c.vl, vlmax, back.c.vtype);
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s: child status %#x", what, st);
}

int main(void) {
    signal_cases();
    ptrace_case("legal e8/m2 vl 20", 20, 0xc1, 32, 1);
    ptrace_case("vl 4096 at e32/m1", 4096, 0xd0, 4, 0);
    ptrace_case("vl ~0 at e8/m8", ~0ul, 0xc3, 128, 0);
    ptrace_case("vtype 0x104", 4, 0x104, 0, 0);
    printf("riscv64_rvv_restore: %s (%d failed)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
