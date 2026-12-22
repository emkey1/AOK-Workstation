// amd64_rmw_reg -- ADD and SUB [mem], r32/r64 with every source register,
// every base register, rip-relative and indexed addresses, inside a page and
// across two, with the flags read afterwards and with them overwritten, and
// with the operand on a page that cannot be written or read.
//
// AOK's amd64 JIT has a gadget for each source and base (math.S amd64_srr)
// that works on the registers it caches, looks the address up once, for
// writing, and sets the flags only after the store. So: the result, all six
// flags and every other register must be right, and an instruction that
// faults must change nothing -- registers, flags, memory -- and report a
// write. The code is generated here. rsp is a base in one hand-written case.
// Passes on an AMD Ryzen and an Intel Core.
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define ARITH 0x8d5u    // CF PF AF ZF SF OF
#define PAGE 4096u

static uint8_t *code, *p;           // below 4 GB: the code, and where it grows
static uint64_t *in, *out;          // r0..r15, [16] the flags
static uint8_t *data;               // three pages
static unsigned long checks, bad, faults;
static uint64_t rs = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static void b1(unsigned v) { *p++ = (uint8_t) v; }
static void b4(uint32_t v) { memcpy(p, &v, 4); p += 4; }
static void mov_abs(int store, int r, const void *a) {      // mov r <-> [a]
    b1(0x48 | (r >> 3) << 2); b1(store ? 0x89 : 0x8b); b1(4 | (r & 7) << 3); b1(0x25);
    b4((uint32_t) (uintptr_t) a);
}

struct stub { uint8_t *start, *insn, *after; int sub, wide, src, base, index, scale, dead; int32_t disp; uint8_t *target; };

// base 16 is rip-relative (to target), index -1 none
static void emit(struct stub *s) {
    static const uint8_t save[] = {0x53, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57};
    static const uint8_t rest[] = {0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5d, 0x5b, 0xc3};
    s->start = p;
    memcpy(p, save, sizeof(save)); p += sizeof(save);
    b1(0xff); b1(0x34); b1(0x25); b4((uint32_t) (uintptr_t) &in[16]);   // push flags; popfq
    b1(0x9d);
    for (int r = 0; r < 16; r++)
        if (r != 4)
            mov_abs(0, r, &in[r]);
    s->insn = p;
    int b = s->base == 16 ? 0 : s->base, x = s->index < 0 ? 0 : s->index;
    unsigned rex = (s->wide ? 8 : 0) | (s->src >> 3) << 2 | (x >> 3) << 1 | b >> 3;
    if (rex)
        b1(0x40 | rex);
    b1(s->sub ? 0x29 : 0x01);
    if (s->base == 16) {
        b1((s->src & 7) << 3 | 5);
        b4((uint32_t) (s->target - (p + 4)));
    } else {
        if (s->index >= 0 || (b & 7) == 4) {
            b1(0x80 | (s->src & 7) << 3 | 4);
            b1((s->index < 0 ? 0 : s->scale << 6) | (s->index < 0 ? 4 : x & 7) << 3 | (b & 7));
        } else {
            b1(0x80 | (s->src & 7) << 3 | (b & 7));
        }
        b4((uint32_t) s->disp);
    }
    s->after = p;
    if (s->dead) {
        b1(0x48); b1(0x85); b1(0xc0);               // test rax, rax
    }
    for (int r = 0; r < 16; r++)
        if (r != 4)
            mov_abs(1, r, &out[r]);
    b1(0x9c); b1(0x8f); b1(0x04); b1(0x25); b4((uint32_t) (uintptr_t) &out[16]);    // pushfq; pop
    memcpy(p, rest, sizeof(rest)); p += sizeof(rest);
}

static struct stub *cur;
static volatile int faulted;
static uint64_t f_regs[16], f_flags, f_addr, f_err;
static void on_segv(int sig, siginfo_t *si, void *ctx) {
    static const int g[16] = {REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI,
        REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15};
    ucontext_t *uc = ctx;
    if (cur == NULL || uc->uc_mcontext.gregs[REG_RIP] != (greg_t) (uintptr_t) cur->insn) {
        static const char m[] = "amd64_rmw_reg: FAIL (a fault somewhere else)\n";
        (void) !write(1, m, sizeof(m) - 1);
        _exit(1);
    }
    (void) sig;
    for (int r = 0; r < 16; r++)
        f_regs[r] = (uint64_t) uc->uc_mcontext.gregs[g[r]];
    f_flags = (uint64_t) uc->uc_mcontext.gregs[REG_EFL];
    f_err = (uint64_t) uc->uc_mcontext.gregs[REG_ERR];
    f_addr = (uint64_t) (uintptr_t) si->si_addr;
    faulted = 1;
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t) (uintptr_t) cur->after;
}

static void check(const struct stub *s, const char *what, uint64_t got, uint64_t want) {
    checks++;
    if (got != want && bad++ < 40)
        printf("FAIL %s%d src %d base %d index %d dead %d, %s: %#llx, want %#llx\n", s->sub ? "sub" : "add",
                s->wide ? 64 : 32, s->src, s->base, s->index, s->dead, what, (unsigned long long) got,
                (unsigned long long) want);
}

static uint64_t model(int sub, int wide, uint64_t a, uint64_t b, uint64_t *fl) {
    uint64_t m = wide ? ~0ull : 0xffffffffull, sb = wide ? 1ull << 63 : 1ull << 31;
    a &= m; b &= m;
    uint64_t r = (sub ? a - b : a + b) & m;
    int cf = sub ? a < b : r < a, of = sub ? ((a ^ b) & (a ^ r) & sb) != 0 : (~(a ^ b) & (a ^ r) & sb) != 0;
    *fl = (uint64_t) (cf | (__builtin_parity((unsigned) r & 0xff) ? 0 : 4) | (int) ((a ^ b ^ r) & 0x10) |
            (r == 0 ? 0x40 : 0) | (r & sb ? 0x80 : 0) | (of ? 0x800 : 0));
    return r;
}

// where: the operand; prot: of the second data page
static void run(struct stub *s, uint8_t *where, int prot) {
    int n = s->wide ? 8 : 4;
    if (s->base == 16)
        where = s->target;
    for (int r = 0; r < 16; r++)
        in[r] = rnd() >> (rnd() & 31);
    in[4] = 0;
    in[16] = 0x202 | (rnd() & ARITH);
    if (s->index >= 0 && s->index != s->base)
        in[s->index] = rnd() & 0xffff;
    if (s->base != 16) {
        uint64_t a = (uint64_t) (uintptr_t) where - (uint64_t) (int64_t) s->disp;
        in[s->base] = s->index >= 0 ? a - (in[s->index] << s->scale) : a;
    }
    uint64_t old = rnd(), src = in[s->src], fl, got = 0;
    if ((rnd() & 7) == 0)
        old = s->sub ? src : 0 - src;               // a zero result
    memcpy(where, &old, 8);
    uint8_t before[8];
    memcpy(before, where, 8);
    uint64_t want = model(s->sub, s->wide, old, src, &fl);
    uint8_t *second = data + PAGE;
    if (prot != (PROT_READ | PROT_WRITE))
        mprotect(second, PAGE, prot);
    faulted = 0;
    memset(out, 0, 17 * 8);
    cur = s;
    ((void (*)(void)) (uintptr_t) s->start)();
    cur = NULL;
    if (prot != (PROT_READ | PROT_WRITE))
        mprotect(second, PAGE, PROT_READ | PROT_WRITE);
    int must = prot != (PROT_READ | PROT_WRITE) && where + n > second && where < second + PAGE;
    check(s, "faulted", (uint64_t) faulted, (uint64_t) must);
    for (int r = 0; r < 16; r++)
        if (r != 4)
            check(s, "a register", out[r], in[r]);
    if (must) {
        faults++;
        for (int r = 0; r < 16; r++)
            if (r != 4)
                check(s, "a register in the handler", f_regs[r], in[r]);
        check(s, "flags in the handler", f_flags & ARITH, in[16] & ARITH);
        check(s, "fault address", f_addr, (uint64_t) (uintptr_t) (where < second ? second : where));
        check(s, "error code's write bit", f_err & 2, 2);
        if (!s->dead)
            check(s, "flags after the fault", out[16] & ARITH, in[16] & ARITH);
        check(s, "memory after a fault", (uint64_t) memcmp(where, before, 8), 0);
        return;
    }
    memcpy(&got, where, (size_t) n);
    check(s, "result", got, want);
    check(s, "bytes after it", (uint64_t) memcmp(where + n, before + n, (size_t) (8 - n)), 0);
    if (!s->dead)
        check(s, "flags", out[16] & ARITH, fl);
}

static struct stub stubs[2 * 2 * 15 * 2 * 20];

int main(void) {
    size_t code_len = 1 << 20;
    uint8_t *low = mmap(NULL, code_len + 5 * PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (low == MAP_FAILED || (uintptr_t) low + code_len + 5 * PAGE > 0x7fffffff) {
        printf("amd64_rmw_reg: FAIL (no memory below 2 GB)\n");
        return 1;
    }
    in = (uint64_t *) low;
    out = in + 32;
    data = low + PAGE;
    code = p = low + 5 * PAGE;
    struct sigaction sa = {.sa_sigaction = on_segv, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, NULL);

    unsigned n = 0;
    for (int form = 0; form < 4; form++)
        for (int src = 0; src < 16; src++)
            for (int dead = 0; dead < 2 && src != 4; dead++)
                for (int base = 0; base < 21; base++) {
                    if (base == 4)
                        continue;
                    struct stub *s = &stubs[n++];
                    *s = (struct stub) {.sub = form & 1, .wide = form >> 1, .src = src, .base = base, .index = -1,
                        .dead = dead, .disp = (int32_t) (rnd() & 0xffffff) - 0x800000};
                    if (base >= 17) {               // indexed, two of the registers at random
                        do {
                            s->base = (int) (rnd() & 15);
                            s->index = (int) (rnd() & 15);
                        } while (s->base == 4 || s->index == 4 || s->base == s->index);
                        s->scale = base - 17;
                    }
                    // rip-relative: at the end of the first page, on and across it
                    s->target = data + PAGE - 8 + (rnd() % 12);
                    emit(s);
                    if (p + 512 > low + code_len + 5 * PAGE) {
                        printf("amd64_rmw_reg: FAIL (out of code space)\n");
                        return 1;
                    }
                }
    static const int prots[] = {PROT_READ | PROT_WRITE, PROT_READ, PROT_NONE};
    for (unsigned i = 0; i < n; i++) {
        run(&stubs[i], data + 64 + (rnd() & 0x7ff), prots[0]);
        for (int k = 0; k < 3; k++) {
            run(&stubs[i], data + PAGE - 1 - (rnd() % (stubs[i].wide ? 7 : 3)), prots[k]);   // across
            if (k == 0 || i % 7 == 0)
                run(&stubs[i], data + PAGE + 64 + (rnd() & 0x7ff), prots[k]);
        }
    }
    // rsp as the base, and a source next to it
    uint64_t t = 0;
    __asm__("sub $256, %%rsp\n\tmovq $100, 8(%%rsp)\n\tmov $7, %%eax\n\taddq %%rax, 8(%%rsp)\n\t"
            "mov $3, %%r9d\n\tsubl %%r9d, 8(%%rsp)\n\tmovq 8(%%rsp), %0\n\tadd $256, %%rsp" : "=r"(t)
            :: "rax", "r9", "cc", "memory");
    check(&stubs[0], "through rsp", t, 104);
    // a page shared with a child after fork: each side's write is its own
    memset(data, 0, 3 * PAGE);
    pid_t pid = fork();
    if (pid == 0) {
        __asm__ volatile("addq %0, (%1)" :: "r"(5ull), "r"(data) : "cc", "memory");
        _exit(*(volatile uint64_t *) data == 5 ? 0 : 1);
    }
    int st = -1;
    waitpid(pid, &st, 0);
    check(&stubs[0], "child after fork", (uint64_t) st, 0);
    check(&stubs[0], "parent after fork", *(volatile uint64_t *) data, 0);
    __asm__ volatile("subq %0, (%1)" :: "r"(1ull), "r"(data) : "cc", "memory");
    check(&stubs[0], "parent's own write", *(volatile uint64_t *) data, ~0ull);
    printf("amd64_rmw_reg: %s (%u instructions, %lu faults, %lu checks, %lu mismatches)\n", bad ? "FAIL" : "PASS",
            n, faults, checks, bad);
    return bad != 0;
}
