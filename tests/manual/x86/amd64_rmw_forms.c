// amd64_rmw_forms -- every kind of read-modify-write of memory: the ALU with
// a register and with an immediate, INC DEC NEG NOT, shifts and rotates,
// SHLD/SHRD, BTS/BTR/BTC and the LOCKed ones, at every width. Each runs on an
// operand inside a page, across two, and on pages that cannot be written or
// read, with every general register loaded.
//
// An instruction that faults must have changed nothing -- registers, flags,
// memory, the first page's part included -- and report a write, though it
// reads first. CMP, TEST and BT only read, and must not ask to write. AOK's
// amd64 JIT looks the address up once, for writing (jit/gadgets-aarch64/
// amd64-mem.h amd64_vrmw_bullshit). What the instructions compute is checked
// by a sum over all results and defined flags that an AMD Ryzen and an Intel
// Core agree on. An (%ebx) operand takes the
// JIT's general path instead of the per-register one.
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#define PAGE 4096u
uint64_t rf_in[17], rf_out[17], rf_save[8];

#define EACH(X) X(rax, 0) X(rcx, 1) X(rdx, 2) X(rbx, 3) X(rbp, 5) X(rsi, 6) X(rdi, 7) \
    X(r8, 8) X(r9, 9) X(r10, 10) X(r11, 11) X(r12, 12) X(r13, 13) X(r14, 14) X(r15, 15)
#define LOAD(r, n) "movq rf_in+8*" #n "(%rip), %" #r "\n\t"
#define STORE(r, n) "movq %" #r ", rf_out+8*" #n "(%rip)\n\t"

struct form { const char *name; int size, reads; unsigned flags; void (*fn)(void); const char *insn, *after; };

#define ALL 0x8d5u      // CF PF AF ZF SF OF
#define LOG 0x8c5u      // AF undefined
#define SH1 0x8c5u      // a shift by one: AF undefined
#define SHN 0x0c5u      // by more: OF too
#define ROT 0x001u      // CF
#define BTF 0x001u

// index, bytes, reads only, the defined flags, the instruction
#define SIZES(X, i, ro, fl, op, src) \
    X(i##0, 1, ro, fl, op "b " src(b) "(%rbx)") X(i##1, 2, ro, fl, op "w " src(w) "(%rbx)") \
    X(i##2, 4, ro, fl, op "l " src(l) "(%rbx)") X(i##3, 8, ro, fl, op "q " src(q) "(%rbx)") \
    X(i##4, 4, ro, fl, op "l " src(l) "(%ebx)") X(i##5, 8, ro, fl, op "q " src(q) "(%r12,%rcx,4)")
#define LOW_b "%dl, "
#define LOW_w "%dx, "
#define LOW_l "%edx, "
#define LOW_q "%rdx, "
#define HIGH_b "%r9b, "
#define HIGH_w "%r9w, "
#define HIGH_l "%r9d, "
#define HIGH_q "%r9, "
#define LOW(s) LOW_##s
#define HIGH(s) HIGH_##s
#define IMM(s) "$0x35, "
#define IMMN(s) "$-3, "
#define ONE(s) "$1, "
#define THREE(s) "$3, "
#define CL(s) "%cl, "
#define NONE(s) ""
#define ALU(X, i, ro, fl, op) SIZES(X, i##0, ro, fl, op, LOW) SIZES(X, i##1, ro, fl, op, HIGH) \
    SIZES(X, i##2, ro, fl, op, IMM) SIZES(X, i##3, ro, fl, op, IMMN)
#define SHIFT(X, i, f1, fn, op) SIZES(X, i##0, 0, f1, op, ONE) SIZES(X, i##1, 0, fn, op, THREE) \
    SIZES(X, i##2, 0, fn, op, CL)
#define WIDE(X, i, ro, fl, op, src) \
    X(i##1, 2, ro, fl, op "w " src(w) "(%rbx)") X(i##2, 4, ro, fl, op "l " src(l) "(%rbx)") \
    X(i##3, 8, ro, fl, op "q " src(q) "(%rbx)") X(i##4, 4, ro, fl, op "l " src(l) "(%ebx)")
#define FORMS(X) \
    ALU(X, 1, 0, ALL, "add") ALU(X, 2, 0, LOG, "or") ALU(X, 3, 0, ALL, "adc") ALU(X, 4, 0, ALL, "sbb") \
    ALU(X, 5, 0, LOG, "and") ALU(X, 6, 0, ALL, "sub") ALU(X, 7, 0, LOG, "xor") ALU(X, 8, 1, ALL, "cmp") \
    SIZES(X, 90, 1, LOG, "test", LOW) SIZES(X, 91, 1, LOG, "test", HIGH) SIZES(X, 92, 1, LOG, "test", IMM) \
    SIZES(X, 93, 0, ALL, "inc", NONE) SIZES(X, 94, 0, ALL, "dec", NONE) SIZES(X, 95, 0, ALL, "neg", NONE) \
    SIZES(X, 96, 0, ALL, "not", NONE) \
    SHIFT(X, 10, SH1, SHN, "shl") SHIFT(X, 11, SH1, SHN, "shr") SHIFT(X, 12, SH1, SHN, "sar") \
    SHIFT(X, 13, ROT, ROT, "rol") SHIFT(X, 14, ROT, ROT, "ror") SHIFT(X, 15, ROT, ROT, "rcl") \
    SHIFT(X, 16, ROT, ROT, "rcr") \
    WIDE(X, 170, 0, SHN, "shld", THREE_LOW) WIDE(X, 171, 0, SHN, "shrd", CL_HIGH) \
    WIDE(X, 180, 0, BTF, "bts", THREE) WIDE(X, 181, 0, BTF, "btr", THREE) WIDE(X, 182, 0, BTF, "btc", THREE) \
    WIDE(X, 183, 0, BTF, "bts", SMALL) WIDE(X, 184, 0, BTF, "btr", SMALL) WIDE(X, 185, 1, BTF, "bt", THREE) \
    WIDE(X, 190, 0, ALL, "lock; add", LOW) WIDE(X, 191, 0, LOG, "lock; or", IMM) \
    WIDE(X, 192, 0, ALL, "lock; sub", HIGH) WIDE(X, 193, 0, ALL, "lock; inc", NONE) \
    WIDE(X, 194, 0, BTF, "lock; bts", THREE)
#define SMALL_w "%cx, "
#define SMALL_l "%ecx, "
#define SMALL_q "%rcx, "
#define SMALL(s) SMALL_##s
#define THREE_LOW(s) "$3, " LOW_##s
#define CL_HIGH(s) "%cl, " HIGH_##s

#define FN(i, size, ro, fl, ins) FN_(i, ins)
#define FN_(i, ins) \
    __asm__(".text\nrf_fn_" #i ":\n\t" \
            "movq %rbx, rf_save(%rip)\n\tmovq %rbp, rf_save+8(%rip)\n\tmovq %r12, rf_save+16(%rip)\n\t" \
            "movq %r13, rf_save+24(%rip)\n\tmovq %r14, rf_save+32(%rip)\n\tmovq %r15, rf_save+40(%rip)\n\t" \
            "pushq rf_in+128(%rip)\n\tpopfq\n\t" EACH(LOAD) \
            "rf_insn_" #i ": " ins "\nrf_after_" #i ":\n\t" EACH(STORE) "pushfq\n\tpopq rf_out+128(%rip)\n\t" \
            "movq rf_save(%rip), %rbx\n\tmovq rf_save+8(%rip), %rbp\n\tmovq rf_save+16(%rip), %r12\n\t" \
            "movq rf_save+24(%rip), %r13\n\tmovq rf_save+32(%rip), %r14\n\tmovq rf_save+40(%rip), %r15\n\tret\n"); \
    void rf_fn_##i(void); extern const char rf_insn_##i[], rf_after_##i[];
FORMS(FN)
#define ROW(i, size, ro, fl, ins) {ins, size, ro, fl, rf_fn_##i, rf_insn_##i, rf_after_##i},
static const struct form forms[] = {FORMS(ROW)};

static const struct form *cur;
static volatile int faulted;
static uint64_t f_regs[16], f_flags, f_addr, f_err;
static void on_segv(int sig, siginfo_t *si, void *ctx) {
    static const int g[16] = {REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI,
        REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15};
    ucontext_t *uc = ctx;
    if (cur == NULL || uc->uc_mcontext.gregs[REG_RIP] != (greg_t) (uintptr_t) cur->insn) {
        static const char m[] = "amd64_rmw_forms: FAIL (a fault somewhere else)\n";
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

static unsigned long checks, bad, faults;
static uint64_t sum = 0xcbf29ce484222325ull, rs = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static void add(uint64_t v) { sum = (sum ^ v) * 0x100000001b3ull; sum ^= sum >> 29; }
static void check(const char *what, uint64_t got, uint64_t want) {
    checks++;
    if (got != want && bad++ < 40)
        printf("FAIL %s, %s: %#llx, want %#llx\n", cur->name, what, (unsigned long long) got, (unsigned long long) want);
}

static void run(const struct form *f, uint8_t *data, uint8_t *where, int prot, int zero) {
    uint8_t *second = data + PAGE;
    uint8_t before[16];
    for (int r = 0; r < 16; r++)
        rf_in[r] = rnd();
    rf_in[1] = zero ? 0 : 1 + rnd() % 7;                        // rcx: a count, a bit, an index
    rf_in[3] = (uint64_t) (uintptr_t) where;                    // rbx, and r12 + rcx * 4
    rf_in[12] = (uint64_t) (uintptr_t) where - 4 * rf_in[1];
    rf_in[16] = 0x202 | (rnd() & ALL);
    for (int i = 0; i < 16; i++)
        where[i - 4] = before[i] = (uint8_t) rnd();
    cur = f;
    if (prot != (PROT_READ | PROT_WRITE))
        mprotect(second, PAGE, prot);
    faulted = 0;
    f->fn();
    if (prot != (PROT_READ | PROT_WRITE))
        mprotect(second, PAGE, PROT_READ | PROT_WRITE);
    int touches = where + f->size > second && where < second + PAGE;
    int must = touches && (prot == PROT_NONE || (prot == PROT_READ && !f->reads));
    check("faulted", (uint64_t) faulted, (uint64_t) must);
    for (int r = 0; r < 16; r++)
        if (r != 4)
            check("a register", rf_out[r], rf_in[r]);
    if (must || f->reads)
        check("memory it must not change", (uint64_t) memcmp(where - 4, before, 16), 0);
    if (!must) {
        check("bytes around it", (uint64_t) (memcmp(where - 4, before, 4) |
                memcmp(where + f->size, before + 4 + f->size, (size_t) (12 - f->size))), 0);
        uint64_t got = 0;
        memcpy(&got, where, (size_t) f->size);
        unsigned fl = f->flags;
        if (zero && strstr(f->name, "%cl"))
            fl = ALL;                                           // a count of 0 changes none
        add(got);
        add(rf_out[16] & fl);
        return;
    }
    faults++;
    for (int r = 0; r < 16; r++)
        if (r != 4)
            check("a register in the handler", f_regs[r], rf_in[r]);
    check("flags in the handler", f_flags & ALL, rf_in[16] & ALL);
    check("flags after the fault", rf_out[16] & ALL, rf_in[16] & ALL);
    check("fault address", f_addr, (uint64_t) (uintptr_t) (where < second ? second : where));
    check("error code's write bit", f_err & 2, f->reads ? 0 : 2);
}

int main(void) {
    static const int prots[] = {PROT_READ | PROT_WRITE, PROT_READ, PROT_NONE};
    uint8_t *data = mmap(NULL, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (data == MAP_FAILED || (uintptr_t) data + 3 * PAGE > 0xffffffffu) {
        printf("amd64_rmw_forms: FAIL (no memory below 4 GB)\n");
        return 1;
    }
    struct sigaction sa = {.sa_sigaction = on_segv, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, NULL);
    const unsigned n = sizeof(forms) / sizeof(forms[0]);
    for (unsigned i = 0; i < n; i++) {
        const struct form *f = &forms[i];
        int locked = strstr(f->name, "lock") != NULL;
        for (int rep = 0; rep < 8; rep++) {
            int zero = rep == 7;
            // (a LOCK that crosses pages is a split lock, which a kernel may refuse)
            for (int k = 0; k < 3; k++) {
                if (f->size > 1 && !locked)
                    run(f, data, data + PAGE - 1 - (rnd() % (unsigned) (f->size - 1)), prots[k], zero);
                run(f, data, data + PAGE + 64 + 8 * (rnd() & 0xff), prots[k], zero);
            }
        }
    }
    const uint64_t want = 0xa62eee09156ccfdull;
    checks++;
    if (sum != want) {
        printf("FAIL the results and flags: sum %#llx, want %#llx\n", (unsigned long long) sum, (unsigned long long) want);
        bad++;
    }
    printf("amd64_rmw_forms: %s (%u instructions, %lu faults, %lu checks, %lu mismatches)\n", bad ? "FAIL" : "PASS",
            n, faults, checks, bad);
    return bad != 0;
}
