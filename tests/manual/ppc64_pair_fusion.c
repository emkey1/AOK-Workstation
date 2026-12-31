// ppc64_pair_fusion.c -- two instructions that follow each other do what they
// do apart.
//
// Under the ppc64 JIT many such pairs run as one gadget, the second taking the
// first one's result from a host register (jit/guest-ppc64/frag.h, pairs.h;
// the "fuse2" and "fwd" bits of /proc/ish/ppc64_jit_fuse). Here every
// instruction that takes part is followed by every other, with registers,
// immediates and values at random, and the two are run twice: one right after
// the other, and with a nop between them, which AOK does not fuse across. The
// registers, the condition register, LR, CTR and memory must come out the
// same; and when one of the two faults, so must the signal's address, the
// address of the instruction, and the registers it finds.
//
// With -h it prints a hash of every result: under qemu-ppc64le the same
// binary gives the same one.
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include "test_common.h"

#if !defined(__powerpc64__)
int main(int argc, char **argv) {
    test_init(argc, argv);
    printf("ppc64_pair_fusion: SKIP (powerpc only)\n");
    return 0;
}
#else

// What a run starts from and leaves: r4 to r9, and the rest.
struct state {
    uint64_t r[6], cr, lr, ctr, saved_lr;
};
enum { CR = 48, LR = 56, CTR = 64, SAVED = 72 };
// What came of one.
struct result {
    struct state s;
    uint64_t sig, addr;
    uint64_t where; // the instruction the signal hit
    unsigned char mem[1024];
};

#define CODE_AT ((uint32_t *) 0x40000000)
#define DATA_AT ((unsigned char *) 0x50000000)
#define DATA_SIZE 0x40000
#define SLOT 40     // words of code a run has

static uint64_t seed = 88172645463325252ull;
static uint64_t rnd(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed * 2685821657736338717ull;
}
static unsigned reg(void) {
    return 4 + (unsigned) (rnd() % 6);
}

// ---- the instructions ----------------------------------------------------------
enum kind { RRR, LOGIC, LOGIC1, ARITH1, IMM, RLD, RLW, CMP, CMPI, MEMD, MEMDS, MEMX, TOSPR, FROMSPR, LI, BRANCH };
struct op {
    const char *name;
    enum kind kind;
    unsigned op, xo;    // the primary opcode, and the extended one or a variant
    int store;
};
static const struct op ops[] = {
    {"add", RRR, 31, 266, 0}, {"subf", RRR, 31, 40, 0}, {"mulld", RRR, 31, 233, 0}, {"mullw", RRR, 31, 235, 0},
    {"and", LOGIC, 31, 28, 0}, {"andc", LOGIC, 31, 60, 0}, {"or", LOGIC, 31, 444, 0}, {"xor", LOGIC, 31, 316, 0},
    {"nor", LOGIC, 31, 124, 0}, {"sld", LOGIC, 31, 27, 0}, {"srd", LOGIC, 31, 539, 0}, {"slw", LOGIC, 31, 24, 0},
    {"srw", LOGIC, 31, 536, 0}, {"mr", LOGIC1, 31, 444, 1},
    {"extsw", LOGIC1, 31, 986, 0}, {"extsb", LOGIC1, 31, 954, 0}, {"extsh", LOGIC1, 31, 922, 0},
    {"cntlzd", LOGIC1, 31, 58, 0}, {"cntlzw", LOGIC1, 31, 26, 0}, {"neg", ARITH1, 31, 104, 0},
    {"addi", IMM, 14, 0, 0}, {"addis", IMM, 15, 0, 0}, {"mulli", IMM, 7, 0, 0}, {"ori", IMM, 24, 0, 0},
    {"xori", IMM, 26, 0, 0}, {"andi.", IMM, 28, 0, 0}, {"li", LI, 14, 0, 0},
    {"rldicl", RLD, 30, 0, 0}, {"rldicr", RLD, 30, 1, 0}, {"rlwinm", RLW, 21, 0, 0}, {"rlwinm.", RLW, 21, 1, 0},
    {"cmpd", CMP, 31, 0, 1}, {"cmpw", CMP, 31, 0, 0}, {"cmpld", CMP, 31, 32, 1}, {"cmplw", CMP, 31, 32, 0},
    {"cmpdi", CMPI, 11, 0, 1}, {"cmpwi", CMPI, 11, 0, 0}, {"cmpldi", CMPI, 10, 0, 1}, {"cmplwi", CMPI, 10, 0, 0},
    {"lwz", MEMD, 32, 0, 0}, {"lwzu", MEMD, 33, 0, 0}, {"lbz", MEMD, 34, 0, 0}, {"lbzu", MEMD, 35, 0, 0},
    {"lhz", MEMD, 40, 0, 0}, {"lhzu", MEMD, 41, 0, 0}, {"lha", MEMD, 42, 0, 0}, {"lhau", MEMD, 43, 0, 0},
    {"stw", MEMD, 36, 0, 1}, {"stwu", MEMD, 37, 0, 1}, {"stb", MEMD, 38, 0, 1}, {"stbu", MEMD, 39, 0, 1},
    {"sth", MEMD, 44, 0, 1}, {"sthu", MEMD, 45, 0, 1},
    {"ld", MEMDS, 58, 0, 0}, {"ldu", MEMDS, 58, 1, 0}, {"lwa", MEMDS, 58, 2, 0},
    {"std", MEMDS, 62, 0, 1}, {"stdu", MEMDS, 62, 1, 1},
    {"ldx", MEMX, 31, 21, 0}, {"ldux", MEMX, 31, 53, 0}, {"lwzx", MEMX, 31, 23, 0}, {"lwzux", MEMX, 31, 55, 0},
    {"lhzx", MEMX, 31, 279, 0}, {"lhzux", MEMX, 31, 311, 0}, {"lhax", MEMX, 31, 343, 0}, {"lhaux", MEMX, 31, 375, 0},
    {"lwax", MEMX, 31, 341, 0}, {"lwaux", MEMX, 31, 373, 0}, {"lbzx", MEMX, 31, 87, 0}, {"lbzux", MEMX, 31, 119, 0},
    {"stdx", MEMX, 31, 149, 1}, {"stdux", MEMX, 31, 181, 1}, {"stwx", MEMX, 31, 151, 1}, {"stwux", MEMX, 31, 183, 1},
    {"sthx", MEMX, 31, 407, 1}, {"sthux", MEMX, 31, 439, 1}, {"stbx", MEMX, 31, 215, 1}, {"stbux", MEMX, 31, 247, 1},
    {"mtlr", TOSPR, 31, 8, 0}, {"mtctr", TOSPR, 31, 9, 0}, {"mflr", FROMSPR, 31, 8, 0}, {"mfctr", FROMSPR, 31, 9, 0},
    // Only as the second. One that is taken goes past an instruction that
    // changes r9.
    {"bt", BRANCH, 16, 12, 0}, {"bf", BRANCH, 16, 4, 0}, {"b", BRANCH, 18, 0, 0}, {"bl", BRANCH, 18, 1, 0},
    {"blr", BRANCH, 19, 16, 0}, {"bctr", BRANCH, 19, 528, 0}, {"bctrl", BRANCH, 19, 528, 1},
};
#define N_OPS (sizeof(ops) / sizeof(*ops))

static uint32_t d3(unsigned op, unsigned a, unsigned b, unsigned low) {
    return op << 26 | a << 21 | b << 16 | (low & 0xffff);
}
// One with operands at random. `dest` and `field`: the register, or the field of
// the condition register, that the instruction before it wrote; half the time
// it is used here.
static int of_code; // *dest may be made of the code's address (r8, LR or CTR)
static uint32_t encode(const struct op *o, unsigned *dest, unsigned *field) {
    static const unsigned fields[] = { 0, 1, 5, 6, 7 };
    unsigned a = reg(), b = reg(), c = reg(), bf = fields[rnd() % 5];
    unsigned imm = (unsigned) rnd() & 0xffff;
    if (*dest != 0 && rnd() % 2)
        *(rnd() % 2 ? &a : &b) = *dest;
    int16_t disp = (int16_t) ((int) (rnd() % 129) - 64);
    uint32_t x = (uint32_t) o->xo << 1;
    // The base of a load or store is one of the two that hold a pointer, or
    // what the instruction before it made; but not an address in the code,
    // which has the nop in it or not.
    unsigned base = *dest != 0 && rnd() % 2 ? *dest : 6 + (unsigned) (rnd() % 2);
    if (of_code && base == *dest)
        base = *dest == 6 ? 7 : 6;
    of_code = o->kind == FROMSPR || a == 8 || b == 8;
    switch (o->kind) {
        case RRR: *dest = c; return d3(31, c, a, 0) | b << 11 | x;
        case LOGIC: *dest = c; return d3(31, a, c, 0) | b << 11 | x;
        case LOGIC1: *dest = c; return d3(31, a, c, 0) | (o->store ? a << 11 : 0) | x;
        case ARITH1: *dest = c; return d3(31, c, a, 0) | x;
        case IMM:
            *dest = c;
            if (o->op == 14 && rnd() % 2)   // often a pointer still
                imm &= 0x3f;
            return o->op >= 24 ? d3(o->op, a, c, imm) : d3(o->op, c, a, imm);
        case LI: *dest = c; return d3(14, c, 0, imm);
        case RLD: {
            unsigned sh = (unsigned) rnd() % 64, mb = (unsigned) rnd() % 64;
            *dest = c;
            return d3(30, a, c, 0) | (sh & 31) << 11 | (mb & 31) << 6 | (mb >> 5) << 5 | o->xo << 2 | (sh >> 5) << 1;
        }
        case RLW:
            *dest = c;
            *field = 0;
            return d3(21, a, c, 0) | (unsigned) (rnd() % 32) << 11 | (unsigned) (rnd() % 32) << 6 |
                (unsigned) (rnd() % 32) << 1 | o->xo;
        case CMP:
            *dest = 0;
            *field = bf;
            return d3(31, bf << 2 | (unsigned) o->store, a, 0) | b << 11 | x;
        case CMPI:
            *dest = 0;
            *field = bf;
            return d3(o->op, bf << 2 | (unsigned) o->store, a, rnd() % 2 ? imm : imm & 3);
        case MEMD: case MEMDS: case MEMX: {
            // (an update form's base must not be what it loads)
            unsigned rt = a;
            if (!o->store && rt == base)
                rt = base == 4 ? 5 : 4;
            *dest = o->store ? base : rt;
            if (o->kind == MEMX)
                return d3(31, rt, base, 0) | 5u << 11 | x;
            if (o->kind == MEMDS)
                return d3(o->op, rt, base, ((unsigned) disp & ~3u) | o->xo);
            return d3(o->op, rt, base, (unsigned) disp);
        }
        case TOSPR: *dest = 0; return d3(31, rnd() % 4 ? 8 : a, o->xo, 0) | 467u << 1;
        case FROMSPR: *dest = c; return d3(31, c, o->xo, 0) | 339u << 1;
        case BRANCH:
            if (o->op == 16) {
                unsigned f = *field != 99 && rnd() % 4 ? *field : bf;
                return d3(16, o->xo, f * 4 + (unsigned) (rnd() % 3), 8);
            }
            if (o->op == 18)
                return 18u << 26 | 8 | o->xo;
            return d3(19, 20, 0, 0) | x | (unsigned) o->store;
    }
    return 0x60000000;
}

// ---- running them ----------------------------------------------------------------
#define NOP 0x60000000u
#define MR(a, s) (31u << 26 | (s) << 21 | (a) << 16 | (s) << 11 | 444u << 1)
#define LD_(t, off, b) (58u << 26 | (t) << 21 | (b) << 16 | (off))
#define STD_(t, off, b) (62u << 26 | (t) << 21 | (b) << 16 | (off))
#define MTSPR(n, s) (31u << 26 | (s) << 21 | (n) << 16 | 467u << 1)
#define MFSPR(n, t) (31u << 26 | (t) << 21 | (n) << 16 | 339u << 1)
#define FIRST 14    // where in a slot the first of the two is
#define TAIL (FIRST + 4)

static void write_code(uint32_t *c, uint32_t i1, uint32_t i2, int apart) {
    unsigned n = 0;
    c[n++] = MR(11u, 3u);
    c[n++] = MFSPR(8u, 10u);
    c[n++] = STD_(10u, SAVED, 11u);
    c[n++] = LD_(10u, LR, 11u);
    c[n++] = MTSPR(8u, 10u);
    c[n++] = MTSPR(9u, 10u);
    c[n++] = LD_(10u, CR, 11u);
    c[n++] = 31u << 26 | 10u << 21 | 0xc7u << 12 | 144u << 1;     // mtcrf: the volatile fields
    for (unsigned i = 0; i < 6; i++)
        c[n++] = LD_(4u + i, i * 8, 11u);
    // FIRST
    c[n++] = i1;
    c[n++] = apart ? NOP : i2;
    c[n++] = apart ? i2 : NOP;
    // One that is taken goes over this, from either place; but from the
    // first, over the nop alone, so there it is told to go one further.
    if (!apart && (i2 >> 26 == 16 || i2 >> 26 == 18))
        c[n - 2] = i2 + 4;
    c[n++] = d3(14, 9, 9, 0x111);
    // TAIL
    for (unsigned i = 0; i < 6; i++)
        c[n++] = STD_(4u + i, i * 8, 11u);
    c[n++] = 31u << 26 | 10u << 21 | 19u << 1;                    // mfcr
    c[n++] = STD_(10u, CR, 11u);
    c[n++] = MFSPR(8u, 10u);
    c[n++] = STD_(10u, LR, 11u);
    c[n++] = MFSPR(9u, 10u);
    c[n++] = STD_(10u, CTR, 11u);
    c[n++] = LD_(10u, SAVED, 11u);
    c[n++] = MTSPR(8u, 10u);
    c[n++] = 0x4e800020;                                          // blr
}

static void flush_code(uint32_t *c, size_t bytes) {
    for (size_t i = 0; i < bytes; i += 32)
        __asm__ volatile("dcbst 0,%0" :: "r" ((char *) c + i) : "memory");
    __asm__ volatile("sync");
    for (size_t i = 0; i < bytes; i += 32)
        __asm__ volatile("icbi 0,%0" :: "r" ((char *) c + i) : "memory");
    __asm__ volatile("sync; isync" ::: "memory");
}

static sigjmp_buf back;
static struct result *now;
static void on_fault(int sig, siginfo_t *info, void *context) {
    ucontext_t *uc = context;
    now->sig = (uint64_t) sig;
    now->addr = (uint64_t) (uintptr_t) info->si_addr;
    now->where = uc->uc_mcontext.gp_regs[32];
    for (int i = 0; i < 6; i++)
        now->s.r[i] = uc->uc_mcontext.gp_regs[4 + i];
    now->s.ctr = uc->uc_mcontext.gp_regs[35];
    now->s.lr = uc->uc_mcontext.gp_regs[36];
    now->s.cr = uc->uc_mcontext.gp_regs[38];
    siglongjmp(back, 1);
}

static unsigned char *middle;   // of the kilobyte the pointers point into
static unsigned char filling[1024];

static void run(uint32_t *c, const struct state *from, struct result *out, int apart) {
    size_t mapped = middle == DATA_AT + DATA_SIZE ? 512 : 1024;
    memcpy(middle - 512, filling, mapped);
    memset(out, 0, sizeof(*out));
    out->s = *from;
    now = out;
    if (sigsetjmp(back, 1) == 0)
        ((void (*)(struct state *)) c)(&out->s);
    out->s.saved_lr = 0;
    // The second of the two is a word further on when it is apart, and so is
    // the address after it.
    uint64_t second = (uint64_t) (uintptr_t) (c + FIRST + 2);
    if (apart && out->where == second)
        out->where -= 4;
    if (apart && out->s.lr == second + 4)
        out->s.lr -= 4;
    memcpy(out->mem, middle - 512, mapped);
}

static uint64_t hash = 0xcbf29ce484222325ull;
static void add_hash(const void *p, size_t n) {
    const unsigned char *b = p;
    for (size_t i = 0; i < n; i++)
        hash = (hash ^ b[i]) * 0x100000001b3ull;
}

int main(int argc, char **argv) {
    int want_hash = argc > 1 && strcmp(argv[1], "-h") == 0;
    test_init(want_hash ? 1 : argc, argv);
    alarm(test_watchdog_secs(60));
    size_t code_size = N_OPS * SLOT * 4;
    uint32_t *code = mmap(CODE_AT, code_size, PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    unsigned char *data = mmap(DATA_AT, DATA_SIZE + 0x10000, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (!test_check(code != MAP_FAILED && data != MAP_FAILED, "memory for the code and the data"))
        return finish_suite("ppc64_pair_fusion");
    mprotect(data + DATA_SIZE, 0x10000, PROT_NONE);
    struct sigaction sa = { .sa_sigaction = on_fault, .sa_flags = SA_SIGINFO | SA_NODEFER };
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);

    // Each pair has its slot, and all of a round's run together and then
    // apart, at the same address: some results are made of it.
    static struct result out[2][N_OPS];
    static struct state from[N_OPS];
    static unsigned char fill[N_OPS][sizeof(filling)], *mid[N_OPS];
    static uint32_t insns[N_OPS][2];
    unsigned faults = 0, runs = 0, bad = 0;
    for (unsigned round = 0; round < 3; round++) {
        for (unsigned a = 0; a < N_OPS; a++) {
            if (ops[a].kind == BRANCH)
                continue;
            for (unsigned b = 0; b < N_OPS; b++) {
                unsigned dest = 0, field = 99;
                of_code = 0;
                insns[b][0] = encode(&ops[a], &dest, &field);
                if (ops[a].op == 28)
                    field = 0;
                insns[b][1] = encode(&ops[b], &dest, &field);
                // Around a page's end, inside a page, or at the end of all.
                unsigned place = (unsigned) rnd() % 4;
                mid[b] = place == 0 ? data + DATA_SIZE : place == 1 ? data + 0x20000 : data + 0x20800;
                for (unsigned i = 0; i < sizeof(filling); i += 8) {
                    uint64_t v = rnd();
                    if (rnd() % 2)      // a pointer, for a load whose result is a base
                        v = (uint64_t) (uintptr_t) mid[b] - 128 + v % 128;
                    memcpy(fill[b] + i, &v, 8);
                }
                struct state *f = &from[b];
                memset(f, 0, sizeof(*f));
                f->cr = rnd() & 0xeee00eeeu;
                f->lr = (uint64_t) (uintptr_t) (code + b * SLOT + TAIL);
                f->r[0] = rnd() % 2 ? rnd() : rnd() % 7 - 3;
                f->r[1] = rnd() % 64;     // r5, the index
                f->r[2] = (uint64_t) (uintptr_t) mid[b] - 64 + rnd() % 64;
                f->r[3] = (uint64_t) (uintptr_t) mid[b] - 64 + (rnd() % 8) * 8;
                f->r[4] = f->lr;
                f->r[5] = rnd() % 2 ? f->r[0] : rnd();
            }
            for (int apart = 0; apart < 2; apart++) {
                for (unsigned b = 0; b < N_OPS; b++)
                    write_code(code + b * SLOT, insns[b][0], insns[b][1], apart);
                flush_code(code, code_size);
                for (unsigned b = 0; b < N_OPS; b++) {
                    middle = mid[b];
                    memcpy(filling, fill[b], sizeof(filling));
                    run(code + b * SLOT, &from[b], &out[apart][b], apart);
                }
            }
            for (unsigned b = 0; b < N_OPS; b++) {
                const struct result *t = &out[0][b], *s = &out[1][b];
                runs++;
                faults += t->sig != 0;
                add_hash(t, sizeof(*t));
                if (memcmp(t, s, sizeof(*t)) == 0 || bad++ >= 12)
                    continue;
                test_check(0, "%s, %s (%08x %08x): signal %d at %#llx, address %#llx; apart %d, %#llx, %#llx",
                    ops[a].name, ops[b].name, insns[b][0], insns[b][1], (int) t->sig, (unsigned long long) t->where,
                    (unsigned long long) t->addr, (int) s->sig, (unsigned long long) s->where, (unsigned long long) s->addr);
                for (unsigned i = 0; i < 9; i++) {
                    uint64_t x = ((const uint64_t *) &t->s)[i], y = ((const uint64_t *) &s->s)[i];
                    if (x != y)
                        printf("  %s%.0d: %#llx, apart %#llx\n", i < 6 ? "r" : i == 6 ? "cr" : i == 7 ? "lr" : "ctr",
                                i < 6 ? (int) i + 4 : 0, (unsigned long long) x, (unsigned long long) y);
                }
            }
        }
    }
    test_check(bad == 0, "%u of %u runs differ", bad, runs);
    test_check(faults > runs / 100 && faults < runs / 2, "%u of %u runs fault", faults, runs);
    if (want_hash)
        printf("runs %u faults %u hash %016llx\n", runs, faults, (unsigned long long) hash);
    return finish_suite("ppc64_pair_fusion");
}
#endif
