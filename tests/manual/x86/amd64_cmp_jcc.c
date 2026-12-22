// cmp/test followed straight by a jcc or a setcc, in every register and form.
//
// AOK's amd64 front end turns a compare and the jcc behind it into one gadget
// (jit/gen.c gen_amd64_try_fuse_jcc, math.S amd64_fcr/fch/fhc/fci/ftr/fti; the
// "arithr" and "cmpjcc" switches in /proc/ish/amd64_jit_fuse), with a gadget per
// register. So each one is run here: cmp and test of r, r (32 and 64 bits; 8
// for test of a register with itself) and of r, imm (8, 32 and 64 bits, by
// the ModRM, the imm8 and the accumulator encodings), for all sixteen
// registers, all sixteen conditions and values around every flag's edge.
// The branch taken, the flags PUSHF sees after it, and for setcc the whole
// destination register are compared with what this file computes from the two
// values. Passes on an AMD Ryzen and an Intel Core. AF after TEST is undefined
// and not compared.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

struct state { uint64_t a, b, out, flags, rsp; };
enum { CF = 1, PF = 4, AF = 0x10, ZF = 0x40, SF = 0x80, OF = 0x800 };
enum form { RR, IMM, IMM8, ACC };

static uint8_t *buf, *p;
#define BUFSIZE (4u << 20)
static void b(unsigned v) { *p++ = (uint8_t) v; }
static void d(uint32_t v) { memcpy(p, &v, 4); p += 4; }
static void rex(int w, int reg, int rm, int force) {
    unsigned v = 0x40 | (w ? 8 : 0) | (reg & 8 ? 4 : 0) | (rm & 8 ? 1 : 0);
    if (v != 0x40 || force)
        b(v);
}
// op reg, [base + off] (64-bit). Never rsp or r12, which would need a SIB byte.
static void mem(unsigned op, int reg, int base, int off) {
    rex(1, reg, base, 1); b(op); b(0x40 | (reg & 7) << 3 | (base & 7)); b(off);
}

typedef void (*fn)(struct state *);

// The compare itself: l against r or imm.
static void compare(int test, int size, enum form form, int l, int r, uint32_t imm) {
    int w = size == 64, byte = size == 8;
    switch (form) {
    case RR:
        rex(w, r, l, byte); b((test ? 0x84 : 0x38) | !byte); b(0xc0 | (r & 7) << 3 | (l & 7));
        return;
    case IMM:
        rex(w, 0, l, byte);
        b(test ? (byte ? 0xf6 : 0xf7) : (byte ? 0x80 : 0x81));
        b(0xc0 | (test ? 0 : 7) << 3 | (l & 7));
        break;
    case IMM8:
        rex(w, 0, l, 0); b(0x83); b(0xf8 | (l & 7)); b(imm);
        return;
    case ACC:
        rex(w, 0, 0, 0); b((test ? 0xa8 : 0x3c) | !byte);
        break;
    }
    if (byte) b(imm); else d(imm);
}

// set >= 0: setcc into that register; else jcc.
static fn emit(int test, int size, enum form form, int l, int r, uint32_t imm, int cc, int set) {
    static const int bases[] = {15, 14, 13, 5, 3}, saved[] = {3, 5, 12, 13, 14, 15};
    int base = 0;
    for (int i = 0; i < 5; i++)
        if (bases[i] != l && bases[i] != r && bases[i] != set) { base = bases[i]; break; }
    if (p + 256 > buf + BUFSIZE)
        return NULL;
    fn f = (fn) (uintptr_t) p;
    for (int i = 0; i < 6; i++) { rex(0, 0, saved[i], 0); b(0x50 | (saved[i] & 7)); }
    rex(1, 7, base, 1); b(0x89); b(0xc0 | 7 << 3 | (base & 7));     // mov %rdi, base
    mem(0x89, 4, base, 32);                                         // rsp aside
    if (set >= 0) { rex(1, 0, set, 1); b(0xc7); b(0xc0 | (set & 7)); d(0x89abcdef); }
    mem(0x8b, l, base, 0);
    if (form == RR && r != l) mem(0x8b, r, base, 8);
    compare(test, size, form, l, r, imm);
    if (set >= 0) {
        rex(0, 0, set, 1); b(0x0f); b(0x90 | cc); b(0xc0 | (set & 7));
        mem(0x89, set, base, 16);
    } else {
        b(0x70 | cc); b(10);
        rex(1, 0, base, 1); b(0xc7); b(0x40 | (base & 7)); b(16); d(0); b(0xeb); b(8);
        rex(1, 0, base, 1); b(0xc7); b(0x40 | (base & 7)); b(16); d(1);
    }
    mem(0x8b, 4, base, 32);
    b(0x9c); b(0x58); mem(0x89, 0, base, 24);                       // pushfq; pop %rax
    for (int i = 5; i >= 0; i--) { rex(0, 0, saved[i], 0); b(0x58 | (saved[i] & 7)); }
    b(0xc3);
    return f;
}

static unsigned flags_of(int test, int size, uint64_t a, uint64_t v) {
    uint64_t mask = size == 64 ? ~0ull : (1ull << size) - 1, sign = 1ull << (size - 1);
    a &= mask; v &= mask;
    uint64_t res = (test ? a & v : a - v) & mask;
    unsigned f = 0;
    if (!test) {
        if (a < v) f |= CF;
        if ((a ^ v) & (a ^ res) & sign) f |= OF;
        if ((a ^ v ^ res) & 0x10) f |= AF;
    }
    if (res == 0) f |= ZF;
    if (res & sign) f |= SF;
    if (!__builtin_parity((unsigned) (res & 0xff))) f |= PF;
    return f;
}
static int holds(int cc, unsigned f) {
    int c = !!(f & CF), z = !!(f & ZF), s = !!(f & SF), o = !!(f & OF), v = 0;
    switch (cc >> 1) {
    case 0: v = o; break;
    case 1: v = c; break;
    case 2: v = z; break;
    case 3: v = c | z; break;
    case 4: v = s; break;
    case 5: v = !!(f & PF); break;
    case 6: v = s != o; break;
    case 7: v = z | (s != o); break;
    }
    return v ^ (cc & 1);
}

static int checks, bad;
static const uint64_t vals[] = {
    0, 1, 0x7f, 0x80, 0xff, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000ull,
    0x7fffffffffffffffull, 0x8000000000000000ull, 0xffffffffffffffffull, 0x1234567890abcd10ull,
};
#define NVALS ((int) (sizeof vals / sizeof vals[0]))

static void run(int test, int size, enum form form, int l, int r, uint32_t imm, int cc, int set, int seed) {
    fn f = emit(test, size, form, l, r, imm, cc, set);
    if (f == NULL) { // the buffer is full: start it again
        p = buf;
        f = emit(test, size, form, l, r, imm, cc, set);
    }
    // Each value against its neighbours and itself, a different part of the
    // square for each function; an immediate has every value on the left.
    for (int i = 0; i < NVALS; i++) {
        struct state s = {.a = vals[i], .b = vals[(i + (seed + i) % 4) % NVALS]};
        uint64_t v = form == RR ? (l == r ? s.a : s.b)
                : form == IMM8 ? (uint64_t) (int64_t) (int8_t) imm : (uint64_t) (int64_t) (int32_t) imm;
        uint64_t before = set == l ? s.a : form == RR && set == r ? s.b : 0xffffffff89abcdefull;
        unsigned want = flags_of(test, size, s.a, v), keep = CF | PF | ZF | SF | OF | (test ? 0 : AF);
        uint64_t out = (uint64_t) holds(cc, want);
        if (set >= 0)
            out |= before & ~0xffull;
        f(&s);
        checks++;
        if (s.out == out && (s.flags & keep) == want)
            continue;
        if (bad++ < 20)
            printf("%s%d form %d l=%d r=%d imm=%x cc=%x set=%d a=%llx b=%llx: out %llx want %llx, flags %llx want %x\n",
                    test ? "test" : "cmp", size, form, l, r, imm, cc, set, (unsigned long long) s.a,
                    (unsigned long long) v, (unsigned long long) s.out, (unsigned long long) out,
                    (unsigned long long) (s.flags & keep), want);
    }
}

int main(void) {
    static const uint32_t imms[] = {0, 1, 0x7f, 0x80, 0xffffffff, 0x7fffffff, 0x80000000, 0xfa0};
    p = buf = mmap(NULL, BUFSIZE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) { perror("mmap"); return 1; }
    int seed = 0;
    for (int cc = 0; cc < 16; cc++)
        for (int l = 0; l < 16; l++) {
            // setcc into the compared register, and into another
            const int sets[] = {-1, l, (l + 5) & 15};
            for (int test = 0; test < 2; test++)
                for (int k = 0; k < 3; k++) {
                    if (sets[k] == 4 && k == 2) continue;
                    for (int r = 0; r < 16; r++)
                        if (k == 0 || r % 5 == cc % 5)
                            for (int size = 32; size <= 64; size += 32)
                                run(test, size, RR, l, r, 0, cc, sets[k], seed++);
                    if (test) run(1, 8, RR, l, l, 0, cc, sets[k], seed++);
                    uint32_t imm = imms[seed % 8], imm2 = imms[(seed + 3) % 8];
                    for (int size = 8; size <= 64; size = size == 8 ? 32 : size * 2) {
                        run(test, size, IMM, l, -1, imm, cc, sets[k], seed++);
                        if (!test && size != 8) run(0, size, IMM8, l, -1, imm2, cc, sets[k], seed++);
                        if (l == 0) run(test, size, ACC, 0, -1, imm2, cc, sets[k], seed++);
                    }
                }
        }
    printf("amd64_cmp_jcc: %s (%d checks, %d mismatches)\n", bad ? "FAIL" : "PASS", checks, bad);
    return bad != 0;
}
