// i386 x87 with its registers found when the block is translated: the
// generator's side of jit/gadgets-aarch64/x87-known.S, which says what the
// gadgets and their words are. Included by gen/fusion.inc.
//
// state->x87_ktop and x87_kvalid are the stack as the block finds it if it
// finds it as it was when it was translated, carried through each x87
// instruction by x87_known_after. Nothing depends on their being right.
#if defined(__aarch64__)
#define KX_MEM(X) X(add_f32) X(sub_f32) X(subr_f32) X(mul_f32) X(div_f32) X(divr_f32) \
    X(add_f64) X(sub_f64) X(subr_f64) X(mul_f64) X(div_f64) X(divr_f64) \
    X(add_i32) X(sub_i32) X(subr_i32) X(mul_i32) X(div_i32) X(divr_i32)
#define KX_REG(X) X(add) X(sub) X(subr) X(mul) X(div) X(divr)
#define X(n) extern void gadget_kx_##n(void), gadget_x87m_##n(void);
KX_MEM(X)
#undef X
#define X(n) extern void gadget_kx_##n##_rr(void), gadget_x87_##n##_rr(void);
KX_REG(X)
#undef X
extern void gadget_kx_com_f32(void), gadget_kx_com_f64(void),
       gadget_kx_ld_f32(void), gadget_kx_ld_f64(void), gadget_kx_ld_i16(void), gadget_kx_ld_i32(void),
       gadget_kx_ld_i64(void), gadget_kx_st_f32(void), gadget_kx_st_f64(void), gadget_kx_st_i16(void),
       gadget_kx_st_i32(void), gadget_kx_st_i64(void),
       gadget_kx_com_rr(void), gadget_kx_comi_rr(void), gadget_kx_comi_j_c(void), gadget_kx_comi_j_z(void),
       gadget_kx_comi_j_cz(void), gadget_kx_fld_rr(void), gadget_kx_fst_rr(void), gadget_kx_fxch(void),
       gadget_kx_fchs(void), gadget_kx_fabs(void), gadget_kx_fld1(void), gadget_kx_fldz(void);

enum kx_kind { KX_TOP, KX_POP, KX_PUSH };

static unsigned kx_off(unsigned r) {
    return (unsigned) CPU_OFFSET(fp[r & 7]);
}
static unsigned long kx_word(unsigned valid, unsigned top, unsigned valid2, unsigned top2, unsigned a, unsigned b) {
    return (valid & 0xff) | (top & 7) << 8 | (unsigned long) ((valid2 & 0xff) | (top2 & 7) << 8) << 16 |
        (unsigned long) kx_off(a) << 32 | (unsigned long) kx_off(b) << 48;
}
static bool x87_known_on(struct gen_state *state) {
    unsigned need = JIT_FUSE_X87TOP | JIT_FUSE_X87DBL;
    return state->x87_known && (i386_jit_fuse_mask() & need) == need;
}

static void x87_known_one(struct gen_state *state, struct modrm *modrm, bool seg_tls, void (*xg)(void),
        void (*kx)(void), unsigned long k) {
    gen_i386_fold_access(state, modrm, seg_tls, kx, JIT_FUSE_X87ADDR);
    gen(state, k);
    gen(state, state->orig_ip);
    gen(state, (unsigned long) xg);     // (its address is still in _addr)
    gen(state, state->orig_ip);
}

// The run state->x87_k and the memory access after it as one gadget: that,
// what it needs, and both as they would have been. k is the access's own word.
static bool x87_known_pair_mem(struct gen_state *state, struct modrm *modrm, bool seg_tls, void (*xg)(void),
        void (*kx)(void), unsigned long k) {
    extern void gadget_kx_xst_f32(void), gadget_kx_xst_f64(void), gadget_kx_xadd_f32(void),
           gadget_kx_xsub_f32(void), gadget_kx_xsubr_f32(void), gadget_kx_xmul_f32(void),
           gadget_kx_ldmuladdadd_f32(void);
    static const struct { void (*kx)(void), (*pair)(void); } x[] = {
        {gadget_kx_st_f32, gadget_kx_xst_f32}, {gadget_kx_st_f64, gadget_kx_xst_f64},
        {gadget_kx_add_f32, gadget_kx_xadd_f32}, {gadget_kx_sub_f32, gadget_kx_xsub_f32},
        {gadget_kx_subr_f32, gadget_kx_xsubr_f32}, {gadget_kx_mul_f32, gadget_kx_xmul_f32},
    };
    typeof(state->x87_k) r = state->x87_k;
    if (r.end == 0 || r.end != state->size || !(i386_jit_fuse_mask() & JIT_FUSE_X87PAIR))
        return false;
    unsigned long was[16];
    unsigned n = r.end - r.start, skip;
    if (n > 16)
        return false;
    memcpy(was, &state->block->code[r.start], n * sizeof(was[0]));
    if (r.run == X87_RUN_FXCH) {
        unsigned i = 0, count = sizeof(x) / sizeof(x[0]);
        while (i < count && x[i].kx != kx)
            i++;
        if (i == count)
            return false;
        state->size = r.start;
        gen_i386_fold_access(state, modrm, seg_tls, x[i].pair, JIT_FUSE_X87ADDR);
        // the stack before and after is the access's, the registers FXCH's
        gen(state, (k & 0xffffffff) | (r.k & ~0xfffffffful));
        skip = state->size;
        gen(state, 0);
    } else if (r.run == X87_RUN_LDMULADD32 && kx == gadget_kx_add_f32 && !seg_tls &&
               modrm->type != modrm_mem_si && (unsigned) modrm->base + 1 == r.fold) {
        void (*f)(void) = i386_fold_for(gadget_kx_ldmuladdadd_f32, r.fold - 1);
        if (f == NULL)
            return false;
        state->size = r.start;
        gen(state, (unsigned long) f);
        gen(state, r.disp);
        gen(state, r.k);
        gen(state, (r.k2 & 0xffffffff) | (unsigned long) ((unsigned) modrm->offset - r.disp) << 32);
        skip = state->size;
        gen(state, 0);
        gen(state, r.word[0]);
    } else if (r.run == X87_RUN_LD32 && kx == gadget_kx_ld_f32 && r.fold && r.pair_n == 0 && !seg_tls &&
               modrm->type != modrm_mem_si && (unsigned) modrm->base < 8) {
        extern void *const kx_ld2_table[];
        state->size = r.start;
        gen(state, (unsigned long) kx_ld2_table[(r.fold - 1) * 8 + (unsigned) modrm->base]);
        gen(state, r.disp | (unsigned long) (unsigned) modrm->offset << 32);
        gen(state, (r.k & 0xffff) | (k & 0xffff0000) | (r.k >> 48) << 32 | (k >> 48) << 48);
        skip = state->size;
        gen(state, 0);
        state->x87_k.pair_at = r.start;
        state->x87_k.pair_n = state->size - r.start;
    } else {
        return false;
    }
    for (unsigned i = 0; i < n; i++)
        gen(state, was[i]);
    x87_known_one(state, modrm, seg_tls, xg, kx, k);
    // from its own word, or from the one after it for the run of three
    state->block->code[skip] = (state->size - skip - (r.run == X87_RUN_LDMULADD32 ? 1 : 0)) * sizeof(unsigned long);
    return true;
}

static bool x87_known_mem(struct gen_state *state, struct modrm *modrm, bool seg_tls, void (*xg)(void)) {
    static const struct { void (*xg)(void), (*kx)(void); enum kx_kind kind; } t[] = {
#define X(n) {gadget_x87m_##n, gadget_kx_##n, KX_TOP},
        KX_MEM(X)
#undef X
        {gadget_x87m_com_f32, gadget_kx_com_f32, KX_TOP}, {gadget_x87m_comp_f32, gadget_kx_com_f32, KX_POP},
        {gadget_x87m_com_f64, gadget_kx_com_f64, KX_TOP}, {gadget_x87m_comp_f64, gadget_kx_com_f64, KX_POP},
        {gadget_x87m_fld_f32, gadget_kx_ld_f32, KX_PUSH}, {gadget_x87m_fld_f64, gadget_kx_ld_f64, KX_PUSH},
        {gadget_x87m_fild_i16, gadget_kx_ld_i16, KX_PUSH}, {gadget_x87m_fild_i32, gadget_kx_ld_i32, KX_PUSH},
        {gadget_x87m_fild_i64, gadget_kx_ld_i64, KX_PUSH},
        {gadget_x87m_fst_f32, gadget_kx_st_f32, KX_TOP}, {gadget_x87m_fstp_f32, gadget_kx_st_f32, KX_POP},
        {gadget_x87m_fst_f64, gadget_kx_st_f64, KX_TOP}, {gadget_x87m_fstp_f64, gadget_kx_st_f64, KX_POP},
        {gadget_x87m_fist_i16, gadget_kx_st_i16, KX_TOP}, {gadget_x87m_fistp_i16, gadget_kx_st_i16, KX_POP},
        {gadget_x87m_fist_i32, gadget_kx_st_i32, KX_TOP}, {gadget_x87m_fistp_i32, gadget_kx_st_i32, KX_POP},
        {gadget_x87m_fistp_i64, gadget_kx_st_i64, KX_POP},
    };
    if (!x87_known_on(state))
        return false;
    unsigned i = 0, n = sizeof(t) / sizeof(t[0]);
    while (i < n && t[i].xg != xg)
        i++;
    if (i == n)
        return false;
    unsigned top = state->x87_ktop, valid = state->x87_kvalid, push = (top - 1) & 7;
    unsigned long k;
    if (t[i].kind == KX_PUSH) {
        if (valid >> push & 1)
            return false;
        k = kx_word(valid, top, valid | 1u << push, push, top, push);
    } else {
        if (!(valid >> top & 1))
            return false;
        k = t[i].kind == KX_POP ? kx_word(valid, top, valid & ~(1u << top), top + 1, top, top)
                                : kx_word(valid, top, valid, top, top, top);
    }
    bool paired = x87_known_pair_mem(state, modrm, seg_tls, xg, t[i].kx, k);
    if (!paired)
        x87_known_one(state, modrm, seg_tls, xg, t[i].kx, k);
    unsigned fold = state->xf_pair_fold;
    state->xf_pair_fold = 0;
    unsigned start = state->size - (fold ? 6 : 5);

    enum x87_run run = xg == gadget_x87m_fld_f32 ? X87_RUN_LD32 : xg == gadget_x87m_fld_f64 ? X87_RUN_LD64 :
        xg == gadget_x87m_mul_f32 ? X87_RUN_MUL32 : xg == gadget_x87m_mul_f64 ? X87_RUN_MUL64 : X87_RUN_NONE;
    if (paired && xg != gadget_x87m_fld_f32)
        state->x87_k.end = 0;
    else if (run != X87_RUN_NONE) {
        if (!paired)
            state->x87_k.pair_n = 0;
        state->x87_k.k = k;
        state->x87_k.start = start;
        state->x87_k.end = state->size;
        state->x87_k.run = run;
        state->x87_k.top = (uint8_t) top;
        state->x87_k.valid = (uint8_t) valid;
        state->x87_k.src = 0;
        state->x87_k.mul = (uint8_t) top;
        state->x87_k.fold = fold;
        state->x87_k.disp = (unsigned) modrm->offset;
        state->x87_k.word[0] = state->orig_ip;
    }
    return true;
}

// The run state->x87_k with xg (a multiply, or the operation after one) on
// its end: emitted again from its start, one gadget and then the run as it
// would have been. s and d are the instruction's operands.
static bool x87_known_chain(struct gen_state *state, void (*xg)(void), unsigned s, unsigned d, bool pop, unsigned long word) {
    extern void gadget_kx_ldmul_f32(void), gadget_kx_ldmul_f64(void), gadget_kx_ldmul_rr(void);
#define X(op) extern void gadget_kx_ldmul##op##_f32(void), gadget_kx_ldmul##op##_f64(void), \
    gadget_kx_ldmul##op##_rr(void), gadget_kx_mul##op##_f32(void), gadget_kx_mul##op##_f64(void), \
    gadget_kx_mul##op##_rr(void);
    X(add) X(sub) X(subr)
#undef X
    typeof(state->x87_k) r = state->x87_k;
    if (r.end == 0 || r.end != state->size || !(i386_jit_fuse_mask() & JIT_FUSE_X87PAIR))
        return false;
    unsigned top = state->x87_ktop, valid = state->x87_kvalid;
    int run = r.run, src;
    void (*kx)(void), (*old)(void);
    unsigned long k, k2;
    if (xg == gadget_x87_mul_rr && d == 0 && !pop && s != 0 && run >= X87_RUN_LD32 && run <= X87_RUN_LDRR) {
        static void (*const kt[3])(void) = {gadget_kx_ldmul_f32, gadget_kx_ldmul_f64, gadget_kx_ldmul_rr};
        static void (*const ot[3])(void) = {gadget_x87m_ldmul_f32, gadget_x87m_ldmul_f64, gadget_x87_ldmul_rr};
        src = run - X87_RUN_LD32;
        if (!(valid >> ((top + s) & 7) & 1))
            return false;
        kx = kt[src];
        old = ot[src];
        r.mul = (uint8_t) ((top + s) & 7);
        r.word[1] = word;
        k2 = (unsigned long) kx_off(r.src) << 16;
        r.run = X87_RUN_LDMUL32 + src;
    } else if (run >= X87_RUN_LDMUL32 && run <= X87_RUN_MULRR && s == 0 && d != 0 && pop) {
#define X(op) {gadget_kx_ldmul##op##_f32, gadget_kx_ldmul##op##_f64, gadget_kx_ldmul##op##_rr, \
               gadget_kx_mul##op##_f32, gadget_kx_mul##op##_f64, gadget_kx_mul##op##_rr},
        static void (*const kt[3][6])(void) = {X(add) X(sub) X(subr)};
#undef X
#define X(op) {gadget_x87m_ldmul##op##_f32, gadget_x87m_ldmul##op##_f64, gadget_x87_ldmul##op##_rr, \
               gadget_x87m_mul##op##_f32, gadget_x87m_mul##op##_f64, gadget_x87_mul##op##_rr},
        static void (*const ot[3][6])(void) = {X(add) X(sub) X(subr)};
#undef X
        int op = xg == gadget_x87_add_rr ? 0 : xg == gadget_x87_sub_rr ? 1 : xg == gadget_x87_subr_rr ? 2 : -1;
        if (op < 0 || !(valid >> ((top + d) & 7) & 1))
            return false;
        kx = kt[op][run - X87_RUN_LDMUL32];
        old = ot[op][run - X87_RUN_LDMUL32];
        src = (run - X87_RUN_LDMUL32) % 3;
        k2 = kx_off(top + d) | (unsigned long) kx_off(r.src) << 16;
        r.run = run == X87_RUN_LDMUL32 && op == 0 && d == 1 && r.fold ? X87_RUN_LDMULADD32 : X87_RUN_NONE;
        r.k2 = k2;
    } else {
        return false;
    }
    bool loads = run < X87_RUN_MUL32, last = r.run == X87_RUN_NONE || r.run == X87_RUN_LDMULADD32, mem = src < 2;
    void (*first)(void) = kx;
    if (r.fold && (first = i386_fold_for(kx, r.fold - 1)) == NULL)
        return false;
    // the stack after: the multiply leaves it, the third instruction pops it
    unsigned v2 = last ? valid & ~(1u << top) : valid, t2 = last ? top + 1 : top;
    k = kx_word(r.valid, r.top, v2, t2, r.mul, top);

    if (r.pair_n != 0) {
        // the FLD before it on its own again
        r.start -= r.pair_n;
        unsigned long *c = &state->block->code[r.pair_at];
        memmove(c, c + r.pair_n, (r.start - r.pair_at) * sizeof(*c));
        r.pair_n = 0;
    }
    state->size = r.start;
    gen(state, (unsigned long) first);
    if (r.fold)
        gen(state, r.disp);
    gen(state, k);
    gen(state, k2);
    if (mem)
        gen(state, r.word[0]);
    gen(state, (unsigned long) old);
    gen(state, r.word[0]);
    if (loads) {
        gen(state, (unsigned long) gadget_x87_mul_rr);
        gen(state, r.word[1]);
    }
    if (last) {
        gen(state, (unsigned long) xg);
        gen(state, word);
    }
    r.k = k;
    r.end = r.run == X87_RUN_NONE ? 0 : state->size;
    state->x87_k = r;
    return true;
}

static bool x87_known_reg(struct gen_state *state, void (*xg)(void), unsigned long imm) {
    static const struct { void (*xg)(void), (*kx)(void); } ar[] = {
#define X(n) {gadget_x87_##n##_rr, gadget_kx_##n##_rr},
        KX_REG(X)
#undef X
    };
    extern void gadget_x87_com_rr(void), gadget_x87_ucom_rr(void), gadget_x87_fst_rr(void),
           gadget_x87_fxch(void), gadget_x87_fchs(void), gadget_x87_fabs(void), gadget_x87_fldc(void);
    if (!x87_known_on(state))
        return false;
    unsigned top = state->x87_ktop, valid = state->x87_kvalid, push = (top - 1) & 7;
    unsigned i = imm & 7, ri = (top + i) & 7, pops = 0;
    unsigned long word = x87_word(imm, false, false, state->orig_ip), k;
#define KX_HAS(r) (valid >> ((r) & 7) & 1)
    void (*kx)(void) = NULL;
    enum x87_run run = X87_RUN_NONE;
    bool comi = false;
    for (unsigned j = 0; j < sizeof(ar) / sizeof(ar[0]); j++)
        if (ar[j].xg == xg)
            kx = ar[j].kx;
    if (kx != NULL) {
        unsigned d = imm >> 3 & 7, rd = (top + d) & 7;
        pops = imm >> 6 & 1;
        if (!KX_HAS(ri) || !KX_HAS(rd))
            return false;
        if (x87_known_chain(state, xg, i, d, pops != 0, word))
            return true;
        k = kx_word(valid, top, pops ? valid & ~(1u << top) : valid, top + pops, rd, ri);
        if (xg == gadget_x87_mul_rr && d == 0 && !pops)
            run = X87_RUN_MULRR;
    } else if (xg == gadget_x87_com_rr || xg == gadget_x87_ucom_rr ||
               xg == gadget_x87_comi_rr || xg == gadget_x87_ucomi_rr) {
        comi = xg == gadget_x87_comi_rr || xg == gadget_x87_ucomi_rr;
        kx = comi ? gadget_kx_comi_rr : gadget_kx_com_rr;
        pops = imm >> 6 & 3;
        if (!KX_HAS(top) || !KX_HAS(ri))
            return false;
        unsigned v = valid;
        for (unsigned j = 0; j < pops; j++)
            v &= ~(1u << ((top + j) & 7));
        k = kx_word(valid, top, v, top + pops, top, ri);
    } else if (xg == gadget_x87_fld_rr) {
        kx = gadget_kx_fld_rr;
        if (!KX_HAS(ri) || KX_HAS(push))
            return false;
        k = kx_word(valid, top, valid | 1u << push, push, ri, push);
        run = X87_RUN_LDRR;
    } else if (xg == gadget_x87_fst_rr) {
        kx = gadget_kx_fst_rr;
        pops = imm >> 6 & 1;
        if (!KX_HAS(top))
            return false;
        unsigned v = valid | 1u << ri;
        k = kx_word(valid, top, pops ? v & ~(1u << top) : v, top + pops, top, ri);
    } else if (xg == gadget_x87_fxch) {
        kx = gadget_kx_fxch;
        if (!KX_HAS(top) || !KX_HAS(ri))
            return false;
        k = kx_word(valid, top, valid, top, top, ri);
        run = X87_RUN_FXCH;
    } else if (xg == gadget_x87_fchs || xg == gadget_x87_fabs) {
        kx = xg == gadget_x87_fchs ? gadget_kx_fchs : gadget_kx_fabs;
        if (!KX_HAS(top))
            return false;
        k = kx_word(valid, top, valid, top, top, top);
    } else if (xg == gadget_x87_fldc && (i == 0 || i == 6)) {
        kx = i == 0 ? gadget_kx_fld1 : gadget_kx_fldz;
        if (KX_HAS(push))
            return false;
        k = kx_word(valid, top, valid | 1u << push, push, top, push);
    } else {
        return false;
    }
#undef KX_HAS
    unsigned start = state->size;
    gen(state, (unsigned long) kx);
    gen(state, k);
    gen(state, (unsigned long) xg);
    gen(state, word);
    if (comi && (i386_jit_fuse_mask() & JIT_FUSE_X87PAIR)) {
        state->x86_fuse_op = 11;        // with a jcc (gen_try_fuse_jcc)
        state->x86_fuse_end = state->size;
    }
    if (run != X87_RUN_NONE) {
        state->x87_k.start = start;
        state->x87_k.end = state->size;
        state->x87_k.run = run;
        state->x87_k.top = (uint8_t) top;
        state->x87_k.valid = (uint8_t) valid;
        state->x87_k.src = (uint8_t) ri;
        state->x87_k.pair_n = 0;
        state->x87_k.k = k;
        state->x87_k.mul = (uint8_t) top;
        state->x87_k.fold = 0;
        state->x87_k.word[0] = word;
    }
    return true;
}

// [kx_comi_rr][K][fcomi][word], and a jcc to come: the branch goes in too.
static void x87_known_comi_jcc(struct gen_state *state, int cond) {
    if (state->size < 4)
        return;
    unsigned long *g = &state->block->code[state->size - 4];
    if (*g != (unsigned long) gadget_kx_comi_rr)
        return;
    if (cond == cond_B)
        *g = (unsigned long) gadget_kx_comi_j_c;
    else if (cond == cond_E)
        *g = (unsigned long) gadget_kx_comi_j_z;
    else if (cond == cond_BE)
        *g = (unsigned long) gadget_kx_comi_j_cz;
}

// The stack after an x87 instruction (D8-DF /reg; rm 8 is a memory operand),
// as it goes when nothing is wrong. What loads a stack of its own ends the
// guessing for the block.
static void x87_known_after(struct gen_state *state, unsigned op, unsigned reg, unsigned rm) {
    if (!state->x87_known)
        return;
    unsigned top = state->x87_ktop, valid = state->x87_kvalid;
    int move = 0; // registers popped, or -1, pushed
    if (rm == 8) {
        // reg:                            0   1  2  3  4  5  6  7
        static const int8_t m[8][8] = {{   0,  0, 0, 1, 0, 0, 0, 0},    // d8
                                       {  -1,  0, 0, 1, 9, 0, 0, 0},    // d9: fldenv
                                       {   0,  0, 0, 1, 0, 0, 0, 0},    // da
                                       {  -1,  1, 0, 1, 0, -1, 0, 1},   // db
                                       {   0,  0, 0, 1, 0, 0, 0, 0},    // dc
                                       {  -1,  1, 0, 1, 9, 0, 9, 0},    // dd: frstor, fnsave
                                       {   0,  0, 0, 1, 0, 0, 0, 0},    // de
                                       {  -1,  1, 0, 1, -1, -1, 1, 1}}; // df
        move = m[op & 7][reg];
        if (move == 9) {
            state->x87_known = false;
            return;
        }
    } else {
        unsigned r = (top + rm) & 7;
        switch (op) {
        case 0xd8: case 0xdc: move = reg == 3; break;
        case 0xd9:
            if (reg == 0 || (reg == 5 && rm != 7)) move = -1;
            else if (reg == 3) { valid |= 1u << r; move = 1; }
            else if (reg == 6) {
                if (rm == 1 || rm == 3) move = 1;
                else if (rm == 2 || rm == 4) move = -1;
                else if (rm == 6) top--;
                else if (rm == 7) top++;
            } else if (reg == 7) move = rm == 1 ? 1 : rm == 3 ? -1 : 0;
            break;
        case 0xda: move = reg == 5 ? 2 : 0; break;
        case 0xdb: if (reg == 4 && rm == 3) top = valid = 0; break;
        case 0xdd:
            if (reg == 0) valid &= ~(1u << r);
            else if (reg == 2 || reg == 3) { valid |= 1u << r; move = reg == 3; }
            else if (reg == 5) move = 1;
            break;
        case 0xde: move = reg == 3 ? 2 : 1; break;
        case 0xdf:
            if (reg == 0) { valid &= ~(1u << r); move = 1; }
            else if (reg == 2 || reg == 3) { valid |= 1u << r; move = 1; }
            else if (reg >= 5) move = 1;
            break;
        }
    }
    for (; move > 0; move--) {
        valid &= ~(1u << (top & 7));
        top++;
    }
    if (move < 0) {
        top--;
        valid |= 1u << (top & 7);
    }
    state->x87_ktop = (uint8_t) (top & 7);
    state->x87_kvalid = (uint8_t) valid;
}
#endif
