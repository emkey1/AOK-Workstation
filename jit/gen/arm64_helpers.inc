// Part of jit/gen.c, which #includes it here: the arm64 guest's gadget tables
// and decoding helpers, which gen_step_arm64's families share. Not compiled on
// its own: kept in gen.c's translation unit, which every part of the translator
// shares: gen() and the gadget macros inline into each emission.

// (size, opc) -> single-register load/store gadget (jit/guest-arm64/
// memory.S), shared by all four addressing families that lower to that
// gadget set. opc semantics per the ARM ARM: size<3: 0=store, 1=load,
// 2=LDRS-to-64, 3=LDRS-to-32; size=3: 0=store, 1=load (2=PRFM is a hint
// the callers lower to nothing before getting here; 3=unallocated).
// Returns NULL for unallocated combinations (size=2/3 with opc=3, size=3
// with opc=2).
static void *gen_arm64_ldst_single_gadget(unsigned size, unsigned opc) {
    extern void gadget_arm64_load8(void), gadget_arm64_load16(void);
    extern void gadget_arm64_load32(void), gadget_arm64_load64(void);
    extern void gadget_arm64_loads8_32(void), gadget_arm64_loads8_64(void);
    extern void gadget_arm64_loads16_32(void), gadget_arm64_loads16_64(void);
    extern void gadget_arm64_loads32_64(void);
    extern void gadget_arm64_store8(void), gadget_arm64_store16(void);
    extern void gadget_arm64_store32(void), gadget_arm64_store64(void);
    static void *const table[4][4] = {
        // size=0 (byte)
        { (void *) gadget_arm64_store8, (void *) gadget_arm64_load8,
          (void *) gadget_arm64_loads8_64, (void *) gadget_arm64_loads8_32 },
        // size=1 (halfword)
        { (void *) gadget_arm64_store16, (void *) gadget_arm64_load16,
          (void *) gadget_arm64_loads16_64, (void *) gadget_arm64_loads16_32 },
        // size=2 (word)
        { (void *) gadget_arm64_store32, (void *) gadget_arm64_load32,
          (void *) gadget_arm64_loads32_64, NULL },
        // size=3 (doubleword)
        { (void *) gadget_arm64_store64, (void *) gadget_arm64_load64,
          NULL, NULL },
    };
    return table[size & 3][opc & 3];
}

// Fast-path variants of the single-register set (jit/guest-arm64/
// memory.S's *_fast family): offset addressing only (no writeback),
// rt != 31, with the cpu_state slot offsets precomputed here instead of
// decoded at runtime. Same (size, opc) shape as the generic table; the
// callers only consult this after the generic lookup verified the
// combination is allocated.
static void *gen_arm64_ldst_single_fast_gadget(unsigned size, unsigned opc) {
    extern void gadget_arm64_load8_fast(void), gadget_arm64_load16_fast(void);
    extern void gadget_arm64_load32_fast(void), gadget_arm64_load64_fast(void);
    extern void gadget_arm64_loads8_32_fast(void), gadget_arm64_loads8_64_fast(void);
    extern void gadget_arm64_loads16_32_fast(void), gadget_arm64_loads16_64_fast(void);
    extern void gadget_arm64_loads32_64_fast(void);
    extern void gadget_arm64_store8_fast(void), gadget_arm64_store16_fast(void);
    extern void gadget_arm64_store32_fast(void), gadget_arm64_store64_fast(void);
    static void *const table[4][4] = {
        { (void *) gadget_arm64_store8_fast, (void *) gadget_arm64_load8_fast,
          (void *) gadget_arm64_loads8_64_fast, (void *) gadget_arm64_loads8_32_fast },
        { (void *) gadget_arm64_store16_fast, (void *) gadget_arm64_load16_fast,
          (void *) gadget_arm64_loads16_64_fast, (void *) gadget_arm64_loads16_32_fast },
        { (void *) gadget_arm64_store32_fast, (void *) gadget_arm64_load32_fast,
          (void *) gadget_arm64_loads32_64_fast, NULL },
        { (void *) gadget_arm64_store64_fast, (void *) gadget_arm64_load64_fast,
          NULL, NULL },
    };
    return table[size & 3][opc & 3];
}

// cpu_state byte offset of a guest register slot for the fast load/store
// param word. r=31 is SP in load/store base position (never XZR there).
// Both offsets must fit the param word's 16-bit fields.
static uint64_t gen_arm64_reg_slot(unsigned r) {
    _Static_assert(offsetof(struct cpu_state, arm64_sp) < 0x10000 &&
                   offsetof(struct cpu_state, arm64_regs) + 31 * 8 < 0x10000,
                   "arm64 register file must sit in cpu_state's first 64k");
    if (r == 31)
        return offsetof(struct cpu_state, arm64_sp);
    return offsetof(struct cpu_state, arm64_regs) + r * 8;
}

// Fast writeback / register-offset load and store gadgets (memory.S's
// "lspec" family), by mode (0 post-index, 1 pre-index, 2 register offset
// LSL/UXTX/SXTX, 3 SXTW, 4 UXTW) and the same (size, opc) shape as
// gen_arm64_ldst_single_gadget. NULL when the "lspec" pass is off.
enum { LSPEC_POST, LSPEC_PRE, LSPEC_RXL, LSPEC_RXS, LSPEC_RXU };
static bool arm64_fuse_pass_enabled(unsigned bit);
static uint64_t arm64_x_off(unsigned r);
static void *gen_arm64_ldst_lspec_gadget(unsigned mode, unsigned size, unsigned opc) {
    extern void gadget_arm64_store8_post(void);
    extern void gadget_arm64_load8_post(void);
    extern void gadget_arm64_loads8_64_post(void);
    extern void gadget_arm64_loads8_32_post(void);
    extern void gadget_arm64_store16_post(void);
    extern void gadget_arm64_load16_post(void);
    extern void gadget_arm64_loads16_64_post(void);
    extern void gadget_arm64_loads16_32_post(void);
    extern void gadget_arm64_store32_post(void);
    extern void gadget_arm64_load32_post(void);
    extern void gadget_arm64_loads32_64_post(void);
    extern void gadget_arm64_store64_post(void);
    extern void gadget_arm64_load64_post(void);
    extern void gadget_arm64_store8_pre(void);
    extern void gadget_arm64_load8_pre(void);
    extern void gadget_arm64_loads8_64_pre(void);
    extern void gadget_arm64_loads8_32_pre(void);
    extern void gadget_arm64_store16_pre(void);
    extern void gadget_arm64_load16_pre(void);
    extern void gadget_arm64_loads16_64_pre(void);
    extern void gadget_arm64_loads16_32_pre(void);
    extern void gadget_arm64_store32_pre(void);
    extern void gadget_arm64_load32_pre(void);
    extern void gadget_arm64_loads32_64_pre(void);
    extern void gadget_arm64_store64_pre(void);
    extern void gadget_arm64_load64_pre(void);
    extern void gadget_arm64_store8_rxl(void);
    extern void gadget_arm64_load8_rxl(void);
    extern void gadget_arm64_loads8_64_rxl(void);
    extern void gadget_arm64_loads8_32_rxl(void);
    extern void gadget_arm64_store16_rxl(void);
    extern void gadget_arm64_load16_rxl(void);
    extern void gadget_arm64_loads16_64_rxl(void);
    extern void gadget_arm64_loads16_32_rxl(void);
    extern void gadget_arm64_store32_rxl(void);
    extern void gadget_arm64_load32_rxl(void);
    extern void gadget_arm64_loads32_64_rxl(void);
    extern void gadget_arm64_store64_rxl(void);
    extern void gadget_arm64_load64_rxl(void);
    extern void gadget_arm64_store8_rxs(void);
    extern void gadget_arm64_load8_rxs(void);
    extern void gadget_arm64_loads8_64_rxs(void);
    extern void gadget_arm64_loads8_32_rxs(void);
    extern void gadget_arm64_store16_rxs(void);
    extern void gadget_arm64_load16_rxs(void);
    extern void gadget_arm64_loads16_64_rxs(void);
    extern void gadget_arm64_loads16_32_rxs(void);
    extern void gadget_arm64_store32_rxs(void);
    extern void gadget_arm64_load32_rxs(void);
    extern void gadget_arm64_loads32_64_rxs(void);
    extern void gadget_arm64_store64_rxs(void);
    extern void gadget_arm64_load64_rxs(void);
    extern void gadget_arm64_store8_rxu(void);
    extern void gadget_arm64_load8_rxu(void);
    extern void gadget_arm64_loads8_64_rxu(void);
    extern void gadget_arm64_loads8_32_rxu(void);
    extern void gadget_arm64_store16_rxu(void);
    extern void gadget_arm64_load16_rxu(void);
    extern void gadget_arm64_loads16_64_rxu(void);
    extern void gadget_arm64_loads16_32_rxu(void);
    extern void gadget_arm64_store32_rxu(void);
    extern void gadget_arm64_load32_rxu(void);
    extern void gadget_arm64_loads32_64_rxu(void);
    extern void gadget_arm64_store64_rxu(void);
    extern void gadget_arm64_load64_rxu(void);
    static void *const table[5][4][4] = {
        { // post
            {(void *) gadget_arm64_store8_post, (void *) gadget_arm64_load8_post, (void *) gadget_arm64_loads8_64_post, (void *) gadget_arm64_loads8_32_post},
            {(void *) gadget_arm64_store16_post, (void *) gadget_arm64_load16_post, (void *) gadget_arm64_loads16_64_post, (void *) gadget_arm64_loads16_32_post},
            {(void *) gadget_arm64_store32_post, (void *) gadget_arm64_load32_post, (void *) gadget_arm64_loads32_64_post, NULL},
            {(void *) gadget_arm64_store64_post, (void *) gadget_arm64_load64_post, NULL, NULL},
        },
        { // pre
            {(void *) gadget_arm64_store8_pre, (void *) gadget_arm64_load8_pre, (void *) gadget_arm64_loads8_64_pre, (void *) gadget_arm64_loads8_32_pre},
            {(void *) gadget_arm64_store16_pre, (void *) gadget_arm64_load16_pre, (void *) gadget_arm64_loads16_64_pre, (void *) gadget_arm64_loads16_32_pre},
            {(void *) gadget_arm64_store32_pre, (void *) gadget_arm64_load32_pre, (void *) gadget_arm64_loads32_64_pre, NULL},
            {(void *) gadget_arm64_store64_pre, (void *) gadget_arm64_load64_pre, NULL, NULL},
        },
        { // rxl
            {(void *) gadget_arm64_store8_rxl, (void *) gadget_arm64_load8_rxl, (void *) gadget_arm64_loads8_64_rxl, (void *) gadget_arm64_loads8_32_rxl},
            {(void *) gadget_arm64_store16_rxl, (void *) gadget_arm64_load16_rxl, (void *) gadget_arm64_loads16_64_rxl, (void *) gadget_arm64_loads16_32_rxl},
            {(void *) gadget_arm64_store32_rxl, (void *) gadget_arm64_load32_rxl, (void *) gadget_arm64_loads32_64_rxl, NULL},
            {(void *) gadget_arm64_store64_rxl, (void *) gadget_arm64_load64_rxl, NULL, NULL},
        },
        { // rxs
            {(void *) gadget_arm64_store8_rxs, (void *) gadget_arm64_load8_rxs, (void *) gadget_arm64_loads8_64_rxs, (void *) gadget_arm64_loads8_32_rxs},
            {(void *) gadget_arm64_store16_rxs, (void *) gadget_arm64_load16_rxs, (void *) gadget_arm64_loads16_64_rxs, (void *) gadget_arm64_loads16_32_rxs},
            {(void *) gadget_arm64_store32_rxs, (void *) gadget_arm64_load32_rxs, (void *) gadget_arm64_loads32_64_rxs, NULL},
            {(void *) gadget_arm64_store64_rxs, (void *) gadget_arm64_load64_rxs, NULL, NULL},
        },
        { // rxu
            {(void *) gadget_arm64_store8_rxu, (void *) gadget_arm64_load8_rxu, (void *) gadget_arm64_loads8_64_rxu, (void *) gadget_arm64_loads8_32_rxu},
            {(void *) gadget_arm64_store16_rxu, (void *) gadget_arm64_load16_rxu, (void *) gadget_arm64_loads16_64_rxu, (void *) gadget_arm64_loads16_32_rxu},
            {(void *) gadget_arm64_store32_rxu, (void *) gadget_arm64_load32_rxu, (void *) gadget_arm64_loads32_64_rxu, NULL},
            {(void *) gadget_arm64_store64_rxu, (void *) gadget_arm64_load64_rxu, NULL, NULL},
        },
    };
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_LSPEC))
        return NULL;
    return table[mode][size & 3][opc & 3];
}

// Fast-path LDP/STP gadget selection (jit/guest-arm64/memory.S's *_fast
// family): offset mode (mode 2) only, both rt and rt2 != 31 (real registers),
// with cpu_state slot offsets precomputed here instead of decoded at runtime.
static void *gen_arm64_ldp_fast_gadget(bool sf) {
    extern void gadget_arm64_ldp64_fast(void), gadget_arm64_ldp32_fast(void);
    return sf ? (void *) gadget_arm64_ldp64_fast : (void *) gadget_arm64_ldp32_fast;
}

static void *gen_arm64_stp_fast_gadget(bool sf) {
    extern void gadget_arm64_stp64_fast(void), gadget_arm64_stp32_fast(void);
    return sf ? (void *) gadget_arm64_stp64_fast : (void *) gadget_arm64_stp32_fast;
}

// cond -> condition-evaluation gadget (jit/guest-arm64/dpextra.S's
// cond_* family). AL and NV are both architecturally "always" for the
// consuming instructions here (CSEL/CCMP never invert them the way
// B.cond's pseudo-encoding table might suggest).
static void *gen_arm64_cond_gadget(unsigned cond) {
    extern void gadget_arm64_cond_eq(void), gadget_arm64_cond_ne(void);
    extern void gadget_arm64_cond_cs(void), gadget_arm64_cond_cc(void);
    extern void gadget_arm64_cond_mi(void), gadget_arm64_cond_pl(void);
    extern void gadget_arm64_cond_vs(void), gadget_arm64_cond_vc(void);
    extern void gadget_arm64_cond_hi(void), gadget_arm64_cond_ls(void);
    extern void gadget_arm64_cond_ge(void), gadget_arm64_cond_lt(void);
    extern void gadget_arm64_cond_gt(void), gadget_arm64_cond_le(void);
    extern void gadget_arm64_cond_al(void);
    static void *const table[16] = {
        (void *) gadget_arm64_cond_eq, (void *) gadget_arm64_cond_ne,
        (void *) gadget_arm64_cond_cs, (void *) gadget_arm64_cond_cc,
        (void *) gadget_arm64_cond_mi, (void *) gadget_arm64_cond_pl,
        (void *) gadget_arm64_cond_vs, (void *) gadget_arm64_cond_vc,
        (void *) gadget_arm64_cond_hi, (void *) gadget_arm64_cond_ls,
        (void *) gadget_arm64_cond_ge, (void *) gadget_arm64_cond_lt,
        (void *) gadget_arm64_cond_gt, (void *) gadget_arm64_cond_le,
        (void *) gadget_arm64_cond_al, (void *) gadget_arm64_cond_al,
    };
    return table[cond & 0xf];
}

// The conditional selects and compares with the condition in the gadget
// (alu_spec.S's ospec_csel_* and ospec_ccmp*, fp.S's fspec_fcsel_*), by
// condition and whether the host's flags are still the guest's. AL and NV
// have none: the callers use the [cond gadget][consumer] pair.
#define A64_CC14(X) X(eq) X(ne) X(cs) X(cc) X(mi) X(pl) X(vs) X(vc) X(hi) X(ls) X(ge) X(lt) X(gt) X(le)
#define A64_CCG(cc, p, s) extern void gadget_arm64_##p##_##cc##s(void), gadget_arm64_##p##_##cc##s##_nf(void);
#define A64_CCX(cc) A64_CCG(cc, ospec_csel, 32) A64_CCG(cc, ospec_csel, 64) \
    A64_CCG(cc, ospec_csinc, 32) A64_CCG(cc, ospec_csinc, 64) A64_CCG(cc, ospec_csinv, 32) A64_CCG(cc, ospec_csinv, 64) \
    A64_CCG(cc, ospec_csneg, 32) A64_CCG(cc, ospec_csneg, 64) A64_CCG(cc, ospec_ccmpr, 32) A64_CCG(cc, ospec_ccmpr, 64) \
    A64_CCG(cc, ospec_ccmpi, 32) A64_CCG(cc, ospec_ccmpi, 64) A64_CCG(cc, fspec_fcsel_s, ) A64_CCG(cc, fspec_fcsel_d, )
A64_CC14(A64_CCX)
#undef A64_CCX
#undef A64_CCG
#define A64_CCP(cc, p, s) {gadget_arm64_##p##_##cc##s, gadget_arm64_##p##_##cc##s##_nf}
#define A64_CSEL(cc) {{A64_CCP(cc, ospec_csel, 32), A64_CCP(cc, ospec_csel, 64)}, \
    {A64_CCP(cc, ospec_csinc, 32), A64_CCP(cc, ospec_csinc, 64)}, {A64_CCP(cc, ospec_csinv, 32), A64_CCP(cc, ospec_csinv, 64)}, \
    {A64_CCP(cc, ospec_csneg, 32), A64_CCP(cc, ospec_csneg, 64)}},
static void (*const arm64_csel_table[14][4][2][2])(void) = { A64_CC14(A64_CSEL) }; // [cond][op][sf][flags live]
#define A64_CCMP(cc) {{A64_CCP(cc, ospec_ccmpr, 32), A64_CCP(cc, ospec_ccmpr, 64)}, \
    {A64_CCP(cc, ospec_ccmpi, 32), A64_CCP(cc, ospec_ccmpi, 64)}},
static void (*const arm64_ccmp_table[14][2][2][2])(void) = { A64_CC14(A64_CCMP) }; // [cond][imm][sf][flags live]
#define A64_FCSEL(cc) {A64_CCP(cc, fspec_fcsel_s, ), A64_CCP(cc, fspec_fcsel_d, )},
static void (*const arm64_fcsel_table[14][2][2])(void) = { A64_CC14(A64_FCSEL) }; // [cond][double][flags live]
#undef A64_CSEL
#undef A64_CCMP
#undef A64_FCSEL
#undef A64_CCP
#undef A64_CC14

// SIMD/FP single-register load/store gadget by access size (log2 bytes,
// 0..4 = B/H/S/D/Q). Same parameter format as the integer set — the
// gadgets share ldst_single_setup/-writeback (gadgets.h).
static void *gen_arm64_vldst_single_gadget(unsigned size_log2, bool is_load) {
    extern void gadget_arm64_vload8(void), gadget_arm64_vload16(void);
    extern void gadget_arm64_vload32(void), gadget_arm64_vload64(void);
    extern void gadget_arm64_vload128(void);
    extern void gadget_arm64_vstore8(void), gadget_arm64_vstore16(void);
    extern void gadget_arm64_vstore32(void), gadget_arm64_vstore64(void);
    extern void gadget_arm64_vstore128(void);
    static void *const loads[5] = {
        (void *) gadget_arm64_vload8, (void *) gadget_arm64_vload16,
        (void *) gadget_arm64_vload32, (void *) gadget_arm64_vload64,
        (void *) gadget_arm64_vload128,
    };
    static void *const stores[5] = {
        (void *) gadget_arm64_vstore8, (void *) gadget_arm64_vstore16,
        (void *) gadget_arm64_vstore32, (void *) gadget_arm64_vstore64,
        (void *) gadget_arm64_vstore128,
    };
    if (size_log2 > 4)
        return NULL;
    return is_load ? loads[size_log2] : stores[size_log2];
}

// SIMD/FP load/store size decode: the access size is size:opc<1>
// (0..4 = B/H/S/D/Q); opc<0> is the load bit. Returns size_log2 or -1
// for the unallocated size=Q-with-size!=00 combinations.
static uint64_t arm64_xsp_off(unsigned r);
static uint64_t arm64_xz_src(unsigned r);
static uint64_t arm64_v_off(unsigned v, unsigned byte);
// The "lspec" fast SIMD load/store for the no-writeback forms, 32/64/128-bit
// (jit/guest-arm64/simd.S vload_single_fast): [gadget][vt_slot][rn_slot]
// [offset][orig_ip]. False when the pass is off or the size has no fast form,
// and the caller emits the generic gadget.
static bool gen_arm64_vldst_fast_slot(struct gen_state *state, unsigned size_log2, bool is_load,
        unsigned rt, uint64_t rn_slot, int64_t offset) {
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_LSPEC) || size_log2 < 2)
        return false;
    extern void gadget_arm64_vload32_fast(void), gadget_arm64_vload64_fast(void);
    extern void gadget_arm64_vload128_fast(void);
    extern void gadget_arm64_vstore32_fast(void), gadget_arm64_vstore64_fast(void);
    extern void gadget_arm64_vstore128_fast(void);
    static void *const tab[2][3] = {
        { (void *) gadget_arm64_vstore32_fast, (void *) gadget_arm64_vstore64_fast,
          (void *) gadget_arm64_vstore128_fast },
        { (void *) gadget_arm64_vload32_fast, (void *) gadget_arm64_vload64_fast,
          (void *) gadget_arm64_vload128_fast },
    };
    gen(state, (unsigned long) tab[is_load][size_log2 - 2]);
    gen(state, arm64_v_off(rt, 0));
    gen(state, rn_slot);
    gen(state, (uint64_t) offset);
    gen(state, state->arm64_orig_ip);
    return true;
}
static bool gen_arm64_vldst_fast(struct gen_state *state, unsigned size_log2, bool is_load,
        unsigned rt, unsigned rn, int64_t offset) {
    return gen_arm64_vldst_fast_slot(state, size_log2, is_load, rt, arm64_xsp_off(rn), offset);
}

static int gen_arm64_vldst_size(unsigned size, unsigned opc, bool *is_load) {
    *is_load = opc & 1;
    if (opc & 2) {
        // Q access: only size=00 is allocated
        if (size != 0)
            return -1;
        return 4;
    }
    return (int) size;
}

// AdvSIMDExpandImm (ARM ARM): expand the MOVI/MVNI/FMOV-immediate
// abc:defgh byte + cmode + op into the 64-bit element pattern. Direct
// transcription of the pseudocode's cmode<3:1> switch. Returns false
// for the one unallocated combination (op=1, cmode=1111, handled by
// the caller as Q-only FMOV .2d, which this covers too).
static bool gen_arm64_expand_imm(unsigned op, unsigned cmode, uint64_t imm8, uint64_t *out) {
    uint64_t imm32;
    switch (cmode >> 1) {
    case 0: imm32 = imm8; break;
    case 1: imm32 = imm8 << 8; break;
    case 2: imm32 = imm8 << 16; break;
    case 3: imm32 = imm8 << 24; break;
    case 4: // 16-bit elements
        *out = imm8 | (imm8 << 16) | (imm8 << 32) | (imm8 << 48);
        return true;
    case 5:
        *out = (imm8 << 8) | (imm8 << 24) | (imm8 << 40) | (imm8 << 56);
        return true;
    case 6: // MSL: ones shifted in from the bottom
        imm32 = (cmode & 1) ? ((imm8 << 16) | 0xffff) : ((imm8 << 8) | 0xff);
        break;
    default: { // cmode 111x
        uint64_t a = (imm8 >> 7) & 1, b = (imm8 >> 6) & 1;
        if (cmode == 14 && op == 0) { // bytes
            imm32 = imm8 | (imm8 << 8) | (imm8 << 16) | (imm8 << 24);
            break;
        }
        if (cmode == 14 && op == 1) { // each imm8 bit -> one 0x00/0xff byte
            uint64_t v = 0;
            for (int i = 0; i < 8; i++)
                if (imm8 & (1u << i))
                    v |= 0xffULL << (i * 8);
            *out = v;
            return true;
        }
        if (cmode == 15 && op == 0) { // FMOV single: a:~b:bbbbb:cdefgh:0*19, per 32 bits
            imm32 = (a << 31) | ((b ? 0x3e0ULL : 0x400ULL) << 20) | ((imm8 & 0x3f) << 19);
            break;
        }
        if (cmode == 15 && op == 1) { // FMOV double: a:~b:bbbbbbbb:cdefgh:0*48
            *out = (a << 63) | ((b ? 0x3fcULL : 0x400ULL) << 52) | ((imm8 & 0x3f) << 48);
            return true;
        }
        return false;
    }
    }
    *out = imm32 | (imm32 << 32);
    return true;
}

// Compare+branch fusion: peek at the instruction after a fast compare;
// if it's a B.cond, return the gadget from the given per-condition table
// and compute its targets. The caller then emits ONE fused gadget for
// the pair (one dispatch instead of two, and the branch tests live host
// flags — no msr nzcv reload). Returns NULL when the next instruction
// isn't a fusable B.cond (or can't be fetched — page-crossing decode
// just declines to fuse).
// Lookahead page budget. The compile loop (jit.c's
// jit_block_compile_common) only checks its "no block spans more than
// 2 pages" cap BETWEEN gen_steps, so any lookahead that consumes extra
// instructions within one step must bound itself: a step may not push
// arm64_ip past block start + PAGE_SIZE (the invariant jit.c asserts
// after gen_end, and what jit_insert's two-page registration relies on
// for invalidation — a 3-page block's middle page would be invisible to
// jit_invalidate_page). This is the arm64 equivalent of the x86 loop's
// 15-byte instruction-length slack. Callers stop folding/fusing when the
// consumed end would exceed the budget and fall back to the plain
// unfused path.
static bool gen_arm64_fits_block(struct gen_state *state, uint64_t end_ip) {
    return !state->single_step && end_ip - state->block->addr <= PAGE_SIZE;
}

// Bisection escape hatch AND measurement switch: ISH_ARM64_NO_FUSE=1 disables all
// three arm64 lookahead fusion passes (compare+branch, load+store RMW,
// load+compare) so a deterministic miscompilation can be pinned to a fusion vs.
// the base gadgets, and /proc/ish/arm64_jit_fuse turns each pass on and off
// INDIVIDUALLY at runtime so one can be sized without rebuilding.
//
// The `static int cached` this replaced was a correctness hazard for the proc
// node, not just a missed feature: it would have frozen the answer at the first
// translated block and silently ignored every later write. Read live instead --
// one relaxed atomic load per fusion attempt, at translation time.
static bool arm64_fuse_pass_enabled(unsigned bit) {
    return (arm64_jit_fuse_mask() & bit) != 0;
}

// Byte offsets into cpu_state of a guest GPR slot and of a V register's byte,
// for the size-specialised SIMD gadgets (jit/guest-arm64/simd_spec.S).
static uint64_t arm64_x_off(unsigned r) {
    return offsetof(struct cpu_state, arm64_regs) + 8 * (uint64_t) r;
}
// Emit an alu_spec.S gadget when the "ospec" pass is on.
// Operands are separate words (see alu_spec.S); n is 2, 3 or 4.
static bool gen_arm64_ospec(struct gen_state *state, void (*gadget)(void), unsigned n,
        uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC))
        return false;
    gen(state, (unsigned long) gadget);
    gen(state, a);
    gen(state, b);
    if (n > 2)
        gen(state, c);
    if (n > 3)
        gen(state, d);
    return true;
}

// Register 31 as SP (the add/sub immediate and load/store base forms).
static uint64_t arm64_xsp_off(unsigned r) {
    return r == 31 ? offsetof(struct cpu_state, arm64_sp) : arm64_x_off(r);
}
// Register 31 as XZR, for a gadget fed slot offsets: a slot that holds 0 to
// read, and one nothing reads to write (jit/frame.h).
_Static_assert(offsetof(struct jit_frame, arm64_sink) < 0x10000, "ldp and stp pack a slot offset in 16 bits");
static uint64_t arm64_xz_src(unsigned r) {
    return r == 31 ? offsetof(struct jit_frame, arm64_zero) : arm64_x_off(r);
}
static uint64_t arm64_xz_dst(unsigned r) {
    return r == 31 ? offsetof(struct jit_frame, arm64_sink) : arm64_x_off(r);
}
static uint64_t arm64_v_off(unsigned v, unsigned byte) {
    return offsetof(struct cpu_state, arm64_v) + 16 * (uint64_t) v + byte;
}

// Emit a simd_spec.S gadget: [gadget][dst_off][src_off]. False when
// the "vspec" pass is off, and the caller emits the generic gadget.
static bool gen_arm64_vspec(struct gen_state *state, void (*gadget)(void),
        uint64_t dst_off, uint64_t src_off) {
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_VSPEC))
        return false;
    gen(state, (unsigned long) gadget);
    gen(state, dst_off);
    gen(state, src_off);
    return true;
}

// AdvSIMD three-same (and bitwise) specialised by arrangement
// (jit/guest-arm64/simd_spec3.S): arm64_vs3_index pairs each generic gadget
// with its 8-entry table, indexed size*2+Q (FP: sz*2+Q). Emits
// [gadget][d_off][n_off][m_off] and returns true, or false when
// the "vspec" pass is off or the arrangement has no specialised gadget.
extern const uint64_t arm64_vs3_index[], arm64_vse_index[];
static bool gen_arm64_vs3_table(struct gen_state *state, const uint64_t *table,
        void *generic, unsigned index, uint64_t d_off, uint64_t n_off, uint64_t m_off) {
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_VSPEC) || index >= 8)
        return false;
    for (const uint64_t *p = table; p[0] != 0; p += 2) {
        if (p[0] != (uint64_t) (uintptr_t) generic)
            continue;
        uint64_t spec = ((const uint64_t *) (uintptr_t) p[1])[index];
        if (spec == 0)
            return false;
        gen(state, spec);
        gen(state, d_off);
        gen(state, n_off);
        gen(state, m_off);
        return true;
    }
    return false;
}
// Two-register misc by arrangement (simd_spec3.S, arm64_vs2_index):
// [gadget][d_off][n_off]. Same lookup as the three-same tables.
extern const uint64_t arm64_vs2_index[];
static bool gen_arm64_vs2(struct gen_state *state, void *generic, unsigned index,
        unsigned rd, unsigned rn) {
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_VSPEC) || index >= 8)
        return false;
    for (const uint64_t *p = arm64_vs2_index; p[0] != 0; p += 2) {
        if (p[0] != (uint64_t) (uintptr_t) generic)
            continue;
        uint64_t spec = ((const uint64_t *) (uintptr_t) p[1])[index];
        if (spec == 0)
            return false;
        gen(state, spec);
        gen(state, arm64_v_off(rd, 0));
        gen(state, arm64_v_off(rn, 0));
        return true;
    }
    return false;
}
static bool gen_arm64_vs3(struct gen_state *state, void *generic, unsigned index,
        unsigned rd, unsigned rn, unsigned rm) {
    return gen_arm64_vs3_table(state, arm64_vs3_index, generic, index,
            arm64_v_off(rd, 0), arm64_v_off(rn, 0), arm64_v_off(rm, 0));
}

extern void gadget_arm64_vspec_ins8(void), gadget_arm64_vspec_ins16(void);
extern void gadget_arm64_vspec_ins32(void), gadget_arm64_vspec_ins64(void);
extern void gadget_arm64_vspec_scalar8(void), gadget_arm64_vspec_scalar16(void);
extern void gadget_arm64_vspec_scalar32(void), gadget_arm64_vspec_scalar64(void);
// By log2 element size.
static void (*const arm64_vspec_ins[4])(void) = {
    gadget_arm64_vspec_ins8, gadget_arm64_vspec_ins16,
    gadget_arm64_vspec_ins32, gadget_arm64_vspec_ins64,
};
static void (*const arm64_vspec_scalar[4])(void) = {
    gadget_arm64_vspec_scalar8, gadget_arm64_vspec_scalar16,
    gadget_arm64_vspec_scalar32, gadget_arm64_vspec_scalar64,
};

static void *gen_arm64_peek_bcond(struct gen_state *state, struct tlb *tlb,
        void *const table[14], uint64_t *taken_out, uint64_t *fallthrough_out) {
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_BCOND) || state->single_step)
        return NULL;
    uint32_t next;
    if (!tlb_read(tlb, state->arm64_ip, &next, sizeof(next)))
        return NULL;
    if ((next & 0xff000010) != 0x54000000)
        return NULL;
    unsigned cond = next & 0xf;
    if (cond >= 14)
        return NULL; // AL/NV: plain unconditional, no fusion needed
    *taken_out = state->arm64_ip + (uint64_t) arm64_branch_imm19(next);
    *fallthrough_out = state->arm64_ip + 4;
    state->arm64_ip += 4; // consume the B.cond too
    return table[cond];
}

// Host optional-ISA probe for gadget selection. The crypto/CRC gadgets
// execute the corresponding host instruction natively, but those are
// optional extensions Apple only added over time: FEAT_CRC32 with A10,
// FEAT_SHA512/SHA3 with A13 — and we support devices back to A7-class
// hardware (iOS 14 baseline is A8/A9). On hosts that lack them, gen
// emits the soft-fallback gadgets (crc32_soft, sha512_soft) instead, so
// the guest-visible feature set (AT_HWCAP, ID_AA64ISAR0) stays identical
// on every device. The SHA3 data ops need no gating: their gadgets are
// synthesized from baseline NEON (crypto.S).
#if defined(__APPLE__)
#include <sys/sysctl.h>
static bool arm64_host_flag(const char *feat, const char *legacy) {
    uint32_t val = 0;
    size_t size = sizeof(val);
    if (sysctlbyname(feat, &val, &size, NULL, 0) == 0 && val)
        return true;
    val = 0; size = sizeof(val);
    return sysctlbyname(legacy, &val, &size, NULL, 0) == 0 && val;
}
#elif defined(__linux__)
#include <sys/auxv.h>
#endif
static bool arm64_host_has_sha512;
static bool arm64_host_has_crc32;
static bool arm64_host_has_dotprod, arm64_host_has_i8mm; // simd_ext.S
static bool arm64_host_has_half; // simd_half.S
__attribute__((constructor)) static void arm64_probe_host_caps(void) {
#if defined(__APPLE__)
    // New-style names first (iOS 15+/macOS 12+), then the legacy spellings.
    arm64_host_has_sha512 = arm64_host_flag("hw.optional.arm.FEAT_SHA512",
                                            "hw.optional.armv8_2_sha512");
    arm64_host_has_crc32 = arm64_host_flag("hw.optional.arm.FEAT_CRC32",
                                           "hw.optional.armv8_crc32");
    arm64_host_has_dotprod = arm64_host_flag("hw.optional.arm.FEAT_DotProd", "");
    arm64_host_has_i8mm = arm64_host_flag("hw.optional.arm.FEAT_I8MM", "");
    arm64_host_has_half = arm64_host_flag("hw.optional.arm.FEAT_FP16", "");
#elif defined(__linux__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    arm64_host_has_sha512 = hwcap & (1ul << 21); // HWCAP_SHA512
    arm64_host_has_crc32 = hwcap & (1ul << 7);   // HWCAP_CRC32
    arm64_host_has_dotprod = hwcap & (1ul << 20);              // HWCAP_ASIMDDP
    arm64_host_has_i8mm = getauxval(AT_HWCAP2) & (1ul << 13);  // HWCAP2_I8MM
    arm64_host_has_half = (hwcap & (3ul << 9)) == 3ul << 9;    // HWCAP_FPHP, HWCAP_ASIMDHP
#endif
    // Anything unprobed stays false: the soft paths are always correct.
    // Test escape hatch: exercise the pre-A13/pre-A10 soft paths on a
    // host that has the native instructions.
    const char *force = getenv("ISH_ARM64_FORCE_SOFT_CRYPTO");
    if (force != NULL && *force == '1')
        arm64_host_has_sha512 = arm64_host_has_crc32 = arm64_host_has_dotprod = arm64_host_has_i8mm =
                arm64_host_has_half = false;
}

// -O0 idiom fusion (see memory.S's "Fused -O0 idioms" section): starting
// from a plain fast-eligible LDR (unsigned-imm form, 32/64-bit, rt != 31),
// peek at the following instructions and fuse gcc's stack-slot patterns
// into one gadget:
//
//   ldr Xt,[B,#o]; add/sub Xt,Xt,#imm (no flags); str Xt,[B,#o]
//     -> rmw_{add,sub}i_fast{32,64}
//   ldr Xa,[B1,#o1]; ldr Xb,[B2,#o2]; OP Xd,Xa,Xb; str Xd,[B3,#o3]
//     -> ldld{op}_st_fast{32,64}   (OP: plain add/sub/and/orr/eor, shift 0)
//
// Aliasing guards keep the fault-restart contract sound (a replayed
// sub-instruction must see exactly the register state the unfused
// sequence would have had — see memory.S): Xa != Xb, B2 != Xa, the store
// base is none of {Xa, Xb, Xd}, and the RMW form's base is not its data
// register. SUB fuses only in Xa - Xb operand order; the commutative ops
// accept either order. Same lookahead-consume precedent as
// gen_arm64_peek_bcond. Returns true if a fused gadget was emitted (the
// extra instructions are consumed); false leaves state untouched.
static bool gen_arm64_try_ldst_fusion(struct gen_state *state, struct tlb *tlb,
        unsigned size, unsigned rt, unsigned rn, uint64_t off) {
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_LDST) || state->single_step)
        return false;
    extern void gadget_arm64_rmw_addi_fast64(void), gadget_arm64_rmw_subi_fast64(void);
    extern void gadget_arm64_rmw_addi_fast32(void), gadget_arm64_rmw_subi_fast32(void);
    extern void gadget_arm64_ldldadd_st_fast64(void), gadget_arm64_ldldsub_st_fast64(void);
    extern void gadget_arm64_ldldand_st_fast64(void), gadget_arm64_ldldorr_st_fast64(void);
    extern void gadget_arm64_ldldeor_st_fast64(void);
    extern void gadget_arm64_ldldadd_st_fast32(void), gadget_arm64_ldldsub_st_fast32(void);
    extern void gadget_arm64_ldldand_st_fast32(void), gadget_arm64_ldldorr_st_fast32(void);
    extern void gadget_arm64_ldldeor_st_fast32(void);
    unsigned sf = size == 3;
    uint32_t str_match = ((uint32_t) size << 30) | 0x39000000; // same-width STR (unsigned imm)
    uint32_t i2;
    if (!tlb_read(tlb, state->arm64_ip, &i2, sizeof(i2)))
        return false;

    // ldr; ldr; op; str
    if ((i2 & 0xffc00000) == (str_match | 0x00400000)) { // same-width LDR (opc=1)
        unsigned rb = i2 & 0x1f, rn2 = (i2 >> 5) & 0x1f;
        uint64_t off2 = (uint64_t) ((i2 >> 10) & 0xfff) << size;
        uint32_t i3, i4;
        if (rb == 31 || rb == rt || rn2 == rt ||
                !tlb_read(tlb, state->arm64_ip + 4, &i3, sizeof(i3)) ||
                !tlb_read(tlb, state->arm64_ip + 8, &i4, sizeof(i4)))
            goto try_rmw;
        // plain shifted-register ALU op, shift amount 0, no flags, right sf
        static void *const ldld_table[5][2] = {
            {(void *) gadget_arm64_ldldadd_st_fast32, (void *) gadget_arm64_ldldadd_st_fast64},
            {(void *) gadget_arm64_ldldsub_st_fast32, (void *) gadget_arm64_ldldsub_st_fast64},
            {(void *) gadget_arm64_ldldand_st_fast32, (void *) gadget_arm64_ldldand_st_fast64},
            {(void *) gadget_arm64_ldldorr_st_fast32, (void *) gadget_arm64_ldldorr_st_fast64},
            {(void *) gadget_arm64_ldldeor_st_fast32, (void *) gadget_arm64_ldldeor_st_fast64},
        };
        int op;
        switch (i3 & 0x7fe0fc00) {
        case 0x0b000000: op = 0; break; // ADD (shifted reg), shift 0
        case 0x4b000000: op = 1; break; // SUB
        case 0x0a000000: op = 2; break; // AND
        case 0x2a000000: op = 3; break; // ORR
        case 0x4a000000: op = 4; break; // EOR
        default: goto try_rmw;
        }
        if (((i3 >> 31) & 1) != sf)
            goto try_rmw;
        unsigned rn3 = (i3 >> 5) & 0x1f, rm3 = (i3 >> 16) & 0x1f, rd3 = i3 & 0x1f;
        bool in_order = rn3 == rt && rm3 == rb;
        bool swapped = rn3 == rb && rm3 == rt;
        if (rd3 == 31 || !(in_order || (swapped && op != 1)))
            goto try_rmw;
        if ((i4 & 0xffc00000) != str_match)
            goto try_rmw;
        unsigned rt4 = i4 & 0x1f, rn4 = (i4 >> 5) & 0x1f;
        if (rt4 != rd3 || rn4 == rt || rn4 == rb || rn4 == rd3)
            goto try_rmw;
        uint64_t off3 = (uint64_t) ((i4 >> 10) & 0xfff) << size;
        gen(state, (unsigned long) ldld_table[op][sf]);
        gen(state, gen_arm64_reg_slot(rt) | (gen_arm64_reg_slot(rn) << 16));
        gen(state, off);
        gen(state, state->arm64_orig_ip);
        gen(state, gen_arm64_reg_slot(rb) | (gen_arm64_reg_slot(rn2) << 16));
        gen(state, off2);
        gen(state, state->arm64_orig_ip + 4);
        gen(state, gen_arm64_reg_slot(rd3) | (gen_arm64_reg_slot(rn4) << 16));
        gen(state, off3);
        gen(state, state->arm64_orig_ip + 12);
        state->arm64_ip += 12; // consume ldr2 + op + str
        return true;
    }

try_rmw:
    // ldr; add/sub-imm in place; str back to the same slot
    {
        // ADD/SUB (immediate), no flags: sf|op|0|100010|sh|imm12|rn|rd
        // (mask leaves op free — bit 30 picks add vs sub below — and
        // pins S=0: flag-setting forms keep the generic path.)
        if ((i2 & 0x3f800000) != 0x11000000 || ((i2 >> 31) & 1) != sf)
            return false;
        unsigned rd2 = i2 & 0x1f, rn2 = (i2 >> 5) & 0x1f;
        if (rd2 != rt || rn2 != rt || rn == rt)
            return false;
        uint64_t imm = (i2 >> 10) & 0xfff;
        if ((i2 >> 22) & 1)
            imm <<= 12;
        uint32_t i3;
        if (!tlb_read(tlb, state->arm64_ip + 4, &i3, sizeof(i3)))
            return false;
        if ((i3 & 0xffc00000) != str_match)
            return false;
        unsigned rt3 = i3 & 0x1f, rn3 = (i3 >> 5) & 0x1f;
        if (rt3 != rt || rn3 != rn || (uint64_t) (((i3 >> 10) & 0xfff)) << size != off)
            return false;
        bool is_sub = (i2 >> 30) & 1;
        static void *const rmw_table[2][2] = {
            {(void *) gadget_arm64_rmw_addi_fast32, (void *) gadget_arm64_rmw_addi_fast64},
            {(void *) gadget_arm64_rmw_subi_fast32, (void *) gadget_arm64_rmw_subi_fast64},
        };
        gen(state, (unsigned long) rmw_table[is_sub][sf]);
        gen(state, gen_arm64_reg_slot(rt) | (gen_arm64_reg_slot(rn) << 16));
        gen(state, off);
        gen(state, state->arm64_orig_ip);
        gen(state, imm);
        gen(state, state->arm64_orig_ip + 8);
        state->arm64_ip += 8; // consume the ALU op + str
        return true;
    }
}

// Load + compare + branch fusion (control.S's fused_ldcmpr family): the
// -O0 loop-exit idiom
//
//   ldr Xt,[B,#o]; [movz/movk chain -> Xc]; cmp Rn, Rm; b.cond
//
// becomes [mov_const Xc] + ONE gadget. The optional constant chain between
// the load and the compare is folded and emitted BEFORE the load —
// reorder-safe because Xc is guarded away from the load's base and target
// (and a load-fault replay recomputes the identical constant), and
// guest-invisible otherwise since no fault point separates them in the
// fused block. Returns true with the block ended (caller returns 0).
static bool gen_arm64_try_ld_cmp_fusion(struct gen_state *state, struct tlb *tlb,
        unsigned size, unsigned rt, unsigned rn, uint64_t off) {
    if (!arm64_fuse_pass_enabled(JIT_FUSE_A64_LDCMP) || state->single_step)
        return false;
    extern void gadget_arm64_mov_const(void);
    extern void *const arm64_fused_ldcmpr64_table[14];
    extern void *const arm64_fused_ldcmpr32_table[14];
    unsigned sf = size == 3;
    uint64_t scan = state->arm64_ip;
    uint32_t next;
    if (!tlb_read(tlb, scan, &next, sizeof(next)))
        return false;
    // Optional MOVZ/MOVN(+MOVK chain) materializing a compare operand.
    bool have_const = false;
    unsigned rc = 0;
    uint64_t cval = 0;
    if ((next & 0x1f800000) == 0x12800000) {
        unsigned copc = (next >> 29) & 3, chw = (next >> 21) & 3;
        unsigned csf = (next >> 31) & 1;
        rc = next & 0x1f;
        if ((copc != 0b00 && copc != 0b10) || rc == 31 || rc == rt || rc == rn ||
                (!csf && chw >= 2))
            return false;
        cval = ((uint64_t) ((next >> 5) & 0xffff)) << (chw * 16);
        if (copc == 0b00)
            cval = ~cval;
        if (!csf)
            cval &= 0xffffffff;
        scan += 4;
        // gen_arm64_fits_block: bound the scan so the fused consumption
        // (this chain + the cmp + b.cond below) can't exceed the page
        // budget; a budget-stopped chain fails the cmp match below and
        // declines to fuse, leaving everything unconsumed.
        while (gen_arm64_fits_block(state, scan + 4) &&
                tlb_read(tlb, scan, &next, sizeof(next)) &&
                (next & 0x7f800000) == 0x72800000 && // MOVK
                ((next >> 31) & 1) == csf && (next & 0x1f) == rc &&
                (csf || ((next >> 21) & 0x3) < 2)) {
            unsigned hw2 = (next >> 21) & 0x3;
            uint64_t imm2 = (next >> 5) & 0xffff;
            cval = (cval & ~(0xffffULL << (hw2 * 16))) | (imm2 << (hw2 * 16));
            scan += 4;
        }
        have_const = true;
        if (!tlb_read(tlb, scan, &next, sizeof(next)))
            return false;
    }
    // CMP = SUBS to ZR, shifted register, shift 0, width matching the load.
    // ZR compare operands keep the generic path (no slot to read them from).
    if ((next & 0x7fe0fc00) != 0x6b000000 || (next & 0x1f) != 31 ||
            ((next >> 31) & 1) != sf)
        return false;
    unsigned cmp_rn = (next >> 5) & 0x1f, cmp_rm = (next >> 16) & 0x1f;
    if (cmp_rn == 31 || cmp_rm == 31)
        return false;
    scan += 4;
    if (!tlb_read(tlb, scan, &next, sizeof(next)) ||
            (next & 0xff000010) != 0x54000000 || (next & 0xf) >= 14)
        return false;
    uint64_t taken = scan + (uint64_t) arm64_branch_imm19(next);
    uint64_t fallthrough = scan + 4;
    scan += 4;
    // Final page-budget gate on the whole fused consumption (the loop
    // bound above keeps the scan short, but the trailing cmp + b.cond
    // still add 8 bytes). Declining here consumes nothing: the caller
    // emits the plain unfused load and later steps handle the rest.
    if (!gen_arm64_fits_block(state, scan))
        return false;

    if (have_const) {
        gen(state, (unsigned long) gadget_arm64_mov_const);
        gen(state, gen_arm64_reg_slot(rc));
        gen(state, cval);
    }
    void *const *table = sf ? arm64_fused_ldcmpr64_table : arm64_fused_ldcmpr32_table;
    gen(state, (unsigned long) table[next & 0xf]);
    gen(state, gen_arm64_reg_slot(rt) | (gen_arm64_reg_slot(rn) << 16) |
               (gen_arm64_reg_slot(cmp_rn) << 32) | (gen_arm64_reg_slot(cmp_rm) << 48));
    gen(state, off);
    gen(state, state->arm64_orig_ip);
    gen(state, taken | 0x8000000000000000ULL);
    state->jump_ip[0] = state->size - 1;
    gen(state, fallthrough | 0x8000000000000000ULL);
    state->jump_ip[1] = state->size - 1;
    state->arm64_ip = scan;
    return true;
}

// AArch64 guest code generator — Phase A of the JIT gadget port
// (aarch64_guest_plan.md). Emits gadget-array entries for jit/guest-arm64/'s
// ported gadgets instead of computing results directly, the same relationship
// emu/arm64_interp.c's arm64_execute() has to real semantics but one level
// removed (that file computes results now; this one emits an instruction
// for the host CPU to compute them later, in the compiled block). Field
// extraction here deliberately mirrors arm64_execute()'s masks exactly —
// same bit layout, same instruction subset (movz/movk/movn, adr/adrp, svc
// in this first slice) — so a reader comparing the two files sees the same
// decode logic, just packing gadget parameters instead of registers.
//
// Undefined/unhandled instructions emit the existing shared gadget_interrupt
// (jit/gadgets-aarch64/entry.S's `.gadget interrupt`, already used by the
// i386 JIT for the same purpose — reused directly, not re-implemented) with
// INT_UNDEFINED, ending the block there. No interpreter fallback, matching
// i386's own precedent (aarch64_guest_plan.md's direction-change rationale).
// Emit an INT_UNDEFINED interrupt for an unallocated (or unported) arm64
// encoding and end the block, so the guest gets SIGILL at the right PC.
// Logs the encoding: a matched-family-but-rejected-variant SIGILL is
// otherwise invisible (the "no gadget" warning only covers the final
// decoder fallthrough).
static int gen_arm64_undefined_at(struct gen_state *state, uint32_t insn) {
    extern void gadget_arm64_interrupt(void);
    if (insn != 0)
        printk("WARNING: arm64 JIT: rejected encoding %#010x at pc %#llx\n",
               insn, (unsigned long long) state->arm64_orig_ip);
    gen(state, (unsigned long) gadget_arm64_interrupt);
    gen(state, INT_UNDEFINED);
    gen(state, state->arm64_orig_ip);
    gen(state, state->arm64_orig_ip);
    return 0;
}
#define gen_arm64_undefined(state) gen_arm64_undefined_at(state, insn)

// What a family of gen_step_arm64's arms returns for an instruction that is
// not one of its own: none of them returns a negative number otherwise.
#define ARM64_NOT_MINE (-1)

// The gadgets gen_step_arm64's arms name most often.
extern void gadget_interrupt(void);
extern void gadget_arm64_movz(void);
extern void gadget_arm64_movk(void);
extern void gadget_arm64_movn(void);
extern void gadget_arm64_adr(void);
extern void gadget_arm64_svc(void);
extern void gadget_arm64_b(void);
extern void gadget_arm64_bl(void);
extern void gadget_arm64_br(void);
extern void gadget_arm64_blr(void);
extern void gadget_arm64_ret(void);
extern void gadget_arm64_cbz(void);
extern void gadget_arm64_cbnz(void);
extern void gadget_arm64_tbz(void);
extern void gadget_arm64_tbnz(void);
extern void gadget_arm64_bcond_eq(void), gadget_arm64_bcond_ne(void);
extern void gadget_arm64_bcond_cs(void), gadget_arm64_bcond_cc(void);
extern void gadget_arm64_bcond_mi(void), gadget_arm64_bcond_pl(void);
extern void gadget_arm64_bcond_vs(void), gadget_arm64_bcond_vc(void);
extern void gadget_arm64_bcond_hi(void), gadget_arm64_bcond_ls(void);
extern void gadget_arm64_bcond_ge(void), gadget_arm64_bcond_lt(void);
extern void gadget_arm64_bcond_gt(void), gadget_arm64_bcond_le(void);
extern void gadget_arm64_add_imm(void);
extern void gadget_arm64_sub_imm(void);
extern void gadget_arm64_ldp64(void), gadget_arm64_ldp32(void);
extern void gadget_arm64_stp64(void), gadget_arm64_stp32(void);
