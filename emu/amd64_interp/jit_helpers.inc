// Part of emu/amd64_interp.c, which #includes it here: the helpers the amd64
// translator's gadgets call: syscall, RDTSC, VMCALL and the vector operations
// it bridges. Not compiled on its own: kept in amd64_interp.c's translation
// unit, whose static helpers inline into the interpreter's hot path.

int amd64_jit_syscall(struct cpu_state *cpu, struct tlb *tlb,
        unsigned long next_ip) {
    guest_addr_t checked_next_ip;
    (void) tlb;
    if (!amd64_guest_addr_ok((qword_t) next_ip, 1, &checked_next_ip)) {
        printk("[amd64-jit] bad-syscall-next from=%#llx next=%#llx\n",
               (unsigned long long) cpu->amd64_rip,
               (unsigned long long) next_ip);
        cpu->amd64_rip = (qword_t) next_ip;
        amd64_sync_legacy_regs(cpu);
        return INT_GPF;
    }
    cpu->amd64_rip = (qword_t) next_ip;
    amd64_sync_legacy_regs(cpu);
    return INT_AMD64_SYSCALL;
}

int amd64_jit_rdtsc(struct cpu_state *cpu, struct tlb *tlb,
        unsigned long next_ip) {
    guest_addr_t checked_next_ip;
    qword_t tsc;
    (void) tlb;
    if (!amd64_guest_addr_ok((qword_t) next_ip, 1, &checked_next_ip))
        return INT_GPF;
    tsc = amd64_rdtsc_value();
    amd64_reg_set(cpu, amd64_rax, 32, (dword_t) tsc);
    amd64_reg_set(cpu, amd64_rdx, 32, (dword_t) (tsc >> 32));
    cpu->amd64_rip = (qword_t) next_ip;
    amd64_sync_legacy_regs(cpu);
    return INT_NONE;
}

// XGETBV (0f 01 d0). Not optional once CPUID advertises OSXSAVE: glibc runs
// this immediately after seeing that bit to decide whether the OS enabled the
// YMM/ZMM state, so SIGILL here would kill every glibc process at startup.
//
// JIT-side only, deliberately: the amd64 interpreter is being retired, so a
// parallel copy there would be work with a known expiry date, and worse, it
// would let this instruction appear to work today via the interpreter fallback
// and then vanish when the fallback goes.
// VMCALL (0f 01 c1), the JIT's way into amd64_vmcall. Plain prefixes only, so
// the instruction is exactly three bytes and a fault reports next_ip - 3.
int amd64_jit_vmcall(struct cpu_state *cpu, struct tlb *tlb,
        unsigned long next_ip) {
    guest_addr_t checked_next_ip;
    (void) tlb;
    if (!amd64_guest_addr_ok((qword_t) next_ip, 1, &checked_next_ip))
        return INT_GPF;
    int intr = amd64_vmcall(cpu);
    cpu->amd64_rip = (qword_t) (intr == INT_NONE ? next_ip : next_ip - 3);
    amd64_sync_legacy_regs(cpu);
    return intr;
}

enum amd64_jit_mem_meta {
    AMD64_JIT_MEM_OPCODE_SHIFT = 0,
    AMD64_JIT_MEM_REG_SHIFT = 8,
    AMD64_JIT_MEM_SIZE_SHIFT = 12,
    AMD64_JIT_MEM_BASE_SHIFT = 20,
    AMD64_JIT_MEM_INDEX_SHIFT = 24,
    AMD64_JIT_MEM_SCALE_SHIFT = 28,
    AMD64_JIT_MEM_HAS_BASE = 1ul << 30,
    AMD64_JIT_MEM_HAS_INDEX = 1ul << 31,
    AMD64_JIT_MEM_RIP_REL = 1ul << 32,
    AMD64_JIT_MEM_FS = 1ul << 33,
    AMD64_JIT_MEM_REX_PRESENT = 1ul << 34,
    // Set for a LOCK-prefixed <alu> [mem], reg. The gen.c block that emits
    // this helper is the one amd64 JIT path that never rejected the prefix,
    // so a locked ALU op was compiled straight into the non-atomic
    // read/compute/write below and lost updates against other guest threads.
    AMD64_JIT_MEM_LOCK = 1ul << 35,
    // A 65 (GS) override, as AMD64_JIT_MEM_FS is a 64 (FS) one.
    AMD64_JIT_MEM_GS = 1ul << 36,
};

// Instrumentation: every 0F vector op the amd64 JIT can't do as a native gadget
// is COMPILED into a bridge to this C helper (no compile-fallback — it runs
// per-op at runtime). Count by op2 so we can rank which vector ops are worth a
// real gadget. ISH_TRACE_AMD64_JIT_STATS=1.
//
// This comment used to claim "that bridge is the dominant amd64-JIT cost". It is
// not, and the claim was load-bearing enough to misdirect optimization work, so:
// measured on an -O2 build, the amd64_jit_0f_vec_rm subtree is 0.68% of busy
// samples on `gcc -O2 -S`, and 0% on a busybox shell loop and on python3.
// The counter here is what made it look dominant -- it records >1,048,576 bridges
// per cc1 compile (48% `0f db` PAND, 46% `0f df` PANDN) -- but a large COUNT of a
// cheap operation is not a large share of TIME. The genuinely dominant cost in
// this engine is the OTHER bridge family, gadget_helper_tlb_N_retint (41.6% of
// busy time on a shell loop, 28.0% on python), whose helpers re-decode their own
// instruction in C on every execution. Rank by profile share, not by counter.
static unsigned long amd64_jit_vec_bridge_by_op2[256];
static unsigned long amd64_jit_vec_bridge_total;

static void amd64_jit_note_vec_bridge(unsigned long op2) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_TRACE_AMD64_JIT_STATS") != NULL ? 1 : 0;
    if (!enabled)
        return;
    __atomic_fetch_add(&amd64_jit_vec_bridge_by_op2[op2 & 0xff], 1, __ATOMIC_RELAXED);
    unsigned long total = __atomic_add_fetch(&amd64_jit_vec_bridge_total, 1, __ATOMIC_RELAXED);
    if (total < 256 || (total & (total - 1)) != 0)
        return; // dump a sorted ranking at each power of two >= 256
    struct { unsigned op2; unsigned long count; } ent[256];
    unsigned n = 0;
    for (unsigned k = 0; k < 256; k++) {
        unsigned long c = __atomic_load_n(&amd64_jit_vec_bridge_by_op2[k], __ATOMIC_RELAXED);
        if (c != 0) { ent[n].op2 = k; ent[n].count = c; n++; }
    }
    for (unsigned i = 1; i < n; i++) {
        unsigned o = ent[i].op2; unsigned long c = ent[i].count; unsigned j = i;
        while (j > 0 && ent[j - 1].count < c) { ent[j] = ent[j - 1]; j--; }
        ent[j].op2 = o; ent[j].count = c;
    }
    fprintf(stderr, "[amd64-jit-bridge] vec-bridges=%lu distinct-op2=%u (top by frequency):\n", total, n);
    unsigned show = n < 20 ? n : 20;
    for (unsigned i = 0; i < show; i++) {
        unsigned long pm = 1000UL * ent[i].count / total;
        fprintf(stderr, "[amd64-jit-bridge]   0f %02x  count=%lu  (%lu.%lu%%)\n",
               ent[i].op2, ent[i].count, pm / 10, pm % 10);
    }
}

// --- Packed/scalar SSE floating-point helpers with x86-faithful semantics ---
//
// These back the sqrt/reciprocal/conversion families decoded below (0F 51/52/53,
// 0F 5A packed, 0F 5B, 0F E6). The host is arm64, whose FP corner cases differ
// from x86 in two places we must correct: the sign of a sqrt-of-negative QNaN,
// and float->int overflow saturation. Everything else (NaN propagation, the
// quieting of widened/narrowed NaNs, round-to-nearest of in-range values) is
// IEEE-754 and already matches between arm64 and x86.

// x86 SQRT of a negative (non-NaN) operand returns the real-indefinite QNaN
// 0xffc00000 / 0xfff8000000000000 (sign bit set). arm64's sqrtf/sqrt yield a
// positive-signed NaN there, so substitute the x86 indefinite explicitly.
// -0.0 is not < 0 (sqrt(-0)=-0) and NaN inputs are not < 0 (sqrtf quiets them):
// both fall through to the host, which already matches x86.
static inline float amd64_sse_sqrt_f32(float x) {
    if (x < 0.0f) {
        fpenv_raise_invalid();
        uint32_t bits = 0xffc00000u;
        float r;
        memcpy(&r, &bits, sizeof(r));
        return r;
    }
    return sqrtf(x);
}
static inline double amd64_sse_sqrt_f64(double x) {
    if (x < 0.0) {
        fpenv_raise_invalid();
        uint64_t bits = 0xfff8000000000000ull;
        double r;
        memcpy(&r, &bits, sizeof(r));
        return r;
    }
    return sqrt(x);
}

// RSQRTPS/RSQRTSS and RCPPS/RCPSS are defined by the ISA only to ~11-12 bits of
// precision with an implementation-specific result, so no bit-exact reference
// exists across CPUs (or vs. Rosetta). We return the precisely-rounded
// reciprocal: error 0 is well within the architectural 1.5*2^-12 tolerance, and
// all the special values (0, -0, +/-inf, NaN, negative) match real hardware
// exactly. Code that uses these as Newton-Raphson seeds converges either way.
static inline float amd64_sse_rsqrt_f32(float x) {
    if (x < 0.0f) {
        uint32_t bits = 0xffc00000u; // rsqrt(-x) follows sqrt(-x) -> QNaN indefinite
        float r;
        memcpy(&r, &bits, sizeof(r));
        return r;
    }
    return 1.0f / sqrtf(x); // +0 -> +inf, -0 -> -inf, +inf -> +0, NaN -> NaN
}
static inline float amd64_sse_rcp_f32(float x) {
    return 1.0f / x; // 0 -> +inf, -0 -> -inf, +/-inf -> +/-0, NaN -> NaN
}

// x86 float/double -> signed int32 conversion. Out-of-range or NaN yields the
// integer indefinite 0x80000000 (NOT arm64's saturated INT_MAX/INT_MIN, which
// is why we cannot lean on a bare C cast). cvtt* truncates toward zero; cvt*
// rounds. There is no MXCSR in this emulator, so the rounding form uses the host
// default rounding direction (round-to-nearest-even) which is the x86 power-on
// MXCSR.RC; nothing in the runtime ever calls fesetround.
static inline int32_t amd64_sse_f2i_trunc(double x) {
    if (isnan(x) || x >= 2147483648.0 || x < -2147483648.0)
        return INT32_MIN;
    return (int32_t) x;
}
static inline int32_t amd64_sse_f2i_round(double x) {
    if (isnan(x))
        return INT32_MIN;
    double r = rint(x);
    if (r >= 2147483648.0 || r < -2147483648.0)
        return INT32_MIN;
    return (int32_t) r;
}

// sqrtps/sqrtpd: read all source lanes first (src may alias dst).
static inline void amd64_sse_sqrtps(const union xmm_reg *src, union xmm_reg *dst) {
    float s0 = src->f32[0], s1 = src->f32[1], s2 = src->f32[2], s3 = src->f32[3];
    dst->f32[0] = amd64_sse_sqrt_f32(s0);
    dst->f32[1] = amd64_sse_sqrt_f32(s1);
    dst->f32[2] = amd64_sse_sqrt_f32(s2);
    dst->f32[3] = amd64_sse_sqrt_f32(s3);
}
static inline void amd64_sse_sqrtpd(const union xmm_reg *src, union xmm_reg *dst) {
    double s0 = src->f64[0], s1 = src->f64[1];
    dst->f64[0] = amd64_sse_sqrt_f64(s0);
    dst->f64[1] = amd64_sse_sqrt_f64(s1);
}
static inline void amd64_sse_rsqrtps(const union xmm_reg *src, union xmm_reg *dst) {
    float s0 = src->f32[0], s1 = src->f32[1], s2 = src->f32[2], s3 = src->f32[3];
    dst->f32[0] = amd64_sse_rsqrt_f32(s0);
    dst->f32[1] = amd64_sse_rsqrt_f32(s1);
    dst->f32[2] = amd64_sse_rsqrt_f32(s2);
    dst->f32[3] = amd64_sse_rsqrt_f32(s3);
}
static inline void amd64_sse_rcpps(const union xmm_reg *src, union xmm_reg *dst) {
    float s0 = src->f32[0], s1 = src->f32[1], s2 = src->f32[2], s3 = src->f32[3];
    dst->f32[0] = amd64_sse_rcp_f32(s0);
    dst->f32[1] = amd64_sse_rcp_f32(s1);
    dst->f32[2] = amd64_sse_rcp_f32(s2);
    dst->f32[3] = amd64_sse_rcp_f32(s3);
}
// cvtps2dq/cvttps2dq: four packed floats -> four int32 (same lane count).
static inline void amd64_sse_cvtps2dq(const union xmm_reg *src, union xmm_reg *dst, bool trunc) {
    float s0 = src->f32[0], s1 = src->f32[1], s2 = src->f32[2], s3 = src->f32[3];
    dst->u32[0] = (uint32_t) (trunc ? amd64_sse_f2i_trunc(s0) : amd64_sse_f2i_round(s0));
    dst->u32[1] = (uint32_t) (trunc ? amd64_sse_f2i_trunc(s1) : amd64_sse_f2i_round(s1));
    dst->u32[2] = (uint32_t) (trunc ? amd64_sse_f2i_trunc(s2) : amd64_sse_f2i_round(s2));
    dst->u32[3] = (uint32_t) (trunc ? amd64_sse_f2i_trunc(s3) : amd64_sse_f2i_round(s3));
}
// cvtpd2dq/cvttpd2dq: two packed doubles -> two int32 in the low 64 bits;
// the high 64 bits are zeroed.
static inline void amd64_sse_cvtpd2dq(const union xmm_reg *src, union xmm_reg *dst, bool trunc) {
    double s0 = src->f64[0], s1 = src->f64[1];
    dst->u32[0] = (uint32_t) (trunc ? amd64_sse_f2i_trunc(s0) : amd64_sse_f2i_round(s0));
    dst->u32[1] = (uint32_t) (trunc ? amd64_sse_f2i_trunc(s1) : amd64_sse_f2i_round(s1));
    dst->u32[2] = 0;
    dst->u32[3] = 0;
}

// Does this legacy-SSE 0F opcode, with its mandatory prefix, take a 16-byte
// aligned m128? Such an operand that is misaligned is #GP(0) (camd;
// tests/manual/x86/sse_align_gp.c). No prefix is packed single or (for the
// integer opcodes) MMX, whose m64 never checks; 66 is packed double or
// 128-bit integer; F3/F2 are scalar except where noted. The explicitly
// unaligned moves (MOVUPS/MOVUPD, MOVDQU, LDDQU) and the m64/m32 forms
// (MOVLPS/MOVHPS, CVTPS2PD, CVTDQ2PD, MOVQ, the scalars) are not listed.
static bool amd64_sse_m128_aligned(unsigned op2, bool p66, enum amd64_rep_mode rep) {
    bool none = !p66 && rep == AMD64_REP_NONE;
    bool f3 = !p66 && rep == AMD64_REPZ;
    bool f2 = !p66 && rep == AMD64_REPNZ;
    switch (op2) {
    case 0x14: case 0x15: case 0x28: case 0x29: case 0x2b:
    case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
    case 0x58: case 0x59: case 0x5c: case 0x5d: case 0x5e: case 0x5f:
    case 0xc2: case 0xc6:
        return none || p66;                     // packed single / double
    case 0x5a: return p66;                      // CVTPD2PS (CVTPS2PD is m64)
    case 0x5b: return none || p66 || f3;        // CVTDQ2PS, CVTPS2DQ, CVTTPS2DQ
    case 0x70: return p66 || f3 || f2;          // PSHUFD, PSHUFHW, PSHUFLW
    case 0xe6: return p66 || f2;                // CVTTPD2DQ, CVTPD2DQ (F3 is m64)
    case 0x6e: case 0x7e: case 0xd6: case 0xd7: case 0xf0: case 0xf7:
    case 0x71: case 0x72: case 0x73:
        return false;
    case 0x6f: case 0x7f: return p66;           // MOVDQA (F3 is MOVDQU)
    default:
        // The 66-prefixed 128-bit integer ops: 0F 60-6D, 74-76, D1-FE.
        if ((op2 >= 0x60 && op2 <= 0x6d) || (op2 >= 0x74 && op2 <= 0x76) ||
                (op2 >= 0xd1 && op2 <= 0xfe))
            return p66;
        return false;
    }
}

int amd64_jit_0f_vec_rm(struct cpu_state *cpu, struct tlb *tlb,
        unsigned long op2, unsigned long next_ip) {
    amd64_jit_note_vec_bridge(op2);
    qword_t saved_rip = cpu->amd64_rip;
    guest_addr_t checked_next_ip;
    struct amd64_rex_prefix rex = {0};
    struct amd64_modrm modrm;
    enum amd64_seg seg_prefix = AMD64_SEG_NONE;
    bool operand_size_prefix = false;
    enum amd64_rep_mode rep_mode = AMD64_REP_NONE;
    byte_t byte;
    union xmm_reg value, src_xmm;
    union mm_reg value_mm, src_mm;
    qword_t src_scalar;
    uint8_t imm8;

    if (op2 != 0x10 && op2 != 0x11 && op2 != 0x12 && op2 != 0x13 &&
            op2 != 0x14 && op2 != 0x15 && op2 != 0x16 && op2 != 0x17 &&
            op2 != 0x2a && op2 != 0x2c && op2 != 0x2d && op2 != 0x2e && op2 != 0x2f &&
            op2 != 0x28 &&
            op2 != 0x29 && op2 != 0x50 && !(op2 >= 0x51 && op2 <= 0x5b) &&
            !(op2 >= 0x5c && op2 <= 0x5f) &&
            !(op2 >= 0x60 && op2 <= 0x62) &&
            op2 != 0x63 &&
            !(op2 >= 0x64 && op2 <= 0x66) &&
            op2 != 0x67 &&
            !(op2 >= 0x68 && op2 <= 0x6a) &&
            op2 != 0x6b &&
            op2 != 0x6c && op2 != 0x6d && op2 != 0x6e &&
            op2 != 0x6f && op2 != 0x70 && !(op2 >= 0x71 && op2 <= 0x73) &&
            !(op2 >= 0x74 && op2 <= 0x76) &&
            op2 != 0x7e && op2 != 0x7f &&
            op2 != 0xc2 &&
            op2 != 0xc4 && op2 != 0xc5 &&
            op2 != 0xc6 &&
            !(op2 >= 0xd1 && op2 <= 0xd3) &&
            op2 != 0xd4 && op2 != 0xd5 && op2 != 0xd6 && op2 != 0xd7 &&
            !(op2 >= 0xd8 && op2 <= 0xe0) &&
            op2 != 0xe1 && op2 != 0xe2 &&
            !(op2 >= 0xe3 && op2 <= 0xe5) &&
            op2 != 0xe6 && op2 != 0xe7 &&
            !(op2 >= 0xe8 && op2 <= 0xee) &&
            op2 != 0xdb && op2 != 0xeb &&
            !(op2 >= 0xf1 && op2 <= 0xf3) &&
            op2 != 0xf4 &&
            op2 != 0xf6 &&
            !(op2 >= 0xf8 && op2 <= 0xfe) &&
            op2 != 0xef)
        return INT_UNDEFINED;
    if (!amd64_guest_addr_ok((qword_t) next_ip, 1, &checked_next_ip))
        return INT_GPF;

    cpu->amd64_address_size_prefix = false;
    for (;;) {
        if (!amd64_fetch_u8(cpu, tlb, &byte))
            goto amd64_0f_vec_rm_pf;
        if (amd64_ignored_segment_prefix(byte))
            continue;
        if (byte == 0x64) {
            seg_prefix = AMD64_SEG_FS;
            continue;
        }
        if (byte == 0x65) {
            seg_prefix = AMD64_SEG_GS;
            continue;
        }
        if (byte == 0x66) {
            operand_size_prefix = true;
            continue;
        }
        if (byte == 0xf2) {
            rep_mode = AMD64_REPNZ;
            continue;
        }
        if (byte == 0xf3) {
            rep_mode = AMD64_REPZ;
            continue;
        }
        if (byte >= 0x40 && byte <= 0x4f) {
            rex.present = true;
            rex.w = (byte & 8) != 0;
            rex.r = (byte & 4) != 0;
            rex.x = (byte & 2) != 0;
            rex.b = (byte & 1) != 0;
            continue;
        }
        break;
    }
    if (byte != 0x0f)
        return INT_UNDEFINED;
    if (!amd64_fetch_u8(cpu, tlb, &byte))
        goto amd64_0f_vec_rm_pf;
    if (byte != op2)
        return INT_UNDEFINED;
    if (!amd64_decode_modrm(cpu, tlb, rex, &modrm))
        goto amd64_0f_vec_rm_pf;
    if ((op2 == 0x70 || (op2 >= 0x71 && op2 <= 0x73) || op2 == 0xc2 ||
                op2 == 0xc4 || op2 == 0xc5 || op2 == 0xc6) &&
            !amd64_fetch(cpu, tlb, &imm8, sizeof(imm8)))
        goto amd64_0f_vec_rm_pf;
    if (!modrm.is_reg && amd64_sse_m128_aligned((unsigned) op2, operand_size_prefix, rep_mode) &&
            (amd64_effective_addr(cpu, &modrm, seg_prefix) & 15) != 0) {
        cpu->amd64_rip = saved_rip;
        amd64_sync_legacy_regs(cpu);
        return INT_GPF;
    }
    cpu->amd64_rip = (qword_t) next_ip;

    if (op2 == 0x6e) {
        if (operand_size_prefix) {
            if (modrm.reg >= AMD64_XMM_COUNT)
                return INT_UNDEFINED;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32, &src_scalar))
                goto amd64_0f_vec_rm_pf;
            value.u128 = 0;
            if (rex.w)
                value.qw[0] = src_scalar;
            else
                value.u32[0] = (uint32_t) src_scalar;
            cpu->xmm[modrm.reg] = value;
        } else {
            if (modrm.reg >= 8)
                return INT_UNDEFINED;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32, &src_scalar))
                goto amd64_0f_vec_rm_pf;
            CPU_MMX(cpu, modrm.reg).qw = rex.w ? src_scalar : (uint32_t) src_scalar;
        }
    } else {
        bool pshufw = op2 == 0x70 && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool movq_mm_load = op2 == 0x6f && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool movq_mm_store = op2 == 0x7f && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool movnt_mm_store = op2 == 0xe7 && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool pmovmskb_mm = op2 == 0xd7 && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool pcmpeq_mm = op2 >= 0x74 && op2 <= 0x76 && !operand_size_prefix &&
            rep_mode == AMD64_REP_NONE;
        bool pcmpgt_mm = op2 >= 0x64 && op2 <= 0x66 && !operand_size_prefix &&
            rep_mode == AMD64_REP_NONE;
        bool punpckldq_mm = op2 == 0x62 && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool logic_mm = (op2 == 0xdb || op2 == 0xeb || op2 == 0xef) &&
            !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool packed_int = op2 == 0xd4 || (op2 >= 0xf8 && op2 <= 0xfe);
        bool packed_int_mm = packed_int && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool packed_shift = (op2 >= 0xd1 && op2 <= 0xd3) || op2 == 0xe1 || op2 == 0xe2 ||
            (op2 >= 0xf1 && op2 <= 0xf3);
        bool packed_shift_mm = packed_shift && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool packed_imm_shift = op2 >= 0x71 && op2 <= 0x73;
        bool packed_mul = op2 == 0xd5 || op2 == 0xf4;
        bool packed_mul_mm = packed_mul && !operand_size_prefix && rep_mode == AMD64_REP_NONE;
        bool packed_xmm_misc = (op2 >= 0xd8 && op2 <= 0xe0) ||
            (op2 >= 0xe3 && op2 <= 0xe5) || (op2 >= 0xe8 && op2 <= 0xee);
        bool pack_xmm = op2 == 0x63 || op2 == 0x67 || op2 == 0x6b;
        // no-66 MMX forms of the packed-int ops the original decoder omitted:
        // punpck{l,h}{bw,wd} + punpckhdq (0x60/61/68/69/6a), pack ss/us
        // (0x63/67/6b), saturating add/sub (d8/d9/dc/dd/e8/e9/ec/ed), unsigned
        // min/max (da/de), signed min/max (ea/ee), pavg (e0/e3), pmulhuw (e4),
        // psadbw (f6). Handled by the consolidated block below; vec_*64 mirror
        // the XMM vec_*128. (0x62/64/65/66 are punpckldq/pcmpgt, already handled
        // above.) NOTE: pmaddwd (f5) is intentionally NOT here -- un-gating it in
        // the top guard exposed a JIT block-chaining bug where the instruction
        // *after* an MMX pmaddwd faults (next_ip is correct, yet the next block
        // dies); left as a follow-up. i386 pmaddwd works (decode.h).
        bool mmx_extra = !operand_size_prefix && rep_mode == AMD64_REP_NONE &&
            ((op2 >= 0x60 && op2 <= 0x6b && op2 != 0x62 && op2 != 0x64 &&
              op2 != 0x65 && op2 != 0x66) ||
             op2 == 0xd8 || op2 == 0xd9 || op2 == 0xda || op2 == 0xdc ||
             op2 == 0xdd || op2 == 0xde || op2 == 0xe0 || op2 == 0xe3 ||
             op2 == 0xe4 || op2 == 0xe8 || op2 == 0xe9 || op2 == 0xea ||
             op2 == 0xec || op2 == 0xed || op2 == 0xee || op2 == 0xf6);
        if (pshufw || movq_mm_load || movq_mm_store || movnt_mm_store || pcmpeq_mm || pcmpgt_mm ||
                punpckldq_mm || logic_mm || packed_int_mm || packed_shift_mm || packed_mul_mm ||
                mmx_extra) {
            if (modrm.reg >= 8 || (modrm.is_reg && modrm.rm >= 8))
                return INT_UNDEFINED;
        } else if ((modrm.reg >= AMD64_XMM_COUNT) ||
                (modrm.is_reg && modrm.rm >= AMD64_XMM_COUNT &&
                 !(op2 == 0x7e && !operand_size_prefix && rep_mode == AMD64_REP_NONE)))
            return INT_UNDEFINED;
        if (mmx_extra) {
            if (modrm.is_reg) {
                src_mm = CPU_MMX(cpu, modrm.rm);
            } else {
                if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                    goto amd64_0f_vec_rm_pf;
                src_mm.qw = src_scalar;
            }
            value_mm = CPU_MMX(cpu, modrm.reg);
            switch (op2) {
            case 0x60: vec_unpackl_bw64(NULL, &src_mm, &value_mm); break;
            case 0x61: vec_unpackl_w64(NULL, &src_mm, &value_mm); break;
            case 0x63: vec_packss_w64(NULL, &src_mm, &value_mm); break;
            case 0x67: vec_packsu_w64(NULL, &src_mm, &value_mm); break;
            case 0x68: vec_unpackh_bw64(NULL, &src_mm, &value_mm); break;
            case 0x69: vec_unpackh_w64(NULL, &src_mm, &value_mm); break;
            case 0x6a: vec_unpackh_d64(NULL, &src_mm, &value_mm); break;
            case 0x6b: vec_packss_d64(NULL, &src_mm, &value_mm); break;
            case 0xd8: vec_subus_b64(NULL, &src_mm, &value_mm); break;
            case 0xd9: vec_subus_w64(NULL, &src_mm, &value_mm); break;
            case 0xda: vec_min_ub64(NULL, &src_mm, &value_mm); break;
            case 0xdc: vec_addus_b64(NULL, &src_mm, &value_mm); break;
            case 0xdd: vec_addus_w64(NULL, &src_mm, &value_mm); break;
            case 0xde: vec_max_ub64(NULL, &src_mm, &value_mm); break;
            case 0xe0: vec_avg_b64(NULL, &src_mm, &value_mm); break;
            case 0xe3: vec_avg_w64(NULL, &src_mm, &value_mm); break;
            case 0xe4: vec_muluu64(NULL, &src_mm, &value_mm); break;
            case 0xe8: vec_subss_b64(NULL, &src_mm, &value_mm); break;
            case 0xe9: vec_subss_w64(NULL, &src_mm, &value_mm); break;
            case 0xea: vec_mins_w64(NULL, &src_mm, &value_mm); break;
            case 0xec: vec_addss_b64(NULL, &src_mm, &value_mm); break;
            case 0xed: vec_addss_w64(NULL, &src_mm, &value_mm); break;
            case 0xee: vec_maxs_w64(NULL, &src_mm, &value_mm); break;
            case 0xf6: vec_sumabs_w64(NULL, &src_mm, &value_mm); break;
            }
            CPU_MMX(cpu, modrm.reg) = value_mm;
            cpu->amd64_rip = (qword_t) next_ip;
            amd64_sync_legacy_regs(cpu);
            return INT_NONE;
        }
        if (op2 == 0x10 || op2 == 0x28) {
            if (op2 == 0x10 && rep_mode == AMD64_REPZ) {
                if (operand_size_prefix)
                    return INT_UNDEFINED;
                value = cpu->xmm[modrm.reg];
                if (modrm.is_reg) {
                    value.u32[0] = cpu->xmm[modrm.rm].u32[0];
                } else {
                    value.u128 = 0;
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    value.u32[0] = (uint32_t) src_scalar;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0x10 && rep_mode == AMD64_REPNZ) {
                if (operand_size_prefix)
                    return INT_UNDEFINED;
                value = cpu->xmm[modrm.reg];
                if (modrm.is_reg) {
                    value.qw[0] = cpu->xmm[modrm.rm].qw[0];
                } else {
                    value.u128 = 0;
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    value.qw[0] = src_scalar;
                }
                cpu->xmm[modrm.reg] = value;
            } else {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &value))
                    goto amd64_0f_vec_rm_pf;
                cpu->xmm[modrm.reg] = value;
            }
        } else if (op2 == 0x2a) {
            if (operand_size_prefix ||
                    (rep_mode != AMD64_REPZ && rep_mode != AMD64_REPNZ))
                return INT_UNDEFINED;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32, &src_scalar))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPNZ) {
                value.f64[0] = rex.w ? (double) (sqword_t) src_scalar
                                     : (double) (int32_t) src_scalar;
            } else {
                value.f32[0] = rex.w ? (float) (sqword_t) src_scalar
                                     : (float) (int32_t) src_scalar;
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0x2c || op2 == 0x2d) {
            qword_t result;
            if (operand_size_prefix ||
                    (rep_mode != AMD64_REPZ && rep_mode != AMD64_REPNZ))
                return INT_UNDEFINED;
            if (rep_mode == AMD64_REPNZ) {
                double src_double;
                if (modrm.is_reg) {
                    src_double = cpu->xmm[modrm.rm].f64[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_double = *(double *) &src_scalar;
                }
                result = (op2 == 0x2d) ? amd64_cvt_scalar_to_int(src_double, rex.w)
                                       : amd64_cvtt_scalar_to_int(src_double, rex.w);
            } else {
                float src_float;
                uint32_t src_word;
                if (modrm.is_reg) {
                    src_float = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_word = (uint32_t) src_scalar;
                    src_float = *(float *) &src_word;
                }
                result = (op2 == 0x2d) ? amd64_cvt_scalar_to_int((double) src_float, rex.w)
                                       : amd64_cvtt_scalar_to_int((double) src_float, rex.w);
            }
            amd64_reg_set(cpu, modrm.reg, rex.w ? 64 : 32, result);
        } else if (op2 == 0x2e || op2 == 0x2f) {
            if (rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            if (operand_size_prefix) {
                double lhs = cpu->xmm[modrm.reg].f64[0];
                double rhs;
                if (modrm.is_reg) {
                    rhs = cpu->xmm[modrm.rm].f64[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    rhs = *(double *) &src_scalar;
                }
                amd64_set_fp_compare_flags(cpu, lhs < rhs ? -1 : (lhs > rhs ? 1 : 0),
                        isnan(lhs) || isnan(rhs));
            } else {
                float lhs = cpu->xmm[modrm.reg].f32[0];
                float rhs;
                uint32_t src_word;
                if (modrm.is_reg) {
                    rhs = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_word = (uint32_t) src_scalar;
                    rhs = *(float *) &src_word;
                }
                amd64_set_fp_compare_flags(cpu, lhs < rhs ? -1 : (lhs > rhs ? 1 : 0),
                        isnan(lhs) || isnan(rhs));
            }
        } else if (op2 == 0x50) {
            uint32_t mask = 0;
            if (rep_mode != AMD64_REP_NONE || !modrm.is_reg || modrm.rm >= AMD64_XMM_COUNT)
                return INT_UNDEFINED;
            src_xmm = cpu->xmm[modrm.rm];
            if (operand_size_prefix) {
                mask = ((src_xmm.qw[0] >> 63) & 1u) |
                    (((src_xmm.qw[1] >> 63) & 1u) << 1);
            } else {
                for (int i = 0; i < 4; i++)
                    mask |= ((src_xmm.u32[i] >> 31) & 1u) << i;
            }
            amd64_reg_set(cpu, modrm.reg, 32, mask);
        } else if (op2 == 0x5a) {
            // F2=cvtsd2ss, F3=cvtss2sd (scalar); 66=cvtpd2ps, none=cvtps2pd (packed).
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPNZ) {
                double src_double;
                if (modrm.is_reg) {
                    src_double = cpu->xmm[modrm.rm].f64[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_double = *(double *) &src_scalar;
                }
                value.f32[0] = (float) src_double;
            } else if (rep_mode == AMD64_REPZ) {
                float src_float;
                uint32_t src_word;
                if (modrm.is_reg) {
                    src_float = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_word = (uint32_t) src_scalar;
                    src_float = *(float *) &src_word;
                }
                value.f64[0] = (double) src_float;
            } else if (operand_size_prefix) {
                // cvtpd2ps: two doubles (xmm/m128) -> two floats, high 64 zeroed.
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                vec_cvtpd2ps128(NULL, &src_xmm, &value);
            } else {
                // cvtps2pd: two floats (low 64 of xmm, or m64) -> two doubles.
                if (modrm.is_reg) {
                    src_xmm = cpu->xmm[modrm.rm];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_xmm.qw[0] = src_scalar;
                }
                vec_cvtps2pd64(NULL, &src_xmm, &value);
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0x51) {
            // sqrt: none=sqrtps, 66=sqrtpd, F3=sqrtss, F2=sqrtsd.
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPZ) {
                float s;
                if (modrm.is_reg) {
                    s = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    uint32_t w = (uint32_t) src_scalar;
                    s = *(float *) &w;
                }
                value.f32[0] = amd64_sse_sqrt_f32(s);
            } else if (rep_mode == AMD64_REPNZ) {
                double s;
                if (modrm.is_reg) {
                    s = cpu->xmm[modrm.rm].f64[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    s = *(double *) &src_scalar;
                }
                value.f64[0] = amd64_sse_sqrt_f64(s);
            } else {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                if (operand_size_prefix)
                    amd64_sse_sqrtpd(&src_xmm, &value);
                else
                    amd64_sse_sqrtps(&src_xmm, &value);
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0x52 || op2 == 0x53) {
            // 0x52 rsqrt, 0x53 rcp: none=packed-ps, F3=scalar-ss; no 66/F2 form.
            if (operand_size_prefix || rep_mode == AMD64_REPNZ)
                return INT_UNDEFINED;
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPZ) {
                float s;
                if (modrm.is_reg) {
                    s = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    uint32_t w = (uint32_t) src_scalar;
                    s = *(float *) &w;
                }
                value.f32[0] = op2 == 0x52 ? amd64_sse_rsqrt_f32(s)
                                           : amd64_sse_rcp_f32(s);
            } else {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                if (op2 == 0x52)
                    amd64_sse_rsqrtps(&src_xmm, &value);
                else
                    amd64_sse_rcpps(&src_xmm, &value);
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0x5b) {
            // none=cvtdq2ps, 66=cvtps2dq (round), F3=cvttps2dq (truncate).
            if (rep_mode == AMD64_REPNZ)
                return INT_UNDEFINED;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPZ)
                amd64_sse_cvtps2dq(&src_xmm, &value, true);
            else if (operand_size_prefix)
                amd64_sse_cvtps2dq(&src_xmm, &value, false);
            else
                vec_cvtdq2ps128(NULL, &src_xmm, &value);
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0xe6) {
            // F3=cvtdq2pd (m64 src), 66=cvttpd2dq (truncate), F2=cvtpd2dq (round).
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPZ) {
                if (modrm.is_reg) {
                    src_xmm = cpu->xmm[modrm.rm];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_xmm.qw[0] = src_scalar;
                }
                vec_cvtdq2pd64(NULL, &src_xmm, &value);
            } else if (operand_size_prefix) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                amd64_sse_cvtpd2dq(&src_xmm, &value, true);
            } else if (rep_mode == AMD64_REPNZ) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                amd64_sse_cvtpd2dq(&src_xmm, &value, false);
            } else {
                return INT_UNDEFINED; // no-prefix 0F E6 is not a valid encoding
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0x58 || op2 == 0x59 || op2 == 0x5c || op2 == 0x5d ||
                op2 == 0x5e || op2 == 0x5f) {
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPZ) {
                float lhs, rhs;
                uint32_t src_word;
                if (operand_size_prefix)
                    return INT_UNDEFINED;
                lhs = value.f32[0];
                if (modrm.is_reg) {
                    rhs = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_word = (uint32_t) src_scalar;
                    rhs = *(float *) &src_word;
                }
                switch (op2) {
                case 0x58:
                    value.f32[0] = lhs + rhs;
                    break;
                case 0x59:
                    value.f32[0] = lhs * rhs;
                    break;
                case 0x5c:
                    value.f32[0] = lhs - rhs;
                    break;
                case 0x5d:
                    value.f32[0] = lhs < rhs ? lhs : rhs;
                    break;
                case 0x5e:
                    value.f32[0] = lhs / rhs;
                    break;
                case 0x5f:
                    value.f32[0] = lhs > rhs ? lhs : rhs;
                    break;
                }
            } else if (rep_mode == AMD64_REPNZ) {
                double lhs, rhs;
                if (operand_size_prefix)
                    return INT_UNDEFINED;
                lhs = value.f64[0];
                if (modrm.is_reg) {
                    rhs = cpu->xmm[modrm.rm].f64[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    rhs = *(double *) &src_scalar;
                }
                switch (op2) {
                case 0x58:
                    value.f64[0] = lhs + rhs;
                    break;
                case 0x59:
                    value.f64[0] = lhs * rhs;
                    break;
                case 0x5c:
                    value.f64[0] = lhs - rhs;
                    break;
                case 0x5d:
                    value.f64[0] = lhs < rhs ? lhs : rhs;
                    break;
                case 0x5e:
                    value.f64[0] = lhs / rhs;
                    break;
                case 0x5f:
                    value.f64[0] = lhs > rhs ? lhs : rhs;
                    break;
                }
            } else {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                if (operand_size_prefix) {
                    switch (op2) {
                    case 0x58:
                        vec_add_p64(NULL, &src_xmm, &value);
                        break;
                    case 0x59:
                        vec_mul_p64(NULL, &src_xmm, &value);
                        break;
                    case 0x5c:
                        vec_sub_p64(NULL, &src_xmm, &value);
                        break;
                    case 0x5d:
                        value.f64[0] = value.f64[0] < src_xmm.f64[0] ? value.f64[0] : src_xmm.f64[0];
                        value.f64[1] = value.f64[1] < src_xmm.f64[1] ? value.f64[1] : src_xmm.f64[1];
                        break;
                    case 0x5e:
                        value.f64[0] /= src_xmm.f64[0];
                        value.f64[1] /= src_xmm.f64[1];
                        break;
                    case 0x5f:
                        value.f64[0] = value.f64[0] > src_xmm.f64[0] ? value.f64[0] : src_xmm.f64[0];
                        value.f64[1] = value.f64[1] > src_xmm.f64[1] ? value.f64[1] : src_xmm.f64[1];
                        break;
                    }
                } else {
                    switch (op2) {
                    case 0x58:
                        vec_add_p32(NULL, &src_xmm, &value);
                        break;
                    case 0x59:
                        vec_mul_p32(NULL, &src_xmm, &value);
                        break;
                    case 0x5c:
                        vec_sub_p32(NULL, &src_xmm, &value);
                        break;
                    case 0x5d:
                        for (int i = 0; i < 4; i++)
                            value.f32[i] = value.f32[i] < src_xmm.f32[i] ? value.f32[i] : src_xmm.f32[i];
                        break;
                    case 0x5e:
                        for (int i = 0; i < 4; i++)
                            value.f32[i] /= src_xmm.f32[i];
                        break;
                    case 0x5f:
                        for (int i = 0; i < 4; i++)
                            value.f32[i] = value.f32[i] > src_xmm.f32[i] ? value.f32[i] : src_xmm.f32[i];
                        break;
                    }
                }
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0x12) {
            if (rep_mode == AMD64_REPZ) {
                // movsldup (F3 0F 12)
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                vec_movsldup128(NULL, &src_xmm, &cpu->xmm[modrm.reg]);
            } else if (rep_mode == AMD64_REPNZ) {
                // movddup (F2 0F 12), mem reads m64
                if (modrm.is_reg) {
                    src_xmm = cpu->xmm[modrm.rm];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_xmm.qw[0] = src_scalar;
                }
                vec_movddup64(NULL, &src_xmm, &cpu->xmm[modrm.reg]);
            } else {
                if (operand_size_prefix && modrm.is_reg)
                    return INT_UNDEFINED;
                value = cpu->xmm[modrm.reg];
                if (modrm.is_reg) {
                    value.qw[0] = cpu->xmm[modrm.rm].qw[1];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    value.qw[0] = src_scalar;
                }
                cpu->xmm[modrm.reg] = value;
            }
        } else if (op2 == 0x13) {
            // movlps (NP) / movlpd (66) m64, xmm: both store xmm[63:0]; accept
            // the 66 (movlpd) form (was wrongly #UD'd). reg form is #UD.
            if (rep_mode != AMD64_REP_NONE || modrm.is_reg)
                return INT_UNDEFINED;
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64, cpu->xmm[modrm.reg].qw[0]))
                goto amd64_0f_vec_rm_pf;
        } else if (op2 == 0x14 || op2 == 0x15) {
            if (rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            if (operand_size_prefix) {
                // unpcklpd/unpckhpd: interleave the 64-bit lanes.
                if (op2 == 0x14) {
                    value.qw[1] = src_xmm.qw[0];
                } else {
                    value.qw[0] = value.qw[1];
                    value.qw[1] = src_xmm.qw[1];
                }
            } else {
                // unpcklps/unpckhps: interleave the 32-bit lanes.
                if (op2 == 0x14)
                    vec_unpackl_ps128(NULL, &src_xmm, &value);
                else
                    vec_unpackh_ps128(NULL, &src_xmm, &value);
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0x16) {
            if (rep_mode == AMD64_REPZ) {
                // movshdup (F3 0F 16)
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                vec_movshdup128(NULL, &src_xmm, &cpu->xmm[modrm.reg]);
            } else if (rep_mode != AMD64_REP_NONE) {
                return INT_UNDEFINED;
            } else {
                if (operand_size_prefix && modrm.is_reg)
                    return INT_UNDEFINED;
                value = cpu->xmm[modrm.reg];
                if (modrm.is_reg) {
                    value.qw[1] = cpu->xmm[modrm.rm].qw[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    value.qw[1] = src_scalar;
                }
                cpu->xmm[modrm.reg] = value;
            }
        } else if (op2 == 0x17) {
            // movhps (NP) / movhpd (66) m64, xmm: both store xmm[127:64]; accept
            // the 66 (movhpd) form (was wrongly #UD'd). reg form is #UD.
            if (modrm.is_reg)
                return INT_UNDEFINED;
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64, cpu->xmm[modrm.reg].qw[1]))
                goto amd64_0f_vec_rm_pf;
        } else if (op2 == 0x11 || op2 == 0x29) {
            if (op2 == 0x11 && rep_mode == AMD64_REPZ) {
                if (operand_size_prefix)
                    return INT_UNDEFINED;
                if (modrm.is_reg) {
                    cpu->xmm[modrm.rm].u32[0] = cpu->xmm[modrm.reg].u32[0];
                } else if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 32,
                            cpu->xmm[modrm.reg].u32[0])) {
                    goto amd64_0f_vec_rm_pf;
                }
            } else if (op2 == 0x11 && rep_mode == AMD64_REPNZ) {
                if (operand_size_prefix)
                    return INT_UNDEFINED;
                if (modrm.is_reg) {
                    cpu->xmm[modrm.rm].qw[0] = cpu->xmm[modrm.reg].qw[0];
                } else if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64,
                            cpu->xmm[modrm.reg].qw[0])) {
                    goto amd64_0f_vec_rm_pf;
                }
            } else {
                value = cpu->xmm[modrm.reg];
                if (!amd64_write_xmm_rm(cpu, tlb, &modrm, seg_prefix, &value))
                    goto amd64_0f_vec_rm_pf;
            }
        } else if (op2 == 0x6f) {
            if (operand_size_prefix || rep_mode == AMD64_REPZ) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &value))
                    goto amd64_0f_vec_rm_pf;
                cpu->xmm[modrm.reg] = value;
            } else if (movq_mm_load) {
                if (modrm.is_reg) {
                    CPU_MMX(cpu, modrm.reg) = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    CPU_MMX(cpu, modrm.reg).qw = src_scalar;
                }
            } else {
                return INT_UNDEFINED;
            }
        } else if (op2 == 0x70) {
            if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = src_xmm;
                vec_shuffle_d128(NULL, &src_xmm, &value, imm8);
                cpu->xmm[modrm.reg] = value;
            } else if (!operand_size_prefix && rep_mode == AMD64_REPNZ) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = src_xmm;
                vec_shuffle_lw128(NULL, &src_xmm, &value, imm8);
                cpu->xmm[modrm.reg] = value;
            } else if (!operand_size_prefix && rep_mode == AMD64_REPZ) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = src_xmm;
                vec_shuffle_hw128(NULL, &src_xmm, &value, imm8);
                cpu->xmm[modrm.reg] = value;
            } else if (pshufw) {
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                value_mm = src_mm;
                vec_shuffle_w64(NULL, &src_mm, &value_mm, imm8);
                CPU_MMX(cpu, modrm.reg) = value_mm;
            } else {
                return INT_UNDEFINED;
            }
        } else if (pack_xmm) {
            if (!operand_size_prefix || rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            if (op2 == 0x63)
                vec_packss_w128(NULL, &src_xmm, &value);
            else if (op2 == 0x67)
                vec_packsu_w128(NULL, &src_xmm, &value);
            else
                vec_packss_d128(NULL, &src_xmm, &value);
            cpu->xmm[modrm.reg] = value;
        } else if (op2 >= 0x74 && op2 <= 0x76) {
            if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = cpu->xmm[modrm.reg];
                switch (op2) {
                case 0x74:
                    vec_compare_eqb128(NULL, &src_xmm, &value);
                    break;
                case 0x75:
                    vec_compare_eqw128(NULL, &src_xmm, &value);
                    break;
                case 0x76:
                    vec_compare_eqd128(NULL, &src_xmm, &value);
                    break;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (pcmpeq_mm) {
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                value_mm = CPU_MMX(cpu, modrm.reg);
                switch (op2) {
                case 0x74:
                    vec_compare_eqb64(NULL, &src_mm, &value_mm);
                    break;
                case 0x75:
                    vec_compare_eqw64(NULL, &src_mm, &value_mm);
                    break;
                case 0x76:
                    vec_compare_eqd64(NULL, &src_mm, &value_mm);
                    break;
                }
                CPU_MMX(cpu, modrm.reg) = value_mm;
            } else {
                return INT_UNDEFINED;
            }
        } else if (op2 >= 0x64 && op2 <= 0x66) {
            if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = cpu->xmm[modrm.reg];
                switch (op2) {
                case 0x64:
                    vec_compares_gtb128(NULL, &src_xmm, &value);
                    break;
                case 0x65:
                    vec_compares_gtw128(NULL, &src_xmm, &value);
                    break;
                case 0x66:
                    vec_compares_gtd128(NULL, &src_xmm, &value);
                    break;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (pcmpgt_mm) {
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                value_mm = CPU_MMX(cpu, modrm.reg);
                switch (op2) {
                case 0x64:
                    vec_compares_gtb64(NULL, &src_mm, &value_mm);
                    break;
                case 0x65:
                    vec_compares_gtw64(NULL, &src_mm, &value_mm);
                    break;
                case 0x66:
                    vec_compares_gtd64(NULL, &src_mm, &value_mm);
                    break;
                }
                CPU_MMX(cpu, modrm.reg) = value_mm;
            } else {
                return INT_UNDEFINED;
            }
        } else if ((op2 >= 0x60 && op2 <= 0x62) || (op2 >= 0x68 && op2 <= 0x6a)) {
            if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = cpu->xmm[modrm.reg];
                switch (op2) {
                case 0x60:
                    vec_unpackl_bw128(NULL, &src_xmm, &value);
                    break;
                case 0x61:
                    vec_unpackl_w128(NULL, &src_xmm, &value);
                    break;
                case 0x62:
                    vec_unpackl_dq128(NULL, &src_xmm, &value);
                    break;
                case 0x68:
                    vec_unpackh_bw128(NULL, &src_xmm, &value);
                    break;
                case 0x69:
                    vec_unpackh_w128(NULL, &src_xmm, &value);
                    break;
                case 0x6a:
                    vec_unpackh_d128(NULL, &src_xmm, &value);
                    break;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (punpckldq_mm) {
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                value_mm = CPU_MMX(cpu, modrm.reg);
                vec_unpackl_dq64(NULL, &src_mm, &value_mm);
                CPU_MMX(cpu, modrm.reg) = value_mm;
            } else {
                return INT_UNDEFINED;
            }
        } else if (packed_int) {
            if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = cpu->xmm[modrm.reg];
                switch (op2) {
                case 0xd4:
                    vec_add_q128(NULL, &src_xmm, &value);
                    break;
                case 0xf8:
                    vec_sub_b128(NULL, &src_xmm, &value);
                    break;
                case 0xf9:
                    vec_sub_w128(NULL, &src_xmm, &value);
                    break;
                case 0xfa:
                    vec_sub_d128(NULL, &src_xmm, &value);
                    break;
                case 0xfb:
                    vec_sub_q128(NULL, &src_xmm, &value);
                    break;
                case 0xfc:
                    vec_add_b128(NULL, &src_xmm, &value);
                    break;
                case 0xfd:
                    vec_add_w128(NULL, &src_xmm, &value);
                    break;
                case 0xfe:
                    vec_add_d128(NULL, &src_xmm, &value);
                    break;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (packed_int_mm) {
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                value_mm = CPU_MMX(cpu, modrm.reg);
                switch (op2) {
                case 0xd4:
                    vec_add_q64(NULL, &src_mm, &value_mm);
                    break;
                case 0xf8:
                    vec_sub_b64(NULL, &src_mm, &value_mm);
                    break;
                case 0xf9:
                    vec_sub_w64(NULL, &src_mm, &value_mm);
                    break;
                case 0xfa:
                    vec_sub_d64(NULL, &src_mm, &value_mm);
                    break;
                case 0xfb:
                    vec_sub_q64(NULL, &src_mm, &value_mm);
                    break;
                case 0xfc:
                    vec_add_b64(NULL, &src_mm, &value_mm);
                    break;
                case 0xfd:
                    vec_add_w64(NULL, &src_mm, &value_mm);
                    break;
                case 0xfe:
                    vec_add_d64(NULL, &src_mm, &value_mm);
                    break;
                }
                CPU_MMX(cpu, modrm.reg) = value_mm;
            } else {
                return INT_UNDEFINED;
            }
        } else if (packed_imm_shift) {
            if (!operand_size_prefix || rep_mode != AMD64_REP_NONE || !modrm.is_reg ||
                    modrm.rm >= AMD64_XMM_COUNT)
                return INT_UNDEFINED;
            value = cpu->xmm[modrm.rm];
            if (op2 == 0x71) {
                switch (modrm.reg) {
                case 2:
                    vec_imm_shiftr_w128(NULL, imm8, &value);
                    break;
                case 4:
                    vec_imm_shiftrs_w128(NULL, imm8, &value);
                    break;
                case 6:
                    vec_imm_shiftl_w128(NULL, imm8, &value);
                    break;
                default:
                    return INT_UNDEFINED;
                }
            } else if (op2 == 0x72) {
                switch (modrm.reg) {
                case 2:
                    vec_imm_shiftr_d128(NULL, imm8, &value);
                    break;
                case 4:
                    vec_imm_shiftrs_d128(NULL, imm8, &value);
                    break;
                case 6:
                    vec_imm_shiftl_d128(NULL, imm8, &value);
                    break;
                default:
                    return INT_UNDEFINED;
                }
            } else {
                switch (modrm.reg) {
                case 2:
                    vec_imm_shiftr_q128(NULL, imm8, &value);
                    break;
                case 3:
                    vec_imm_shiftr_dq128(NULL, imm8, &value);
                    break;
                case 6:
                    vec_imm_shiftl_q128(NULL, imm8, &value);
                    break;
                case 7:
                    vec_imm_shiftl_dq128(NULL, imm8, &value);
                    break;
                default:
                    return INT_UNDEFINED;
                }
            }
            cpu->xmm[modrm.rm] = value;
        } else if (packed_shift) {
            if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = cpu->xmm[modrm.reg];
                switch (op2) {
                case 0xd1:
                    vec_shiftr_w128(NULL, &src_xmm, &value);
                    break;
                case 0xd2:
                    vec_shiftr_d128(NULL, &src_xmm, &value);
                    break;
                case 0xd3:
                    vec_shiftr_q128(NULL, &src_xmm, &value);
                    break;
                case 0xe1:
                    vec_shiftrs_w128(NULL, &src_xmm, &value);
                    break;
                case 0xe2:
                    vec_shiftrs_d128(NULL, &src_xmm, &value);
                    break;
                case 0xf1:
                    vec_shiftl_w128(NULL, &src_xmm, &value);
                    break;
                case 0xf2:
                    vec_shiftl_d128(NULL, &src_xmm, &value);
                    break;
                case 0xf3:
                    vec_shiftl_q128(NULL, &src_xmm, &value);
                    break;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (packed_shift_mm) {
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                value_mm = CPU_MMX(cpu, modrm.reg);
                switch (op2) {
                case 0xd1:
                    vec_shiftr_w64(NULL, &src_mm, &value_mm);
                    break;
                case 0xd2:
                    vec_shiftr_d64(NULL, &src_mm, &value_mm);
                    break;
                case 0xd3:
                    vec_shiftr_q64(NULL, &src_mm, &value_mm);
                    break;
                case 0xe1:
                    vec_shiftrs_w64(NULL, &src_mm, &value_mm);
                    break;
                case 0xe2:
                    vec_shiftrs_d64(NULL, &src_mm, &value_mm);
                    break;
                case 0xf1:
                    vec_shiftl_w64(NULL, &src_mm, &value_mm);
                    break;
                case 0xf2:
                    vec_shiftl_d64(NULL, &src_mm, &value_mm);
                    break;
                case 0xf3:
                    vec_shiftl_q64(NULL, &src_mm, &value_mm);
                    break;
                }
                CPU_MMX(cpu, modrm.reg) = value_mm;
            } else {
                return INT_UNDEFINED;
            }
        } else if (packed_mul) {
            if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = cpu->xmm[modrm.reg];
                if (op2 == 0xd5)
                    vec_mull128(NULL, &src_xmm, &value);
                else
                    vec_mulu_dq128(NULL, &src_xmm, &value);
                cpu->xmm[modrm.reg] = value;
            } else if (packed_mul_mm) {
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                value_mm = CPU_MMX(cpu, modrm.reg);
                if (op2 == 0xd5)
                    vec_mull64(NULL, &src_mm, &value_mm);
                else
                    vec_mulu_dq64(NULL, &src_mm, &value_mm);
                CPU_MMX(cpu, modrm.reg) = value_mm;
            } else {
                return INT_UNDEFINED;
            }
        } else if (op2 == 0xf6) {
            if (!operand_size_prefix || rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            vec_sumabs_w128(NULL, &src_xmm, &value);
            cpu->xmm[modrm.reg] = value;
        } else if (packed_xmm_misc) {
            if (!operand_size_prefix && rep_mode == AMD64_REP_NONE &&
                    (op2 == 0xdb || op2 == 0xdf || op2 == 0xe5 || op2 == 0xeb)) {
                // MMX (no-prefix) pand (0xdb) / pandn (0xdf) / pmulhw (0xe5) /
                // por (0xeb). mm[] has only 8 entries; a REX.R/REX.B-extended
                // index is an invalid MMX encoding (matches the logic_mm guard).
                if (modrm.reg >= 8 || (modrm.is_reg && modrm.rm >= 8))
                    return INT_UNDEFINED;
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                value_mm = CPU_MMX(cpu, modrm.reg);
                if (op2 == 0xdb)
                    vec_and_q64(NULL, &src_mm, &value_mm);
                else if (op2 == 0xdf)
                    vec_andn64(NULL, &src_mm, &value_mm);
                else if (op2 == 0xe5)
                    vec_mulu64(NULL, &src_mm, &value_mm);
                else
                    vec_or_q64(NULL, &src_mm, &value_mm);
                CPU_MMX(cpu, modrm.reg) = value_mm;
            } else {
                if (!operand_size_prefix || rep_mode != AMD64_REP_NONE)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = cpu->xmm[modrm.reg];
                switch (op2) {
                case 0xd8:
                    vec_subus_b128(NULL, &src_xmm, &value);
                    break;
                case 0xd9:
                    vec_subus_w128(NULL, &src_xmm, &value);
                    break;
                case 0xda:
                    vec_min_ub128(NULL, &src_xmm, &value);
                    break;
                case 0xdb:
                    vec_and_dq128(NULL, &src_xmm, &value);
                    break;
                case 0xdc:
                    vec_addus_b128(NULL, &src_xmm, &value);
                    break;
                case 0xdd:
                    vec_addus_w128(NULL, &src_xmm, &value);
                    break;
                case 0xde:
                    vec_max_ub128(NULL, &src_xmm, &value);
                    break;
                case 0xdf:
                    vec_andn128(NULL, &src_xmm, &value);
                    break;
                case 0xe0:
                    vec_avg_b128(NULL, &src_xmm, &value);
                    break;
                case 0xe3:
                    vec_avg_w128(NULL, &src_xmm, &value);
                    break;
                case 0xe4:
                    vec_muluu128(NULL, &src_xmm, &value);
                    break;
                case 0xe5:
                    vec_mulu128(NULL, &src_xmm, &value);
                    break;
                case 0xe8:
                    vec_subss_b128(NULL, &src_xmm, &value);
                    break;
                case 0xe9:
                    vec_subss_w128(NULL, &src_xmm, &value);
                    break;
                case 0xea:
                    vec_mins_w128(NULL, &src_xmm, &value);
                    break;
                case 0xeb:
                    vec_or_dq128(NULL, &src_xmm, &value);
                    break;
                case 0xec:
                    vec_addss_b128(NULL, &src_xmm, &value);
                    break;
                case 0xed:
                    vec_addss_w128(NULL, &src_xmm, &value);
                    break;
                case 0xee:
                    vec_maxs_w128(NULL, &src_xmm, &value);
                    break;
                }
                cpu->xmm[modrm.reg] = value;
            }
        } else if (op2 == 0xc2) {
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            imm8 &= 7;
            if (rep_mode == AMD64_REPNZ) {
                if (operand_size_prefix)
                    return INT_UNDEFINED;
                vec_single_fcmp64(NULL, &src_xmm.f64[0], &value, imm8);
            } else if (rep_mode == AMD64_REPZ) {
                if (operand_size_prefix)
                    return INT_UNDEFINED;
                vec_single_fcmp32(NULL, &src_xmm.f32[0], &value, imm8);
            } else if (operand_size_prefix) {
                vec_fcmp_p64(NULL, &src_xmm, &value, imm8);
            } else {
                for (int i = 0; i < 4; i++) {
                    float lhs = value.f32[i];
                    float rhs = src_xmm.f32[i];
                    switch (imm8) {
                    case 0:
                        value.u32[i] = lhs == rhs ? 0xffffffffu : 0;
                        break;
                    case 1:
                        value.u32[i] = lhs < rhs ? 0xffffffffu : 0;
                        break;
                    case 2:
                        value.u32[i] = lhs <= rhs ? 0xffffffffu : 0;
                        break;
                    case 3:
                        value.u32[i] = isnan(lhs) || isnan(rhs) ? 0xffffffffu : 0;
                        break;
                    case 4:
                        value.u32[i] = lhs != rhs ? 0xffffffffu : 0;
                        break;
                    case 5:
                        value.u32[i] = !(lhs < rhs) ? 0xffffffffu : 0;
                        break;
                    case 6:
                        value.u32[i] = !(lhs <= rhs) ? 0xffffffffu : 0;
                        break;
                    case 7:
                        value.u32[i] = !(isnan(lhs) || isnan(rhs)) ? 0xffffffffu : 0;
                        break;
                    }
                }
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0xc4) {
            if (!operand_size_prefix || rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 16, &src_scalar))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            value.u16[imm8 & 7] = (uint16_t) src_scalar;
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0xc5) {
            if (!operand_size_prefix || rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            amd64_reg_set(cpu, modrm.reg, 32, src_xmm.u16[imm8 & 7]);
        } else if (op2 == 0xd7) {
            uint32_t mask = 0;
            if (rep_mode != AMD64_REP_NONE || !modrm.is_reg)
                return INT_UNDEFINED;
            if (operand_size_prefix) {
                if (modrm.rm >= AMD64_XMM_COUNT)
                    return INT_UNDEFINED;
                src_xmm = cpu->xmm[modrm.rm];
                for (int i = 0; i < 16; i++)
                    mask |= ((src_xmm.u8[i] >> 7) & 1u) << i;
            } else if (pmovmskb_mm) {
                src_mm = CPU_MMX(cpu, modrm.rm);
                for (int i = 0; i < 8; i++)
                    mask |= ((src_mm.qw >> (i * 8 + 7)) & 1u) << i;
            } else {
                return INT_UNDEFINED;
            }
            amd64_reg_set(cpu, modrm.reg, 32, mask);
        } else if (op2 == 0xc6) {
            if (rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            if (operand_size_prefix)
                vec_shuffle_pd128(NULL, &src_xmm, &value, imm8);
            else
                vec_shuffle_ps128(NULL, &src_xmm, &value, imm8);
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0xd6) {
            if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                // 66 0F D6: movq xmm/m64, xmm (store low qword)
                if (modrm.is_reg)
                    return INT_UNDEFINED;
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64, cpu->xmm[modrm.reg].qw[0]))
                    goto amd64_0f_vec_rm_pf;
            } else if (rep_mode == AMD64_REPZ && !operand_size_prefix &&
                       modrm.is_reg && modrm.rm < 8) {
                // F3 0F D6: movq2dq xmm, mm — 64-bit MMX register into the low
                // qword of the XMM register, upper qword zeroed. Register-only.
                cpu->xmm[modrm.reg].qw[0] = CPU_MMX(cpu, modrm.rm).qw;
                cpu->xmm[modrm.reg].qw[1] = 0;
            } else if (rep_mode == AMD64_REPNZ && !operand_size_prefix &&
                       modrm.is_reg && modrm.reg < 8) {
                // F2 0F D6: movdq2q mm, xmm — low qword of the XMM register
                // into the MMX register. Register-only.
                CPU_MMX(cpu, modrm.reg).qw = cpu->xmm[modrm.rm].qw[0];
            } else {
                return INT_UNDEFINED;
            }
        } else if (op2 == 0xe7) {
            if (rep_mode != AMD64_REP_NONE || modrm.is_reg)
                return INT_UNDEFINED;
            if (operand_size_prefix) {
                value = cpu->xmm[modrm.reg];
                if (!amd64_write_xmm_rm(cpu, tlb, &modrm, seg_prefix, &value))
                    goto amd64_0f_vec_rm_pf;
            } else if (movnt_mm_store) {
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64, CPU_MMX(cpu, modrm.reg).qw))
                    goto amd64_0f_vec_rm_pf;
            } else {
                return INT_UNDEFINED;
            }
        } else if (op2 == 0x7f) {
            if (operand_size_prefix || rep_mode == AMD64_REPZ) {
                value = cpu->xmm[modrm.reg];
                if (!amd64_write_xmm_rm(cpu, tlb, &modrm, seg_prefix, &value))
                    goto amd64_0f_vec_rm_pf;
            } else if (movq_mm_store) {
                if (modrm.is_reg) {
                    CPU_MMX(cpu, modrm.rm) = CPU_MMX(cpu, modrm.reg);
                } else if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64,
                            CPU_MMX(cpu, modrm.reg).qw)) {
                    goto amd64_0f_vec_rm_pf;
                }
            } else {
                return INT_UNDEFINED;
            }
        } else if (op2 == 0x7e) {
            if (rep_mode == AMD64_REPZ && !operand_size_prefix) {
                value.u128 = 0;
                if (modrm.is_reg) {
                    value.qw[0] = cpu->xmm[modrm.rm].qw[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    value.qw[0] = src_scalar;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (rep_mode == AMD64_REP_NONE && !operand_size_prefix) {
                if (modrm.reg >= 8)
                    return INT_UNDEFINED;
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32,
                            rex.w ? CPU_MMX(cpu, modrm.reg).qw : (uint32_t) CPU_MMX(cpu, modrm.reg).qw))
                    goto amd64_0f_vec_rm_pf;
            } else if (rep_mode == AMD64_REP_NONE && operand_size_prefix) {
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32,
                            rex.w ? cpu->xmm[modrm.reg].qw[0] : cpu->xmm[modrm.reg].u32[0]))
                    goto amd64_0f_vec_rm_pf;
            } else {
                return INT_UNDEFINED;
            }
        } else if (op2 == 0x6c || op2 == 0x6d) {
            if (!operand_size_prefix)
                return INT_UNDEFINED;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            if (op2 == 0x6c) {
                value.qw[1] = src_xmm.qw[0];
            } else {
                value.qw[0] = value.qw[1];
                value.qw[1] = src_xmm.qw[1];
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0xdb || op2 == 0xeb) {
            if (!logic_mm)
                return INT_UNDEFINED;
            if (modrm.is_reg) {
                src_mm = CPU_MMX(cpu, modrm.rm);
            } else {
                if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                    goto amd64_0f_vec_rm_pf;
                src_mm.qw = src_scalar;
            }
            if (op2 == 0xdb)
                CPU_MMX(cpu, modrm.reg).qw &= src_mm.qw;
            else
                CPU_MMX(cpu, modrm.reg).qw |= src_mm.qw;
        } else if (op2 >= 0x54 && op2 <= 0x57) {
            if (rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                goto amd64_0f_vec_rm_pf;
            value = cpu->xmm[modrm.reg];
            switch (op2) {
            case 0x54:
                value.qw[0] &= src_xmm.qw[0];
                value.qw[1] &= src_xmm.qw[1];
                break;
            case 0x55:
                value.qw[0] = ~value.qw[0] & src_xmm.qw[0];
                value.qw[1] = ~value.qw[1] & src_xmm.qw[1];
                break;
            case 0x56:
                value.qw[0] |= src_xmm.qw[0];
                value.qw[1] |= src_xmm.qw[1];
                break;
            case 0x57:
                value.qw[0] ^= src_xmm.qw[0];
                value.qw[1] ^= src_xmm.qw[1];
                break;
            }
            cpu->xmm[modrm.reg] = value;
        } else if (op2 == 0xef) {
            if (operand_size_prefix) {
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_0f_vec_rm_pf;
                value = cpu->xmm[modrm.reg];
                value.qw[0] ^= src_xmm.qw[0];
                value.qw[1] ^= src_xmm.qw[1];
                cpu->xmm[modrm.reg] = value;
            } else if (logic_mm) {
                if (modrm.is_reg) {
                    src_mm = CPU_MMX(cpu, modrm.rm);
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_0f_vec_rm_pf;
                    src_mm.qw = src_scalar;
                }
                CPU_MMX(cpu, modrm.reg).qw ^= src_mm.qw;
            } else {
                return INT_UNDEFINED;
            }
        }
    }
    cpu->amd64_rip = (qword_t) next_ip;
    amd64_sync_legacy_regs(cpu);
    return INT_NONE;

amd64_0f_vec_rm_pf:
    cpu->amd64_rip = saved_rip;
    amd64_sync_legacy_regs(cpu);
    return INT_PF;
}

// CMPXCHG8B / CMPXCHG16B (0F C7 /1), as a bridge the gadget chain can call.
//
// It existed only inside the interpreter's mega-switch, so jit/gen.c had no arm
// for it and every one de-JITted its whole block -- the second-largest source
// of interpreter fallbacks after LOCK NOT/NEG. The semantics below are a
// transcription of that switch arm, verified equal to real hardware on values,
// EAX/EDX writeback and ZF before being moved.
//
// The LOCK prefix does not change what a single thread observes, so both the
// locked and unlocked encodings route here; only the locked one takes the
// atomic primitive. CMPXCHG16B (REX.W) requires 16-byte alignment and raises
// #GP otherwise, which is what makes a single host 128-bit compare-exchange
// legitimate.
// x87 (D8-DF), as a bridge the gadget chain can call.
//
// A thin shell around amd64_handle_x87, which is a complete D8-DF
// implementation over the same emu/fpu.c and emu/float80.c helpers the i386
// engine uses. It deliberately does NOT pre-decode the ModRM byte: the handler
// decodes its own, and pre-decoding here would advance rip twice.
//
// amd64_sync_legacy_regs on the way out is mandatory, not decorative -- FNSTSW
// AX writes RAX, so an x87 instruction can change a general-purpose register.
// The three-byte 0F 38 escape as a bridge, for the opcodes in that map that
// have no native arm (ptest, blendv, pmovsx/zx, crc32 and friends). pshufb and
// the other natively-handled members never reach here -- this arm sits after
// them -- so this is the tail of the map, not the whole of it.
//
// Unlike the x87 bridge, it takes the instruction's FIRST byte and
// advances rip itself: the length of a three-byte-escape instruction is not
// worth recomputing in gen.c when the decoder being called already does it.
// LOOP / LOOPE / LOOPNE / JRCXZ with a 0x67 address-size prefix (67 E0-E3),
// which selects the 32-bit counter ECX instead of RCX.
//
// The unprefixed forms have native gadgets; the prefixed ones had nothing. The
// JRCXZ arm's own comment said the 0x67/ECX form was "left to the bridge", but
// no such bridge existed, so it de-JITted its block -- the single last
// interpreter fallback in a full regression-suite run.
//
// Written out here rather than factored from the interpreter because the
// operation is five lines of fully-specified arithmetic, not a body worth
// sharing: decrement the 32-bit counter (which zero-extends into RCX, as every
// 32-bit write does), then branch on it and, for LOOPE/LOOPNE, on ZF.
// SSE3 horizontal add/sub (0F 7C / 7D / D0) as a bridge. Its semantics lived
// only inside the interpreter's mega-switch, so no arm could route to them and
// every haddpd/hsubps/addsubpd de-JITted its block.
int amd64_jit_sse3_haddsub(struct cpu_state *cpu, struct tlb *tlb,
        unsigned long op2, unsigned long next_ip) {
    qword_t saved_rip = cpu->amd64_rip;
    guest_addr_t checked_next_ip;
    struct amd64_rex_prefix rex = {0};
    struct amd64_modrm modrm;
    enum amd64_seg seg_prefix = AMD64_SEG_NONE;
    bool operand_size_prefix = false;
    enum amd64_rep_mode rep_mode = AMD64_REP_NONE;
    byte_t byte;
    int interrupt;

    if (op2 != 0x7c && op2 != 0x7d && op2 != 0xd0)
        return INT_UNDEFINED;
    if (!amd64_guest_addr_ok((qword_t) next_ip, 1, &checked_next_ip))
        return INT_GPF;

    cpu->amd64_address_size_prefix = false;
    for (;;) {
        if (!amd64_fetch_u8(cpu, tlb, &byte))
            goto amd64_jit_sse3_pf;
        if (amd64_ignored_segment_prefix(byte))
            continue;
        if (byte == 0x64) { seg_prefix = AMD64_SEG_FS; continue; }
        if (byte == 0x65) { seg_prefix = AMD64_SEG_GS; continue; }
        if (byte == 0x66) { operand_size_prefix = true; continue; }
        if (byte == 0xf3) { rep_mode = AMD64_REPZ; continue; }
        if (byte == 0xf2) { rep_mode = AMD64_REPNZ; continue; }
        if (byte >= 0x40 && byte <= 0x4f) {
            rex.present = true;
            rex.w = (byte & 8) != 0;
            rex.r = (byte & 4) != 0;
            rex.x = (byte & 2) != 0;
            rex.b = (byte & 1) != 0;
            continue;
        }
        break;
    }
    if (byte != 0x0f)
        return INT_UNDEFINED;
    if (!amd64_fetch_u8(cpu, tlb, &byte))
        goto amd64_jit_sse3_pf;
    if (byte != (byte_t) op2)
        return INT_UNDEFINED;
    if (!amd64_decode_modrm(cpu, tlb, rex, &modrm))
        goto amd64_jit_sse3_pf;

    interrupt = amd64_sse3_haddsub(cpu, tlb, &modrm, seg_prefix,
            operand_size_prefix, rep_mode, (byte_t) op2);
    if (interrupt == INT_UNDEFINED)
        return INT_UNDEFINED;
    if (interrupt != INT_NONE)
        goto amd64_jit_sse3_pf;
    cpu->amd64_rip = (qword_t) next_ip;
    amd64_sync_legacy_regs(cpu);
    return INT_NONE;

amd64_jit_sse3_pf:
    cpu->amd64_rip = saved_rip;
    amd64_sync_legacy_regs(cpu);
    return INT_PF;
}
