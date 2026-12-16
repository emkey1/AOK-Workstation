// Part of emu/amd64_interp.c, which #includes it here: AVX and AVX-512: VEX and
// EVEX decoding, the three VEX maps, the BMI forms and amd64_vex_step. Not
// compiled on its own: kept in amd64_interp.c's translation unit, whose static
// helpers inline into the interpreter's hot path.

// ---- AVX/AVX-512 (VEX/EVEX) support (GH #525) ----
//
// Ground truth (disassembly of the real Bun binary bundled by
// @anthropic-ai/claude-code -- see GH #525) shows pervasive compiler/stdlib
// function-multiversioning: baseline/AVX2/AVX-512 variants of hot routines
// (checksums, memcpy-style loops, hashing) coexist in one binary and are
// selected by a runtime CPUID check. This implements the highest-frequency
// slice of that instruction traffic at the interpreter level. Only the
// interpreter needs to understand VEX/EVEX -- the JIT's own decoder
// (gen_decode_amd64) never recognizes these lead bytes and already bails to
// the interpreter for anything it doesn't translate (jit/gen.c, the
// amd64_bridge_step fallback), so no JIT codegen changes are required for
// correctness, only for performance of code that uses these instructions.
//
// Registers 16-31 (EVEX-only, via the R'/V' extension bits) are not
// supported -- cpu_state's xmm/ymm_hi/zmm_hi arrays are sized for 16, and a
// masked/zeroing EVEX form is likewise rejected -- both report INT_UNDEFINED
// (a guest SIGILL) rather than silently computing a wrong answer.

#define AMD64_AVX_MAX_REG 32

struct amd64_vex_prefix {
    bool present;
    bool is_evex;
    unsigned map;   // 1 = 0F, 2 = 0F38, 3 = 0F3A
    unsigned pp;    // 0 = none, 1 = 66, 2 = F3, 3 = F2
    bool w;
    unsigned vvvv;  // second source register operand, 0-15
    unsigned vlen;  // 128, 256, or 512 (0 = invalid/unsupported form)
    bool r, x, b;   // register-extension bits, already un-inverted
    unsigned mask;  // EVEX aaa: k1-k7 predicate, 0 = unmasked
    bool zeroing;   // EVEX z: zero masked-out elements instead of merging
    bool bcast;     // EVEX b: memory operand is one element, broadcast to all
    bool reg_hi;    // EVEX R': the reg operand is in the 16-31 range
};

// Decodes the VEX/EVEX payload following a 0xC4/0xC5/0x62 lead byte the
// caller already consumed. Returns false only on a genuine fetch failure
// (end of mapped memory); a form this doesn't support (masked/zeroing EVEX,
// register range 16-31) is reported via vex->present == false so the caller
// falls back to INT_UNDEFINED like any other unimplemented opcode.
static inline bool amd64_decode_vex(struct cpu_state *cpu, struct tlb *tlb,
        byte_t lead, struct amd64_vex_prefix *vex) {
    memset(vex, 0, sizeof(*vex));
    if (lead == 0xc5) {
        byte_t b1;
        if (!amd64_fetch_u8(cpu, tlb, &b1))
            return false;
        vex->r = (b1 & 0x80) == 0;
        // 2-byte VEX has no X/B fields; they are implicitly zero (no register
        // extension), NOT "set" -- treating them as set would add 8 to every
        // rm/base register number.
        vex->x = false;
        vex->b = false;
        vex->map = 1; // 2-byte VEX always implies the 0F map
        vex->vvvv = (~(b1 >> 3)) & 0xf;
        vex->vlen = (b1 & 0x4) ? 256 : 128;
        vex->pp = b1 & 0x3;
        vex->present = true;
        return true;
    }
    if (lead == 0xc4) {
        byte_t b1, b2;
        if (!amd64_fetch_u8(cpu, tlb, &b1) || !amd64_fetch_u8(cpu, tlb, &b2))
            return false;
        vex->r = (b1 & 0x80) == 0;
        vex->x = (b1 & 0x40) == 0;
        vex->b = (b1 & 0x20) == 0;
        vex->map = b1 & 0x1f;
        vex->w = (b2 & 0x80) != 0;
        vex->vvvv = (~(b2 >> 3)) & 0xf;
        vex->vlen = (b2 & 0x4) ? 256 : 128;
        vex->pp = b2 & 0x3;
        vex->present = vex->map >= 1 && vex->map <= 3;
        return true;
    }
    if (lead == 0x62) {
        byte_t p0, p1, p2;
        if (!amd64_fetch_u8(cpu, tlb, &p0) || !amd64_fetch_u8(cpu, tlb, &p1) || !amd64_fetch_u8(cpu, tlb, &p2))
            return false;
        vex->is_evex = true;
        vex->r = (p0 & 0x80) == 0;
        vex->x = (p0 & 0x40) == 0;
        vex->b = (p0 & 0x20) == 0;
        bool rprime = (p0 & 0x10) == 0; // R': high bit of the reg operand
        vex->map = p0 & 0x3;
        vex->w = (p1 & 0x80) != 0;
        vex->vvvv = (~(p1 >> 3)) & 0xf;
        if ((p1 & 0x4) == 0)
            return true; // reserved bit must be 1; leave vex->present false
        vex->pp = p1 & 0x3;
        vex->zeroing = (p2 & 0x80) != 0;
        unsigned ll = (p2 >> 5) & 0x3;
        vex->vlen = ll == 0 ? 128 : ll == 1 ? 256 : ll == 2 ? 512 : 0;
        vex->mask = p2 & 0x7;
        vex->bcast = (p2 & 0x10) != 0;
        bool vprime = (p2 & 0x8) == 0; // V': high bit of the vvvv operand
        if (rprime)
            vex->reg_hi = true;
        if (vprime)
            vex->vvvv |= 16;
        vex->present = vex->vlen != 0 && vex->map >= 1 && vex->map <= 3;
        return true;
    }
    return false;
}

static inline void amd64_vec_reg_read(struct cpu_state *cpu, unsigned idx, unsigned vlen, uint8_t *out) {
    memcpy(out, avx_xmm(cpu, idx), 16);
    if (vlen >= 256)
        memcpy(out + 16, &cpu->ymm_hi[idx], 16);
    if (vlen >= 512)
        memcpy(out + 32, cpu->zmm_hi[idx].u8, 32);
}

// Writes the low `vlen` bits of register idx and zeroes everything above it,
// matching real hardware's VEX/EVEX "zero the upper bits of the destination"
// semantics (e.g. a VEX.128 write to xmm3 zeroes ymm3's and zmm3's upper
// bits too).
static inline void amd64_vec_reg_write(struct cpu_state *cpu, unsigned idx, unsigned vlen, const uint8_t *in) {
    memcpy(avx_xmm(cpu, idx), in, 16);
    if (vlen >= 256)
        memcpy(&cpu->ymm_hi[idx], in + 16, 16);
    else
        memset(&cpu->ymm_hi[idx], 0, 16);
    if (vlen >= 512)
        memcpy(cpu->zmm_hi[idx].u8, in + 32, 32);
    else
        memset(cpu->zmm_hi[idx].u8, 0, 32);
}

static inline bool amd64_vec_read_rm(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned vlen, uint8_t *out) {
    if (modrm->is_reg) {
        if (modrm->rm >= AMD64_AVX_MAX_REG)
            return false;
        amd64_vec_reg_read(cpu, modrm->rm, vlen, out);
        return true;
    }
    qword_t addr = amd64_effective_addr(cpu, modrm, seg_prefix);
    return amd64_mem_read(cpu, tlb, addr, out, vlen / 8);
}

static inline bool amd64_vec_write_rm(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned vlen, const uint8_t *in) {
    if (modrm->is_reg) {
        if (modrm->rm >= AMD64_AVX_MAX_REG)
            return false;
        amd64_vec_reg_write(cpu, modrm->rm, vlen, in);
        return true;
    }
    qword_t addr = amd64_effective_addr(cpu, modrm, seg_prefix);
    return amd64_mem_write(cpu, tlb, addr, in, vlen / 8);
}

// ---- dispatch ----

struct amd64_vex_ctx {
    struct cpu_state *cpu;
    struct tlb *tlb;
    qword_t saved_rip;
    struct amd64_vex_prefix vex;
    struct amd64_rex_prefix rex;
    enum amd64_seg seg_prefix;
    unsigned vlen;
};

// Writes a result honouring an EVEX predicate: elements whose mask bit is
// clear either keep the destination's previous value (merging, the default) or
// become zero (z=1). elem_bytes is the masking granularity, which is a
// property of the specific instruction -- VPADDB masks per byte, VPADDQ per
// qword -- so every caller has to pass its own.
static void amd64_vec_write_masked(struct amd64_vex_ctx *c, unsigned reg,
        unsigned vlen, const uint8_t *result, unsigned elem_bytes) {
    if (!c->vex.is_evex || c->vex.mask == 0) {
        amd64_vec_reg_write(c->cpu, reg, vlen, result);
        return;
    }
    uint8_t merged[64];
    amd64_vec_reg_read(c->cpu, reg, vlen, merged);
    uint64_t k = c->cpu->avx512_k[c->vex.mask];
    unsigned n = (vlen / 8) / elem_bytes;
    for (unsigned i = 0; i < n; i++) {
        if (k & (UINT64_C(1) << i))
            memcpy(merged + i * elem_bytes, result + i * elem_bytes, elem_bytes);
        else if (c->vex.zeroing)
            memset(merged + i * elem_bytes, 0, elem_bytes);
    }
    amd64_vec_reg_write(c->cpu, reg, vlen, merged);
}

// AVX-512 opmask (k register) instructions. Like BMI these are VEX-encoded
// without being vector ops -- they manipulate the 8 predicate registers that
// every masked EVEX instruction selects between. Width comes from pp and W:
// pp 0 = W (16-bit) or Q (64-bit) by W, pp 1 (66) = B (8-bit) or D (32-bit).
static unsigned amd64_kreg_width(unsigned pp, bool w) {
    if (pp == 1)
        return w ? 32 : 8;
    return w ? 64 : 16;
}

static int amd64_vex_kreg(struct amd64_vex_ctx *c, byte_t op) {
    struct cpu_state *cpu = c->cpu;
    struct tlb *tlb = c->tlb;
    struct amd64_modrm modrm;
    unsigned width = amd64_kreg_width(c->vex.pp, c->vex.w);
    uint64_t wmask = width >= 64 ? ~UINT64_C(0) : (UINT64_C(1) << width) - 1;

    if (op >= 0x90 && op <= 0x93) {
        if (!amd64_decode_modrm(cpu, tlb, c->rex, &modrm))
            return INT_GPF;
        unsigned kreg = modrm.reg & 7;
        if (op == 0x92) { // KMOV k, r32 -- width from pp: F2 = D/Q, F3 = B, none = W
            if (!modrm.is_reg)
                return INT_UNDEFINED;
            unsigned gw = c->vex.pp == 3 ? (c->vex.w ? 64 : 32)
                        : c->vex.pp == 2 ? 8 : 16;
            uint64_t gm = gw >= 64 ? ~UINT64_C(0) : (UINT64_C(1) << gw) - 1;
            cpu->avx512_k[kreg] = amd64_reg_get(cpu, modrm.rm, 64) & gm;
            return INT_NONE;
        }
        if (op == 0x93) { // KMOV r32, k
            if (!modrm.is_reg)
                return INT_UNDEFINED;
            unsigned gw = c->vex.pp == 3 ? (c->vex.w ? 64 : 32)
                        : c->vex.pp == 2 ? 8 : 16;
            uint64_t gm = gw >= 64 ? ~UINT64_C(0) : (UINT64_C(1) << gw) - 1;
            // Always a 32- or 64-bit GPR write even for the 8/16-bit forms.
            amd64_reg_set(cpu, modrm.reg, gw > 32 ? 64 : 32,
                          cpu->avx512_k[modrm.rm & 7] & gm);
            return INT_NONE;
        }
        if (op == 0x90) { // KMOV k, k/m
            if (modrm.is_reg) {
                cpu->avx512_k[kreg] = cpu->avx512_k[modrm.rm & 7] & wmask;
            } else {
                qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
                uint64_t v = 0;
                if (!amd64_mem_read(cpu, tlb, addr, &v, width / 8))
                    return INT_PF;
                cpu->avx512_k[kreg] = v & wmask;
            }
            return INT_NONE;
        }
        // op == 0x91: KMOV m, k
        if (modrm.is_reg)
            return INT_UNDEFINED;
        {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            uint64_t v = cpu->avx512_k[kreg] & wmask;
            if (!amd64_mem_write(cpu, tlb, addr, &v, width / 8))
                return INT_PF;
        }
        return INT_NONE;
    }

    // Binary and unary logic: KAND/KANDN/KNOT/KOR/KXNOR/KXOR/KADD, plus
    // KUNPCK which concatenates two half-width masks.
    if ((op >= 0x41 && op <= 0x47) || op == 0x4a || op == 0x4b) {
        if (!amd64_decode_modrm(cpu, tlb, c->rex, &modrm) || !modrm.is_reg)
            return INT_GPF;
        uint64_t a = cpu->avx512_k[c->vex.vvvv & 7];
        uint64_t b = cpu->avx512_k[modrm.rm & 7];
        uint64_t r;
        switch (op) {
        case 0x41: r = a & b; break;
        case 0x42: r = ~a & b; break;
        case 0x44: r = ~b; break;               // KNOT has no vvvv operand
        case 0x45: r = a | b; break;
        case 0x46: r = ~(a ^ b); break;
        case 0x47: r = a ^ b; break;
        case 0x4a: r = a + b; break;
        default: {                              // 0x4b KUNPCK
            unsigned half = width / 2;
            uint64_t hm = (UINT64_C(1) << half) - 1;
            r = ((a & hm) << half) | (b & hm);
            break;
        }
        }
        cpu->avx512_k[modrm.reg & 7] = r & wmask;
        return INT_NONE;
    }

    if (op == 0x98 || op == 0x99) { // KORTEST / KTEST
        if (!amd64_decode_modrm(cpu, tlb, c->rex, &modrm) || !modrm.is_reg)
            return INT_GPF;
        uint64_t a = cpu->avx512_k[modrm.reg & 7] & wmask;
        uint64_t b = cpu->avx512_k[modrm.rm & 7] & wmask;
        bool zf, cf;
        if (op == 0x98) {              // KORTEST: ZF = OR is zero, CF = OR is all ones
            uint64_t t = (a | b) & wmask;
            zf = t == 0;
            cf = t == wmask;
        } else {                       // KTEST: ZF = AND is zero, CF = ANDN is zero
            zf = ((a & b) & wmask) == 0;
            cf = ((~a & b) & wmask) == 0;
        }
        cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
        cpu->af_ops = 0;
        cpu->zf = zf;
        cpu->cf = cf;
        cpu->sf = cpu->pf = cpu->af = cpu->of = 0;
        collapse_flags(cpu);
        return INT_NONE;
    }

    return INT_UNDEFINED;
}

// Decodes ModRM and then applies EVEX's extra register-extension bits, which
// the shared decoder cannot know about: R' is the reg operand's bit 4, and for
// a REGISTER r/m operand X doubles as the r/m operand's bit 4 (for a memory
// operand X keeps its usual meaning as the SIB index extension).
static bool amd64_vex_decode_modrm(struct amd64_vex_ctx *c, struct amd64_modrm *modrm) {
    if (!amd64_decode_modrm(c->cpu, c->tlb, c->rex, modrm))
        return false;
    if (c->vex.is_evex) {
        if (c->vex.reg_hi)
            modrm->reg |= 16;
        if (modrm->is_reg && c->vex.x)
            modrm->rm |= 16;
    }
    return true;
}

// Masking granularity for an instruction, in bytes, or 0 if this front-end
// cannot apply a predicate to it. Having one function answer this means the
// gate in amd64_vex_step and the writebacks in the handlers can never
// disagree -- a handler that silently dropped the predicate would write
// elements the guest asked to preserve.
static unsigned amd64_vex_mask_elem(struct amd64_vex_ctx *c, byte_t op) {
    if (c->vex.map == 1) {
        switch (op) {
        // Moves: the element size comes from the prefix and W bit
        // (VMOVDQU8/16 vs VMOVDQA32/64 vs VMOVDQU32/64).
        case 0x6f: case 0x7f:
            return c->vex.pp == 3 ? (c->vex.w ? 2 : 1) : (c->vex.w ? 8 : 4);
        case 0x10: case 0x11: case 0x28: case 0x29:
            return c->vex.pp == 1 ? 8 : 4;
        // Bitwise ops are byte-wise in effect but mask per dword/qword by W.
        case 0x54: case 0x55: case 0x56: case 0x57:
        case 0xef: case 0xeb: case 0xdb: case 0xdf:
            return c->vex.w ? 8 : 4;
        // Everything else masks at its own lane width.
        case 0xfc: case 0xf8: case 0x74: case 0x64:
        case 0xd8: case 0xdc: case 0xe8: case 0xec:
        case 0xda: case 0xde: case 0xe0:
            return 1;
        case 0xfd: case 0xf9: case 0x75: case 0x65:
        case 0xd9: case 0xdd: case 0xe9: case 0xed:
        case 0xea: case 0xee: case 0xe3: case 0xd5: case 0xe5: case 0xe4:
        case 0x71: case 0xd1: case 0xe1: case 0xf1:
            return 2;
        case 0xfe: case 0xfa: case 0x76: case 0x66:
        case 0x72: case 0xd2: case 0xe2: case 0xf2:
        case 0x70:
            return 4;
        case 0xd4: case 0xfb: case 0x73: case 0xd3: case 0xf3: case 0xf4:
            return 8;
        // Packed FP arithmetic masks per element by prefix.
        case 0x58: case 0x59: case 0x5c: case 0x5d: case 0x5e: case 0x5f:
        case 0x51:
            return c->vex.pp == 1 || c->vex.pp == 3 ? 8 : 4;
        default:
            return 0;
        }
    }
    if (c->vex.map == 2) {
        switch (op) {
        case 0x00: case 0x04: return 1;
        case 0x38: case 0x3c: case 0x1c: return 1;
        case 0x3a: case 0x3e: case 0x1d: return 2;
        case 0x39: case 0x3b: case 0x3d: case 0x3f:
        case 0x40: case 0x1e: case 0x36:
            return 4;
        case 0x29: case 0x37: return 8;
        case 0x45: case 0x46: case 0x47: return c->vex.w ? 8 : 4;
        case 0x50: case 0x52: return 4;
        default: return 0;
        }
    }
    return 0;
}

// Reads the r/m operand, honouring EVEX's embedded-broadcast bit: with b set
// and a memory operand the instruction reads a single element and replicates
// it across the register, so the access is 4 or 8 bytes rather than the full
// operation width. Embedded broadcast is only defined for the 32/64-bit
// element instructions, hence the W-derived element size.
static bool amd64_vex_read_rm(struct amd64_vex_ctx *c, const struct amd64_modrm *modrm,
        unsigned vlen, uint8_t *out) {
    if (c->vex.is_evex && c->vex.bcast && !modrm->is_reg) {
        unsigned lb = c->vex.w ? 8 : 4;
        uint8_t elem[8];
        qword_t addr = amd64_effective_addr(c->cpu, modrm, c->seg_prefix);
        if (!amd64_mem_read(c->cpu, c->tlb, addr, elem, lb))
            return false;
        avx_broadcast(lb, vlen, elem, out);
        return true;
    }
    return amd64_vec_read_rm(c->cpu, c->tlb, modrm, c->seg_prefix, vlen, out);
}

// Legacy-map (0F) instructions.
static int amd64_vex_map_0f(struct amd64_vex_ctx *c, byte_t op) {
    struct cpu_state *cpu = c->cpu;
    struct tlb *tlb = c->tlb;
    unsigned vlen = c->vlen;
    struct amd64_modrm modrm;
    uint8_t a[64], b[64], out[64];

    // Opmask (k register) instructions share this map but are not vector ops.
    if (!c->vex.is_evex &&
        ((op >= 0x90 && op <= 0x93) || (op >= 0x41 && op <= 0x47) ||
         op == 0x4a || op == 0x4b || op == 0x98 || op == 0x99))
        return amd64_vex_kreg(c, op);

    // VZEROUPPER (L=0) / VZEROALL (L=1) take no operands at all.
    if (op == 0x77 && c->vex.pp == 0) {
        for (unsigned i = 0; i < AMD64_AVX_MAX_REG; i++) {
            memset(&cpu->ymm_hi[i], 0, sizeof(cpu->ymm_hi[i]));
            memset(cpu->zmm_hi[i].u8, 0, sizeof(cpu->zmm_hi[i].u8));
            if (vlen == 256)
                memset(&cpu->xmm[i], 0, sizeof(cpu->xmm[i]));
        }
        return INT_NONE;
    }

    // Full-width moves. The legal prefixes differ per opcode: 10/11 and 28/29
    // are the packed-float moves (pp 0 = PS, pp 1 = PD), where F3/F2 would
    // instead mean the *scalar* MOVSS/MOVSD (different semantics, not handled
    // here); 6F/7F are the integer moves (pp 1 = MOVDQA, pp 2 = MOVDQU),
    // where pp 0 would be a legacy MMX form with no VEX encoding.
    // VMOVSS/VMOVSD (F3/F2 0F 10/11): scalar, and register-to-register form
    // merges with vvvv rather than zeroing the rest of the low 128 bits.
    if ((op == 0x10 || op == 0x11) && c->vex.pp >= 2) {
        bool is_double = c->vex.pp == 3;
        unsigned lb = is_double ? 8 : 4;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (op == 0x10) {
            memset(out, 0, sizeof(out));
            if (modrm.is_reg) {
                if (modrm.rm >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
                    return INT_UNDEFINED;
                amd64_vec_reg_read(cpu, c->vex.vvvv, 128, out);
                amd64_vec_reg_read(cpu, modrm.rm, 128, a);
                memcpy(out, a, lb);
            } else {
                qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
                if (!amd64_mem_read(cpu, tlb, addr, out, lb))
                    return INT_PF;
            }
            amd64_vec_reg_write(cpu, modrm.reg, 128, out);
        } else {
            amd64_vec_reg_read(cpu, modrm.reg, 128, a);
            if (modrm.is_reg) {
                if (modrm.rm >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
                    return INT_UNDEFINED;
                amd64_vec_reg_read(cpu, c->vex.vvvv, 128, out);
                memcpy(out, a, lb);
                amd64_vec_reg_write(cpu, modrm.rm, 128, out);
            } else {
                qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
                if (!amd64_mem_write(cpu, tlb, addr, a, lb))
                    return INT_PF;
            }
        }
        return INT_NONE;
    }

    bool is_load = op == 0x10 || op == 0x28 || op == 0x6f;
    bool is_store = op == 0x11 || op == 0x29 || op == 0x7f;
    if (is_load || is_store) {
        // 6F/7F: 66 = MOVDQA32/64, F3 = MOVDQU32/64, and under EVEX F2 adds
        // MOVDQU8/16 (the byte/word-granular masked moves).
        bool prefix_ok = (op == 0x6f || op == 0x7f)
            ? (c->vex.pp == 1 || c->vex.pp == 2 || (c->vex.pp == 3 && c->vex.is_evex))
            : (c->vex.pp == 0 || c->vex.pp == 1);
        if (!prefix_ok)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // Masking granularity for 6F/7F comes from the prefix and W bit:
        // F2 selects the byte/word forms (VMOVDQU8/16), 66 and F3 the
        // dword/qword ones (VMOVDQA32/64, VMOVDQU32/64).
        unsigned elem = (op == 0x6f || op == 0x7f)
            ? (c->vex.pp == 3 ? (c->vex.w ? 2 : 1) : (c->vex.w ? 8 : 4))
            : (c->vex.pp == 1 ? 8 : 4);
        if (is_load) {
            if (!amd64_vex_read_rm(c, &modrm, vlen, out))
                return INT_PF;
            amd64_vec_write_masked(c, modrm.reg, vlen, out, elem);
        } else {
            amd64_vec_reg_read(cpu, modrm.reg, vlen, out);
            if (modrm.is_reg) {
                // A masked register-to-register store still merges, so it
                // cannot take the plain write path.
                amd64_vec_write_masked(c, modrm.rm, vlen, out, elem);
            } else if (!amd64_vec_write_rm(cpu, tlb, &modrm, c->seg_prefix, vlen, out)) {
                return INT_PF;
            }
        }
        return INT_NONE;
    }

    // Three-operand elementwise ops: dst(modrm.reg) = vvvv OP rm.
    {
        enum avx_op kind;
        unsigned lb = 1;
        bool matched = true;
        switch (op) {
        case 0x57: kind = AVX_XOR; break;                        // xorps/xorpd
        case 0x54: kind = AVX_AND; break;                        // andps/andpd
        case 0x55: kind = AVX_ANDN; break;                       // andnps/andnpd
        case 0x56: kind = AVX_OR; break;                         // orps/orpd
        case 0xef: kind = AVX_XOR; break;                        // pxor
        case 0xeb: kind = AVX_OR; break;                         // por
        case 0xdb: kind = AVX_AND; break;                        // pand
        case 0xdf: kind = AVX_ANDN; break;                       // pandn
        case 0xfc: kind = AVX_ADD; lb = 1; break;                // paddb
        case 0xfd: kind = AVX_ADD; lb = 2; break;                // paddw
        case 0xfe: kind = AVX_ADD; lb = 4; break;                // paddd
        case 0xd4: kind = AVX_ADD; lb = 8; break;                // paddq
        case 0xf8: kind = AVX_SUB; lb = 1; break;                // psubb
        case 0xf9: kind = AVX_SUB; lb = 2; break;                // psubw
        case 0xfa: kind = AVX_SUB; lb = 4; break;                // psubd
        case 0xfb: kind = AVX_SUB; lb = 8; break;                // psubq
        case 0xec: kind = AVX_ADDS; lb = 1; break;               // paddsb
        case 0xed: kind = AVX_ADDS; lb = 2; break;               // paddsw
        case 0xdc: kind = AVX_ADDUS; lb = 1; break;              // paddusb
        case 0xdd: kind = AVX_ADDUS; lb = 2; break;              // paddusw
        case 0xe8: kind = AVX_SUBS; lb = 1; break;               // psubsb
        case 0xe9: kind = AVX_SUBS; lb = 2; break;               // psubsw
        case 0xd8: kind = AVX_SUBUS; lb = 1; break;              // psubusb
        case 0xd9: kind = AVX_SUBUS; lb = 2; break;              // psubusw
        case 0x74: kind = AVX_CMPEQ; lb = 1; break;              // pcmpeqb
        case 0x75: kind = AVX_CMPEQ; lb = 2; break;              // pcmpeqw
        case 0x76: kind = AVX_CMPEQ; lb = 4; break;              // pcmpeqd
        case 0x64: kind = AVX_CMPGT; lb = 1; break;              // pcmpgtb
        case 0x65: kind = AVX_CMPGT; lb = 2; break;              // pcmpgtw
        case 0x66: kind = AVX_CMPGT; lb = 4; break;              // pcmpgtd
        case 0xda: kind = AVX_MINU; lb = 1; break;               // pminub
        case 0xde: kind = AVX_MAXU; lb = 1; break;               // pmaxub
        case 0xea: kind = AVX_MINS; lb = 2; break;               // pminsw
        case 0xee: kind = AVX_MAXS; lb = 2; break;               // pmaxsw
        case 0xe0: kind = AVX_AVG; lb = 1; break;                // pavgb
        case 0xe3: kind = AVX_AVG; lb = 2; break;                // pavgw
        case 0xd5: kind = AVX_MULLO; lb = 2; break;              // pmullw
        case 0xe5: kind = AVX_MULHI; lb = 2; break;              // pmulhw
        case 0xe4: kind = AVX_MULHIU; lb = 2; break;             // pmulhuw
        default: matched = false; break;
        }
        if (matched && c->vex.is_evex &&
            (kind == AVX_CMPEQ || kind == AVX_CMPGT) && c->vex.pp == 1) {
            if (!amd64_vex_decode_modrm(c, &modrm))
                return INT_GPF;
            if (c->vex.vvvv >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            if (!amd64_vex_read_rm(c, &modrm, vlen, b))
                return INT_PF;
            amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
            unsigned n = (vlen / 8) / lb;
            uint64_t result = 0;
            for (unsigned i = 0; i < n; i++) {
                uint64_t x = avx_lane_get(a + i * lb, lb);
                uint64_t y = avx_lane_get(b + i * lb, lb);
                bool hit = kind == AVX_CMPEQ
                    ? x == y
                    : avx_lane_sext(x, lb) > avx_lane_sext(y, lb);
                if (hit)
                    result |= UINT64_C(1) << i;
            }
            // A predicate on a compare is a zeroing AND, never a merge.
            if (c->vex.mask != 0)
                result &= cpu->avx512_k[c->vex.mask];
            cpu->avx512_k[modrm.reg & 7] = result;
            return INT_NONE;
        }
        if (matched) {
            // The float-logical forms (54-57) are pp 0 (PS) or 1 (PD); every
            // integer op here requires the 66 prefix.
            bool float_logical = op >= 0x54 && op <= 0x57;
            if (float_logical ? (c->vex.pp > 1) : (c->vex.pp != 1))
                return INT_UNDEFINED;
            if (!amd64_vex_decode_modrm(c, &modrm))
                return INT_GPF;
            if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            if (!amd64_vex_read_rm(c, &modrm, vlen, b))
                return INT_PF;
            amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
            avx_binop(kind, lb, vlen, a, b, out);
            // The bitwise ops are byte-wise here but mask per dword/qword by W
            // (VPANDD vs VPANDQ); the arithmetic ops mask at their lane width.
            amd64_vec_write_masked(c, modrm.reg, vlen, out,
                                   (op == 0x54 || op == 0x55 || op == 0x56 || op == 0x57 ||
                                    op == 0xef || op == 0xeb || op == 0xdb || op == 0xdf)
                                   ? (c->vex.w ? 8 : 4) : lb);
            return INT_NONE;
        }
    }

    // Packed / scalar floating point. pp picks the flavour: 0 = packed
    // single, 1 = packed double, 2 = scalar single, 3 = scalar double.
    // The scalar forms compute only lane 0 and take the rest of the low 128
    // bits from src1 (vvvv), which is why they can't share the packed path.
    {
        enum avx_fp_op fop;
        bool matched = true;
        switch (op) {
        case 0x58: fop = AVX_FADD; break;
        case 0x59: fop = AVX_FMUL; break;
        case 0x5c: fop = AVX_FSUB; break;
        case 0x5d: fop = AVX_FMIN; break;
        case 0x5e: fop = AVX_FDIV; break;
        case 0x5f: fop = AVX_FMAX; break;
        default: matched = false; break;
        }
        if (matched) {
            bool scalar = c->vex.pp >= 2;
            bool is_double = c->vex.pp == 1 || c->vex.pp == 3;
            if (!amd64_vex_decode_modrm(c, &modrm))
                return INT_GPF;
            if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            unsigned width = scalar ? 128 : vlen;
            if (scalar && modrm.is_reg) {
                if (modrm.rm >= AMD64_AVX_MAX_REG)
                    return INT_UNDEFINED;
                amd64_vec_reg_read(cpu, modrm.rm, 128, b);
            } else if (scalar) {
                qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
                memset(b, 0, sizeof(b));
                if (!amd64_mem_read(cpu, tlb, addr, b, is_double ? 8 : 4))
                    return INT_PF;
            } else if (!amd64_vex_read_rm(c, &modrm, vlen, b)) {
                return INT_PF;
            }
            amd64_vec_reg_read(cpu, c->vex.vvvv, width, a);
            memcpy(out, a, sizeof(out));
            avx_fp_binop(fop, is_double, scalar ? (is_double ? 64 : 32) : vlen, a, b, out);
            amd64_vec_reg_write(cpu, modrm.reg, width, out);
            return INT_NONE;
        }
    }

    // Ops with their own shape.
    switch (op) {
    case 0x2a: { // VCVTSI2SS / VCVTSI2SD -- integer GPR/mem to scalar float
        if (c->vex.pp < 2)
            return INT_UNDEFINED;
        bool is_double = c->vex.pp == 3;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        qword_t src;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, c->vex.w ? 64 : 32, &src))
            return INT_PF;
        int64_t sv = c->vex.w ? (int64_t) src : (int64_t) (int32_t) src;
        amd64_vec_reg_read(cpu, c->vex.vvvv, 128, out);
        if (is_double) {
            double d = (double) sv;
            memcpy(out, &d, 8);
        } else {
            float f = (float) sv;
            memcpy(out, &f, 4);
        }
        amd64_vec_reg_write(cpu, modrm.reg, 128, out);
        return INT_NONE;
    }
    case 0x2c: case 0x2d: { // VCVTTSS2SI / VCVTSS2SI (and the SD forms)
        if (c->vex.pp < 2)
            return INT_UNDEFINED;
        bool is_double = c->vex.pp == 3;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, 128, a))
            return INT_PF;
        double v;
        if (is_double) {
            memcpy(&v, a, 8);
        } else {
            float f;
            memcpy(&f, a, 4);
            v = f;
        }
        // 2C truncates toward zero; 2D rounds to nearest (the emulator runs
        // round-to-nearest and does not model MXCSR's rounding field).
        double r = op == 0x2c ? (v < 0 ? ceil(v) : floor(v)) : nearbyint(v);
        amd64_reg_set(cpu, modrm.reg, c->vex.w ? 64 : 32, (qword_t) (int64_t) r);
        return INT_NONE;
    }
    case 0x5a: { // VCVTSS2SD / VCVTSD2SS / VCVTPS2PD / VCVTPD2PS
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (c->vex.pp >= 2) { // scalar: merge the rest from vvvv
            bool to_double = c->vex.pp == 2; // F3 = SS->SD, F2 = SD->SS
            if (c->vex.vvvv >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            if (!amd64_vex_read_rm(c, &modrm, 128, a))
                return INT_PF;
            amd64_vec_reg_read(cpu, c->vex.vvvv, 128, out);
            if (to_double) {
                float f;
                memcpy(&f, a, 4);
                double d = f;
                memcpy(out, &d, 8);
            } else {
                double d;
                memcpy(&d, a, 8);
                float f = (float) d;
                memcpy(out, &f, 4);
            }
            amd64_vec_reg_write(cpu, modrm.reg, 128, out);
            return INT_NONE;
        }
        // Packed: PS->PD widens (source is half as wide), PD->PS narrows.
        bool widen = c->vex.pp == 0;
        if (!amd64_vex_read_rm(c, &modrm, widen ? vlen / 2 : vlen, a))
            return INT_PF;
        unsigned n = (vlen / 8) / 8;
        for (unsigned i = 0; i < n; i++) {
            if (widen) {
                float f;
                memcpy(&f, a + i * 4, 4);
                double d = f;
                memcpy(out + i * 8, &d, 8);
            } else {
                double d;
                memcpy(&d, a + i * 8, 8);
                float f = (float) d;
                memcpy(out + i * 4, &f, 4);
            }
        }
        amd64_vec_reg_write(cpu, modrm.reg, widen ? vlen : vlen / 2, out);
        return INT_NONE;
    }
    case 0xc4: { // VPINSRW xmm, r32/m16, imm8
        if (c->vex.pp != 1 || vlen != 128)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        qword_t value;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, modrm.is_reg ? 32 : 16, &value))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, 128, out);
        avx_lane_put(out + (imm & 7) * 2, 2, value & 0xffff);
        amd64_vec_reg_write(cpu, modrm.reg, 128, out);
        return INT_NONE;
    }
    case 0x13: case 0x17: { // VMOVLPS/VMOVLPD (13), VMOVHPS/VMOVHPD (17) store
        if (c->vex.pp > 1 || vlen != 128)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm) || modrm.is_reg)
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        amd64_vec_reg_read(cpu, modrm.reg, 128, a);
        qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
        // 13 stores the LOW qword, 17 the high one.
        if (!amd64_mem_write(cpu, tlb, addr, a + (op == 0x17 ? 8 : 0), 8))
            return INT_PF;
        return INT_NONE;
    }
    case 0xe6: { // VCVTTPD2DQ (66), VCVTDQ2PD (F3), VCVTPD2DQ (F2)
        if (c->vex.pp == 0)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (c->vex.pp == 2) { // VCVTDQ2PD: dwords widen to doubles
            if (!amd64_vex_read_rm(c, &modrm, vlen / 2, a))
                return INT_PF;
            unsigned n = (vlen / 8) / 8;
            for (unsigned i = 0; i < n; i++) {
                double d = (double) (int32_t) avx_lane_get(a + i * 4, 4);
                memcpy(out + i * 8, &d, 8);
            }
            amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
            return INT_NONE;
        }
        // Doubles narrow to dwords, so the result is half the source width.
        if (!amd64_vex_read_rm(c, &modrm, vlen, a))
            return INT_PF;
        unsigned n = (vlen / 8) / 8;
        memset(out, 0, sizeof(out));
        for (unsigned i = 0; i < n; i++) {
            double d;
            memcpy(&d, a + i * 8, 8);
            // 66 truncates toward zero, F2 rounds to nearest.
            double r = c->vex.pp == 1 ? (d < 0 ? ceil(d) : floor(d)) : nearbyint(d);
            avx_lane_put(out + i * 4, 4, (uint32_t) (int32_t) r);
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen == 512 ? 256 : 128, out);
        return INT_NONE;
    }
    case 0x2e: case 0x2f: { // VUCOMISS/VUCOMISD (2E), VCOMISS/VCOMISD (2F)
        // Scalar compare that writes EFLAGS rather than a register. The two
        // differ only in which NaNs raise the invalid-operation exception,
        // which this emulator does not model, so they behave identically.
        if (c->vex.pp > 1)
            return INT_UNDEFINED;
        bool is_double = c->vex.pp == 1;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, 128, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, modrm.reg, 128, a);
        double x, y;
        if (is_double) {
            memcpy(&x, a, 8);
            memcpy(&y, b, 8);
        } else {
            float fx, fy;
            memcpy(&fx, a, 4);
            memcpy(&fy, b, 4);
            x = fx; y = fy;
        }
        bool unordered = x != x || y != y;
        cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
        cpu->af_ops = 0;
        // Unordered sets ZF/PF/CF; otherwise PF is clear and ZF/CF encode the
        // ordering (CF = less than, ZF = equal).
        cpu->zf = unordered || x == y;
        cpu->pf = unordered;
        cpu->cf = unordered || x < y;
        cpu->sf = cpu->af = cpu->of = 0;
        collapse_flags(cpu);
        return INT_NONE;
    }
    case 0x12: { // VMOVDDUP (F2): duplicate the low qword of each 128-bit lane
        if (c->vex.pp != 3)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, a))
            return INT_PF;
        for (unsigned lane = 0; lane < vlen / 8; lane += 16) {
            memcpy(out + lane, a + lane, 8);
            memcpy(out + lane + 8, a + lane, 8);
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x5b: { // VCVTDQ2PS (none) / VCVTPS2DQ (66) / VCVTTPS2DQ (F3)
        if (c->vex.pp == 3)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, a))
            return INT_PF;
        for (unsigned i = 0; i < vlen / 8; i += 4) {
            if (c->vex.pp == 0) {            // int32 -> float
                float fv = (float) (int32_t) avx_lane_get(a + i, 4);
                memcpy(out + i, &fv, 4);
            } else {                          // float -> int32
                float fv;
                memcpy(&fv, a + i, 4);
                // 66 rounds to nearest, F3 truncates toward zero.
                double d = c->vex.pp == 1 ? nearbyint(fv) : (fv < 0 ? ceil(fv) : floor(fv));
                avx_lane_put(out + i, 4, (uint32_t) (int32_t) d);
            }
        }
        amd64_vec_write_masked(c, modrm.reg, vlen, out, 4);
        return INT_NONE;
    }
    case 0x51: { // vsqrtps/pd/ss/sd
        bool scalar = c->vex.pp >= 2;
        bool is_double = c->vex.pp == 1 || c->vex.pp == 3;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        unsigned width = scalar ? 128 : vlen;
        if (scalar) {
            if (c->vex.vvvv >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_read(cpu, c->vex.vvvv, 128, out);
        }
        if (!amd64_vec_read_rm(cpu, tlb, &modrm, c->seg_prefix, width, a))
            return INT_PF;
        unsigned lb = is_double ? 8 : 4;
        unsigned span = scalar ? lb : width / 8;
        for (unsigned i = 0; i < span; i += lb) {
            if (is_double) {
                double v;
                memcpy(&v, a + i, 8);
                v = avx_sqrt_f64(v);
                memcpy(out + i, &v, 8);
            } else {
                float v;
                memcpy(&v, a + i, 4);
                v = avx_sqrt_f32(v);
                memcpy(out + i, &v, 4);
            }
        }
        amd64_vec_reg_write(cpu, modrm.reg, width, out);
        return INT_NONE;
    }
    case 0xc2: { // vcmpps/pd/ss/sd
        bool scalar = c->vex.pp >= 2;
        bool is_double = c->vex.pp == 1 || c->vex.pp == 3;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        unsigned width = scalar ? 128 : vlen;
        if (!amd64_vec_read_rm(cpu, tlb, &modrm, c->seg_prefix, width, b))
            return INT_PF;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, width, a);
        memcpy(out, a, sizeof(out));
        avx_fp_cmp(imm, is_double, scalar ? (is_double ? 64 : 32) : width, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, width, out);
        return INT_NONE;
    }
    case 0x14: case 0x15: { // vunpcklps/pd, vunpckhps/pd
        if (c->vex.pp > 1)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_unpack(op == 0x15, c->vex.pp == 1 ? 8 : 4, vlen, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x50: { // vmovmskps/pd -- sign bits into a GPR
        if (c->vex.pp > 1)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!modrm.is_reg || modrm.rm >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        amd64_vec_reg_read(cpu, modrm.rm, vlen, a);
        unsigned lb = c->vex.pp == 1 ? 8 : 4;
        uint64_t mask = 0;
        for (unsigned i = 0, bit = 0; i < vlen / 8; i += lb, bit++)
            if (a[i + lb - 1] & 0x80)
                mask |= UINT64_C(1) << bit;
        amd64_reg_set(cpu, modrm.reg, 64, mask);
        return INT_NONE;
    }
    case 0xc6: { // vshufps/pd
        if (c->vex.pp > 1)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        // Lane-local: the low half of each destination lane comes from src1,
        // the high half from src2.
        for (unsigned lane = 0; lane < vlen / 8; lane += 16) {
            uint8_t tmp[16];
            if (c->vex.pp == 1) { // shufpd: one selector bit per qword
                memcpy(tmp, a + lane + (((imm >> (lane / 8)) & 1) ? 8 : 0), 8);
                memcpy(tmp + 8, b + lane + (((imm >> (lane / 8 + 1)) & 1) ? 8 : 0), 8);
            } else {
                for (unsigned j = 0; j < 4; j++) {
                    const uint8_t *src = j < 2 ? a : b;
                    memcpy(tmp + j * 4, src + lane + ((imm >> (2 * j)) & 3) * 4, 4);
                }
            }
            memcpy(out + lane, tmp, 16);
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x60: case 0x61: case 0x62: case 0x6c:   // punpckl bw/wd/dq/qdq
    case 0x68: case 0x69: case 0x6a: case 0x6d: { // punpckh bw/wd/dq/qdq
        if (c->vex.pp != 1)
            return INT_UNDEFINED;
        // See the note in emu/avx.c's copy: 0x6c is punpckLqdq, so `op >= 0x68`
        // classifies the LOW form as high. Measured wrong against hardware.
        bool high = (op >= 0x68 && op <= 0x6a) || op == 0x6d;
        unsigned lb = (op == 0x60 || op == 0x68) ? 1
                    : (op == 0x61 || op == 0x69) ? 2
                    : (op == 0x62 || op == 0x6a) ? 4 : 8;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_unpack(high, lb, vlen, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x63: case 0x67: case 0x6b: { // packsswb / packuswb / packssdw
        if (c->vex.pp != 1)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_pack(op != 0x67, op == 0x6b ? 4 : 2, vlen, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x70: { // pshufd (66) / pshufhw (F3) / pshuflw (F2)
        if (c->vex.pp == 0)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, a))
            return INT_PF;
        if (c->vex.pp == 1)
            avx_pshufd(vlen, imm, a, out);
        else
            avx_pshufw_half(vlen, imm, c->vex.pp == 2, a, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x71: case 0x72: case 0x73: { // shift group by imm8, sub-op in modrm.reg
        if (c->vex.pp != 1)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        // NDD form: destination is vvvv, source is the (register) rm operand.
        if (!modrm.is_reg || modrm.rm >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        amd64_vec_reg_read(cpu, modrm.rm, vlen, a);
        unsigned lb = op == 0x71 ? 2 : op == 0x72 ? 4 : 8;
        unsigned sub = modrm.reg & 7;
        if (op == 0x73 && (sub == 3 || sub == 7)) { // psrldq / pslldq
            avx_byte_shift(sub == 7, vlen, imm > 16 ? 16 : imm, a, out);
        } else if (sub == 2) {
            avx_shift(AVX_SHR, lb, vlen, a, imm, out);
        } else if (sub == 4) {
            if (lb == 8)
                return INT_UNDEFINED; // no VPSRAQ outside AVX-512
            avx_shift(AVX_SAR, lb, vlen, a, imm, out);
        } else if (sub == 6) {
            avx_shift(AVX_SHL, lb, vlen, a, imm, out);
        } else {
            return INT_UNDEFINED;
        }
        amd64_vec_write_masked(c, c->vex.vvvv, vlen, out, lb);
        return INT_NONE;
    }
    case 0xd1: case 0xd2: case 0xd3:   // psrlw / psrld / psrlq
    case 0xe1: case 0xe2:              // psraw / psrad
    case 0xf1: case 0xf2: case 0xf3: { // psllw / pslld / psllq
        if (c->vex.pp != 1)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The count is the low 64 bits of a 128-bit operand, regardless of the
        // destination's width.
        uint8_t cnt[16];
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            memcpy(cnt, avx_xmm(cpu, modrm.rm), 16);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            if (!amd64_mem_read(cpu, tlb, addr, cnt, 16))
                return INT_PF;
        }
        uint64_t count = avx_lane_get(cnt, 8);
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        unsigned lb = (op == 0xd1 || op == 0xe1 || op == 0xf1) ? 2
                    : (op == 0xd2 || op == 0xe2 || op == 0xf2) ? 4 : 8;
        enum avx_shift_kind kind = (op >= 0xf1) ? AVX_SHL : (op >= 0xe1) ? AVX_SAR : AVX_SHR;
        avx_shift(kind, lb, vlen, a, count, out);
        amd64_vec_write_masked(c, modrm.reg, vlen, out, lb);
        return INT_NONE;
    }
    case 0xc5: { // VPEXTRW r32, xmm, imm8 -- the 0F-map form
        if (c->vex.pp != 1 || vlen != 128)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm) || !modrm.is_reg)
            return INT_GPF;
        if (modrm.rm >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        amd64_vec_reg_read(cpu, modrm.rm, 128, a);
        amd64_reg_set(cpu, modrm.reg, 32, avx_lane_get(a + (imm & 7) * 2, 2));
        return INT_NONE;
    }
    case 0xd7: { // pmovmskb -- destination is a GPR, one bit per source byte
        if (c->vex.pp != 1)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!modrm.is_reg || modrm.rm >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        amd64_vec_reg_read(cpu, modrm.rm, vlen, a);
        uint64_t mask = 0;
        for (unsigned i = 0; i < vlen / 8; i++)
            if (a[i] & 0x80)
                mask |= UINT64_C(1) << i;
        amd64_reg_set(cpu, modrm.reg, 64, mask);
        return INT_NONE;
    }
    case 0xf4: case 0xf5: case 0xf6: { // pmuludq / pmaddwd / psadbw
        if (c->vex.pp != 1)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        if (op == 0xf4)
            avx_pmuludq(vlen, a, b, out);
        else if (op == 0xf5)
            avx_pmaddwd(vlen, a, b, out);
        else
            avx_psadbw(vlen, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x6e: case 0x7e: case 0xd6: { // movd/movq
        // F3 0F 7E is a distinct instruction: load the low 64 bits, zeroing
        // the rest -- not the 66-prefixed store-to-GPR form below.
        if (op == 0x7e && c->vex.pp == 2) {
            if (vlen != 128)
                return INT_UNDEFINED;
            if (!amd64_vex_decode_modrm(c, &modrm))
                return INT_GPF;
            if (modrm.reg >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            memset(out, 0, sizeof(out));
            if (modrm.is_reg) {
                if (modrm.rm >= AMD64_AVX_MAX_REG)
                    return INT_UNDEFINED;
                amd64_vec_reg_read(cpu, modrm.rm, 128, a);
                memcpy(out, a, 8);
            } else {
                qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
                if (!amd64_mem_read(cpu, tlb, addr, out, 8))
                    return INT_PF;
            }
            amd64_vec_reg_write(cpu, modrm.reg, 128, out);
            return INT_NONE;
        }
        if (c->vex.pp != 1 || vlen != 128)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        unsigned gpr_size = c->vex.w ? 64 : 32;
        if (op == 0x6e) {
            qword_t value;
            if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, gpr_size, &value))
                return INT_PF;
            memset(out, 0, sizeof(out));
            memcpy(out, &value, gpr_size / 8);
            amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        } else if (op == 0x7e) {
            amd64_vec_reg_read(cpu, modrm.reg, vlen, out);
            qword_t value = 0;
            memcpy(&value, out, gpr_size / 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, c->seg_prefix, gpr_size, value))
                return INT_PF;
        } else {
            amd64_vec_reg_read(cpu, modrm.reg, vlen, out);
            if (modrm.is_reg) {
                if (modrm.rm >= AMD64_AVX_MAX_REG)
                    return INT_UNDEFINED;
                memset(a, 0, sizeof(a));
                memcpy(a, out, 8);
                amd64_vec_reg_write(cpu, modrm.rm, vlen, a);
            } else {
                qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
                if (!amd64_mem_write(cpu, tlb, addr, out, 8))
                    return INT_PF;
            }
        }
        return INT_NONE;
    }
    default:
        return INT_UNDEFINED;
    }
}

// Three-byte 0F38 map.
// BMI1/BMI2. These are VEX-encoded but operate on general-purpose registers,
// not vectors -- they were folded into the VEX encoding space purely to get
// three-operand forms. Measured on the GH #525 binary they are a bigger slice
// of its VEX traffic than most of the actual vector ops, because compilers
// emit SHLX/SHRX/MULX/RORX pervasively in ordinary integer code.
//
// Flag behaviour splits the family in two and is easy to get wrong: ANDN,
// BLSR, BLSMSK, BLSI, BZHI and BEXTR write flags, while SHLX/SHRX/SARX,
// MULX, RORX, PDEP and PEXT leave every flag untouched.
static int amd64_vex_bmi(struct amd64_vex_ctx *c, byte_t op) {
    struct cpu_state *cpu = c->cpu;
    struct tlb *tlb = c->tlb;
    struct amd64_modrm modrm;
    unsigned size = c->vex.w ? 64 : 32;
    qword_t src, vv;

    if (c->vex.map == 3 && op == 0xf0 && c->vex.pp == 3) { // rorx imm8
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, size, &src))
            return INT_PF;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        unsigned n = imm & (size - 1);
        qword_t val = amd64_trunc(src, size);
        qword_t r = n == 0 ? val : ((val >> n) | (val << (size - n)));
        amd64_reg_set(cpu, modrm.reg, size, amd64_trunc(r, size));
        return INT_NONE; // rorx does not touch flags
    }
    if (c->vex.map != 2)
        return INT_UNDEFINED;

    switch (op) {
    case 0xf2: { // andn: dst = ~vvvv & rm
        if (c->vex.pp != 0)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, size, &src))
            return INT_PF;
        vv = amd64_reg_get(cpu, c->vex.vvvv, size);
        qword_t r = amd64_trunc(~vv & src, size);
        amd64_reg_set(cpu, modrm.reg, size, r);
        amd64_set_logic_flags(cpu, r, size);
        return INT_NONE;
    }
    case 0xf3: { // group: /1 blsr, /2 blsmsk, /3 blsi -- destination is vvvv
        if (c->vex.pp != 0)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, size, &src))
            return INT_PF;
        qword_t v = amd64_trunc(src, size), r;
        unsigned sub = modrm.reg & 7;
        if (sub == 1) r = amd64_trunc(v & (v - 1), size);        // blsr
        else if (sub == 2) r = amd64_trunc(v ^ (v - 1), size);   // blsmsk
        else if (sub == 3) r = amd64_trunc(v & (~v + 1), size);  // blsi
        else return INT_UNDEFINED;
        amd64_reg_set(cpu, c->vex.vvvv, size, r);
        amd64_set_logic_flags(cpu, r, size);
        // CF is source-dependent rather than the logic-op zero: BLSR/BLSMSK
        // set it when the source was zero, BLSI when it was non-zero.
        cpu->cf = sub == 3 ? (v != 0) : (v == 0);
        collapse_flags(cpu);
        return INT_NONE;
    }
    case 0xf5: { // pp0 bzhi, pp2 pext, pp3 pdep
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, size, &src))
            return INT_PF;
        vv = amd64_trunc(amd64_reg_get(cpu, c->vex.vvvv, size), size);
        qword_t v = amd64_trunc(src, size);
        if (c->vex.pp == 0) { // bzhi: zero bits at and above index vvvv
            unsigned n = vv & 0xff;
            qword_t r = n >= size ? v : amd64_trunc(v & ((UINT64_C(1) << n) - 1), size);
            amd64_reg_set(cpu, modrm.reg, size, r);
            amd64_set_logic_flags(cpu, r, size);
            cpu->cf = n >= size;
            collapse_flags(cpu);
            return INT_NONE;
        }
        // pext/pdep gather/scatter source bits under a mask; no flags. The
        // mask is the r/m operand and the value is vvvv (the opposite way
        // round from BZHI/BEXTR just above, which take their control operand
        // from vvvv).
        qword_t mask = v, r = 0;
        v = vv;
        if (c->vex.pp == 2) { // pext
            for (unsigned i = 0, k = 0; i < size; i++)
                if ((mask >> i) & 1) {
                    if ((v >> i) & 1)
                        r |= UINT64_C(1) << k;
                    k++;
                }
        } else if (c->vex.pp == 3) { // pdep
            for (unsigned i = 0, k = 0; i < size; i++)
                if ((mask >> i) & 1) {
                    if ((v >> k) & 1)
                        r |= UINT64_C(1) << i;
                    k++;
                }
        } else {
            return INT_UNDEFINED;
        }
        amd64_reg_set(cpu, modrm.reg, size, amd64_trunc(r, size));
        return INT_NONE;
    }
    case 0xf6: { // mulx: unsigned multiply, no flags, high half into vvvv
        if (c->vex.pp != 3)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, size, &src))
            return INT_PF;
        qword_t implicit = amd64_trunc(amd64_reg_get(cpu, amd64_rdx, size), size);
        qword_t v = amd64_trunc(src, size);
        qword_t lo, hi;
        if (size == 32) {
            uint64_t p = (uint64_t) (uint32_t) implicit * (uint32_t) v;
            lo = (uint32_t) p;
            hi = (uint32_t) (p >> 32);
        } else {
            unsigned __int128 p = (unsigned __int128) implicit * v;
            lo = (qword_t) p;
            hi = (qword_t) (p >> 64);
        }
        // MULX r64a, r64b, r/m64 puts the HIGH half in r64a (ModRM.reg) and
        // the LOW half in r64b (vvvv). Write low first so that when both name
        // the same register the high half wins, per the architecture.
        amd64_reg_set(cpu, c->vex.vvvv, size, lo);
        amd64_reg_set(cpu, modrm.reg, size, hi);
        return INT_NONE;
    }
    case 0xf7: { // pp0 bextr, pp1 shlx, pp2 sarx, pp3 shrx
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, size, &src))
            return INT_PF;
        vv = amd64_trunc(amd64_reg_get(cpu, c->vex.vvvv, size), size);
        qword_t v = amd64_trunc(src, size), r;
        if (c->vex.pp == 0) { // bextr: start/length in the vvvv operand
            unsigned start = vv & 0xff;
            unsigned len = (vv >> 8) & 0xff;
            r = start >= size ? 0 : v >> start;
            if (len < size)
                r &= (UINT64_C(1) << len) - 1;
            r = amd64_trunc(r, size);
            amd64_reg_set(cpu, modrm.reg, size, r);
            amd64_set_logic_flags(cpu, r, size);
            return INT_NONE;
        }
        // The shift count is masked to the operand width, and these three
        // leave flags alone (unlike the legacy SHL/SHR/SAR).
        unsigned n = vv & (size - 1);
        if (c->vex.pp == 1) r = v << n;
        else if (c->vex.pp == 2) r = (qword_t) (amd64_sign_extend(v, size) >> n);
        else r = v >> n;
        amd64_reg_set(cpu, modrm.reg, size, amd64_trunc(r, size));
        return INT_NONE;
    }
    default:
        return INT_UNDEFINED;
    }
}

static int amd64_vex_map_0f38(struct amd64_vex_ctx *c, byte_t op) {
    struct cpu_state *cpu = c->cpu;
    struct tlb *tlb = c->tlb;
    unsigned vlen = c->vlen;
    struct amd64_modrm modrm;
    uint8_t a[64], b[64], out[64];

    if (op == 0xf2 || op == 0xf3 || op == 0xf5 || op == 0xf6 || op == 0xf7)
        return amd64_vex_bmi(c, op);

    // Mask <-> vector conversions are F3-prefixed, so they have to be handled
    // before the 66-only gate below.
    if (c->vex.pp == 2 && c->vex.is_evex &&
        (op == 0x28 || op == 0x29 || op == 0x38 || op == 0x39)) {
        // 28/38 = VPMOVM2{B,W}/{D,Q} (mask -> vector, all-ones per set bit)
        // 29/39 = VPMOV{B,W}2M/{D,Q}2M (vector -> mask, one bit per element MSB)
        bool to_vector = (op == 0x28 || op == 0x38);
        unsigned lb = (op == 0x28 || op == 0x29) ? (c->vex.w ? 2 : 1)
                                                 : (c->vex.w ? 8 : 4);
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        unsigned n = (vlen / 8) / lb;
        if (to_vector) {
            if (modrm.reg >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            uint64_t k = cpu->avx512_k[modrm.rm & 7];
            memset(out, 0, sizeof(out));
            for (unsigned i = 0; i < n; i++)
                if (k & (UINT64_C(1) << i))
                    avx_lane_put(out + i * lb, lb, avx_lane_mask(lb));
            amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        } else {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_read(cpu, modrm.rm, vlen, a);
            uint64_t k = 0;
            for (unsigned i = 0; i < n; i++)
                if (a[i * lb + lb - 1] & 0x80)
                    k |= UINT64_C(1) << i;
            cpu->avx512_k[modrm.reg & 7] = k;
        }
        return INT_NONE;
    }

    if (op == 0x26 || op == 0x27) { // VPTESTM{B,W,D,Q} / VPTESTNM* -> mask
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        bool negated = c->vex.pp == 2; // F3 selects the NM (not-mask) forms
        unsigned lb = op == 0x26 ? (c->vex.w ? 2 : 1) : (c->vex.w ? 8 : 4);
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        unsigned n = (vlen / 8) / lb;
        uint64_t result = 0;
        for (unsigned i = 0; i < n; i++) {
            bool nz = (avx_lane_get(a + i * lb, lb) & avx_lane_get(b + i * lb, lb)) != 0;
            if (nz != negated)
                result |= UINT64_C(1) << i;
        }
        if (c->vex.mask != 0)
            result &= cpu->avx512_k[c->vex.mask];
        cpu->avx512_k[modrm.reg & 7] = result;
        return INT_NONE;
    }

    if (c->vex.pp != 1)
        return INT_UNDEFINED;

    if (op == 0x17) { // VPTEST -- sets ZF/CF, writes no register
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, modrm.reg, vlen, a);
        bool zf = true, cf = true;
        for (unsigned i = 0; i < vlen / 8; i++) {
            if (a[i] & b[i])
                zf = false;          // ZF = (DEST AND SRC) == 0
            if (~a[i] & b[i])
                cf = false;          // CF = (SRC AND NOT DEST) == 0
        }
        cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
        cpu->af_ops = 0;
        cpu->zf = zf;
        cpu->cf = cf;
        cpu->sf = cpu->pf = cpu->af = cpu->of = 0;
        collapse_flags(cpu);
        return INT_NONE;
    }

    if (op >= 0x7a && op <= 0x7c) { // VPBROADCAST{B,W,D,Q} from a GPR
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm) || !modrm.is_reg)
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        unsigned lb = op == 0x7a ? 1 : op == 0x7b ? 2 : (c->vex.w ? 8 : 4);
        uint64_t v = amd64_reg_get(cpu, modrm.rm, 64);
        memset(a, 0, sizeof(a));
        avx_lane_put(a, lb, v);
        avx_broadcast(lb, vlen, a, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }

    // Horizontal adds, the narrowing VPMOV*, VPACKUSDW, VPTESTM*, VPERMT2*,
    // and the compress/expand pair.
    if (op == 0x01 || op == 0x02 || op == 0x03 ||
        op == 0x05 || op == 0x06 || op == 0x07) {
        // VPHADD{W,D}/VPHADDSW and VPHSUB{W,D}/VPHSUBSW: adjacent pairs summed
        // (or subtracted) within each 128-bit lane, src1's results first.
        bool sub = op >= 0x05;
        unsigned lb = (op == 0x01 || op == 0x05) ? 2 : (op == 0x02 || op == 0x06) ? 4 : 2;
        bool sat = (op == 0x03 || op == 0x07);
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        for (unsigned lane = 0; lane < vlen / 8; lane += 16) {
            uint8_t tmp[16];
            unsigned o = 0;
            for (unsigned which = 0; which < 2; which++) {
                const uint8_t *src = which == 0 ? a : b;
                for (unsigned j = 0; j < 16; j += lb * 2) {
                    int64_t x = avx_lane_sext(avx_lane_get(src + lane + j, lb), lb);
                    int64_t y = avx_lane_sext(avx_lane_get(src + lane + j + lb, lb), lb);
                    int64_t r = sub ? x - y : x + y;
                    if (sat) {
                        if (r > 32767) r = 32767;
                        if (r < -32768) r = -32768;
                    }
                    avx_lane_put(tmp + o, lb, (uint64_t) r & avx_lane_mask(lb));
                    o += lb;
                }
            }
            memcpy(out + lane, tmp, 16);
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }

    if (op == 0x0e || op == 0x0f) { // VTESTPS / VTESTPD -- sign bits only
        unsigned lb = op == 0x0e ? 4 : 8;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, modrm.reg, vlen, a);
        bool zf = true, cf = true;
        for (unsigned i = 0; i < vlen / 8; i += lb) {
            // Unlike VPTEST these look at each element's SIGN BIT, not all bits.
            bool da = (a[i + lb - 1] & 0x80) != 0;
            bool sb = (b[i + lb - 1] & 0x80) != 0;
            if (da && sb) zf = false;
            if (!da && sb) cf = false;
        }
        cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
        cpu->af_ops = 0;
        cpu->zf = zf;
        cpu->cf = cf;
        cpu->sf = cpu->pf = cpu->af = cpu->of = 0;
        collapse_flags(cpu);
        return INT_NONE;
    }

    if (op == 0x64 || op == 0x65 || op == 0x66) { // VPBLENDM{D,Q}/{B,W}
        // Blend by mask: unlike a predicate this always writes every element,
        // choosing between the two sources rather than preserving the old dst.
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        unsigned lb = op == 0x66 ? (c->vex.w ? 2 : 1) : (c->vex.w ? 8 : 4);
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        uint64_t k = c->vex.mask != 0 ? cpu->avx512_k[c->vex.mask] : ~UINT64_C(0);
        unsigned n = (vlen / 8) / lb;
        for (unsigned i = 0; i < n; i++) {
            const uint8_t *src = (k & (UINT64_C(1) << i)) ? b : a;
            memcpy(out + i * lb, src + i * lb, lb);
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }

    if (op == 0x83) { // VPMULTISHIFTQB -- gather 8 unaligned bytes per qword
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a); // bit offsets
        for (unsigned q = 0; q < vlen / 8; q += 8) {
            uint64_t data = avx_lane_get(b + q, 8);
            for (unsigned j = 0; j < 8; j++) {
                unsigned off = a[q + j] & 63;
                // The extraction wraps around within the qword.
                uint64_t v = off == 0 ? data : ((data >> off) | (data << (64 - off)));
                out[q + j] = (uint8_t) v;
            }
        }
        amd64_vec_write_masked(c, modrm.reg, vlen, out, 1);
        return INT_NONE;
    }

    if (op == 0x0b) { // VPMULHRSW -- rounded high word of a signed product
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        for (unsigned i = 0; i < vlen / 8; i += 2) {
            int32_t x = (int16_t) avx_lane_get(a + i, 2);
            int32_t y = (int16_t) avx_lane_get(b + i, 2);
            avx_lane_put(out + i, 2, (uint16_t) ((((x * y) >> 14) + 1) >> 1));
        }
        amd64_vec_write_masked(c, modrm.reg, vlen, out, 2);
        return INT_NONE;
    }

    if (op == 0x28 && c->vex.pp == 1) { // VPMULDQ -- signed 32x32 -> 64 per lane
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        for (unsigned i = 0; i < vlen / 8; i += 8) {
            // Like VPMULUDQ this reads only the LOW dword of each qword lane.
            int64_t x = (int32_t) avx_lane_get(a + i, 4);
            int64_t y = (int32_t) avx_lane_get(b + i, 4);
            avx_lane_put(out + i, 8, (uint64_t) (x * y));
        }
        amd64_vec_write_masked(c, modrm.reg, vlen, out, 8);
        return INT_NONE;
    }

    if (op == 0x8c || op == 0x8e) { // VPMASKMOVD/Q -- masked load (8c) / store (8e)
        unsigned lb = c->vex.w ? 8 : 4;
        if (!amd64_vex_decode_modrm(c, &modrm) || modrm.is_reg)
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a); // per-element sign-bit mask
        qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
        unsigned n = (vlen / 8) / lb;
        if (op == 0x8c) {
            memset(out, 0, sizeof(out));
            for (unsigned i = 0; i < n; i++)
                if (a[i * lb + lb - 1] & 0x80) {
                    // Only the selected elements are read, so an unselected
                    // element must not fault on an unmapped page.
                    if (!amd64_mem_read(cpu, tlb, addr + i * lb, out + i * lb, lb))
                        return INT_PF;
                }
            amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        } else {
            amd64_vec_reg_read(cpu, modrm.reg, vlen, b);
            for (unsigned i = 0; i < n; i++)
                if (a[i * lb + lb - 1] & 0x80)
                    if (!amd64_mem_write(cpu, tlb, addr + i * lb, b + i * lb, lb))
                        return INT_PF;
        }
        return INT_NONE;
    }

    if (op == 0x54 || op == 0x55) { // VPOPCNT{B,W} / VPOPCNT{D,Q}
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        unsigned lb = op == 0x54 ? (c->vex.w ? 2 : 1) : (c->vex.w ? 8 : 4);
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, a))
            return INT_PF;
        for (unsigned i = 0; i < vlen / 8; i += lb)
            avx_lane_put(out + i, lb, (uint64_t) __builtin_popcountll(avx_lane_get(a + i, lb)));
        amd64_vec_write_masked(c, modrm.reg, vlen, out, lb);
        return INT_NONE;
    }

    if (op == 0x2b) { // VPACKUSDW -- dwords to unsigned-saturated words
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_pack(false, 4, vlen, a, b, out);
        amd64_vec_write_masked(c, modrm.reg, vlen, out, 2);
        return INT_NONE;
    }

    if (c->vex.pp == 2 && c->vex.is_evex &&
        (op == 0x30 || op == 0x31 || op == 0x32 ||
         op == 0x33 || op == 0x34 || op == 0x35)) {
        // VPMOV{W,D,Q}{B,W,D}: truncate each element to a narrower one, writing
        // HALF (or a quarter/eighth) as many bytes than the source width.
        unsigned kind = op & 0xf;
        unsigned src_lb = kind <= 2 ? 2 : kind <= 4 ? 4 : 8;
        unsigned dst_lb = kind == 0 ? 1 : kind == 1 ? 1 : kind == 2 ? 2
                        : kind == 3 ? 2 : kind == 4 ? 4 : 4;
        if (kind == 1) { src_lb = 4; dst_lb = 1; }
        if (kind == 3) { src_lb = 8; dst_lb = 1; }
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        amd64_vec_reg_read(cpu, modrm.reg, vlen, a);
        unsigned n = (vlen / 8) / src_lb;
        for (unsigned i = 0; i < n; i++)
            avx_lane_put(out + i * dst_lb, dst_lb,
                         avx_lane_get(a + i * src_lb, src_lb) & avx_lane_mask(dst_lb));
        unsigned out_bytes = n * dst_lb;
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            memset(out + out_bytes, 0, sizeof(out) - out_bytes);
            amd64_vec_reg_write(cpu, modrm.rm, vlen, out);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            if (!amd64_mem_write(cpu, tlb, addr, out, out_bytes))
                return INT_PF;
        }
        return INT_NONE;
    }

    if (op == 0x62 || op == 0x63 || op == 0x88 || op == 0x89 ||
        op == 0x8a || op == 0x8b) {
        // VPEXPAND* (62/63/88/89) and VPCOMPRESS* (8a/8b/63). These are the
        // one family where the mask is not a predicate over fixed lanes: it
        // SELECTS which elements participate and packs them contiguously, so
        // it cannot go through amd64_vec_write_masked.
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        bool compress = (op == 0x63 || op == 0x8a || op == 0x8b);
        unsigned lb;
        if (op == 0x62 || op == 0x63)
            lb = c->vex.w ? 2 : 1;              // byte/word forms (VBMI2)
        else
            lb = c->vex.w ? 8 : 4;              // dword/qword forms
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        unsigned n = (vlen / 8) / lb;
        uint64_t k = c->vex.mask != 0 ? cpu->avx512_k[c->vex.mask] : ~UINT64_C(0);

        if (compress) {
            // Gather the selected elements into the low end of the result.
            amd64_vec_reg_read(cpu, modrm.reg, vlen, a);
            unsigned o = 0;
            for (unsigned i = 0; i < n; i++)
                if (k & (UINT64_C(1) << i)) {
                    memcpy(out + o * lb, a + i * lb, lb);
                    o++;
                }
            if (modrm.is_reg) {
                if (modrm.rm >= AMD64_AVX_MAX_REG)
                    return INT_UNDEFINED;
                // Register destination merges: elements past the compressed
                // count keep their old values unless zeroing was requested.
                amd64_vec_reg_read(cpu, modrm.rm, vlen, b);
                if (c->vex.zeroing)
                    memset(b + o * lb, 0, (n - o) * lb);
                memcpy(b, out, o * lb);
                amd64_vec_reg_write(cpu, modrm.rm, vlen, b);
            } else {
                // Memory destination writes ONLY the selected elements.
                qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
                if (o != 0 && !amd64_mem_write(cpu, tlb, addr, out, o * lb))
                    return INT_PF;
            }
            return INT_NONE;
        }

        // Expand: consume elements from the low end of the source and scatter
        // them into the positions the mask selects.
        unsigned needed = 0;
        for (unsigned i = 0; i < n; i++)
            if (k & (UINT64_C(1) << i))
                needed++;
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_read(cpu, modrm.rm, vlen, a);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            memset(a, 0, sizeof(a));
            if (needed != 0 && !amd64_mem_read(cpu, tlb, addr, a, needed * lb))
                return INT_PF;
        }
        amd64_vec_reg_read(cpu, modrm.reg, vlen, out);
        unsigned src_i = 0;
        for (unsigned i = 0; i < n; i++) {
            if (k & (UINT64_C(1) << i)) {
                memcpy(out + i * lb, a + src_i * lb, lb);
                src_i++;
            } else if (c->vex.zeroing) {
                memset(out + i * lb, 0, lb);
            }
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }

    if ((op >= 0x75 && op <= 0x77) || (op >= 0x7d && op <= 0x7f)) {
        // VPERMI2* (75/76/77) and VPERMT2* (7d/7e/7f): index into the
        // CONCATENATION of two source registers, so an index's top bit picks
        // which source. The two differ only in which operand holds the
        // indices and which is overwritten.
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        bool t2 = op >= 0x7d;
        unsigned low = op & 0xf;
        unsigned lb = (low == 5 || low == 0xd) ? (c->vex.w ? 2 : 1)   // b/w
                    : (low == 6 || low == 0xe) ? (c->vex.w ? 8 : 4)   // d/q
                    : 4;                                              // ps/pd
        if (low == 7 || low == 0xf)
            lb = c->vex.w ? 8 : 4;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        uint8_t dstv[64];
        amd64_vec_reg_read(cpu, modrm.reg, vlen, dstv);
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        // VPERMT2: dst holds the indices, and (vvvv, rm) are the two tables.
        // VPERMI2: vvvv holds the indices, and (dst, rm) are the tables.
        const uint8_t *idx = t2 ? dstv : a;
        const uint8_t *t0 = t2 ? a : dstv;
        unsigned n = (vlen / 8) / lb;
        for (unsigned i = 0; i < n; i++) {
            uint64_t sel = avx_lane_get(idx + i * lb, lb) & (2 * n - 1);
            const uint8_t *src = sel < n ? t0 : b;
            unsigned j = sel < n ? (unsigned) sel : (unsigned) (sel - n);
            memcpy(out + i * lb, src + j * lb, lb);
        }
        amd64_vec_write_masked(c, modrm.reg, vlen, out, lb);
        return INT_NONE;
    }

    if (op == 0x8d) { // VPERMB -- byte permute across the WHOLE register
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);  // indices
        unsigned n = vlen / 8;
        for (unsigned i = 0; i < n; i++)
            out[i] = b[a[i] & (n - 1)];
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }

    // Two-operand (dst, src) forms with no vvvv operand.
    bool is_broadcast = op == 0x78 || op == 0x79 || op == 0x58 || op == 0x59 || op == 0x5a;
    bool is_widen = (op >= 0x20 && op <= 0x25) || (op >= 0x30 && op <= 0x35);
    bool is_abs = op >= 0x1c && op <= 0x1e;
    if (is_broadcast || is_widen || is_abs) {
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;

        // These read less than the destination's width, so the source read
        // size has to be computed per-op rather than using vlen.
        unsigned src_bits = vlen;
        unsigned src_lb = 0, dst_lb = 0;
        bool sign = false;
        if (is_broadcast) {
            src_lb = op == 0x78 ? 1 : op == 0x79 ? 2 : op == 0x58 ? 4 : op == 0x59 ? 8 : 16;
            src_bits = src_lb * 8;
        } else if (is_widen) {
            sign = op < 0x30;
            unsigned kind = (op & 0xf);
            // 0/1/2 = byte source (->w/d/q), 3/4 = word source (->d/q), 5 = dword source (->q)
            src_lb = kind <= 2 ? 1 : kind <= 4 ? 2 : 4;
            dst_lb = kind == 0 ? 2 : kind == 1 ? 4 : kind == 2 ? 8
                   : kind == 3 ? 4 : kind == 4 ? 8 : 8;
            src_bits = vlen / (dst_lb / src_lb);
        } else {
            src_lb = op == 0x1c ? 1 : op == 0x1d ? 2 : 4;
        }

        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_read(cpu, modrm.rm, src_bits < 128 ? 128 : src_bits, a);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            unsigned nbytes = src_bits < 8 ? 1 : src_bits / 8;
            if (!amd64_mem_read(cpu, tlb, addr, a, nbytes))
                return INT_PF;
        }

        if (is_broadcast) {
            if (op == 0x5a) { // vbroadcasti128: replicate a 128-bit block
                if (vlen < 256)
                    return INT_UNDEFINED;
                for (unsigned i = 0; i < vlen / 8; i += 16)
                    memcpy(out + i, a, 16);
            } else {
                avx_broadcast(src_lb, vlen, a, out);
            }
        } else if (is_widen) {
            avx_widen(sign, src_lb, dst_lb, vlen, a, out);
        } else {
            avx_abs(src_lb, vlen, a, out);
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }

    // Three-operand forms.
    {
        enum avx_op kind;
        unsigned lb = 1;
        bool matched = true;
        switch (op) {
        case 0x29: kind = AVX_CMPEQ; lb = 8; break;  // pcmpeqq
        case 0x37: kind = AVX_CMPGT; lb = 8; break;  // pcmpgtq
        case 0x38: kind = AVX_MINS; lb = 1; break;   // pminsb
        case 0x39: kind = AVX_MINS; lb = 4; break;   // pminsd
        case 0x3a: kind = AVX_MINU; lb = 2; break;   // pminuw
        case 0x3b: kind = AVX_MINU; lb = 4; break;   // pminud
        case 0x3c: kind = AVX_MAXS; lb = 1; break;   // pmaxsb
        case 0x3d: kind = AVX_MAXS; lb = 4; break;   // pmaxsd
        case 0x3e: kind = AVX_MAXU; lb = 2; break;   // pmaxuw
        case 0x3f: kind = AVX_MAXU; lb = 4; break;   // pmaxud
        case 0x40: kind = AVX_MULLO; lb = 4; break;  // pmulld
        default: matched = false; break;
        }
        if (matched) {
            if (!amd64_vex_decode_modrm(c, &modrm))
                return INT_GPF;
            if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            if (!amd64_vex_read_rm(c, &modrm, vlen, b))
                return INT_PF;
            amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
            avx_binop(kind, lb, vlen, a, b, out);
            amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
            return INT_NONE;
        }
    }

    // AES rounds and the VNNI dot products all take the classic 3-operand
    // shape; AES's "round key" is the rm operand.
    switch (op) {
    case 0xdc: case 0xdd: case 0xde: case 0xdf: { // vaesenc/enclast/dec/declast
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        bool decrypt = op >= 0xde;
        bool last = op == 0xdd || op == 0xdf;
        // VAES applies the round independently to each 128-bit lane.
        for (unsigned lane = 0; lane < vlen / 8; lane += 16)
            avx_aes_round(decrypt, last, a + lane, b + lane, out + lane);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x50: case 0x52: { // vpdpbusd / vpdpwssd -- accumulate into the dest
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        uint8_t acc[64];
        amd64_vec_reg_read(cpu, modrm.reg, vlen, acc);
        if (op == 0x50)
            avx_vpdpbusd(vlen, acc, a, b, out);
        else
            avx_vpdpwssd(vlen, acc, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x18: case 0x19: { // vbroadcastss / vbroadcastsd
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        unsigned lb = op == 0x18 ? 4 : 8;
        if (op == 0x19 && vlen < 256)
            return INT_UNDEFINED;
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_read(cpu, modrm.rm, 128, a);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            if (!amd64_mem_read(cpu, tlb, addr, a, lb))
                return INT_PF;
        }
        avx_broadcast(lb, vlen, a, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    // FMA: 98/99 = 132, A8/A9 = 213, B8/B9 = 231; even opcode = packed
    // single, odd = packed double. 9C/AC/BC and friends are the negated-
    // multiply (FNMADD) and subtract (FMSUB) variants.
    case 0x96: case 0x97: case 0x98: case 0x99: case 0x9a: case 0x9b:
    case 0x9c: case 0x9d: case 0x9e: case 0x9f:
    case 0xa6: case 0xa7: case 0xa8: case 0xa9: case 0xaa: case 0xab:
    case 0xac: case 0xad: case 0xae: case 0xaf:
    case 0xb6: case 0xb7: case 0xb8: case 0xb9: case 0xba: case 0xbb:
    case 0xbc: case 0xbd: case 0xbe: case 0xbf: {
        unsigned hi = op >> 4;
        unsigned lo = op & 0xf;
        unsigned form = hi == 0x9 ? 132 : hi == 0xa ? 213 : 231;
        // Within each group: 8/9 = FMADD, A/B = FMSUB, C/D = FNMADD,
        // E/F = FNMSUB; 6/7 = FMADDSUB/FMSUBADD, which alternate per lane and
        // are not implemented.
        if (lo < 0x8)
            return INT_UNDEFINED;
        bool is_double = (lo & 1) != 0;
        bool negate_mul = lo >= 0xc;
        bool subtract = (lo & 0x2) != 0;
        // Scalar FMA forms (odd nibble pairs with W-dependent scalar encodings)
        // share these opcodes in the 0F38 map only for the packed variants
        // handled here.
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        uint8_t dst_in[64];
        amd64_vec_reg_read(cpu, modrm.reg, vlen, dst_in);
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_fma(form, is_double, negate_mul, subtract, vlen, dst_in, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x00: case 0x04: { // pshufb / pmaddubsw
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        if (op == 0x00)
            avx_pshufb(vlen, a, b, out);
        else
            avx_pmaddubsw(vlen, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x36: { // vpermd: dword gather across the WHOLE register, not lane-local
        if (vlen < 256)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a); // indices
        unsigned n = (vlen / 8) / 4;
        for (unsigned i = 0; i < n; i++) {
            uint32_t idx = (uint32_t) avx_lane_get(a + i * 4, 4) & (n - 1);
            avx_lane_put(out + i * 4, 4, avx_lane_get(b + idx * 4, 4));
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x45: case 0x46: case 0x47: { // psrlvd/q, psravd, psllvd/q
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        unsigned lb = c->vex.w ? 8 : 4;
        enum avx_shift_kind kind = op == 0x45 ? AVX_SHR : op == 0x46 ? AVX_SAR : AVX_SHL;
        if (op == 0x46 && c->vex.w)
            return INT_UNDEFINED; // VPSRAVQ is AVX-512 only
        avx_shift_var(kind, lb, vlen, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    default:
        return INT_UNDEFINED;
    }
}

// Three-byte 0F3A map (everything here takes an imm8).
static int amd64_vex_map_0f3a(struct amd64_vex_ctx *c, byte_t op) {
    struct cpu_state *cpu = c->cpu;
    struct tlb *tlb = c->tlb;
    unsigned vlen = c->vlen;
    struct amd64_modrm modrm;
    uint8_t a[64], b[64], out[64];

    if (op == 0xf0)
        return amd64_vex_bmi(c, op); // rorx

    if (op >= 0x30 && op <= 0x33) { // KSHIFTR/KSHIFTL {B,W,D,Q}
        // 30/31 shift right, 32/33 shift left; W picks the wider of each pair.
        unsigned width = (op == 0x30 || op == 0x32) ? (c->vex.w ? 16 : 8)
                                                    : (c->vex.w ? 64 : 32);
        uint64_t wmask = width >= 64 ? ~UINT64_C(0) : (UINT64_C(1) << width) - 1;
        bool left = op >= 0x32;
        if (!amd64_vex_decode_modrm(c, &modrm) || !modrm.is_reg)
            return INT_GPF;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        uint64_t v = cpu->avx512_k[modrm.rm & 7] & wmask;
        // A shift count at or beyond the mask width clears it outright rather
        // than invoking C's undefined over-shift.
        uint64_t r = imm >= width ? 0 : (left ? (v << imm) : (v >> imm));
        cpu->avx512_k[modrm.reg & 7] = r & wmask;
        return INT_NONE;
    }

    if (c->vex.pp != 1)
        return INT_UNDEFINED;

    // Compare into a mask register. imm8's low 3 bits pick the predicate; the
    // result is one bit per element, ANDed with the write-mask if present.
    if (op == 0x1e || op == 0x1f || op == 0x3e || op == 0x3f) {
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        bool is_unsigned = (op == 0x1e || op == 0x3e);
        unsigned lb = (op == 0x3e || op == 0x3f) ? (c->vex.w ? 2 : 1)
                                                 : (c->vex.w ? 8 : 4);
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        unsigned n = (vlen / 8) / lb;
        uint64_t result = 0;
        for (unsigned i = 0; i < n; i++) {
            uint64_t x = avx_lane_get(a + i * lb, lb);
            uint64_t y = avx_lane_get(b + i * lb, lb);
            bool r;
            if (is_unsigned) {
                switch (imm & 7) {
                case 0: r = x == y; break;
                case 1: r = x < y; break;
                case 2: r = x <= y; break;
                case 3: r = false; break;
                case 4: r = x != y; break;
                case 5: r = x >= y; break;
                case 6: r = x > y; break;
                default: r = true; break;
                }
            } else {
                int64_t sx = avx_lane_sext(x, lb), sy = avx_lane_sext(y, lb);
                switch (imm & 7) {
                case 0: r = sx == sy; break;
                case 1: r = sx < sy; break;
                case 2: r = sx <= sy; break;
                case 3: r = false; break;
                case 4: r = sx != sy; break;
                case 5: r = sx >= sy; break;
                case 6: r = sx > sy; break;
                default: r = true; break;
                }
            }
            if (r)
                result |= UINT64_C(1) << i;
        }
        // A write-mask on a compare acts as a zeroing AND, never a merge.
        if (c->vex.mask != 0)
            result &= cpu->avx512_k[c->vex.mask];
        cpu->avx512_k[modrm.reg & 7] = result;
        return INT_NONE;
    }

    if (op >= 0x68 && op <= 0x6f) { // FMA4: VFMADD/VFMSUB {PS,PD,SS,SD}
        // AMD's 4-operand encoding. W selects whether the third source is the
        // r/m operand or the register named by the is4 byte's high nibble.
        bool is_scalar = (op & 1) != 0 ? (op == 0x6b || op == 0x6f) : (op == 0x6a || op == 0x6e);
        bool is_double = (op & 1) != 0;
        bool subtract = op >= 0x6c;
        unsigned width = is_scalar ? 128 : vlen;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t is4;
        if (!amd64_fetch_u8(cpu, tlb, &is4))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, width, b))
            return INT_PF;
        unsigned is4_reg = (is4 >> 4) & 0xf;
        if (is4_reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        uint8_t third[64];
        amd64_vec_reg_read(cpu, is4_reg, width, third);
        amd64_vec_reg_read(cpu, c->vex.vvvv, width, a);
        const uint8_t *src2 = c->vex.w ? b : third;
        const uint8_t *src3 = c->vex.w ? third : b;
        memcpy(out, a, sizeof(out));
        unsigned span = is_scalar ? (is_double ? 64 : 32) : width;
        // form 213 with (dst_in = src2) gives src1*src2 (+/-) src3.
        avx_fma(213, is_double, false, subtract, span, src2, a, src3, out);
        amd64_vec_reg_write(cpu, modrm.reg, width, out);
        return INT_NONE;
    }

    if (op == 0x17) { // VEXTRACTPS -- one dword out to a GPR or memory
        if (vlen != 128)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        amd64_vec_reg_read(cpu, modrm.reg, 128, a);
        if (!amd64_write_rm(cpu, tlb, &modrm, c->seg_prefix, 32,
                            avx_lane_get(a + (imm & 3) * 4, 4)))
            return INT_PF;
        return INT_NONE;
    }

    if (op == 0x70 || op == 0x71) { // VPSHLD{W,D,Q} -- funnel shift left by imm8
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        unsigned lb = op == 0x70 ? 2 : (c->vex.w ? 8 : 4);
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        unsigned bits = lb * 8;
        unsigned n = imm & (bits - 1);
        for (unsigned i = 0; i < vlen / 8; i += lb) {
            // Concatenate src1:src2 and take the top `bits` after shifting left.
            uint64_t hi = avx_lane_get(a + i, lb), lo = avx_lane_get(b + i, lb);
            uint64_t r = n == 0 ? hi : ((hi << n) | (lo >> (bits - n)));
            avx_lane_put(out + i, lb, r & avx_lane_mask(lb));
        }
        amd64_vec_write_masked(c, modrm.reg, vlen, out, lb);
        return INT_NONE;
    }

    if (op == 0x19) { // VEXTRACTF128 / VEXTRACTF32X4 -- same shape as 0x39
        if (vlen < 256)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        amd64_vec_reg_read(cpu, modrm.reg, 256, a);
        memcpy(out, a + ((imm & 1) ? 16 : 0), 16);
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_write(cpu, modrm.rm, 128, out);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            if (!amd64_mem_write(cpu, tlb, addr, out, 16))
                return INT_PF;
        }
        return INT_NONE;
    }

    if (op == 0x08 || op == 0x09) { // VROUNDPS / VROUNDPD
        bool is_double = op == 0x09;
        unsigned lb = is_double ? 8 : 4;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, a))
            return INT_PF;
        for (unsigned i = 0; i < vlen / 8; i += lb) {
            double v;
            if (is_double) memcpy(&v, a + i, 8);
            else { float fv; memcpy(&fv, a + i, 4); v = fv; }
            // imm[2] set means "use MXCSR's mode", which this emulator runs as
            // round-to-nearest; otherwise imm[1:0] picks the mode directly.
            double r;
            switch ((imm & 4) ? 0 : (imm & 3)) {
            case 1: r = floor(v); break;
            case 2: r = ceil(v); break;
            case 3: r = v < 0 ? ceil(v) : floor(v); break;
            default: r = nearbyint(v); break;
            }
            if (is_double) memcpy(out + i, &r, 8);
            else { float fr = (float) r; memcpy(out + i, &fr, 4); }
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }

    if (op == 0x4a || op == 0x4b) { // VBLENDVPS / VBLENDVPD -- sign-bit select
        unsigned lb = op == 0x4a ? 4 : 8;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t is4;
        if (!amd64_fetch_u8(cpu, tlb, &is4))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        unsigned mask_reg = (is4 >> 4) & 0xf;
        if (mask_reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        uint8_t mask[64];
        amd64_vec_reg_read(cpu, mask_reg, vlen, mask);
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        for (unsigned i = 0; i < vlen / 8; i += lb) {
            const uint8_t *src = (mask[i + lb - 1] & 0x80) ? b : a;
            memcpy(out + i, src + i, lb);
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }

    if (op == 0x43) { // VSHUFI32X4 / VSHUFI64X2 -- select 128-bit chunks
        if (!c->vex.is_evex || vlen < 256)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        unsigned chunks = (vlen / 8) / 16;
        unsigned bits = chunks == 2 ? 1 : 2;   // 256-bit picks 1 bit, 512 two
        for (unsigned i = 0; i < chunks; i++) {
            unsigned sel = (imm >> (i * bits)) & ((1u << bits) - 1);
            // The low half of the destination comes from src1, the high from src2.
            const uint8_t *src = i < chunks / 2 ? a : b;
            memcpy(out + i * 16, src + sel * 16, 16);
        }
        amd64_vec_write_masked(c, modrm.reg, vlen, out, c->vex.w ? 8 : 4);
        return INT_NONE;
    }

    if (op == 0x03) { // VALIGND / VALIGNQ -- element-granular concat-and-shift
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        unsigned lb = c->vex.w ? 8 : 4;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        // Unlike VPALIGNR this is NOT lane-local: the two sources concatenate
        // across the whole register and the window slides by whole elements.
        unsigned n = (vlen / 8) / lb;
        for (unsigned i = 0; i < n; i++) {
            unsigned idx = (imm & (2 * n - 1)) + i;
            const uint8_t *src = idx < n ? b : a;
            unsigned j = idx < n ? idx : idx - n;
            if (idx >= 2 * n)
                avx_lane_put(out + i * lb, lb, 0);
            else
                memcpy(out + i * lb, src + j * lb, lb);
        }
        amd64_vec_write_masked(c, modrm.reg, vlen, out, lb);
        return INT_NONE;
    }

    if (op == 0x3a) { // VINSERTI32X8 / VINSERTI64X4 -- 256-bit half into a zmm
        if (!c->vex.is_evex || vlen != 512)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_read(cpu, modrm.rm, 256, b);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            if (!amd64_mem_read(cpu, tlb, addr, b, 32))
                return INT_PF;
        }
        amd64_vec_reg_read(cpu, c->vex.vvvv, 512, out);
        memcpy(out + ((imm & 1) ? 32 : 0), b, 32);
        amd64_vec_reg_write(cpu, modrm.reg, 512, out);
        return INT_NONE;
    }

    if (op == 0x3b) { // VEXTRACTI32X8 / VEXTRACTI64X4 -- 256-bit half of a zmm
        if (!c->vex.is_evex || vlen != 512)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        amd64_vec_reg_read(cpu, modrm.reg, 512, a);
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        memcpy(out, a + ((imm & 1) ? 32 : 0), 32);
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_write(cpu, modrm.rm, 256, out);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            if (!amd64_mem_write(cpu, tlb, addr, out, 32))
                return INT_PF;
        }
        return INT_NONE;
    }

    switch (op) {
    case 0x44: { // vpclmulqdq
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_pclmulqdq(vlen, imm, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0xce: { // vgf2p8affineqb
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_gf2p8affine(vlen, imm, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x25: { // vpternlogd/q -- EVEX only
        if (!c->vex.is_evex)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        uint8_t dst_in[64];
        amd64_vec_reg_read(cpu, modrm.reg, vlen, dst_in);
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_pternlog(vlen, imm, dst_in, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x0f: { // vpalignr
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        avx_palignr(vlen, imm, a, b, out);
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    // VPERMPD (0F 3A 01, W=1) is bit-for-bit the same data movement as VPERMQ:
    // four 2-bit selectors in imm8 gather four qwords from anywhere in the
    // 256-bit source. Only the operand TYPE differs in the manual, and this
    // engine moves bits, so they share an arm. It was simply absent, and an
    // absent instruction is a SIGILL -- measured, 20 probe cases, on a form
    // that auto-vectorisers emit for double shuffles.
    case 0x01:
    case 0x00: { // vpermq / vpermpd (W=1): qword gather across the register
        if (!c->vex.w || vlen < 256)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, a))
            return INT_PF;
        for (unsigned i = 0; i < 4; i++)
            avx_lane_put(out + i * 8, 8, avx_lane_get(a + ((imm >> (2 * i)) & 3) * 8, 8));
        amd64_vec_reg_write(cpu, modrm.reg, 256, out);
        return INT_NONE;
    }
    case 0x38: { // vinserti128
        if (vlen < 256)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // imm8 first: a RIP-relative displacement counts it as part of the
        // instruction's length.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_read(cpu, modrm.rm, 128, b);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            if (!amd64_mem_read(cpu, tlb, addr, b, 16))
                return INT_PF;
        }
        amd64_vec_reg_read(cpu, c->vex.vvvv, 256, out);
        memcpy(out + ((imm & 1) ? 16 : 0), b, 16);
        amd64_vec_reg_write(cpu, modrm.reg, 256, out);
        return INT_NONE;
    }
    case 0x39: { // vextracti128 -- destination is the rm operand
        if (vlen < 256)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        amd64_vec_reg_read(cpu, modrm.reg, 256, a);
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        memcpy(out, a + ((imm & 1) ? 16 : 0), 16);
        if (modrm.is_reg) {
            if (modrm.rm >= AMD64_AVX_MAX_REG)
                return INT_UNDEFINED;
            amd64_vec_reg_write(cpu, modrm.rm, 128, out);
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, c->seg_prefix);
            if (!amd64_mem_write(cpu, tlb, addr, out, 16))
                return INT_PF;
        }
        return INT_NONE;
    }
    case 0x46: { // vperm2i128
        if (vlen < 256)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vec_read_rm(cpu, tlb, &modrm, c->seg_prefix, 256, b))
            return INT_PF;
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, 256, a);
        for (unsigned half = 0; half < 2; half++) {
            unsigned sel = (imm >> (half * 4)) & 0xf;
            if (sel & 0x8) { // bit 3 forces a zero result for that half
                memset(out + half * 16, 0, 16);
            } else {
                const uint8_t *src = (sel & 0x2) ? b : a;
                memcpy(out + half * 16, src + ((sel & 1) ? 16 : 0), 16);
            }
        }
        amd64_vec_reg_write(cpu, modrm.reg, 256, out);
        return INT_NONE;
    }
    case 0x02: case 0x0e: { // vpblendd / vpblendw
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        // The imm8 must be consumed before the effective address is
        // computed: a RIP-relative displacement is relative to the END
        // of the instruction, imm8 included.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        unsigned lb = op == 0x02 ? 4 : 2;
        unsigned n = (vlen / 8) / lb;
        for (unsigned i = 0; i < n; i++) {
            // vpblendw's imm8 repeats every 8 words (per 128-bit lane);
            // vpblendd's covers all 8 dwords of a 256-bit register directly.
            unsigned bit = op == 0x02 ? i : (i & 7);
            const uint8_t *src = (imm >> bit) & 1 ? b : a;
            memcpy(out + i * lb, src + i * lb, lb);
        }
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x4c: { // vpblendvb -- mask register comes from the is4 immediate byte
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        if (!amd64_vex_read_rm(c, &modrm, vlen, b))
            return INT_PF;
        byte_t is4;
        if (!amd64_fetch_u8(cpu, tlb, &is4))
            return INT_GPF;
        unsigned mask_reg = (is4 >> 4) & 0xf;
        if (mask_reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        uint8_t mask[64];
        amd64_vec_reg_read(cpu, mask_reg, vlen, mask);
        amd64_vec_reg_read(cpu, c->vex.vvvv, vlen, a);
        for (unsigned i = 0; i < vlen / 8; i++)
            out[i] = (mask[i] & 0x80) ? b[i] : a[i];
        amd64_vec_reg_write(cpu, modrm.reg, vlen, out);
        return INT_NONE;
    }
    case 0x14: case 0x15: case 0x16: { // vpextrb / vpextrw / vpextrd,q
        if (vlen != 128)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        byte_t imm;
        amd64_vec_reg_read(cpu, modrm.reg, 128, a);
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        unsigned lb = op == 0x14 ? 1 : op == 0x15 ? 2 : (c->vex.w ? 8 : 4);
        unsigned idx = imm & (16 / lb - 1);
        uint64_t value = avx_lane_get(a + idx * lb, lb);
        if (!amd64_write_rm(cpu, tlb, &modrm, c->seg_prefix, lb == 1 ? 32 : lb * 8, value))
            return INT_PF;
        return INT_NONE;
    }
    case 0x20: case 0x22: { // vpinsrb / vpinsrd,q
        if (vlen != 128)
            return INT_UNDEFINED;
        if (!amd64_vex_decode_modrm(c, &modrm))
            return INT_GPF;
        if (modrm.reg >= AMD64_AVX_MAX_REG || c->vex.vvvv >= AMD64_AVX_MAX_REG)
            return INT_UNDEFINED;
        unsigned lb = op == 0x20 ? 1 : (c->vex.w ? 8 : 4);
        // imm8 first: a RIP-relative displacement counts it as part of the
        // instruction's length.
        byte_t imm;
        if (!amd64_fetch_u8(cpu, tlb, &imm))
            return INT_GPF;
        qword_t value;
        if (!amd64_read_rm(cpu, tlb, &modrm, c->seg_prefix, lb == 1 ? 8 : lb * 8, &value))
            return INT_PF;
        amd64_vec_reg_read(cpu, c->vex.vvvv, 128, out);
        avx_lane_put(out + (imm & (16 / lb - 1)) * lb, lb, value);
        amd64_vec_reg_write(cpu, modrm.reg, 128, out);
        return INT_NONE;
    }
    default:
        return INT_UNDEFINED;
    }
}

static int amd64_vex_step(struct cpu_state *cpu, struct tlb *tlb,
        qword_t saved_rip, struct amd64_vex_prefix vex, enum amd64_seg seg_prefix) {
    byte_t op;
    if (!amd64_fetch_u8(cpu, tlb, &op)) {
        cpu->amd64_rip = saved_rip;
        cpu->segfault_addr = saved_rip;
        return INT_GPF;
    }

    struct amd64_vex_ctx ctx = {
        .cpu = cpu,
        .tlb = tlb,
        .saved_rip = saved_rip,
        .vex = vex,
        .rex = { .present = true, .w = vex.w, .r = vex.r, .x = vex.x, .b = vex.b },
        .seg_prefix = seg_prefix,
        .vlen = vex.vlen,
    };

    // Refuse a predicate on any instruction whose handler cannot apply one:
    // silently ignoring it would write elements the guest asked to preserve.
    if (vex.is_evex && vex.mask != 0) {
        // Compares write a mask; compress/expand/testm consume the mask as a
        // selector rather than as a per-lane predicate. All handle it inline.
        bool mask_is_operand =
            (vex.map == 2 && (op == 0x62 || op == 0x63 || op == 0x88 || op == 0x89 ||
                              op == 0x8a || op == 0x8b || op == 0x26 || op == 0x27 ||
                              op == 0x64 || op == 0x65 || op == 0x66)) ||
            (vex.map == 2 && vex.pp == 2 && op >= 0x30 && op <= 0x35);
        bool compare_into_mask = mask_is_operand ||
            (vex.map == 3 && (op == 0x1e || op == 0x1f || op == 0x3e || op == 0x3f)) ||
            (vex.map == 1 && vex.pp == 1 &&
             (op == 0x74 || op == 0x75 || op == 0x76 ||
              op == 0x64 || op == 0x65 || op == 0x66));
        if (!compare_into_mask && amd64_vex_mask_elem(&ctx, op) == 0)
            return INT_UNDEFINED;
    }

    int result;
    switch (vex.map) {
    case 1: result = amd64_vex_map_0f(&ctx, op); break;
    case 2: result = amd64_vex_map_0f38(&ctx, op); break;
    case 3: result = amd64_vex_map_0f3a(&ctx, op); break;
    default: result = INT_UNDEFINED; break;
    }

    switch (result) {
    case INT_NONE:
        amd64_sync_legacy_regs(cpu);
        return INT_NONE;
    case INT_GPF:
        cpu->amd64_rip = saved_rip;
        cpu->segfault_addr = saved_rip;
        return INT_GPF;
    case INT_PF:
        cpu->amd64_rip = saved_rip;
        return INT_PF;
    default:
        // Not implemented -- report a guest SIGILL rather than silently
        // computing a wrong answer. Remaining gaps, roughly by how often they
        // appear in real binaries: the crypto family (VAES*, VPCLMULQDQ,
        // VGF2P8AFFINEQB), the FP/FMA family (VFMADD*, VCVT*, VADDPS...),
        // VNNI (VPDPBUSD/VPDPWSSD), VPTEST's flag semantics, and every
        // masked/zeroing EVEX form.
        return INT_UNDEFINED;
    }
}
