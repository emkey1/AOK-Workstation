// Part of jit/gen.c, which #includes it here: gen_step_arm64's families for the
// rest of AdvSIMD, crypto, and atomics. Not compiled on its own: kept in
// gen.c's translation unit, which every part of the translator shares: gen()
// and the gadget macros inline into each emission.

// gen_step_arm64's arms for the rest of AdvSIMD: three-same, three-different,
// two-register misc, reductions, permutes, scalar misc and pairwise.
static int gen_arm64_simd_b(struct gen_state *state, uint32_t insn) {
    // AdvSIMD three-same, vector (integer + FP): ported from OpenMinis'
    // gen.c three-same decode (mask 0x9f200400) and its U/opcode table,
    // with fixes: per-op element-size validity is enforced here (theirs
    // only rejects size=3 for ADD/SUB/SHSUB/UHSUB and lets e.g. `smax .2d`
    // silently zero Vd), and the FMAXNMP/FMINNMP rows (U=1, opcode 0x18)
    // absent from their table are filled in. The bitwise opcode-0x03 group
    // never reaches here — the dedicated branch above matches it first.
    if ((insn & 0x9f200400) == 0x0e200400) {
        extern void gadget_arm64_vshadd(void), gadget_arm64_vuhadd(void);
        extern void gadget_arm64_vsrhadd(void), gadget_arm64_vurhadd(void);
        extern void gadget_arm64_vshsub(void), gadget_arm64_vuhsub(void);
        extern void gadget_arm64_vsqadd(void), gadget_arm64_vuqadd(void);
        extern void gadget_arm64_vsqsub(void), gadget_arm64_vuqsub(void);
        extern void gadget_arm64_vcmgt(void), gadget_arm64_vcmge(void);
        extern void gadget_arm64_vcmhi(void), gadget_arm64_vcmhs(void);
        extern void gadget_arm64_vcmeq(void), gadget_arm64_vcmtst(void);
        extern void gadget_arm64_vsshl(void), gadget_arm64_vushl(void);
        extern void gadget_arm64_vsrshl(void), gadget_arm64_vurshl(void);
        extern void gadget_arm64_vsqshl(void), gadget_arm64_vuqshl(void);
        extern void gadget_arm64_vsqrshl(void), gadget_arm64_vuqrshl(void);
        extern void gadget_arm64_vsmax(void), gadget_arm64_vsmin(void);
        extern void gadget_arm64_vumax(void), gadget_arm64_vumin(void);
        extern void gadget_arm64_vsabd(void), gadget_arm64_vuabd(void);
        extern void gadget_arm64_vsaba(void), gadget_arm64_vuaba(void);
        extern void gadget_arm64_vadd(void), gadget_arm64_vsub(void);
        extern void gadget_arm64_vmla(void), gadget_arm64_vmls(void);
        extern void gadget_arm64_vmul(void), gadget_arm64_vpmul(void);
        extern void gadget_arm64_vsmaxp(void), gadget_arm64_vsminp(void);
        extern void gadget_arm64_vumaxp(void), gadget_arm64_vuminp(void);
        extern void gadget_arm64_vsqdmulh(void), gadget_arm64_vsqrdmulh(void);
        extern void gadget_arm64_vaddp(void);
        extern void gadget_arm64_vfmaxnm(void), gadget_arm64_vfminnm(void);
        extern void gadget_arm64_vfmaxnmp(void), gadget_arm64_vfminnmp(void);
        extern void gadget_arm64_vfmla(void), gadget_arm64_vfmls(void);
        extern void gadget_arm64_vfadd(void), gadget_arm64_vfsub(void);
        extern void gadget_arm64_vfabd(void), gadget_arm64_vfaddp(void);
        extern void gadget_arm64_vfmulx(void), gadget_arm64_vfmul(void);
        extern void gadget_arm64_vfcmeq(void), gadget_arm64_vfcmge(void);
        extern void gadget_arm64_vfcmgt(void);
        extern void gadget_arm64_vfacge(void), gadget_arm64_vfacgt(void);
        extern void gadget_arm64_vfmax(void), gadget_arm64_vfmin(void);
        extern void gadget_arm64_vfmaxp(void), gadget_arm64_vfminp(void);
        extern void gadget_arm64_vfrecps(void), gadget_arm64_vfrsqrts(void);
        extern void gadget_arm64_vfdiv(void);
        unsigned q = (insn >> 30) & 1;
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned opcode = (insn >> 11) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        void *gadget = NULL;
        if (opcode < 0x18) {
            // Integer rows. Validity classes: D = all element sizes but
            // .1d needs Q; NOD = no 64-bit elements at all; HS = 16/32-bit
            // only (SQDMULH/SQRDMULH); B = bytes only (PMUL).
            enum { V_D, V_NOD, V_HS, V_B } valid = V_D;
            switch ((u << 5) | opcode) {
            case 0x00: gadget = gadget_arm64_vshadd; valid = V_NOD; break;
            case 0x20: gadget = gadget_arm64_vuhadd; valid = V_NOD; break;
            case 0x01: gadget = gadget_arm64_vsqadd; break;
            case 0x21: gadget = gadget_arm64_vuqadd; break;
            case 0x02: gadget = gadget_arm64_vsrhadd; valid = V_NOD; break;
            case 0x22: gadget = gadget_arm64_vurhadd; valid = V_NOD; break;
            case 0x04: gadget = gadget_arm64_vshsub; valid = V_NOD; break;
            case 0x24: gadget = gadget_arm64_vuhsub; valid = V_NOD; break;
            case 0x05: gadget = gadget_arm64_vsqsub; break;
            case 0x25: gadget = gadget_arm64_vuqsub; break;
            case 0x06: gadget = gadget_arm64_vcmgt; break;
            case 0x26: gadget = gadget_arm64_vcmhi; break;
            case 0x07: gadget = gadget_arm64_vcmge; break;
            case 0x27: gadget = gadget_arm64_vcmhs; break;
            case 0x08: gadget = gadget_arm64_vsshl; break;
            case 0x28: gadget = gadget_arm64_vushl; break;
            case 0x09: gadget = gadget_arm64_vsqshl; break;
            case 0x29: gadget = gadget_arm64_vuqshl; break;
            case 0x0a: gadget = gadget_arm64_vsrshl; break;
            case 0x2a: gadget = gadget_arm64_vurshl; break;
            case 0x0b: gadget = gadget_arm64_vsqrshl; break;
            case 0x2b: gadget = gadget_arm64_vuqrshl; break;
            case 0x0c: gadget = gadget_arm64_vsmax; valid = V_NOD; break;
            case 0x2c: gadget = gadget_arm64_vumax; valid = V_NOD; break;
            case 0x0d: gadget = gadget_arm64_vsmin; valid = V_NOD; break;
            case 0x2d: gadget = gadget_arm64_vumin; valid = V_NOD; break;
            case 0x0e: gadget = gadget_arm64_vsabd; valid = V_NOD; break;
            case 0x2e: gadget = gadget_arm64_vuabd; valid = V_NOD; break;
            case 0x0f: gadget = gadget_arm64_vsaba; valid = V_NOD; break;
            case 0x2f: gadget = gadget_arm64_vuaba; valid = V_NOD; break;
            case 0x10: gadget = gadget_arm64_vadd; break;
            case 0x30: gadget = gadget_arm64_vsub; break;
            case 0x11: gadget = gadget_arm64_vcmtst; break;
            case 0x31: gadget = gadget_arm64_vcmeq; break;
            case 0x12: gadget = gadget_arm64_vmla; valid = V_NOD; break;
            case 0x32: gadget = gadget_arm64_vmls; valid = V_NOD; break;
            case 0x13: gadget = gadget_arm64_vmul; valid = V_NOD; break;
            case 0x33: gadget = gadget_arm64_vpmul; valid = V_B; break;
            case 0x14: gadget = gadget_arm64_vsmaxp; valid = V_NOD; break;
            case 0x34: gadget = gadget_arm64_vumaxp; valid = V_NOD; break;
            case 0x15: gadget = gadget_arm64_vsminp; valid = V_NOD; break;
            case 0x35: gadget = gadget_arm64_vuminp; valid = V_NOD; break;
            case 0x16: gadget = gadget_arm64_vsqdmulh; valid = V_HS; break;
            case 0x36: gadget = gadget_arm64_vsqrdmulh; valid = V_HS; break;
            case 0x17: gadget = gadget_arm64_vaddp; break;
            }
            if (gadget == NULL)
                return gen_arm64_undefined(state);
            if ((valid == V_D && size == 3 && q == 0) ||
                    (valid == V_NOD && size == 3) ||
                    (valid == V_HS && (size == 0 || size == 3)) ||
                    (valid == V_B && size != 0))
                return gen_arm64_undefined(state);
            if (gen_arm64_vs3(state, gadget, size * 2 + q, rd, rn, rm))
                return 1;
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                       ((uint64_t) size << 24) | ((uint64_t) q << 26));
            return 1;
        }
        // FP rows (opcodes 0x18-0x1f): size<1> is the operation-variant
        // bit 'a', size<0> is the precision (0=.2s/.4s, 1=.2d).
        unsigned sz = size & 1, a = size >> 1;
        switch (opcode) {
        case 0x18:
            if (!u) gadget = a ? gadget_arm64_vfminnm : gadget_arm64_vfmaxnm;
            else    gadget = a ? gadget_arm64_vfminnmp : gadget_arm64_vfmaxnmp;
            break;
        case 0x19:
            if (!u) gadget = a ? gadget_arm64_vfmls : gadget_arm64_vfmla;
            break;
        case 0x1a:
            if (!u) gadget = a ? gadget_arm64_vfsub : gadget_arm64_vfadd;
            else    gadget = a ? gadget_arm64_vfabd : gadget_arm64_vfaddp;
            break;
        case 0x1b:
            if (!a) gadget = u ? gadget_arm64_vfmul : gadget_arm64_vfmulx;
            break;
        case 0x1c:
            if (!u && !a) gadget = gadget_arm64_vfcmeq;
            else if (u)   gadget = a ? gadget_arm64_vfcmgt : gadget_arm64_vfcmge;
            break;
        case 0x1d:
            if (u) gadget = a ? gadget_arm64_vfacgt : gadget_arm64_vfacge;
            break;
        case 0x1e:
            if (!u) gadget = a ? gadget_arm64_vfmin : gadget_arm64_vfmax;
            else    gadget = a ? gadget_arm64_vfminp : gadget_arm64_vfmaxp;
            break;
        case 0x1f:
            if (!u)     gadget = a ? gadget_arm64_vfrsqrts : gadget_arm64_vfrecps;
            else if (!a) gadget = gadget_arm64_vfdiv;
            break;
        }
        if (gadget == NULL || (sz && !q)) // no .1d arrangement
            return gen_arm64_undefined(state);
        if (gen_arm64_vs3(state, gadget, sz * 2 + q, rd, rn, rm))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                   ((uint64_t) sz << 24) | ((uint64_t) q << 26));
        return 1;
    }

    // AdvSIMD three-same, scalar: ported from OpenMinis' scalar decode
    // (mask 0xdf200400), which only covers the D-size integer ops and
    // FABD and silently falls through otherwise; extended here with the
    // saturating b/h/s/d ops, SQDMULH/SQRDMULH, CMTST, the rounding
    // shifts, and the FP register compares/reciprocal steps.
    if ((insn & 0xdf200400) == 0x5e200400) {
        extern void gadget_arm64_sadd(void), gadget_arm64_ssub(void);
        extern void gadget_arm64_scmeq(void), gadget_arm64_scmtst(void);
        extern void gadget_arm64_scmgt(void), gadget_arm64_scmge(void);
        extern void gadget_arm64_scmhi(void), gadget_arm64_scmhs(void);
        extern void gadget_arm64_ssshl(void), gadget_arm64_sushl(void);
        extern void gadget_arm64_ssrshl(void), gadget_arm64_surshl(void);
        extern void gadget_arm64_ssqadd(void), gadget_arm64_suqadd(void);
        extern void gadget_arm64_ssqsub(void), gadget_arm64_suqsub(void);
        extern void gadget_arm64_ssqshl(void), gadget_arm64_suqshl(void);
        extern void gadget_arm64_ssqrshl(void), gadget_arm64_suqrshl(void);
        extern void gadget_arm64_ssqdmulh(void), gadget_arm64_ssqrdmulh(void);
        extern void gadget_arm64_sfabd(void), gadget_arm64_sfmulx(void);
        extern void gadget_arm64_sfrecps(void), gadget_arm64_sfrsqrts(void);
        extern void gadget_arm64_sfcmeq(void), gadget_arm64_sfcmge(void);
        extern void gadget_arm64_sfcmgt(void);
        extern void gadget_arm64_sfacge(void), gadget_arm64_sfacgt(void);
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned opcode = (insn >> 11) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        void *gadget = NULL;
        if (opcode < 0x18) {
            bool any_size = false, hs_only = false;
            switch ((u << 5) | opcode) {
            // D-size only (size must be 3)
            case 0x10: gadget = gadget_arm64_sadd; break;
            case 0x30: gadget = gadget_arm64_ssub; break;
            case 0x06: gadget = gadget_arm64_scmgt; break;
            case 0x26: gadget = gadget_arm64_scmhi; break;
            case 0x07: gadget = gadget_arm64_scmge; break;
            case 0x27: gadget = gadget_arm64_scmhs; break;
            case 0x08: gadget = gadget_arm64_ssshl; break;
            case 0x28: gadget = gadget_arm64_sushl; break;
            case 0x0a: gadget = gadget_arm64_ssrshl; break;
            case 0x2a: gadget = gadget_arm64_surshl; break;
            case 0x11: gadget = gadget_arm64_scmtst; break;
            case 0x31: gadget = gadget_arm64_scmeq; break;
            // saturating: b/h/s/d, size in the code stream
            case 0x01: gadget = gadget_arm64_ssqadd; any_size = true; break;
            case 0x21: gadget = gadget_arm64_suqadd; any_size = true; break;
            case 0x05: gadget = gadget_arm64_ssqsub; any_size = true; break;
            case 0x25: gadget = gadget_arm64_suqsub; any_size = true; break;
            case 0x09: gadget = gadget_arm64_ssqshl; any_size = true; break;
            case 0x29: gadget = gadget_arm64_suqshl; any_size = true; break;
            case 0x0b: gadget = gadget_arm64_ssqrshl; any_size = true; break;
            case 0x2b: gadget = gadget_arm64_suqrshl; any_size = true; break;
            case 0x16: gadget = gadget_arm64_ssqdmulh; hs_only = true; break;
            case 0x36: gadget = gadget_arm64_ssqrdmulh; hs_only = true; break;
            }
            if (gadget == NULL)
                return gen_arm64_undefined(state);
            if (hs_only ? (size == 0 || size == 3) : (!any_size && size != 3))
                return gen_arm64_undefined(state);
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                       ((uint64_t) size << 24));
            return 1;
        }
        // FP scalar rows: size<1> is 'a', size<0> is precision (S/D).
        unsigned sz = size & 1, a = size >> 1;
        switch (opcode) {
        case 0x1a: if (u && a) gadget = gadget_arm64_sfabd; break;
        case 0x1b: if (!u && !a) gadget = gadget_arm64_sfmulx; break;
        case 0x1c:
            if (!u && !a) gadget = gadget_arm64_sfcmeq;
            else if (u)   gadget = a ? gadget_arm64_sfcmgt : gadget_arm64_sfcmge;
            break;
        case 0x1d:
            if (u) gadget = a ? gadget_arm64_sfacgt : gadget_arm64_sfacge;
            break;
        case 0x1f:
            if (!u) gadget = a ? gadget_arm64_sfrsqrts : gadget_arm64_sfrecps;
            break;
        }
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                   ((uint64_t) sz << 24));
        return 1;
    }

    // AdvSIMD three-different (widening/narrowing two-source): ported from
    // OpenMinis' table (mask 0x9f200c00), extended with the SQDMLAL/
    // SQDMLSL/SQDMULL rows (U=0 opcodes 9/b/d) their switch omits. PMULL
    // (opcode 0xe) is decoded here too instead of falling through.
    if ((insn & 0x9f200c00) == 0x0e200000) {
        extern void gadget_arm64_vsaddl(void), gadget_arm64_vuaddl(void);
        extern void gadget_arm64_vsaddw(void), gadget_arm64_vuaddw(void);
        extern void gadget_arm64_vssubl(void), gadget_arm64_vusubl(void);
        extern void gadget_arm64_vssubw(void), gadget_arm64_vusubw(void);
        extern void gadget_arm64_vaddhn(void), gadget_arm64_vraddhn(void);
        extern void gadget_arm64_vsubhn(void), gadget_arm64_vrsubhn(void);
        extern void gadget_arm64_vsabal(void), gadget_arm64_vuabal(void);
        extern void gadget_arm64_vsabdl(void), gadget_arm64_vuabdl(void);
        extern void gadget_arm64_vsmlal(void), gadget_arm64_vumlal(void);
        extern void gadget_arm64_vsmlsl(void), gadget_arm64_vumlsl(void);
        extern void gadget_arm64_vsmull_d(void), gadget_arm64_vumull_d(void);
        extern void gadget_arm64_vsqdmlal(void), gadget_arm64_vsqdmlsl(void);
        extern void gadget_arm64_vsqdmull(void), gadget_arm64_vpmull(void);
        unsigned q = (insn >> 30) & 1;
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned opcode = (insn >> 12) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        void *gadget = NULL;
        bool hs_only = false;
        if (opcode == 0xe) {
            // PMULL/PMULL2: U=0, size 0 (8H) or 3 (1Q, FEAT_PMULL).
            if (u || (size != 0 && size != 3))
                return gen_arm64_undefined(state);
            gadget = gadget_arm64_vpmull;
        } else if (size == 3) {
            return gen_arm64_undefined(state);
        } else if (!u) {
            switch (opcode) {
            case 0x0: gadget = gadget_arm64_vsaddl; break;
            case 0x1: gadget = gadget_arm64_vsaddw; break;
            case 0x2: gadget = gadget_arm64_vssubl; break;
            case 0x3: gadget = gadget_arm64_vssubw; break;
            case 0x4: gadget = gadget_arm64_vaddhn; break;
            case 0x5: gadget = gadget_arm64_vsabal; break;
            case 0x6: gadget = gadget_arm64_vsubhn; break;
            case 0x7: gadget = gadget_arm64_vsabdl; break;
            case 0x8: gadget = gadget_arm64_vsmlal; break;
            case 0x9: gadget = gadget_arm64_vsqdmlal; hs_only = true; break;
            case 0xa: gadget = gadget_arm64_vsmlsl; break;
            case 0xb: gadget = gadget_arm64_vsqdmlsl; hs_only = true; break;
            case 0xc: gadget = gadget_arm64_vsmull_d; break;
            case 0xd: gadget = gadget_arm64_vsqdmull; hs_only = true; break;
            }
        } else {
            switch (opcode) {
            case 0x0: gadget = gadget_arm64_vuaddl; break;
            case 0x1: gadget = gadget_arm64_vuaddw; break;
            case 0x2: gadget = gadget_arm64_vusubl; break;
            case 0x3: gadget = gadget_arm64_vusubw; break;
            case 0x4: gadget = gadget_arm64_vraddhn; break;
            case 0x5: gadget = gadget_arm64_vuabal; break;
            case 0x6: gadget = gadget_arm64_vrsubhn; break;
            case 0x7: gadget = gadget_arm64_vuabdl; break;
            case 0x8: gadget = gadget_arm64_vumlal; break;
            case 0xa: gadget = gadget_arm64_vumlsl; break;
            case 0xc: gadget = gadget_arm64_vumull_d; break;
            }
        }
        if (gadget == NULL || (hs_only && size == 0))
            return gen_arm64_undefined(state);
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                   ((uint64_t) size << 24) | ((uint64_t) q << 26));
        return 1;
    }

    // AdvSIMD two-register misc (integer + FP unary/convert/round, compare
    // with zero, narrows, pairwise-long): unified port of OpenMinis' dozen
    // separate per-op decode branches. Gaps in theirs filled: REV16, CNT
    // (they route CNT via a different path), SQABS/SQNEG, SUQADD/USQADD,
    // FCVTN/FCVTL/FCVTXN, URECPE/URSQRTE, SHLL here rather than ad-hoc.
    if ((insn & 0x9f3e0c00) == 0x0e200800) {
        extern void gadget_arm64_vrev64(void), gadget_arm64_vrev32(void);
        extern void gadget_arm64_vrev16(void), gadget_arm64_vcnt(void);
        extern void gadget_arm64_vsaddlp(void), gadget_arm64_vuaddlp(void);
        extern void gadget_arm64_vsadalp(void), gadget_arm64_vuadalp(void);
        extern void gadget_arm64_vsuqadd(void), gadget_arm64_vusqadd(void);
        extern void gadget_arm64_vcls(void), gadget_arm64_vclz(void);
        extern void gadget_arm64_vsqabs(void), gadget_arm64_vsqneg(void);
        extern void gadget_arm64_vcmgt0(void), gadget_arm64_vcmeq0(void);
        extern void gadget_arm64_vcmlt0(void), gadget_arm64_vcmge0(void);
        extern void gadget_arm64_vcmle0(void);
        extern void gadget_arm64_vabs(void), gadget_arm64_vneg(void);
        extern void gadget_arm64_vnot(void), gadget_arm64_vrbit(void);
        extern void gadget_arm64_vxtn(void), gadget_arm64_vsqxtn(void);
        extern void gadget_arm64_vuqxtn(void), gadget_arm64_vsqxtun(void);
        extern void gadget_arm64_vshll(void);
        extern void gadget_arm64_vfcvtn(void), gadget_arm64_vfcvtl(void);
        extern void gadget_arm64_vfcvtxn(void);
        extern void gadget_arm64_vfcvtn_h(void), gadget_arm64_vfcvtl_h(void);
        extern void gadget_arm64_vfrintn(void), gadget_arm64_vfrintm(void);
        extern void gadget_arm64_vfrintp(void), gadget_arm64_vfrintz(void);
        extern void gadget_arm64_vfrinta(void), gadget_arm64_vfrintx(void);
        extern void gadget_arm64_vfrinti(void);
        extern void gadget_arm64_vfcvtns(void), gadget_arm64_vfcvtnu(void);
        extern void gadget_arm64_vfcvtms(void), gadget_arm64_vfcvtmu(void);
        extern void gadget_arm64_vfcvtas(void), gadget_arm64_vfcvtau(void);
        extern void gadget_arm64_vfcvtps(void), gadget_arm64_vfcvtpu(void);
        extern void gadget_arm64_vfcvtzs(void), gadget_arm64_vfcvtzu(void);
        extern void gadget_arm64_vscvtf(void), gadget_arm64_vucvtf(void);
        extern void gadget_arm64_vfcmgt0(void), gadget_arm64_vfcmeq0(void);
        extern void gadget_arm64_vfcmlt0(void), gadget_arm64_vfcmge0(void);
        extern void gadget_arm64_vfcmle0(void);
        extern void gadget_arm64_vfabs(void), gadget_arm64_vfneg(void);
        extern void gadget_arm64_vfsqrt(void);
        extern void gadget_arm64_vfrecpe(void), gadget_arm64_vfrsqrte(void);
        extern void gadget_arm64_vurecpe(void), gadget_arm64_vursqrte(void);
        unsigned q = (insn >> 30) & 1;
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned opcode = (insn >> 12) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        unsigned sz = size & 1;
        void *gadget = NULL;
        // Integer rows: validity mirrors the vector three-same classes.
        enum { V_D, V_NOD, V_HB, V_B, V_FP, V_FPN } valid = V_D;
        switch ((u << 5) | opcode) {
        case 0x00: gadget = gadget_arm64_vrev64; valid = V_NOD; break;
        case 0x20: gadget = gadget_arm64_vrev32; valid = V_HB; break;
        case 0x01: gadget = gadget_arm64_vrev16; valid = V_B; break;
        case 0x02: gadget = gadget_arm64_vsaddlp; valid = V_NOD; break;
        case 0x22: gadget = gadget_arm64_vuaddlp; valid = V_NOD; break;
        case 0x03: gadget = gadget_arm64_vsuqadd; break;
        case 0x23: gadget = gadget_arm64_vusqadd; break;
        case 0x04: gadget = gadget_arm64_vcls; valid = V_NOD; break;
        case 0x24: gadget = gadget_arm64_vclz; valid = V_NOD; break;
        case 0x05: gadget = gadget_arm64_vcnt; valid = V_B; break;
        case 0x25:
            // NOT (size 0) / RBIT (size 1) share U=1 opcode 0x05.
            if (size == 0) gadget = gadget_arm64_vnot;
            else if (size == 1) gadget = gadget_arm64_vrbit;
            else return gen_arm64_undefined(state);
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) q << 18));
            return 1;
        case 0x06: gadget = gadget_arm64_vsadalp; valid = V_NOD; break;
        case 0x26: gadget = gadget_arm64_vuadalp; valid = V_NOD; break;
        case 0x07: gadget = gadget_arm64_vsqabs; break;
        case 0x27: gadget = gadget_arm64_vsqneg; break;
        case 0x08: gadget = gadget_arm64_vcmgt0; break;
        case 0x28: gadget = gadget_arm64_vcmge0; break;
        case 0x09: gadget = gadget_arm64_vcmeq0; break;
        case 0x29: gadget = gadget_arm64_vcmle0; break;
        case 0x0a: gadget = gadget_arm64_vcmlt0; break;
        case 0x0b: gadget = gadget_arm64_vabs; break;
        case 0x2b: gadget = gadget_arm64_vneg; break;
        case 0x12: gadget = gadget_arm64_vxtn; valid = V_NOD; break;
        case 0x32: gadget = gadget_arm64_vsqxtun; valid = V_NOD; break;
        case 0x33: gadget = gadget_arm64_vshll; valid = V_NOD; break;
        case 0x14: gadget = gadget_arm64_vsqxtn; valid = V_NOD; break;
        case 0x34: gadget = gadget_arm64_vuqxtn; valid = V_NOD; break;
        // FP rows, size<1>=0 group
        case 0x16: gadget = gadget_arm64_vfcvtn; valid = V_FPN; break;
        case 0x36: gadget = gadget_arm64_vfcvtxn; valid = V_FPN; break;
        case 0x17: gadget = gadget_arm64_vfcvtl; valid = V_FPN; break;
        case 0x18:
            gadget = size & 2 ? gadget_arm64_vfrintp : gadget_arm64_vfrintn;
            valid = V_FP; break;
        case 0x38:
            if (!(size & 2)) { gadget = gadget_arm64_vfrinta; valid = V_FP; }
            break;
        case 0x19:
            gadget = size & 2 ? gadget_arm64_vfrintz : gadget_arm64_vfrintm;
            valid = V_FP; break;
        case 0x39:
            gadget = size & 2 ? gadget_arm64_vfrinti : gadget_arm64_vfrintx;
            valid = V_FP; break;
        case 0x1a:
            gadget = size & 2 ? gadget_arm64_vfcvtps : gadget_arm64_vfcvtns;
            valid = V_FP; break;
        case 0x3a:
            gadget = size & 2 ? gadget_arm64_vfcvtpu : gadget_arm64_vfcvtnu;
            valid = V_FP; break;
        case 0x1b:
            gadget = size & 2 ? gadget_arm64_vfcvtzs : gadget_arm64_vfcvtms;
            valid = V_FP; break;
        case 0x3b:
            gadget = size & 2 ? gadget_arm64_vfcvtzu : gadget_arm64_vfcvtmu;
            valid = V_FP; break;
        case 0x1c:
            gadget = size & 2 ? gadget_arm64_vurecpe : gadget_arm64_vfcvtas;
            valid = size & 2 ? V_FPN : V_FP;
            if ((size & 2) && sz) return gen_arm64_undefined(state);
            if (size & 2) { // URECPE: .2s/.4s only, q in the usual slot
                gen(state, (unsigned long) gadget);
                gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) q << 18));
                return 1;
            }
            break;
        case 0x3c:
            gadget = size & 2 ? gadget_arm64_vursqrte : gadget_arm64_vfcvtau;
            if ((size & 2) && sz) return gen_arm64_undefined(state);
            if (size & 2) {
                gen(state, (unsigned long) gadget);
                gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) q << 18));
                return 1;
            }
            valid = V_FP; break;
        case 0x1d:
            gadget = size & 2 ? gadget_arm64_vfrecpe : gadget_arm64_vscvtf;
            valid = V_FP; break;
        case 0x3d:
            gadget = size & 2 ? gadget_arm64_vfrsqrte : gadget_arm64_vucvtf;
            valid = V_FP; break;
        // FP rows, size<1>=1 group (compare with zero, abs/neg/sqrt)
        case 0x0c:
            if (size & 2) { gadget = gadget_arm64_vfcmgt0; valid = V_FP; }
            break;
        case 0x2c:
            if (size & 2) { gadget = gadget_arm64_vfcmge0; valid = V_FP; }
            break;
        case 0x0d:
            if (size & 2) { gadget = gadget_arm64_vfcmeq0; valid = V_FP; }
            break;
        case 0x2d:
            if (size & 2) { gadget = gadget_arm64_vfcmle0; valid = V_FP; }
            break;
        case 0x0e:
            if (size & 2) { gadget = gadget_arm64_vfcmlt0; valid = V_FP; }
            break;
        case 0x0f:
            if (size & 2) { gadget = gadget_arm64_vfabs; valid = V_FP; }
            break;
        case 0x2f:
            if (size & 2) { gadget = gadget_arm64_vfneg; valid = V_FP; }
            break;
        case 0x3f:
            if (size & 2) { gadget = gadget_arm64_vfsqrt; valid = V_FP; }
            break;
        }
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        switch (valid) {
        case V_D:   if (size == 3 && q == 0) return gen_arm64_undefined(state); break;
        case V_NOD: if (size == 3) return gen_arm64_undefined(state); break;
        case V_HB:  if (size >= 2) return gen_arm64_undefined(state); break;
        case V_B:   if (size != 0) return gen_arm64_undefined(state); break;
        case V_FP:  if (sz && !q) return gen_arm64_undefined(state); break;
        case V_FPN: // FCVTN/FCVTL/FCVTXN
            // sz=0 is single <-> half for FCVTN and FCVTL (base ARMv8; see
            // simd_misc.S vfcvtn_h), and reserved for FCVTXN and the two
            // estimates that share this row.
            if (!sz) {
                if (gadget == gadget_arm64_vfcvtn)
                    gadget = gadget_arm64_vfcvtn_h;
                else if (gadget == gadget_arm64_vfcvtl)
                    gadget = gadget_arm64_vfcvtl_h;
                else
                    return gen_arm64_undefined(state);
            }
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) q << 18));
            return 1;
        }
        bool is_fp = valid == V_FP;
        // By arrangement (simd_spec3.S "vs2", the vspec pass): on an A10X the
        // generic form cost ~2.6 ns (UCVTF, XTN) against 1.2 for a vspec op.
        if (gen_arm64_vs2(state, gadget, (is_fp ? sz : size) * 2 + q, rd, rn))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) |
                   ((uint64_t) (is_fp ? sz : size) << 16) | ((uint64_t) q << 18));
        return 1;
    }

    // AdvSIMD across-lanes reductions: ADDV, S/UADDLV, S/UMAXV, S/UMINV,
    // FMAXV/FMINV/FMAXNMV/FMINNMV. Ported from OpenMinis' four branches;
    // the reserved .2s arrangement (size=2, Q=0) is rejected here where
    // they emulate it via a pairwise op.
    if ((insn & 0x9f3e0c00) == 0x0e300800) {
        extern void gadget_arm64_vaddv(void);
        extern void gadget_arm64_vsaddlv(void), gadget_arm64_vuaddlv(void);
        extern void gadget_arm64_vsmaxv(void), gadget_arm64_vsminv(void);
        extern void gadget_arm64_vumaxv(void), gadget_arm64_vuminv(void);
        extern void gadget_arm64_vfmaxv(void), gadget_arm64_vfminv(void);
        extern void gadget_arm64_vfmaxnmv(void), gadget_arm64_vfminnmv(void);
        unsigned q = (insn >> 30) & 1;
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned opcode = (insn >> 12) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        void *gadget = NULL;
        switch ((u << 5) | opcode) {
        case 0x03: gadget = gadget_arm64_vsaddlv; break;
        case 0x23: gadget = gadget_arm64_vuaddlv; break;
        case 0x0a: gadget = gadget_arm64_vsmaxv; break;
        case 0x2a: gadget = gadget_arm64_vumaxv; break;
        case 0x1a: gadget = gadget_arm64_vsminv; break;
        case 0x3a: gadget = gadget_arm64_vuminv; break;
        case 0x1b: gadget = gadget_arm64_vaddv; break;
        // FP reductions: U=1, only the .4s arrangement exists.
        case 0x2c:
            gadget = size & 2 ? gadget_arm64_vfminnmv : gadget_arm64_vfmaxnmv;
            break;
        case 0x2f:
            gadget = size & 2 ? gadget_arm64_vfminv : gadget_arm64_vfmaxv;
            break;
        }
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        if (opcode == 0x0c || opcode == 0x0f) {
            if ((size & 1) || !q) // .4s only
                return gen_arm64_undefined(state);
            extern void gadget_arm64_vspec_fmaxv_4s(void), gadget_arm64_vspec_fminv_4s(void);
            extern void gadget_arm64_vspec_fmaxnmv_4s(void), gadget_arm64_vspec_fminnmv_4s(void);
            void (*spec)(void) = opcode == 0x0c
                ? (size & 2 ? gadget_arm64_vspec_fminnmv_4s : gadget_arm64_vspec_fmaxnmv_4s)
                : (size & 2 ? gadget_arm64_vspec_fminv_4s : gadget_arm64_vspec_fmaxv_4s);
            if (gen_arm64_vspec(state, spec, arm64_v_off(rd, 0), arm64_v_off(rn, 0)))
                return 1;
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8));
            return 1;
        }
        // Integer: size 3 reserved everywhere; size 2 requires Q=1 (.4s).
        if (size == 3 || (size == 2 && q == 0))
            return gen_arm64_undefined(state);
        {
            // simd_spec.S tables, indexed size*2+Q.
            extern void *const arm64_vspec_addv_table[6], *const arm64_vspec_saddlv_table[6];
            extern void *const arm64_vspec_uaddlv_table[6], *const arm64_vspec_smaxv_table[6];
            extern void *const arm64_vspec_sminv_table[6], *const arm64_vspec_umaxv_table[6];
            extern void *const arm64_vspec_uminv_table[6];
            void *const *t = NULL;
            switch ((u << 5) | opcode) {
            case 0x03: t = arm64_vspec_saddlv_table; break;
            case 0x23: t = arm64_vspec_uaddlv_table; break;
            case 0x0a: t = arm64_vspec_smaxv_table; break;
            case 0x2a: t = arm64_vspec_umaxv_table; break;
            case 0x1a: t = arm64_vspec_sminv_table; break;
            case 0x3a: t = arm64_vspec_uminv_table; break;
            case 0x1b: t = arm64_vspec_addv_table; break;
            }
            if (t != NULL && gen_arm64_vspec(state, (void (*)(void)) t[size * 2 + q],
                    arm64_v_off(rd, 0), arm64_v_off(rn, 0)))
                return 1;
        }
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) size << 16) |
                   ((uint64_t) q << 18));
        return 1;
    }

    // AdvSIMD permute: UZP1/UZP2, TRN1/TRN2, ZIP1/ZIP2 (OpenMinis'
    // op2 table, mask 0xbf208c00).
    if ((insn & 0xbf208c00) == 0x0e000800) {
        extern void gadget_arm64_vuzp1(void), gadget_arm64_vuzp2(void);
        extern void gadget_arm64_vtrn1(void), gadget_arm64_vtrn2(void);
        extern void gadget_arm64_vzip1(void), gadget_arm64_vzip2(void);
        unsigned q = (insn >> 30) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned op2 = (insn >> 12) & 7;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        void *gadget = NULL;
        switch (op2) {
        case 1: gadget = gadget_arm64_vuzp1; break;
        case 5: gadget = gadget_arm64_vuzp2; break;
        case 2: gadget = gadget_arm64_vtrn1; break;
        case 6: gadget = gadget_arm64_vtrn2; break;
        case 3: gadget = gadget_arm64_vzip1; break;
        case 7: gadget = gadget_arm64_vzip2; break;
        }
        if (gadget == NULL || (size == 3 && q == 0))
            return gen_arm64_undefined(state);
        // Specialised by arrangement (simd_spec3.S, "vspec"): on an A10X the
        // generic permute gadget cost ~2.9 ns against 1.3 for a vspec op.
        if (gen_arm64_vs3(state, gadget, size * 2 + q, rd, rn, rm))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                   ((uint64_t) size << 24) | ((uint64_t) q << 26));
        return 1;
    }

    // AdvSIMD scalar two-register misc (the cc1 startup blockers FRECPE
    // and CMGE-zero live here). OpenMinis covers only fragments of this
    // family in scattered branches; full table.
    if ((insn & 0xdf3e0c00) == 0x5e200800) {
        extern void gadget_arm64_ssuqadd(void), gadget_arm64_susqadd(void);
        extern void gadget_arm64_ssqabs(void), gadget_arm64_ssqneg(void);
        extern void gadget_arm64_scmgt0(void), gadget_arm64_scmeq0(void);
        extern void gadget_arm64_scmlt0(void), gadget_arm64_scmge0(void);
        extern void gadget_arm64_scmle0(void);
        extern void gadget_arm64_sabs_d(void), gadget_arm64_sneg_d(void);
        extern void gadget_arm64_ssqxtn(void), gadget_arm64_suqxtn(void);
        extern void gadget_arm64_ssqxtun(void), gadget_arm64_sfcvtxn(void);
        extern void gadget_arm64_sfcvtns(void), gadget_arm64_sfcvtnu(void);
        extern void gadget_arm64_sfcvtms(void), gadget_arm64_sfcvtmu(void);
        extern void gadget_arm64_sfcvtas(void), gadget_arm64_sfcvtau(void);
        extern void gadget_arm64_sfcvtps(void), gadget_arm64_sfcvtpu(void);
        extern void gadget_arm64_sfcvtzs(void), gadget_arm64_sfcvtzu(void);
        extern void gadget_arm64_sscvtf(void), gadget_arm64_sucvtf(void);
        extern void gadget_arm64_sfcmgt0(void), gadget_arm64_sfcmeq0(void);
        extern void gadget_arm64_sfcmlt0(void), gadget_arm64_sfcmge0(void);
        extern void gadget_arm64_sfcmle0(void);
        extern void gadget_arm64_sfrecpe(void), gadget_arm64_sfrsqrte(void);
        extern void gadget_arm64_sfrecpx(void);
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned opcode = (insn >> 12) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        unsigned sz = size & 1;
        void *gadget = NULL;
        enum { S_ANY, S_D, S_NARROW, S_FP } valid = S_ANY;
        switch ((u << 5) | opcode) {
        case 0x03: gadget = gadget_arm64_ssuqadd; break;
        case 0x23: gadget = gadget_arm64_susqadd; break;
        case 0x07: gadget = gadget_arm64_ssqabs; break;
        case 0x27: gadget = gadget_arm64_ssqneg; break;
        case 0x08: gadget = gadget_arm64_scmgt0; valid = S_D; break;
        case 0x28: gadget = gadget_arm64_scmge0; valid = S_D; break;
        case 0x09: gadget = gadget_arm64_scmeq0; valid = S_D; break;
        case 0x29: gadget = gadget_arm64_scmle0; valid = S_D; break;
        case 0x0a: gadget = gadget_arm64_scmlt0; valid = S_D; break;
        case 0x0b: gadget = gadget_arm64_sabs_d; valid = S_D; break;
        case 0x2b: gadget = gadget_arm64_sneg_d; valid = S_D; break;
        case 0x14: gadget = gadget_arm64_ssqxtn; valid = S_NARROW; break;
        case 0x34: gadget = gadget_arm64_suqxtn; valid = S_NARROW; break;
        case 0x32: gadget = gadget_arm64_ssqxtun; valid = S_NARROW; break;
        case 0x36: // FCVTXN scalar: sz must be 1 (D -> S)
            if (!sz) return gen_arm64_undefined(state);
            gen(state, (unsigned long) gadget_arm64_sfcvtxn);
            gen(state, rd | ((uint64_t) rn << 8));
            return 1;
        case 0x1a:
            gadget = size & 2 ? gadget_arm64_sfcvtps : gadget_arm64_sfcvtns;
            valid = S_FP; break;
        case 0x3a:
            gadget = size & 2 ? gadget_arm64_sfcvtpu : gadget_arm64_sfcvtnu;
            valid = S_FP; break;
        case 0x1b:
            gadget = size & 2 ? gadget_arm64_sfcvtzs : gadget_arm64_sfcvtms;
            valid = S_FP; break;
        case 0x3b:
            gadget = size & 2 ? gadget_arm64_sfcvtzu : gadget_arm64_sfcvtmu;
            valid = S_FP; break;
        case 0x1c:
            if (!(size & 2)) { gadget = gadget_arm64_sfcvtas; valid = S_FP; }
            break;
        case 0x3c:
            if (!(size & 2)) { gadget = gadget_arm64_sfcvtau; valid = S_FP; }
            break;
        case 0x1d:
            gadget = size & 2 ? gadget_arm64_sfrecpe : gadget_arm64_sscvtf;
            valid = S_FP; break;
        case 0x3d:
            gadget = size & 2 ? gadget_arm64_sfrsqrte : gadget_arm64_sucvtf;
            valid = S_FP; break;
        case 0x1f:
            if (size & 2) { gadget = gadget_arm64_sfrecpx; valid = S_FP; }
            break;
        case 0x0c:
            if (size & 2) { gadget = gadget_arm64_sfcmgt0; valid = S_FP; }
            break;
        case 0x2c:
            if (size & 2) { gadget = gadget_arm64_sfcmge0; valid = S_FP; }
            break;
        case 0x0d:
            if (size & 2) { gadget = gadget_arm64_sfcmeq0; valid = S_FP; }
            break;
        case 0x2d:
            if (size & 2) { gadget = gadget_arm64_sfcmle0; valid = S_FP; }
            break;
        case 0x0e:
            if (size & 2) { gadget = gadget_arm64_sfcmlt0; valid = S_FP; }
            break;
        }
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        switch (valid) {
        case S_D:      if (size != 3) return gen_arm64_undefined(state); break;
        case S_NARROW: if (size == 3) return gen_arm64_undefined(state); break;
        default: break;
        }
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) |
                   ((uint64_t) (valid == S_FP ? sz : size) << 16));
        return 1;
    }

    // AdvSIMD scalar pairwise: ADDP (integer, D), FADDP/FMAXP/FMINP/
    // FMAXNMP/FMINNMP (scalar from a two-lane vector).
    if ((insn & 0xdf3e0c00) == 0x5e300800) {
        extern void gadget_arm64_saddp_d(void);
        extern void gadget_arm64_sfaddp(void), gadget_arm64_sfmaxp(void);
        extern void gadget_arm64_sfminp(void), gadget_arm64_sfmaxnmp(void);
        extern void gadget_arm64_sfminnmp(void);
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned opcode = (insn >> 12) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        unsigned sz = size & 1;
        void *gadget = NULL;
        if (!u) {
            if (opcode == 0x1b && size == 3)
                gadget = gadget_arm64_saddp_d;
            if (gadget == NULL)
                return gen_arm64_undefined(state);
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8));
            return 1;
        }
        switch (opcode) {
        case 0x0c:
            gadget = size & 2 ? gadget_arm64_sfminnmp : gadget_arm64_sfmaxnmp;
            break;
        case 0x0d:
            if (!(size & 2)) gadget = gadget_arm64_sfaddp;
            break;
        case 0x0f:
            gadget = size & 2 ? gadget_arm64_sfminp : gadget_arm64_sfmaxp;
            break;
        }
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) sz << 16));
        return 1;
    }
    return ARM64_NOT_MINE;
}

// gen_step_arm64's arms for the crypto extension, and AdvSIMD modified
// immediate.
static int gen_arm64_crypto(struct gen_state *state, uint32_t insn) {
    // AArch64 crypto extension: AES, SHA1, SHA256, SHA512, SHA3
    // (ported from OpenMinis' crypto decode branches). SM3/SM4/SVE stay
    // unimplemented (no host coverage on Apple silicon).
    if ((insn & 0xff3f0c00) == 0x4e280800) { // AES
        extern void gadget_arm64_aese(void), gadget_arm64_aesd(void);
        extern void gadget_arm64_aesmc(void), gadget_arm64_aesimc(void);
        unsigned opcode = (insn >> 12) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
        void *gadget = opcode == 4 ? (void *) gadget_arm64_aese
                     : opcode == 5 ? (void *) gadget_arm64_aesd
                     : opcode == 6 ? (void *) gadget_arm64_aesmc
                     : opcode == 7 ? (void *) gadget_arm64_aesimc : NULL;
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8));
        return 1;
    }
    if ((insn & 0xffffcc00) == 0x5e280800) { // SHA1H / SHA1SU1 / SHA256SU0
        extern void gadget_arm64_sha1h(void), gadget_arm64_sha1su1(void);
        extern void gadget_arm64_sha256su0(void);
        unsigned opcode = (insn >> 12) & 3;
        unsigned rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
        void *gadget = opcode == 0 ? (void *) gadget_arm64_sha1h
                     : opcode == 1 ? (void *) gadget_arm64_sha1su1
                     : opcode == 2 ? (void *) gadget_arm64_sha256su0 : NULL;
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8));
        return 1;
    }
    if ((insn & 0xffe04c00) == 0x5e000000 ||   // SHA1 three-reg (bit14=0)
            (insn & 0xffe04c00) == 0x5e004000) { // SHA256 three-reg (bit14=1)
        extern void gadget_arm64_sha1c(void), gadget_arm64_sha1p(void);
        extern void gadget_arm64_sha1m(void), gadget_arm64_sha1su0(void);
        extern void gadget_arm64_sha256h(void), gadget_arm64_sha256h2(void);
        extern void gadget_arm64_sha256su1(void);
        unsigned sha256 = (insn >> 14) & 1;
        unsigned opcode = (insn >> 12) & 3;
        unsigned rm = (insn >> 16) & 0x1f, rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
        void *gadget;
        if (!sha256)
            gadget = opcode == 0 ? (void *) gadget_arm64_sha1c
                   : opcode == 1 ? (void *) gadget_arm64_sha1p
                   : opcode == 2 ? (void *) gadget_arm64_sha1m
                   : (void *) gadget_arm64_sha1su0;
        else {
            gadget = opcode == 0 ? (void *) gadget_arm64_sha256h
                   : opcode == 1 ? (void *) gadget_arm64_sha256h2
                   : opcode == 2 ? (void *) gadget_arm64_sha256su1 : NULL;
            if (gadget == NULL)
                return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
        return 1;
    }
    if ((insn & 0xfffffc00) == 0xcec08000) { // SHA512SU0 (two-reg)
        extern void gadget_arm64_sha512su0(void), gadget_arm64_sha512_soft(void);
        unsigned rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
        if (!arm64_host_has_sha512) { // pre-A13 host: scalar-op gadget
            gen(state, (unsigned long) gadget_arm64_sha512_soft);
            gen(state, rd | ((uint64_t) rn << 8) | (3ULL << 24)); // op 3 = SU0
            return 1;
        }
        gen(state, (unsigned long) gadget_arm64_sha512su0);
        gen(state, rd | ((uint64_t) rn << 8));
        return 1;
    }
    if ((insn & 0xffe0fc00) == 0xce608000 ||   // SHA512H
            (insn & 0xffe0fc00) == 0xce608400 || // SHA512H2
            (insn & 0xffe0fc00) == 0xce608800) { // SHA512SU1
        extern void gadget_arm64_sha512h(void), gadget_arm64_sha512h2(void);
        extern void gadget_arm64_sha512su1(void), gadget_arm64_sha512_soft(void);
        unsigned sel = (insn >> 10) & 3;
        unsigned rm = (insn >> 16) & 0x1f, rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
        if (!arm64_host_has_sha512) { // pre-A13 host: scalar-op gadget
            gen(state, (unsigned long) gadget_arm64_sha512_soft);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16)
                | ((uint64_t) sel << 24)); // op: 0=H 1=H2 2=SU1
            return 1;
        }
        void *gadget = sel == 0 ? (void *) gadget_arm64_sha512h
                     : sel == 1 ? (void *) gadget_arm64_sha512h2
                     : (void *) gadget_arm64_sha512su1;
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
        return 1;
    }
    if ((insn & 0xffe08c00) == 0xce608c00) { // RAX1 (three-reg, SHA3)
        extern void gadget_arm64_rax1(void);
        unsigned rm = (insn >> 16) & 0x1f, rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
        gen(state, (unsigned long) gadget_arm64_rax1);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
        return 1;
    }
    if ((insn & 0xffe08000) == 0xce000000 ||   // EOR3 (four-reg, SHA3)
            (insn & 0xffe08000) == 0xce200000) { // BCAX
        extern void gadget_arm64_eor3(void), gadget_arm64_bcax(void);
        unsigned rm = (insn >> 16) & 0x1f, ra = (insn >> 10) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
        void *gadget = (insn & 0x00200000) ? (void *) gadget_arm64_bcax
                                           : (void *) gadget_arm64_eor3;
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                   ((uint64_t) ra << 24));
        return 1;
    }
    if ((insn & 0xffe00000) == 0xce800000) { // XAR (SHA3, imm6 rotate)
        extern void gadget_arm64_xar(void);
        unsigned imm6 = (insn >> 10) & 0x3f;
        unsigned rm = (insn >> 16) & 0x1f, rn = (insn >> 5) & 0x1f, rd = insn & 0x1f;
        gen(state, (unsigned long) gadget_arm64_xar);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
        gen(state, (uint64_t) -(int64_t) imm6);         // right shift
        gen(state, (uint64_t) ((64 - imm6) & 63));      // complementary left
        return 1;
    }

    // AdvSIMD modified immediate: MOVI/MVNI/FMOV-imm — compiler struct
    // zeroing is `movi v0.2d, #0; stp q0, q0` everywhere — plus the
    // ORR/BIC register-modifying cmode variants (op picks ORR vs BIC;
    // cargo's core-arch code hit `orr v0.2s, #0x10, lsl #16`), lowered
    // to an RMW gadget with the same expanded-constant scheme.
    if ((insn & 0x9ff80c00) == 0x0f000400) {
        extern void gadget_arm64_vconst(void);
        unsigned q = (insn >> 30) & 1;
        unsigned op = (insn >> 29) & 1;
        unsigned cmode = (insn >> 12) & 0xf;
        uint64_t imm8 = (((insn >> 16) & 0x7) << 5) | ((insn >> 5) & 0x1f);
        unsigned rd = insn & 0x1f;
        uint64_t imm64;
        bool is_orr_bic = (cmode & 1) && cmode < 12;
        if (!gen_arm64_expand_imm(is_orr_bic ? 0 : op, cmode, imm8, &imm64)
                || (op == 1 && cmode == 15 && !q) /* FMOV .2d needs Q */) {
            return gen_arm64_undefined(state);
        }
        if (is_orr_bic) {
            // ORR (op=0) / BIC (op=1) fold the expanded pattern into the
            // live Vd value; the third stream word is the high-half keep
            // mask (the 64-bit form's write architecturally zeroes it).
            extern void gadget_arm64_vorr_imm(void), gadget_arm64_vbic_imm(void);
            extern void gadget_arm64_vspec_orr_imm(void), gadget_arm64_vspec_bic_imm(void);
            if (arm64_fuse_pass_enabled(JIT_FUSE_A64_VSPEC)) {
                gen(state, (unsigned long) (op ? gadget_arm64_vspec_bic_imm
                                               : gadget_arm64_vspec_orr_imm));
                gen(state, arm64_v_off(rd, 0));
                gen(state, imm64);
                gen(state, q ? ~0ULL : 0);
                return 1;
            }
            gen(state, (unsigned long) (op ? gadget_arm64_vbic_imm
                                           : gadget_arm64_vorr_imm));
            gen(state, rd);
            gen(state, imm64);
            gen(state, q ? ~0ULL : 0);
            return 1;
        }
        if (op == 1 && cmode <= 13)
            imm64 = ~imm64; // MVNI
        extern void gadget_arm64_vspec_const(void);
        bool spec = arm64_fuse_pass_enabled(JIT_FUSE_A64_VSPEC);
        gen(state, (unsigned long) (spec ? gadget_arm64_vspec_const : gadget_arm64_vconst));
        gen(state, spec ? arm64_v_off(rd, 0) : rd);
        gen(state, imm64);
        gen(state, q ? imm64 : 0);
        return 1;
    }
    return ARM64_NOT_MINE;
}

// LDAR (and LDAPR, LDAPUR) and STLR (and STLUR), zero-extending: memory.S's
// offset form, whose access is the host's ldar or stlr. An LDAR must stay behind
// an earlier STLR -- a volatile store then a volatile load in Java, seq_cst in C
// -- which a barrier before plain stores and after plain loads does not do: the
// two passed each other, and a lock's wake-up could be lost
// (tests/manual/arm64/seqcst_order.c).
static void gen_arm64_ordered(struct gen_state *state, unsigned size, bool is_load,
        unsigned rt, unsigned rn, int64_t offset) {
    extern void gadget_arm64_load8_acq(void), gadget_arm64_load16_acq(void);
    extern void gadget_arm64_load32_acq(void), gadget_arm64_load64_acq(void);
    extern void gadget_arm64_store8_rel(void), gadget_arm64_store16_rel(void);
    extern void gadget_arm64_store32_rel(void), gadget_arm64_store64_rel(void);
    static void (*const t[2][4])(void) = {
        {gadget_arm64_store8_rel, gadget_arm64_store16_rel,
            gadget_arm64_store32_rel, gadget_arm64_store64_rel},
        {gadget_arm64_load8_acq, gadget_arm64_load16_acq,
            gadget_arm64_load32_acq, gadget_arm64_load64_acq}};
    gen(state, (unsigned long) t[is_load][size]);
    gen(state, is_load ? arm64_xz_dst(rt) : arm64_xz_src(rt));
    gen(state, gen_arm64_reg_slot(rn));
    gen(state, (uint64_t) offset);
    gen(state, state->arm64_orig_ip); // fault-restart address
}

// gen_step_arm64's arms for atomics, compare-and-swap, exclusives, acquire and
// release.
static int gen_arm64_atomics(struct gen_state *state, uint32_t insn) {
    // LSE atomic memory operations: LDADD/LDCLR/LDEOR/LDSET/LDSMAX/
    // LDSMIN/LDUMAX/LDUMIN (opc 0-7) and SWP (opc 8). A/R
    // acquire/release bits accepted and ignored (single-stepped-CPU
    // model). Ported from OpenMinis' 0x38200000 branch; unlike theirs
    // (multi-gadget with separate barriers) this is one C-helper gadget.
    // The ...AL/...L "st" store-only aliases share this encoding with
    // Rt==31 (result discarded) and decode identically. LDAPR lives in
    // this encoding space too; see the o3 arm below.
    if ((insn & 0x3f200c00) == 0x38200000) {
        extern void gadget_arm64_lse_rmw(void);
        unsigned size = (insn >> 30) & 3;
        unsigned rs = (insn >> 16) & 0x1f;
        unsigned opc = (insn >> 12) & 7;
        unsigned ar = (insn >> 22) & 3; // bit23=A, bit22=R (ignored by the RMW forms)
        unsigned o3 = (insn >> 15) & 1; // 0 = LD<op>/ST<op>, 1 = SWP when opc=0
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        // SWP is opc=0 with bit15(o3)=1; the eight LD<op> forms have o3=0.
        unsigned op;
        if (o3) {
            // LDAPRB/LDAPRH/LDAPR (FEAT_LRCPC, Armv8.3): o3=1, opc=100,
            // A=1, R=0, Rs=11111; any other Rs or A/R here is unallocated.
            // A load-acquire that, unlike LDAR, need not stay behind an
            // earlier STLR, so LDAR covers it. Compilers emit it for acquire loads whenever the target
            // has RCpc, without asking AT_HWCAP: the arm64 Antigravity CLI
            // (agy) carries 32 and died of SIGILL at the first one, during
            // startup. AT_HWCAP's LRCPC says it is here; LDAPUR/STLUR
            // (FEAT_LRCPC2, the arm after this one) make the ID register's
            // LRCPC field 2.
            if (opc == 4 && ar == 2 && rs == 31) {
                gen_arm64_ordered(state, size, true, rt, rn, 0);
                return 1;
            }
            if (opc != 0)
                return gen_arm64_undefined(state);
            op = 8; // SWP
        } else {
            op = opc;
        }
        gen(state, (unsigned long) gadget_arm64_lse_rmw);
        gen(state, rt | ((uint64_t) rn << 8) | ((uint64_t) rs << 16) |
                   ((uint64_t) size << 24) | ((uint64_t) op << 26));
        gen(state, state->arm64_orig_ip);
        return 1;
    }

    // LDAPUR/STLUR (FEAT_LRCPC2, Armv8.4): LDAPR and STLR with a signed 9-bit
    // unscaled offset and no writeback. size:011001:opc:0:imm9:00:Rn:Rt, and
    // opc reads as LDUR's does: 0 STLUR, 1 LDAPUR, 2 LDAPURS* to 64 bits,
    // 3 LDAPURS* to 32, so the plain gadget table serves; its NULLs (LDAPURSW
    // to 32, size 3 with opc 2 or 3) are the unallocated slots. GCC and LLVM
    // emit these for acquire loads and release stores at an offset once the
    // target is v8.4. LDAR's and STLR's gadgets serve; a sign-extending
    // load is a plain one with a barrier after, which is all LDAPUR promises.
    if ((insn & 0x3f200c00) == 0x19000000) {
        extern void gadget_arm64_barrier(void);
        unsigned size = (insn >> 30) & 3;
        unsigned opc = (insn >> 22) & 3;
        int64_t imm9 = arm64_sign_extend((insn >> 12) & 0x1ff, 9);
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        void *gadget = gen_arm64_ldst_single_gadget(size, opc);
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        if (opc < 2) {
            gen_arm64_ordered(state, size, opc == 1, rt, rn, imm9);
            return 1;
        }
        gen(state, (unsigned long) gadget);
        gen(state, rt | ((uint64_t) rn << 8) | (0ULL << 16)); // mode 0: offset, no writeback
        gen(state, (uint64_t) imm9);
        gen(state, state->arm64_orig_ip); // fault-restart address
        gen(state, (unsigned long) gadget_arm64_barrier);
        return 1;
    }

    // CAS (LSE compare-and-swap, single register) — field layout matches
    // arm64_execute()'s, INCLUDING the ordering constraint documented
    // there: this check must come before the broader exclusive-family
    // check below, whose mask also matches CAS encodings. The mask pins
    // bit23=1 (size:001000:1:L:1:Rs:o0:11111:Rn:Rt): bit23=0 in this
    // slot is CASP (compare-and-swap PAIR), handled separately below —
    // an earlier mask that left bit23 free silently compiled CASP down
    // to the byte/halfword single-register CAS gadgets, corrupting guest
    // memory. A/R (acquire/release) bits accepted and ignored, same as
    // the interpreter. Params: [rt | rn<<8 | rs<<16].
    if ((insn & 0x3fa00c00) == 0x08a00c00) {
        extern void gadget_arm64_cas8(void), gadget_arm64_cas16(void);
        extern void gadget_arm64_cas32(void), gadget_arm64_cas64(void);
        unsigned size = (insn >> 30) & 0x3;
        unsigned rs = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        static void *const cas_gadgets[4] = {
            (void *) gadget_arm64_cas8, (void *) gadget_arm64_cas16,
            (void *) gadget_arm64_cas32, (void *) gadget_arm64_cas64,
        };
        gen(state, (unsigned long) cas_gadgets[size]);
        gen(state, rt | ((uint64_t) rn << 8) | ((uint64_t) rs << 16));
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // CASP/CASPA/CASPL/CASPAL (LSE compare-and-swap pair):
    // 0:sz:001000:0:L:1:Rs:o0:11111:Rn:Rt. bit30 (sz) selects a pair of
    // 32-bit or 64-bit registers; bit23=0 distinguishes it from the
    // single-register CAS above; bit31=0 distinguishes it from LDXP/STXP
    // (handled in the exclusive family below). Like CAS,
    // this must precede the exclusive-family check, whose 0x3f000000 mask
    // also matches CASP encodings. L (acquire, bit22) and o0 (release,
    // bit15) are accepted and ignored, same as the CAS path. Rs and Rt
    // must be even and Rt2 must be 11111, else UNDEFINED (ARM ARM).
    // The guest advertises HWCAP_ATOMICS (kernel/exec.c), so gcc/LLVM
    // outline-atomics emit CASP for 16-byte atomics — real software hits
    // this. Params: [rt | rn<<8 | rs<<16]; Rs+1/Rt+1 are the pair highs.
    if ((insn & 0xbfa00000) == 0x08200000) {
        extern void gadget_arm64_casp32(void), gadget_arm64_casp64(void);
        unsigned sz64 = (insn >> 30) & 1;
        unsigned rs = (insn >> 16) & 0x1f;
        unsigned rt2 = (insn >> 10) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        if (rt2 != 0x1f || (rs & 1) || (rt & 1)) {
            return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) (sz64 ? gadget_arm64_casp64
                                         : gadget_arm64_casp32));
        gen(state, rt | ((uint64_t) rn << 8) | ((uint64_t) rs << 16));
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // Load/store exclusive + load-acquire/store-release family. Decode
    // mirrors arm64_execute()'s field layout (size:001000:o2:L:o1:Rs:o0:
    // Rt2:Rn:Rt), with one widening: o2=1,o1=0 (non-exclusive LDAR/STLR/
    // LDLAR/STLLR) lowers to the plain single-register load/store gadgets
    // (mode 0, offset 0) — their exact semantics minus the unmodeled
    // barrier — where the interpreter still rejects them. o0 (LDAXR/
    // STLXR's acquire/release bit) is accepted and ignored for the
    // exclusive forms, same as the interpreter. Pair exclusives (o1=1,
    // now necessarily LDXP/STXP — CASP encodings, which this mask also
    // matches, are consumed by the dedicated check above) lower to the
    // ldxp/stxp gadgets.
    if ((insn & 0x3f000000) == 0x08000000) {
        extern void gadget_arm64_ldxr8(void), gadget_arm64_ldxr16(void);
        extern void gadget_arm64_ldxr32(void), gadget_arm64_ldxr64(void);
        extern void gadget_arm64_stxr8(void), gadget_arm64_stxr16(void);
        extern void gadget_arm64_stxr32(void), gadget_arm64_stxr64(void);
        unsigned size = (insn >> 30) & 0x3;
        unsigned o2 = (insn >> 23) & 1;
        unsigned L = (insn >> 22) & 1;
        unsigned o1 = (insn >> 21) & 1;
        unsigned rs = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        if (o1 != 0) {
            // LDXP/STXP/LDAXP/STLXP (load/store exclusive PAIR):
            // 1:sz:001000:0:L:1:Rs:o0:Rt2:Rn:Rt. bit31 must be 1 — the
            // bit31=0 half of this slot is CASP, consumed by the check
            // above — and o2 must be 0 (o2=1,o1=1 is the CAS space; any
            // encoding there that escaped the dedicated CAS check is
            // genuinely undefined). bit30 (sz) picks a pair of 32-bit or
            // 64-bit registers. o0 (acquire/release) is accepted and
            // ignored like everywhere else in this family. Compilers
            // only emit these when NOT emitting LSE (-mno-outline-atomics
            // on v8.0 baseline, or older toolchains): a 16-byte atomic is
            // an LDXP/STXP loop instead of CASP — real software hits
            // this. Unlike CASP there is no evenness constraint: Rt, Rt2
            // and Rs are independent registers (31 = XZR / discard).
            // LDXP params: [rt | rn<<8 | rt2<<16];
            // STXP params: [rt | rn<<8 | rs<<16 | rt2<<24].
            extern void gadget_arm64_ldxp32(void), gadget_arm64_ldxp64(void);
            extern void gadget_arm64_stxp32(void), gadget_arm64_stxp64(void);
            unsigned rt2 = (insn >> 10) & 0x1f;
            if (!(insn >> 31) || o2 != 0)
                return gen_arm64_undefined(state);
            unsigned sz64 = size & 1;
            if (L) {
                gen(state, (unsigned long) (sz64 ? gadget_arm64_ldxp64
                                                 : gadget_arm64_ldxp32));
                gen(state, rt | ((uint64_t) rn << 8) | ((uint64_t) rt2 << 16));
            } else {
                gen(state, (unsigned long) (sz64 ? gadget_arm64_stxp64
                                                 : gadget_arm64_stxp32));
                gen(state, rt | ((uint64_t) rn << 8) | ((uint64_t) rs << 16) |
                           ((uint64_t) rt2 << 24));
            }
            gen(state, state->arm64_orig_ip); // fault-restart address
            return 1;
        }
        if (o2 == 1) {
            // LDAR/STLR: an ordered but non-exclusive access. The order is
            // the host's own, because guest threads run on concurrent host
            // threads and V8 publishes objects cross-thread with exactly this
            // pair (release-store a pointer/flag, acquire-load it elsewhere,
            // then read the data it guards). Lowering these to plain accesses
            // let the consumer thread observe the publication before the
            // published data — Sparkplug/GC threads compiled from
            // half-published SharedFunctionInfo/BytecodeArray state,
            // which surfaced as npm/node crashing ~50% of runs with a
            // LoadIC probing a feedback slot that belongs to a different
            // IC kind (Smi(kMaxInt) deref -> SIGSEGV / V8 CHECK
            // failures).
            gen_arm64_ordered(state, size, L, rt, rn, 0);
            return 1;
        }
        static void *const ldxr_gadgets[4] = {
            (void *) gadget_arm64_ldxr8, (void *) gadget_arm64_ldxr16,
            (void *) gadget_arm64_ldxr32, (void *) gadget_arm64_ldxr64,
        };
        static void *const stxr_gadgets[4] = {
            (void *) gadget_arm64_stxr8, (void *) gadget_arm64_stxr16,
            (void *) gadget_arm64_stxr32, (void *) gadget_arm64_stxr64,
        };
        gen(state, (unsigned long) (L ? ldxr_gadgets[size] : stxr_gadgets[size]));
        gen(state, rt | ((uint64_t) rn << 8) | ((uint64_t) rs << 16));
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }
    return ARM64_NOT_MINE;
}
