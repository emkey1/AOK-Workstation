// Part of jit/gen.c, which #includes it here: gen_step_arm64's families for
// scalar floating point and the first half of AdvSIMD. Not compiled on its own:
// kept in gen.c's translation unit, which every part of the translator shares:
// gen() and the gadget macros inline into each emission.

// gen_step_arm64's arms for scalar floating point.
static int gen_arm64_fp(struct gen_state *state, uint32_t insn, bool arm64_flags_were_live) {
    // ---- Scalar floating point (jit/guest-arm64/fp.S) ---------------------
    // S and D precision only; half (type=11) is arm64_6_half.inc's. The exact FMOV
    // general<->FP matches above run first, so the FP<->integer family here
    // only sees the rounding conversions and SCVTF/UCVTF.

    // FP<->fixed-point conversions (bit21=0): SCVTF/UCVTF Fd, Rn, #fbits and
    // FCVTZS/FCVTZU Rd, Fn, #fbits (gcc emits these for integer<->scaled-
    // fixed arithmetic; tmux's server SIGILL'd on `scvtf d0, w0, #2`).
    // Lowered as the register-form conversion plus an fmul by 2^±fbits — the
    // constant is built here in the operand precision and rides the code
    // stream; see fp.S's cvtf_fix_gadget comment for the bit-exactness
    // argument. sf|0|0|11110|type|0|rmode|opcode|scale|rn|rd
    if ((insn & 0x5f200000) == 0x1e000000) {
        extern void gadget_arm64_scvtf_fix_ws(void), gadget_arm64_scvtf_fix_xs(void);
        extern void gadget_arm64_scvtf_fix_wd(void), gadget_arm64_scvtf_fix_xd(void);
        extern void gadget_arm64_ucvtf_fix_ws(void), gadget_arm64_ucvtf_fix_xs(void);
        extern void gadget_arm64_ucvtf_fix_wd(void), gadget_arm64_ucvtf_fix_xd(void);
        extern void gadget_arm64_fcvtzs_fix_sw(void), gadget_arm64_fcvtzs_fix_sx(void);
        extern void gadget_arm64_fcvtzs_fix_dw(void), gadget_arm64_fcvtzs_fix_dx(void);
        extern void gadget_arm64_fcvtzu_fix_sw(void), gadget_arm64_fcvtzu_fix_sx(void);
        extern void gadget_arm64_fcvtzu_fix_dw(void), gadget_arm64_fcvtzu_fix_dx(void);
        bool sf = (insn >> 31) & 1;
        unsigned type = (insn >> 22) & 0x3;
        unsigned rmode = (insn >> 19) & 0x3;
        unsigned opcode = (insn >> 16) & 0x7;
        unsigned fbits = 64 - ((insn >> 10) & 0x3f);
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        // op: 0=SCVTF 1=UCVTF (int->FP), 2=FCVTZS 3=FCVTZU (FP->int)
        int op = rmode == 0 && opcode == 2 ? 0
               : rmode == 0 && opcode == 3 ? 1
               : rmode == 3 && opcode == 0 ? 2
               : rmode == 3 && opcode == 1 ? 3 : -1;
        if (op < 0 || type > 1 || fbits > (sf ? 64u : 32u))
            return gen_arm64_undefined(state);
        bool is_d = type == 1;
        int exp = op <= 1 ? -(int) fbits : (int) fbits; // 2^-fbits in, 2^+fbits out
        uint64_t scale_bits = is_d ? (uint64_t) (1023 + exp) << 52
                                   : (uint64_t) (127 + exp) << 23;
        static void *const t[4][2][2] = { // [op][is_d][sf]
            {{(void *) gadget_arm64_scvtf_fix_ws, (void *) gadget_arm64_scvtf_fix_xs},
             {(void *) gadget_arm64_scvtf_fix_wd, (void *) gadget_arm64_scvtf_fix_xd}},
            {{(void *) gadget_arm64_ucvtf_fix_ws, (void *) gadget_arm64_ucvtf_fix_xs},
             {(void *) gadget_arm64_ucvtf_fix_wd, (void *) gadget_arm64_ucvtf_fix_xd}},
            {{(void *) gadget_arm64_fcvtzs_fix_sw, (void *) gadget_arm64_fcvtzs_fix_sx},
             {(void *) gadget_arm64_fcvtzs_fix_dw, (void *) gadget_arm64_fcvtzs_fix_dx}},
            {{(void *) gadget_arm64_fcvtzu_fix_sw, (void *) gadget_arm64_fcvtzu_fix_sx},
             {(void *) gadget_arm64_fcvtzu_fix_dw, (void *) gadget_arm64_fcvtzu_fix_dx}}};
        gen(state, (unsigned long) t[op][is_d][sf]);
        gen(state, rd | ((uint64_t) rn << 8));
        gen(state, scale_bits);
        return 1;
    }

    // FP<->integer conversions: sf|0|0|11110|type|1|rmode|opcode|000000|rn|rd
    if ((insn & 0x5f20fc00) == 0x1e200000) {
        extern void gadget_arm64_scvtf_ws(void), gadget_arm64_scvtf_xs(void);
        extern void gadget_arm64_scvtf_wd(void), gadget_arm64_scvtf_xd(void);
        extern void gadget_arm64_ucvtf_ws(void), gadget_arm64_ucvtf_xs(void);
        extern void gadget_arm64_ucvtf_wd(void), gadget_arm64_ucvtf_xd(void);
        extern void gadget_arm64_fcvtzs_sw(void), gadget_arm64_fcvtzs_sx(void);
        extern void gadget_arm64_fcvtzs_dw(void), gadget_arm64_fcvtzs_dx(void);
        extern void gadget_arm64_fcvtzu_sw(void), gadget_arm64_fcvtzu_sx(void);
        extern void gadget_arm64_fcvtzu_dw(void), gadget_arm64_fcvtzu_dx(void);
        extern void gadget_arm64_fcvtns_sw(void), gadget_arm64_fcvtns_sx(void);
        extern void gadget_arm64_fcvtns_dw(void), gadget_arm64_fcvtns_dx(void);
        extern void gadget_arm64_fcvtms_sw(void), gadget_arm64_fcvtms_sx(void);
        extern void gadget_arm64_fcvtms_dw(void), gadget_arm64_fcvtms_dx(void);
        extern void gadget_arm64_fcvtps_sw(void), gadget_arm64_fcvtps_sx(void);
        extern void gadget_arm64_fcvtps_dw(void), gadget_arm64_fcvtps_dx(void);
        extern void gadget_arm64_fcvtas_sw(void), gadget_arm64_fcvtas_sx(void);
        extern void gadget_arm64_fcvtas_dw(void), gadget_arm64_fcvtas_dx(void);
        extern void gadget_arm64_fcvtnu_sw(void), gadget_arm64_fcvtnu_sx(void);
        extern void gadget_arm64_fcvtnu_dw(void), gadget_arm64_fcvtnu_dx(void);
        extern void gadget_arm64_fcvtpu_sw(void), gadget_arm64_fcvtpu_sx(void);
        extern void gadget_arm64_fcvtpu_dw(void), gadget_arm64_fcvtpu_dx(void);
        extern void gadget_arm64_fcvtmu_sw(void), gadget_arm64_fcvtmu_sx(void);
        extern void gadget_arm64_fcvtmu_dw(void), gadget_arm64_fcvtmu_dx(void);
        extern void gadget_arm64_fcvtau_sw(void), gadget_arm64_fcvtau_sx(void);
        extern void gadget_arm64_fcvtau_dw(void), gadget_arm64_fcvtau_dx(void);
        bool sf = (insn >> 31) & 1;
        unsigned type = (insn >> 22) & 0x3;
        unsigned rmode = (insn >> 19) & 0x3;
        unsigned opcode = (insn >> 16) & 0x7;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        void *gadget = NULL;
        if (type <= 1) {
            bool is_d = type == 1;
            // idx: [is_d][sf] for the 4-way variants
            if (rmode == 0 && opcode == 2) { // SCVTF
                static void *const t[2][2] = {
                    {(void *) gadget_arm64_scvtf_ws, (void *) gadget_arm64_scvtf_xs},
                    {(void *) gadget_arm64_scvtf_wd, (void *) gadget_arm64_scvtf_xd}};
                gadget = t[is_d][sf];
            } else if (rmode == 0 && opcode == 3) { // UCVTF
                static void *const t[2][2] = {
                    {(void *) gadget_arm64_ucvtf_ws, (void *) gadget_arm64_ucvtf_xs},
                    {(void *) gadget_arm64_ucvtf_wd, (void *) gadget_arm64_ucvtf_xd}};
                gadget = t[is_d][sf];
            } else if (opcode == 0) { // FCVT{N,P,M,Z}S by rmode
                static void *const t[4][2][2] = {
                    {{(void *) gadget_arm64_fcvtns_sw, (void *) gadget_arm64_fcvtns_sx},
                     {(void *) gadget_arm64_fcvtns_dw, (void *) gadget_arm64_fcvtns_dx}},
                    {{(void *) gadget_arm64_fcvtps_sw, (void *) gadget_arm64_fcvtps_sx},
                     {(void *) gadget_arm64_fcvtps_dw, (void *) gadget_arm64_fcvtps_dx}},
                    {{(void *) gadget_arm64_fcvtms_sw, (void *) gadget_arm64_fcvtms_sx},
                     {(void *) gadget_arm64_fcvtms_dw, (void *) gadget_arm64_fcvtms_dx}},
                    {{(void *) gadget_arm64_fcvtzs_sw, (void *) gadget_arm64_fcvtzs_sx},
                     {(void *) gadget_arm64_fcvtzs_dw, (void *) gadget_arm64_fcvtzs_dx}}};
                gadget = t[rmode][is_d][sf];
            } else if (opcode == 1) { // FCVT{N,P,M,Z}U by rmode (rust: f64 as u64)
                static void *const t[4][2][2] = {
                    {{(void *) gadget_arm64_fcvtnu_sw, (void *) gadget_arm64_fcvtnu_sx},
                     {(void *) gadget_arm64_fcvtnu_dw, (void *) gadget_arm64_fcvtnu_dx}},
                    {{(void *) gadget_arm64_fcvtpu_sw, (void *) gadget_arm64_fcvtpu_sx},
                     {(void *) gadget_arm64_fcvtpu_dw, (void *) gadget_arm64_fcvtpu_dx}},
                    {{(void *) gadget_arm64_fcvtmu_sw, (void *) gadget_arm64_fcvtmu_sx},
                     {(void *) gadget_arm64_fcvtmu_dw, (void *) gadget_arm64_fcvtmu_dx}},
                    {{(void *) gadget_arm64_fcvtzu_sw, (void *) gadget_arm64_fcvtzu_sx},
                     {(void *) gadget_arm64_fcvtzu_dw, (void *) gadget_arm64_fcvtzu_dx}}};
                gadget = t[rmode][is_d][sf];
            } else if (rmode == 0 && opcode == 5) { // FCVTAU
                static void *const t[2][2] = {
                    {(void *) gadget_arm64_fcvtau_sw, (void *) gadget_arm64_fcvtau_sx},
                    {(void *) gadget_arm64_fcvtau_dw, (void *) gadget_arm64_fcvtau_dx}};
                gadget = t[is_d][sf];
            } else if (rmode == 0 && opcode == 4) { // FCVTAS
                static void *const t[2][2] = {
                    {(void *) gadget_arm64_fcvtas_sw, (void *) gadget_arm64_fcvtas_sx},
                    {(void *) gadget_arm64_fcvtas_dw, (void *) gadget_arm64_fcvtas_dx}};
                gadget = t[is_d][sf];
            }
        }
        if (gadget == NULL) {
            return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) gadget);
        bool from_int = opcode == 2 || opcode == 3; // SCVTF, UCVTF
        gen(state, from_int ? arm64_v_off(rd, 0) : arm64_xz_dst(rd));
        gen(state, from_int ? arm64_xz_src(rn) : arm64_v_off(rn, 0));
        return 1;
    }

    // FP data-processing (1 source): FMOV/FABS/FNEG/FSQRT, FCVT S<->D,
    // FRINT*. opcode bits20:15.
    if ((insn & 0xff207c00) == 0x1e204000) {
        extern void gadget_arm64_fmov_s(void), gadget_arm64_fmov_d(void);
        extern void gadget_arm64_fabs_s(void), gadget_arm64_fabs_d(void);
        extern void gadget_arm64_fneg_s(void), gadget_arm64_fneg_d(void);
        extern void gadget_arm64_fsqrt_s(void), gadget_arm64_fsqrt_d(void);
        extern void gadget_arm64_fcvt_sd(void), gadget_arm64_fcvt_ds(void);
        extern void gadget_arm64_fcvt_sh(void), gadget_arm64_fcvt_hs(void);
        extern void gadget_arm64_fcvt_dh(void), gadget_arm64_fcvt_hd(void);
        extern void gadget_arm64_frintn_s(void), gadget_arm64_frintn_d(void);
        extern void gadget_arm64_frintp_s(void), gadget_arm64_frintp_d(void);
        extern void gadget_arm64_frintm_s(void), gadget_arm64_frintm_d(void);
        extern void gadget_arm64_frintz_s(void), gadget_arm64_frintz_d(void);
        extern void gadget_arm64_frinta_s(void), gadget_arm64_frinta_d(void);
        extern void gadget_arm64_frintx_s(void), gadget_arm64_frintx_d(void);
        extern void gadget_arm64_frinti_s(void), gadget_arm64_frinti_d(void);
        unsigned type = (insn >> 22) & 0x3;
        unsigned opcode = (insn >> 15) & 0x3f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        void *gadget = NULL;
        if (type <= 1) {
            bool is_d = type == 1;
            switch (opcode) {
            case 0x00: gadget = is_d ? (void *) gadget_arm64_fmov_d : (void *) gadget_arm64_fmov_s; break;
            case 0x01: gadget = is_d ? (void *) gadget_arm64_fabs_d : (void *) gadget_arm64_fabs_s; break;
            case 0x02: gadget = is_d ? (void *) gadget_arm64_fneg_d : (void *) gadget_arm64_fneg_s; break;
            case 0x03: gadget = is_d ? (void *) gadget_arm64_fsqrt_d : (void *) gadget_arm64_fsqrt_s; break;
            case 0x04: gadget = is_d ? (void *) gadget_arm64_fcvt_ds : NULL; break; // FCVT Sd, Dn
            case 0x05: gadget = is_d ? NULL : (void *) gadget_arm64_fcvt_sd; break; // FCVT Dd, Sn
            case 0x07: gadget = is_d ? (void *) gadget_arm64_fcvt_dh : (void *) gadget_arm64_fcvt_sh; break; // FCVT Hd, {D,S}n
            case 0x08: gadget = is_d ? (void *) gadget_arm64_frintn_d : (void *) gadget_arm64_frintn_s; break;
            case 0x09: gadget = is_d ? (void *) gadget_arm64_frintp_d : (void *) gadget_arm64_frintp_s; break;
            case 0x0a: gadget = is_d ? (void *) gadget_arm64_frintm_d : (void *) gadget_arm64_frintm_s; break;
            case 0x0b: gadget = is_d ? (void *) gadget_arm64_frintz_d : (void *) gadget_arm64_frintz_s; break;
            case 0x0c: gadget = is_d ? (void *) gadget_arm64_frinta_d : (void *) gadget_arm64_frinta_s; break;
            case 0x0e: gadget = is_d ? (void *) gadget_arm64_frintx_d : (void *) gadget_arm64_frintx_s; break;
            case 0x0f: gadget = is_d ? (void *) gadget_arm64_frinti_d : (void *) gadget_arm64_frinti_s; break;
            }
        } else if (type == 3) { // half-precision source: FCVT Sd/Dd, Hn
            switch (opcode) {
            case 0x04: gadget = (void *) gadget_arm64_fcvt_hs; break; // FCVT Sd, Hn
            case 0x05: gadget = (void *) gadget_arm64_fcvt_hd; break; // FCVT Dd, Hn
            }
        }
        if (gadget == NULL) {
            return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) gadget);
        gen(state, arm64_v_off(rd, 0));
        gen(state, arm64_v_off(rn, 0));
        return 1;
    }

    // FP data-processing (2 source). opcode bits15:12.
    if ((insn & 0xff200c00) == 0x1e200800) {
        extern void gadget_arm64_fmul_s(void), gadget_arm64_fmul_d(void);
        extern void gadget_arm64_fdiv_s(void), gadget_arm64_fdiv_d(void);
        extern void gadget_arm64_fadd_s(void), gadget_arm64_fadd_d(void);
        extern void gadget_arm64_fsub_s(void), gadget_arm64_fsub_d(void);
        extern void gadget_arm64_fmax_s(void), gadget_arm64_fmax_d(void);
        extern void gadget_arm64_fmin_s(void), gadget_arm64_fmin_d(void);
        extern void gadget_arm64_fmaxnm_s(void), gadget_arm64_fmaxnm_d(void);
        extern void gadget_arm64_fminnm_s(void), gadget_arm64_fminnm_d(void);
        extern void gadget_arm64_fnmul_s(void), gadget_arm64_fnmul_d(void);
        unsigned type = (insn >> 22) & 0x3;
        unsigned opcode = (insn >> 12) & 0xf;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        static void *const t[9][2] = {
            {(void *) gadget_arm64_fmul_s, (void *) gadget_arm64_fmul_d},
            {(void *) gadget_arm64_fdiv_s, (void *) gadget_arm64_fdiv_d},
            {(void *) gadget_arm64_fadd_s, (void *) gadget_arm64_fadd_d},
            {(void *) gadget_arm64_fsub_s, (void *) gadget_arm64_fsub_d},
            {(void *) gadget_arm64_fmax_s, (void *) gadget_arm64_fmax_d},
            {(void *) gadget_arm64_fmin_s, (void *) gadget_arm64_fmin_d},
            {(void *) gadget_arm64_fmaxnm_s, (void *) gadget_arm64_fmaxnm_d},
            {(void *) gadget_arm64_fminnm_s, (void *) gadget_arm64_fminnm_d},
            {(void *) gadget_arm64_fnmul_s, (void *) gadget_arm64_fnmul_d},
        };
        if (type > 1 || opcode > 8) {
            return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) t[opcode][type]);
        gen(state, arm64_v_off(rd, 0));
        gen(state, arm64_v_off(rn, 0));
        gen(state, arm64_v_off(rm, 0));
        return 1;
    }

    // FCMP/FCMPE (register and #0.0 forms). FCMPE is the signalling compare
    // (see fp.S).
    if ((insn & 0xff203c00) == 0x1e202000) {
        extern void gadget_arm64_fcmp_s(void), gadget_arm64_fcmp_d(void), gadget_arm64_fcmpz_s(void), gadget_arm64_fcmpz_d(void);
        extern void gadget_arm64_fcmpe_s(void), gadget_arm64_fcmpe_d(void), gadget_arm64_fcmpez_s(void), gadget_arm64_fcmpez_d(void);
        static void (*const cmp[2][2][2])(void) = { // [signalling][with zero][type]
            {{gadget_arm64_fcmp_s, gadget_arm64_fcmp_d}, {gadget_arm64_fcmpz_s, gadget_arm64_fcmpz_d}},
            {{gadget_arm64_fcmpe_s, gadget_arm64_fcmpe_d}, {gadget_arm64_fcmpez_s, gadget_arm64_fcmpez_d}}};
        unsigned type = (insn >> 22) & 0x3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned opcode2 = insn & 0x1f;
        bool cmp0 = (opcode2 & 0x8) != 0;
        if (type > 1 || (opcode2 & 0x7) != 0) {
            return gen_arm64_undefined(state);
        }
        bool signalling = (opcode2 & 0x10) != 0;
        gen(state, (unsigned long) cmp[signalling][cmp0][type]);
        gen(state, arm64_v_off(rn, 0));
        gen(state, arm64_v_off(rm, 0));
        state->arm64_flags_live = true;
        return 1;
    }

    // FCCMP/FCCMPE — same [cond gadget][consumer] pattern as CCMP.
    if ((insn & 0xff200c00) == 0x1e200400) {
        extern void gadget_arm64_fccmp(void);
        unsigned type = (insn >> 22) & 0x3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned cond = (insn >> 12) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned nzcv = insn & 0xf;
        if (type > 1) {
            return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) gen_arm64_cond_gadget(cond));
        gen(state, (unsigned long) gadget_arm64_fccmp);
        bool signalling = (insn >> 4) & 1; // FCCMPE
        gen(state, rn | ((uint64_t) rm << 8) | ((uint64_t) type << 16) | ((uint64_t) nzcv << 17) |
                ((uint64_t) signalling << 21));
        return 1;
    }

    // FCSEL — same [cond gadget][consumer] pattern as CSEL.
    if ((insn & 0xff200c00) == 0x1e200c00) {
        extern void gadget_arm64_fcsel_s(void), gadget_arm64_fcsel_d(void);
        unsigned type = (insn >> 22) & 0x3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned cond = (insn >> 12) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        if (type > 1) {
            return gen_arm64_undefined(state);
        }
        if (cond < 14) {
            gen(state, (unsigned long) arm64_fcsel_table[cond][type][arm64_flags_were_live]);
            gen(state, arm64_v_off(rd, 0));
            gen(state, arm64_v_off(rn, 0));
            gen(state, arm64_v_off(rm, 0));
            state->arm64_flags_live = true; // (it reloads them when they were not)
            return 1;
        }
        gen(state, (unsigned long) gen_arm64_cond_gadget(cond));
        gen(state, (unsigned long) (type ? gadget_arm64_fcsel_d : gadget_arm64_fcsel_s));
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
        return 1;
    }

    // FMOV (scalar immediate): VFPExpandImm == the AdvSIMD cmode=1111
    // expansion already implemented in gen_arm64_expand_imm; write the
    // constant into the low lane via the vconst gadget.
    if ((insn & 0xff201fe0) == 0x1e201000) {
        extern void gadget_arm64_vconst(void);
        unsigned type = (insn >> 22) & 0x3;
        uint64_t imm8 = (insn >> 13) & 0xff;
        unsigned rd = insn & 0x1f;
        uint64_t imm64;
        if (type > 1 || !gen_arm64_expand_imm(type == 1 ? 1 : 0, 15, imm8, &imm64)) {
            return gen_arm64_undefined(state);
        }
        if (type == 0)
            imm64 &= 0xffffffffu; // single: 32-bit constant in the low word
        gen(state, (unsigned long) gadget_arm64_vconst);
        gen(state, rd);
        gen(state, imm64);
        gen(state, 0);
        return 1;
    }

    // FP data-processing (3 source): FMADD/FMSUB/FNMADD/FNMSUB.
    if ((insn & 0xff000000) == 0x1f000000) {
        extern void gadget_arm64_fmadd_s(void), gadget_arm64_fmadd_d(void);
        extern void gadget_arm64_fmsub_s(void), gadget_arm64_fmsub_d(void);
        extern void gadget_arm64_fnmadd_s(void), gadget_arm64_fnmadd_d(void);
        extern void gadget_arm64_fnmsub_s(void), gadget_arm64_fnmsub_d(void);
        unsigned type = (insn >> 22) & 0x3;
        unsigned o1 = (insn >> 21) & 1;
        unsigned o0 = (insn >> 15) & 1;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned ra = (insn >> 10) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        static void *const t[2][2][2] = { // [o1][o0][type]
            {{(void *) gadget_arm64_fmadd_s, (void *) gadget_arm64_fmadd_d},
             {(void *) gadget_arm64_fmsub_s, (void *) gadget_arm64_fmsub_d}},
            {{(void *) gadget_arm64_fnmadd_s, (void *) gadget_arm64_fnmadd_d},
             {(void *) gadget_arm64_fnmsub_s, (void *) gadget_arm64_fnmsub_d}},
        };
        if (type > 1) {
            return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) t[o1][o0][type]);
        gen(state, arm64_v_off(rd, 0));
        gen(state, arm64_v_off(rn, 0));
        gen(state, arm64_v_off(rm, 0));
        gen(state, arm64_v_off(ra, 0));
        return 1;
    }
    return ARM64_NOT_MINE;
}

// gen_step_arm64's arms for AdvSIMD structure loads and stores, shifts by
// immediate, by-element multiplies, three-same bitwise.
static int gen_arm64_simd_a(struct gen_state *state, uint32_t insn) {
    // AdvSIMD load/store multiple structures (contiguous LD1/ST1 only —
    // musl's getcwd/string ops use them, e.g. `ld1 {v30.16b,v31.16b},[x2]`
    // crashed `cd /AOK` on-device). The interleaving LD2/3/4 opcodes are
    // NOT handled (different semantics) and fall through to SIGILL.
    // No-offset form: bits[31,29:23]=0,0011000. Post-index: bit23=1.
    if ((insn & 0xbfbf0000) == 0x0c000000 || (insn & 0xbfa00000) == 0x0c800000) {
        extern void gadget_arm64_ld1st1_multi(void);
        bool post = (insn >> 23) & 1;
        unsigned q = (insn >> 30) & 1;
        bool is_load = (insn >> 22) & 1;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned opcode = (insn >> 12) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        // opcode -> register count for the contiguous LD1/ST1 forms.
        unsigned count = opcode == 0x7 ? 1 : opcode == 0xa ? 2
                       : opcode == 0x6 ? 3 : opcode == 0x2 ? 4 : 0;
        // mode: 0=none, 1=post-index by total (Rm==31), 2=post-index by Xrm
        unsigned mode = !post ? 0 : (rm == 31 ? 1 : 2);
        if (count != 0) {
            gen(state, (unsigned long) gadget_arm64_ld1st1_multi);
            gen(state, rt | ((uint64_t) rn << 5) | ((uint64_t) count << 10)
                | ((uint64_t) q << 13) | ((uint64_t) is_load << 14)
                | ((uint64_t) mode << 15) | ((uint64_t) rm << 17));
            gen(state, state->arm64_orig_ip); // fault-restart address
            return 1;
        }
        // Interleaved LD2/ST2 (opcode 8), LD3/ST3 (4), LD4/ST4 (0):
        // element-interleaving in the ldst_struct gadget (a64_vldst,
        // buffered so a faulting load changes no register).
        extern void gadget_arm64_ldst_struct(void);
        unsigned size = (insn >> 10) & 3;
        count = opcode == 0x8 ? 2 : opcode == 0x4 ? 3 : opcode == 0x0 ? 4 : 0;
        if (count == 0 || (size == 3 && q == 0)) // .1d interleaved reserved
            return gen_arm64_undefined(state);
        gen(state, (unsigned long) gadget_arm64_ldst_struct);
        gen(state, rt | ((uint64_t) rn << 5) | ((uint64_t) count << 10)
            | ((uint64_t) q << 13) | ((uint64_t) is_load << 14)
            | ((uint64_t) mode << 15) | ((uint64_t) rm << 17)
            | (1ULL << 22) | ((uint64_t) size << 24));
        gen(state, state->arm64_orig_ip);
        return 1;
    }

    // AdvSIMD load/store single structure (LD1-4/ST1-4 lane, LD1R-LD4R
    // replicate), no-offset and post-indexed. Field derivation (esize,
    // lane, register count) ported from OpenMinis' 0x0d000000 branch.
    if ((insn & 0xbf000000) == 0x0d000000) {
        extern void gadget_arm64_ldst_struct(void);
        unsigned q = (insn >> 30) & 1;
        bool post = (insn >> 23) & 1;
        bool is_load = (insn >> 22) & 1;
        unsigned r = (insn >> 21) & 1;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned opcode = (insn >> 13) & 7;
        unsigned s = (insn >> 12) & 1;
        unsigned size = (insn >> 10) & 3;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        unsigned count = ((opcode & 1) << 1 | r) + 1;
        unsigned mode = !post ? 0 : (rm == 31 ? 1 : 2);
        unsigned esize_log2, lane, kind;
        if (opcode >= 6) {
            // LD1R..LD4R: replicate (must be a load, S must be 0)
            if (!is_load || s)
                return gen_arm64_undefined(state);
            count = ((opcode & 1) << 1 | r) + 1;
            esize_log2 = size;
            lane = 0;
            kind = 3;
        } else {
            unsigned scale = opcode >> 1;
            if (scale == 0) {          // B
                esize_log2 = 0;
                lane = (q << 3) | (s << 2) | size;
            } else if (scale == 1) {   // H
                if (size & 1)
                    return gen_arm64_undefined(state);
                esize_log2 = 1;
                lane = (q << 2) | (s << 1) | (size >> 1);
            } else if (size == 0) {    // S
                esize_log2 = 2;
                lane = (q << 1) | s;
            } else if (size == 1 && !s) { // D
                esize_log2 = 3;
                lane = q;
            } else {
                return gen_arm64_undefined(state);
            }
            kind = 2;
        }
        // LD1R of one register, no writeback: the host's ld1r ("lspec").
        if (kind == 3 && count == 1 && mode == 0 && arm64_fuse_pass_enabled(JIT_FUSE_A64_LSPEC)) {
            extern void gadget_arm64_vld1r_8b_fast(void), gadget_arm64_vld1r_16b_fast(void);
            extern void gadget_arm64_vld1r_4h_fast(void), gadget_arm64_vld1r_8h_fast(void);
            extern void gadget_arm64_vld1r_2s_fast(void), gadget_arm64_vld1r_4s_fast(void);
            extern void gadget_arm64_vld1r_1d_fast(void), gadget_arm64_vld1r_2d_fast(void);
            static void (*const r1[4][2])(void) = {
                { gadget_arm64_vld1r_8b_fast, gadget_arm64_vld1r_16b_fast },
                { gadget_arm64_vld1r_4h_fast, gadget_arm64_vld1r_8h_fast },
                { gadget_arm64_vld1r_2s_fast, gadget_arm64_vld1r_4s_fast },
                { gadget_arm64_vld1r_1d_fast, gadget_arm64_vld1r_2d_fast },
            };
            gen(state, (unsigned long) r1[esize_log2][q]);
            gen(state, arm64_v_off(rt, 0));
            gen(state, arm64_xsp_off(rn));
            gen(state, state->arm64_orig_ip);
            return 1;
        }
        // One lane of one register, no writeback: the "lspec" fast form.
        if (kind == 2 && count == 1 && mode == 0 && arm64_fuse_pass_enabled(JIT_FUSE_A64_LSPEC)) {
            extern void gadget_arm64_vlane_ld8_fast(void), gadget_arm64_vlane_ld16_fast(void);
            extern void gadget_arm64_vlane_ld32_fast(void), gadget_arm64_vlane_ld64_fast(void);
            extern void gadget_arm64_vlane_st8_fast(void), gadget_arm64_vlane_st16_fast(void);
            extern void gadget_arm64_vlane_st32_fast(void), gadget_arm64_vlane_st64_fast(void);
            static void (*const lanes[2][4])(void) = {
                { gadget_arm64_vlane_st8_fast, gadget_arm64_vlane_st16_fast,
                  gadget_arm64_vlane_st32_fast, gadget_arm64_vlane_st64_fast },
                { gadget_arm64_vlane_ld8_fast, gadget_arm64_vlane_ld16_fast,
                  gadget_arm64_vlane_ld32_fast, gadget_arm64_vlane_ld64_fast },
            };
            gen(state, (unsigned long) lanes[is_load][esize_log2]);
            gen(state, arm64_v_off(rt, lane << esize_log2));
            gen(state, arm64_xsp_off(rn));
            gen(state, state->arm64_orig_ip);
            return 1;
        }
        gen(state, (unsigned long) gadget_arm64_ldst_struct);
        gen(state, rt | ((uint64_t) rn << 5) | ((uint64_t) count << 10)
            | ((uint64_t) q << 13) | ((uint64_t) is_load << 14)
            | ((uint64_t) mode << 15) | ((uint64_t) rm << 17)
            | ((uint64_t) kind << 22) | ((uint64_t) esize_log2 << 24)
            | ((uint64_t) lane << 26));
        gen(state, state->arm64_orig_ip);
        return 1;
    }

    // AdvSIMD vector shift by immediate — the FULL opcode space (ported
    // against OpenMinis' per-op branches, unified): SSHR/USHR, SSRA/USRA,
    // SRSHR/URSHR, SRSRA/URSRA, SRI/SLI, SQSHL/UQSHL #imm, SHL,
    // SHRN/RSHRN + the saturating narrows, SSHLL/USHLL, and the
    // fixed-point converts. Host shift-immediates can't take runtime
    // amounts, so everything lowers to broadcast register-form shifts
    // (negative = right); see simd_shift.S. SQSHLU (U=1, opcode 0x0c) has
    // no register form and stays UNDEFINED (OpenMinis lacks it too).
    // Modified-immediate (MOVI) shares this space with immh=0 and is
    // matched by its own earlier check.
    if ((insn & 0x9f800400) == 0x0f000400 && ((insn >> 19) & 0xf) != 0) {
        extern void gadget_arm64_vshl_s_8b(void), gadget_arm64_vshl_s_16b(void);
        extern void gadget_arm64_vshl_s_4h(void), gadget_arm64_vshl_s_8h(void);
        extern void gadget_arm64_vshl_s_2s(void), gadget_arm64_vshl_s_4s(void);
        extern void gadget_arm64_vshl_s_2d(void);
        extern void gadget_arm64_vshl_u_8b(void), gadget_arm64_vshl_u_16b(void);
        extern void gadget_arm64_vshl_u_4h(void), gadget_arm64_vshl_u_8h(void);
        extern void gadget_arm64_vshl_u_2s(void), gadget_arm64_vshl_u_4s(void);
        extern void gadget_arm64_vshl_u_2d(void);
        extern void gadget_arm64_vrshl_s_8b(void), gadget_arm64_vrshl_s_16b(void);
        extern void gadget_arm64_vrshl_s_4h(void), gadget_arm64_vrshl_s_8h(void);
        extern void gadget_arm64_vrshl_s_2s(void), gadget_arm64_vrshl_s_4s(void);
        extern void gadget_arm64_vrshl_s_2d(void);
        extern void gadget_arm64_vrshl_u_8b(void), gadget_arm64_vrshl_u_16b(void);
        extern void gadget_arm64_vrshl_u_4h(void), gadget_arm64_vrshl_u_8h(void);
        extern void gadget_arm64_vrshl_u_2s(void), gadget_arm64_vrshl_u_4s(void);
        extern void gadget_arm64_vrshl_u_2d(void);
        extern void gadget_arm64_vsra_s_8b(void), gadget_arm64_vsra_s_16b(void);
        extern void gadget_arm64_vsra_s_4h(void), gadget_arm64_vsra_s_8h(void);
        extern void gadget_arm64_vsra_s_2s(void), gadget_arm64_vsra_s_4s(void);
        extern void gadget_arm64_vsra_s_2d(void);
        extern void gadget_arm64_vsra_u_8b(void), gadget_arm64_vsra_u_16b(void);
        extern void gadget_arm64_vsra_u_4h(void), gadget_arm64_vsra_u_8h(void);
        extern void gadget_arm64_vsra_u_2s(void), gadget_arm64_vsra_u_4s(void);
        extern void gadget_arm64_vsra_u_2d(void);
        extern void gadget_arm64_vrsra_s_8b(void), gadget_arm64_vrsra_s_16b(void);
        extern void gadget_arm64_vrsra_s_4h(void), gadget_arm64_vrsra_s_8h(void);
        extern void gadget_arm64_vrsra_s_2s(void), gadget_arm64_vrsra_s_4s(void);
        extern void gadget_arm64_vrsra_s_2d(void);
        extern void gadget_arm64_vrsra_u_8b(void), gadget_arm64_vrsra_u_16b(void);
        extern void gadget_arm64_vrsra_u_4h(void), gadget_arm64_vrsra_u_8h(void);
        extern void gadget_arm64_vrsra_u_2s(void), gadget_arm64_vrsra_u_4s(void);
        extern void gadget_arm64_vrsra_u_2d(void);
        extern void gadget_arm64_vqshli_s_8b(void), gadget_arm64_vqshli_s_16b(void);
        extern void gadget_arm64_vqshli_s_4h(void), gadget_arm64_vqshli_s_8h(void);
        extern void gadget_arm64_vqshli_s_2s(void), gadget_arm64_vqshli_s_4s(void);
        extern void gadget_arm64_vqshli_s_2d(void);
        extern void gadget_arm64_vqshli_u_8b(void), gadget_arm64_vqshli_u_16b(void);
        extern void gadget_arm64_vqshli_u_4h(void), gadget_arm64_vqshli_u_8h(void);
        extern void gadget_arm64_vqshli_u_2s(void), gadget_arm64_vqshli_u_4s(void);
        extern void gadget_arm64_vqshli_u_2d(void);
        extern void gadget_arm64_vsli_8b(void), gadget_arm64_vsli_16b(void);
        extern void gadget_arm64_vsli_4h(void), gadget_arm64_vsli_8h(void);
        extern void gadget_arm64_vsli_2s(void), gadget_arm64_vsli_4s(void);
        extern void gadget_arm64_vsli_2d(void);
        extern void gadget_arm64_vsri_8b(void), gadget_arm64_vsri_16b(void);
        extern void gadget_arm64_vsri_4h(void), gadget_arm64_vsri_8h(void);
        extern void gadget_arm64_vsri_2s(void), gadget_arm64_vsri_4s(void);
        extern void gadget_arm64_vsri_2d(void);
        extern void gadget_arm64_vshll_s_8b(void), gadget_arm64_vshll_s2_16b(void);
        extern void gadget_arm64_vshll_s_4h(void), gadget_arm64_vshll_s2_8h(void);
        extern void gadget_arm64_vshll_s_2s(void), gadget_arm64_vshll_s2_4s(void);
        extern void gadget_arm64_vshll_u_8b(void), gadget_arm64_vshll_u2_16b(void);
        extern void gadget_arm64_vshll_u_4h(void), gadget_arm64_vshll_u2_8h(void);
        extern void gadget_arm64_vshll_u_2s(void), gadget_arm64_vshll_u2_4s(void);
        extern void gadget_arm64_vshrn(void), gadget_arm64_vrshrn(void);
        extern void gadget_arm64_vsqshrn(void), gadget_arm64_vsqrshrn(void);
        extern void gadget_arm64_vuqshrn(void), gadget_arm64_vuqrshrn(void);
        extern void gadget_arm64_vsqshrun(void), gadget_arm64_vsqrshrun(void);
        extern void gadget_arm64_vscvtf_fix(void), gadget_arm64_vucvtf_fix(void);
        extern void gadget_arm64_vfcvtzs_fix(void), gadget_arm64_vfcvtzu_fix(void);
        unsigned q = (insn >> 30) & 1;
        unsigned u = (insn >> 29) & 1;
        unsigned immhb = (insn >> 16) & 0x7f;
        unsigned immh = immhb >> 3;
        unsigned opcode = (insn >> 11) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        int esize_log2 = immh & 8 ? 3 : immh & 4 ? 2 : immh & 2 ? 1 : 0;
        unsigned esize = 8u << esize_log2;
        unsigned rshift = 2 * esize - immhb; // right-shift amount
        unsigned lshift = immhb - esize;     // left-shift amount
        // [esize_log2][q] gadget tables
        static void *const t_shl_s[4][2] = {
            {gadget_arm64_vshl_s_8b, gadget_arm64_vshl_s_16b},
            {gadget_arm64_vshl_s_4h, gadget_arm64_vshl_s_8h},
            {gadget_arm64_vshl_s_2s, gadget_arm64_vshl_s_4s},
            {NULL, gadget_arm64_vshl_s_2d}};
        static void *const t_shl_u[4][2] = {
            {gadget_arm64_vshl_u_8b, gadget_arm64_vshl_u_16b},
            {gadget_arm64_vshl_u_4h, gadget_arm64_vshl_u_8h},
            {gadget_arm64_vshl_u_2s, gadget_arm64_vshl_u_4s},
            {NULL, gadget_arm64_vshl_u_2d}};
        static void *const t_rshl_s[4][2] = {
            {gadget_arm64_vrshl_s_8b, gadget_arm64_vrshl_s_16b},
            {gadget_arm64_vrshl_s_4h, gadget_arm64_vrshl_s_8h},
            {gadget_arm64_vrshl_s_2s, gadget_arm64_vrshl_s_4s},
            {NULL, gadget_arm64_vrshl_s_2d}};
        static void *const t_rshl_u[4][2] = {
            {gadget_arm64_vrshl_u_8b, gadget_arm64_vrshl_u_16b},
            {gadget_arm64_vrshl_u_4h, gadget_arm64_vrshl_u_8h},
            {gadget_arm64_vrshl_u_2s, gadget_arm64_vrshl_u_4s},
            {NULL, gadget_arm64_vrshl_u_2d}};
        static void *const t_sra_s[4][2] = {
            {gadget_arm64_vsra_s_8b, gadget_arm64_vsra_s_16b},
            {gadget_arm64_vsra_s_4h, gadget_arm64_vsra_s_8h},
            {gadget_arm64_vsra_s_2s, gadget_arm64_vsra_s_4s},
            {NULL, gadget_arm64_vsra_s_2d}};
        static void *const t_sra_u[4][2] = {
            {gadget_arm64_vsra_u_8b, gadget_arm64_vsra_u_16b},
            {gadget_arm64_vsra_u_4h, gadget_arm64_vsra_u_8h},
            {gadget_arm64_vsra_u_2s, gadget_arm64_vsra_u_4s},
            {NULL, gadget_arm64_vsra_u_2d}};
        static void *const t_rsra_s[4][2] = {
            {gadget_arm64_vrsra_s_8b, gadget_arm64_vrsra_s_16b},
            {gadget_arm64_vrsra_s_4h, gadget_arm64_vrsra_s_8h},
            {gadget_arm64_vrsra_s_2s, gadget_arm64_vrsra_s_4s},
            {NULL, gadget_arm64_vrsra_s_2d}};
        static void *const t_rsra_u[4][2] = {
            {gadget_arm64_vrsra_u_8b, gadget_arm64_vrsra_u_16b},
            {gadget_arm64_vrsra_u_4h, gadget_arm64_vrsra_u_8h},
            {gadget_arm64_vrsra_u_2s, gadget_arm64_vrsra_u_4s},
            {NULL, gadget_arm64_vrsra_u_2d}};
        static void *const t_qshl_s[4][2] = {
            {gadget_arm64_vqshli_s_8b, gadget_arm64_vqshli_s_16b},
            {gadget_arm64_vqshli_s_4h, gadget_arm64_vqshli_s_8h},
            {gadget_arm64_vqshli_s_2s, gadget_arm64_vqshli_s_4s},
            {NULL, gadget_arm64_vqshli_s_2d}};
        static void *const t_qshl_u[4][2] = {
            {gadget_arm64_vqshli_u_8b, gadget_arm64_vqshli_u_16b},
            {gadget_arm64_vqshli_u_4h, gadget_arm64_vqshli_u_8h},
            {gadget_arm64_vqshli_u_2s, gadget_arm64_vqshli_u_4s},
            {NULL, gadget_arm64_vqshli_u_2d}};
        static void *const t_sli[4][2] = {
            {gadget_arm64_vsli_8b, gadget_arm64_vsli_16b},
            {gadget_arm64_vsli_4h, gadget_arm64_vsli_8h},
            {gadget_arm64_vsli_2s, gadget_arm64_vsli_4s},
            {NULL, gadget_arm64_vsli_2d}};
        static void *const t_sri[4][2] = {
            {gadget_arm64_vsri_8b, gadget_arm64_vsri_16b},
            {gadget_arm64_vsri_4h, gadget_arm64_vsri_8h},
            {gadget_arm64_vsri_2s, gadget_arm64_vsri_4s},
            {NULL, gadget_arm64_vsri_2d}};
        static void *const t_shll_s[3][2] = {
            {gadget_arm64_vshll_s_8b, gadget_arm64_vshll_s2_16b},
            {gadget_arm64_vshll_s_4h, gadget_arm64_vshll_s2_8h},
            {gadget_arm64_vshll_s_2s, gadget_arm64_vshll_s2_4s}};
        static void *const t_shll_u[3][2] = {
            {gadget_arm64_vshll_u_8b, gadget_arm64_vshll_u2_16b},
            {gadget_arm64_vshll_u_4h, gadget_arm64_vshll_u2_8h},
            {gadget_arm64_vshll_u_2s, gadget_arm64_vshll_u2_4s}};
        static void *const t_shrn[2][4] = { // [u][opcode-0x10]
            {gadget_arm64_vshrn, gadget_arm64_vrshrn,
             gadget_arm64_vsqshrn, gadget_arm64_vsqrshrn},
            {gadget_arm64_vsqshrun, gadget_arm64_vsqrshrun,
             gadget_arm64_vuqshrn, gadget_arm64_vuqrshrn}};
        void *gadget = NULL;
        int64_t amount = 0;
        uint64_t mask = 0;
        int extra = 0; // 1: emit mask word too (SLI/SRI)
        bool plain_shift = false; // SSHR/USHR/SHL: the vspec gadget may take it
        switch (opcode) {
        case 0x00: // SSHR/USHR
            gadget = (u ? t_shl_u : t_shl_s)[esize_log2][q];
            amount = -(int64_t) rshift;
            plain_shift = true;
            break;
        case 0x02: // SSRA/USRA
            gadget = (u ? t_sra_u : t_sra_s)[esize_log2][q];
            amount = -(int64_t) rshift;
            break;
        case 0x04: // SRSHR/URSHR
            gadget = (u ? t_rshl_u : t_rshl_s)[esize_log2][q];
            amount = -(int64_t) rshift;
            break;
        case 0x06: // SRSRA/URSRA
            gadget = (u ? t_rsra_u : t_rsra_s)[esize_log2][q];
            amount = -(int64_t) rshift;
            break;
        case 0x08: // SRI (U=1 only)
            if (u) {
                gadget = t_sri[esize_log2][q];
                amount = -(int64_t) rshift;
                // per-lane bits that take the shifted source, repeated to 64
                uint64_t lane = rshift >= esize ? 0
                    : (esize == 64 ? ~0ull >> rshift
                                   : ((1ull << (esize - rshift)) - 1));
                for (unsigned p = 0; p < 64; p += esize)
                    mask |= lane << p;
                extra = 1;
            }
            break;
        case 0x0a: // SHL (U=0) / SLI (U=1)
            if (!u) {
                gadget = t_shl_u[esize_log2][q]; // same for s/u
                amount = (int64_t) lshift;
                plain_shift = true;
            } else {
                gadget = t_sli[esize_log2][q];
                amount = (int64_t) lshift;
                uint64_t elem_mask = esize == 64 ? ~0ull : (1ull << esize) - 1;
                uint64_t lane = (elem_mask << lshift) & elem_mask;
                for (unsigned p = 0; p < 64; p += esize)
                    mask |= lane << p;
                extra = 1;
            }
            break;
        case 0x0e: // SQSHL/UQSHL #imm
            gadget = (u ? t_qshl_u : t_qshl_s)[esize_log2][q];
            amount = (int64_t) lshift;
            break;
        case 0x10: case 0x11: case 0x12: case 0x13: { // narrowing shifts
            if (esize_log2 >= 3)
                return gen_arm64_undefined(state);
            gadget = t_shrn[u][opcode - 0x10];
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) |
                       ((uint64_t) esize_log2 << 16) | ((uint64_t) q << 18));
            gen(state, (uint64_t) -(int64_t) rshift);
            return 1;
        }
        case 0x14: // SSHLL/USHLL
            if (esize_log2 < 3) {
                // #0 is UXTL/SXTL: a specialised gadget with no shift (simd_spec.S).
                if (lshift == 0) {
                    extern void gadget_arm64_vspec_sxtl_8b(void), gadget_arm64_vspec_sxtl2_16b(void);
                    extern void gadget_arm64_vspec_sxtl_4h(void), gadget_arm64_vspec_sxtl2_8h(void);
                    extern void gadget_arm64_vspec_sxtl_2s(void), gadget_arm64_vspec_sxtl2_4s(void);
                    extern void gadget_arm64_vspec_uxtl_8b(void), gadget_arm64_vspec_uxtl2_16b(void);
                    extern void gadget_arm64_vspec_uxtl_4h(void), gadget_arm64_vspec_uxtl2_8h(void);
                    extern void gadget_arm64_vspec_uxtl_2s(void), gadget_arm64_vspec_uxtl2_4s(void);
                    static void (*const xtl[2][3][2])(void) = {
                        { { gadget_arm64_vspec_sxtl_8b, gadget_arm64_vspec_sxtl2_16b },
                          { gadget_arm64_vspec_sxtl_4h, gadget_arm64_vspec_sxtl2_8h },
                          { gadget_arm64_vspec_sxtl_2s, gadget_arm64_vspec_sxtl2_4s } },
                        { { gadget_arm64_vspec_uxtl_8b, gadget_arm64_vspec_uxtl2_16b },
                          { gadget_arm64_vspec_uxtl_4h, gadget_arm64_vspec_uxtl2_8h },
                          { gadget_arm64_vspec_uxtl_2s, gadget_arm64_vspec_uxtl2_4s } },
                    };
                    if (gen_arm64_vspec(state, xtl[u][esize_log2][q], arm64_v_off(rd, 0),
                                arm64_v_off(rn, 0)))
                        return 1;
                }
                gadget = (u ? t_shll_u : t_shll_s)[esize_log2][q];
                amount = (int64_t) lshift;
            }
            break;
        case 0x1c: case 0x1f: { // fixed-point converts
            extern void gadget_arm64_vscvtf_fix(void), gadget_arm64_vucvtf_fix(void);
            if (esize_log2 < 2) // FP16 forms unsupported
                return gen_arm64_undefined(state);
            unsigned sz = esize_log2 == 3;
            if (sz && !q)
                return gen_arm64_undefined(state);
            unsigned fbits = rshift;
            uint64_t scale;
            if (opcode == 0x1c) { // SCVTF/UCVTF: multiply by 2^-fbits after
                gadget = u ? (void *) gadget_arm64_vucvtf_fix
                           : (void *) gadget_arm64_vscvtf_fix;
                scale = sz ? (uint64_t) (1023 - fbits) << 52
                           : (uint64_t) ((127 - fbits) << 23);
            } else {              // FCVTZS/FCVTZU: multiply by 2^+fbits first
                gadget = u ? (void *) gadget_arm64_vfcvtzu_fix
                           : (void *) gadget_arm64_vfcvtzs_fix;
                scale = sz ? (uint64_t) (1023 + fbits) << 52
                           : (uint64_t) ((127 + fbits) << 23);
            }
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) |
                       ((uint64_t) sz << 16) | ((uint64_t) q << 18));
            gen(state, scale);
            return 1;
        }
        }
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        if (plain_shift && arm64_fuse_pass_enabled(JIT_FUSE_A64_VSPEC)) {
            extern void gadget_arm64_vspec_sshl_8b(void), gadget_arm64_vspec_sshl_16b(void);
            extern void gadget_arm64_vspec_sshl_4h(void), gadget_arm64_vspec_sshl_8h(void);
            extern void gadget_arm64_vspec_sshl_2s(void), gadget_arm64_vspec_sshl_4s(void);
            extern void gadget_arm64_vspec_sshl_2d(void);
            extern void gadget_arm64_vspec_ushl_8b(void), gadget_arm64_vspec_ushl_16b(void);
            extern void gadget_arm64_vspec_ushl_4h(void), gadget_arm64_vspec_ushl_8h(void);
            extern void gadget_arm64_vspec_ushl_2s(void), gadget_arm64_vspec_ushl_4s(void);
            extern void gadget_arm64_vspec_ushl_2d(void);
            // [signed][esize_log2][q]; .1d does not exist (NULL -> generic).
            static void (*const sh[2][4][2])(void) = {
                { { gadget_arm64_vspec_ushl_8b, gadget_arm64_vspec_ushl_16b },
                  { gadget_arm64_vspec_ushl_4h, gadget_arm64_vspec_ushl_8h },
                  { gadget_arm64_vspec_ushl_2s, gadget_arm64_vspec_ushl_4s },
                  { NULL, gadget_arm64_vspec_ushl_2d } },
                { { gadget_arm64_vspec_sshl_8b, gadget_arm64_vspec_sshl_16b },
                  { gadget_arm64_vspec_sshl_4h, gadget_arm64_vspec_sshl_8h },
                  { gadget_arm64_vspec_sshl_2s, gadget_arm64_vspec_sshl_4s },
                  { NULL, gadget_arm64_vspec_sshl_2d } },
            };
            // SSHR shifts signed, USHR and SHL unsigned (SHL is the same either way).
            bool is_signed = opcode == 0x00 && !u;
            void (*g)(void) = sh[is_signed][esize_log2][q];
            if (g != NULL) {
                gen(state, (unsigned long) g);
                gen(state, arm64_v_off(rd, 0));
                gen(state, arm64_v_off(rn, 0));
                gen(state, (uint64_t) amount);
                return 1;
            }
        }
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8));
        gen(state, (uint64_t) amount);
        if (extra)
            gen(state, mask);
        return 1;
    }

    // AdvSIMD by-element (indexed) multiplies, vector: ported from
    // OpenMinis' 0x0f000000 branch (elem_setup/elem_op_store). The element
    // is read from the V file at a compile-time byte offset, dup'd, and
    // run through the plain three-same op (simd_shift.S).
    if ((insn & 0x9f000400) == 0x0f000000) {
        extern void gadget_arm64_velem_mul(void), gadget_arm64_velem_mla(void);
        extern void gadget_arm64_velem_mls(void);
        extern void gadget_arm64_velem_sqdmulh(void), gadget_arm64_velem_sqrdmulh(void);
        extern void gadget_arm64_velem_smull(void), gadget_arm64_velem_umull(void);
        extern void gadget_arm64_velem_smlal(void), gadget_arm64_velem_umlal(void);
        extern void gadget_arm64_velem_smlsl(void), gadget_arm64_velem_umlsl(void);
        extern void gadget_arm64_velem_sqdmull(void), gadget_arm64_velem_sqdmlal(void);
        extern void gadget_arm64_velem_sqdmlsl(void);
        extern void gadget_arm64_velem_fmul(void), gadget_arm64_velem_fmulx(void);
        extern void gadget_arm64_velem_fmla(void), gadget_arm64_velem_fmls(void);
        unsigned q = (insn >> 30) & 1;
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned l = (insn >> 21) & 1;
        unsigned m = (insn >> 20) & 1;
        unsigned rm4 = (insn >> 16) & 0xf;
        unsigned opcode = (insn >> 12) & 0xf;
        unsigned h = (insn >> 11) & 1;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        unsigned rm, index;
        if (size == 1) {        // H
            index = (h << 2) | (l << 1) | m;
            rm = rm4;
        } else if (size == 2) { // S
            index = (h << 1) | l;
            rm = (m << 4) | rm4;
        } else if (size == 3) { // D (FP only)
            index = h;
            rm = (m << 4) | rm4;
        } else {
            return gen_arm64_undefined(state);
        }
        unsigned byteoff = index << (size == 1 ? 1 : size == 2 ? 2 : 3);
        void *gadget = NULL;
        bool is_fp = false;
        switch ((u << 4) | opcode) {
        case 0x08: gadget = gadget_arm64_velem_mul; break;
        case 0x10: gadget = gadget_arm64_velem_mla; break;
        case 0x14: gadget = gadget_arm64_velem_mls; break;
        case 0x0c: gadget = gadget_arm64_velem_sqdmulh; break;
        case 0x0d: gadget = gadget_arm64_velem_sqrdmulh; break;
        case 0x0a: gadget = gadget_arm64_velem_smull; break;
        case 0x1a: gadget = gadget_arm64_velem_umull; break;
        case 0x02: gadget = gadget_arm64_velem_smlal; break;
        case 0x12: gadget = gadget_arm64_velem_umlal; break;
        case 0x06: gadget = gadget_arm64_velem_smlsl; break;
        case 0x16: gadget = gadget_arm64_velem_umlsl; break;
        case 0x0b: gadget = gadget_arm64_velem_sqdmull; break;
        case 0x03: gadget = gadget_arm64_velem_sqdmlal; break;
        case 0x07: gadget = gadget_arm64_velem_sqdmlsl; break;
        case 0x09: gadget = gadget_arm64_velem_fmul; is_fp = true; break;
        case 0x19: gadget = gadget_arm64_velem_fmulx; is_fp = true; break;
        case 0x01: gadget = gadget_arm64_velem_fmla; is_fp = true; break;
        case 0x05: gadget = gadget_arm64_velem_fmls; is_fp = true; break;
        }
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        if (is_fp) {
            if (size < 2 || (size == 3 && !q))
                return gen_arm64_undefined(state);
        } else {
            if (size != 1 && size != 2)
                return gen_arm64_undefined(state);
        }
        // Specialised (simd_spec3.S's vse_*): the element via ld1r from its
        // offset, then the plain vector op.
        if (gen_arm64_vs3_table(state, arm64_vse_index, gadget, size * 2 + q,
                arm64_v_off(rd, 0), arm64_v_off(rn, 0), arm64_v_off(rm, byteoff)))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                   ((uint64_t) size << 24) | ((uint64_t) q << 26) |
                   ((uint64_t) byteoff << 27));
        return 1;
    }

    // AdvSIMD by-element, scalar: FMUL/FMULX/FMLA/FMLS Sd/Dd, Vm.T[i].
    if ((insn & 0xdf000400) == 0x5f000000) {
        extern void gadget_arm64_selem_fmul(void), gadget_arm64_selem_fmulx(void);
        extern void gadget_arm64_selem_fmla(void), gadget_arm64_selem_fmls(void);
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 3;
        unsigned l = (insn >> 21) & 1;
        unsigned m = (insn >> 20) & 1;
        unsigned rm4 = (insn >> 16) & 0xf;
        unsigned opcode = (insn >> 12) & 0xf;
        unsigned h = (insn >> 11) & 1;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        if (size < 2)
            return gen_arm64_undefined(state);
        unsigned rm = (m << 4) | rm4;
        unsigned index = size == 2 ? ((h << 1) | l) : h;
        unsigned byteoff = index << (size == 2 ? 2 : 3);
        void *gadget = NULL;
        switch ((u << 4) | opcode) {
        case 0x09: gadget = gadget_arm64_selem_fmul; break;
        case 0x19: gadget = gadget_arm64_selem_fmulx; break;
        case 0x01: gadget = gadget_arm64_selem_fmla; break;
        case 0x05: gadget = gadget_arm64_selem_fmls; break;
        }
        if (gadget == NULL)
            return gen_arm64_undefined(state);
        gen(state, (unsigned long) gadget);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16) |
                   ((uint64_t) size << 24) | ((uint64_t) byteoff << 27));
        return 1;
    }

    // AdvSIMD scalar shift by immediate, D size: SHL/USHR/SSHR (musl
    // strtod's exponent construction). immh<3>=1 selects the 64-bit
    // element; smaller scalar element sizes are unallocated here.
    if ((insn & 0xff80fc00) == 0x5f005400          // SHL (U=0, opcode 01010)
            || (insn & 0xff80fc00) == 0x7f000400   // USHR (U=1, opcode 00000)
            || (insn & 0xff80fc00) == 0x5f000400) { // SSHR (U=0, opcode 00000)
        extern void gadget_arm64_vshift_d(void);
        unsigned immhb = (insn >> 16) & 0x7f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        bool is_shl = ((insn >> 11) & 0x1f) == 0x0a;
        bool is_ushr = !is_shl && ((insn >> 29) & 1);
        if ((immhb & 0x40) == 0) { // immh<3> must be 1 for the D form
            return gen_arm64_undefined(state);
        }
        unsigned shift = is_shl ? immhb - 64 : 128 - immhb;
        unsigned op = is_shl ? 0 : is_ushr ? 1 : 2;
        gen(state, (unsigned long) gadget_arm64_vshift_d);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) shift << 16) | ((uint64_t) op << 24));
        return 1;
    }

    // AdvSIMD scalar shift by immediate, remaining opcodes: SSRA/USRA,
    // SRSHR/URSHR, SRSRA/URSRA (D), SQSHL/UQSHL #imm (B/H/S/D), the
    // saturating narrows SQSHRN/UQSHRN/SQRSHRN/UQRSHRN/SQSHRUN/SQRSHRUN
    // (B/H/S results), and the fixed-point converts SCVTF/UCVTF/FCVTZS/
    // FCVTZU #fbits (D only — rtorrent's MSE Diffie-Hellman/SHA-1 path hit
    // `ucvtf d2, d2, #0x14` = encoding 0x7f6ce442, opcode 0x1c, missing
    // from this switch). Same register-form lowering as the vector space.
    if ((insn & 0xdf800400) == 0x5f000400 && ((insn >> 19) & 0xf) != 0) {
        extern void gadget_arm64_ssrshr_d(void), gadget_arm64_surshr_d(void);
        extern void gadget_arm64_sssra_d(void), gadget_arm64_susra_d(void);
        extern void gadget_arm64_ssrsra_d(void), gadget_arm64_sursra_d(void);
        extern void gadget_arm64_ssqshli(void), gadget_arm64_suqshli(void);
        extern void gadget_arm64_ssqshrn(void), gadget_arm64_ssqrshrn(void);
        extern void gadget_arm64_suqshrn(void), gadget_arm64_suqrshrn(void);
        extern void gadget_arm64_ssqshrun(void), gadget_arm64_ssqrshrun(void);
        unsigned u = (insn >> 29) & 1;
        unsigned immhb = (insn >> 16) & 0x7f;
        unsigned immh = immhb >> 3;
        unsigned opcode = (insn >> 11) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        int esize_log2 = immh & 8 ? 3 : immh & 4 ? 2 : immh & 2 ? 1 : 0;
        unsigned esize = 8u << esize_log2;
        unsigned rshift = 2 * esize - immhb;
        unsigned lshift = immhb - esize;
        void *gadget = NULL;
        switch (opcode) {
        case 0x02: case 0x04: case 0x06: // D-only accumulate/rounding
            if (esize_log2 != 3)
                return gen_arm64_undefined(state);
            gadget = opcode == 0x02 ? (u ? (void *) gadget_arm64_susra_d : (void *) gadget_arm64_sssra_d)
                   : opcode == 0x04 ? (u ? (void *) gadget_arm64_surshr_d : (void *) gadget_arm64_ssrshr_d)
                   : (u ? (void *) gadget_arm64_sursra_d : (void *) gadget_arm64_ssrsra_d);
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8));
            gen(state, (uint64_t) -(int64_t) rshift);
            return 1;
        case 0x0e: // SQSHL/UQSHL #imm, any element size
            gadget = u ? (void *) gadget_arm64_suqshli : (void *) gadget_arm64_ssqshli;
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) esize_log2 << 16));
            gen(state, (uint64_t) lshift);
            return 1;
        case 0x1c: case 0x1f: { // SCVTF/UCVTF, FCVTZS/FCVTZU #fbits (scalar; S or D)
            extern void gadget_arm64_sscvtf_fix(void), gadget_arm64_sucvtf_fix(void);
            extern void gadget_arm64_sfcvtzs_fix(void), gadget_arm64_sfcvtzu_fix(void);
            if (esize_log2 < 2) // B/H forms unallocated for this opcode
                return gen_arm64_undefined(state);
            unsigned sz = esize_log2 == 3;
            unsigned fbits = rshift;
            uint64_t scale;
            if (opcode == 0x1c) { // SCVTF/UCVTF: multiply by 2^-fbits after
                gadget = u ? (void *) gadget_arm64_sucvtf_fix : (void *) gadget_arm64_sscvtf_fix;
                scale = sz ? (uint64_t) (1023 - fbits) << 52 : (uint64_t) ((127 - fbits) << 23);
            } else { // FCVTZS/FCVTZU: multiply by 2^+fbits first
                gadget = u ? (void *) gadget_arm64_sfcvtzu_fix : (void *) gadget_arm64_sfcvtzs_fix;
                scale = sz ? (uint64_t) (1023 + fbits) << 52 : (uint64_t) ((127 + fbits) << 23);
            }
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) sz << 16));
            gen(state, scale);
            return 1;
        }
        case 0x10: case 0x11: case 0x12: case 0x13: { // saturating narrows
            if (esize_log2 >= 3)
                return gen_arm64_undefined(state);
            static void *const t[2][4] = {
                {NULL, NULL, gadget_arm64_ssqshrn, gadget_arm64_ssqrshrn},
                {gadget_arm64_ssqshrun, gadget_arm64_ssqrshrun,
                 gadget_arm64_suqshrn, gadget_arm64_suqrshrn}};
            gadget = t[u][opcode - 0x10];
            if (gadget == NULL) // scalar SHRN/RSHRN don't exist (U=0 10/11)
                return gen_arm64_undefined(state);
            gen(state, (unsigned long) gadget);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) esize_log2 << 16));
            gen(state, (uint64_t) -(int64_t) rshift);
            return 1;
        }
        }
        return gen_arm64_undefined(state);
    }

    // AdvSIMD three-same bitwise: AND/BIC/ORR/ORN (U=0) and EOR/BSL/BIT/
    // BIF (U=1), selected by the size field. Includes the vector MOV
    // alias (ORR, Rn==Rm) — how compilers copy V registers.
    // (Mask must leave U (bit 29) free: with 0xbf20fc00 the whole U=1 half
    // of the table below was unreachable and `eor v.8b` SIGILLed ld.)
    if ((insn & 0x9f20fc00) == 0x0e201c00) {
        extern void gadget_arm64_vand_16b(void), gadget_arm64_vand_8b(void);
        extern void gadget_arm64_vbic_16b(void), gadget_arm64_vbic_8b(void);
        extern void gadget_arm64_vorr_16b(void), gadget_arm64_vorr_8b(void);
        extern void gadget_arm64_vorn_16b(void), gadget_arm64_vorn_8b(void);
        extern void gadget_arm64_veor_16b(void), gadget_arm64_veor_8b(void);
        extern void gadget_arm64_vbsl_16b(void), gadget_arm64_vbsl_8b(void);
        extern void gadget_arm64_vbit_16b(void), gadget_arm64_vbit_8b(void);
        extern void gadget_arm64_vbif_16b(void), gadget_arm64_vbif_8b(void);
        unsigned q = (insn >> 30) & 1;
        unsigned u = (insn >> 29) & 1;
        unsigned size = (insn >> 22) & 0x3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        static void *const t[2][4][2] = { // [u][size][q]
            {{(void *) gadget_arm64_vand_8b, (void *) gadget_arm64_vand_16b},
             {(void *) gadget_arm64_vbic_8b, (void *) gadget_arm64_vbic_16b},
             {(void *) gadget_arm64_vorr_8b, (void *) gadget_arm64_vorr_16b},
             {(void *) gadget_arm64_vorn_8b, (void *) gadget_arm64_vorn_16b}},
            {{(void *) gadget_arm64_veor_8b, (void *) gadget_arm64_veor_16b},
             {(void *) gadget_arm64_vbsl_8b, (void *) gadget_arm64_vbsl_16b},
             {(void *) gadget_arm64_vbit_8b, (void *) gadget_arm64_vbit_16b},
             {(void *) gadget_arm64_vbif_8b, (void *) gadget_arm64_vbif_16b}},
        };
        if (u == 0 && size == 2 && rn == rm) { // MOV Vd.T, Vn.T
            extern void gadget_arm64_vspec_vmov64(void), gadget_arm64_vspec_vmov128(void);
            if (gen_arm64_vspec(state, q ? gadget_arm64_vspec_vmov128 : gadget_arm64_vspec_vmov64,
                    arm64_v_off(rd, 0), arm64_v_off(rn, 0)))
                return 1;
        }
        if (gen_arm64_vs3(state, t[u][size][q], q, rd, rn, rm))
            return 1;
        gen(state, (unsigned long) t[u][size][q]);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
        return 1;
    }
    return ARM64_NOT_MINE;
}
