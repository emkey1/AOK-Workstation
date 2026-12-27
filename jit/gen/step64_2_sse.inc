// Part of jit/gen.c, which #includes it here: gen_step64's arms for MOVZX/MOVSX
// from memory, prefetch, the SSE, SSSE3 and SSE4 maps, SSE floating point and
// moves, CMPXCHG/XADD and CMOVcc. Not compiled on its own: arms of gen_step64,
// #included inside its body, so they share its locals (insn, next_ip,
// target_ip, reg, rel8, rel32) and its labels.

    // Native MOVZX/MOVSX reg <- [mem] (0F B6/B7/BE/BF, mod!=3), 32/64-bit dst, no flags.
    // Byte (B6/BE) or word (B7/BF) memory source, zero- (B6/B7) or sign-extended (BE/BF)
    // into the dst register, any width (16 keeps the rest), FS/GS in the meta word.
    // is_signed -> meta bit 40, REX.W -> meta bit 41, 0x66 -> meta bit 42 (free high
    // bits; decode_mem_meta uses only 0-34). LOCK is #UD (below).
    if (!insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.op2 == 0xb6 || insn.op2 == 0xb7 ||
             insn.op2 == 0xbe || insn.op2 == 0xbf)) {
        bool is_byte = (insn.op2 == 0xb6 || insn.op2 == 0xbe);
        bool is_signed = (insn.op2 == 0xbe || insn.op2 == 0xbf);
        unsigned opsize = is_byte ? 8 : 16;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, opsize, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
#if defined(__aarch64__)
        {
            // movzx from [mem] into any register: amd64_smx zx8/zx16.
            unsigned zdst = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned slot;
            unsigned long word;
            if (!is_signed && !insn.operand_size_prefix && !insn.seg_prefix &&
                    (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_smx_gadgets[])(void);
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_smx_gadgets[((is_byte ? 4 : 1) * 16 + zdst) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                gen_amd64_r16_wrote(state, zdst);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        if (is_signed)
            meta |= 1ul << 40;
        if (insn.rex.w)
            meta |= 1ul << 41;
        else if (insn.operand_size_prefix)
            meta |= 1ul << 42;
        amd64_jit_debug("movx-mem ip=%llx op2=%02x meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.op2, meta, disp,
                (unsigned long long) next_ip);
        gen_amd64_sync_for_dst(state, (unsigned) (meta >> AMD64_JIT_MEM_REG_SHIFT) & 0xf);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_movx_mem8(void), gadget_amd64_movx_mem16(void);
        gen(state, (unsigned long) (is_byte
                    ? gadget_amd64_movx_mem8 : gadget_amd64_movx_mem16));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // The 0x66 (16-bit destination) forms come here too, and used to reach
    // nothing at all. The comment on the native mem arm above said they "keep
    // bridging to amd64_jit_movx below", but this arm excluded
    // operand_size_prefix, so 66 0F B6/B7/BE/BF matched no arm, fell to
    // amd64_bridge_step and de-JITted its block -- and amd64_jit_movx would
    // have returned INT_UNDEFINED anyway, because it never consumed 0x66. So
    // movzbw/movsbw worked ONLY through the whole-block interpreter fallback
    // and would have become SIGILL the moment that fallback went away.
    // Measured: `movsbw %al, %ax` and `movzbw %al, %ax` each raise the
    // /proc/ish/amd64_jit fallback count from 0 to 1, and 0F BE was the other
    // 2 of the 16 fallbacks in a plain `cc -O2`. amd64_jit_movx now decodes
    // the prefix and writes a 16-bit destination.
#if defined(__aarch64__)
    // movzx/movsx from ah..bh (no REX, rm 4-7): the high-byte kinds of
    // amd64_mx (zbh, sbh32, sbh64), src = rax..rbx.
    if (!insn.operand_size_prefix && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.op2 == 0xb6 || insn.op2 == 0xbe) && !insn.rex.present &&
            amd64_modrm_rm(insn.modrm) >= 4 &&
            (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR)) {
        extern void (*const amd64_mx_gadgets[])(void);
        unsigned src = amd64_modrm_rm(insn.modrm) - 4, dst = amd64_modrm_reg(insn.modrm);
        unsigned kind = insn.op2 == 0xb6 ? 6 : 7; // no REX: never a 64-bit destination
        next_ip = state->amd64_ip + 1;
        state->amd64_ip = next_ip;
        gen_amd64_ensure_reg_cache(state);
        gen(state, (unsigned long) amd64_mx_gadgets[(kind * 16 + dst) * 16 + src]);
        gen_amd64_mark_reg_cache_dirty(state);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif
    if (!insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode &&
            (insn.op2 == 0xb6 || insn.op2 == 0xb7 ||
             insn.op2 == 0xbe || insn.op2 == 0xbf)) {
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        if (insn.lock_prefix || amd64_modrm_mod(insn.modrm) != 3) {
            // LOCK is #UD; a memory form reaching here has a prefix the decoder
            // cannot place (the arm above takes every other one).
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            if (!insn.lock_prefix) {
                state->amd64_fallback_to_interp = true;
                return false;
            }
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        // Register source, every shape the native arms above leave: amd64_movx_any.
        unsigned raw_rm = amd64_modrm_rm(insn.modrm);
        unsigned src_id = raw_rm | (insn.rex.b ? 8 : 0);
        bool byte_src = insn.op2 == 0xb6 || insn.op2 == 0xbe;
        bool src_hi = byte_src && !insn.rex.present && raw_rm >= 4;
        if (src_hi)
            src_id = raw_rm - 4;
        unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned dst_size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        state->amd64_ip = next_ip;
        amd64_jit_debug("movx-any ip=%llx op2=%02x src=%u hi=%d dst=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip, insn.op2, src_id, src_hi, dst_id, dst_size,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_movx_any(void);
        gen(state, (unsigned long) gadget_amd64_movx_any);
        gen(state, (unsigned long) insn.op2 | ((unsigned long) src_id << 8) |
                ((unsigned long) dst_id << 12) | ((unsigned long) dst_size << 16) |
                (src_hi ? 1ul << 24 : 0ul));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.two_byte_opcode &&
            insn.has_modrm &&
            insn.op2 == 0x18 &&
            (amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0)) <= 3) {
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("prefetch-nop-direct ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // 0F 0D, the other prefetch group: /1 PREFETCHW, which GCC emits for
    // __builtin_prefetch(p, 1) whenever PRFCHW is enabled (-march=broadwell
    // and later, every znver), /0 PREFETCH, /2 PREFETCHWT1, and /3-/7, which
    // run as prefetches too. It raised #UD, so any binary built for a modern
    // target died at its first write prefetch. None of them can fault,
    // whatever the address (camd prefetches NULL and a PROT_NONE page without
    // a signal), and 66/F2/F3/REX change nothing, so the memory form is
    // dropped like 0F 18 above. The register form and LOCK are #UD on
    // hardware; they raise it here the way UD2 does, so the code translated
    // before them is kept rather than handed to the interpreter.
    if (!insn.address_size_prefix &&
            insn.two_byte_opcode &&
            insn.has_modrm &&
            insn.op2 == 0x0d) {
        if (insn.lock_prefix || amd64_modrm_mod(insn.modrm) == 3) {
            state->amd64_ip = state->amd64_orig_ip;
            amd64_jit_debug("prefetch-ud ip=%llx", (unsigned long long) state->amd64_orig_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("prefetch-0d-nop ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // PTEST (66 0F 38 17), CRC32 (F2 0F 38 F0/F1), and the 0F 3A inserts and
    // extracts: PEXTRB/W/D/Q, EXTRACTPS, PINSRB/D/Q, INSERTPS (math.S amd64_s4_*).
    if (!insn.address_size_prefix && !insn.lock_prefix && insn.two_byte_opcode &&
            (insn.op2 == 0x38 || insn.op2 == 0x3a)) {
        byte_t op3 = 0, modrm3 = 0;
        if (tlb_read(tlb, state->amd64_ip, &op3, 1) && tlb_read(tlb, state->amd64_ip + 1, &modrm3, 1)) {
            extern void gadget_amd64_s4_ptest_r(void), gadget_amd64_s4_ptest_m(void),
                    gadget_amd64_s4_crc32_r(void), gadget_amd64_s4_crc32_m(void),
                    gadget_amd64_s4_crc32_soft_r(void), gadget_amd64_s4_crc32_soft_m(void),
                    gadget_amd64_s4_pextrb_r(void), gadget_amd64_s4_pextrb_m(void),
                    gadget_amd64_s4_pextrw_r(void), gadget_amd64_s4_pextrw_m(void),
                    gadget_amd64_s4_pextrd_r(void), gadget_amd64_s4_pextrd_m(void),
                    gadget_amd64_s4_pextrq_r(void), gadget_amd64_s4_pextrq_m(void),
                    gadget_amd64_s4_pinsrb_r(void), gadget_amd64_s4_pinsrb_m(void),
                    gadget_amd64_s4_pinsrd_r(void), gadget_amd64_s4_pinsrd_m(void),
                    gadget_amd64_s4_pinsrq_r(void), gadget_amd64_s4_pinsrq_m(void),
                    gadget_amd64_s4_insertps_r(void), gadget_amd64_s4_insertps_m(void);
            bool reg = amd64_modrm_mod(modrm3) == 3;
            bool p66 = insn.operand_size_prefix && insn.rep_mode == amd64_jit_rep_none;
            unsigned r = amd64_modrm_reg(modrm3) | (insn.rex.r ? 8 : 0), m = amd64_modrm_rm(modrm3) | (insn.rex.b ? 8 : 0);
            void (*g)(void) = NULL;
            int kind = 0;          // 1 ptest, 2 crc32, 3 extract (gpr write), 4 insert (gpr read), 5 insertps
            unsigned size = 128, lane_mask = 0;
            unsigned long extra = 0;
            if (insn.op2 == 0x38 && op3 == 0x17 && p66) {
                g = reg ? gadget_amd64_s4_ptest_r : gadget_amd64_s4_ptest_m; kind = 1;
            } else if (insn.op2 == 0x38 && (op3 == 0xf0 || op3 == 0xf1) && insn.rep_mode == amd64_jit_repnz) {
                unsigned lg = op3 == 0xf0 ? 0 : insn.rex.w ? 3 : insn.operand_size_prefix ? 1 : 2;
                bool soft = !arm64_host_has_crc32;
                g = reg ? (soft ? gadget_amd64_s4_crc32_soft_r : gadget_amd64_s4_crc32_r)
                        : (soft ? gadget_amd64_s4_crc32_soft_m : gadget_amd64_s4_crc32_m);
                kind = 2; size = 8u << lg; extra = lg;
                if (reg && lg == 0 && !insn.rex.present && amd64_modrm_rm(modrm3) >= 4) {
                    m = amd64_modrm_rm(modrm3) - 4;          // AH..BH
                    extra |= 1ul << 2;
                }
            } else if (insn.op2 == 0x3a && p66) {
                switch (op3) {
                case 0x14: g = reg ? gadget_amd64_s4_pextrb_r : gadget_amd64_s4_pextrb_m; kind = 3; size = 8; lane_mask = 15; break;
                case 0x15: g = reg ? gadget_amd64_s4_pextrw_r : gadget_amd64_s4_pextrw_m; kind = 3; size = 16; lane_mask = 7; break;
                case 0x16: case 0x17:
                    if (insn.rex.w && op3 == 0x16) { g = reg ? gadget_amd64_s4_pextrq_r : gadget_amd64_s4_pextrq_m; size = 64; lane_mask = 1; }
                    else { g = reg ? gadget_amd64_s4_pextrd_r : gadget_amd64_s4_pextrd_m; size = 32; lane_mask = 3; }
                    kind = 3; break;
                case 0x20: g = reg ? gadget_amd64_s4_pinsrb_r : gadget_amd64_s4_pinsrb_m; kind = 4; size = 8; lane_mask = 15; break;
                case 0x22:
                    if (insn.rex.w) { g = reg ? gadget_amd64_s4_pinsrq_r : gadget_amd64_s4_pinsrq_m; size = 64; lane_mask = 1; }
                    else { g = reg ? gadget_amd64_s4_pinsrd_r : gadget_amd64_s4_pinsrd_m; size = 32; lane_mask = 3; }
                    kind = 4; break;
                case 0x21: g = reg ? gadget_amd64_s4_insertps_r : gadget_amd64_s4_insertps_m; kind = 5; size = 32; break;
                }
            }
            if (g != NULL) {
                struct amd64_jit_insn m3 = insn;
                m3.modrm = modrm3;
                m3.has_modrm = true;
                state->amd64_ip += 1;           // the decoders start at the ModRM
                unsigned long meta = 0, disp = 0;
                bool ok = reg ? gen_amd64_decode_rm_extent(state, tlb, &m3, &next_ip)
                              : gen_amd64_decode_mem_meta(state, tlb, &m3, size, &meta, &disp, &next_ip);
                uint8_t imm = 0;
                if (ok && insn.op2 == 0x3a) {
                    ok = tlb_read(tlb, next_ip, &imm, 1);
                    next_ip += 1;
                }
                if (!ok) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                state->amd64_ip = next_ip;
                amd64_jit_debug("s4 ip=%llx op2=%02x op3=%02x reg=%d imm=%u next=%llx",
                        (unsigned long long) insn.start_ip, insn.op2, op3, reg, imm, (unsigned long long) next_ip);
                unsigned lane = imm & lane_mask;
                if (reg) {
                    unsigned long packed;
                    if (kind == 1) packed = m | (r << 4);                              // src xmm | dst xmm
                    else if (kind == 2) packed = m | (r << 4) | (extra << 8);          // src gpr | dst gpr | size, hi
                    else if (kind == 3) packed = r | (m << 4) | ((unsigned long) lane << 8);  // xmm (reg) -> gpr (rm)
                    else if (kind == 4) packed = m | (r << 4) | ((unsigned long) lane << 8);  // gpr (rm) -> xmm (reg)
                    else packed = m | (r << 4) | ((unsigned long) imm << 8);            // INSERTPS
                    if (kind == 2 || kind == 3)
                        gen_amd64_flush_reg_cache(state);       // writes a GPR (reads one too)
                    else if (kind == 4)
                        gen_amd64_writeback_reg_cache(state);
                    gen(state, (unsigned long) g);
                    gen(state, packed);
                } else {
                    if (kind == 2)                      // CRC32: writes a GPR
                        gen_amd64_flush_reg_cache(state);
                    else
                        gen_amd64_writeback_reg_cache(state);
                    gen_amd64_flush_rip(state);
                    gen(state, (unsigned long) g);
                    gen(state, meta);
                    gen(state, disp);
                    gen(state, (unsigned long) next_ip);
                    if (kind != 1)
                        gen(state, (unsigned long) (kind == 2 ? extra : kind == 5 ? imm : lane));
                }
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
    }

    // The SSE forms of GFNI (66 0F 38 CF, 66 0F 3A CE/CF), AES (66 0F 38 DB-DF,
    // 66 0F 3A DF) and PCLMULQDQ (66 0F 3A 44): the EVEX table's ops at VL 128
    // with s1 the destination (gen_amd64_evex_at, EVF_SSE)
    if (!insn.address_size_prefix && !insn.lock_prefix && insn.two_byte_opcode && insn.operand_size_prefix &&
            (insn.op2 == 0x38 || insn.op2 == 0x3a) && insn.rep_mode == amd64_jit_rep_none) {
        byte_t op3 = 0, modrm3 = 0;
        unsigned map = insn.op2 == 0x38 ? 2 : 3;
        if (tlb_read(tlb, state->amd64_ip, &op3, 1) && tlb_read(tlb, state->amd64_ip + 1, &modrm3, 1) &&
                sse_via_evex(map, op3)) {
            byte_t p0, p1, p2;
            vex_to_evex(insn.rex.r, insn.rex.x, insn.rex.b, map, map == 3, sse_via_evex_unary(map, op3) ? 0 :
                    amd64_modrm_reg(modrm3) | (insn.rex.r ? 8u : 0u), false, 1, &p0, &p1, &p2);
            int r = gen_amd64_evex_at(state, tlb, &insn, p0, p1, p2, op3, modrm3, state->amd64_ip + 1, EVF_SSE);
            if (r >= 0)
                return r;
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
    }

    // SSSE3 / SSE4.1 / SSE4.2 integer ops of the 0F 38 map (math.S amd64_vi_*):
    // XMM with 66, MMX without (the SSSE3 ones). The map is not in the ModRM
    // table, so amd64_ip points at op3 and the ModRM follows it.
    if (!insn.address_size_prefix && !insn.lock_prefix && insn.two_byte_opcode && insn.op2 == 0x38 &&
            insn.rep_mode == amd64_jit_rep_none) {
        byte_t op3 = 0, modrm3 = 0;
        if (tlb_read(tlb, state->amd64_ip, &op3, 1) && tlb_read(tlb, state->amd64_ip + 1, &modrm3, 1)) {
#define V38_BOTH(X) X(0x00, pshufb) X(0x01, phaddw) X(0x02, phaddd) X(0x03, phaddsw) X(0x04, pmaddubsw) \
        X(0x05, phsubw) X(0x06, phsubd) X(0x07, phsubsw) X(0x08, psignb) X(0x09, psignw) X(0x0a, psignd) \
        X(0x0b, pmulhrsw) X(0x1c, pabsb) X(0x1d, pabsw) X(0x1e, pabsd)
#define V38_XMM(X) X(0x10, pblendvb) X(0x14, blendvps) X(0x15, blendvpd) X(0x28, pmuldq) X(0x29, pcmpeqq) \
        X(0x2b, packusdw) X(0x37, pcmpgtq) X(0x38, pminsb) X(0x39, pminsd) X(0x3a, pminuw) X(0x3b, pminud) \
        X(0x3c, pmaxsb) X(0x3d, pmaxsd) X(0x3e, pmaxuw) X(0x3f, pmaxud) X(0x40, pmulld) X(0x41, phminposuw) \
        X(0x20, pmovsxbw) X(0x21, pmovsxbd) X(0x22, pmovsxbq) X(0x23, pmovsxwd) X(0x24, pmovsxwq) X(0x25, pmovsxdq) \
        X(0x30, pmovzxbw) X(0x31, pmovzxbd) X(0x32, pmovzxbq) X(0x33, pmovzxwd) X(0x34, pmovzxwq) X(0x35, pmovzxdq)
// (the SHA ones: XMM with no prefix)
#define V38_SHA(X) X(0xc8, sha1nexte) X(0xc9, sha1msg1) X(0xca, sha1msg2) X(0xcb, sha256rnds2) \
        X(0xcc, sha256msg1) X(0xcd, sha256msg2)
#define D4(op, n) extern void gadget_amd64_vi_##n##_xr(void), gadget_amd64_vi_##n##_xm(void), \
        gadget_amd64_vi_##n##_mr(void), gadget_amd64_vi_##n##_mm(void);
#define D2(op, n) extern void gadget_amd64_vi_##n##_xr(void), gadget_amd64_vi_##n##_xm(void);
            V38_BOTH(D4) V38_XMM(D2) V38_SHA(D2)
#define R4(op, n) {op, {gadget_amd64_vi_##n##_xr, gadget_amd64_vi_##n##_xm, gadget_amd64_vi_##n##_mr, gadget_amd64_vi_##n##_mm}},
#define R2(op, n) {op, {gadget_amd64_vi_##n##_xr, gadget_amd64_vi_##n##_xm, NULL, NULL}},
            static const struct { uint8_t op3; void (*g[4])(void); } t38[] = { V38_BOTH(R4) V38_XMM(R2) },
                    tsha[] = { V38_SHA(R2) };
#undef V38_BOTH
#undef V38_XMM
#undef V38_SHA
#undef D4
#undef D2
#undef R4
#undef R2
            extern void gadget_amd64_xm_load128(void);
            bool xmm = insn.operand_size_prefix, reg = amd64_modrm_mod(modrm3) == 3;
            void (*g)(void) = NULL;
            for (unsigned i = 0; i < sizeof t38 / sizeof t38[0]; i++)
                if (t38[i].op3 == op3)
                    g = t38[i].g[(xmm ? 0 : 2) + (reg ? 0 : 1)];
            bool sha = !xmm && op3 >= 0xc8 && op3 <= 0xcd;
            if (sha) {
                g = tsha[op3 - 0xc8].g[reg ? 0 : 1];
                xmm = true;
            }
            unsigned vb = xmm ? 16 : 8;
            bool movx = op3 >= 0x20 && op3 <= 0x35 && (op3 & 0xf) <= 5;
            if (movx)
                vb = (op3 & 0xf) == 0 || (op3 & 0xf) == 3 || (op3 & 0xf) == 5 ? 8 : (op3 & 0xf) == 2 ? 2 : 4;
            if (op3 == 0x2a && xmm && !reg)
                g = gadget_amd64_xm_load128;     // MOVNTDQA: an aligned load
            if (g != NULL) {
                struct amd64_jit_insn m3 = insn;
                m3.modrm = modrm3;
                m3.has_modrm = true;
                guest_addr_t at = state->amd64_ip;
                state->amd64_ip = at + 1;        // the decoders start at the ModRM
                unsigned long meta = 0, disp = 0;
                bool ok = reg ? gen_amd64_decode_rm_extent(state, tlb, &m3, &next_ip)
                              : gen_amd64_decode_mem_meta(state, tlb, &m3, vb * 8, &meta, &disp, &next_ip);
                if (!ok) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                if (sha)
                    meta |= AMD64_JIT_MEM_ALIGN16;
                state->amd64_ip = next_ip;
                amd64_jit_debug("v38 ip=%llx op3=%02x xmm=%d reg=%d next=%llx",
                        (unsigned long long) insn.start_ip, op3, xmm, reg, (unsigned long long) next_ip);
                if (reg) {
                    unsigned dst = amd64_modrm_reg(modrm3), src = amd64_modrm_rm(modrm3);
                    if (xmm) {
                        dst |= insn.rex.r ? 8 : 0;
                        src |= insn.rex.b ? 8 : 0;
                    }
                    gen(state, (unsigned long) g);
                    gen(state, (unsigned long) src | ((unsigned long) dst << 4));
                } else {
                    gen_amd64_flush_reg_cache(state);
                    gen_amd64_flush_rip(state);
                    gen(state, (unsigned long) g);
                    gen(state, meta);
                    gen(state, disp);
                    gen(state, (unsigned long) next_ip);
                }
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
    }

    // The 0F 3A immediate ops with gadgets (math.S amd64_v3a_*): PALIGNR (66 XMM,
    // or MMX), PBLENDW, BLENDPS, BLENDPD, MPSADBW. An m128 operand must be
    // 16-byte aligned (decode_mem_meta exempts the whole 0F 3A map for the
    // string compares, so the bit is set here).
    if (!insn.address_size_prefix && !insn.lock_prefix && insn.two_byte_opcode && insn.op2 == 0x3a &&
            insn.rep_mode == amd64_jit_rep_none) {
        byte_t op3 = 0, modrm3 = 0;
        if (tlb_read(tlb, state->amd64_ip, &op3, 1) && tlb_read(tlb, state->amd64_ip + 1, &modrm3, 1)) {
            extern void gadget_amd64_v3a_palignr_xr(void), gadget_amd64_v3a_palignr_xm(void),
                    gadget_amd64_v3a_palignr_mr(void), gadget_amd64_v3a_palignr_mm(void),
                    gadget_amd64_v3a_pblendw_xr(void), gadget_amd64_v3a_pblendw_xm(void),
                    gadget_amd64_v3a_blendps_xr(void), gadget_amd64_v3a_blendps_xm(void),
                    gadget_amd64_v3a_blendpd_xr(void), gadget_amd64_v3a_blendpd_xm(void),
                    gadget_amd64_v3a_mpsadbw_xr(void), gadget_amd64_v3a_mpsadbw_xm(void);
            bool xmm = insn.operand_size_prefix, reg = amd64_modrm_mod(modrm3) == 3;
            void (*g)(void) = NULL;
            unsigned msize = xmm ? 128 : 64;
            bool strcmp_op = false;
            if (op3 == 0x0f)
                g = xmm ? (reg ? gadget_amd64_v3a_palignr_xr : gadget_amd64_v3a_palignr_xm)
                        : (reg ? gadget_amd64_v3a_palignr_mr : gadget_amd64_v3a_palignr_mm);
            else if (xmm && op3 == 0x0e) g = reg ? gadget_amd64_v3a_pblendw_xr : gadget_amd64_v3a_pblendw_xm;
            else if (xmm && op3 == 0x0c) g = reg ? gadget_amd64_v3a_blendps_xr : gadget_amd64_v3a_blendps_xm;
            else if (xmm && op3 == 0x0d) g = reg ? gadget_amd64_v3a_blendpd_xr : gadget_amd64_v3a_blendpd_xm;
            else if (!xmm && op3 == 0xcc) {          // SHA1RNDS4: XMM with no prefix
                extern void gadget_amd64_v3a_sha1rnds4_xr(void), gadget_amd64_v3a_sha1rnds4_xm(void);
                g = reg ? gadget_amd64_v3a_sha1rnds4_xr : gadget_amd64_v3a_sha1rnds4_xm;
                xmm = true;
                msize = 128;
            }
            else if (xmm && op3 == 0x42) g = reg ? gadget_amd64_v3a_mpsadbw_xr : gadget_amd64_v3a_mpsadbw_xm;
            else if (xmm && op3 >= 0x08 && op3 <= 0x0b) {
                extern void gadget_amd64_xf_roundps_r(void), gadget_amd64_xf_roundps_m(void),
                        gadget_amd64_xf_roundpd_r(void), gadget_amd64_xf_roundpd_m(void),
                        gadget_amd64_xf_roundss_r(void), gadget_amd64_xf_roundss_m(void),
                        gadget_amd64_xf_roundsd_r(void), gadget_amd64_xf_roundsd_m(void);
                static void (* const rt[4][2])(void) = {{gadget_amd64_xf_roundps_r, gadget_amd64_xf_roundps_m},
                    {gadget_amd64_xf_roundpd_r, gadget_amd64_xf_roundpd_m}, {gadget_amd64_xf_roundss_r, gadget_amd64_xf_roundss_m},
                    {gadget_amd64_xf_roundsd_r, gadget_amd64_xf_roundsd_m}};
                g = rt[op3 - 8][!reg];
                if (op3 >= 0x0a)
                    msize = op3 == 0x0a ? 32 : 64;    // the scalar forms read m32 / m64, no alignment
            } else if (xmm && op3 >= 0x60 && op3 <= 0x63) {
                extern void gadget_amd64_pcmpestrm_r(void), gadget_amd64_pcmpestrm_m(void),
                        gadget_amd64_pcmpestri_r(void), gadget_amd64_pcmpestri_m(void),
                        gadget_amd64_pcmpistrm_r(void), gadget_amd64_pcmpistrm_m(void),
                        gadget_amd64_pcmpistri_r(void), gadget_amd64_pcmpistri_m(void);
                static void (* const st[4][2])(void) = {{gadget_amd64_pcmpestrm_r, gadget_amd64_pcmpestrm_m},
                    {gadget_amd64_pcmpestri_r, gadget_amd64_pcmpestri_m}, {gadget_amd64_pcmpistrm_r, gadget_amd64_pcmpistrm_m},
                    {gadget_amd64_pcmpistri_r, gadget_amd64_pcmpistri_m}};
                g = st[op3 - 0x60][!reg];
                strcmp_op = true;               // reads RAX/RDX, writes RCX or XMM0 and the flags; no alignment
            } else if (xmm && (op3 == 0x40 || op3 == 0x41)) {
                extern void gadget_amd64_xf_dpps_r(void), gadget_amd64_xf_dpps_m(void),
                        gadget_amd64_xf_dppd_r(void), gadget_amd64_xf_dppd_m(void);
                g = op3 == 0x40 ? (reg ? gadget_amd64_xf_dpps_r : gadget_amd64_xf_dpps_m)
                                : (reg ? gadget_amd64_xf_dppd_r : gadget_amd64_xf_dppd_m);
            }
            if (g != NULL) {
                struct amd64_jit_insn m3 = insn;
                m3.modrm = modrm3;
                m3.has_modrm = true;
                guest_addr_t at = state->amd64_ip;
                state->amd64_ip = at + 1;
                unsigned long meta = 0, disp = 0;
                bool ok = reg ? gen_amd64_decode_rm_extent(state, tlb, &m3, &next_ip)
                              : gen_amd64_decode_mem_meta(state, tlb, &m3, msize, &meta, &disp, &next_ip);
                uint8_t imm = 0;
                if (ok)
                    ok = tlb_read(tlb, next_ip, &imm, 1);
                if (!ok) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                next_ip += 1;
                state->amd64_ip = next_ip;
                unsigned long imm_word = imm;
                amd64_jit_debug("v3a ip=%llx op3=%02x xmm=%d reg=%d imm=%u next=%llx",
                        (unsigned long long) insn.start_ip, op3, xmm, reg, imm, (unsigned long long) next_ip);
                if (reg) {
                    unsigned dst = amd64_modrm_reg(modrm3), src = amd64_modrm_rm(modrm3);
                    if (xmm) {
                        dst |= insn.rex.r ? 8 : 0;
                        src |= insn.rex.b ? 8 : 0;
                    }
                    if (strcmp_op) {
                        gen_amd64_flush_reg_cache(state);
                        gen(state, (unsigned long) g);
                        gen(state, (unsigned long) src | ((unsigned long) dst << 4) |
                                (insn.rex.w ? 1ul << 8 : 0) | ((unsigned long) imm << 16));
                        gen_amd64_defer_rip(state, next_ip);
                        return true;
                    }
                    gen(state, (unsigned long) g);
                    gen(state, (unsigned long) src | ((unsigned long) dst << 4) | ((unsigned long) imm << 8));
                } else {
                    if (strcmp_op)
                        imm_word = imm | (insn.rex.w ? 1ul << 8 : 0);
                    else if (msize == 128)
                        meta |= AMD64_JIT_MEM_ALIGN16;
                    if (strcmp_op)
                        gen_amd64_flush_reg_cache(state);   // writes RCX
                    else
                        gen_amd64_writeback_reg_cache(state);
                    gen_amd64_flush_rip(state);
                    gen(state, (unsigned long) g);
                    gen(state, meta);
                    gen(state, disp);
                    gen(state, (unsigned long) next_ip);
                    gen(state, imm_word);
                }
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
    }

    // SSE floating point, exact to x86 (math.S amd64_xf_*): ADD SUB MUL DIV
    // MIN MAX SQRT CMPcc for ps/pd/ss/sd, (U)COMISS/SD, ADDSUB, HADD, HSUB --
    // ahead of every older float arm. The prefix picks the form: none ps,
    // 66 pd, F3 ss, F2 sd (ADDSUB/HADD/HSUB: 66 pd, F2 ps).
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            (insn.op2 == 0x51 || insn.op2 == 0x58 || insn.op2 == 0x59 || (insn.op2 >= 0x5c && insn.op2 <= 0x5f) ||
             insn.op2 == 0xc2 || insn.op2 == 0x2e || insn.op2 == 0x2f || insn.op2 == 0xd0 ||
             insn.op2 == 0x7c || insn.op2 == 0x7d)) {
#define XF4(n) extern void gadget_amd64_xf_##n##ps_r(void), gadget_amd64_xf_##n##ps_m(void), \
        gadget_amd64_xf_##n##pd_r(void), gadget_amd64_xf_##n##pd_m(void), \
        gadget_amd64_xf_##n##ss_r(void), gadget_amd64_xf_##n##ss_m(void), \
        gadget_amd64_xf_##n##sd_r(void), gadget_amd64_xf_##n##sd_m(void);
        XF4(add) XF4(sub) XF4(mul) XF4(div) XF4(min) XF4(max) XF4(sqrt) XF4(cmp)
#undef XF4
#define XF2(n) extern void gadget_amd64_xf_##n##_r(void), gadget_amd64_xf_##n##_m(void);
        XF2(comiss) XF2(ucomiss) XF2(comisd) XF2(ucomisd) XF2(addsubps) XF2(addsubpd)
        XF2(haddps) XF2(haddpd) XF2(hsubps) XF2(hsubpd)
#undef XF2
#define XROW(n) {{gadget_amd64_xf_##n##ps_r, gadget_amd64_xf_##n##ps_m}, {gadget_amd64_xf_##n##pd_r, gadget_amd64_xf_##n##pd_m}, \
        {gadget_amd64_xf_##n##ss_r, gadget_amd64_xf_##n##ss_m}, {gadget_amd64_xf_##n##sd_r, gadget_amd64_xf_##n##sd_m}}
        static void (* const arith[8][4][2])(void) = {
            XROW(sqrt), XROW(add), XROW(mul), XROW(sub), XROW(min), XROW(div), XROW(max), XROW(cmp) };
#undef XROW
        // form: 0 ps, 1 pd, 2 ss, 3 sd
        int form = insn.rep_mode == amd64_jit_repz ? 2 : insn.rep_mode == amd64_jit_repnz ? 3
                 : insn.operand_size_prefix ? 1 : 0;
        void (*g[2])(void) = {NULL, NULL};
        unsigned vb = form == 2 ? 4 : form == 3 ? 8 : 16;
        bool has_imm = insn.op2 == 0xc2;
        if (insn.op2 == 0x51 || insn.op2 == 0x58 || insn.op2 == 0x59 ||
                (insn.op2 >= 0x5c && insn.op2 <= 0x5f) || insn.op2 == 0xc2) {
            int row = insn.op2 == 0x51 ? 0 : insn.op2 == 0x58 ? 1 : insn.op2 == 0x59 ? 2 : insn.op2 == 0x5c ? 3
                    : insn.op2 == 0x5d ? 4 : insn.op2 == 0x5e ? 5 : insn.op2 == 0x5f ? 6 : 7;
            g[0] = arith[row][form][0];
            g[1] = arith[row][form][1];
        } else if ((insn.op2 == 0x2e || insn.op2 == 0x2f) && insn.rep_mode == amd64_jit_rep_none) {
            bool d = insn.operand_size_prefix, q = insn.op2 == 0x2e;
            g[0] = d ? (q ? gadget_amd64_xf_ucomisd_r : gadget_amd64_xf_comisd_r) : (q ? gadget_amd64_xf_ucomiss_r : gadget_amd64_xf_comiss_r);
            g[1] = d ? (q ? gadget_amd64_xf_ucomisd_m : gadget_amd64_xf_comisd_m) : (q ? gadget_amd64_xf_ucomiss_m : gadget_amd64_xf_comiss_m);
            vb = d ? 8 : 4;
        } else if ((insn.op2 == 0x2e || insn.op2 == 0x2f)) {
            g[0] = g[1] = (void (*)(void)) 1;    // F2/F3 (U)COMIS: #UD below
        } else if (form == 1 || form == 3) {      // D0 7C 7D: 66 pd, F2 ps
            bool d = form == 1;
            if (insn.op2 == 0xd0) { g[0] = d ? gadget_amd64_xf_addsubpd_r : gadget_amd64_xf_addsubps_r; g[1] = d ? gadget_amd64_xf_addsubpd_m : gadget_amd64_xf_addsubps_m; }
            else if (insn.op2 == 0x7c) { g[0] = d ? gadget_amd64_xf_haddpd_r : gadget_amd64_xf_haddps_r; g[1] = d ? gadget_amd64_xf_haddpd_m : gadget_amd64_xf_haddps_m; }
            else { g[0] = d ? gadget_amd64_xf_hsubpd_r : gadget_amd64_xf_hsubps_r; g[1] = d ? gadget_amd64_xf_hsubpd_m : gadget_amd64_xf_hsubps_m; }
            vb = 16;
        } else {
            g[0] = g[1] = (void (*)(void)) 1;    // D0 7C 7D without 66 or F2: #UD below
        }
        if (g[0] != NULL && (insn.lock_prefix || (insn.operand_size_prefix && insn.rep_mode != amd64_jit_rep_none) ||
                g[0] == (void (*)(void)) 1)) {
            // #UD (LOCK; 66 with F2/F3 is not one of these)
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        if (g[0] != NULL) {
            bool reg = amd64_modrm_mod(insn.modrm) == 3;
            unsigned long meta = 0, disp = 0;
            if (reg ? !gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)
                    : !gen_amd64_decode_mem_meta(state, tlb, &insn, vb * 8, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            uint8_t imm = 0;
            if (has_imm) {
                if (!tlb_read(tlb, next_ip, &imm, sizeof(imm))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                next_ip += sizeof(imm);
            }
            state->amd64_ip = next_ip;
            unsigned dst = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            amd64_jit_debug("xf ip=%llx op2=%02x form=%d reg=%d imm=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.op2, form, reg, imm, (unsigned long long) next_ip);
            if (reg) {
                unsigned src = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
                // two scalar add/sub/mul in a row: one gadget (gen.c gen_xf_pair)
                if (has_imm || !gen_xf_pair(state, g[0], src | (dst << 4),
                        amd64_jit_fuse_mask() & JIT_FUSE_AMD64_SSEPAIR)) {
                    gen(state, (unsigned long) g[0]);
                    gen(state, (unsigned long) src | ((unsigned long) dst << 4) | ((unsigned long) imm << 8));
                }
                if (insn.op2 == 0x2e || insn.op2 == 0x2f) {
                    state->x86_fuse_op = 9;     // (u)comis + jcc (gen_amd64_try_fuse_jcc)
                    state->x86_fuse_end = state->size;
                }
            } else {
                gen_amd64_writeback_reg_cache(state);
                gen_amd64_flush_rip(state);
                gen(state, (unsigned long) g[1]);
                gen(state, meta);
                gen(state, disp);
                gen(state, (unsigned long) next_ip);
                gen(state, (unsigned long) imm);
                if (!has_imm)
                    gen_xf_pair_note_mem(state, g[0], amd64_jit_fuse_mask() & JIT_FUSE_AMD64_SSEPAIR);
                if (insn.op2 == 0x2e || insn.op2 == 0x2f) {
                    state->x86_fuse_op = 10;    // its memory form
                    state->x86_fuse_end = state->size;
                }
            }
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }

    // The rest of SSE floating point: conversions (5A 5B E6 2A 2C 2D), RCP and
    // RSQRT, MOVMSK, the logic ops and unpacks (bitwise: the integer gadgets),
    // the 64-bit-half moves and MOVSLDUP/MOVSHDUP/MOVDDUP (math.S amd64_xf_*,
    // amd64_vi_*).
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            (insn.op2 == 0x5a || insn.op2 == 0x5b || insn.op2 == 0xe6 || insn.op2 == 0x2a ||
             insn.op2 == 0x2c || insn.op2 == 0x2d || insn.op2 == 0x52 || insn.op2 == 0x53 ||
             insn.op2 == 0x50 || (insn.op2 >= 0x54 && insn.op2 <= 0x57) || insn.op2 == 0x14 ||
             insn.op2 == 0x15 || (insn.op2 >= 0x12 && insn.op2 <= 0x13) || (insn.op2 >= 0x16 && insn.op2 <= 0x17))) {
#define G2(n) extern void gadget_amd64_xf_##n##_r(void), gadget_amd64_xf_##n##_m(void);
        G2(cvtps2pd) G2(cvtpd2ps) G2(cvtss2sd) G2(cvtsd2ss) G2(cvtdq2ps) G2(cvtdq2pd)
        G2(cvtps2dq) G2(cvttps2dq) G2(cvtpd2dq) G2(cvttpd2dq)
        G2(cvtss2si32) G2(cvtss2si64) G2(cvttss2si32) G2(cvttss2si64)
        G2(cvtsd2si32) G2(cvtsd2si64) G2(cvttsd2si32) G2(cvttsd2si64)
        G2(cvtpi2ps) G2(cvtpi2pd) G2(cvtps2pi) G2(cvttps2pi) G2(cvtpd2pi) G2(cvttpd2pi)
        G2(rcpps) G2(rcpss) G2(rsqrtps) G2(rsqrtss) G2(movsldup) G2(movshdup) G2(movddup)
#undef G2
        extern void gadget_amd64_xf_cvtsi2ss_r(void), gadget_amd64_xf_cvtsi2ss_m4(void), gadget_amd64_xf_cvtsi2ss_m8(void),
                gadget_amd64_xf_cvtsi2sd_r(void), gadget_amd64_xf_cvtsi2sd_m4(void), gadget_amd64_xf_cvtsi2sd_m8(void),
                gadget_amd64_xf_movmskps(void), gadget_amd64_xf_movmskpd(void),
                gadget_amd64_xf_movlps_m(void), gadget_amd64_xf_movhps_m(void),
                gadget_amd64_xf_movlps_st_m(void), gadget_amd64_xf_movhps_st_m(void),
                gadget_amd64_vi_pand_xr(void), gadget_amd64_vi_pand_xm(void), gadget_amd64_vi_pandn_xr(void),
                gadget_amd64_vi_pandn_xm(void), gadget_amd64_vi_por_xr(void), gadget_amd64_vi_por_xm(void),
                gadget_amd64_vi_pxor_xr(void), gadget_amd64_vi_pxor_xm(void),
                gadget_amd64_vi_punpckldq_xr(void), gadget_amd64_vi_punpckldq_xm(void),
                gadget_amd64_vi_punpckhdq_xr(void), gadget_amd64_vi_punpckhdq_xm(void),
                gadget_amd64_vi_punpcklqdq_xr(void), gadget_amd64_vi_punpcklqdq_xm(void),
                gadget_amd64_vi_punpckhqdq_xr(void), gadget_amd64_vi_punpckhqdq_xm(void);
        // pf: 0 none, 1 66, 2 F3, 3 F2 (66 with F2/F3 is not one of these)
        int pf = insn.rep_mode == amd64_jit_repz ? 2 : insn.rep_mode == amd64_jit_repnz ? 3
               : insn.operand_size_prefix ? 1 : 0;
        bool bad_mix = insn.operand_size_prefix && insn.rep_mode != amd64_jit_rep_none;
        bool reg = amd64_modrm_mod(insn.modrm) == 3;
        unsigned r = amd64_modrm_reg(insn.modrm), m = amd64_modrm_rm(insn.modrm);
        unsigned xr = r | (insn.rex.r ? 8 : 0), xm = m | (insn.rex.b ? 8 : 0);
        void (*gr)(void) = NULL, (*gm)(void) = NULL;
        unsigned vb = 16;
        // operand kinds for the packing: 0 xmm<-xmm, 1 xmm<-mm, 2 mm<-xmm, 3 xmm<-gpr, 4 gpr<-xmm
        int ok = 0;
        unsigned long extra = 0;
        bool mem_only = false, reg_only = false, ud = bad_mix;
        unsigned op2 = insn.op2;
        if (op2 == 0x5a) {
            static void (* const t[4][2])(void) = {{gadget_amd64_xf_cvtps2pd_r, gadget_amd64_xf_cvtps2pd_m},
                {gadget_amd64_xf_cvtpd2ps_r, gadget_amd64_xf_cvtpd2ps_m}, {gadget_amd64_xf_cvtss2sd_r, gadget_amd64_xf_cvtss2sd_m},
                {gadget_amd64_xf_cvtsd2ss_r, gadget_amd64_xf_cvtsd2ss_m}};
            gr = t[pf][0]; gm = t[pf][1]; vb = pf == 0 ? 8 : pf == 1 ? 16 : pf == 2 ? 4 : 8;
        } else if (op2 == 0x5b) {
            if (pf == 3) ud = true;
            else { gr = pf == 0 ? gadget_amd64_xf_cvtdq2ps_r : pf == 1 ? gadget_amd64_xf_cvtps2dq_r : gadget_amd64_xf_cvttps2dq_r;
                   gm = pf == 0 ? gadget_amd64_xf_cvtdq2ps_m : pf == 1 ? gadget_amd64_xf_cvtps2dq_m : gadget_amd64_xf_cvttps2dq_m; }
        } else if (op2 == 0xe6) {
            if (pf == 0) ud = true;
            else { gr = pf == 1 ? gadget_amd64_xf_cvttpd2dq_r : pf == 2 ? gadget_amd64_xf_cvtdq2pd_r : gadget_amd64_xf_cvtpd2dq_r;
                   gm = pf == 1 ? gadget_amd64_xf_cvttpd2dq_m : pf == 2 ? gadget_amd64_xf_cvtdq2pd_m : gadget_amd64_xf_cvtpd2dq_m;
                   vb = pf == 2 ? 8 : 16; }
        } else if (op2 == 0x2a) {
            if (pf <= 1) { gr = pf ? gadget_amd64_xf_cvtpi2pd_r : gadget_amd64_xf_cvtpi2ps_r;
                           gm = pf ? gadget_amd64_xf_cvtpi2pd_m : gadget_amd64_xf_cvtpi2ps_m; vb = 8; ok = 1; }
            else { bool d = pf == 3;
                   gr = d ? gadget_amd64_xf_cvtsi2sd_r : gadget_amd64_xf_cvtsi2ss_r;
                   gm = insn.rex.w ? (d ? gadget_amd64_xf_cvtsi2sd_m8 : gadget_amd64_xf_cvtsi2ss_m8)
                                   : (d ? gadget_amd64_xf_cvtsi2sd_m4 : gadget_amd64_xf_cvtsi2ss_m4);
                   vb = insn.rex.w ? 8 : 4; ok = 3; extra = insn.rex.w ? 1ul << 8 : 0; }
        } else if (op2 == 0x2c || op2 == 0x2d) {
            bool t = op2 == 0x2c;
            if (pf <= 1) {
                bool d = pf == 1;
                gr = d ? (t ? gadget_amd64_xf_cvttpd2pi_r : gadget_amd64_xf_cvtpd2pi_r) : (t ? gadget_amd64_xf_cvttps2pi_r : gadget_amd64_xf_cvtps2pi_r);
                gm = d ? (t ? gadget_amd64_xf_cvttpd2pi_m : gadget_amd64_xf_cvtpd2pi_m) : (t ? gadget_amd64_xf_cvttps2pi_m : gadget_amd64_xf_cvtps2pi_m);
                vb = d ? 16 : 8; ok = 2;
            } else {
                bool d = pf == 3, w = insn.rex.w;
                static void (* const c[2][2][2][2])(void) = {   // [d][t][w][r/m]
                    {{{gadget_amd64_xf_cvtss2si32_r, gadget_amd64_xf_cvtss2si32_m}, {gadget_amd64_xf_cvtss2si64_r, gadget_amd64_xf_cvtss2si64_m}},
                     {{gadget_amd64_xf_cvttss2si32_r, gadget_amd64_xf_cvttss2si32_m}, {gadget_amd64_xf_cvttss2si64_r, gadget_amd64_xf_cvttss2si64_m}}},
                    {{{gadget_amd64_xf_cvtsd2si32_r, gadget_amd64_xf_cvtsd2si32_m}, {gadget_amd64_xf_cvtsd2si64_r, gadget_amd64_xf_cvtsd2si64_m}},
                     {{gadget_amd64_xf_cvttsd2si32_r, gadget_amd64_xf_cvttsd2si32_m}, {gadget_amd64_xf_cvttsd2si64_r, gadget_amd64_xf_cvttsd2si64_m}}}};
                gr = c[d][t][w][0]; gm = c[d][t][w][1]; vb = d ? 8 : 4; ok = 4;
            }
        } else if (op2 == 0x52 || op2 == 0x53) {
            bool rs = op2 == 0x52;
            if (pf == 0) { gr = rs ? gadget_amd64_xf_rsqrtps_r : gadget_amd64_xf_rcpps_r; gm = rs ? gadget_amd64_xf_rsqrtps_m : gadget_amd64_xf_rcpps_m; }
            else if (pf == 2) { gr = rs ? gadget_amd64_xf_rsqrtss_r : gadget_amd64_xf_rcpss_r; gm = rs ? gadget_amd64_xf_rsqrtss_m : gadget_amd64_xf_rcpss_m; vb = 4; }
            else ud = true;
        } else if (op2 == 0x50) {
            if (pf <= 1 && reg) { gr = pf ? gadget_amd64_xf_movmskpd : gadget_amd64_xf_movmskps; ok = 4; reg_only = true; }
            else ud = true;
        } else if (op2 >= 0x54 && op2 <= 0x57) {
            if (pf <= 1) {
                static void (* const lg[4][2])(void) = {{gadget_amd64_vi_pand_xr, gadget_amd64_vi_pand_xm},
                    {gadget_amd64_vi_pandn_xr, gadget_amd64_vi_pandn_xm}, {gadget_amd64_vi_por_xr, gadget_amd64_vi_por_xm},
                    {gadget_amd64_vi_pxor_xr, gadget_amd64_vi_pxor_xm}};
                gr = lg[op2 - 0x54][0]; gm = lg[op2 - 0x54][1];
            } else ud = true;
        } else if (op2 == 0x14 || op2 == 0x15) {
            if (pf <= 1) {
                bool hi = op2 == 0x15;
                gr = pf ? (hi ? gadget_amd64_vi_punpckhqdq_xr : gadget_amd64_vi_punpcklqdq_xr) : (hi ? gadget_amd64_vi_punpckhdq_xr : gadget_amd64_vi_punpckldq_xr);
                gm = pf ? (hi ? gadget_amd64_vi_punpckhqdq_xm : gadget_amd64_vi_punpcklqdq_xm) : (hi ? gadget_amd64_vi_punpckhdq_xm : gadget_amd64_vi_punpckldq_xm);
            } else ud = true;
        } else if (op2 == 0x12 || op2 == 0x16) {
            bool hi = op2 == 0x16;
            if (pf <= 1) {
                if (!reg) { gm = hi ? gadget_amd64_xf_movhps_m : gadget_amd64_xf_movlps_m; vb = 8; mem_only = true; }
                // the register forms (MOVHLPS/MOVLHPS; 66 is #UD) keep their arm below
            } else if (pf == 2) { gr = hi ? gadget_amd64_xf_movshdup_r : gadget_amd64_xf_movsldup_r; gm = hi ? gadget_amd64_xf_movshdup_m : gadget_amd64_xf_movsldup_m; }
            else if (!hi) { gr = gadget_amd64_xf_movddup_r; gm = gadget_amd64_xf_movddup_m; vb = 8; }
            else ud = true;
        } else if (op2 == 0x13 || op2 == 0x17) {
            if (pf <= 1 && !reg) { gm = op2 == 0x17 ? gadget_amd64_xf_movhps_st_m : gadget_amd64_xf_movlps_st_m; vb = 8; mem_only = true; }
            else ud = true;
        }
        if (ud || insn.lock_prefix || (mem_only && reg) || (reg_only && !reg)) {
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        if (reg ? gr != NULL : gm != NULL) {
            unsigned long meta = 0, disp = 0;
            if (reg ? !gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)
                    : !gen_amd64_decode_mem_meta(state, tlb, &insn, vb * 8, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("xc ip=%llx op2=%02x pf=%d reg=%d next=%llx",
                    (unsigned long long) insn.start_ip, op2, pf, reg, (unsigned long long) next_ip);
            if (reg) {
                unsigned long packed;
                switch (ok) {
                case 1: packed = (m & 7) | ((unsigned long) xr << 4); break;           // xmm <- mm
                case 2: packed = xm | ((unsigned long) (r & 7) << 4); break;          // mm <- xmm
                case 3: packed = xm | ((unsigned long) xr << 4) | extra;               // xmm <- gpr (rm)
                        gen_amd64_writeback_reg_cache(state); break;
                case 4: packed = xm | ((unsigned long) xr << 4);                       // gpr (reg) <- xmm
                        gen_amd64_sync_for_dst(state, xr); break;
                default: packed = xm | ((unsigned long) xr << 4); break;
                }
                gen(state, (unsigned long) gr);
                gen(state, packed);
            } else {
                if (ok == 4)                               // a GPR, from memory
                    gen_amd64_sync_for_dst(state, xr);
                else
                    gen_amd64_writeback_reg_cache(state);
                gen_amd64_flush_rip(state);
                gen(state, (unsigned long) gm);
                gen(state, meta);
                gen(state, disp);
                gen(state, (unsigned long) next_ip);
                // vi gadgets (the logic ops and unpacks) take three words, xf gadgets four
                if (!(op2 >= 0x54 && op2 <= 0x57) && op2 != 0x14 && op2 != 0x15)
                    gen(state, 0);
            }
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }

    // SSE data moves, every prefix and segment (math.S amd64_xm_*): MOVUPS/UPD
    // MOVAPS/APD (10 11 28 29), MOVSS/MOVSD (F3/F2 10 11), MOVDQA/MOVDQU (66/F3
    // 6F 7F), MOVD/MOVQ (66 6E 7E, F3 7E, 66 D6), LDDQU (F2 F0), MOVNTPS/PD (2B).
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            (insn.op2 == 0x10 || insn.op2 == 0x11 || insn.op2 == 0x28 || insn.op2 == 0x29 || insn.op2 == 0x2b ||
             ((insn.op2 == 0x6f || insn.op2 == 0x7f || insn.op2 == 0x6e || insn.op2 == 0x7e || insn.op2 == 0xd6) &&
              (insn.operand_size_prefix || insn.rep_mode != amd64_jit_rep_none)) ||
             insn.op2 == 0xf0)) {
        extern void gadget_amd64_xm_mov_rr(void), gadget_amd64_xm_movss_rr(void), gadget_amd64_xm_movsd_rr(void),
                gadget_amd64_xm_movq_rr(void), gadget_amd64_xm_from_gpr(void), gadget_amd64_xm_to_gpr(void),
                gadget_amd64_xm_load128(void), gadget_amd64_xm_load64z(void), gadget_amd64_xm_load32z(void),
                gadget_amd64_xm_store128(void), gadget_amd64_xm_store64(void), gadget_amd64_xm_store32(void);
        int pf = insn.rep_mode == amd64_jit_repz ? 2 : insn.rep_mode == amd64_jit_repnz ? 3
               : insn.operand_size_prefix ? 1 : 0;
        bool reg = amd64_modrm_mod(insn.modrm) == 3, bad = insn.operand_size_prefix && insn.rep_mode != amd64_jit_rep_none;
        unsigned xr = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0), xm = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        void (*g)(void) = NULL;
        unsigned long packed = 0;
        unsigned size = 128;
        int gpr = 0;             // 1 reads a GPR, 2 writes one
        unsigned op2 = insn.op2;
        bool load = op2 == 0x10 || op2 == 0x28 || op2 == 0x6f || op2 == 0x6e || (op2 == 0x7e && pf == 2) || op2 == 0xf0;
        if (bad) {
        } else if (op2 == 0x10 || op2 == 0x11) {
            if (pf <= 1) { g = reg ? gadget_amd64_xm_mov_rr : load ? gadget_amd64_xm_load128 : gadget_amd64_xm_store128; }
            else if (reg) g = pf == 2 ? gadget_amd64_xm_movss_rr : gadget_amd64_xm_movsd_rr;
            else { size = pf == 2 ? 32 : 64;
                   g = load ? (pf == 2 ? gadget_amd64_xm_load32z : gadget_amd64_xm_load64z)
                            : (pf == 2 ? gadget_amd64_xm_store32 : gadget_amd64_xm_store64); }
        } else if (op2 == 0x28 || op2 == 0x29) {
            if (pf <= 1) g = reg ? gadget_amd64_xm_mov_rr : load ? gadget_amd64_xm_load128 : gadget_amd64_xm_store128;
        } else if (op2 == 0x2b) {
            if (pf <= 1 && !reg) g = gadget_amd64_xm_store128;
        } else if (op2 == 0x6f || op2 == 0x7f) {
            if (pf == 1 || pf == 2) g = reg ? gadget_amd64_xm_mov_rr : load ? gadget_amd64_xm_load128 : gadget_amd64_xm_store128;
        } else if (op2 == 0x6e) {
            if (pf == 1) {
                if (reg) { g = gadget_amd64_xm_from_gpr; gpr = 1; packed = (insn.rex.w ? 1ul << 8 : 0); }
                else { size = insn.rex.w ? 64 : 32; g = insn.rex.w ? gadget_amd64_xm_load64z : gadget_amd64_xm_load32z; }
            }
        } else if (op2 == 0x7e) {
            if (pf == 1) {
                if (reg) { g = gadget_amd64_xm_to_gpr; gpr = 2; packed = (insn.rex.w ? 1ul << 8 : 0); }
                else { size = insn.rex.w ? 64 : 32; g = insn.rex.w ? gadget_amd64_xm_store64 : gadget_amd64_xm_store32; }
            } else if (pf == 2) { size = 64; g = reg ? gadget_amd64_xm_movq_rr : gadget_amd64_xm_load64z; }
        } else if (op2 == 0xd6) {
            if (pf == 1) { size = 64; g = reg ? gadget_amd64_xm_movq_rr : gadget_amd64_xm_store64; }
            else if (pf == 0) { /* none: #UD */ }
            else if (!reg) { /* F2/F3 D6 with memory: #UD */ }
            else g = NULL, op2 = 0x100;         // MOVQ2DQ / MOVDQ2Q: the MMX arm
        } else if (op2 == 0xf0) {
            if (pf == 3 && !reg) g = gadget_amd64_xm_load128;
        }
        if (op2 != 0x100) {
            if (g == NULL || insn.lock_prefix) {     // #UD
                state->amd64_ip = state->amd64_orig_ip;
                gen_amd64_flush_reg_cache(state);
                gen_amd64_flush_rip(state);
                gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
                gen_exit(state);
                return false;
            }
            unsigned long meta = 0, disp = 0;
            if (reg ? !gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)
                    : !gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("xm ip=%llx op2=%02x pf=%d reg=%d next=%llx",
                    (unsigned long long) insn.start_ip, op2, pf, reg, (unsigned long long) next_ip);
            if (reg) {
                // the register forms: the r/m operand is the source of a load
                // form (10 28 6F 7E-F3), the destination of a store form
                bool rm_is_src = load;
                if (gpr == 1)
                    packed |= xm | ((unsigned long) xr << 4);         // gpr (rm) -> xmm (reg)
                else if (gpr == 2)
                    packed |= xr | ((unsigned long) xm << 4);         // xmm (reg) -> gpr (rm)
                else if (rm_is_src)
                    packed |= xm | ((unsigned long) xr << 4);
                else
                    packed |= xr | ((unsigned long) xm << 4);
                if (gpr == 1)
                    gen_amd64_writeback_reg_cache(state);
                else if (gpr == 2)
                    gen_amd64_flush_reg_cache(state);
                // MOVQ xmm, xmm and a packed op: one gadget (gen.c gen_xf_pair)
                if (g != gadget_amd64_xm_movq_rr ||
                        !gen_xf_pair(state, g, packed, amd64_jit_fuse_mask() & JIT_FUSE_AMD64_SSEPAIR)) {
                    gen(state, (unsigned long) g);
                    gen(state, packed);
                }
            } else {
                gen_amd64_writeback_reg_cache(state);
                gen_amd64_flush_rip(state);
                gen(state, (unsigned long) g);
                gen(state, meta);
                gen(state, disp);
                gen(state, (unsigned long) next_ip);
                if (g == gadget_amd64_xm_load64z || g == gadget_amd64_xm_load32z)
                    gen_xf_pair_note_mem(state, g, amd64_jit_fuse_mask() & JIT_FUSE_AMD64_SSEPAIR);
            }
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }

    if (!insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.two_byte_opcode &&
            insn.has_modrm &&
            insn.op2 == 0x1f && !insn.lock_prefix) {
        // 0F 1F /0-/7: every reg field is a NOP (the hint-NOP space)
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("nop-direct ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // emms (0F 77): no modrm, no operands; it empties the x87 tag word
    // (x87.S x87_emms). Without this arm the JIT raised #UD on the trailing
    // emms that every real MMX routine emits (e.g. libgcrypt SHA). Strict
    // prefixes: bare 0F 77 only; any 66/F2/F3 variant falls through to the
    // interpreter.
    if (!insn.operand_size_prefix && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode &&
            insn.op2 == 0x77) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
#if defined(__aarch64__)
        extern void gadget_x87_emms(void);
        gen(state, (unsigned long) gadget_x87_emms);
        gen(state, x87_word(0, true, state->amd64_reg_cache_valid, insn.start_ip));
#endif
        amd64_jit_debug("emms-direct ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

#if defined(__aarch64__)
    // imul reg, rm (0F AF), reg form, low8 regs, 32/64-bit: native multiply with
    // overflow flags via gadget_amd64_imul_reg (shares amd64_imul_body with the
    // proven imm form). High regs / memory operand / 16-bit / fs / lock fall
    // through to the bridge below.
    //
    // This re-enables the path f2cf6452 disabled. The "latent imul_reg bug" was not
    // in the gadget: the reverted wiring omitted gen_amd64_mark_reg_cache_dirty, so
    // the result was written into the host cache register but never flagged dirty.
    // A following op that flushed/invalidated the cache (e.g. a high-reg multiply
    // on the bridge) then dropped it, reloading the stale pre-imul value -- which is
    // exactly why it was interleaving-sensitive and why an intervening flush "fixed"
    // it. Marking the cache dirty (as the imm form already does) is the fix; proven
    // by toggling that one call against the repro.
    if (!insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode &&
            insn.op2 == 0xaf && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) == 3) {
        unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        if (size != 16 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
            // Per register, any of the sixteen (math.S amd64_imr_*).
            extern void (*const amd64_imr_gadgets[])(void);
            next_ip = state->amd64_ip + 1;
            state->amd64_ip = next_ip;
            gen_amd64_r16_enter(state, reg_id, rm_id);
            gen(state, (unsigned long) amd64_imr_gadgets[((size == 64) * 16 + reg_id) * 16 + rm_id]);
            gen_amd64_r16_wrote(state, reg_id);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (size != 16 && amd64_jit_low8_reg(reg_id) && amd64_jit_low8_reg(rm_id)) {
            unsigned long packed = ((unsigned long) reg_id << 8) |
                ((unsigned long) rm_id << 12) |
                ((unsigned long) size << 16);
            next_ip = state->amd64_ip + 1;
            state->amd64_ip = next_ip;
            amd64_jit_debug("imul-reg-direct ip=%llx dst=%u src=%u size=%u next=%llx",
                    (unsigned long long) insn.start_ip, reg_id, rm_id, size,
                    (unsigned long long) next_ip);
            extern void gadget_amd64_imul_reg(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_imul_reg);
            gen(state, packed);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // r8-r15 in either operand: the flush-style twin, any registers.
        {
            unsigned long packed = ((unsigned long) reg_id << 8) |
                ((unsigned long) rm_id << 12) |
                ((unsigned long) size << 16);
            next_ip = state->amd64_ip + 1;
            state->amd64_ip = next_ip;
            amd64_jit_debug("imul-reg-any ip=%llx dst=%u src=%u size=%u next=%llx",
                    (unsigned long long) insn.start_ip, reg_id, rm_id, size,
                    (unsigned long long) next_ip);
            extern void gadget_amd64_imul_reg_any(void);
            gen_amd64_flush_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_imul_reg_any);
            gen(state, packed);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }
#endif

    // RDPID r64 (F3 0F C7 /7, register form): IA32_TSC_AUX, zero-extended
    // (math.S amd64_rdpid). The operand size is 64 whatever 0x66 or REX.W say.
    if (insn.two_byte_opcode && insn.has_modrm && insn.op2 == 0xc7 && insn.rep_mode == amd64_jit_repz &&
            amd64_modrm_reg(insn.modrm) == 7 && amd64_modrm_mod(insn.modrm) == 3) {
        if (insn.lock_prefix)
            return gen_amd64_ud(state);
        next_ip = state->amd64_ip + 1;
        state->amd64_ip = next_ip;
        extern void gadget_amd64_rdpid(void);
        gen_amd64_flush_reg_cache(state);
        gen(state, (unsigned long) gadget_amd64_rdpid);
        gen(state, (unsigned long) (amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0)));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // imul reg, rm (0F AF): memory / 16-bit forms bridge to the helper.
    // 0F C7 /1 CMPXCHG8B / CMPXCHG16B, memory operand: math.S's
    // amd64_cmpxchg8b_mem / amd64_cmpxchg16b_mem, atomic with or without LOCK
    // (16B's alignment #GP through the meta word: decode_mem_meta sets ALIGN16
    // for a 128-bit 0F operand). /6 and /7 (RDRAND/RDSEED) are elsewhere; the
    // register form is #UD.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.op2 == 0xc7 && amd64_modrm_reg(insn.modrm) == 1 &&
            amd64_modrm_mod(insn.modrm) != 3) {
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, insn.rex.w ? 128 : 64, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("cmpxchg8b ip=%llx rexw=%d next=%llx", (unsigned long long) insn.start_ip,
                (int) insn.rex.w, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_cmpxchg8b_mem(void), gadget_amd64_cmpxchg16b_mem(void);
        gen(state, (unsigned long) (insn.rex.w ? gadget_amd64_cmpxchg16b_mem : gadget_amd64_cmpxchg8b_mem));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // CMPXCHG r/m, reg and XADD r/m, reg with a register destination: math.S's
    // amd64_cmpxchg_rr* / amd64_xadd_rr*. LOCK is #UD here.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            insn.rep_mode == amd64_jit_rep_none && amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.op2 == 0xb0 || insn.op2 == 0xb1 || insn.op2 == 0xc0 || insn.op2 == 0xc1)) {
        if (insn.lock_prefix) {
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        unsigned size = (insn.op2 & 1) == 0 ? 8
            : insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        unsigned raw_reg = amd64_modrm_reg(insn.modrm), raw_rm = amd64_modrm_rm(insn.modrm);
        unsigned dst = raw_rm | (insn.rex.b ? 8 : 0), src = raw_reg | (insn.rex.r ? 8 : 0);
        bool dst_hi = size == 8 && !insn.rex.present && raw_rm >= 4;
        bool src_hi = size == 8 && !insn.rex.present && raw_reg >= 4;
        if (dst_hi) dst = raw_rm - 4;
        if (src_hi) src = raw_reg - 4;
        unsigned long rr = ((unsigned long) dst << 4) | ((unsigned long) dst_hi << 8) |
            ((unsigned long) src << 12) | ((unsigned long) src_hi << 16);
        state->amd64_ip = next_ip;
        amd64_jit_debug("cmpxchg/xadd-rr ip=%llx op2=%02x packed=%lx size=%u next=%llx",
                (unsigned long long) insn.start_ip, insn.op2, rr, size,
                (unsigned long long) next_ip);
        extern void gadget_amd64_cmpxchg_rr8(void), gadget_amd64_cmpxchg_rr16(void),
                gadget_amd64_cmpxchg_rr32(void), gadget_amd64_cmpxchg_rr64(void),
                gadget_amd64_xadd_rr8(void), gadget_amd64_xadd_rr16(void),
                gadget_amd64_xadd_rr32(void), gadget_amd64_xadd_rr64(void);
        static void (* const g[2][4])(void) = {
            {gadget_amd64_cmpxchg_rr8, gadget_amd64_cmpxchg_rr16, gadget_amd64_cmpxchg_rr32, gadget_amd64_cmpxchg_rr64},
            {gadget_amd64_xadd_rr8, gadget_amd64_xadd_rr16, gadget_amd64_xadd_rr32, gadget_amd64_xadd_rr64},
        };
        gen_amd64_flush_reg_cache(state);
        gen(state, (unsigned long) g[insn.op2 >= 0xc0][size == 8 ? 0 : size == 16 ? 1 : size == 32 ? 2 : 3]);
        gen(state, rr);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
    // CMPXCHG [mem], reg (0F B0 byte, 0F B1 16/32/64) and XADD [mem], reg
    // (0F C0 byte, 0F C1), with or without LOCK: math.S's amd64_cmpxchg_mem*
    // and amd64_xadd_mem*, atomic either way. Before the 0f-rm-helper arm,
    // which otherwise claims them.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            insn.rep_mode == amd64_jit_rep_none && amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.op2 == 0xb0 || insn.op2 == 0xb1 || insn.op2 == 0xc0 || insn.op2 == 0xc1)) {
        unsigned size = (insn.op2 & 1) == 0 ? 8
            : insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        extern void gadget_amd64_cmpxchg_mem8(void), gadget_amd64_cmpxchg_mem16(void),
                gadget_amd64_cmpxchg_mem32(void), gadget_amd64_cmpxchg_mem64(void),
                gadget_amd64_xadd_mem8(void), gadget_amd64_xadd_mem16(void),
                gadget_amd64_xadd_mem32(void), gadget_amd64_xadd_mem64(void);
        bool is_cx = insn.op2 <= 0xb1;
        unsigned si = size == 8 ? 0 : size == 16 ? 1 : size == 32 ? 2 : 3;
        static void (*const cx[4])(void) = { gadget_amd64_cmpxchg_mem8,
            gadget_amd64_cmpxchg_mem16, gadget_amd64_cmpxchg_mem32, gadget_amd64_cmpxchg_mem64 };
        static void (*const xa[4])(void) = { gadget_amd64_xadd_mem8,
            gadget_amd64_xadd_mem16, gadget_amd64_xadd_mem32, gadget_amd64_xadd_mem64 };
        state->amd64_ip = next_ip;
        amd64_jit_debug("%s-mem ip=%llx size=%u next=%llx", is_cx ? "cmpxchg" : "xadd",
                (unsigned long long) insn.start_ip, size, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) (is_cx ? cx[si] : xa[si]));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        if (is_cx)
            gen(state, (unsigned long) size);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // 0F 40+cc CMOVcc r, r/m -- register source (mod==3). Before the
    // 0f-rm-helper arm, same as SETcc. The destination is written even when the
    // condition is false (see the gadget), which is what emu/amd64_interp.c had
    // wrong until it was fixed alongside this.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            amd64_modrm_mod(insn.modrm) == 3 &&
            insn.op2 >= 0x40 && insn.op2 <= 0x4f) {
        extern void gadget_amd64_cmov_o(void), gadget_amd64_cmov_c(void),
                gadget_amd64_cmov_z(void), gadget_amd64_cmov_cz(void),
                gadget_amd64_cmov_s(void), gadget_amd64_cmov_p(void),
                gadget_amd64_cmov_sxo(void), gadget_amd64_cmov_sxoz(void);
        extern void gadget_amd64_cmovn_o(void), gadget_amd64_cmovn_c(void),
                gadget_amd64_cmovn_z(void), gadget_amd64_cmovn_cz(void),
                gadget_amd64_cmovn_s(void), gadget_amd64_cmovn_p(void),
                gadget_amd64_cmovn_sxo(void), gadget_amd64_cmovn_sxoz(void);
        static void (* const cmovg[8])(void) = {
            gadget_amd64_cmov_o, gadget_amd64_cmov_c, gadget_amd64_cmov_z,
            gadget_amd64_cmov_cz, gadget_amd64_cmov_s, gadget_amd64_cmov_p,
            gadget_amd64_cmov_sxo, gadget_amd64_cmov_sxoz,
        };
        static void (* const cmovng[8])(void) = {
            gadget_amd64_cmovn_o, gadget_amd64_cmovn_c, gadget_amd64_cmovn_z,
            gadget_amd64_cmovn_cz, gadget_amd64_cmovn_s, gadget_amd64_cmovn_p,
            gadget_amd64_cmovn_sxo, gadget_amd64_cmovn_sxoz,
        };
        unsigned cc = insn.op2 & 0xf;
        unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned src_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        state->amd64_ip = next_ip;
        amd64_jit_debug("cmov ip=%llx cc=%u src=%u dst=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip, cc, src_id, dst_id, size,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        if ((size == 32 || size == 64) && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR)) {
            // On the register cache: the condition into x3, then a select
            // per register pair (math.S amd64_cc, amd64_csel).
            extern void (*const amd64_cc_gadgets[])(void), (*const amd64_csel_gadgets[])(void);
            gen_amd64_r16_enter(state, dst_id, src_id);
            gen(state, (unsigned long) amd64_cc_gadgets[cc]);
            gen(state, (unsigned long) amd64_csel_gadgets[((size == 64) * 16 + dst_id) * 16 + src_id]);
            gen_amd64_r16_wrote(state, dst_id);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        gen(state, (unsigned long) ((cc & 1) ? cmovng[(cc >> 1) & 7]
                                             : cmovg[(cc >> 1) & 7]));
        gen(state, (unsigned long) ((unsigned long) src_id |
                                    ((unsigned long) dst_id << 4) |
                                    ((unsigned long) size << 8)));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
