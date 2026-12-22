// Part of jit/gen.c, which #includes it here: the first of gen_step64's arms:
// POPCNT, segment registers, IRET, VEX and EVEX, x87, LOOP and JRCXZ, I/O and
// the system instructions, MOV moffs, the string instructions, XCHG. Not
// compiled on its own: arms of gen_step64, #included inside its body, so they
// share its locals (insn, next_ip, target_ip, reg, rel8, rel32) and its labels.

    // POPCNT (F3 0F B8) r, r/m, 16/32/64: gadget_amd64_popcnt_reg, or
    // popcnt_mem16/32/64 for a memory source. With LOCK it is #UD. Continues
    // the block.
    if (insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_repz && insn.has_modrm &&
            insn.op2 == 0xb8) {
        if (insn.lock_prefix) {
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned long size_code = (size == 16 ? 1ul : size == 32 ? 2ul : 3ul) << 8;
        unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        if (amd64_modrm_mod(insn.modrm) == 3) {
            unsigned src_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_popcnt_reg(void);
            gen(state, (unsigned long) gadget_amd64_popcnt_reg);
            gen(state, (unsigned long) src_id | ((unsigned long) dst_id << 4) | size_code);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_popcnt_mem16(void), gadget_amd64_popcnt_mem32(void),
                gadget_amd64_popcnt_mem64(void);
        gen(state, (unsigned long) (size == 16 ? gadget_amd64_popcnt_mem16
                                  : size == 32 ? gadget_amd64_popcnt_mem32
                                               : gadget_amd64_popcnt_mem64));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, ((unsigned long) dst_id << 4) | size_code);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // MOV r/m, Sreg (8C), MOV Sreg, r/m (8E), PUSH/POP FS and GS (0F A0, A1,
    // A8, A9): math.S's amd64_sreg_* and amd64_push/pop_sreg* (.NET stores CS
    // and SS with 8C on every managed exception). #UD: LOCK, Sreg fields 6
    // and 7 (REX.R does not extend the field), CS as a destination. Continues
    // the block.
    if (!insn.address_size_prefix &&
            ((!insn.two_byte_opcode && insn.has_modrm &&
              (insn.opcode == 0x8c || insn.opcode == 0x8e)) ||
             (insn.two_byte_opcode &&
              (insn.op2 == 0xa0 || insn.op2 == 0xa1 ||
               insn.op2 == 0xa8 || insn.op2 == 0xa9)))) {
        if (insn.lock_prefix)
            return gen_amd64_ud(state);
        if (insn.two_byte_opcode) {
            unsigned long sreg = (insn.op2 & 8) ? AMD64_SREG_GS : AMD64_SREG_FS;
            bool w16 = insn.operand_size_prefix && !insn.rex.w;
            next_ip = insn.end_ip;
            state->amd64_ip = next_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_push_sreg2(void), gadget_amd64_push_sreg8(void),
                   gadget_amd64_pop_sreg2(void), gadget_amd64_pop_sreg8(void);
            gen(state, (unsigned long) ((insn.op2 & 1)
                        ? (w16 ? gadget_amd64_pop_sreg2 : gadget_amd64_pop_sreg8)
                        : (w16 ? gadget_amd64_push_sreg2 : gadget_amd64_push_sreg8)));
            gen(state, sreg);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        unsigned long sreg = amd64_modrm_reg(insn.modrm);
        if (sreg > AMD64_SREG_GS || (insn.opcode == 0x8e && sreg == AMD64_SREG_CS))
            return gen_amd64_ud(state);
        if (amd64_modrm_mod(insn.modrm) == 3) {
            unsigned long reg = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            unsigned long size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_sreg_to_reg(void), gadget_amd64_sreg_from_reg(void);
            if (insn.opcode == 0x8c) {
                gen(state, (unsigned long) gadget_amd64_sreg_to_reg);
                gen(state, sreg | reg << 4 | size << 8);
            } else {
                gen(state, (unsigned long) gadget_amd64_sreg_from_reg);
                gen(state, sreg | reg << 4);
            }
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 16, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_sreg_to_mem(void), gadget_amd64_sreg_from_mem(void);
        gen(state, (unsigned long) (insn.opcode == 0x8c ? gadget_amd64_sreg_to_mem : gadget_amd64_sreg_from_mem));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, sreg);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // IRET (CF), which .NET's RtlRestoreContext ends in: math.S's
    // amd64_iret8/4/2 (IRETQ, IRETD, IRETW). The frame decides where
    // execution goes, so the block ends here. LOCK is #UD.
    if (!insn.two_byte_opcode && insn.opcode == 0xcf) {
        if (insn.lock_prefix)
            return gen_amd64_ud(state);
        state->amd64_ip = insn.end_ip;
        amd64_jit_debug("iret ip=%llx", (unsigned long long) insn.start_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_iret8(void), gadget_amd64_iret4(void), gadget_amd64_iret2(void);
        gen(state, (unsigned long) (insn.rex.w ? gadget_amd64_iret8
                    : insn.operand_size_prefix ? gadget_amd64_iret2 : gadget_amd64_iret4));
        state->amd64_deferred_rip_valid = false;   // the gadget sets the rip
        return false;
    }

    // UD2 (0F 0B): raise #UD from a bridge instead of discarding the block.
    // Compilers emit it deliberately -- __builtin_trap, glibc's assert paths --
    // so it terminates real basic blocks, and de-JITting on it threw away
    // everything compiled before the trap.
    if (insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.op2 == 0x0b) {
        state->amd64_ip = state->amd64_orig_ip;
        amd64_jit_debug("ud2 ip=%llx", (unsigned long long) state->amd64_orig_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
        gen_exit(state);
        return false;
    }

    // VEX / EVEX (C4, C5, 62): the whole of AVX, AVX2 and AVX-512.
    //
    // There was no arm here at all, so every AVX instruction de-JITted its
    // block. Nothing measured it, either: the musl test roots never take AVX
    // paths, so a full regression-suite census showed zero C4/C5 fallbacks
    // while a three-line vpxor/vpaddd probe showed one per block.
    //
    // In 64-bit mode these three bytes are unambiguous lead bytes -- LES/LDS
    // do not exist in long mode -- and no legacy prefix or REX may precede
    // them, so no further gating is needed.
    //
    // The instruction's LENGTH is not knowable here without decoding the entire
    // VEX prefix, which is precisely the work being delegated. So the block is
    // cut at this instruction (amd64_ip stays at its first byte), the helper is
    // handed that address and advances rip itself, and the block ends. That is
    // sound because cpu->amd64_rip is authoritative for amd64 and jit.c derives
    // eip from it after every block, so the exit gadget's stale eip cannot win.
    if (!insn.two_byte_opcode && (insn.opcode == 0xc4 || insn.opcode == 0xc5)) {
        int r = gen_amd64_vex(state, tlb, &insn);
        if (r >= 0)
            return r;
        // Its bytes or its memory operand would not decode here (a fetch that
        // faults, a 0x67 address): the interpreter takes it, as it takes any
        // instruction the decoder cannot. Every VEX instruction is gadgets or
        // #UD (gen_amd64_vex): there is no C bridge for VEX.
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }
    if (!insn.two_byte_opcode && insn.opcode == 0x62) {
        int r = gen_amd64_evex(state, tlb, &insn);
        if (r >= 0)
            return r;
        // -1: not decodable here (its bytes cannot be read): the
        // interpreter's, as for VEX. Every EVEX instruction is gadgets or #UD
        // (gen_amd64_evex_at): there is no C bridge for EVEX either.
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }

    // x87 (D8-DF): jit/gadgets-aarch64/x87.S, the same gadgets as the i386
    // guest's for the register forms.
    //
    // return true, not gen_exit: x87 encodings carry no immediate, so the ModRM
    // extent IS the whole instruction and the block can carry on afterwards.
    //
    // Placed before every other arm because adding D8-DF to the ModRM table
    // above makes them visible to the generic has_modrm-gated arms further
    // down, and one of those would otherwise claim them and emit the wrong
    // thing.
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            insn.opcode >= 0xd8 && insn.opcode <= 0xdf) {
        // Memory forms: the addressing decoded now, from the opcode position,
        // before amd64_ip moves past the instruction.
        unsigned long x87_meta = 0, x87_disp = 0;
        guest_addr_t x87_mem_next = 0;
        bool x87_meta_ok = (insn.modrm >> 6) != 3 &&
            gen_amd64_decode_mem_meta(state, tlb, &insn, 64, &x87_meta, &x87_disp, &x87_mem_next);
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("x87 ip=%llx opcode=%02x modrm=%02x next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, insn.modrm,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        if ((insn.modrm >> 6) == 3) {
            unsigned long imm;
            void (*g)(void) = x87_reg_gadget(true, insn.opcode, insn.modrm, &imm);
            if (g == X87R_NOP) {
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if (g == X87R_UD) {
                state->amd64_ip = state->amd64_orig_ip;
                gen_amd64_flush_reg_cache(state);
                gen_amd64_flush_rip(state);
                gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
                gen_exit(state);
                return false;
            }
            if (g == X87R_FNSTSW_AX) {
                extern void gadget_amd64_x87_fnstsw_ax(void);
                gen_amd64_flush_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_x87_fnstsw_ax);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            // The x87 state and, for FCOMI and FCMOV, the flags in cpu_state:
            // the register cache stays live.
            gen(state, (unsigned long) g);
            gen(state, x87_word(imm, true, state->amd64_reg_cache_valid, insn.start_ip));
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        void (*g)(void) = x87_mem_gadget(true, insn.opcode, (insn.modrm >> 3) & 7,
                insn.operand_size_prefix);
        if (g == NULL) {
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        if (x87_meta_ok && x87_mem_next == next_ip) {
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen(state, (unsigned long) g);
            gen(state, x87_meta);
            gen(state, x87_disp);
            gen(state, (unsigned long) next_ip);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }

    // FWAIT / WAIT (0x9b): #MF if an unmasked x87 exception is pending, else
    // nothing (x87.S x87_fwait). It appears in musl's long-double printf
    // path right beside the x87 it waits on.
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.opcode == 0x9b) {
        next_ip = insn.start_ip + 1;
        state->amd64_ip = next_ip;
        amd64_jit_debug("fwait ip=%llx next=%llx",
                (unsigned long long) insn.start_ip, (unsigned long long) next_ip);
#if defined(__aarch64__)
        extern void gadget_x87_fwait(void);
        gen(state, (unsigned long) gadget_x87_fwait);
        gen(state, x87_word(0, true, state->amd64_reg_cache_valid, insn.start_ip));
#endif
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (amd64_jit_one_byte_ret_prefixes(&insn) && insn.opcode == 0xc3) {
        amd64_jit_debug("ret ip=%llx",
                (unsigned long long) insn.start_ip);
        // Native ret: pop the return address into rip and exit the block. The
        // gadget branches to jit_ret itself (indirect target -> no static link),
        // so no gen_exit. rip flushed so a #PF on the stack read re-executes.
#if defined(__aarch64__)
        if (!state->single_step &&
                (amd64_jit_fuse_mask() & (JIT_FUSE_AMD64_RETCACHE | JIT_FUSE_AMD64_MEMR)) ==
                (JIT_FUSE_AMD64_RETCACHE | JIT_FUSE_AMD64_MEMR)) {
            // On the register cache, entering the return target directly when
            // the frontend has published it (math.S amd64_sret). Chains like a
            // jmp, so the cache is synced the same way.
            extern void gadget_amd64_sret(void);
            gen_amd64_sync_reg_cache(state, false);
            state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
            gen(state, (unsigned long) gadget_amd64_sret);
            gen(state, (unsigned long) insn.start_ip);
            return false;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_ret(void);
        gen(state, (unsigned long) gadget_amd64_ret);
        return false;
    }

    if (amd64_jit_one_byte_ret_prefixes(&insn) && insn.opcode == 0xc2) {
        uint16_t imm16;
        if (!tlb_read(tlb, state->amd64_ip, &imm16, sizeof(imm16))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(imm16);
        state->amd64_ip = next_ip;
        amd64_jit_debug("ret-imm ip=%llx imm=%u",
                (unsigned long long) insn.start_ip,
                (unsigned) imm16);
        // Like the plain ret: the gadget branches to jit_ret itself.
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_ret_imm(void);
        gen(state, (unsigned long) gadget_amd64_ret_imm);
        gen(state, (unsigned long) imm16);
        return false;
    }

    if (amd64_jit_one_byte_ret_prefixes(&insn) && insn.opcode == 0xc9) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        if (insn.operand_size_prefix && !insn.rex.w) {
            // 16-bit leave: mov rsp, rbp; pop bp.
            amd64_jit_debug("leave16 ip=%llx next=%llx",
                    (unsigned long long) insn.start_ip,
                    (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_leave16(void);
            gen(state, (unsigned long) gadget_amd64_leave16);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        amd64_jit_debug("leave ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        // Native 64-bit leave continues in-block like push/pop.
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_leave(void);
        gen(state, (unsigned long) gadget_amd64_leave);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (amd64_jit_one_byte_branch_prefixes(&insn) && insn.opcode == 0xe9) {
        if (!tlb_read(tlb, state->amd64_ip, &rel32, sizeof(rel32))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(rel32);
        target_ip = next_ip + rel32;
        state->amd64_ip = next_ip;
        amd64_jit_debug("jmp-rel32-direct ip=%llx target=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) target_ip);
        gen_amd64_jmp_rel(state, target_ip);
        return false;
    }

    if (amd64_jit_one_byte_rel_call_prefixes(&insn) && insn.opcode == 0xe8) {
        if (!tlb_read(tlb, state->amd64_ip, &rel32, sizeof(rel32))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(rel32);
        target_ip = next_ip + rel32;
        state->amd64_ip = next_ip;
        amd64_jit_debug("call-rel32 ip=%llx target=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) target_ip,
                (unsigned long long) next_ip);
        // Native call: push the 64-bit return address (reusing the push-imm
        // gadget, which stores its operand verbatim), then statically link to
        // the target block exactly as jmp rel32 does. A page fault during the
        // push re-executes this instruction (rip flushed to the call's addr).
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) {
            // On the register cache (math.S amd64_spushi), which then stays
            // loaded into the jump.
            extern void gadget_amd64_spushi(void);
            gen_amd64_ensure_reg_cache(state);
            state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
            gen(state, (unsigned long) gadget_amd64_spushi);
            gen(state, (unsigned long) next_ip);
            gen(state, (unsigned long) insn.start_ip);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_jmp_rel(state, target_ip);
            return false;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_push_imm(void);
        gen(state, (unsigned long) gadget_amd64_push_imm);
        gen(state, (unsigned long) next_ip);
        gen_amd64_jmp_rel(state, target_ip);
        return false;
    }

    if (amd64_jit_one_byte_branch_prefixes(&insn) && insn.opcode == 0xeb) {
        if (!tlb_read(tlb, state->amd64_ip, &rel8, sizeof(rel8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(rel8);
        target_ip = next_ip + rel8;
        state->amd64_ip = next_ip;
        amd64_jit_debug("jmp-rel8-direct ip=%llx target=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) target_ip);
        gen_amd64_jmp_rel(state, target_ip);
        return false;
    }

    if (amd64_jit_one_byte_branch_prefixes(&insn) &&
            insn.opcode >= 0x70 && insn.opcode <= 0x7f) {
        if (!tlb_read(tlb, state->amd64_ip, &rel8, sizeof(rel8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(rel8);
        target_ip = next_ip + rel8;
        state->amd64_ip = next_ip;
        amd64_jit_debug("jcc-rel8 ip=%llx cc=%u target=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned) (insn.opcode & 0xf),
                (unsigned long long) target_ip,
                (unsigned long long) next_ip);
        gen_amd64_jcc(state, insn.opcode & 0xf, target_ip, next_ip);
        return false;
    }

    // Native LOOP/LOOPE/LOOPNE (0xe0-0xe2), rel8, no address-size prefix (RCX counter --
    // the 0x67/ECX form, like operand-size, falls through to the interp, which now
    // implements all of them). Were unimplemented in BOTH engines -> SIGILL; the interp
    // cases were added alongside this. Mirrors the jcc rel8 path.
    if (amd64_jit_one_byte_branch_prefixes(&insn) &&
            (insn.opcode == 0xe0 || insn.opcode == 0xe1 || insn.opcode == 0xe2)) {
        if (!tlb_read(tlb, state->amd64_ip, &rel8, sizeof(rel8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(rel8);
        target_ip = next_ip + rel8;
        state->amd64_ip = next_ip;
        amd64_jit_debug("loop ip=%llx op=%02x target=%llx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode,
                (unsigned long long) target_ip, (unsigned long long) next_ip);
        gen_amd64_loop(state, insn.opcode, target_ip, next_ip);
        return false;
    }

    // Native JRCXZ (0xe3), rel8. It sat in the literal gap between the LOOP arm
    // above and the port-I/O arm below and matched nothing, so every one of
    // them walked the whole chain to amd64_bridge_step and de-JITted its block.
    // Like LOOP, the 0x67/ECX form is left to the bridge.
    if (amd64_jit_one_byte_branch_prefixes(&insn) && insn.opcode == 0xe3) {
        if (!tlb_read(tlb, state->amd64_ip, &rel8, sizeof(rel8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(rel8);
        target_ip = next_ip + rel8;
        state->amd64_ip = next_ip;
        amd64_jit_debug("jrcxz ip=%llx target=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) target_ip, (unsigned long long) next_ip);
        gen_amd64_jrcxz(state, target_ip, next_ip);
        return false;
    }

    // The 0x67 forms of LOOP/LOOPE/LOOPNE/JRCXZ (67 E0-E3), which count in ECX
    // rather than RCX. The JRCXZ arm above says the ECX form is "left to the
    // bridge" -- there was no bridge, so it de-JITted its block, and it was the
    // single last interpreter fallback in a full regression-suite run.
    //
    // The address-size prefix is safe to honour here precisely because these
    // instructions dereference nothing: it selects a counter width, and the
    // blanket 0x67 refusal in gen_amd64_decode_mem_meta exists for consumers
    // that compute an address.
    if (insn.address_size_prefix && !insn.two_byte_opcode && !insn.lock_prefix &&
            !insn.seg_prefix && insn.rep_mode == amd64_jit_rep_none &&
            insn.opcode >= 0xe0 && insn.opcode <= 0xe3) {
        if (!tlb_read(tlb, state->amd64_ip, &rel8, sizeof(rel8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(rel8);
        target_ip = next_ip + rel8;
        state->amd64_ip = next_ip;
        amd64_jit_debug("loop-addr32 ip=%llx op=%02x target=%llx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode,
                (unsigned long long) target_ip, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_loop32(void), gadget_amd64_loope32(void),
                gadget_amd64_loopne32(void), gadget_amd64_jecxz(void);
        state->amd64_deferred_rip_valid = false;   // the gadget sets rip and exits
        gen(state, (unsigned long) (insn.opcode == 0xe2 ? gadget_amd64_loop32
                : insn.opcode == 0xe1 ? gadget_amd64_loope32
                : insn.opcode == 0xe0 ? gadget_amd64_loopne32 : gadget_amd64_jecxz));
        gen(state, (unsigned long) target_ip);
        gen(state, (unsigned long) next_ip);
        return false;
    }

    if (amd64_jit_branch_prefixes(&insn) && insn.two_byte_opcode &&
            insn.op2 >= 0x80 && insn.op2 <= 0x8f) {
        if (!tlb_read(tlb, state->amd64_ip, &rel32, sizeof(rel32))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(rel32);
        target_ip = next_ip + rel32;
        state->amd64_ip = next_ip;
        amd64_jit_debug("jcc-rel32 ip=%llx cc=%u target=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned) (insn.op2 & 0xf),
                (unsigned long long) target_ip,
                (unsigned long long) next_ip);
        gen_amd64_jcc(state, insn.op2 & 0xf, target_ip, next_ip);
        return false;
    }

    // IN/OUT (e4-e7 imm8-port, ec-ef dx-port). Ring-0 only from user mode, so
    // every form raises #GP -- SIGSEGV, not the SIGILL the unhandled-opcode
    // fallback was producing. lscpu's VMware backdoor probe catches SIGSEGV
    // and siglongjmps out of it; SIGILL killed the process instead. Operand
    // size makes no difference to the fault, so a 66 prefix is fine here; a
    // LOCK prefix is genuinely #UD on hardware, so leave that to the fallback.
    if (!insn.two_byte_opcode && !insn.lock_prefix &&
            ((insn.opcode >= 0xe4 && insn.opcode <= 0xe7) ||
             (insn.opcode >= 0xec && insn.opcode <= 0xef))) {
        amd64_jit_debug("port-io-gpf ip=%llx opcode=%02x",
                (unsigned long long) insn.start_ip,
                (unsigned) insn.opcode);
        // The imm8 of the e4-e7 forms is deliberately not consumed: the fault
        // reports the instruction's own address, so nothing after the opcode
        // is ever needed.
        return gen_amd64_raise(state, INT_PRIV, insn.start_ip);
    }

    // HLT (F4): #GP(0) at the instruction, as CLI and STI. INT3 (CC): the
    // breakpoint trap, reported past it. INT imm8 (CD): Linux's 64-bit IDT lets
    // user mode through only the #BP (3) and #OF (4) gates, as traps past the
    // instruction; every other vector is #GP with error code vector * 8 + 2
    // at it (camd; tests/manual/x86/gpf_siginfo.c) -- but INT 0x80, the 32-bit
    // compat syscall gate on a Linux built with it, which AOK does not
    // provide: #UD, as the interpreter has it. LOCK makes each #UD.
    if (!insn.two_byte_opcode && (insn.opcode == 0xf4 || insn.opcode == 0xcc || insn.opcode == 0xcd)) {
        if (insn.lock_prefix)
            return gen_amd64_ud(state);
        if (insn.opcode == 0xf4)
            return gen_amd64_raise(state, INT_PRIV, insn.start_ip);
        if (insn.opcode == 0xcc)
            return gen_amd64_raise(state, INT_BREAKPOINT, state->amd64_ip);
        byte_t vector;
        if (!tlb_read(tlb, state->amd64_ip, &vector, 1)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        if (vector == 3 || vector == 4)
            return gen_amd64_raise(state, vector == 3 ? INT_BREAKPOINT : INT_OVERFLOW, state->amd64_ip + 1);
        if (vector == 0x80)
            return gen_amd64_raise(state, INT_UNDEFINED, insn.start_ip);
        return gen_amd64_raise(state, INT_GPF_CODE(vector * 8 + 2), insn.start_ip);
    }

    // XLAT (D7): math.S amd64_xlat; 0x67 makes it EBX + AL, truncated.
    if (!insn.two_byte_opcode && insn.opcode == 0xd7) {
        if (insn.lock_prefix)
            return gen_amd64_ud(state);
        extern void gadget_amd64_xlat(void);
        unsigned long flags = (insn.address_size_prefix ? 1ul : 0) |
                (insn.seg_prefix == AMD64_SEG_FS ? AMD64_JIT_MEM_FS : 0) |
                (insn.seg_prefix == AMD64_SEG_GS ? AMD64_JIT_MEM_GS : 0);
        guest_addr_t xnext = state->amd64_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) gadget_amd64_xlat);
        gen(state, flags);
        gen_amd64_defer_rip(state, xnext);
        return true;
    }

    // Ring-0 two-byte instructions: #GP(0) at the instruction, as Linux
    // reports them (SIGSEGV, SI_KERNEL, trap 13 -- camd, both ABIs;
    // tests/manual/x86/priv_gp.c). They fell through to the unhandled-opcode
    // path, which is SIGILL. CLTS, INVD, WBINVD, MOV to/from CR and DR,
    // WRMSR, RDMSR, RDPMC; in 0f 00, LLDT and LTR; in 0f 01, LGDT/LIDT/INVLPG
    // (memory forms of /2, /3, /7), LMSW (/6), XSETBV (d1) and SWAPGS (f8). The group
    // members a user may run (SLDT, XGETBV, RDTSCP, RDPKRU, ...) are left to
    // their own arms. The ModRM is read here rather than by the generic
    // decode, which does not take one for these two groups.
    if (insn.two_byte_opcode && !insn.lock_prefix) {
        bool priv = false;
        switch (insn.op2) {
        case 0x06: case 0x08: case 0x09:
        case 0x20: case 0x21: case 0x22: case 0x23:
        case 0x30: case 0x32: case 0x33:
            priv = true;
            break;
        case 0x00:
        case 0x01: {
            byte_t m;
            if (!tlb_read(tlb, state->amd64_ip, &m, sizeof(m))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            unsigned reg = (m >> 3) & 7, mod = m >> 6;
            if (insn.op2 == 0x00)
                priv = reg == 2 || reg == 3;
            else
                priv = reg == 6 || m == 0xd1 || m == 0xf8 ||      // (f8 SWAPGS)
                    (mod != 3 && (reg == 2 || reg == 3 || reg == 7));
            break;
        }
        }
        if (priv) {
            amd64_jit_debug("priv-gpf ip=%llx op2=%02x",
                    (unsigned long long) insn.start_ip, (unsigned) insn.op2);
            return gen_amd64_raise(state, INT_PRIV, insn.start_ip);
        }
    }

    // The system-descriptor instructions a user may run, as on i386 (UMIP_MEM
    // and SEG_DESC): SGDT/SIDT (0f 01 /0, /1, memory) and SMSW (/4), SLDT and
    // STR (0f 00 /0, /1) spoofed as Linux 5.10 does on a UMIP processor --
    // 64-bit bases 0xfffffffffffe0000 / 0xffffffffffff0000, ten bytes -- and
    // VERR, VERW (0f 00 /4, /5), LAR (0f 02) and LSL (0f 03) from Linux's GDT
    // (math.S amd64_umip_mem, amd64_umip_reg, amd64_seg_desc). 0f 00 /6 and /7
    // are #UD. The generic decode takes no ModRM for these opcodes.
    if (insn.two_byte_opcode && !insn.lock_prefix && insn.rep_mode == amd64_jit_rep_none &&
            insn.op2 <= 0x03) {
        byte_t m;
        if (!tlb_read(tlb, state->amd64_ip, &m, sizeof(m))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        int r = gen_amd64_sys_desc(state, tlb, &insn, m);
        if (r >= 0)
            return r;
    }

    if (amd64_jit_plain_prefixes(&insn) && insn.two_byte_opcode &&
            insn.op2 == 0x05) {
        next_ip = insn.end_ip;
        amd64_jit_debug("syscall-helper ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        gen_amd64_helper_tlb_1_retint(state, amd64_jit_syscall,
                (unsigned long) next_ip);
        gen_exit(state);
        return false;
    }

    if (amd64_jit_plain_prefixes(&insn) && insn.two_byte_opcode && insn.op2 == 0xa2) {
        // CPUID: gadget_amd64_cpuid looks the answer up in cpuid_tables[1].
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("cpuid ip=%llx next=%llx",
                (unsigned long long) insn.start_ip, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_cpuid(void);
        gen(state, (unsigned long) gadget_amd64_cpuid);
        gen(state, (unsigned long) &cpuid_tables[1]);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
    if (amd64_jit_plain_prefixes(&insn) && insn.two_byte_opcode && insn.op2 == 0x31) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("rdtsc ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_rdtsc(void);
        gen(state, (unsigned long) gadget_amd64_rdtsc);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // XGETBV (0f 01 d0), and VMCALL (0f 01 c1) below. 0f 01's other register
    // forms are ring-0, so only these exact ModRMs are accepted and everything
    // else falls through to the normal undefined-opcode path. XGETBV is handled
    // here rather than in the interpreter because the interpreter is being
    // retired: implementing it there would make the instruction work today
    // only via the interpreter fallback and then disappear with it. VMCALL is
    // in both on purpose -- see amd64_vmcall.
    if (amd64_jit_plain_prefixes(&insn) && insn.two_byte_opcode && insn.op2 == 0x01) {
        byte_t modrm;
        if (!tlb_read(tlb, state->amd64_ip, &modrm, sizeof(modrm))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        if (modrm == 0xd0) {
            next_ip = state->amd64_ip + sizeof(modrm);
            state->amd64_ip = next_ip;
            amd64_jit_debug("xgetbv ip=%llx next=%llx",
                    (unsigned long long) insn.start_ip,
                    (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_xgetbv(void);
            gen(state, (unsigned long) gadget_amd64_xgetbv);
            gen(state, (unsigned long) xcr0_value());
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // RDTSCP (0f 01 f9): RDTSC and ECX = IA32_TSC_AUX, getcpu's CPU
        // number (math.S amd64_rdtscp; emu/cpu.h tsc_aux).
        if (modrm == 0xf9) {
            next_ip = state->amd64_ip + sizeof(modrm);
            state->amd64_ip = next_ip;
            extern void gadget_amd64_rdtscp(void);
            gen_amd64_flush_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_rdtscp);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // VMCALL (0f 01 c1): AOK_VCLOCK, the clock read AOK's vDSO makes
        // (vdso/amd64/vdso.S) -- see amd64_vmcall.
        if (modrm == 0xc1) {
            next_ip = state->amd64_ip + sizeof(modrm);
            state->amd64_ip = next_ip;
            amd64_jit_debug("vmcall ip=%llx next=%llx",
                    (unsigned long long) insn.start_ip,
                    (unsigned long long) next_ip);
            gen_amd64_helper_tlb_1_retint(state, amd64_jit_vmcall,
                    (unsigned long) next_ip);
            gen_exit(state);
            return false;
        }
    }

    if (!insn.address_size_prefix && !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_repz && insn.two_byte_opcode &&
            insn.op2 == 0x1e) {
        byte_t op3;
        if (!tlb_read(tlb, state->amd64_ip, &op3, sizeof(op3))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        if (op3 == 0xfa || op3 == 0xfb) {
            next_ip = state->amd64_ip + sizeof(op3);
            state->amd64_ip = next_ip;
            amd64_jit_debug("endbr-nop ip=%llx next=%llx",
                    (unsigned long long) insn.start_ip,
                    (unsigned long long) next_ip);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // RDSSPD/RDSSPQ (F3 0F 1E /1, mod==11): read the CET shadow stack
        // pointer into a register. iSH implements no shadow stack, so the
        // architecturally-correct behavior when CET is disabled is a NOP that
        // leaves the destination unchanged. glibc's exception/unwind and
        // setjmp paths pre-zero the register and then test it, so NOP-ing this
        // makes their "shadow stack disabled" branch be taken. Without this
        // every C++ throw (and gdb, longjmp probes, ...) hit INT_UNDEFINED ->
        // SIGILL. Register form only, so op3 is the whole ModRM (no SIB/disp).
        if (((op3 >> 3) & 7) == 1 && (op3 >> 6) == 3) {
            next_ip = state->amd64_ip + sizeof(op3);
            state->amd64_ip = next_ip;
            amd64_jit_debug("rdssp-nop ip=%llx next=%llx",
                    (unsigned long long) insn.start_ip,
                    (unsigned long long) next_ip);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }

    if (!insn.address_size_prefix && !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode &&
            insn.op2 >= 0xc8 && insn.op2 <= 0xcf) {
        unsigned size = insn.rex.w ? 64 : 32;
        reg = (unsigned long) (insn.op2 - 0xc8);
        if (insn.rex.b)
            reg |= 8;
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("bswap-direct ip=%llx reg=%lu size=%u next=%llx",
                (unsigned long long) insn.start_ip,
                reg,
                size,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR) {
            extern void (*const amd64_bsw_gadgets[])(void);
            gen_amd64_r16_enter(state, (unsigned) reg, (unsigned) reg);
            gen(state, (unsigned long) amd64_bsw_gadgets[(size == 64) * 16 + reg]);
            gen_amd64_r16_wrote(state, (unsigned) reg);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_bswap_reg(void);
        gen(state, (unsigned long) gadget_amd64_bswap_reg);
        gen(state, reg | ((unsigned long) size << 4));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            (insn.opcode == 0x98 || insn.opcode == 0x99)) {
        unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("sign-extend-direct ip=%llx opcode=%02x size=%u next=%llx",
                (unsigned long long) insn.start_ip,
                insn.opcode,
                size,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR) {
            extern void (*const amd64_sx_gadgets[])(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) amd64_sx_gadgets[(insn.opcode - 0x98) * 3 +
                    (size == 16 ? 0 : size == 32 ? 1 : 2)]);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_sign_extend(void);
        gen(state, (unsigned long) gadget_amd64_sign_extend);
        gen(state, (unsigned long) insn.opcode | ((unsigned long) size << 8));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            (insn.opcode == 0x69 || insn.opcode == 0x6b)) {
#if defined(__aarch64__)
        if (insn.lock_prefix) {          // #UD, as on hardware
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        // Memory source, 16/32/64: gadget_amd64_imul_imm_mem16/32/64, with the
        // immediate read from just past the addressing bytes.
        if (amd64_modrm_mod(insn.modrm) != 3) {
            unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
            unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned long meta, disp;
            guest_addr_t imm_ip;
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &imm_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            unsigned long imm_val;
            if (insn.opcode == 0x6b) {
                int8_t i;
                if (!tlb_read(tlb, imm_ip, &i, sizeof(i))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                imm_val = (unsigned long) (qword_t) (sqword_t) i;
                next_ip = imm_ip + sizeof(i);
            } else if (size == 16) {
                int16_t i;
                if (!tlb_read(tlb, imm_ip, &i, sizeof(i))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                imm_val = (unsigned long) (qword_t) (sqword_t) i;
                next_ip = imm_ip + sizeof(i);
            } else {
                int32_t i;
                if (!tlb_read(tlb, imm_ip, &i, sizeof(i))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                imm_val = (unsigned long) (qword_t) (sqword_t) i;
                next_ip = imm_ip + sizeof(i);
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("imul-imm-mem ip=%llx dst=%u size=%u imm=%llx next=%llx",
                    (unsigned long long) insn.start_ip, dst_id, size,
                    (unsigned long long) imm_val, (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_imul_imm_mem16(void), gadget_amd64_imul_imm_mem32(void),
                    gadget_amd64_imul_imm_mem64(void);
            gen(state, (unsigned long) (size == 64 ? gadget_amd64_imul_imm_mem64
                                      : size == 16 ? gadget_amd64_imul_imm_mem16
                                                   : gadget_amd64_imul_imm_mem32));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, (unsigned long) dst_id << 8);
            gen(state, imm_val);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        guest_addr_t imul_imm_ip = next_ip;
        next_ip += insn.opcode == 0x69
            ? (insn.operand_size_prefix && !insn.rex.w ? sizeof(int16_t) : sizeof(int32_t))
            : sizeof(int8_t);
#if defined(__aarch64__)
        // imul reg, rm, imm (reg form): native multiply with overflow flags.
        if (amd64_modrm_mod(insn.modrm) == 3) {
            unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
            unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            if ((size == 32 || size == 64) && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                // Per register, any of the sixteen (math.S amd64_imi_*).
                extern void (*const amd64_imi_gadgets[])(void);
                long imm;
                if (insn.opcode == 0x6b) {
                    int8_t i;
                    if (!tlb_read(tlb, imul_imm_ip, &i, sizeof(i))) {
                        state->amd64_ip = state->amd64_orig_ip;
                        state->amd64_fallback_to_interp = true;
                        return false;
                    }
                    imm = i;
                } else {
                    int32_t i;
                    if (!tlb_read(tlb, imul_imm_ip, &i, sizeof(i))) {
                        state->amd64_ip = state->amd64_orig_ip;
                        state->amd64_fallback_to_interp = true;
                        return false;
                    }
                    imm = i;
                }
                state->amd64_ip = next_ip;
                gen_amd64_r16_enter(state, reg_id, rm_id);
                gen(state, (unsigned long) amd64_imi_gadgets[((size == 64) * 16 + reg_id) * 16 + rm_id]);
                gen(state, (unsigned long) imm);
                gen_amd64_r16_wrote(state, reg_id);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if ((size == 32 || size == 64) &&
                    amd64_jit_low8_reg(reg_id) && amd64_jit_low8_reg(rm_id)) {
                unsigned long imm_val;
                if (insn.opcode == 0x6b) {
                    int8_t i;
                    if (!tlb_read(tlb, imul_imm_ip, &i, sizeof(i))) {
                        state->amd64_ip = state->amd64_orig_ip;
                        state->amd64_fallback_to_interp = true;
                        return false;
                    }
                    imm_val = (unsigned long) (qword_t) (sqword_t) i;
                } else {
                    int32_t i;
                    if (!tlb_read(tlb, imul_imm_ip, &i, sizeof(i))) {
                        state->amd64_ip = state->amd64_orig_ip;
                        state->amd64_fallback_to_interp = true;
                        return false;
                    }
                    imm_val = (unsigned long) (qword_t) (sqword_t) i;
                }
                unsigned long packed = ((unsigned long) reg_id << 8) |
                    ((unsigned long) rm_id << 12) |
                    ((unsigned long) size << 16);
                state->amd64_ip = next_ip;
                amd64_jit_debug("imul-imm-direct ip=%llx dst=%u src=%u size=%u imm=%llx next=%llx",
                        (unsigned long long) insn.start_ip, reg_id, rm_id, size,
                        (unsigned long long) imm_val, (unsigned long long) next_ip);
                extern void gadget_amd64_imul_imm(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_imul_imm);
                gen(state, packed);
                gen(state, imm_val);
                gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            // r8-r15 in either operand, and 16-bit: the flush-style twin, any registers.
            {
                unsigned long imm_val;
                if (insn.opcode == 0x6b) {
                    int8_t i;
                    if (!tlb_read(tlb, imul_imm_ip, &i, sizeof(i))) {
                        state->amd64_ip = state->amd64_orig_ip;
                        state->amd64_fallback_to_interp = true;
                        return false;
                    }
                    imm_val = (unsigned long) (qword_t) (sqword_t) i;
                } else if (size == 16) {
                    int16_t i;
                    if (!tlb_read(tlb, imul_imm_ip, &i, sizeof(i))) {
                        state->amd64_ip = state->amd64_orig_ip;
                        state->amd64_fallback_to_interp = true;
                        return false;
                    }
                    imm_val = (unsigned long) (qword_t) (sqword_t) i;
                } else {
                    int32_t i;
                    if (!tlb_read(tlb, imul_imm_ip, &i, sizeof(i))) {
                        state->amd64_ip = state->amd64_orig_ip;
                        state->amd64_fallback_to_interp = true;
                        return false;
                    }
                    imm_val = (unsigned long) (qword_t) (sqword_t) i;
                }
                unsigned long packed = ((unsigned long) reg_id << 8) |
                    ((unsigned long) rm_id << 12) |
                    ((unsigned long) size << 16);
                state->amd64_ip = next_ip;
                amd64_jit_debug("imul-imm-any ip=%llx dst=%u src=%u size=%u imm=%llx next=%llx",
                        (unsigned long long) insn.start_ip, reg_id, rm_id, size,
                        (unsigned long long) imm_val, (unsigned long long) next_ip);
                extern void gadget_amd64_imul_imm_any(void);
                gen_amd64_flush_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_imul_imm_any);
                gen(state, packed);
                gen(state, imm_val);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
    }

    // MOV AL/AX/EAX/RAX <-> [moffs] (A0-A3): the plain MOV load/store
    // gadgets, fed an address that is only the absolute offset (64-bit, or
    // with 0x67 32-bit, zero-extended), plus FS/GS. Continues the block.
    if (!insn.two_byte_opcode && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.opcode >= 0xa0 && insn.opcode <= 0xa3) {
        unsigned asz = insn.address_size_prefix ? 4 : 8;
        uint64_t moffs = 0;
        if (!tlb_read(tlb, state->amd64_ip, &moffs, asz)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + asz;
        state->amd64_ip = next_ip;
        bool is_load = insn.opcode <= 0xa1;
        unsigned size = (insn.opcode & 1) == 0 ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        unsigned long meta = ((unsigned long) insn.opcode << AMD64_JIT_MEM_OPCODE_SHIFT) |
            ((unsigned long) size << AMD64_JIT_MEM_SIZE_SHIFT);   // reg 0: the accumulator
        if (insn.seg_prefix == AMD64_SEG_FS)
            meta |= AMD64_JIT_MEM_FS;
        else if (insn.seg_prefix == AMD64_SEG_GS)
            meta |= AMD64_JIT_MEM_GS;
        if (insn.rex.present)
            meta |= AMD64_JIT_MEM_REX_PRESENT;
        amd64_jit_debug("moffs ip=%llx opcode=%02x moffs=%llx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode,
                (unsigned long long) moffs, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_mov_load8(void), gadget_amd64_mov_load16(void),
                gadget_amd64_mov_load32(void), gadget_amd64_mov_load64(void),
                gadget_amd64_mov_store8(void), gadget_amd64_mov_store16(void),
                gadget_amd64_mov_store32(void), gadget_amd64_mov_store64(void);
        void (*g)(void);
        if (is_load)
            g = size == 8 ? gadget_amd64_mov_load8 : size == 16 ? gadget_amd64_mov_load16
              : size == 32 ? gadget_amd64_mov_load32 : gadget_amd64_mov_load64;
        else
            g = size == 8 ? gadget_amd64_mov_store8 : size == 16 ? gadget_amd64_mov_store16
              : size == 32 ? gadget_amd64_mov_store32 : gadget_amd64_mov_store64;
        gen(state, (unsigned long) g);
        gen(state, meta);
        gen(state, (unsigned long) moffs);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // MOVS STOS LODS SCAS CMPS (A4-A7, AA-AF), any size, with or without REP,
    // 0x67 and an FS/GS override: math.S's amd64_str_<op><size> gadgets. They
    // continue the block; a fault or a poke mid-REP leaves at the instruction.
    if (!insn.two_byte_opcode &&
            !insn.lock_prefix &&
            ((insn.opcode >= 0xa4 && insn.opcode <= 0xa7) ||
             (insn.opcode >= 0xaa && insn.opcode <= 0xaf))) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        unsigned op = insn.opcode <= 0xa5 ? 0 : insn.opcode <= 0xa7 ? 4
                    : insn.opcode <= 0xab ? 1 : insn.opcode <= 0xad ? 2 : 3;
        unsigned lg = (insn.opcode & 1) == 0 ? 0
                    : insn.rex.w ? 3 : insn.operand_size_prefix ? 1 : 2;
        unsigned long packed =
            (insn.rep_mode == amd64_jit_repz ? 1ul : insn.rep_mode == amd64_jit_repnz ? 2ul : 0ul) |
            (insn.address_size_prefix ? 4ul : 0ul) |
            (insn.seg_prefix == AMD64_SEG_FS ? 8ul : 0ul) |
            (insn.seg_prefix == AMD64_SEG_GS ? 16ul : 0ul);
        amd64_jit_debug("string ip=%llx opcode=%02x packed=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, packed,
                (unsigned long long) next_ip);
#define AMD64_STR_DECL(op) gadget_amd64_str_##op##1(void), gadget_amd64_str_##op##2(void), \
                      gadget_amd64_str_##op##4(void), gadget_amd64_str_##op##8(void)
#define AMD64_STR(op) gadget_amd64_str_##op##1, gadget_amd64_str_##op##2, \
                      gadget_amd64_str_##op##4, gadget_amd64_str_##op##8
        extern void AMD64_STR_DECL(movs), AMD64_STR_DECL(stos), AMD64_STR_DECL(lods),
                AMD64_STR_DECL(scas), AMD64_STR_DECL(cmps);
        static void (*const str_gadgets[5][4])(void) = {
            {AMD64_STR(movs)}, {AMD64_STR(stos)}, {AMD64_STR(lods)},
            {AMD64_STR(scas)}, {AMD64_STR(cmps)},
        };
#undef AMD64_STR
#undef AMD64_STR_DECL
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) str_gadgets[op][lg]);
        gen(state, packed);
        gen(state, (unsigned long) insn.start_ip);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // XCHG reg, [mem] (86, 87), any width, LOCK or not, FS/GS fine: math.S's
    // amd64_xchg_mem*, implicitly locked as on x86 (the spinlock-release idiom).
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 && (insn.opcode == 0x86 || insn.opcode == 0x87)) {
        unsigned size = insn.opcode == 0x86 ? 8
            : insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        extern void gadget_amd64_xchg_mem8(void), gadget_amd64_xchg_mem16(void),
                gadget_amd64_xchg_mem32(void), gadget_amd64_xchg_mem64(void);
        state->amd64_ip = next_ip;
        amd64_jit_debug("xchg-mem ip=%llx size=%u next=%llx",
                (unsigned long long) insn.start_ip, size, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) (size == 8 ? gadget_amd64_xchg_mem8 : size == 16 ? gadget_amd64_xchg_mem16
                : size == 32 ? gadget_amd64_xchg_mem32 : gadget_amd64_xchg_mem64));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            (insn.opcode == 0x86 || insn.opcode == 0x87)) {
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        // (AH..BH -- a byte form without REX naming 4-7 -- is the gadget's
        // too: bits 15 and 16 move it to the register's second byte.)
        if (insn.lock_prefix && amd64_modrm_mod(insn.modrm) == 3)
            return gen_amd64_ud(state);
        if (amd64_modrm_mod(insn.modrm) == 3) {
            unsigned reg_raw = amd64_modrm_reg(insn.modrm);
            unsigned rm_raw = amd64_modrm_rm(insn.modrm);
            unsigned reg_id = reg_raw | (insn.rex.r ? 8 : 0);
            unsigned rm_id = rm_raw | (insn.rex.b ? 8 : 0);
            unsigned long hi = 0;
            if (insn.opcode == 0x86 && !insn.rex.present) {
                if (rm_raw >= 4) {
                    rm_id = rm_raw - 4;
                    hi |= 1ul << 15;
                }
                if (reg_raw >= 4) {
                    reg_id = reg_raw - 4;
                    hi |= 1ul << 16;
                }
            }
            unsigned size = insn.opcode == 0x86
                ? 8
                : (insn.operand_size_prefix ? 16 : (insn.rex.w ? 64 : 32));
            state->amd64_ip = next_ip;
            amd64_jit_debug("xchg-reg-reg-direct ip=%llx opcode=%02x reg=%u rm=%u size=%u next=%llx",
                    (unsigned long long) insn.start_ip,
                    insn.opcode,
                    reg_id,
                    rm_id,
                    size,
                    (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_xchg_reg_reg(void);
            gen(state, (unsigned long) gadget_amd64_xchg_reg_reg);
            gen(state, rm_id | (reg_id << 4) | ((unsigned long) size << 8) | hi);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // (memory: the xchg-mem arm above)
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            (insn.opcode == 0x04 || insn.opcode == 0x05 ||
             insn.opcode == 0x0c || insn.opcode == 0x0d ||
             insn.opcode == 0x14 || insn.opcode == 0x15 ||
             insn.opcode == 0x1c || insn.opcode == 0x1d ||
             insn.opcode == 0x24 || insn.opcode == 0x25 ||
             insn.opcode == 0x2c || insn.opcode == 0x2d ||
             insn.opcode == 0x34 || insn.opcode == 0x35 ||
             insn.opcode == 0x3c || insn.opcode == 0x3d ||
             insn.opcode == 0xa8 || insn.opcode == 0xa9)) {
        if (insn.lock_prefix) {          // #UD, as on hardware
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        bool imm8 = (insn.opcode & 1) == 0;
        bool is_test = insn.opcode == 0xa8 || insn.opcode == 0xa9;
        unsigned size = imm8 ? 8 : insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        // x86 ALU op from the opcode (0=add,1=or,2=adc,3=sbb,4=and,5=sub,6=xor,7=cmp)
        unsigned op = is_test ? 0 : ((insn.opcode >> 3) & 7);
        guest_addr_t imm_ip = state->amd64_ip;
        unsigned long value;
        if (imm8) {
            int8_t i;
            if (!tlb_read(tlb, imm_ip, &i, sizeof(i))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = (unsigned long) (qword_t) (sqword_t) i;
            next_ip = imm_ip + sizeof(i);
        } else if (size == 16) {
            uint16_t i;
            if (!tlb_read(tlb, imm_ip, &i, sizeof(i))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = (unsigned long) i;
            next_ip = imm_ip + sizeof(i);
        } else {
            int32_t i;
            if (!tlb_read(tlb, imm_ip, &i, sizeof(i))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = (unsigned long) (qword_t) (sqword_t) i;
            next_ip = imm_ip + sizeof(i);
        }
#if defined(__aarch64__)
        // Route 32/64-bit add/sub/cmp and and/or/xor (on the accumulator, reg 0)
        // to the same validated cached reg-imm gadgets the modrm 80/81/83 path
        // uses, eliminating the amd64_jit_accum_imm_op bridge + its re-decode.
        // Byte accumulator forms (04/0c/24/2c/34/3c: op AL, imm8) go to the byte
        // reg-imm gadget with AL as the slot, and TEST AL/EAX/RAX, imm (a8/a9) to
        // the reg-imm TEST gadget -- together these were 46% of what cc1 still
        // bridged. adc/sbb (14/1c) and 16-bit keep bridging.
        // 16-bit accumulator forms (66 05/0d/25/2d/35/3d, 66 a9): the gadgets the 16-bit
        // modrm forms already use -- w16_alu_reg_imm for ADD/SUB/CMP, the size-agnostic
        // logic reg-imm for OR/AND/XOR, the reg-imm TEST -- with AX as the register.
        // `cmp ax, imm16` alone was 40% of what cc1 still bridged after round 3.
        if (size == 16 && (is_test || op == 0 || op == 1 || op == 4 || op == 5 ||
                           op == 6 || op == 7)) {
            state->amd64_ip = next_ip;
            amd64_jit_debug("accum-imm16-direct ip=%llx op=%u test=%d value=%llx next=%llx",
                    (unsigned long long) insn.start_ip, op, is_test,
                    (unsigned long long) value, (unsigned long long) next_ip);
            gen_amd64_ensure_reg_cache(state);
            if (is_test) {
                extern void gadget_amd64_cached_test_reg_imm(void);
                gen(state, (unsigned long) gadget_amd64_cached_test_reg_imm);
                gen(state, 16ul << 4);                 // rm 0 = AX
                gen(state, value);
            } else if (op == 1 || op == 4 || op == 6) {
                extern void gadget_amd64_cached_logic_reg_imm(void);
                gen(state, (unsigned long) gadget_amd64_cached_logic_reg_imm);
                gen(state, (unsigned long) insn.opcode | ((unsigned long) op << 8) | (16ul << 16));
                gen(state, value);
                gen_amd64_mark_reg_cache_dirty(state);
            } else {
                extern void gadget_amd64_w16_alu_reg_imm(void);
                gen(state, (unsigned long) gadget_amd64_w16_alu_reg_imm);
                gen(state, (unsigned long) op);        // group | dst 0 (AX)
                gen(state, value);
                if (op != 7)
                    gen_amd64_mark_reg_cache_dirty(state);
            }
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (size == 8 && !is_test &&
                (op == 0 || op == 1 || op == 4 || op == 5 || op == 6 || op == 7)) {
            state->amd64_ip = next_ip;
            amd64_jit_debug("accum-imm8-direct ip=%llx op=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip, op,
                    (unsigned long long) (value & 0xff), (unsigned long long) next_ip);
            if (op == 7 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_CMPJCC)) {
                gen_amd64_cmp_imm(state, 0, 8, value);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            extern void gadget_amd64_byte_alu_reg_imm(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_byte_alu_reg_imm);
            gen(state, (unsigned long) op);          // slot 0 (AL), not high
            gen(state, value & 0xff);
            if (op != 7)
                gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (is_test && (size == 8 || size == 32 || size == 64)) {
            state->amd64_ip = next_ip;
            amd64_jit_debug("accum-test-direct ip=%llx size=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip, size,
                    (unsigned long long) value, (unsigned long long) next_ip);
            if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR) {
                gen_amd64_test_imm(state, 0, size, value);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            extern void gadget_amd64_cached_test_reg_imm(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_cached_test_reg_imm);
            gen(state, (unsigned long) size << 4);   // rm 0 = AL/EAX/RAX
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // adc/sbb (carry-in), 8/16-bit, and test keep bridging.
        if ((size == 32 || size == 64) && !is_test) {
            bool route_arith = (op == 0 || op == 5 || op == 7);
            bool route_logic = (op == 1 || op == 4 || op == 6);
            if (route_arith || route_logic) {
                unsigned long packed = (unsigned long) insn.opcode |
                    ((unsigned long) op << 8) |
                    (0ul << 12) |
                    ((unsigned long) size << 16);
                if (insn.rex.present)
                    packed |= 1ul << 24;
                state->amd64_ip = next_ip;
                amd64_jit_debug("accum-imm-direct ip=%llx opcode=%02x op=%u size=%u value=%llx next=%llx",
                        (unsigned long long) insn.start_ip, insn.opcode, op, size,
                        (unsigned long long) value, (unsigned long long) next_ip);
                if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_CMPJCC) {
                    // The per-register gadgets the 80/81/83 forms use.
                    extern void (*const amd64_ari_gadgets[])(void), (*const amd64_lri_gadgets[])(void);
                    unsigned s64 = size == 64;
                    if (op == 7) {
                        gen_amd64_cmp_imm(state, 0, size, value);
                    } else {
                        gen_amd64_r16_enter(state, 0, 0);
                        gen(state, (unsigned long) (route_logic
                                ? amd64_lri_gadgets[((op == 1 ? 0 : op == 4 ? 1 : 2) * 2 + s64) * 16]
                                : amd64_ari_gadgets[((op == 0 ? 0 : 1) * 2 + s64) * 16]));
                        gen(state, value);
                        gen_amd64_r16_wrote(state, 0);
                    }
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                extern void gadget_amd64_cached_arith_reg_imm(void);
                extern void gadget_amd64_cached_logic_reg_imm(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) (route_logic
                            ? (void (*)(void)) gadget_amd64_cached_logic_reg_imm
                            : (void (*)(void)) gadget_amd64_cached_arith_reg_imm));
                gen(state, packed);
                gen(state, value);
                if (op != 7) // cmp does not write back
                    gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        // Everything else -- ADC/SBB, 16-bit ADC/SBB, 16-bit TEST: amd64_alu_ri
        // on the accumulator (slot 0, whatever REX.B says).
        state->amd64_ip = next_ip;
        amd64_jit_debug("accum-imm-any ip=%llx opcode=%02x size=%u next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, size,
                (unsigned long long) next_ip);
        {
            extern void gadget_amd64_alu_ri8(void), gadget_amd64_alu_ri16(void),
                    gadget_amd64_alu_ri32(void), gadget_amd64_alu_ri64(void);
            gen_amd64_flush_reg_cache(state);
            gen(state, (unsigned long) (size == 8 ? gadget_amd64_alu_ri8 : size == 16 ? gadget_amd64_alu_ri16
                    : size == 32 ? gadget_amd64_alu_ri32 : gadget_amd64_alu_ri64));
            gen(state, (unsigned long) (is_test ? 8 : op));   // dst slot 0, not high
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }

    if (!insn.operand_size_prefix && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.op2 == 0xb6 || insn.op2 == 0xb7 ||
             insn.op2 == 0xbe || insn.op2 == 0xbf) &&
            !((insn.op2 == 0xb6 || insn.op2 == 0xbe) &&
              !insn.rex.present && amd64_modrm_rm(insn.modrm) >= 4)) {
        unsigned src_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned dst_size = insn.rex.w ? 64 : 32;
        next_ip = state->amd64_ip + 1;
        state->amd64_ip = next_ip;
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR) {
            // Per register pair (math.S amd64_mx_*); kinds zb zw sb32 sb64 sw32 sw64.
            extern void (*const amd64_mx_gadgets[])(void);
            bool word = insn.op2 == 0xb7 || insn.op2 == 0xbf, sign = insn.op2 >= 0xbe;
            unsigned kind = !sign ? (word ? 1 : 0) : (word ? 4 : 2) + (dst_size == 64);
            gen_amd64_r16_enter(state, dst_id, src_id);
            gen(state, (unsigned long) amd64_mx_gadgets[(kind * 16 + dst_id) * 16 + src_id]);
            gen_amd64_r16_wrote(state, dst_id);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        amd64_jit_debug("movx-reg-reg-direct ip=%llx op2=%02x src=%u dst=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip,
                insn.op2,
                src_id,
                dst_id,
                dst_size,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_movx_reg_reg(void);
        gen(state, (unsigned long) gadget_amd64_movx_reg_reg);
        gen(state, (unsigned long) insn.op2 |
                ((unsigned long) src_id << 8) |
                ((unsigned long) dst_id << 12) |
                ((unsigned long) dst_size << 16));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
