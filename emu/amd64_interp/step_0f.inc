// Part of emu/amd64_interp.c, which #includes it here:
// amd64_step_to_interrupt's arm for the two-byte (0F) map, #included in its
// switch. Not compiled on its own: kept in amd64_interp.c's translation unit,
// whose static helpers inline into the interpreter's hot path.

    case 0x0f: {
        byte_t op2;
        if (!amd64_fetch_u8(cpu, tlb, &op2)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (op2 == 0x05)
            return INT_AMD64_SYSCALL;
        if (op2 == 0x01) {
            // VMCALL; every other 0f 01 form goes on to the handling below.
            qword_t after_op2 = cpu->amd64_rip;
            byte_t modrm;
            if (amd64_fetch_u8(cpu, tlb, &modrm) && modrm == 0xc1) {
                int intr = amd64_vmcall(cpu);
                if (intr != INT_NONE) {
                    cpu->amd64_rip = saved_rip;
                    return intr;
                }
                break;
            }
            cpu->amd64_rip = after_op2;
        }
        if (op2 == 0x31) {
            qword_t tsc = amd64_rdtsc_value();
            amd64_reg_set(cpu, amd64_rax, 32, (dword_t) tsc);
            amd64_reg_set(cpu, amd64_rdx, 32, (dword_t) (tsc >> 32));
            break;
        }
        if (op2 == 0xa2) {
            dword_t eax = (dword_t) cpu->amd64_regs[amd64_rax];
            dword_t ebx = (dword_t) cpu->amd64_regs[amd64_rbx];
            dword_t ecx = (dword_t) cpu->amd64_regs[amd64_rcx];
            dword_t edx = (dword_t) cpu->amd64_regs[amd64_rdx];
            do_cpuid(&eax, &ebx, &ecx, &edx);
            cpu->amd64_regs[amd64_rax] = eax;
            cpu->amd64_regs[amd64_rbx] = ebx;
            cpu->amd64_regs[amd64_rcx] = ecx;
            cpu->amd64_regs[amd64_rdx] = edx;
            cpu->eax = eax;
            cpu->ebx = ebx;
            cpu->ecx = ecx;
            cpu->edx = edx;
            break;
        }
        if (op2 == 0xa0 || op2 == 0xa1 || op2 == 0xa8 || op2 == 0xa9) {
            int intr = amd64_sreg_op(cpu, tlb, op2, true, rex, operand_size_prefix,
                    seg_prefix, lock_prefix, saved_rip);
            if (intr != INT_NONE)
                return intr;
            break;
        }
        if (op2 == 0x18) {
            struct amd64_modrm modrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (modrm.reg > 3)
                return INT_UNDEFINED;
            break;
        }
        // 0F 0D, the prefetch group: /1 PREFETCHW (what GCC emits for
        // __builtin_prefetch(p, 1) once PRFCHW is enabled), /0 PREFETCH, /2
        // PREFETCHWT1, and every other /reg runs as a prefetch too. None of
        // them can fault, whatever the address, so there is nothing to do but
        // consume the operand. The register form and LOCK are #UD, as on
        // hardware (camd, Zen+).
        if (op2 == 0x0d) {
            struct amd64_modrm modrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (modrm.is_reg || lock_prefix)
                return INT_UNDEFINED;
            break;
        }
        if (op2 == 0xae) {
            struct amd64_modrm modrm;
            int interrupt;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            interrupt = amd64_fxsave_op(cpu, tlb, &modrm, seg_prefix, saved_rip);
            if (interrupt != INT_NONE)
                return interrupt;
            break;
        }
        if (op2 == 0x1e && rep_mode == AMD64_REPZ) {
            byte_t op3;
            if (!amd64_fetch_u8(cpu, tlb, &op3)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (op3 == 0xfa || op3 == 0xfb)
                break;  // ENDBR64 / ENDBR32 -> NOP
            // RDSSPD/RDSSPQ (F3 0F 1E /1, mod==11): read the CET shadow stack
            // pointer. iSH has no shadow stack, so NOP it (op3 is the whole
            // ModRM; the register form has no SIB/displacement). glibc
            // pre-zeroes the destination before the rdssp, so its "shadow
            // stack disabled" path is taken; without this, C++ throw/unwind,
            // gdb, and longjmp probes hit INT_UNDEFINED -> SIGILL.
            if (((op3 >> 3) & 7) == 1 && (op3 >> 6) == 3)
                break;
            return INT_UNDEFINED;
        }
        if (op2 == 0x38) {
            int r38 = amd64_0f38_op(cpu, tlb, saved_rip, rex, seg_prefix,
                    operand_size_prefix, rep_mode);
            if (r38 != INT_NONE)
                return r38;
            break;
        }
        if (op2 == 0x3a) {
            // Three-byte 0F 3A escape: SSSE3 palignr + SSE4.1 insert/extract,
            // imm-blend and round. Mirrors the i386 JIT decode (emu/decode.h)
            // and reuses the shared vec.c helpers; validated bit-exact vs real
            // Intel by tests/remote/corpus/sse4.c. imm8 follows the ModRM (and
            // any SIB/disp), so it is fetched BEFORE any memory operand read so
            // a RIP-relative effective address is computed at the instruction
            // end. pinsr/pextr take a GP/mem r/m (not xmm); REX.W selects the
            // q forms (pinsrq/pextrq).
            byte_t op3;
            if (!amd64_fetch_u8(cpu, tlb, &op3)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            bool known = (op3 >= 0x08 && op3 <= 0x0f) ||
                         (op3 >= 0x14 && op3 <= 0x17) ||
                         op3 == 0x20 || op3 == 0x21 || op3 == 0x22 ||
                         (op3 >= 0x40 && op3 <= 0x42) ||
                         (op3 >= 0x60 && op3 <= 0x63);
            if (!known || !operand_size_prefix || rep_mode != AMD64_REP_NONE)
                return INT_UNDEFINED;
            struct amd64_modrm modrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (modrm.reg >= AMD64_XMM_COUNT)
                return INT_UNDEFINED;
            byte_t imm;
            if (!amd64_fetch_u8(cpu, tlb, &imm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            union xmm_reg *xreg = &cpu->xmm[modrm.reg];
            if (op3 >= 0x08 && op3 <= 0x0f) {
                // round/blend/palignr: xmm/m source. Scalar rounds read only
                // their m32/m64 lane so a narrow operand can't over-read a page.
                unsigned src_bytes = (op3 == 0x0a) ? 4 : (op3 == 0x0b) ? 8 : 16;
                union xmm_reg src = {0};
                if (modrm.is_reg) {
                    if (modrm.rm >= AMD64_XMM_COUNT)
                        return INT_UNDEFINED;
                    src = cpu->xmm[modrm.rm];
                } else {
                    qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                    if (!amd64_mem_read(cpu, tlb, addr, &src, src_bytes)) {
                        cpu->amd64_rip = saved_rip;
                        amd64_sync_legacy_regs(cpu);
                        return INT_PF;
                    }
                }
                switch (op3) {
                    case 0x08: vec_round_ps128(cpu, &src, xreg, imm); break;
                    case 0x09: vec_round_pd128(cpu, &src, xreg, imm); break;
                    case 0x0a: vec_round_ss32(cpu, &src, xreg, imm); break;
                    case 0x0b: vec_round_sd64(cpu, &src, xreg, imm); break;
                    case 0x0c: vec_blend_ps128(cpu, &src, xreg, imm); break;
                    case 0x0d: vec_blend_pd128(cpu, &src, xreg, imm); break;
                    case 0x0e: vec_blend_w128(cpu, &src, xreg, imm); break;
                    default:   vec_palignr128(cpu, &src, xreg, imm); break; // 0x0f
                }
                break;
            }
            if (op3 == 0x21) {
                // insertps: register source selects a dword via imm[7:6]; a
                // memory source is a single m32 (imm[7:6] ignored). imm[5:4]
                // picks the dest lane, imm[3:0] is a per-lane zero mask.
                uint32_t v;
                if (modrm.is_reg) {
                    if (modrm.rm >= AMD64_XMM_COUNT)
                        return INT_UNDEFINED;
                    v = cpu->xmm[modrm.rm].u32[(imm >> 6) & 3];
                } else {
                    qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                    if (!amd64_mem_read(cpu, tlb, addr, &v, 4)) {
                        cpu->amd64_rip = saved_rip;
                        amd64_sync_legacy_regs(cpu);
                        return INT_PF;
                    }
                }
                xreg->u32[(imm >> 4) & 3] = v;
                for (int i = 0; i < 4; i++)
                    if (imm & (1 << i)) xreg->u32[i] = 0;
                break;
            }
            if (op3 >= 0x40 && op3 <= 0x42) {
                // dpps/dppd/mpsadbw: xmm/m128 source, imm8, dst in/out.
                union xmm_reg src = {0};
                if (modrm.is_reg) {
                    if (modrm.rm >= AMD64_XMM_COUNT)
                        return INT_UNDEFINED;
                    src = cpu->xmm[modrm.rm];
                } else {
                    qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                    if (!amd64_mem_read(cpu, tlb, addr, &src, 16)) {
                        cpu->amd64_rip = saved_rip;
                        amd64_sync_legacy_regs(cpu);
                        return INT_PF;
                    }
                }
                switch (op3) {
                    case 0x40: vec_dpps128(cpu, &src, xreg, imm); break;
                    case 0x41: vec_dppd128(cpu, &src, xreg, imm); break;
                    default:   vec_mpsadbw128(cpu, &src, xreg, imm); break; // 0x42
                }
                break;
            }
            if (op3 >= 0x60 && op3 <= 0x63) {
                // pcmp{e,i}str{m,i}: xmm2/m128 source, xmm1 reg = dst. The shared
                // helpers read EAX/EDX (explicit lengths) and write ECX (index
                // forms) / XMM0 (mask forms) / EFLAGS via the legacy register
                // views, so mirror them into the amd64 registers around the call.
                union xmm_reg src = {0};
                if (modrm.is_reg) {
                    if (modrm.rm >= AMD64_XMM_COUNT)
                        return INT_UNDEFINED;
                    src = cpu->xmm[modrm.rm];
                } else {
                    qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                    if (!amd64_mem_read(cpu, tlb, addr, &src, 16)) {
                        cpu->amd64_rip = saved_rip;
                        amd64_sync_legacy_regs(cpu);
                        return INT_PF;
                    }
                }
                cpu->eax = (dword_t) cpu->amd64_regs[amd64_rax];
                cpu->edx = (dword_t) cpu->amd64_regs[amd64_rdx];
                switch (op3) {
                    case 0x60: vec_pcmpestrm128(cpu, &src, xreg, imm); break;
                    case 0x61: vec_pcmpestri128(cpu, &src, xreg, imm); break;
                    case 0x62: vec_pcmpistrm128(cpu, &src, xreg, imm); break;
                    default:   vec_pcmpistri128(cpu, &src, xreg, imm); break; // 0x63
                }
                if (op3 == 0x61 || op3 == 0x63)
                    cpu->amd64_regs[amd64_rcx] = (uint32_t) cpu->ecx; // index -> RCX (zero-extend)
                collapse_flags(cpu);
                break;
            }
            if (op3 == 0x20 || op3 == 0x22) {
                // pinsrb (m8) / pinsrd|pinsrq: insert a GP/mem r/m into a lane.
                unsigned size = op3 == 0x20 ? 8 : (rex.w ? 64 : 32);
                qword_t v;
                if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, size, &v)) {
                    cpu->amd64_rip = saved_rip;
                    amd64_sync_legacy_regs(cpu);
                    return INT_PF;
                }
                if (op3 == 0x20)
                    xreg->u8[imm & 15] = (uint8_t) v;
                else if (rex.w)
                    xreg->qw[imm & 1] = v;
                else
                    xreg->u32[imm & 3] = (uint32_t) v;
                break;
            }
            // pextrb/pextrw/pextrd|pextrq/extractps: extract a lane to a GP/mem
            // r/m. A register destination is zero-extended (write size 32/64).
            qword_t v;
            unsigned size;
            switch (op3) {
                case 0x14: v = xreg->u8[imm & 15]; size = modrm.is_reg ? 32 : 8;  break;
                case 0x15: v = xreg->u16[imm & 7]; size = modrm.is_reg ? 32 : 16; break;
                case 0x16: if (rex.w) { v = xreg->qw[imm & 1]; size = 64; }
                           else       { v = xreg->u32[imm & 3]; size = 32; } break;
                default:   v = xreg->u32[imm & 3]; size = 32; break; // 0x17 extractps
            }
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, size, v)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
            break;
        }
        if (op2 >= 0x80 && op2 <= 0x8f) {
            int32_t rel32;
            if (!amd64_fetch(cpu, tlb, &rel32, sizeof(rel32))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            bool taken = amd64_cond_eval(cpu, op2 & 0xf);
            if (amd64_as_alu_stderr_enabled() &&
                    current != NULL &&
                    current->abi == GUEST_ABI_AMD64 &&
                    strcmp(current->comm, "as") == 0) {
                fprintf(stderr,
                        "amd64 as jcc32: rip=%#llx cc=%u taken=%u target=%#llx cf=%u zf=%u sf=%u of=%u pf=%u af=%u\n",
                        (unsigned long long) saved_rip,
                        op2 & 0xf,
                        taken,
                        (unsigned long long) (cpu->amd64_rip + rel32),
                        cpu->cf, cpu->zf, cpu->sf, cpu->of, cpu->pf, cpu->af);
            }
            amd64_trace_cc1_je_probe(cpu, saved_rip, taken, cpu->amd64_rip + rel32);
            if (taken) {
                qword_t target = cpu->amd64_rip + rel32;
                int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "jcc");
                if (target_interrupt != INT_NONE)
                    return target_interrupt;
                cpu->amd64_rip = target;
            }
            break;
        }
        if (op2 >= 0x40 && op2 <= 0x4f) {
            struct amd64_modrm modrm;
            qword_t src;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &src)) {
                cpu->amd64_rip = saved_rip;
                return INT_GPF;
            }
            // Unconditional write -- see the note on the other CMOVcc copy:
            // real x86-64 writes the destination even when the condition is
            // false, and a 32-bit write zero-extends.
            qword_t cmov_cur = amd64_reg_get(cpu, modrm.reg, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size,
                          amd64_cond_eval(cpu, op2 & 0xf) ? src : cmov_cur);
            break;
        }
        if (op2 >= 0x90 && op2 <= 0x9f) {
            struct amd64_modrm modrm;
            qword_t value = amd64_cond_eval(cpu, op2 & 0xf) ? 1 : 0;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, value))
                goto amd64_gpf_restore;
            break;
        }
        if (op2 == 0xa4 || op2 == 0xa5 || op2 == 0xac || op2 == 0xad) {
            struct amd64_modrm modrm;
            qword_t lhs, rhs, result;
            unsigned count;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (op2 == 0xa4 || op2 == 0xac) {
                uint8_t imm8;
                if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                    cpu->amd64_rip = saved_rip;
                    cpu->segfault_addr = saved_rip;
                    return INT_GPF;
                }
                count = imm8 & (op_size == 64 ? 0x3f : 0x1f);
            } else {
                count = amd64_reg_get(cpu, amd64_rcx, 8) & (op_size == 64 ? 0x3f : 0x1f);
            }
            if (count == 0) {
                amd64_shift_by_zero(cpu, &modrm, op_size);
                break;
            }
            if (count > op_size)
                count %= op_size;
            if (count == 0)
                break;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            if (op2 == 0xa4 || op2 == 0xa5) {
                result = amd64_trunc((lhs << count) | (rhs >> (op_size - count)), op_size);
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                    goto amd64_gpf_restore;
                amd64_set_double_shift_flags(cpu, lhs, result, op_size, count, true);
            } else {
                result = amd64_trunc((amd64_trunc(lhs, op_size) >> count) | (rhs << (op_size - count)), op_size);
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                    goto amd64_gpf_restore;
                amd64_set_double_shift_flags(cpu, lhs, result, op_size, count, false);
            }
            break;
        }
        if (op2 == 0xb8) {
            // POPCNT r, r/m (F3 0F B8). The F3 (REPZ) prefix is mandatory — bare
            // 0F B8 is not POPCNT. Counts set bits in the source operand; ZF is
            // set iff the source is zero, and CF/OF/SF/AF/PF are cleared.
            struct amd64_modrm modrm;
            if (rep_mode != AMD64_REPZ)
                return INT_UNDEFINED;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (amd64_popcnt_op(cpu, tlb, &modrm, seg_prefix, op_size) != INT_NONE)
                goto amd64_gpf_restore;
            break;
        }
        if (op2 == 0xbc || op2 == 0xbd) {
            struct amd64_modrm modrm;
            qword_t src;
            qword_t src_masked;
            qword_t index;
            bool count_zeroes;
            if (rep_mode != AMD64_REP_NONE && rep_mode != AMD64_REPZ)
                return INT_UNDEFINED;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &src))
                goto amd64_gpf_restore;
            src_masked = amd64_trunc(src, op_size);
            count_zeroes = rep_mode == AMD64_REPZ;
            collapse_flags(cpu);
            if (count_zeroes) {
                cpu->cf = src_masked == 0;
                cpu->cf_bit = cpu->cf;
                cpu->zf = 0;
            } else {
                cpu->zf = src_masked == 0;
            }
            cpu->zf_res = 0;
            if (src_masked == 0) {
                if (count_zeroes)
                    amd64_reg_set(cpu, modrm.reg, op_size, op_size);
                break;
            }
            if (op2 == 0xbc) {
                // TZCNT/BSF: trailing-zero count from the LSB doesn't depend
                // on the field's total width, so ctz needs no adjustment.
                index = (op_size == 64)
                        ? (qword_t) __builtin_ctzll(src_masked)
                        : (qword_t) __builtin_ctz((uint32_t) src_masked);
            } else if (count_zeroes) {
                // LZCNT: leading-zero count relative to the operand WIDTH.
                // __builtin_clz always counts against a 32-bit field, so a
                // 16-bit-truncated src (upper 16 bits zero) over-counts by
                // exactly (32 - op_size) leading zeros that aren't part of
                // the real 16-bit field; subtract that back out. (Found via
                // tests/remote/corpus/popcnt_lzcnt_tzcnt.c: this path used
                // to fall through to the BSR bit-index formula below, which
                // is a different value -- e.g. lzcnt16(1) is 15, not 0.)
                index = (op_size == 64)
                        ? (qword_t) __builtin_clzll(src_masked)
                        : (qword_t) (__builtin_clz((uint32_t) src_masked) - (32 - op_size));
            } else {
                // BSR: bit-index of the highest set bit, width-independent.
                index = (op_size == 64)
                        ? (qword_t) (63 - __builtin_clzll(src_masked))
                        : (qword_t) (31 - __builtin_clz((uint32_t) src_masked));
            }
            if (count_zeroes)
                cpu->zf = index == 0;
            amd64_reg_set(cpu, modrm.reg, op_size, index);
            break;
        }
        if (op2 == 0xb6 || op2 == 0xb7 || op2 == 0xbe || op2 == 0xbf) {
            struct amd64_modrm modrm;
            qword_t src;
            unsigned src_size = (op2 == 0xb6 || op2 == 0xbe) ? 8 : 16;
            unsigned dst_size = rex.w ? 64 : (operand_size_prefix ? 16 : 32);
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, src_size, &src))
                goto amd64_gpf_restore;
            if (op2 == 0xbe || op2 == 0xbf)
                src = (qword_t) amd64_sign_extend(src, src_size);
            amd64_reg_set(cpu, modrm.reg, dst_size, src);
            break;
        }
        if (op2 == 0x6e) {
            struct amd64_modrm modrm;
            qword_t src_scalar;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (operand_size_prefix) {
                union xmm_reg value;
                if (modrm.reg >= AMD64_XMM_COUNT)
                    return INT_UNDEFINED;
                if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32, &src_scalar))
                    goto amd64_gpf_restore;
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
                    goto amd64_gpf_restore;
                CPU_MMX(cpu, modrm.reg).qw = rex.w ? src_scalar : (uint32_t) src_scalar;
            }
            break;
        }
        if ((op2 == 0x2c || op2 == 0x2d) && (rep_mode == AMD64_REPZ || rep_mode == AMD64_REPNZ)) {
            struct amd64_modrm modrm;
            qword_t src_scalar;
            qword_t result;
            if (operand_size_prefix)
                return INT_UNDEFINED;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (rep_mode == AMD64_REPNZ) {
                double src_double;
                if (modrm.is_reg) {
                    if (modrm.rm >= AMD64_XMM_COUNT)
                        return INT_UNDEFINED;
                    src_double = cpu->xmm[modrm.rm].f64[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_gpf_restore;
                    src_double = *(double *) &src_scalar;
                }
                result = (op2 == 0x2d) ? amd64_cvt_scalar_to_int(src_double, rex.w)
                                       : amd64_cvtt_scalar_to_int(src_double, rex.w);
            } else {
                float src_float;
                uint32_t src_word;
                if (modrm.is_reg) {
                    if (modrm.rm >= AMD64_XMM_COUNT)
                        return INT_UNDEFINED;
                    src_float = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_gpf_restore;
                    src_word = (uint32_t) src_scalar;
                    src_float = *(float *) &src_word;
                }
                result = (op2 == 0x2d) ? amd64_cvt_scalar_to_int((double) src_float, rex.w)
                                       : amd64_cvtt_scalar_to_int((double) src_float, rex.w);
            }
            amd64_reg_set(cpu, modrm.reg, rex.w ? 64 : 32, result);
            break;
        }
        if (op2 == 0x2a && (rep_mode == AMD64_REPZ || rep_mode == AMD64_REPNZ)) {
            struct amd64_modrm modrm;
            qword_t src_scalar;
            union xmm_reg value;
            if (operand_size_prefix)
                return INT_UNDEFINED;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (modrm.reg >= AMD64_XMM_COUNT)
                return INT_UNDEFINED;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32, &src_scalar))
                goto amd64_gpf_restore;
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPNZ) {
                value.f64[0] = rex.w ? (double) (sqword_t) src_scalar
                                     : (double) (int32_t) src_scalar;
            } else {
                value.f32[0] = rex.w ? (float) (sqword_t) src_scalar
                                     : (float) (int32_t) src_scalar;
            }
            cpu->xmm[modrm.reg] = value;
            break;
        }
        if (op2 == 0x5a && (rep_mode == AMD64_REPZ || rep_mode == AMD64_REPNZ)) {
            struct amd64_modrm modrm;
            qword_t src_scalar;
            union xmm_reg value;
            if (operand_size_prefix)
                return INT_UNDEFINED;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (modrm.reg >= AMD64_XMM_COUNT || (modrm.is_reg && modrm.rm >= AMD64_XMM_COUNT))
                return INT_UNDEFINED;
            value = cpu->xmm[modrm.reg];
            if (rep_mode == AMD64_REPNZ) {
                double src_double;
                if (modrm.is_reg) {
                    src_double = cpu->xmm[modrm.rm].f64[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_gpf_restore;
                    src_double = *(double *) &src_scalar;
                }
                value.f32[0] = (float) src_double;
            } else {
                float src_float;
                uint32_t src_word;
                if (modrm.is_reg) {
                    src_float = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_gpf_restore;
                    src_word = (uint32_t) src_scalar;
                    src_float = *(float *) &src_word;
                }
                value.f64[0] = (double) src_float;
            }
            cpu->xmm[modrm.reg] = value;
            break;
        }
        if ((op2 == 0x2e || op2 == 0x2f) && rep_mode == AMD64_REP_NONE) {
            struct amd64_modrm modrm;
            qword_t src_scalar;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (modrm.reg >= AMD64_XMM_COUNT || (modrm.is_reg && modrm.rm >= AMD64_XMM_COUNT))
                return INT_UNDEFINED;
            if (operand_size_prefix) {
                double lhs, rhs;
                lhs = cpu->xmm[modrm.reg].f64[0];
                if (modrm.is_reg) {
                    rhs = cpu->xmm[modrm.rm].f64[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                        goto amd64_gpf_restore;
                    rhs = *(double *) &src_scalar;
                }
                amd64_set_fp_compare_flags(cpu, lhs < rhs ? -1 : (lhs > rhs ? 1 : 0),
                        isnan(lhs) || isnan(rhs));
            } else {
                float lhs, rhs;
                uint32_t src_word;
                lhs = cpu->xmm[modrm.reg].f32[0];
                if (modrm.is_reg) {
                    rhs = cpu->xmm[modrm.rm].f32[0];
                } else {
                    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                        goto amd64_gpf_restore;
                    src_word = (uint32_t) src_scalar;
                    rhs = *(float *) &src_word;
                }
                amd64_set_fp_compare_flags(cpu, lhs < rhs ? -1 : (lhs > rhs ? 1 : 0),
                        isnan(lhs) || isnan(rhs));
            }
            break;
        }
        // SSE2/MMX packed-integer ops the inline decoder below does not implement:
        // PMULLW/PMULHW (d5/e5), PMULHUW (e4), packed averages (e0/e3), packed
        // shifts by xmm/imm (d1-d3, e1/e2, f1-f3, 71-73), saturating add/sub
        // (e8/e9/ec/ed), signed min/max (ea/ee), PMADDWD (f5) and MOVNTDQ (e7).
        // The shared vector bridge (amd64_jit_0f_vec_rm) implements the complete
        // set the JIT bridges, so decode the modrm here purely to find the
        // instruction end, rewind rip to the instruction start, and hand off.
        // Without this, a basic block that fell back to the interpreter (e.g. a
        // crypto routine touching xmm8-15) hits one of these and raises a bogus
        // #UD even though the JIT path handles it — see sshd-auth pmullw crash.
        if (op2 == 0xd1 || op2 == 0xd2 || op2 == 0xd3 || op2 == 0xd5 ||
                (op2 >= 0xe0 && op2 <= 0xe5) || op2 == 0xe7 ||
                (op2 >= 0xe8 && op2 <= 0xea) || (op2 >= 0xec && op2 <= 0xee) ||
                op2 == 0xf1 || op2 == 0xf2 || op2 == 0xf3 || op2 == 0xf5 ||
                op2 == 0x71 || op2 == 0x72 || op2 == 0x73) {
            struct amd64_modrm modrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            // 71-73 carry a one-byte immediate shift count after the modrm; the
            // rest of these forms have no immediate, so rip already marks the end.
            unsigned long vec_next_ip = (unsigned long) cpu->amd64_rip;
            if (op2 == 0x71 || op2 == 0x72 || op2 == 0x73)
                vec_next_ip += 1;
            cpu->amd64_rip = saved_rip;
            return amd64_jit_0f_vec_rm(cpu, tlb, op2, vec_next_ip);
        }
        // no-66 MMX forms of the packed-int ops added later: punpck{l,h}{bw,wd}
        // + punpckhdq (60/61/68/69/6a), pack ss/us (63/67/6b), saturating
        // add/sub (d8/d9/dc/dd), unsigned min/max (da/de), psadbw (f6). The
        // inline decoder already handles the 66 (XMM) forms, so this is gated to
        // the no-prefix MMX forms and hands them to the bridge. (The saturating
        // signed/min-max e8-ee and pavg/pmulhuw e0/e3/e4 + pmaddwd f5 forms are
        // already delegated by the block above.)
        if (!operand_size_prefix && rep_mode == AMD64_REP_NONE &&
                ((op2 >= 0x60 && op2 <= 0x6b && op2 != 0x62 && op2 != 0x64 &&
                  op2 != 0x65 && op2 != 0x66) ||
                 op2 == 0xd8 || op2 == 0xd9 || op2 == 0xda || op2 == 0xdc ||
                 op2 == 0xdd || op2 == 0xde || op2 == 0xf6)) {
            struct amd64_modrm modrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            unsigned long vec_next_ip = (unsigned long) cpu->amd64_rip;
            cpu->amd64_rip = saved_rip;
            return amd64_jit_0f_vec_rm(cpu, tlb, op2, vec_next_ip);
        }
        // SSE floating-point ops the inline decoder below does not implement:
        // movmskps/pd (50), sqrt (51), rsqrt (52), rcp (53), packed
        // cvtps2pd/cvtpd2ps (5a, scalar cvtss2sd/cvtsd2ss handled above),
        // cvtdq2ps/cvtps2dq/cvttps2dq (5b), and cvtdq2pd/cvttpd2dq/cvtpd2dq
        // (e6). None carry an immediate, so the modrm end marks the instruction
        // end; hand off to the complete vector bridge exactly as the JIT does.
        if (op2 == 0x50 || op2 == 0x51 || op2 == 0x52 || op2 == 0x53 ||
                op2 == 0x5a || op2 == 0x5b || op2 == 0xe6) {
            struct amd64_modrm modrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            unsigned long vec_next_ip = (unsigned long) cpu->amd64_rip;
            cpu->amd64_rip = saved_rip;
            return amd64_jit_0f_vec_rm(cpu, tlb, op2, vec_next_ip);
        }
        if (op2 == 0x10 || op2 == 0x11 || op2 == 0x12 || op2 == 0x13 ||
                op2 == 0x14 || op2 == 0x15 ||
                op2 == 0x16 || op2 == 0x17 ||
                op2 == 0x28 || op2 == 0x29 || op2 == 0x58 || op2 == 0x59 ||
                op2 == 0x5c || op2 == 0x5d || op2 == 0x5e || op2 == 0x54 || op2 == 0x55 ||
                op2 == 0x5f ||
                op2 == 0x56 || op2 == 0x57 || op2 == 0x60 || op2 == 0x61 ||
                op2 == 0x62 || op2 == 0x63 || op2 == 0x67 || op2 == 0x68 || op2 == 0x69 || op2 == 0x6a || op2 == 0x6b || op2 == 0x6c || op2 == 0x6d ||
                op2 == 0x6f || op2 == 0x70 || op2 == 0x7c || op2 == 0x7d || op2 == 0x7e || op2 == 0x7f ||
                op2 == 0x64 || op2 == 0x65 || op2 == 0x66 || op2 == 0x74 || op2 == 0x75 || op2 == 0x76 || op2 == 0xc2 || op2 == 0xc4 || op2 == 0xc5 || op2 == 0xc6 ||
                op2 == 0xd0 || op2 == 0xd4 || op2 == 0xd6 || op2 == 0xd7 ||
                op2 == 0xd8 || op2 == 0xd9 || op2 == 0xda || op2 == 0xdb || op2 == 0xdc || op2 == 0xdd || op2 == 0xde || op2 == 0xdf ||
                op2 == 0xeb || op2 == 0xef ||
                op2 == 0xf0 || op2 == 0xf4 || op2 == 0xf6 ||
                op2 == 0xf8 || op2 == 0xf9 || op2 == 0xfa || op2 == 0xfb ||
                op2 == 0xfc || op2 == 0xfd || op2 == 0xfe) {
            struct amd64_modrm modrm;
            union xmm_reg value;
            union xmm_reg src_xmm;
            qword_t src_scalar;
            uint8_t imm8;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if ((op2 != 0xc5 && modrm.reg >= AMD64_XMM_COUNT) ||
                    (modrm.is_reg && modrm.rm >= AMD64_XMM_COUNT &&
                     !(op2 == 0x7e && operand_size_prefix && rep_mode == AMD64_REP_NONE) &&
                     op2 != 0xc4 && op2 != 0xc5))
                return INT_UNDEFINED;
            if (op2 == 0x10 || op2 == 0x28 || op2 == 0x6f) {
                if (op2 == 0x6f && !(operand_size_prefix || rep_mode == AMD64_REPZ))
                    return INT_UNDEFINED;
                if (op2 == 0x10 && rep_mode == AMD64_REPZ) {
                    if (operand_size_prefix)
                        return INT_UNDEFINED;
                    value = cpu->xmm[modrm.reg];
                    if (modrm.is_reg) {
                        value.u32[0] = cpu->xmm[modrm.rm].u32[0];
                    } else {
                        value.u128 = 0;
                        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                            goto amd64_gpf_restore;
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
                            goto amd64_gpf_restore;
                        value.qw[0] = src_scalar;
                    }
                    cpu->xmm[modrm.reg] = value;
                } else {
                    if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &value))
                        goto amd64_gpf_restore;
                    cpu->xmm[modrm.reg] = value;
                }
            } else if (op2 == 0x11 || op2 == 0x29 || op2 == 0x7f) {
                if (op2 == 0x7f && !operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                    // 0F 7F (no mandatory prefix): movq mm/m64, mm — MMX store.
                    // The shared JIT bridge (amd64_jit_0f_vec_rm, movq_mm_store)
                    // implements this; mirror it here so a basic block that falls
                    // back to the interpreter mid-MMX (e.g. libgcrypt SHA
                    // shuttling state through mm0-7) does not raise a bogus #UD.
                    // The MMX load (0F 6F) and the 0xd6 MMX<->XMM moves are
                    // already handled; this completes the store side. Guard the
                    // MMX register indices to <8, as the bridge and 0x7e do.
                    if (modrm.reg >= 8 || (modrm.is_reg && modrm.rm >= 8))
                        return INT_UNDEFINED;
                    if (modrm.is_reg) {
                        CPU_MMX(cpu, modrm.rm) = CPU_MMX(cpu, modrm.reg);
                    } else if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64,
                                   CPU_MMX(cpu, modrm.reg).qw)) {
                        goto amd64_gpf_restore;
                    }
                } else if (op2 == 0x7f && !(operand_size_prefix || rep_mode == AMD64_REPZ)) {
                    return INT_UNDEFINED;
                } else if (op2 == 0x11 && rep_mode == AMD64_REPZ) {
                    if (operand_size_prefix)
                        return INT_UNDEFINED;
                    if (modrm.is_reg) {
                        cpu->xmm[modrm.rm].u32[0] = cpu->xmm[modrm.reg].u32[0];
                    } else if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 32,
                                   cpu->xmm[modrm.reg].u32[0])) {
                        goto amd64_gpf_restore;
                    }
                } else if (op2 == 0x11 && rep_mode == AMD64_REPNZ) {
                    if (operand_size_prefix)
                        return INT_UNDEFINED;
                    if (modrm.is_reg) {
                        cpu->xmm[modrm.rm].qw[0] = cpu->xmm[modrm.reg].qw[0];
                    } else if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64,
                                   cpu->xmm[modrm.reg].qw[0])) {
                        goto amd64_gpf_restore;
                    }
                } else {
                    value = cpu->xmm[modrm.reg];
                    if (!amd64_write_xmm_rm(cpu, tlb, &modrm, seg_prefix, &value))
                        goto amd64_gpf_restore;
                }
            } else if (op2 == 0x12) {
                if (rep_mode == AMD64_REPZ) {
                    // movsldup (F3 0F 12): duplicate even singles [s0,s0,s2,s2].
                    if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                        goto amd64_gpf_restore;
                    vec_movsldup128(NULL, &src_xmm, &cpu->xmm[modrm.reg]);
                } else if (rep_mode == AMD64_REPNZ) {
                    // movddup (F2 0F 12): duplicate the low double; mem reads m64.
                    if (modrm.is_reg) {
                        src_xmm = cpu->xmm[modrm.rm];
                    } else {
                        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                            goto amd64_gpf_restore;
                        src_xmm.qw[0] = src_scalar;
                    }
                    vec_movddup64(NULL, &src_xmm, &cpu->xmm[modrm.reg]);
                } else {
                    // movhlps (reg form) / movlps / movlpd (mem form).
                    if (operand_size_prefix && modrm.is_reg)
                        return INT_UNDEFINED;
                    value = cpu->xmm[modrm.reg];
                    if (modrm.is_reg) {
                        value.qw[0] = cpu->xmm[modrm.rm].qw[1];
                    } else {
                        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                            goto amd64_gpf_restore;
                        value.qw[0] = src_scalar;
                    }
                    cpu->xmm[modrm.reg] = value;
                }
            } else if (op2 == 0x13) {
                // movlps (NP) / movlpd (66) m64, xmm: both store xmm[63:0] to
                // memory, so the 66 (movlpd) form must be accepted too -- it was
                // wrongly #UD'd (chronyd movlpd [rsp+x],xmm). reg form is #UD.
                if (rep_mode != AMD64_REP_NONE || modrm.is_reg)
                    return INT_UNDEFINED;
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64, cpu->xmm[modrm.reg].qw[0]))
                    goto amd64_gpf_restore;
            } else if (op2 == 0x14 || op2 == 0x15) {
                if (rep_mode != AMD64_REP_NONE)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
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
            } else if (op2 == 0x58 || op2 == 0x59 || op2 == 0x5c || op2 == 0x5d || op2 == 0x5e || op2 == 0x5f) {
                value = cpu->xmm[modrm.reg];
                if (rep_mode == AMD64_REPZ) {
                    if (operand_size_prefix)
                        return INT_UNDEFINED;
                    {
                        float lhs, rhs;
                        uint32_t src_word;
                        lhs = value.f32[0];
                        if (modrm.is_reg) {
                            rhs = cpu->xmm[modrm.rm].f32[0];
                        } else {
                            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 32, &src_scalar))
                                goto amd64_gpf_restore;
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
                    }
                } else if (rep_mode == AMD64_REPNZ) {
                    if (operand_size_prefix)
                        return INT_UNDEFINED;
                    {
                        double lhs, rhs;
                        lhs = value.f64[0];
                        if (modrm.is_reg) {
                            rhs = cpu->xmm[modrm.rm].f64[0];
                        } else {
                            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                                goto amd64_gpf_restore;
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
                    }
                } else {
                    if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                        goto amd64_gpf_restore;
                    if (operand_size_prefix) {
                        switch (op2) {
                        case 0x58:
                            value.f64[0] += src_xmm.f64[0];
                            value.f64[1] += src_xmm.f64[1];
                            break;
                        case 0x59:
                            value.f64[0] *= src_xmm.f64[0];
                            value.f64[1] *= src_xmm.f64[1];
                            break;
                        case 0x5c:
                            value.f64[0] -= src_xmm.f64[0];
                            value.f64[1] -= src_xmm.f64[1];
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
                            value.f32[0] += src_xmm.f32[0];
                            value.f32[1] += src_xmm.f32[1];
                            value.f32[2] += src_xmm.f32[2];
                            value.f32[3] += src_xmm.f32[3];
                            break;
                        case 0x59:
                            value.f32[0] *= src_xmm.f32[0];
                            value.f32[1] *= src_xmm.f32[1];
                            value.f32[2] *= src_xmm.f32[2];
                            value.f32[3] *= src_xmm.f32[3];
                            break;
                        case 0x5c:
                            value.f32[0] -= src_xmm.f32[0];
                            value.f32[1] -= src_xmm.f32[1];
                            value.f32[2] -= src_xmm.f32[2];
                            value.f32[3] -= src_xmm.f32[3];
                            break;
                        case 0x5d:
                            value.f32[0] = value.f32[0] < src_xmm.f32[0] ? value.f32[0] : src_xmm.f32[0];
                            value.f32[1] = value.f32[1] < src_xmm.f32[1] ? value.f32[1] : src_xmm.f32[1];
                            value.f32[2] = value.f32[2] < src_xmm.f32[2] ? value.f32[2] : src_xmm.f32[2];
                            value.f32[3] = value.f32[3] < src_xmm.f32[3] ? value.f32[3] : src_xmm.f32[3];
                            break;
                        case 0x5e:
                            value.f32[0] /= src_xmm.f32[0];
                            value.f32[1] /= src_xmm.f32[1];
                            value.f32[2] /= src_xmm.f32[2];
                            value.f32[3] /= src_xmm.f32[3];
                            break;
                        case 0x5f:
                            value.f32[0] = value.f32[0] > src_xmm.f32[0] ? value.f32[0] : src_xmm.f32[0];
                            value.f32[1] = value.f32[1] > src_xmm.f32[1] ? value.f32[1] : src_xmm.f32[1];
                            value.f32[2] = value.f32[2] > src_xmm.f32[2] ? value.f32[2] : src_xmm.f32[2];
                            value.f32[3] = value.f32[3] > src_xmm.f32[3] ? value.f32[3] : src_xmm.f32[3];
                            break;
                        }
                    }
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 >= 0x54 && op2 <= 0x57) {
                if (rep_mode != AMD64_REP_NONE)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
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
            } else if ((op2 >= 0x64 && op2 <= 0x66) || (op2 >= 0x74 && op2 <= 0x76)) {
                if (!operand_size_prefix || rep_mode != AMD64_REP_NONE)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                switch (op2) {
                case 0x64:
                    for (int i = 0; i < 16; i++)
                        value.u8[i] = (int8_t) value.u8[i] > (int8_t) src_xmm.u8[i] ? 0xff : 0x00;
                    break;
                case 0x65:
                    for (int i = 0; i < 8; i++)
                        value.u16[i] = (int16_t) value.u16[i] > (int16_t) src_xmm.u16[i] ? 0xffff : 0x0000;
                    break;
                case 0x66:
                    for (int i = 0; i < 4; i++)
                        value.u32[i] = (int32_t) value.u32[i] > (int32_t) src_xmm.u32[i] ? 0xffffffffu : 0;
                    break;
                case 0x74:
                    for (int i = 0; i < 16; i++)
                        value.u8[i] = value.u8[i] == src_xmm.u8[i] ? 0xff : 0x00;
                    break;
                case 0x75:
                    for (int i = 0; i < 8; i++)
                        value.u16[i] = value.u16[i] == src_xmm.u16[i] ? 0xffff : 0x0000;
                    break;
                case 0x76:
                    for (int i = 0; i < 4; i++)
                        value.u32[i] = value.u32[i] == src_xmm.u32[i] ? 0xffffffffu : 0;
                    break;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0x16) {
                if (rep_mode == AMD64_REPZ) {
                    // movshdup (F3 0F 16): duplicate odd singles [s1,s1,s3,s3].
                    if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                        goto amd64_gpf_restore;
                    vec_movshdup128(NULL, &src_xmm, &cpu->xmm[modrm.reg]);
                } else if (rep_mode != AMD64_REP_NONE) {
                    return INT_UNDEFINED;
                } else {
                    // movlhps (reg form) / movhps / movhpd (mem form).
                    if (operand_size_prefix && modrm.is_reg)
                        return INT_UNDEFINED;
                    value = cpu->xmm[modrm.reg];
                    if (modrm.is_reg) {
                        value.qw[1] = cpu->xmm[modrm.rm].qw[0];
                    } else {
                        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                            goto amd64_gpf_restore;
                        value.qw[1] = src_scalar;
                    }
                    cpu->xmm[modrm.reg] = value;
                }
            } else if (op2 == 0x17) {
                // movhps (NP) / movhpd (66) m64, xmm: both store xmm[127:64], so
                // accept the 66 (movhpd) form too (was wrongly #UD'd). reg #UD.
                if (modrm.is_reg)
                    return INT_UNDEFINED;
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64, cpu->xmm[modrm.reg].qw[1]))
                    goto amd64_gpf_restore;
            } else if (op2 == 0x7c || op2 == 0x7d || op2 == 0xd0) {
                int rh = amd64_sse3_haddsub(cpu, tlb, &modrm, seg_prefix,
                        operand_size_prefix, rep_mode, (byte_t) op2);
                if (rh == INT_UNDEFINED)
                    return INT_UNDEFINED;
                if (rh != INT_NONE)
                    goto amd64_gpf_restore;
            } else if (op2 == 0xf0) {
                // lddqu (F2 0F F0): unaligned 128-bit load (behaves like movdqu).
                if (rep_mode != AMD64_REPNZ || operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                cpu->xmm[modrm.reg] = src_xmm;
            } else if (op2 == 0x60 || op2 == 0x61 || op2 == 0x62 ||
                       op2 == 0x68 || op2 == 0x69 || op2 == 0x6a ||
                       op2 == 0x6c || op2 == 0x6d) {
                union xmm_reg dst = cpu->xmm[modrm.reg];
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                if (op2 == 0x60) {
                    value.u8[0] = dst.u8[0];
                    value.u8[1] = src_xmm.u8[0];
                    value.u8[2] = dst.u8[1];
                    value.u8[3] = src_xmm.u8[1];
                    value.u8[4] = dst.u8[2];
                    value.u8[5] = src_xmm.u8[2];
                    value.u8[6] = dst.u8[3];
                    value.u8[7] = src_xmm.u8[3];
                    value.u8[8] = dst.u8[4];
                    value.u8[9] = src_xmm.u8[4];
                    value.u8[10] = dst.u8[5];
                    value.u8[11] = src_xmm.u8[5];
                    value.u8[12] = dst.u8[6];
                    value.u8[13] = src_xmm.u8[6];
                    value.u8[14] = dst.u8[7];
                    value.u8[15] = src_xmm.u8[7];
                } else if (op2 == 0x61) {
                    value.u16[0] = dst.u16[0];
                    value.u16[1] = src_xmm.u16[0];
                    value.u16[2] = dst.u16[1];
                    value.u16[3] = src_xmm.u16[1];
                    value.u16[4] = dst.u16[2];
                    value.u16[5] = src_xmm.u16[2];
                    value.u16[6] = dst.u16[3];
                    value.u16[7] = src_xmm.u16[3];
                } else if (op2 == 0x62) {
                    value.u32[0] = dst.u32[0];
                    value.u32[1] = src_xmm.u32[0];
                    value.u32[2] = dst.u32[1];
                    value.u32[3] = src_xmm.u32[1];
                } else if (op2 == 0x68) {
                    value.u8[0] = dst.u8[8];
                    value.u8[1] = src_xmm.u8[8];
                    value.u8[2] = dst.u8[9];
                    value.u8[3] = src_xmm.u8[9];
                    value.u8[4] = dst.u8[10];
                    value.u8[5] = src_xmm.u8[10];
                    value.u8[6] = dst.u8[11];
                    value.u8[7] = src_xmm.u8[11];
                    value.u8[8] = dst.u8[12];
                    value.u8[9] = src_xmm.u8[12];
                    value.u8[10] = dst.u8[13];
                    value.u8[11] = src_xmm.u8[13];
                    value.u8[12] = dst.u8[14];
                    value.u8[13] = src_xmm.u8[14];
                    value.u8[14] = dst.u8[15];
                    value.u8[15] = src_xmm.u8[15];
                } else if (op2 == 0x69) {
                    value.u16[0] = dst.u16[4];
                    value.u16[1] = src_xmm.u16[4];
                    value.u16[2] = dst.u16[5];
                    value.u16[3] = src_xmm.u16[5];
                    value.u16[4] = dst.u16[6];
                    value.u16[5] = src_xmm.u16[6];
                    value.u16[6] = dst.u16[7];
                    value.u16[7] = src_xmm.u16[7];
                } else if (op2 == 0x6a) {
                    value.u32[0] = dst.u32[2];
                    value.u32[1] = src_xmm.u32[2];
                    value.u32[2] = dst.u32[3];
                    value.u32[3] = src_xmm.u32[3];
                } else if (op2 == 0x6c) {
                    value = dst;
                    value.qw[1] = src_xmm.qw[0];
                } else {
                    value.qw[0] = dst.qw[1];
                    value.qw[1] = src_xmm.qw[1];
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0x63 || op2 == 0x67 || op2 == 0x6b) {
                union xmm_reg dst = cpu->xmm[modrm.reg];
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                if (op2 == 0x63) {
                    for (int i = 0; i < 8; i++) {
                        int16_t word = (int16_t) dst.u16[i];
                        value.u8[i] = word > INT8_MAX ? INT8_MAX : word < INT8_MIN ? INT8_MIN : (int8_t) word;
                    }
                    for (int i = 0; i < 8; i++) {
                        int16_t word = (int16_t) src_xmm.u16[i];
                        value.u8[8 + i] = word > INT8_MAX ? INT8_MAX : word < INT8_MIN ? INT8_MIN : (int8_t) word;
                    }
                } else if (op2 == 0x67) {
                    for (int i = 0; i < 8; i++) {
                        int16_t word = (int16_t) dst.u16[i];
                        value.u8[i] = word > UINT8_MAX ? UINT8_MAX : word < 0 ? 0 : (uint8_t) word;
                    }
                    for (int i = 0; i < 8; i++) {
                        int16_t word = (int16_t) src_xmm.u16[i];
                        value.u8[8 + i] = word > UINT8_MAX ? UINT8_MAX : word < 0 ? 0 : (uint8_t) word;
                    }
                } else {
                    for (int i = 0; i < 4; i++) {
                        int32_t dword = (int32_t) dst.u32[i];
                        value.u16[i] = dword > INT16_MAX ? INT16_MAX : dword < INT16_MIN ? INT16_MIN : (int16_t) dword;
                    }
                    for (int i = 0; i < 4; i++) {
                        int32_t dword = (int32_t) src_xmm.u32[i];
                        value.u16[4 + i] = dword > INT16_MAX ? INT16_MAX : dword < INT16_MIN ? INT16_MIN : (int16_t) dword;
                    }
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0x7e) {
                if (rep_mode == AMD64_REPZ && !operand_size_prefix) {
                    value.u128 = 0;
                    if (modrm.is_reg) {
                        value.qw[0] = cpu->xmm[modrm.rm].qw[0];
                    } else {
                        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                            goto amd64_gpf_restore;
                        value.qw[0] = src_scalar;
                    }
                    cpu->xmm[modrm.reg] = value;
                } else if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                    qword_t scalar = rex.w ? cpu->xmm[modrm.reg].qw[0]
                                           : cpu->xmm[modrm.reg].u32[0];
                    if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32, scalar))
                        goto amd64_gpf_restore;
                } else if (rep_mode == AMD64_REP_NONE && !operand_size_prefix) {
                    // 0F 7E (no prefix): movd/movq r/m, mm — MMX store to a GPR
                    // or memory (movd = 32-bit, movq with REX.W = 64-bit). This
                    // is the sibling of the 0F 7F MMX store above; the JIT bridge
                    // (amd64_jit_0f_vec_rm 0x7e) already handles it, so mirror it
                    // here for the interpreter fallback. reg is an MMX index <8.
                    if (modrm.reg >= 8)
                        return INT_UNDEFINED;
                    qword_t scalar = rex.w ? CPU_MMX(cpu, modrm.reg).qw
                                           : (uint32_t) CPU_MMX(cpu, modrm.reg).qw;
                    if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 64 : 32, scalar))
                        goto amd64_gpf_restore;
                } else {
                    return INT_UNDEFINED;
                }
            } else if (op2 == 0x70) {
                if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                    cpu->amd64_rip = saved_rip;
                    cpu->segfault_addr = saved_rip;
                    return INT_GPF;
                }
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                if (operand_size_prefix) {
                    for (int i = 0; i < 4; i++)
                        value.u32[i] = src_xmm.u32[(imm8 >> (i * 2)) & 3];
                } else if (rep_mode == AMD64_REPNZ) {
                    value = src_xmm;
                    for (int i = 0; i < 4; i++)
                        value.u16[i] = src_xmm.u16[(imm8 >> (i * 2)) & 3];
                } else if (rep_mode == AMD64_REPZ) {
                    value = src_xmm;
                    for (int i = 0; i < 4; i++)
                        value.u16[4 + i] = src_xmm.u16[4 + ((imm8 >> (i * 2)) & 3)];
                } else {
                    return INT_UNDEFINED;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xc2) {
                if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                    cpu->amd64_rip = saved_rip;
                    cpu->segfault_addr = saved_rip;
                    return INT_GPF;
                }
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                imm8 &= 7;
                if (rep_mode == AMD64_REPNZ) {
                    vec_single_fcmp64(cpu, &src_xmm.f64[0], &value, imm8);
                } else if (rep_mode == AMD64_REPZ) {
                    vec_single_fcmp32(cpu, &src_xmm.f32[0], &value, imm8);
                } else if (operand_size_prefix) {
                    vec_fcmp_p64(cpu, &src_xmm, &value, imm8);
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
                if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                    cpu->amd64_rip = saved_rip;
                    cpu->segfault_addr = saved_rip;
                    return INT_GPF;
                }
                if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 16, &src_scalar))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                value.u16[imm8 & 7] = (uint16_t) src_scalar;
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xc5) {
                if (!operand_size_prefix || rep_mode != AMD64_REP_NONE)
                    return INT_UNDEFINED;
                if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                    cpu->amd64_rip = saved_rip;
                    cpu->segfault_addr = saved_rip;
                    return INT_GPF;
                }
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                amd64_reg_set(cpu, modrm.reg, 32, src_xmm.u16[imm8 & 7]);
            } else if (op2 == 0xc6) {
                if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                    cpu->amd64_rip = saved_rip;
                    cpu->segfault_addr = saved_rip;
                    return INT_GPF;
                }
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                if (operand_size_prefix) {
                    value.qw[0] = cpu->xmm[modrm.reg].qw[(imm8 >> 0) & 1];
                    value.qw[1] = src_xmm.qw[(imm8 >> 1) & 1];
                } else {
                    value.u32[0] = cpu->xmm[modrm.reg].u32[(imm8 >> 0) & 3];
                    value.u32[1] = cpu->xmm[modrm.reg].u32[(imm8 >> 2) & 3];
                    value.u32[2] = src_xmm.u32[(imm8 >> 4) & 3];
                    value.u32[3] = src_xmm.u32[(imm8 >> 6) & 3];
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xd6) {
                if (operand_size_prefix && rep_mode == AMD64_REP_NONE) {
                    // 66 0F D6: movq xmm/m64, xmm (store low qword)
                    if (modrm.is_reg)
                        return INT_UNDEFINED;
                    if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 64, cpu->xmm[modrm.reg].qw[0]))
                        goto amd64_gpf_restore;
                } else if (rep_mode == AMD64_REPZ && !operand_size_prefix &&
                           modrm.is_reg && modrm.rm < 8) {
                    // F3 0F D6: movq2dq xmm, mm — copy the 64-bit MMX register
                    // into the low qword of the XMM register, zero the upper
                    // qword. Register-only (gpgv SHA shuttles MMX<->XMM here).
                    cpu->xmm[modrm.reg].qw[0] = CPU_MMX(cpu, modrm.rm).qw;
                    cpu->xmm[modrm.reg].qw[1] = 0;
                } else if (rep_mode == AMD64_REPNZ && !operand_size_prefix &&
                           modrm.is_reg && modrm.reg < 8) {
                    // F2 0F D6: movdq2q mm, xmm — copy the low qword of the XMM
                    // register into the MMX register. Register-only.
                    CPU_MMX(cpu, modrm.reg).qw = cpu->xmm[modrm.rm].qw[0];
                } else {
                    return INT_UNDEFINED;
                }
            } else if (op2 == 0xd7) {
                uint32_t mask = 0;
                if (!operand_size_prefix || rep_mode != AMD64_REP_NONE)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                for (int i = 0; i < 16; i++)
                    mask |= ((src_xmm.u8[i] >> 7) & 1u) << i;
                amd64_reg_set(cpu, modrm.reg, 32, mask);
            } else if (op2 == 0xd4) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                value.qw[0] += src_xmm.qw[0];
                value.qw[1] += src_xmm.qw[1];
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xf4) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                value.qw[0] = (uint64_t) value.u32[0] * src_xmm.u32[0];
                value.qw[1] = (uint64_t) value.u32[2] * src_xmm.u32[2];
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xfc || op2 == 0xfd || op2 == 0xfe) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                if (op2 == 0xfc) {
                    for (int i = 0; i < 16; i++)
                        value.u8[i] += src_xmm.u8[i];
                } else if (op2 == 0xfd) {
                    for (int i = 0; i < 8; i++)
                        value.u16[i] += src_xmm.u16[i];
                } else {
                    for (int i = 0; i < 4; i++)
                        value.u32[i] += src_xmm.u32[i];
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xf6) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value.u128 = 0;
                for (int lane = 0; lane < 2; lane++) {
                    uint16_t sum = 0;
                    for (int i = 0; i < 8; i++) {
                        unsigned idx = lane * 8 + i;
                        uint8_t lhs = cpu->xmm[modrm.reg].u8[idx];
                        uint8_t rhs = src_xmm.u8[idx];
                        sum += lhs > rhs ? (uint16_t) (lhs - rhs) : (uint16_t) (rhs - lhs);
                    }
                    value.u16[lane * 4] = sum;
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xf8 || op2 == 0xf9 || op2 == 0xfa || op2 == 0xfb) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                if (op2 == 0xf8) {
                    for (int i = 0; i < 16; i++)
                        value.u8[i] -= src_xmm.u8[i];
                } else if (op2 == 0xf9) {
                    for (int i = 0; i < 8; i++)
                        value.u16[i] -= src_xmm.u16[i];
                } else if (op2 == 0xfa) {
                    for (int i = 0; i < 4; i++)
                        value.u32[i] -= src_xmm.u32[i];
                } else {
                    value.qw[0] -= src_xmm.qw[0];
                    value.qw[1] -= src_xmm.qw[1];
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xd8 || op2 == 0xd9 || op2 == 0xdc || op2 == 0xdd || op2 == 0xde) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                if (op2 == 0xd8) {
                    for (int i = 0; i < 16; i++)
                        value.u8[i] = value.u8[i] > src_xmm.u8[i] ? (uint8_t) (value.u8[i] - src_xmm.u8[i]) : 0;
                } else if (op2 == 0xd9) {
                    for (int i = 0; i < 8; i++)
                        value.u16[i] = value.u16[i] > src_xmm.u16[i] ? (uint16_t) (value.u16[i] - src_xmm.u16[i]) : 0;
                } else if (op2 == 0xdc) {
                    for (int i = 0; i < 16; i++) {
                        uint16_t sum = (uint16_t) value.u8[i] + (uint16_t) src_xmm.u8[i];
                        value.u8[i] = sum > 0xff ? 0xff : (uint8_t) sum;
                    }
                } else if (op2 == 0xdd) {
                    for (int i = 0; i < 8; i++) {
                        uint32_t sum = (uint32_t) value.u16[i] + (uint32_t) src_xmm.u16[i];
                        value.u16[i] = sum > 0xffff ? 0xffff : (uint16_t) sum;
                    }
                } else {
                    for (int i = 0; i < 16; i++)
                        value.u8[i] = value.u8[i] > src_xmm.u8[i] ? value.u8[i] : src_xmm.u8[i];
                }
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xda) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                for (int i = 0; i < 16; i++)
                    value.u8[i] = value.u8[i] < src_xmm.u8[i] ? value.u8[i] : src_xmm.u8[i];
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xdb) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                value.qw[0] &= src_xmm.qw[0];
                value.qw[1] &= src_xmm.qw[1];
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xdf) {
                if (operand_size_prefix) {
                    // 66 0F DF: pandn xmm (existing).
                    if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                        goto amd64_gpf_restore;
                    value = cpu->xmm[modrm.reg];
                    value.qw[0] = ~value.qw[0] & src_xmm.qw[0];
                    value.qw[1] = ~value.qw[1] & src_xmm.qw[1];
                    cpu->xmm[modrm.reg] = value;
                } else if (rep_mode == AMD64_REP_NONE) {
                    // 0F DF (no prefix): pandn mm — MMX (dst = ~dst & src). The
                    // JIT bridge handles this; mirror it for the interpreter
                    // fallback. mm[] has 8 entries, so guard the index <8.
                    if (modrm.reg >= 8 || (modrm.is_reg && modrm.rm >= 8))
                        return INT_UNDEFINED;
                    union mm_reg src_mm, dst_mm;
                    if (modrm.is_reg) {
                        src_mm = CPU_MMX(cpu, modrm.rm);
                    } else {
                        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &src_scalar))
                            goto amd64_gpf_restore;
                        src_mm.qw = src_scalar;
                    }
                    dst_mm = CPU_MMX(cpu, modrm.reg);
                    vec_andn64(NULL, &src_mm, &dst_mm);
                    CPU_MMX(cpu, modrm.reg) = dst_mm;
                } else {
                    return INT_UNDEFINED;
                }
            } else if (op2 == 0xeb) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                value.qw[0] |= src_xmm.qw[0];
                value.qw[1] |= src_xmm.qw[1];
                cpu->xmm[modrm.reg] = value;
            } else if (op2 == 0xef) {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                value.qw[0] ^= src_xmm.qw[0];
                value.qw[1] ^= src_xmm.qw[1];
                cpu->xmm[modrm.reg] = value;
            } else {
                if (!operand_size_prefix)
                    return INT_UNDEFINED;
                if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src_xmm))
                    goto amd64_gpf_restore;
                value = cpu->xmm[modrm.reg];
                value.qw[1] = src_xmm.qw[0];
                cpu->xmm[modrm.reg] = value;
            }
            break;
        }
        if (op2 == 0x71 || op2 == 0x72 || op2 == 0x73) {
            struct amd64_modrm modrm;
            union xmm_reg value;
            uint8_t imm8;
            unsigned count;
            if (!operand_size_prefix)
                return INT_UNDEFINED;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (!modrm.is_reg || modrm.rm >= AMD64_XMM_COUNT)
                return INT_UNDEFINED;
            if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            value = cpu->xmm[modrm.rm];
            if (op2 == 0x71) {
                count = imm8 > 15 ? 15 : imm8;
                switch (modrm.reg) {
                case 2:
                    for (int i = 0; i < 8; i++)
                        value.u16[i] = imm8 > 15 ? 0 : (value.u16[i] >> count);
                    break;
                case 4:
                    for (int i = 0; i < 8; i++)
                        value.u16[i] = imm8 > 15 ? ((int16_t) value.u16[i] < 0 ? UINT16_MAX : 0)
                                                 : (uint16_t) (((int16_t) value.u16[i]) >> count);
                    break;
                case 6:
                    for (int i = 0; i < 8; i++)
                        value.u16[i] = imm8 > 15 ? 0 : (uint16_t) (value.u16[i] << count);
                    break;
                default:
                    return INT_UNDEFINED;
                }
            } else if (op2 == 0x72) {
                count = imm8 > 31 ? 31 : imm8;
                switch (modrm.reg) {
                case 2:
                    for (int i = 0; i < 4; i++)
                        value.u32[i] = imm8 > 31 ? 0 : (value.u32[i] >> count);
                    break;
                case 4:
                    for (int i = 0; i < 4; i++)
                        value.u32[i] = imm8 > 31 ? ((int32_t) value.u32[i] < 0 ? UINT32_MAX : 0)
                                                 : (uint32_t) (((int32_t) value.u32[i]) >> count);
                    break;
                case 6:
                    for (int i = 0; i < 4; i++)
                        value.u32[i] = imm8 > 31 ? 0 : (value.u32[i] << count);
                    break;
                default:
                    return INT_UNDEFINED;
                }
            } else {
                count = imm8 > 63 ? 63 : imm8;
                switch (modrm.reg) {
                case 2:
                    for (int i = 0; i < 2; i++)
                        value.qw[i] = imm8 > 63 ? 0 : (value.qw[i] >> count);
                    break;
                case 3:
                    if (imm8 >= 16)
                        value.u128 = 0;
                    else
                        value.u128 >>= imm8 * 8;
                    break;
                case 6:
                    for (int i = 0; i < 2; i++)
                        value.qw[i] = imm8 > 63 ? 0 : (value.qw[i] << count);
                    break;
                case 7:
                    if (imm8 >= 16)
                        value.u128 = 0;
                    else
                        value.u128 <<= imm8 * 8;
                    break;
                default:
                    return INT_UNDEFINED;
                }
            }
            cpu->xmm[modrm.rm] = value;
            break;
        }
        if (op2 == 0xa3) {
            struct amd64_modrm modrm;
            qword_t lhs;
            qword_t addr;
            qword_t bit;
            qword_t bit_index;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            bit_index = amd64_reg_get(cpu, modrm.reg, op_size);
            if (!amd64_read_bt_operand(cpu, tlb, &modrm, seg_prefix, op_size,
                    bit_index, true, true, &lhs, &addr, &bit))
                goto amd64_gpf_restore;
            (void) addr;
            collapse_flags(cpu);
            cpu->cf = (amd64_trunc(lhs, op_size) >> bit) & 1;
            amd64_trace_as_bt(cpu, op2, op_size, !modrm.is_reg, bit_index, bit, addr, lhs, lhs);
            cpu->cf_bit = cpu->cf;
            break;
        }
        if (op2 == 0xab || op2 == 0xb3 || op2 == 0xbb) {
            struct amd64_modrm modrm;
            qword_t addr;
            qword_t lhs, result;
            qword_t bit;
            qword_t bit_index;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            bit_index = amd64_reg_get(cpu, modrm.reg, op_size);
            if (!amd64_read_bt_operand(cpu, tlb, &modrm, seg_prefix, op_size,
                    bit_index, true, true, &lhs, &addr, &bit))
                goto amd64_gpf_restore;
            collapse_flags(cpu);
            // LOCK BTS/BTR/BTC on memory: one host-atomic RMW on the addressed
            // word. The read/modify/write below is not atomic against anything,
            // and these are exactly the instructions a bitmap lock is built on.
            if (lock_prefix && !modrm.is_reg) {
                unsigned bop = op2 == 0xab ? 0 : (op2 == 0xb3 ? 1 : 2);
                if (!amd64_locked_bitop(cpu, tlb, addr, op_size, bop,
                            1ull << bit, &lhs))
                    goto amd64_gpf_restore;
                cpu->cf = (amd64_trunc(lhs, op_size) >> bit) & 1;
                cpu->cf_bit = cpu->cf;
                break;
            }
            cpu->cf = (amd64_trunc(lhs, op_size) >> bit) & 1;
            result = lhs;
            switch (op2) {
            case 0xab:
                result = amd64_trunc(lhs | (1ull << bit), op_size);
                break;
            case 0xb3:
                result = amd64_trunc(lhs & ~(1ull << bit), op_size);
                break;
            case 0xbb:
                result = amd64_trunc(lhs ^ (1ull << bit), op_size);
                break;
            }
            amd64_trace_as_bt(cpu, op2, op_size, !modrm.is_reg, bit_index, bit, addr, lhs, result);
            if (!amd64_write_bt_operand(cpu, tlb, &modrm, seg_prefix, op_size, addr, result))
                goto amd64_gpf_restore;
            if (!modrm.is_reg && op_size == 64)
                amd64_trace_qword_store(cpu, saved_rip, 0x0f, addr, result);
            cpu->cf_bit = cpu->cf;
            break;
        }
        if (op2 == 0xba) {
            struct amd64_modrm modrm;
            qword_t addr;
            qword_t lhs, result;
            qword_t bit;
            uint8_t imm8;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (modrm.reg < 4 || modrm.reg > 7)
                return INT_UNDEFINED;
            if (!amd64_read_bt_operand(cpu, tlb, &modrm, seg_prefix, op_size, imm8,
                    false, false, &lhs, &addr, &bit))
                goto amd64_gpf_restore;
            collapse_flags(cpu);
            // /4 is BT, which writes nothing and so is never locked.
            if (lock_prefix && !modrm.is_reg && modrm.reg != 4) {
                if (!amd64_locked_bitop(cpu, tlb, addr, op_size, modrm.reg - 5,
                            1ull << bit, &lhs))
                    goto amd64_gpf_restore;
                cpu->cf = (amd64_trunc(lhs, op_size) >> bit) & 1;
                cpu->cf_bit = cpu->cf;
                break;
            }
            cpu->cf = (amd64_trunc(lhs, op_size) >> bit) & 1;
            result = lhs;
            switch (modrm.reg) {
            case 4:
                break;
            case 5:
                result = amd64_trunc(lhs | (1ull << bit), op_size);
                break;
            case 6:
                result = amd64_trunc(lhs & ~(1ull << bit), op_size);
                break;
            case 7:
                result = amd64_trunc(lhs ^ (1ull << bit), op_size);
                break;
            }
            amd64_trace_as_bt(cpu, op2, op_size, !modrm.is_reg, imm8, bit, addr, lhs, result);
            if (modrm.reg != 4) {
                if (!amd64_write_bt_operand(cpu, tlb, &modrm, seg_prefix, op_size, addr, result))
                    goto amd64_gpf_restore;
                if (!modrm.is_reg && op_size == 64)
                    amd64_trace_qword_store(cpu, saved_rip, 0x0f, addr, result);
            }
            cpu->cf_bit = cpu->cf;
            break;
        }
        if (op2 == 0xaf) {
            struct amd64_modrm modrm;
            qword_t rhs, lhs, result;
            __int128_t full;
            bool overflow;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            // 128-bit product so 64-bit signed overflow is detectable; a 64-bit
            // product truncates, leaving CF/OF always clear.
            full = (__int128_t) (sqword_t) amd64_sign_extend(lhs, op_size) *
                   (__int128_t) (sqword_t) amd64_sign_extend(rhs, op_size);
            result = amd64_trunc((qword_t) full, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size, result);
            overflow = full != (__int128_t) (sqword_t) amd64_sign_extend(result, op_size);
            amd64_set_mul_flags(cpu, overflow);
            break;
        }
        if (op2 == 0xc0 || op2 == 0xc1) {
            struct amd64_modrm modrm;
            unsigned xadd_size = op2 == 0xc0 ? 8 : op_size;
            qword_t lhs, rhs, result;
            bool atomic_locked = false;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            atomic_locked = lock_prefix && !modrm.is_reg;
            rhs = op2 == 0xc0
                    ? amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present)
                    : amd64_reg_get(cpu, modrm.reg, xadd_size);
            if (atomic_locked) {
                qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                if (!amd64_locked_xadd(cpu, tlb, addr, xadd_size, rhs, &lhs, &result))
                    goto amd64_gpf_restore;
            } else {
                if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, xadd_size, &lhs))
                    goto amd64_gpf_restore;
                result = amd64_trunc(lhs + rhs, xadd_size);
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, xadd_size, result))
                    goto amd64_gpf_restore;
            }
            if (op2 == 0xc0)
                amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, lhs);
            else
                amd64_reg_set(cpu, modrm.reg, xadd_size, lhs);
            amd64_set_add_flags(cpu, lhs, rhs, result, xadd_size);
            break;
        }
        if (op2 == 0xb0 || op2 == 0xb1) {
            struct amd64_modrm modrm;
            qword_t dst, src, acc, result;
            unsigned cmpxchg_size = op2 == 0xb0 ? 8 : op_size;
            bool atomic_locked = false;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            atomic_locked = lock_prefix && !modrm.is_reg;
            src = op2 == 0xb0
                    ? amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present)
                    : amd64_reg_get(cpu, modrm.reg, cmpxchg_size);
            acc = amd64_reg_get(cpu, amd64_rax, cmpxchg_size);
            if (atomic_locked) {
                // One host compare-exchange. The read/compare/write it replaces
                // had a genuine ABA window even under the global lock's weaker
                // guarantee: nothing stopped a host-side atomic writing between
                // the compare and the store.
                qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                bool swapped = false;
                if (!amd64_locked_cmpxchg(cpu, tlb, addr, cmpxchg_size, acc, src,
                            &dst, &swapped))
                    goto amd64_gpf_restore;
                result = amd64_trunc(acc - dst, cmpxchg_size);
                amd64_set_sub_flags(cpu, acc, dst, result, cmpxchg_size);
                if (swapped) {
                    if (cmpxchg_size == 64)
                        amd64_trace_qword_store(cpu, saved_rip, 0x0f, addr, src);
                    cpu->zf = 1;
                } else {
                    amd64_reg_set(cpu, amd64_rax, cmpxchg_size, dst);
                    cpu->zf = 0;
                }
                cpu->zf_res = 0;
                break;
            }
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, cmpxchg_size, &dst))
                goto amd64_gpf_restore;
            result = amd64_trunc(acc - dst, cmpxchg_size);
            amd64_set_sub_flags(cpu, acc, dst, result, cmpxchg_size);
            if (acc == dst) {
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, cmpxchg_size, src))
                    goto amd64_gpf_restore;
                if (!modrm.is_reg && cmpxchg_size == 64)
                    amd64_trace_qword_store(cpu, saved_rip, 0x0f, amd64_effective_addr(cpu, &modrm, seg_prefix), src);
                cpu->zf = 1;
                cpu->zf_res = 0;
            } else {
                amd64_reg_set(cpu, amd64_rax, cmpxchg_size, dst);
                cpu->zf = 0;
                cpu->zf_res = 0;
            }
            break;
        }
        if (op2 == 0xc7) {
            struct amd64_modrm modrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            // One implementation, shared with the JIT bridge; see
            // amd64_cmpxchg8b_16b.
            int cx_int = amd64_cmpxchg8b_16b(cpu, tlb, rex, &modrm, seg_prefix,
                    lock_prefix);
            if (cx_int == INT_UNDEFINED)
                return INT_UNDEFINED;
            if (cx_int != INT_NONE)
                goto amd64_gpf_restore;
            break;
        }
        if (op2 >= 0xc8 && op2 <= 0xcf) {
            unsigned reg = (op2 - 0xc8) | (rex.b ? 8 : 0);
            if (rex.w) {
                qword_t value = amd64_reg_get(cpu, reg, 64);
                amd64_reg_set(cpu, reg, 64, __builtin_bswap64(value));
            } else {
                dword_t value = (dword_t) amd64_reg_get(cpu, reg, 32);
                amd64_reg_set(cpu, reg, 32, __builtin_bswap32(value));
            }
            break;
        }
        if (op2 == 0x1f) {
            struct amd64_modrm modrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (modrm.reg != 0)
                return INT_UNDEFINED;
            break;
        }
        if (op2 == 0x77) {
            // emms (0F 77): empties the x87 FPU tag word. This emulator models
            // no x87 tag state that gates MMX register access (the i386 decoder
            // likewise treats emms as ignored), so it is a no-op. No modrm or
            // operands, so rip is already past the opcode — just continue.
            // Without this an MMX routine running under (or falling back to) the
            // interpreter SIGILLs on the trailing emms.
            break;
        }
        if (op2 == 0x0b)
            return INT_UNDEFINED;
        return INT_UNDEFINED;
    }
