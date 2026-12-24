// Part of jit/gen.c, which #includes it here: the i386 translator's vocabulary,
// which emu/decode.h's gen_step uses below. Not compiled on its own: kept in
// gen.c's translation unit, which every part of the translator shares: gen()
// and the gadget macros inline into each emission.

// Fold the address computation into the memory-operand gadget, replacing
//     [addr_<base>][disp]  [<op>32_mem][orig_ip]
// with
//     [fused_<op>32_mem_<base>][disp][orig_ip]
// one word shorter and, the point of the exercise, one gadget dispatch shorter.
// The fused gadgets live in jit/gadgets-aarch64/memory.S and branch into the
// unmodified op body, so semantics come from the same code either way.
//
// Declines to the unfused path for anything the simple form cannot express: a
// scaled index (which needs its own si gadget), a TLS segment (needs seg_gs), a
// non-32-bit operand, and the no-base form (that is addr_none, whose whole body
// is the displacement). On a real gcc compile 81.3% of memory operands emitted
// are the fusable shape, and load/store are 74% of those.
//
// The op is identified by pointer-matching the caller's table, the same trick
// gen_try_fuse_jcc uses. Note gen_op has already been handed the UNADJUSTED
// table base here, before the size stride is applied.
static inline bool gen_try_fuse_addr(struct gen_state *state, gadget_t *table,
        struct modrm *modrm, int size, bool seg_tls) {
#if defined(__aarch64__)
    // ISH_NO_ADDR_FUSE=1, or `addr=0` written to /proc/ish/i386_jit_fuse, emits
    // the old two-gadget form so the fusion can be A/B'd and bisected from one
    // binary. Read live, never cached -- see i386_jit_fuse_mask above.
    if (!(i386_jit_fuse_mask() & JIT_FUSE_ADDR))
        return false;
    if (seg_tls)
        return false;
    if (modrm->type == modrm_mem_si)
        return false;
    if (modrm->base == reg_none || modrm->base >= reg_count)
        return false;
    extern gadget_t load_gadgets[], store_gadgets[];
    extern gadget_t fused_load8_mem_gadgets[], fused_load16_mem_gadgets[],
                    fused_load32_mem_gadgets[];
    extern gadget_t fused_store8_mem_gadgets[], fused_store16_mem_gadgets[],
                    fused_store32_mem_gadgets[];
    gadget_t *fused = NULL;
    if (table == load_gadgets) {
        switch (size) {
            case size_8:  fused = fused_load8_mem_gadgets; break;
            case size_16: fused = fused_load16_mem_gadgets; break;
            case size_32: fused = fused_load32_mem_gadgets; break;
        }
    } else if (table == store_gadgets) {
        switch (size) {
            case size_8:  fused = fused_store8_mem_gadgets; break;
            case size_16: fused = fused_store16_mem_gadgets; break;
            case size_32: fused = fused_store32_mem_gadgets; break;
        }
    }
    if (fused == NULL)
        return false;
    // A missing entry is a NULL from the .gadget_list filler, not a bug: fall
    // back rather than emitting a null gadget pointer.
    if (fused[modrm->base] == NULL)
        return false;
    GEN(fused[modrm->base]);
    GEN(modrm->offset);
    GEN(state->orig_ip | state->orig_ip_extra);
    return true;
#else
    (void) state; (void) table; (void) modrm; (void) size; (void) seg_tls;
    return false;
#endif
}

// this really wants to use all the locals of the decoder, which we can do
// really nicely in gcc using nested functions, but that won't work in clang,
// so we explicitly pass 500 arguments. sorry for the mess
static inline bool gen_op(struct gen_state *state, gadget_t *gadgets, enum arg arg, struct modrm *modrm, uint64_t *imm, int size, bool seg_tls, dword_t addr_offset) {
    size = sz(size);
    gadget_t *table = gadgets; // unadjusted base, for the fusion's op identification
    gadgets = gadgets + size * arg_count;

    switch (arg) {
        case arg_modrm_reg:
            // TODO find some way to assert that this won't overflow?
            arg = modrm->reg + arg_reg_a; break;
        case arg_modrm_val:
            if (modrm->type == modrm_reg)
                arg = modrm->base + arg_reg_a;
            else
                arg = arg_mem;
            break;
        case arg_mem_addr:
            arg = arg_mem;
            modrm->type = modrm_mem;
            modrm->base = reg_none;
            modrm->offset = addr_offset;
            break;
        case arg_1:
            arg = arg_imm;
            *imm = 1;
            break;
    }
    if (arg >= arg_count || gadgets[arg] == NULL) {
        UNDEFINED;
    }
    if (arg == arg_mem || arg == arg_addr) {
        // arg_mem only: arg_addr wants the address itself as the value, and has
        // no [orig_ip] word, so the fused layout does not apply to it.
        if (arg == arg_mem && gen_try_fuse_addr(state, table, modrm, size, seg_tls))
            return true;
        if (!gen_addr(state, modrm, seg_tls))
            return false;
    }
    GEN(gadgets[arg]);
    if (arg == arg_imm)
        GEN(*imm);
    else if (arg == arg_mem)
        GEN(state->orig_ip | state->orig_ip_extra);
    return true;
}

static inline enum arg gen_reg_arg(enum arg arg, struct modrm *modrm) {
    switch (arg) {
        case arg_modrm_reg:
            return modrm->reg + arg_reg_a;
        case arg_modrm_val:
            return modrm->type == modrm_reg ? modrm->base + arg_reg_a : arg_invalid;
        default:
            return arg >= arg_reg_a && arg <= arg_reg_di ? arg : arg_invalid;
    }
}

static inline bool gen_mov(struct gen_state *state, enum arg src, enum arg dst, struct modrm *modrm, uint64_t *imm, int size, bool seg_tls, dword_t addr_offset) {
#if defined(__aarch64__) || defined(__x86_64__)
    enum arg src_reg = gen_reg_arg(src, modrm);
    enum arg dst_reg = gen_reg_arg(dst, modrm);

    if (size == 32 && src_reg != arg_invalid && dst_reg != arg_invalid) {
        if (src_reg != dst_reg) {
            extern gadget_t mov32_reg_reg_gadgets[];
            GEN(mov32_reg_reg_gadgets[(dst_reg - arg_reg_a) * 8 + (src_reg - arg_reg_a)]);
        }
        return true;
    }
#endif

#if defined(__aarch64__)
    // `mov <reg>, [<base>+disp]` in one gadget instead of two. The most-emitted
    // shape in the stream: 96709 of 207139 MOVs on a real gcc compile (46.7%).
    // Even with the address fusion the load still lands in _tmp and needs a
    // separate store32_reg_<dst> to move it out; this loads straight into the
    // destination register. See fused_movmr32 in jit/gadgets-aarch64/memory.S.
    //
    // The modrm test is deliberately `== modrm_mem`, not `!= modrm_reg`: that
    // excludes modrm_mem_si (a scaled index needs its own si gadget) in the same
    // breath, and it excludes arg_mem_addr, whose modrm fields gen_op rewrites
    // later, so inspecting them here would be reading pre-mutation state.
    if (sz(size) == size_32 && (i386_jit_fuse_mask() & JIT_FUSE_MOVMR) &&
            dst_reg != arg_invalid &&
            src == arg_modrm_val && modrm->type == modrm_mem && !seg_tls &&
            modrm->base != reg_none && modrm->base < reg_count) {
        extern gadget_t fused_movmr32_gadgets[];
        gadget_t g = fused_movmr32_gadgets[(dst_reg - arg_reg_a) * 8 + modrm->base];
        if (g != NULL) {
            GEN(g);
            GEN(modrm->offset);
            GEN(state->orig_ip | state->orig_ip_extra);
            return true;
        }
    }

    // The mirror: `mov [<base>+disp], <reg>`, 39815 of 207139 MOVs (19.2%).
    // Same conditions with the operands swapped. Shares ISH_NO_MOVMR_FUSE and the
    // JIT_FUSE_MOVMR bit, since the two are one change and are measured together.
    if ((i386_jit_fuse_mask() & JIT_FUSE_MOVMR) && sz(size) == size_32 && src_reg != arg_invalid &&
            dst == arg_modrm_val && modrm->type == modrm_mem && !seg_tls &&
            modrm->base != reg_none && modrm->base < reg_count) {
        extern gadget_t fused_movrm32_gadgets[];
        gadget_t g = fused_movrm32_gadgets[(src_reg - arg_reg_a) * 8 + modrm->base];
        if (g != NULL) {
            GEN(g);
            GEN(modrm->offset);
            GEN(state->orig_ip | state->orig_ip_extra);
            return true;
        }
    }

    // LEA: `lea <reg>, [<base>+disp]` in one gadget instead of three. This is the
    // only i386 MOV site whose src is arg_addr (emu/decode.h:1171), which is why
    // the movmr fusion above declines it, and it was the unexplained "src=other"
    // 14.3% of the MOV emission histogram -- 18.4% of instructions reaching
    // gen_mov in this repo's i386 rootfs.
    //
    // Worst work-to-dispatch ratio in the engine: LEA never touches memory, yet it
    // emitted addr_<base> + load32_addr + store32_reg_<dst>, and load32_addr's
    // whole body is `mov w0, w3`. No memory access also means the fused gadget
    // needs no read_prep, no orig_ip word and no fault path -- three instructions
    // total, and two stream words instead of four.
    //
    // 32-bit only: at oz=16 LEA writes just the low half of the destination.
    // seg_tls declines: gen_addr folds a segment base in via seg_gs, and rather
    // than decide whether LEA should do that, this leaves that case exactly as it
    // was. modrm_mem (not != modrm_reg) excludes the scaled-index form, which
    // needs its own si gadget.
    // Own bit (JIT_FUSE_LEA) so LEA can be A/B'd independently; ISH_NO_MOVMR_FUSE
    // still clears it too, preserving the env var's original scope.
    if ((i386_jit_fuse_mask() & JIT_FUSE_LEA) && sz(size) == size_32 && dst_reg != arg_invalid &&
            src == arg_addr && modrm->type == modrm_mem && !seg_tls &&
            modrm->base != reg_none && modrm->base < reg_count) {
        extern gadget_t fused_lea32_gadgets[];
        gadget_t g = fused_lea32_gadgets[(dst_reg - arg_reg_a) * 8 + modrm->base];
        if (g != NULL) {
            GEN(g);
            GEN(modrm->offset);
            return true;
        }
    }

    // `mov <reg>, imm32`: one gadget instead of load32_imm + store32_reg.
    if ((i386_jit_fuse_mask() & JIT_FUSE_MOVI) && sz(size) == size_32 &&
            src == arg_imm && dst_reg != arg_invalid) {
        extern gadget_t fused_movi32_gadgets[];
        GEN(fused_movi32_gadgets[dst_reg - arg_reg_a]);
        GEN(*imm);
        return true;
    }

    // `mov word [<base>+disp], <reg16>`: fused_movrm32's 16-bit twin. At 16
    // bits the register names are ax..di (only size 8 turns sp..di into
    // ah..bh), so the 32-bit register index serves.
    if ((i386_jit_fuse_mask() & JIT_FUSE_MOVX) && sz(size) == size_16 && src_reg != arg_invalid &&
            dst == arg_modrm_val && modrm->type == modrm_mem && !seg_tls &&
            modrm->base != reg_none && modrm->base < reg_count) {
        extern gadget_t fused_movrm16_gadgets[];
        GEN(fused_movrm16_gadgets[(src_reg - arg_reg_a) * 8 + modrm->base]);
        GEN(modrm->offset);
        GEN(state->orig_ip | state->orig_ip_extra);
        return true;
    }
#endif

    extern gadget_t load_gadgets[];
    extern gadget_t store_gadgets[];
    return gen_op(state, load_gadgets, src, modrm, imm, size, seg_tls, addr_offset) &&
           gen_op(state, store_gadgets, dst, modrm, imm, size, seg_tls, addr_offset);
}

// `movzx <reg32>, byte/word [<base>+disp]` in one gadget instead of the
// load/zero_extend/store chain (jit/gadgets-aarch64/memory.S, fmrz). Same
// address shape as fused_movmr32: base+disp, no index, no TLS segment.
static inline bool gen_movzx_fused(struct gen_state *state, enum arg src, enum arg dst,
        struct modrm *modrm, int zs, int zd, bool seg_tls) {
#if defined(__aarch64__)
    if (!(i386_jit_fuse_mask() & JIT_FUSE_MOVX) || sz(zd) != size_32)
        return false;
    if (sz(zs) != size_8 && sz(zs) != size_16)
        return false;
    enum arg dst_reg = gen_reg_arg(dst, modrm);
    if (dst_reg == arg_invalid || src != arg_modrm_val || modrm->type != modrm_mem || seg_tls ||
            modrm->base == reg_none || modrm->base >= reg_count)
        return false;
    extern gadget_t fused_movzx8_gadgets[], fused_movzx16_gadgets[];
    gadget_t *table = sz(zs) == size_8 ? fused_movzx8_gadgets : fused_movzx16_gadgets;
    GEN(table[(dst_reg - arg_reg_a) * 8 + modrm->base]);
    GEN(modrm->offset);
    GEN(state->orig_ip | state->orig_ip_extra);
    return true;
#else
    (void) state; (void) src; (void) dst; (void) modrm; (void) zs; (void) zd; (void) seg_tls;
    return false;
#endif
}

// `imul <reg32>, <reg32>` in one gadget instead of load/imul/store
// (jit/gadgets-aarch64/math.S, fused_imul32_rr).
static inline bool gen_imul_rr_fused(struct gen_state *state, enum arg src, enum arg dst,
        struct modrm *modrm, int size) {
#if defined(__aarch64__)
    if (!(i386_jit_fuse_mask() & JIT_FUSE_IMUL) || sz(size) != size_32)
        return false;
    enum arg src_reg = gen_reg_arg(src, modrm);
    enum arg dst_reg = gen_reg_arg(dst, modrm);
    if (src_reg == arg_invalid || dst_reg == arg_invalid)
        return false;
    extern gadget_t fused_imul32_rr_gadgets[];
    GEN(fused_imul32_rr_gadgets[(dst_reg - arg_reg_a) * 8 + (src_reg - arg_reg_a)]);
    return true;
#else
    (void) state; (void) src; (void) dst; (void) modrm; (void) size;
    return false;
#endif
}

// Collapse load(dst_reg) + op(imm) + store(dst_reg) into one fused gadget. See
// jit/gadgets-aarch64/math.S for the gadget family and why reg,imm rather than
// reg,reg (measured: reg,imm is ~60% of ALU load-op-store trios and needs 56
// gadgets; reg,reg is ~21% and would need 448).
//
// Deliberately NOT hooked inside gen_op, for two reasons that each cost real
// performance if ignored:
//   - gen_op cannot distinguish CMP/TEST from SUB/AND (they share sub_gadgets and
//     and_gadgets), so hooking there would fuse CMP and silently disable the
//     cmp/test+jcc fusion, which is worth more than this.
//   - gen_try_fuse_addr identifies its op by pointer-comparing gen_op's table
//     argument, so changing what gen_op receives can disable the address fusion.
// Deciding here, at the los() call site, means both operand kinds are known
// statically and neither existing fusion is perturbed.
//
// Requires BOTH that the source is a true immediate and that the destination
// resolves to a register: los() also emits load32_mem/op/store32_mem for a MEMORY
// destination, and fusing that shape would silently drop the memory load and store.
static inline bool gen_alu_imm_fused(struct gen_state *state, gadget_t *fused,
        enum arg src, enum arg dst, struct modrm *modrm, uint64_t *imm, int size) {
#if defined(__aarch64__)
    // ISH_NO_ALU_FUSE=1, or `alu=0` written to /proc/ish/i386_jit_fuse, falls back
    // to the three-gadget form so both sides live in one binary for A/B. Read
    // live, never cached -- see i386_jit_fuse_mask.
    if (!(i386_jit_fuse_mask() & JIT_FUSE_ALU))
        return false;
    if (sz(size) != size_32)
        return false;
    if (src != arg_imm)
        return false;
    enum arg dst_reg = gen_reg_arg(dst, modrm);
    if (dst_reg == arg_invalid)
        return false;
    gadget_t g = fused[dst_reg - arg_reg_a];
    if (g == NULL)
        return false;
    // Always emits two words. Never short-circuit to zero emission (even for a
    // no-op immediate): gen_try_fuse_jcc requires state->size to advance past a
    // flag-setting instruction, and an ALU op emitting nothing would leave a stale
    // cmp/test fuse note live for the next jcc.
    GEN(g);
    GEN(*imm);
    return true;
#else
    (void) state; (void) fused; (void) src; (void) dst;
    (void) modrm; (void) imm; (void) size;
    return false;
#endif
}

// ALU reg,reg in one dispatch: [fused_<op>32_rr_<dst>_<src>] for
// load(dst) + op(src) + store(dst). 7-Zip's LZMA (2026-10-04) spent ~30% of its
// i386 JIT time in the load32_reg_*/store32_reg_* staging gadgets around
// register ALU ops -- register ALU is a third of its instructions, add/xor
// pairs alone 11% -- where the gcc profile behind the reg,imm-only decision
// (math.S) had reg,reg at ~21% of ALU trios. Same body as the unfused op (do_op
// on the guest registers), so the flags are identical by construction.
// 32-bit only, for the same reasons as the reg,imm family.
static inline bool gen_alu_rr_fused(struct gen_state *state, gadget_t *fused,
        enum arg src, enum arg dst, struct modrm *modrm, int size) {
#if defined(__aarch64__)
    if (!(i386_jit_fuse_mask() & JIT_FUSE_ALURR))
        return false;
    if (sz(size) != size_32)
        return false;
    enum arg src_reg = gen_reg_arg(src, modrm);
    enum arg dst_reg = gen_reg_arg(dst, modrm);
    if (src_reg == arg_invalid || dst_reg == arg_invalid)
        return false;
    gadget_t g = fused[(dst_reg - arg_reg_a) * 8 + (src_reg - arg_reg_a)];
    if (g == NULL)
        return false;
    GEN(g);
    return true;
#else
    (void) state; (void) fused; (void) src; (void) dst; (void) modrm; (void) size;
    return false;
#endif
}

// inc/dec reg and shl/shr/sar reg,imm in one dispatch: the _tmp-based body
// with the guest register moved in and out inside the gadget, instead of the
// load32_reg_*/store32_reg_* gadgets around it. `bit` is the fuse switch;
// `with_imm` emits the immediate word the shift bodies read from [_ip].
static inline bool gen_unary_fused(struct gen_state *state, gadget_t *fused, unsigned bit,
        enum arg val, struct modrm *modrm, int size, bool with_imm, uint64_t imm) {
#if defined(__aarch64__)
    if (!(i386_jit_fuse_mask() & bit))
        return false;
    if (sz(size) != size_32)
        return false;
    enum arg reg = gen_reg_arg(val, modrm);
    if (reg == arg_invalid)
        return false;
    gadget_t g = fused[reg - arg_reg_a];
    if (g == NULL)
        return false;
    GEN(g);
    if (with_imm)
        GEN(imm);
    return true;
#else
    (void) state; (void) fused; (void) bit; (void) val; (void) modrm;
    (void) size; (void) with_imm; (void) imm;
    return false;
#endif
}

// `push <reg>` / `pop <reg>` in one dispatch instead of two.
//
// PUSH and POP move their value through _tmp, so each needs a staging gadget on
// one side: load32_reg_<r> before push, store32_reg_<r> after pop. Both shapes
// are extremely common (every call sequence) and the fused table is only ONE
// dimensional -- 16 gadgets, against the 448 that fusing ALU reg,reg would need
// for a comparable share. In an i386 profile taken after the earlier fusions
// landed, push+pop were 4.7% of gadget samples and the load32_reg/store32_reg
// staging they drive was another 21.1% (shared with other shapes).
//
// Register destination only. `push <mem>` and `pop <mem>` keep the generic form:
// their staging gadget is doing a real memory access, not just moving a value,
// and fusing that away would drop it.
static inline bool gen_push_reg_fused(struct gen_state *state, enum arg thing,
        struct modrm *modrm, int size) {
#if defined(__aarch64__)
    // ISH_NO_PUSHPOP_FUSE=1, or `pushpop=0` written to /proc/ish/i386_jit_fuse,
    // falls back to the two-gadget form so both sides live in one binary for A/B.
    // Read live, never cached -- see i386_jit_fuse_mask.
    if (!(i386_jit_fuse_mask() & JIT_FUSE_PUSHPOP))
        return false;
    if (sz(size) != size_32)
        return false;
    enum arg reg = gen_reg_arg(thing, modrm);
    if (reg == arg_invalid)
        return false;
    extern gadget_t fused_push_gadgets[];
    gadget_t g = fused_push_gadgets[reg - arg_reg_a];
    if (g == NULL)
        return false;
    GEN(g);
    GEN(state->orig_ip);
    return true;
#else
    (void) state; (void) thing; (void) modrm; (void) size;
    return false;
#endif
}

static inline bool gen_pop_reg_fused(struct gen_state *state, enum arg thing,
        struct modrm *modrm, int size) {
#if defined(__aarch64__)
    if (!(i386_jit_fuse_mask() & JIT_FUSE_PUSHPOP))
        return false;
    if (sz(size) != size_32)
        return false;
    enum arg reg = gen_reg_arg(thing, modrm);
    if (reg == arg_invalid)
        return false;
    extern gadget_t fused_pop_gadgets[];
    // reg_sp is a deliberate 0 in that table: see the comment on fused_pop in
    // jit/gadgets-aarch64/memory.S. `pop esp` falls back here.
    gadget_t g = fused_pop_gadgets[reg - arg_reg_a];
    if (g == NULL)
        return false;
    GEN(g);
    // Plain orig_ip, matching the generic `gg(pop, state->orig_ip)`: the bit-62
    // "adjust esp on segfault" marker is set AFTER that gadget is emitted, so it
    // only ever reaches a following memory store's orig_ip word -- i.e. only the
    // `pop <mem>` form, which is not fused here. Set below anyway so this path
    // leaves gen_state identical to the generic one.
    GEN(state->orig_ip);
    state->orig_ip_extra = 1ul << 62;
    return true;
#else
    (void) state; (void) thing; (void) modrm; (void) size;
    return false;
#endif
}

// ---- The stack through ordinary memory operands ----------------------------
//
// The 16-bit (0x66) PUSH and POP, PUSHA and POPA at both sizes, and the 16-bit
// CALL and RET are spelled as loads and stores at [esp+off] followed by one
// esp_add, rather than through the push/pop gadgets, which only move 4 bytes.
// Every 0x66 form used to reach those and moved ESP by 4 (`66 6a 23` too).
//
// The shape does more than pick a width: ESP moves only after every access has
// succeeded, so a fault anywhere leaves ESP where the instruction found it,
// with EIP on the instruction, and the retry after a stack-growth fault runs
// it whole from the same place. As eight pushes, a PUSHA that faulted on its
// fifth slot had already moved ESP by four, and the retry pushed on from
// there; and its ESP slot held ESP after the first four pushes, not before.
// A POP to memory needs no "undo ESP on segfault" marker (orig_ip_extra bit
// 62, which the 32-bit form still uses): the store happens before esp_add.
//
// Measured on camd (Linux 6.12, gcc -m32): tests/manual/x86/i386_push16.c.
static bool gen_stack_access(struct gen_state *state, gadget_t *gadgets,
        int32_t off, int size) {
    struct modrm slot = {
        .type = modrm_mem, .base = reg_esp, .offset = off, .index = reg_none,
    };
    uint64_t unused = 0;
    // No segment: an override applies to the explicit operand, never to the
    // stack.
    return gen_op(state, gadgets, arg_modrm_val, &slot, &unused, size, false, 0);
}
#define gen_stack_load(off, size) do { \
    extern gadget_t load_gadgets[]; \
    if (!gen_stack_access(state, load_gadgets, off, size)) return false; \
} while (0)
#define gen_stack_store(off, size) do { \
    extern gadget_t store_gadgets[]; \
    if (!gen_stack_access(state, store_gadgets, off, size)) return false; \
} while (0)
// ESP += delta, leaving _tmp and the flags alone.
#define gen_esp_add(delta) gg(esp_add, (uint32_t) (int32_t) (delta))

// POPW: the word at [esp] into dst, then ESP += 2.
static bool gen_pop16(struct gen_state *state, enum arg dst, struct modrm *modrm,
        bool seg_tls) {
    extern gadget_t store_gadgets[];
    uint64_t unused = 0;
    gen_stack_load(0, 16);
    if (gen_reg_arg(dst, modrm) != arg_invalid) {
        // Nothing after the load can fault. ESP moves first, so POP SP writes
        // the popped word over the incremented SP, as x86 specifies.
        gen_esp_add(2);
        return gen_op(state, store_gadgets, dst, modrm, &unused, 16, seg_tls, 0);
    }
    // A memory destination based on ESP is addressed through the incremented
    // ESP. The store goes first, so bias the displacement instead.
    struct modrm dst_mem = *modrm;
    if (dst_mem.base == reg_esp)
        dst_mem.offset += 2;
    if (!gen_op(state, store_gadgets, dst, &dst_mem, &unused, 16, seg_tls, 0))
        return false;
    gen_esp_add(2);
    return true;
}

// PUSHA: AX CX DX BX SP BP SI DI, the order of enum arg's registers, each
// stored below ESP. The SP loaded is the one from before the instruction.
static bool gen_pusha(struct gen_state *state, int size) {
    extern gadget_t load_gadgets[];
    int bytes = size / 8;
    uint64_t unused = 0;
    struct modrm unused_modrm = {0};
    for (int i = 0; i < 8; i++) {
        if (!gen_op(state, load_gadgets, arg_reg_a + i, &unused_modrm, &unused,
                size, false, 0))
            return false;
        gen_stack_store(-(i + 1) * bytes, size);
    }
    gen_esp_add(-8 * bytes);
    return true;
}

// POPA: the reverse, skipping the SP slot. Loaded lowest address first, as
// camd's CPU does: a POPA that faults partway (on its BX word, say) has
// already loaded DI, SI and BP there, and ESP is unmoved either way.
static bool gen_popa(struct gen_state *state, int size) {
    extern gadget_t store_gadgets[];
    int bytes = size / 8;
    uint64_t unused = 0;
    struct modrm unused_modrm = {0};
    for (int i = 7; i >= 0; i--) {
        if (arg_reg_a + i == arg_reg_sp)
            continue;
        gen_stack_load((7 - i) * bytes, size);
        if (!gen_op(state, store_gadgets, arg_reg_a + i, &unused_modrm, &unused,
                size, false, 0))
            return false;
    }
    gen_esp_add(8 * bytes);
    return true;
}

// CALLW: push the low word of the return address and jump to the target's
// low word. EIP is then below 64 KiB, where Linux maps nothing, so on camd
// this is always SIGSEGV SEGV_MAPERR at the truncated target, with the word
// pushed. `loc` is arg_imm for rel16 (the target is `target`) or the r/m16
// operand of FF /2, which is read before anything is written, as x86 does.
static bool gen_call16(struct gen_state *state, enum arg loc, struct modrm *modrm,
        uint32_t target, bool seg_tls) {
    extern gadget_t load_gadgets[], xchg_gadgets[];
    uint64_t imm = state->ip & 0xffff;
    if (loc == arg_imm) {
        if (!gen_op(state, load_gadgets, arg_imm, modrm, &imm, 16, false, 0))
            return false;
        gen_stack_store(-2, 16);
        imm = target & 0xffff;
        if (!gen_op(state, load_gadgets, arg_imm, modrm, &imm, 32, false, 0))
            return false;
    } else {
        // The target goes through the return address's slot, since _tmp is
        // the only value register: park it there, load the return address,
        // and swap. A target operand in memory at [esp-2] is read before the
        // slot is written, as it must be.
        if (!gen_op(state, load_gadgets, loc, modrm, &imm, 16, seg_tls, 0))
            return false;
        gen_stack_store(-2, 16);
        imm = state->ip & 0xffff;
        if (!gen_op(state, load_gadgets, arg_imm, modrm, &imm, 16, false, 0))
            return false;
        if (!gen_stack_access(state, xchg_gadgets, -2, 16))
            return false;
        // A 16-bit load or xchg leaves _tmp's high half as it was on the
        // x86_64 gadgets (aarch64's zero-extend); the target must not keep it.
        gz(zero_extend, 16);
    }
    gen_esp_add(-2);
    g(jmp_indir);
    return true;
}

// ENTER alloc, level (C8 iw ib), `size` 32 or 16 (0x66): push EBP; for a
// level L > 0, push the L-1 enclosing frame pointers from EBP-bytes down and
// then FrameTemp, the ESP after the first push; EBP = FrameTemp (only BP at
// 16 bits); ESP -= alloc. Every store, and every frame pointer's load, comes
// before ESP or EBP moves, as for the stack instructions above: a fault
// leaves both as the instruction found them, and the retry runs it whole.
// Measured on camd: tests/manual/x86/i386_enter_branch16.c.
static bool gen_enter(struct gen_state *state, uint32_t alloc, int level, int size) {
    extern gadget_t load_gadgets[], store_gadgets[];
    int bytes = size / 8;
    uint64_t unused = 0;
    struct modrm unused_modrm = {0};
    if (!gen_op(state, load_gadgets, arg_reg_bp, &unused_modrm, &unused, size, false, 0))
        return false;
    gen_stack_store(-bytes, size);
    for (int i = 1; i < level; i++) {
        struct modrm frame = {
            .type = modrm_mem, .base = reg_ebp, .offset = -i * bytes, .index = reg_none,
        };
        if (!gen_op(state, load_gadgets, arg_modrm_val, &frame, &unused, size, false, 0))
            return false;
        gen_stack_store(-(i + 1) * bytes, size);
    }
    // FrameTemp into _tmp: ESP there and back again, since an add would set
    // the flags, and ENTER sets none.
    gen_esp_add(-bytes);
    if (!gen_op(state, load_gadgets, arg_reg_sp, &unused_modrm, &unused, 32, false, 0))
        return false;
    gen_esp_add(bytes);
    if (level > 0)
        gen_stack_store(-(level + 1) * bytes, size);
    // Nothing from here on can fault.
    if (!gen_op(state, store_gadgets, arg_reg_bp, &unused_modrm, &unused, size, false, 0))
        return false;
    int pushes = level == 0 ? 1 : level + 1;
    gen_esp_add(-(int32_t) (pushes * bytes) - (int32_t) alloc);
    return true;
}
#define ENTER(alloc, level) do { \
    if (!gen_enter(state, alloc, level, OP_SIZE)) return false; \
} while (0)

// RETW [imm16]: pop a word, zero-extended, into EIP, and release imm16 more
// bytes. SIGSEGV at that word, as for CALLW.
static bool gen_ret16(struct gen_state *state, uint32_t release) {
    gen_stack_load(0, 16);
    gz(zero_extend, 16);  // as in gen_call16
    gen_esp_add(2 + release);
    g(jmp_indir);
    return true;
}

#define op(type, thing, z) do { \
    extern gadget_t type##_gadgets[]; \
    if (!gen_op(state, type##_gadgets, arg_##thing, &modrm, &imm, z, seg_tls, addr_offset)) return false; \
} while (0)

#define load(thing, z) op(load, thing, z)
#define store(thing, z) op(store, thing, z)
// load-op-store
#define los(o, src, dst, z) load(dst, z); op(o, src, z); store(dst, z)
#define lo(o, src, dst, z) load(dst, z); op(o, src, z)

#define MOV(src, dst,z) do { if (!gen_mov(state, arg_##src, arg_##dst, &modrm, &imm, z, seg_tls, addr_offset)) return false; } while (0)

// MOV r/m, Sreg (8C), MOV Sreg, r/m (8E), and PUSH and POP of a segment
// register, all through i386_jit_sreg (emu/i386_sreg.c): the selectors and
// Linux's rules for loading one live there, and a load that breaks them is a
// #GP it raises at run time. The decoder has already made the Sreg fields
// that do not exist #UD. A memory operand's address, segment base and all,
// comes from gen_addr, as any other's does. Rare enough -- glibc reads GS
// once per pthread_create, its getcontext FS once per call -- that a helper
// costs nothing that matters, and the block goes on after it.
static void gen_sreg(struct gen_state *state, struct modrm *modrm, unsigned kind,
        unsigned sreg, int size, bool seg_tls) {
#if defined(__aarch64__)
    // gadgets-aarch64/memory.S's sreg_* (the same rules, in asm)
#define SREG_REGS(X) X(a) X(c) X(d) X(b) X(sp) X(bp) X(si) X(di)
#define SREG_DECL(r) extern void gadget_sreg_to_reg_##r(void), gadget_sreg_from_reg_##r(void);
    SREG_REGS(SREG_DECL)
#define SREG_TO(r) gadget_sreg_to_reg_##r,
#define SREG_FROM(r) gadget_sreg_from_reg_##r,
    static void (*const to_reg[8])(void) = {SREG_REGS(SREG_TO)};
    static void (*const from_reg[8])(void) = {SREG_REGS(SREG_FROM)};
#undef SREG_REGS
#undef SREG_DECL
#undef SREG_TO
#undef SREG_FROM
    extern void gadget_sreg_to_mem(void), gadget_sreg_from_mem(void), gadget_push_sreg16(void),
           gadget_push_sreg32(void), gadget_pop_sreg16(void), gadget_pop_sreg32(void);
    bool mem = modrm != NULL && modrm->type != modrm_reg;
    if (mem)
        gen_addr(state, modrm, seg_tls);
    switch (kind) {
    case I386_SREG_OP_READ:
        if (!mem) {
            GEN(to_reg[modrm->base & 7]);
            GEN(sreg | (size == 16 ? 1ul << 8 : 0));
            return;
        }
        GEN(gadget_sreg_to_mem);
        break;
    case I386_SREG_OP_LOAD:
        GEN(mem ? gadget_sreg_from_mem : from_reg[modrm->base & 7]);
        break;
    case I386_SREG_OP_PUSH:
        GEN(size == 16 ? gadget_push_sreg16 : gadget_push_sreg32);
        break;
    default:
        GEN(size == 16 ? gadget_pop_sreg16 : gadget_pop_sreg32);
        break;
    }
    GEN(state->orig_ip);
    GEN(sreg);
    return;
#endif
    unsigned long op = kind | sreg << 4 | (size == 16 ? I386_SREG_OP_16 : 0);
    if (modrm != NULL && modrm->type != modrm_reg) {
        gen_addr(state, modrm, seg_tls);
        op |= I386_SREG_OP_MEM;
    } else if (modrm != NULL) {
        op |= (unsigned long) modrm->base << 12;
    }
    g(helper_addr_retint);
    GEN(i386_jit_sreg);
    GEN(op);
    GEN(state->orig_ip);
}
#define SREG_RM(kind) gen_sreg(state, &modrm, I386_SREG_OP_##kind, modrm.reg, OP_SIZE, seg_tls)
#define SREG_STACK(kind, sreg) gen_sreg(state, NULL, I386_SREG_OP_##kind, AMD64_SREG_##sreg, OP_SIZE, seg_tls)
#define MOVZX(src, dst,zs,zd) do { \
    if (!gen_movzx_fused(state, arg_##src, arg_##dst, &modrm, zs, zd, seg_tls)) { \
        load(src, zs); gz(zero_extend, zs); store(dst, zd); \
    } \
} while (0)
#define MOVSX(src, dst,zs,zd) load(src, zs); gz(sign_extend, zs); store(dst, zd)
// xchg must generate in this order to be atomic
#define XCHG(src, dst,z) load(src, z); op(xchg, dst, z); store(src, z)

// load-op-store, but try the fused reg,imm gadget first (one dispatch and two
// stream words instead of three and four). Falls back to the plain los()
// expansion for every shape the fused family does not cover: non-32-bit, a
// memory destination, or a non-immediate source.
//
// Applied ONLY to the seven store-back ALU ops. CMP and TEST keep lo() verbatim
// below -- they have no store to save, and their op word must stay a literal entry
// of sub_gadgets/and_gadgets for gen_try_fuse_jcc to pointer-match.
#if defined(__aarch64__)
#define losf(o, src, dst, z) do { \
    extern gadget_t fused_##o##32_imm_gadgets[]; \
    extern gadget_t fused_##o##32_rr_gadgets[]; \
    if (!gen_alu_imm_fused(state, fused_##o##32_imm_gadgets, arg_##src, arg_##dst, &modrm, &imm, z) && \
            !gen_alu_rr_fused(state, fused_##o##32_rr_gadgets, arg_##src, arg_##dst, &modrm, z)) { \
        los(o, src, dst, z); \
    } \
} while (0)
#else
// The fused reg,imm family is written in jit/gadgets-aarch64/math.S and has no
// x86_64 counterpart, so on an x86_64 host there is nothing to point at: the
// reference alone is a link error, which is why no x86_64 host could link this
// at all. Fall back to the unfused expansion, which is what the runtime knob
// (/proc/ish/i386_jit_fuse, jit.h) already does when a family is switched off
// -- so this host takes a path the code supports rather than a new one.
//
// Same shape as the eight other `#if defined(__aarch64__)' guards above, which
// exist for exactly this reason.
#define losf(o, src, dst, z) los(o, src, dst, z)
#endif

#define ADD(src, dst,z) losf(add, src, dst, z)
#define OR(src, dst,z) losf(or, src, dst, z)
#define ADC(src, dst,z) losf(adc, src, dst, z)
#define SBB(src, dst,z) losf(sbb, src, dst, z)
#define AND(src, dst,z) losf(and, src, dst, z)
#define SUB(src, dst,z) losf(sub, src, dst, z)
#define XOR(src, dst,z) losf(xor, src, dst, z)
#define CMP(src, dst,z) do { \
    unsigned fuse_start_ = state->size; \
    lo(sub, src, dst, z); gen_note_flag_op_fuse(state, z, 1); \
    state->x86_fuse_start = fuse_start_; \
} while (0)
#define TEST(src, dst,z) do { \
    unsigned fuse_start_ = state->size; \
    lo(and, src, dst, z); gen_note_flag_op_fuse(state, z, 2); \
    state->x86_fuse_start = fuse_start_; \
} while (0)
#define NOT(val,z) load(val,z); gz(not, z); store(val,z)
#define NEG(val,z) imm = 0; load(imm,z); op(sub, val,z); store(val,z)

// 16-bit: see gen_stack_access.
#define POP(thing,z) do { \
    if ((z) == 16) { \
        if (!gen_pop16(state, arg_##thing, &modrm, seg_tls)) return false; \
    } else if (!gen_pop_reg_fused(state, arg_##thing, &modrm, z)) { \
        gg(pop, state->orig_ip); \
        state->orig_ip_extra = 1ul << 62; /* marks that on segfault the stack pointer should be adjusted */\
        store(thing, z); \
    } \
} while (0)
#define PUSH(thing,z) do { \
    if ((z) == 16) { \
        load(thing, 16); gen_stack_store(-2, 16); gen_esp_add(-2); \
    } else if (!gen_push_reg_fused(state, arg_##thing, &modrm, z)) { \
        load(thing, z); gg(push, state->orig_ip); \
    } \
} while (0)
#define PUSHA(z) do { if (!gen_pusha(state, z)) return false; } while (0)
#define POPA(z) do { if (!gen_popa(state, z)) return false; } while (0)

#if defined(__aarch64__)
#define INCDEC_FUSED(o, val, z) ({ \
    extern gadget_t fused_##o##32_gadgets[]; \
    gen_unary_fused(state, fused_##o##32_gadgets, JIT_FUSE_INCDEC, arg_##val, &modrm, z, false, 0); \
})
#else
#define INCDEC_FUSED(o, val, z) false
#endif
#define INC(val,z) do { if (!INCDEC_FUSED(inc, val, z)) { load(val, z); gz(inc, z); store(val, z); } } while (0)
#define DEC(val,z) do { if (!INCDEC_FUSED(dec, val, z)) { load(val, z); gz(dec, z); store(val, z); } } while (0)

#define fake_ip (state->ip | (1ul << 63))

#define jump_ips(off1, off2) \
    state->jump_ip[0] = state->size + off1; \
    if (off2 != 0) \
        state->jump_ip[1] = state->size + off2
// JMPW r/m16 (66 FF /4) jumps to the word zero-extended: see gen_call16 for
// why the load alone does not do that on every host.
#define JMP(loc) do { \
    load(loc, OP_SIZE); \
    if (OP_SIZE == 16) gz(zero_extend, 16); \
    g(jmp_indir); \
    end_block = true; \
} while (0)
// A taken near branch goes to the target's low word when the operand size is
// 16 (SDM: IF OperandSize = 16 THEN tempEIP AND 0000FFFFH) -- JMP, Jcc, LOOP,
// LOOPE, LOOPNE and JCXZ with the 0x66 prefix. Below 64 KiB nothing is mapped,
// so that is SIGSEGV there, as CALLW's is. The JIT jumped to the whole target,
// inside real code. Masking the sum is right whether a rel16 was zero- or
// sign-extended.
#define REL_TARGET(off) (OP_SIZE == 16 ? \
    (((uint64_t) ((state->ip + (off)) & 0xffff)) | (1ul << 63)) : fake_ip + (off))
#define JMP_REL(off) gg(jmp, REL_TARGET(off)); jump_ips(-1, 0); end_block = true
#define JCXZ_REL(off) ggg(jcxz, REL_TARGET(off), fake_ip); jump_ips(-2, -1); end_block = true

void helper_loop_dec_ecx(struct cpu_state *cpu);

void helper_aaa(struct cpu_state *cpu);
void helper_aas(struct cpu_state *cpu);
void helper_daa(struct cpu_state *cpu);
void helper_das(struct cpu_state *cpu);
void helper_aam(struct cpu_state *cpu, uint32_t base);
void helper_aad(struct cpu_state *cpu, uint32_t base);
#if defined(__aarch64__)
// gadgets-aarch64/control.S, exact to AMD's flags (tests/manual/x86/i386_bcd.c)
#define AAA() g(aaa)
#define AAS() g(aas)
#define DAA() g(daa)
#define DAS() g(das)
#define BCD_BASE(g_, base) gg(g_, (uint8_t) (base))
#else
#define AAA() h(helper_aaa)
#define AAS() h(helper_aas)
#define DAA() h(helper_daa)
#define DAS() h(helper_das)
#define BCD_BASE(g_, base) hh(helper_##g_, base)
#endif
// aam with base 0 is a divide error. The base is an immediate, so that is
// decidable here rather than in the helper.
#define AAM(base) do { \
    if ((base) == 0) { gggg(interrupt, INT_DIV, state->orig_ip, state->orig_ip); return false; } \
    BCD_BASE(aam, base); \
} while (0)
#define AAD(base) BCD_BASE(aad, base)
// LOOP rel8 (0xe2): decrement ECX without touching flags, then branch if the
// result is nonzero. That is jcxz with its two ip slots swapped, so the
// existing gadget covers it on both hosts.
#if defined(__aarch64__)
#define LOOP_DEC_ECX g(loop_dec_ecx)
#else
#define LOOP_DEC_ECX h(helper_loop_dec_ecx)
#endif
#define LOOP_REL(off) LOOP_DEC_ECX; ggg(jcxz, fake_ip, REL_TARGET(off)); jump_ips(-2, -1); end_block = true
// LOOPZ/LOOPE (0xe1) and LOOPNZ/LOOPNE (0xe0): same decrement, but the branch
// also tests ZF, which needs a gadget -- the taken/not-taken decision can't be
// expressed by swapping jcxz's targets. Operand 0 = taken, operand 1 = else.
#define LOOPZ_REL(off)  LOOP_DEC_ECX; ggg(loopz,  REL_TARGET(off), fake_ip); jump_ips(-2, -1); end_block = true
#define LOOPNZ_REL(off) LOOP_DEC_ECX; ggg(loopnz, REL_TARGET(off), fake_ip); jump_ips(-2, -1); end_block = true
#define jcc(cc, to, otherwise) do { \
    if (gen_try_fuse_jcc(state, cond_##cc)) { GEN(to); GEN(otherwise); } \
    else { gagg(jmp, cond_##cc, to, otherwise); } \
    jump_ips(-2, -1); end_block = true; } while (0)
#define J_REL(cc, off)  jcc(cc, REL_TARGET(off), fake_ip)
#define JN_REL(cc, off) jcc(cc, fake_ip, REL_TARGET(off))

// state->orig_ip: for use with page fault handler;
// -1: will be patched to block address in gen_end();
// fake_ip: the first one is the return address, used for saving to stack and verifying the cached ip in return cache is correct;
// fake_ip: the second one is the return target, patchable by return chaining.
//
// The 16-bit forms (0x66) are gen_call16 and gen_ret16: no return cache and no
// chaining, since their target is always below 64 KiB.
#define CALL(loc) do { \
    if (OP_SIZE == 16) { \
        if (!gen_call16(state, arg_##loc, &modrm, 0, seg_tls)) return false; \
    } else { \
        load(loc, OP_SIZE); \
        ggggg(call_indir, state->orig_ip, -1, fake_ip, fake_ip); \
        state->block_patch_ip = state->size - 3; \
        jump_ips(-1, 0); \
    } \
    end_block = true; \
} while (0)
// the first four arguments are the same with CALL,
// the last one is the call target, patchable by return chaining.
#define CALL_REL(off) do { \
    if (OP_SIZE == 16) { \
        if (!gen_call16(state, arg_imm, &modrm, state->ip + (off), false)) return false; \
    } else { \
        gggggg(call, state->orig_ip, -1, fake_ip, fake_ip, fake_ip + off); \
        state->block_patch_ip = state->size - 4; \
        jump_ips(-2, -1); \
    } \
    end_block = true; \
} while (0)
#define RET_NEAR(imm) do { \
    if (OP_SIZE == 16) { \
        if (!gen_ret16(state, imm)) return false; \
    } else { \
        ggg(ret, state->orig_ip, 4 + imm); \
    } \
    end_block = true; \
} while (0)
#define INT(code) gggg(interrupt, (uint8_t) code, state->ip, 0); end_block = true

// in/out (decode.h's 0xe4-0xe7, 0xec-0xef). Port I/O is ring-0, so from user
// mode the only correct outcome is #GP(0) -- SIGSEGV -- rather than the SIGILL
// the unhandled-opcode path used to give. That mattered because faulting on a
// port access is a deliberate hypervisor-probe idiom: util-linux's lscpu arms
// a SIGSEGV handler, runs the "VMXh"/port-0x5658 VMware backdoor, and
// siglongjmps out of the fault. It does not handle SIGILL, so lscpu died at
// startup on the x86 guests instead of printing anything.
//
// state->orig_ip, not state->ip: a fault reports the instruction that caused
// it, unlike INT above, whose traps report the instruction after. The
// segfault_addr slot is 0 -- this is not a memory fault, and the kernel's
// i386 GPF fixups only decode load/store opcodes, so they decline it and it
// reaches the SIGSEGV/SI_KERNEL delivery the same way INT_PRIV does.
#define PORT_IO() gggg(interrupt, INT_GPF, state->orig_ip, 0); end_block = true
// HLT, CLI and STI are ring-0 too: #GP(0) at the instruction, like PORT_IO
// (camd: SIGSEGV SI_KERNEL, REG_TRAPNO 13, REG_ERR 0, -m32 and -m64). decode.h
// used to `return INT_PRIV` from the decoder, which emitted nothing and, being
// nonzero, told gen_step to carry on -- so all three ran as no-ops.
#define PRIV() gggg(interrupt, INT_GPF, state->orig_ip, 0); end_block = true
// int imm8 (CD). User mode may use three gates, each a trap reported after
// the instruction: 3 (SIGTRAP, as int3), 4 (#OF: SIGSEGV SI_KERNEL,
// REG_TRAPNO 4) and 0x80, the syscall. Every other vector's gate has DPL 0,
// so the INT itself is #GP with error code vector * 8 + 2 (the IDT bit), at
// the instruction (camd, -m32 and -m64). It used to raise the vector as it
// stood: int $0 was SIGFPE, int $0x0e a page fault, int $0x20 a timer tick,
// and a vector with no case exited the process with the vector as status.
#define SOFT_INT(vector) do { \
    if ((vector) == INT_BREAKPOINT || (vector) == INT_OVERFLOW || (vector) == INT_SYSCALL) { \
        INT(vector); \
    } else { \
        gggg(interrupt, INT_GPF_CODE((vector) * 8 + 2), state->orig_ip, 0); \
        end_block = true; \
    } \
} while (0)

#define SET(cc, dst) ga(set, cond_##cc); store(dst, 8)
#define SETN(cc, dst) ga(setn, cond_##cc); store(dst, 8)
// wins the prize for the most annoying instruction to generate
#define CMOV(cc, src, dst,z) do { \
    gag(skipn, cond_##cc, 0); \
    int start = state->size; \
    load(src, z); store(dst, z); \
    state->block->code[start - 1] = (state->size - start) * sizeof(long); \
} while (0)
#define CMOVN(cc, src, dst,z) do { \
    gag(skip, cond_##cc, 0); \
    int start = state->size; \
    load(src, z); store(dst, z); \
    state->block->code[start - 1] = (state->size - start) * sizeof(long); \
} while (0)

// Sized by the operand-size prefix: PUSHFW/POPFW move two bytes and reach
// only the low word of EFLAGS. glue() so `oz` expands to 16 or 32 first.
#define PUSHF(z) glue(PUSHF_, z)()
#define POPF(z) glue(POPF_, z)()
#define PUSHF_32() gg(pushf32, state->orig_ip)
#define PUSHF_16() gg(pushf16, state->orig_ip)
#if defined(__aarch64__)
#define POPF_32() ggg(popf32, state->orig_ip, state->ip)
#define POPF_16() ggg(popf16, state->orig_ip, state->ip)
#else
// (jit/gadgets-x86_64's POPF takes only the instruction's ip)
#define POPF_32() gg(popf32, state->orig_ip)
#define POPF_16() gg(popf16, state->orig_ip)
#endif
// iret (CF), which Wine's 32-bit ntdll leaves a system call with. The frame
// decides where execution goes, so the block ends here.
#define IRET(z) glue(IRET_, z)()
#if defined(__aarch64__)
#define IRET_32() gg(iret32, state->orig_ip); end_block = true
#define IRET_16() gg(iret16, state->orig_ip); end_block = true
#else
#define IRET_32() UNDEFINED
#define IRET_16() UNDEFINED
#endif
#define SAHF g(sahf)
#define LAHF g(lahf)
#define CMC g(cmc)
#define CLC g(clc)
#define STC g(stc)
#define CLD g(cld)
#define STD g(std)

#define MUL18(val,z) MUL1(val,z)
#define MUL1(val,z) load(val, z); gz(mul, z)
#define IMUL1(val,z) load(val, z); gz(imul1, z)
// The div/idiv #DE gadget that consumes this IP operand (and does `gret 1`) is
// implemented only for aarch64; the x86_64 i386 div gadget takes no operand, so
// emitting the IP there desyncs the gadget stream (crash). Guard it to aarch64.
#if defined(__aarch64__)
#define DIV(val, z) load(val, z); gz(div, z); GEN(state->orig_ip)
#define IDIV(val, z) load(val, z); gz(idiv, z); GEN(state->orig_ip)
#else
#define DIV(val, z) load(val, z); gz(div, z)
#define IDIV(val, z) load(val, z); gz(idiv, z)
#endif
#define IMUL3(times, src, dst,z) load(src, z); op(imul, times, z); store(dst, z)
#define IMUL2(val, reg,z) do { \
    if (!gen_imul_rr_fused(state, arg_##val, arg_##reg, &modrm, z)) { \
        IMUL3(val, reg, reg, z); \
    } \
} while (0)

#define CVT ga(cvt, sz(oz))
#define CVTE ga(cvte, sz(oz))

#define ROL(count, val,z) los(rol, count, val, z)
#define ROR(count, val,z) los(ror, count, val, z)
#define RCL(count, val,z) los(rcl, count, val, z)
#define RCR(count, val,z) los(rcr, count, val, z)
// shl/shr/sar reg,imm: one fused gadget (JIT_FUSE_SHIFT); the count stays in
// the stream word after it, where the shift body reads it.
#if defined(__aarch64__)
#define SHIFT_FUSED(o, count, val, z) ({ \
    extern gadget_t fused_##o##32_imm_gadgets[]; \
    arg_##count == arg_imm && \
        gen_unary_fused(state, fused_##o##32_imm_gadgets, JIT_FUSE_SHIFT, arg_##val, &modrm, z, true, imm); \
})
#else
#define SHIFT_FUSED(o, count, val, z) false
#endif
#define SHL(count, val,z) do { if (!SHIFT_FUSED(shl, count, val, z)) { los(shl, count, val, z); } } while (0)
#define SHR(count, val,z) do { if (!SHIFT_FUSED(shr, count, val, z)) { los(shr, count, val, z); } } while (0)
#define SAR(count, val,z) do { if (!SHIFT_FUSED(sar, count, val, z)) { los(sar, count, val, z); } } while (0)

#define SHLD(count, extra, dst,z) \
    load(dst,z); \
    if (arg_##count == arg_reg_c) op(shld_cl, extra,z); \
    else { op(shld_imm, extra,z); GEN(imm); } \
    store(dst,z)
#define SHRD(count, extra, dst,z) \
    load(dst,z); \
    if (arg_##count == arg_reg_c) op(shrd_cl, extra,z); \
    else { op(shrd_imm, extra,z); GEN(imm); } \
    store(dst,z)

#define BT(bit, val,z) lo(bt, val, bit, z)
#define BTC(bit, val,z) lo(btc, val, bit, z)
#define BTS(bit, val,z) lo(bts, val, bit, z)
#define BTR(bit, val,z) lo(btr, val, bit, z)
#define BSF(src, dst,z) los(bsf, src, dst, z)
#define BSR(src, dst,z) los(bsr, src, dst, z)
#define POPCNT(src, dst,z) los(popcnt, src, dst, z)
#define TZCNT(src, dst,z) los(tzcnt, src, dst, z)
#define LZCNT(src, dst,z) los(lzcnt, src, dst, z)

#define BSWAP(dst) ga(bswap, arg_##dst)

#define strop(op, rep, z) gag(op, sz(z) * size_count + rep_##rep, state->orig_ip)
#define STR(op, z) strop(op, once, z)
#define REP(op, z) strop(op, rep, z)
#define REPZ(op, z) strop(op, repz, z)
#define REPNZ(op, z) strop(op, repnz, z)

#define CMPXCHG(src, dst,z) load(src, z); op(cmpxchg, dst, z)
#define CMPXCHG8B(dst,z) g_addr(); gg(cmpxchg8b, state->orig_ip)
#define XADD(src, dst,z) XCHG(src, dst,z); ADD(src, dst,z)

void helper_rdtsc(struct cpu_state *cpu);
#if defined(__aarch64__)
#define RDTSC g(rdtsc)
// RDTSCP: RDTSC and ECX = IA32_TSC_AUX; RDPID: _tmp = TSC_AUX, stored (misc.S)
#define RDTSCP() g(rdtscp)
#define RDPID(dst) do { g(rdpid_tmp); store(dst, 32); } while (0)
#else
#define RDTSC h(helper_rdtsc)
#define RDTSCP() UNDEFINED                      // (advertised on aarch64 hosts only)
#define RDPID(dst) UNDEFINED
#endif
// The system-descriptor instructions a user may run. Linux 5.10 on a UMIP
// processor (which CPUID says this is) traps SGDT, SIDT, SMSW, SLDT and STR
// and spoofs them (arch/x86/kernel/umip.c): a warning in the kernel log, then
// for SGDT/SIDT a zero limit and a 32-bit base of 0xfffe0000 / 0xffff0000
// (six bytes); for the rest CR0_STATE 0x80050033, 0 (no LDT) or 0x40 --
// two bytes to memory, the operand size's to a register (misc.S umip_*).
// LAR, LSL, VERR and VERW are not trapped: misc.S seg_desc answers from
// Linux's GDT. inst is umip.c's UMIP_INST_*.
#if defined(__aarch64__)
#define UMIP_MEM(inst, lo, size) do { g_addr(); g(umip_mem); GEN(state->orig_ip); GEN(lo); GEN(0); \
        GEN((size) | (inst) << 8); } while (0)
#define UMIP_TABLE(which) UMIP_MEM(which, ((which) == 0 ? 0xfffe0000ul : 0xffff0000ul) << 16, 6)
#define UMIP_STORE(inst, value) do { \
    if (modrm.type == modrm_reg) { \
        ggg(umip_warn, state->orig_ip, (inst) << 8); \
        imm = (value); \
        load(imm, oz); \
        store(modrm_val, oz); \
    } else { \
        UMIP_MEM(inst, (value) & 0xffff, 2); \
    } \
} while (0)
#define SEG_DESC(kind) do { load(modrm_val, 16); gg(seg_desc, (kind) | modrm.opcode << 8 | (oz / 8) << 12); } while (0)
#else
#define UMIP_TABLE(which) UNDEFINED
#define UMIP_STORE(inst, value) UNDEFINED
#define SEG_DESC(kind) UNDEFINED
#endif

#if defined(__aarch64__)
#define CPUID() gg(cpuid, (unsigned long) &cpuid_tables[0])
#define XGETBV() ggg(xgetbv, (unsigned long) xcr0_value(), state->orig_ip)
#else
// jit/gadgets-x86_64's take no operands: they call helper_cpuid/xgetbv
#define CPUID() g(cpuid)
#define XGETBV() g(xgetbv)
#endif

// atomic
#define atomic_op(type, src, dst,z) load(src, z); op(atomic_##type, dst, z)
#define ATOMIC_ADD(src, dst,z) atomic_op(add, src, dst, z)
#define ATOMIC_OR(src, dst,z) atomic_op(or, src, dst, z)
#define ATOMIC_ADC(src, dst,z) atomic_op(adc, src, dst, z)
#define ATOMIC_SBB(src, dst,z) atomic_op(sbb, src, dst, z)
#define ATOMIC_AND(src, dst,z) atomic_op(and, src, dst, z)
#define ATOMIC_SUB(src, dst,z) atomic_op(sub, src, dst, z)
#define ATOMIC_XOR(src, dst,z) atomic_op(xor, src, dst, z)
#define ATOMIC_INC(val,z) op(atomic_inc, val, z)
#define ATOMIC_DEC(val,z) op(atomic_dec, val, z)
#define ATOMIC_NOT(val,z) op(atomic_not, val, z)
#define ATOMIC_NEG(val,z) op(atomic_neg, val, z)
#define ATOMIC_CMPXCHG(src, dst,z) atomic_op(cmpxchg, src, dst, z)
#define ATOMIC_XADD(src, dst,z) load(src, z); op(atomic_xadd, dst, z); store(src, z)
#define ATOMIC_BTC(bit, val,z) lo(atomic_btc, val, bit, z)
#define ATOMIC_BTS(bit, val,z) lo(atomic_bts, val, bit, z)
#define ATOMIC_BTR(bit, val,z) lo(atomic_btr, val, bit, z)
#define ATOMIC_CMPXCHG8B(dst,z) g_addr(); gg(atomic_cmpxchg8b, state->orig_ip)

// fpu
// The x87 helpers go through the fhelper gadgets, which skip the guest
// register spill and reload (see jit/gadgets-aarch64/misc.S).
#if defined(__aarch64__)
#define fh(h) gg(fhelper_0, h)
#define fhh(h, a) ggg(fhelper_1, h, a)
#define fhhh(h, a, b) gggg(fhelper_2, h, a, b)
#define fh_read(h, z) do { g_addr(); ggg(fhelper_read##z, state->orig_ip, h##z); } while (0)
#define fh_write(h, z) do { g_addr(); ggg(fhelper_write##z, state->orig_ip, h##z); } while (0)
#define fh_read_bits(h, z, bits) do { g_addr(); ggg(fhelper_read##bits, state->orig_ip, h##z); } while (0)
#define fh_write_bits(h, z, bits) do { g_addr(); ggg(fhelper_write##bits, state->orig_ip, h##z); } while (0)
#else
#define fh h
#define fhh hh
#define fhhh hhh
#define fh_read h_read
#define fh_write h_write
#define fh_read_bits h_read_bits
#define fh_write_bits h_write_bits
#endif
#if defined(__aarch64__)
// The 0f ae memory forms: FXSAVE/FXRSTOR are x87.S; LDMXCSR/STMXCSR are
// still emu/fpu.c, as the i386 guest's SSE is. The helper suffix is a literal
// 32 rather than `oz` because these have no operand-size form and decode.h is
// compiled once per OP_SIZE, so both passes must reach the same helper.
#define STMXCSR() do { extern void gadget_i386_stmxcsr(void); g_addr(); GEN(gadget_i386_stmxcsr); GEN(state->orig_ip); } while (0)
#define LDMXCSR() do { extern void gadget_i386_ldmxcsr(void); g_addr(); GEN(gadget_i386_ldmxcsr); GEN(state->orig_ip); } while (0)
#define FXSAVE() do { extern void gadget_x87m_fxsave(void); g_addr(); GEN(gadget_x87m_fxsave); GEN(state->orig_ip); } while (0)
#define FXRSTOR() do { extern void gadget_x87m_fxrstor(void); g_addr(); GEN(gadget_x87m_fxrstor); GEN(state->orig_ip); } while (0)
#define XSAVE() do { extern void gadget_x87m_xsave(void); g_addr(); GEN(gadget_x87m_xsave); GEN(state->orig_ip); } while (0)
// MOVBE: load, byte-reverse _tmp (bits.S movbe_tmp16/32), store.
#define MOVBE(src, dst, z) do { if (modrm.type == modrm_reg) UNDEFINED; load(src, z); \
        if ((z) == 16) g(movbe_tmp16); else g(movbe_tmp32); store(dst, z); } while (0)
#define XRSTOR() do { extern void gadget_x87m_xrstor(void); g_addr(); GEN(gadget_x87m_xrstor); GEN(state->orig_ip); } while (0)
#define EMMS() do { g(x87_emms); GEN(x87_word(0, false, false, state->orig_ip)); } while (0)
// MASKMOVQ (z 64) / MASKMOVDQU (128): misc.S vec_maskmov8/16, data the reg
// field's register, the mask r/m's
#define MASKMOV(z) do { \
    extern void gadget_vec_maskmov8(void), gadget_vec_maskmov16(void); \
    GEN((z) == 64 ? gadget_vec_maskmov8 : gadget_vec_maskmov16); \
    GEN(state->orig_ip); \
    GEN((z) == 64 ? (CPU_OFFSET(fp[modrm.opcode & 7]) | ((uint64_t) CPU_OFFSET(fp[modrm.rm_opcode & 7]) << 16)) \
            : (CPU_OFFSET(xmm[modrm.opcode & 7]) | ((uint64_t) CPU_OFFSET(xmm[modrm.rm_opcode & 7]) << 16))); \
} while (0)
#define FWAIT() do { g(x87_fwait); GEN(x87_word(0, false, false, state->orig_ip)); } while (0)
// The x87 (D8-DF): x87.S, through the tables the amd64 decoder uses (above
// gen_step_amd64).
#define X87_STEP(op) do { \
    if (modrm.type != modrm_reg) { \
        void (*xg)(void) = x87_mem_gadget(false, op, modrm.opcode, OP_SIZE == 16); \
        if (xg == NULL) \
            UNDEFINED; \
        if (!x87_known_mem(state, &modrm, seg_tls, xg)) { \
            gen_i386_fold_access(state, &modrm, seg_tls, xg, JIT_FUSE_X87ADDR); \
            GEN(state->orig_ip); \
            x87_fuse_mem(state, xg); \
        } \
        x87_known_after(state, op, modrm.opcode, 8); \
        break; \
    } \
    unsigned long ximm; \
    void (*xg)(void) = x87_reg_gadget(false, op, 0xc0 | modrm.opcode << 3 | modrm.rm_opcode, &ximm); \
    if (xg == X87R_UD) \
        UNDEFINED; \
    if (xg == X87R_NOP) \
        break; \
    if (xg == X87R_FNSTSW_AX) { \
        g(fstsw_ax); \
        break; \
    } \
    if (!x87_known_reg(state, xg, ximm)) { \
        GEN(xg); \
        GEN(x87_word(ximm, false, false, state->orig_ip)); \
        x87_fuse_reg(state, xg, ximm); \
    } \
    x87_known_after(state, op, modrm.opcode, modrm.rm_opcode); \
} while (0)
#else
// An x86_64 host: no x87.S, so emu/fpu.c through the helper gadgets.
#define MASKMOV(z) UNDEFINED
#define EMMS()
#define FWAIT()
#define st_0 0
#define st_i modrm.rm_opcode
#define FLD() fhh(fpu_ld, st_i);
#define FILD(val,z) fh_read(fpu_ild, z)
#define FLDM(val,z) fh_read(fpu_ldm, z)
#define FSTM(dst,z) fh_write(fpu_stm, z)
#define FIST(dst,z) fh_write(fpu_ist, z)
#define FISTT(dst,z) fh_write(fpu_istt, z)
#define FXCH() fhh(fpu_xch, st_i)
#define FCOM() fhh(fpu_com, st_i)
#define FCOMM(val,z) fh_read(fpu_comm, z)
#define FICOM(val,z) fh_read(fpu_icom, z)
#define FUCOM() fhh(fpu_ucom, st_i)
#define FUCOMI() fhh(fpu_ucomi, st_i)
#define FCOMI() fhh(fpu_comi, st_i)
#define FTST() fh(fpu_tst)
#define FXAM() fh(fpu_xam)
#define FST() fhh(fpu_st, st_i)
#define FCHS() fh(fpu_chs)
#define FABS() fh(fpu_abs)
#define FLDC(what) fhh(fpu_ldc, fconst_##what)
#define FPREM() fh(fpu_prem)
#define FPREM1() fh(fpu_prem1)
#define FRNDINT() fh(fpu_rndint)
#define FSCALE() fh(fpu_scale)
#define FSQRT() fh(fpu_sqrt)
#define FYL2X() fh(fpu_yl2x)
#define FYL2XP1() fh(fpu_yl2xp1)
#define F2XM1() fh(fpu_2xm1)
#define FSTSW(dst) if (arg_##dst == arg_reg_a) g(fstsw_ax); else fh_write(fpu_stsw, 16)
#define FSTCW(dst) if (arg_##dst == arg_reg_a) UNDEFINED; else fh_write(fpu_stcw, 16)
#define FLDCW(dst) if (arg_##dst == arg_reg_a) UNDEFINED; else fh_read(fpu_ldcw, 16)
// The x87 state-area instructions. The width in the third argument is the
// architectural size of the memory operand -- 28 bytes for the environment
// (struct fpu_env32), 108 for the full state (struct fpu_state32) -- and NOT
// the 32 in the helper's name, which is the FPU-mode suffix. The decoder only
// ever reaches the 32-bit forms (emu/decode.h passes a literal 32), so `z` is
// always 32 and the two used to look interchangeable; they never were.
//
// The load forms are h_read, not h_write. They were h_write, which asked for
// write permission on memory the instruction only reads -- so FLDENV/FRSTOR
// from a read-only mapping raised a spurious #GP, and one from a private
// clean page broke COW and dirtied it -- and then flushed the staging buffer
// back out over the source bytes on the crosspage path.
#define FSTENV(val,z) fh_write_bits(fpu_stenv, z, 224)
#define FLDENV(val,z) fh_read_bits(fpu_ldenv, z, 224)
#define FSAVE(val,z) fh_write_bits(fpu_save, z, 864)
#define FRESTORE(val,z) fh_read_bits(fpu_restore, z, 864)
// The 0f ae memory forms. The helper suffix is a literal 32 rather than `oz`
// because these instructions have no operand-size form and decode.h is
// compiled once per OP_SIZE, so both passes must reach the same helper.
// FXSAVE/FXRSTOR move 512 bytes; LDMXCSR/STMXCSR move four, which is the one
// case here where the helper suffix and the access width do coincide.
#define FXSAVE()  fh_write_bits(fpu_fxsave, 32, 4096)
#define FXRSTOR() fh_read_bits(fpu_fxrestore, 32, 4096)
#define XSAVE() UNDEFINED                       // (emu/cpuid.h advertises XSAVE on aarch64 hosts only)
#define MOVBE(src, dst, z) UNDEFINED            // (and MOVBE)
#define XRSTOR() UNDEFINED
#define STMXCSR() fh_write(fpu_stmxcsr, 32)
#define LDMXCSR() fh_read(fpu_ldmxcsr, 32)
#define FINIT() fh(fpu_init)
#define FCLEX() fh(fpu_clex)
#define FPOP fh(fpu_pop)
#define FINCSTP() fh(fpu_incstp)
#define FDECSTP() fh(fpu_decstp)
#define FADD(src, dst) fhhh(fpu_add, src, dst)
#define FIADD(val,z) fh_read(fpu_iadd, z)
#define FADDM(val,z) fh_read(fpu_addm, z)
#define FSUB(src, dst) fhhh(fpu_sub, src, dst)
#define FSUBM(val,z) fh_read(fpu_subm, z)
#define FISUB(val,z) fh_read(fpu_isub, z)
#define FISUBR(val,z) fh_read(fpu_isubr, z)
#define FSUBR(src, dst) fhhh(fpu_subr, src, dst)
#define FSUBRM(val,z) fh_read(fpu_subrm, z)
#define FMUL(src, dst) fhhh(fpu_mul, src, dst)
#define FIMUL(val,z) fh_read(fpu_imul, z)
#define FMULM(val,z) fh_read(fpu_mulm, z)
#define FDIV(src, dst) fhhh(fpu_div, src, dst)
#define FIDIV(val,z) fh_read(fpu_idiv, z)
#define FDIVM(val,z) fh_read(fpu_divm, z)
#define FDIVR(src, dst) fhhh(fpu_divr, src, dst)
#define FIDIVR(val,z) fh_read(fpu_idivr, z)
#define FDIVRM(val,z) fh_read(fpu_divrm, z)
#define FPATAN() fh(fpu_patan)
#define FPTAN() fh(fpu_ptan)
#define FSIN() fh(fpu_sin)
#define FCOS() fh(fpu_cos)
#define FSINCOS() fh(fpu_sincos)
#define FXTRACT() fh(fpu_xtract)
#define FCMOVB(src) fhh(fpu_cmovb, src)
#define FCMOVE(src) fhh(fpu_cmove, src)
#define FCMOVBE(src) fhh(fpu_cmovbe, src)
#define FCMOVU(src) fhh(fpu_cmovu, src)
#define FCMOVNB(src) fhh(fpu_cmovnb, src)
#define FCMOVNE(src) fhh(fpu_cmovne, src)
#define FCMOVNBE(src) fhh(fpu_cmovnbe, src)
#define FCMOVNU(src) fhh(fpu_cmovnu, src)
#endif

// vector

static inline bool could_be_memory(enum arg arg) {
    return arg == arg_modrm_val || arg == arg_mm_modrm_val || arg == arg_xmm_modrm_val;
}

static inline uint16_t cpu_reg_offset(enum arg arg, int index) {
    if (arg == arg_xmm_modrm_reg || arg == arg_xmm_modrm_val)
        return CPU_OFFSET(xmm[index]);
    if (arg == arg_mm_modrm_reg || arg == arg_mm_modrm_val)
        return CPU_OFFSET(fp[index]);       // MMn: the x87 register's significand
    if (arg == arg_modrm_reg || arg == arg_modrm_val)
        return CPU_OFFSET(regs[index]);
    return 0;
}

// VEX-encoded (AVX/AVX2) instructions for the i386 guest (GH #525).
//
// i386 is JIT-only -- there is no interpreter to bail to the way amd64 does --
// so the prefix is decoded here at codegen time and the whole instruction is
// described to the runtime by a single 32-bit word carried in the vec-helper
// gadgets' existing immediate slot. See emu/avx.h for the descriptor layout
// and vec_avx32 (emu/avx.c) for execution.
//
// 32-bit mode makes this simpler than amd64: VEX.R/X/B are ignored, so every
// operand is xmm0-7, and there is no REX interaction to worry about.
#if defined(__aarch64__)
static void gen_i386_gpr_out(struct gen_state *state, unsigned r, unsigned slot);
static void gen_i386_gpr_in(struct gen_state *state, unsigned r, unsigned slot);
#endif
static inline bool gen_evex32_at(struct gen_state *state, struct tlb *tlb, struct modrm *modrm, bool seg_tls,
        byte_t p0, byte_t p1, byte_t p2, byte_t op, byte_t raw_modrm, uint8_t imm8, int from);
static inline bool gen_vex32(struct gen_state *state, struct tlb *tlb, struct modrm *modrm,
        bool seg_tls, unsigned map, unsigned pp, unsigned op, unsigned l, unsigned w,
        unsigned vvvv, uint8_t imm8) {
    unsigned vlen = l ? 256 : 128;

    // VEX.vvvv is 4 bits but 32-bit mode has only 8 vector registers: as a
    // register its top bit is ignored (an AMD Ryzen runs C4 E1 29 FE CB as
    // VPADDD xmm1, xmm2, xmm3, and SDE agrees, k registers included), but
    // where vvvv must be 1111b it still counts (VMOVDQU with it clear is #UD).
    // (A C5's top vvvv bit is never clear: that byte would be LDS's ModRM.)
    bool vvvv_hi = vvvv > 7;
    (void) vvvv_hi;                             // (aarch64 hosts only)
    vvvv &= 7;

#if defined(__aarch64__)
    if (vex_via_evex(map, pp, op)) {            // the EVEX table's (gen_amd64_vex has why)
        byte_t p0, p1, p2;
        vex_to_evex(false, false, false, map, w, vvvv | (vvvv_hi ? 8 : 0), l, pp, &p0, &p1, &p2);
        return gen_evex32_at(state, tlb, modrm, seg_tls, p0, p1, p2, (byte_t) op, 0, imm8, EVF_VEX);
    }
    // math.S's vex.inc gadgets, where the table has the instruction
    {
        struct vex_insn v = {map, pp, op, l, w, vvvv, modrm->opcode & 7, modrm->rm_opcode & 7,
                             modrm->type != modrm_reg, imm8, -1, 0, vvvv_hi};
        // (decode.h presets index to reg_none: anything else is a SIB's raw index field)
        if (modrm->type != modrm_reg && modrm->index != reg_none) {
            v.vsib_index = (int) modrm->index;
            v.vsib_scale = modrm->shift;
        }
        struct vex_plan p;
        if (map == 1 && op == 0x77)
            v.rm = 8;                           // VZEROUPPER/VZEROALL: the registers
        if ((map == 1 && pp == 1 && (op == 0x6e || op == 0x7e)) || (map == 1 && (op == 0x2a || op == 0x2c ||
                op == 0x2d)) || (map == 3 && (op == 0x16 || op == 0x22)) || (map == 1 && pp == 3 &&
                (op == 0x92 || op == 0x93)))
            v.w = 0;                            // VMOVD, VCVT*SI*, VPEXTRD, VPINSRD, KMOVD r32: W is ignored in
                                                // 32-bit mode (the SDM's N.E.: the 64-bit form is the 32-bit one)
        if (vex_plan(&v, &p, true)) {
            extern void gadget_vec_align16(void), gadget_vec_align32(void);
            if (p.type == VP_UD)
                UNDEFINED;
            if (p.type == VP_GPROUT) {
                extern void gadget_vec_movd_from_reg_a(void), gadget_vec_movd_from_reg_c(void),
                        gadget_vec_movd_from_reg_d(void), gadget_vec_movd_from_reg_b(void),
                        gadget_vec_movd_from_reg_sp(void), gadget_vec_movd_from_reg_bp(void),
                        gadget_vec_movd_from_reg_si(void), gadget_vec_movd_from_reg_di(void);
                static void (*const out[8])(void) = {
                    gadget_vec_movd_from_reg_a, gadget_vec_movd_from_reg_c, gadget_vec_movd_from_reg_d,
                    gadget_vec_movd_from_reg_b, gadget_vec_movd_from_reg_sp, gadget_vec_movd_from_reg_bp,
                    gadget_vec_movd_from_reg_si, gadget_vec_movd_from_reg_di,
                };
                GEN(out[p.gpr_dst & 7]);
                GEN(p.gpr_src);
                return true;
            }
            if (p.type == VP_BMI) {
                extern void gadget_vex_bmi(void), gadget_vex_ld_i386_4(void);
                gen_i386_gpr_in(state, p.bmi_a, 1);
                if (v.mem) {
                    gen_addr(state, modrm, seg_tls);
                    GEN(gadget_vex_ld_i386_4);
                    GEN(state->orig_ip);
                } else {
                    gen_i386_gpr_in(state, p.bmi_b, 2);
                }
                GEN(gadget_vex_bmi);
                GEN((p.word & ~(1ul << 16)) | 0ul << 4 | 1ul << 8 | 2ul << 12 | 3ul << 20);
                if (p.bmi_op == 7)
                    gen_i386_gpr_out(state, p.bmi_dst2, 3);     // MULX: the low half first, the high wins
                gen_i386_gpr_out(state, p.bmi_dst, 0);
                return true;
            }
            if (p.type == VP_GATHER) {
                extern void gadget_vex_gather_i386(void);
                struct modrm base = *modrm;
                base.type = modrm_mem;          // base + disp: the index is the vector register
                gen_addr(state, &base, seg_tls);
                GEN(gadget_vex_gather_i386);
                GEN(state->orig_ip);
                GEN(p.word);
                return true;
            }
            if (p.type == VP_MASKED) {
                extern void gadget_vex_mskld_i386_4(void), gadget_vex_mskld_i386_8(void),
                        gadget_vex_mskst_i386_4(void), gadget_vex_mskst_i386_8(void);
                gen_addr(state, modrm, seg_tls);
                GEN(p.masked_store ? (p.masked_esz == 8 ? gadget_vex_mskst_i386_8 : gadget_vex_mskst_i386_4)
                                   : (p.masked_esz == 8 ? gadget_vex_mskld_i386_8 : gadget_vex_mskld_i386_4));
                GEN(state->orig_ip);
                GEN(p.word);
                return true;
            }
            if (p.type == VP_SPECIAL && p.special == VEX_SP_MASKMOVDQU) {
                extern void gadget_vec_maskmov16(void);
                GEN(gadget_vec_maskmov16);
                GEN(state->orig_ip);
                GEN(CPU_OFFSET(xmm[v.reg]) | ((unsigned long) CPU_OFFSET(xmm[v.rm]) << 16));
                return true;
            }
            if (p.type == VP_SPECIAL) {
                extern void gadget_i386_ldmxcsr(void), gadget_i386_stmxcsr(void), gadget_vec_ldtmp128(void),
                        gadget_vec_pcmpstr_enter(void), gadget_vec_pcmpstr_leave(void),
                        gadget_vec_pcmpstr_leave_ecx(void), gadget_vex_zero_hi(void);
                if (p.special == VEX_SP_LDMXCSR || p.special == VEX_SP_STMXCSR) {
                    gen_addr(state, modrm, seg_tls);
                    GEN(p.special == VEX_SP_LDMXCSR ? gadget_i386_ldmxcsr : gadget_i386_stmxcsr);
                    GEN(state->orig_ip);
                    return true;
                }
                unsigned src = v.rm;
                if (v.mem) {                    // staged in xmm15, which no i386 task has
                    gen_addr(state, modrm, seg_tls);
                    GEN(gadget_vec_ldtmp128);
                    GEN(state->orig_ip);
                    GEN(CPU_OFFSET(xmm[15]));
                    src = 15;
                }
                GEN(gadget_vec_pcmpstr_enter);
                GEN(p.gadget);
                GEN(src | (v.reg << 4) | ((unsigned long) v.imm << 16));
                GEN((op & 1) ? gadget_vec_pcmpstr_leave_ecx : gadget_vec_pcmpstr_leave);
                if (!(op & 1)) {
                    GEN(gadget_vex_zero_hi);
                    GEN(0);
                }
                return true;
            }
            if (v.mem) {
                gen_addr(state, modrm, seg_tls);
                if (p.align != 0) {
                    GEN(p.align == 32 ? gadget_vec_align32 : gadget_vec_align16);
                    GEN(state->orig_ip);
                }
            }
            if (p.type == VP_STORE) {
                extern void gadget_vex_st_i386_1(void), gadget_vex_st_i386_2(void), gadget_vex_st_i386_4(void),
                        gadget_vex_st_i386_8(void), gadget_vex_st_i386_16(void), gadget_vex_st_i386_32(void);
                GEN(p.st_bytes == 32 ? gadget_vex_st_i386_32 : p.st_bytes == 16 ? gadget_vex_st_i386_16
                        : p.st_bytes == 8 ? gadget_vex_st_i386_8 : p.st_bytes == 4 ? gadget_vex_st_i386_4
                        : p.st_bytes == 2 ? gadget_vex_st_i386_2 : gadget_vex_st_i386_1);
                GEN(state->orig_ip);
                GEN(p.st_src);
                return true;
            }
            if (p.gpr_stage >= 0) {
                extern void gadget_vex_gst_reg_a(void), gadget_vex_gst_reg_c(void), gadget_vex_gst_reg_d(void),
                        gadget_vex_gst_reg_b(void), gadget_vex_gst_reg_sp(void), gadget_vex_gst_reg_bp(void),
                        gadget_vex_gst_reg_si(void), gadget_vex_gst_reg_di(void);
                static void (*const in[8])(void) = {
                    gadget_vex_gst_reg_a, gadget_vex_gst_reg_c, gadget_vex_gst_reg_d, gadget_vex_gst_reg_b,
                    gadget_vex_gst_reg_sp, gadget_vex_gst_reg_bp, gadget_vex_gst_reg_si, gadget_vex_gst_reg_di,
                };
                GEN(in[p.gpr_stage & 7]);
            } else if (p.stage_bytes != 0) {
                extern void gadget_vex_ld_i386_1(void), gadget_vex_ld_i386_2(void), gadget_vex_ld_i386_4(void),
                        gadget_vex_ld_i386_8(void), gadget_vex_ld_i386_16(void), gadget_vex_ld_i386_32(void);
                GEN(p.stage_bytes == 32 ? gadget_vex_ld_i386_32 : p.stage_bytes == 16 ? gadget_vex_ld_i386_16
                        : p.stage_bytes == 8 ? gadget_vex_ld_i386_8 : p.stage_bytes == 4 ? gadget_vex_ld_i386_4
                        : p.stage_bytes == 2 ? gadget_vex_ld_i386_2 : gadget_vex_ld_i386_1);
                GEN(state->orig_ip);
            }
            if (p.gpr_in >= 0)
                gen_i386_gpr_in(state, (unsigned) p.gpr_in, 0);
            if (p.st_after != 0) {
                extern void gadget_vex_wprobe_i386_1(void), gadget_vex_wprobe_i386_2(void), gadget_vex_wprobe_i386_4(void),
                        gadget_vex_wprobe_i386_8(void), gadget_vex_wprobe_i386_16(void);
                GEN(p.st_after == 16 ? gadget_vex_wprobe_i386_16 : p.st_after == 8 ? gadget_vex_wprobe_i386_8
                        : p.st_after == 4 ? gadget_vex_wprobe_i386_4 : p.st_after == 2 ? gadget_vex_wprobe_i386_2
                        : gadget_vex_wprobe_i386_1);
                GEN(state->orig_ip);
            }
            GEN(p.gadget);
            GEN(p.word);
            for (unsigned i = 0; i < p.nextra; i++)
                GEN(p.extra[i]);
            if (p.st_after != 0) {
                extern void gadget_vex_st_i386_1(void), gadget_vex_st_i386_2(void), gadget_vex_st_i386_4(void),
                        gadget_vex_st_i386_8(void), gadget_vex_st_i386_16(void);
                gen_addr(state, modrm, seg_tls);        // (the probe left the host address there)
                GEN(p.st_after == 16 ? gadget_vex_st_i386_16 : p.st_after == 8 ? gadget_vex_st_i386_8
                        : p.st_after == 4 ? gadget_vex_st_i386_4 : p.st_after == 2 ? gadget_vex_st_i386_2
                        : gadget_vex_st_i386_1);
                GEN(state->orig_ip);
                GEN(VEX_STAGE_OFF);
            }
            if (p.gpr_out >= 0)
                gen_i386_gpr_out(state, (unsigned) p.gpr_out, 0);
            (void) tlb;
            return true;
        }
    }
    // Every VEX instruction is in the table (gadgets) or does not exist: #UD.
    // (vec_avx32 below is the x86_64-host backend's, which has no gadgets.)
    UNDEFINED;
#endif

    unsigned mem_bits = avx32_mem_bits(map, op, pp, w, vlen);
    bool rm_mem = modrm->type != modrm_reg;
    bool rm_dst = avx32_rm_is_dst(map, op, pp);

    // mem_bits == 0 means "not implemented by this front-end" -- but it is
    // also the honest answer for the register-only forms (the shift-by-imm8
    // group, VZEROUPPER, VPMOVMSKB), so only reject it when there really is a
    // memory operand to size.
    if (rm_mem && mem_bits == 0)
        UNDEFINED;
    // Register-only forms legitimately report mem_bits == 0: the shift-by-imm8
    // group, VZEROUPPER/VZEROALL, and the mask-to-GPR extracts.
    if (!rm_mem && mem_bits == 0 && !(map == 1 && (op == 0x71 || op == 0x72 || op == 0x73 ||
                                                   op == 0x77 || op == 0xd7 || op == 0x50)))
        UNDEFINED;

    uint32_t desc = AVX32_DESC(map, pp, op, l, w, vvvv, modrm->opcode,
                               rm_mem ? 1 : 0, rm_mem ? 0 : modrm->rm_opcode, imm8);
    uint16_t reg_off = CPU_OFFSET(xmm[modrm->opcode]);

    if (!rm_mem) {
        uint16_t rm_off = CPU_OFFSET(xmm[modrm->rm_opcode]);
        g(vec_helper_reg_imm);
        GEN(vec_avx32);
        GEN((uint64_t) rm_off | ((uint64_t) reg_off << 16) | ((uint64_t) desc << 32));
        return true;
    }

    gen_addr(state, modrm, seg_tls);
    // The gadget size bakes in the access width, so it has to match the
    // instruction's actual memory operand rather than the operation width.
    switch (mem_bits) {
        case 8:   if (rm_dst) g(vec_helper_write8_imm);   else g(vec_helper_read8_imm);   break;
        case 16:  if (rm_dst) g(vec_helper_write16_imm);  else g(vec_helper_read16_imm);  break;
        case 32:  if (rm_dst) g(vec_helper_write32_imm);  else g(vec_helper_read32_imm);  break;
        case 64:  if (rm_dst) g(vec_helper_write64_imm);  else g(vec_helper_read64_imm);  break;
        case 128: if (rm_dst) g(vec_helper_write128_imm); else g(vec_helper_read128_imm); break;
        case 256: if (rm_dst) g(vec_helper_write256_imm); else g(vec_helper_read256_imm); break;
        default: UNDEFINED;
    }
    GEN(state->orig_ip);
    GEN(vec_avx32);
    GEN((uint64_t) reg_off | ((uint64_t) desc << 32));
    (void) tlb;
    return true;
}

// EVEX (AVX-512) for the i386 guest: evex_table/evex_plan as gen_amd64_evex
// uses them, onto evex.inc's frames. In 32-bit mode (Intel SDE, freestanding
// on camd) EVEX.R' and B and vvvv's bit 3 are ignored as register bits --
// vvvv's still counts where it must be 1111b -- and EVEX.V' set is #UD. An
// EVEX the table does not have is #UD (0x62 was BOUND, unimplemented,
// before); an x86_64 host has no EVEX.
// from: EVF_EVEX, or a VEX or SSE encoding of an op the EVEX table has
// (GFNI; gen_vex32, gen_gfni_sse32): as gen_amd64_evex_at's.
static inline bool gen_evex32_at(struct gen_state *state, struct tlb *tlb, struct modrm *modrm, bool seg_tls,
        byte_t p0, byte_t p1, byte_t p2, byte_t op, byte_t raw_modrm, uint8_t imm8, int from) {
    (void) tlb;
#if defined(__aarch64__)
    struct evex_insn v = {0};
    v.map = p0 & 7;
    v.op = op;
    v.w = p1 >> 7;
    v.pp = p1 & 3;
    v.z = p2 >> 7;
    v.ll = (p2 >> 5) & 3;
    v.b = (p2 >> 4) & 1;
    v.aaa = p2 & 7;
    v.imm = imm8;
    if (v.map == 0 || (p0 & 0x08) || !(p1 & 4) || !(p2 & 8))
        UNDEFINED;                              // reserved bits, or EVEX.V' (registers 16-31)
    unsigned vvvv = (~p1 >> 3) & 15;
    v.vvvv = vvvv & 7;
    v.vvvv_hi = vvvv > 7;
    v.reg = modrm->opcode & 7;
    v.mem = modrm->type != modrm_reg;
    v.rm = modrm->rm_opcode & 7;
    if ((v.map == 1 && (v.pp == 2 || v.pp == 3) && (v.op == 0x2a || v.op == 0x2c || v.op == 0x2d || v.op == 0x78 ||
            v.op == 0x79 || v.op == 0x7b)) || (v.map == 1 && v.pp == 1 && (v.op == 0x6e || v.op == 0x7e)) ||
            (v.map == 3 && v.pp == 1 && (v.op == 0x16 || v.op == 0x22 || v.op == 0x20)) ||
            (v.map == 1 && v.pp == 1 && v.op == 0xc4) || (v.map == 2 && v.pp == 1 && v.op == 0x7c))
        v.w = 0;                                // VCVT(U)SI2SS/SD, VCVT(T)SS/SD2(U)SI, VMOVD/Q, VPEXTRD/Q, VPINSRD/Q,
                                                // VPBROADCASTD/Q r: W is ignored in 32-bit mode (the SDM's N.E.);
                                                // VPINSRB/W are WIG (their GPR is 32 bits here)
    const struct evex_entry *e = evex_lookup(&v);
    if (e == NULL)
        UNDEFINED;
    if ((e->flags & EVF_LEGACY) && (from == EVF_EVEX || v.ll != 0))
        UNDEFINED;
    if (e->kind == EVK_EXTR) {
        long word = from != EVF_EVEX ? -1 : gen_evex_extr_word(e, &v, 0);
        if (word < 0)
            UNDEFINED;
        GEN(e->gadget);
        GEN(word);
        if (v.mem) {
            extern void gadget_vex_st_i386_1(void), gadget_vex_st_i386_2(void), gadget_vex_st_i386_4(void),
                    gadget_vex_st_i386_8(void);
            struct modrm mm = *modrm;
            if ((raw_modrm >> 6) == 1)
                mm.offset = (int32_t) ((int64_t) mm.offset * e->ld);
            gen_addr(state, &mm, seg_tls);
            GEN(e->ld == 8 ? gadget_vex_st_i386_8 : e->ld == 4 ? gadget_vex_st_i386_4 :
                    e->ld == 2 ? gadget_vex_st_i386_2 : gadget_vex_st_i386_1);
            GEN(state->orig_ip);
            GEN(VEX_STAGE_OFF);
        } else {
            gen_i386_gpr_out(state, ((e->flags & EVF_EXTR_SWAP) ? v.reg : v.rm) & 7, 0);
        }
        return true;
    }
    if (e->kind == EVK_CVT2GPR) {
        long word = from != EVF_EVEX ? -1 : gen_evex_cvt2gpr_word(e, &v, 0);
        if (word < 0)
            UNDEFINED;
        if (v.mem) {
            extern void gadget_vex_ld_i386_4(void), gadget_vex_ld_i386_8(void);
            struct modrm mm = *modrm;
            if ((raw_modrm >> 6) == 1)
                mm.offset = (int32_t) ((int64_t) mm.offset * e->ld);
            gen_addr(state, &mm, seg_tls);
            GEN(e->ld == 8 ? gadget_vex_ld_i386_8 : gadget_vex_ld_i386_4);
            GEN(state->orig_ip);
        }
        GEN(e->gadget);
        GEN(word);
        gen_i386_gpr_out(state, v.reg & 7, 0);
        return true;
    }
    if (e->kind == EVK_GATHER || e->kind == EVK_SCATTER) {
        // (decode.h presets index to reg_none: anything else is a SIB's raw index field)
        bool has_sib = v.mem && modrm->index != reg_none;
        long word = from != EVF_EVEX ? -1 : gen_evex_vsib_word(e, &v, has_sib,
                has_sib ? (unsigned) modrm->index & 7 : 0, has_sib ? modrm->shift : 0);
        if (word < 0)
            UNDEFINED;
        struct modrm base = *modrm;
        base.type = modrm_mem;                  // base + disp: the index is the vector register
        if ((raw_modrm >> 6) == 1)
            base.offset = (int32_t) ((int64_t) base.offset * evex_disp_scale(e, &v));
        gen_addr(state, &base, seg_tls);
        extern void gadget_evex_gather_i386(void), gadget_evex_scatter_i386(void);
        GEN(e->kind == EVK_GATHER ? gadget_evex_gather_i386 : gadget_evex_scatter_i386);
        GEN(state->orig_ip);
        GEN(word);
        return true;
    }
    struct evex_plan p;
    evex_plan(&v, &p);
    if (p.ud)
        UNDEFINED;
    if (from == EVF_SSE) {
        p.word |= 1ul << 63;
        if (v.mem && p.align == 0)
            p.align = 16;
    }
    struct modrm m = *modrm;
    if (v.mem && (raw_modrm >> 6) == 1 && from == EVF_EVEX)
        m.offset = (int32_t) ((int64_t) m.offset * evex_disp_scale(e, &v));     // disp8 * N
    bool masked = p.ld_masked;
    if (p.gpr_stage >= 0) {
        extern void gadget_vex_gst_reg_a(void), gadget_vex_gst_reg_c(void), gadget_vex_gst_reg_d(void),
                gadget_vex_gst_reg_b(void), gadget_vex_gst_reg_sp(void), gadget_vex_gst_reg_bp(void),
                gadget_vex_gst_reg_si(void), gadget_vex_gst_reg_di(void);
        static void (*const in[8])(void) = {
            gadget_vex_gst_reg_a, gadget_vex_gst_reg_c, gadget_vex_gst_reg_d, gadget_vex_gst_reg_b,
            gadget_vex_gst_reg_sp, gadget_vex_gst_reg_bp, gadget_vex_gst_reg_si, gadget_vex_gst_reg_di,
        };
        if (v.w)
            UNDEFINED;                          // VPBROADCASTQ from r64: 64-bit mode only
        GEN(in[p.gpr_stage & 7]);
    }
    if (v.mem) {
        extern void gadget_vec_align16(void), gadget_vec_align32(void), gadget_vec_align64(void);
        gen_addr(state, &m, seg_tls);
        if (p.align != 0) {
            GEN(p.align == 64 ? gadget_vec_align64 : p.align == 32 ? gadget_vec_align32 : gadget_vec_align16);
            GEN(state->orig_ip);
        }
        if (p.ld_bytes != 0 || p.bcast != 0) {
            extern void gadget_vex_ld_i386_1(void), gadget_vex_ld_i386_2(void), gadget_vex_ld_i386_4(void),
                    gadget_vex_ld_i386_8(void), gadget_vex_ld_i386_16(void), gadget_vex_ld_i386_32(void),
                    gadget_evex_ld_i386_64(void), gadget_evex_ldb_i386_4(void), gadget_evex_ldb_i386_8(void),
                    gadget_evex_ldm_i386(void), gadget_evex_ldbm_i386_4(void), gadget_evex_ldbm_i386_8(void);
            GEN(p.bcast == 2 ? (masked ? gadget_evex_ldbm_i386_4 : gadget_evex_ldb_i386_4) :
                    p.bcast == 3 ? (masked ? gadget_evex_ldbm_i386_8 : gadget_evex_ldb_i386_8) :
                    masked ? gadget_evex_ldm_i386 : p.ld_bytes == 64 ? gadget_evex_ld_i386_64 :
                    p.ld_bytes == 32 ? gadget_vex_ld_i386_32 : p.ld_bytes == 16 ? gadget_vex_ld_i386_16 :
                    p.ld_bytes == 8 ? gadget_vex_ld_i386_8 : p.ld_bytes == 4 ? gadget_vex_ld_i386_4 :
                    p.ld_bytes == 2 ? gadget_vex_ld_i386_2 : gadget_vex_ld_i386_1);
            GEN(state->orig_ip);
            if (masked)
                GEN(p.ld_word);
        }
    }
    GEN(e->gadget);
    GEN(p.word);
    if (p.st_bytes != 0) {
        extern void gadget_evex_st_i386_16(void), gadget_evex_st_i386_32(void), gadget_evex_st_i386_64(void),
                gadget_evex_stm_i386(void), gadget_vex_st_i386_2(void), gadget_vex_st_i386_4(void),
                gadget_vex_st_i386_8(void);
        bool small = !p.st_masked && p.st_bytes < 16;
        gen_addr(state, &m, seg_tls);
        GEN(p.st_masked ? gadget_evex_stm_i386 : p.st_bytes == 64 ? gadget_evex_st_i386_64 :
                p.st_bytes == 32 ? gadget_evex_st_i386_32 : p.st_bytes == 16 ? gadget_evex_st_i386_16 :
                p.st_bytes == 8 ? gadget_vex_st_i386_8 : p.st_bytes == 4 ? gadget_vex_st_i386_4 :
                gadget_vex_st_i386_2);
        GEN(state->orig_ip);
        if (p.st_masked)
            GEN(p.word);
        if (small)
            GEN(VEX_STAGE_OFF);
    }
    return true;
#else
    (void) modrm; (void) seg_tls; (void) p0; (void) p1; (void) p2; (void) op; (void) raw_modrm; (void) imm8;
    (void) from;
    UNDEFINED;
#endif
}
static inline bool gen_evex32(struct gen_state *state, struct tlb *tlb, struct modrm *modrm, bool seg_tls,
        byte_t p0, byte_t p1, byte_t p2, byte_t op, byte_t raw_modrm, uint8_t imm8) {
#if defined(__aarch64__)
    return gen_evex32_at(state, tlb, modrm, seg_tls, p0, p1, p2, op, raw_modrm, imm8, EVF_EVEX);
#else
    return gen_evex32_at(state, tlb, modrm, seg_tls, p0, p1, p2, op, raw_modrm, imm8, 0);
#endif
}
// The SSE forms of GFNI, AES and PCLMULQDQ (decode.h; vex_via_evex has which):
// the EVEX table's ops at VL 128, s1 the destination (gen_evex32_at, EVF_SSE).
static inline bool gen_sse_via_evex32(struct gen_state *state, struct tlb *tlb, struct modrm *modrm, bool seg_tls,
        unsigned map, byte_t op, uint8_t imm8) {
#if defined(__aarch64__)
    byte_t p0, p1, p2;
    vex_to_evex(false, false, false, map, map == 3, sse_via_evex_unary(map, op) ? 0 : modrm->opcode & 7, false, 1,
            &p0, &p1, &p2);
    return gen_evex32_at(state, tlb, modrm, seg_tls, p0, p1, p2, op, 0, imm8, EVF_SSE);
#else
    (void) tlb; (void) modrm; (void) seg_tls; (void) map; (void) op; (void) imm8;
    UNDEFINED;
#endif
}

#if defined(__aarch64__)
// The i386 guest's vector ops as the amd64 engine's gadgets (math.S), which
// work on cpu->xmm[] and cpu->mm[] by register number -- the same arrays,
// i386 using xmm0-7 -- and are checked against hardware: a register source
// runs the register form; a memory source is staged first (misc.S
// vec_ldtmp*, into xmm15 or a parked MMX register) and then runs it too.
// Keyed by the emu/vec.c helper decode.h names, so decode.h is unchanged.
// kind IVK_SD: two operands, rm the source and reg the destination, the
// gadget's word src | dst << 4 | imm << 8 (the imm8 an op may have);
// IVK_IMM: a shift by imm8, the register in the r/m field, dst | imm << 8.
// src, dst: each an XMM, MMX or general register (VK_*) -- a general
// register as amd64_regs[0], which an i386 task does not use, copied in and
// out by misc.S's vec_gpr_in_*/vec_gpr_out_*. mem_bits: the memory operand.
enum { IVK_SD, IVK_IMM };
enum { VK_X, VK_M, VK_G };
struct i386_vec_gadget {
    void (*helper)();
    void (*gadget)(void);
    unsigned char kind, mem_bits, src, dst;
};
// helper (decode.h's name), the amd64 gadget (family_name), MMX too
#define I386_VI_BOTH(X) \
    X(add_b, vi_paddb) X(add_w, vi_paddw) X(add_d, vi_paddd) X(add_q, vi_paddq) \
    X(sub_b, vi_psubb) X(sub_w, vi_psubw) X(sub_d, vi_psubd) X(sub_q, vi_psubq) \
    X(addss_b, vi_paddsb) X(addss_w, vi_paddsw) X(addus_b, vi_paddusb) X(addus_w, vi_paddusw) \
    X(subss_b, vi_psubsb) X(subss_w, vi_psubsw) X(subus_b, vi_psubusb) X(subus_w, vi_psubusw) \
    X(compare_eqb, vi_pcmpeqb) X(compare_eqw, vi_pcmpeqw) X(compare_eqd, vi_pcmpeqd) \
    X(compares_gtb, vi_pcmpgtb) X(compares_gtw, vi_pcmpgtw) X(compares_gtd, vi_pcmpgtd) \
    X(andn, vi_pandn) X(min_ub, vi_pminub) X(max_ub, vi_pmaxub) X(mins_w, vi_pminsw) X(maxs_w, vi_pmaxsw) \
    X(avg_b, vi_pavgb) X(avg_w, vi_pavgw) X(mull, vi_pmullw) X(mulu, vi_pmulhw) X(muluu, vi_pmulhuw) \
    X(mulu_dq, vi_pmuludq) X(madd_d, vi_pmaddwd) X(sumabs_w, vi_psadbw) \
    X(unpackl_bw, vi_punpcklbw) X(unpackl_w, vi_punpcklwd) X(unpackl_dq, vi_punpckldq) \
    X(unpackh_bw, vi_punpckhbw) X(unpackh_w, vi_punpckhwd) X(unpackh_d, vi_punpckhdq) \
    X(packss_w, vi_packsswb) X(packsu_w, vi_packuswb) X(packss_d, vi_packssdw) \
    X(shiftr_w, vsh_psrlw) X(shiftr_d, vsh_psrld) X(shiftr_q, vsh_psrlq) \
    X(shiftrs_w, vsh_psraw) X(shiftrs_d, vsh_psrad) \
    X(shiftl_w, vsh_psllw) X(shiftl_d, vsh_pslld) X(shiftl_q, vsh_psllq)
// XMM only (66, 66 0F 38, the packed-single/double logic and unpacks)
#define I386_VI_XMM(X) \
    X(and_dq, vi_pand) X(or_dq, vi_por) X(xor_dq, vi_pxor) \
    X(unpackl_qdq, vi_punpcklqdq) X(unpackh_dq, vi_punpckhqdq) \
    X(unpackl_ps, vi_punpckldq) X(unpackh_ps, vi_punpckhdq) X(unpackl_pd, vi_punpcklqdq) \
    X(unpackh_pd, vi_punpckhqdq) \
    X(pshufb, vi_pshufb) X(phaddw, vi_phaddw) X(phaddd, vi_phaddd) X(phaddsw, vi_phaddsw) \
    X(phsubw, vi_phsubw) X(phsubd, vi_phsubd) X(phsubsw, vi_phsubsw) X(pmaddubsw, vi_pmaddubsw) \
    X(pmulhrsw, vi_pmulhrsw) X(psignb, vi_psignb) X(psignw, vi_psignw) X(psignd, vi_psignd) \
    X(pabsb, vi_pabsb) X(pabsw, vi_pabsw) X(pabsd, vi_pabsd) X(pmuldq, vi_pmuldq) \
    X(pcmpeqq, vi_pcmpeqq) X(pcmpgtq, vi_pcmpgtq) X(packusdw, vi_packusdw) \
    X(pminsb, vi_pminsb) X(pminsd, vi_pminsd) X(pminuw, vi_pminuw) X(pminud, vi_pminud) \
    X(pmaxsb, vi_pmaxsb) X(pmaxsd, vi_pmaxsd) X(pmaxuw, vi_pmaxuw) X(pmaxud, vi_pmaxud) \
    X(pmulld, vi_pmulld) X(phminposuw, vi_phminposuw) \
    X(pblendvb, vi_pblendvb) X(blendvps, vi_blendvps) X(blendvpd, vi_blendvpd)
// MMX only (pand/por/pxor are the _q helpers there)
#define I386_VI_MMX(X) X(and_q, vi_pand) X(or_q, vi_por) X(xor_q, vi_pxor)
// shifts by imm8 (xi/mi)
#define I386_VSH_IMM_BOTH(X) \
    X(imm_shiftr_w, vsh_psrlw) X(imm_shiftr_d, vsh_psrld) X(imm_shiftr_q, vsh_psrlq) \
    X(imm_shiftrs_w, vsh_psraw) X(imm_shiftrs_d, vsh_psrad) \
    X(imm_shiftl_w, vsh_psllw) X(imm_shiftl_d, vsh_pslld) X(imm_shiftl_q, vsh_psllq)
#define I386_VSH_IMM_XMM(X) X(imm_shiftr_dq, vsh_psrldq) X(imm_shiftl_dq, vsh_pslldq)
#define I386_VI_DECL_BOTH(h, g) extern void gadget_amd64_##g##_xr(void), gadget_amd64_##g##_mr(void);
#define I386_VI_DECL_XMM(h, g) extern void gadget_amd64_##g##_xr(void);
#define I386_VI_DECL_MMX(h, g) extern void gadget_amd64_##g##_mr(void);
#define I386_VI_DECL_IBOTH(h, g) extern void gadget_amd64_##g##_xi(void), gadget_amd64_##g##_mi(void);
#define I386_VI_DECL_IXMM(h, g) extern void gadget_amd64_##g##_xi(void);
I386_VI_BOTH(I386_VI_DECL_BOTH) I386_VI_XMM(I386_VI_DECL_XMM) I386_VI_MMX(I386_VI_DECL_MMX)
I386_VSH_IMM_BOTH(I386_VI_DECL_IBOTH) I386_VSH_IMM_XMM(I386_VI_DECL_IXMM)
// The SSE floating point (math.S amd64_xf_*, exact to x86): the helper with
// its width suffix, the gadget, the memory operand's bits.
#define I386_XF(X) \
    X(add_p32, addps, 128) X(sub_p32, subps, 128) X(mul_p32, mulps, 128) X(div_p32, divps, 128) \
    X(min_p32, minps, 128) X(max_p32, maxps, 128) X(sqrt_p32, sqrtps, 128) X(fcmp_p32, cmpps, 128) \
    X(add_p64, addpd, 128) X(sub_p64, subpd, 128) X(mul_p64, mulpd, 128) X(div_p64, divpd, 128) \
    X(min_p64, minpd, 128) X(max_p64, maxpd, 128) X(sqrt_p64, sqrtpd, 128) X(fcmp_p64, cmppd, 128) \
    X(single_fadd32, addss, 32) X(single_fsub32, subss, 32) X(single_fmul32, mulss, 32) \
    X(single_fdiv32, divss, 32) X(single_fmin32, minss, 32) X(single_fmax32, maxss, 32) \
    X(single_fsqrt32, sqrtss, 32) X(single_fcmp32, cmpss, 32) \
    X(single_fadd64, addsd, 64) X(single_fsub64, subsd, 64) X(single_fmul64, mulsd, 64) \
    X(single_fdiv64, divsd, 64) X(single_fmin64, minsd, 64) X(single_fmax64, maxsd, 64) \
    X(single_fsqrt64, sqrtsd, 64) X(single_fcmp64, cmpsd, 64) \
    X(addsubps128, addsubps, 128) X(addsubpd128, addsubpd, 128) X(haddps128, haddps, 128) \
    X(haddpd128, haddpd, 128) X(hsubps128, hsubps, 128) X(hsubpd128, hsubpd, 128) \
    X(single_comi32, comiss, 32) X(single_ucomi32, ucomiss, 32) \
    X(single_comi64, comisd, 64) X(single_ucomi64, ucomisd, 64) \
    X(cvtps2pd64, cvtps2pd, 64) X(cvtpd2ps128, cvtpd2ps, 128) X(cvtss2sd32, cvtss2sd, 32) \
    X(cvtsd2ss64, cvtsd2ss, 64) X(cvtdq2ps128, cvtdq2ps, 128) X(cvtdq2pd64, cvtdq2pd, 64) \
    X(cvttps2dq32, cvttps2dq, 128) X(cvttpd2dq64, cvttpd2dq, 128) \
    X(cvtps2dq128, cvtps2dq, 128) X(cvtpd2dq128, cvtpd2dq, 128) \
    X(rcpps128, rcpps, 128) X(rsqrtps128, rsqrtps, 128) X(rcpss32, rcpss, 32) X(rsqrtss32, rsqrtss, 32) \
    X(movsldup128, movsldup, 128) X(movshdup128, movshdup, 128) X(movddup64, movddup, 64) \
    X(round_ps128, roundps, 128) X(round_pd128, roundpd, 128) X(round_ss32, roundss, 32) \
    X(round_sd64, roundsd, 64) X(dpps128, dpps, 128) X(dppd128, dppd, 128)
#define I386_XF_DECL(h, g, b) extern void gadget_amd64_xf_##g##_r(void);
I386_XF(I386_XF_DECL)
#define I386_VI_ROW_BOTH(h, g) {(void (*)()) vec_##h##128, gadget_amd64_##g##_xr, IVK_SD, 128, VK_X, VK_X}, \
    {(void (*)()) vec_##h##64, gadget_amd64_##g##_mr, IVK_SD, 64, VK_M, VK_M},
#define I386_VI_ROW_XMM(h, g) {(void (*)()) vec_##h##128, gadget_amd64_##g##_xr, IVK_SD, 128, VK_X, VK_X},
#define I386_VI_ROW_MMX(h, g) {(void (*)()) vec_##h##64, gadget_amd64_##g##_mr, IVK_SD, 64, VK_M, VK_M},
#define I386_VI_ROW_IBOTH(h, g) {(void (*)()) vec_##h##128, gadget_amd64_##g##_xi, IVK_IMM, 128, VK_X, VK_X}, \
    {(void (*)()) vec_##h##64, gadget_amd64_##g##_mi, IVK_IMM, 64, VK_M, VK_M},
#define I386_VI_ROW_IXMM(h, g) {(void (*)()) vec_##h##128, gadget_amd64_##g##_xi, IVK_IMM, 128, VK_X, VK_X},
#define I386_XF_ROW(h, g, b) {(void (*)()) vec_##h, gadget_amd64_xf_##g##_r, IVK_SD, b, VK_X, VK_X},
// with a general register: helper, gadget (whole name), memory bits, src, dst
#define I386_VG(X) \
    X(cvttss2si32, amd64_xf_cvttss2si32_r, 32, VK_X, VK_G) X(cvtss2si32, amd64_xf_cvtss2si32_r, 32, VK_X, VK_G) \
    X(cvttsd2si64, amd64_xf_cvttsd2si32_r, 64, VK_X, VK_G) X(cvtsd2si64, amd64_xf_cvtsd2si32_r, 64, VK_X, VK_G) \
    X(cvtsi2ss32, amd64_xf_cvtsi2ss_r, 32, VK_G, VK_X) X(cvtsi2sd32, amd64_xf_cvtsi2sd_r, 32, VK_G, VK_X) \
    X(movmask_b128, amd64_v_pmovmskb_reg, 0, VK_X, VK_G) X(movmask_b64, amd64_mmx_pmovmskb, 0, VK_M, VK_G) \
    X(fmovmask_s128, amd64_xf_movmskps, 0, VK_X, VK_G) X(fmovmask_d128, amd64_xf_movmskpd, 0, VK_X, VK_G) \
    X(extract_w128, amd64_v_pextrw, 0, VK_X, VK_G) X(extract_w64, amd64_mmx_pextrw, 0, VK_M, VK_G) \
    X(insert_w128, amd64_v_pinsrw_reg, 16, VK_G, VK_X) X(insert_w64, amd64_mmx_pinsrw_reg, 16, VK_G, VK_M) \
    X(shuffle_w64, amd64_mmx_pshufw_reg, 64, VK_M, VK_M) \
    X(movhl128, amd64_v_movhlps_reg, 0, VK_X, VK_X) X(movlh128, amd64_v_movlhps_reg, 0, VK_X, VK_X) \
    X(ptest128, amd64_s4_ptest_r, 128, VK_X, VK_X) \
    X(pmovsxbw64, amd64_vi_pmovsxbw_xr, 64, VK_X, VK_X) X(pmovsxbd32, amd64_vi_pmovsxbd_xr, 32, VK_X, VK_X) \
    X(pmovsxbq16, amd64_vi_pmovsxbq_xr, 16, VK_X, VK_X) X(pmovsxwd64, amd64_vi_pmovsxwd_xr, 64, VK_X, VK_X) \
    X(pmovsxwq32, amd64_vi_pmovsxwq_xr, 32, VK_X, VK_X) X(pmovsxdq64, amd64_vi_pmovsxdq_xr, 64, VK_X, VK_X) \
    X(pmovzxbw64, amd64_vi_pmovzxbw_xr, 64, VK_X, VK_X) X(pmovzxbd32, amd64_vi_pmovzxbd_xr, 32, VK_X, VK_X) \
    X(pmovzxbq16, amd64_vi_pmovzxbq_xr, 16, VK_X, VK_X) X(pmovzxwd64, amd64_vi_pmovzxwd_xr, 64, VK_X, VK_X) \
    X(pmovzxwq32, amd64_vi_pmovzxwq_xr, 32, VK_X, VK_X) X(pmovzxdq64, amd64_vi_pmovzxdq_xr, 64, VK_X, VK_X) \
    X(palignr128, amd64_v3a_palignr_xr, 128, VK_X, VK_X) X(blend_w128, amd64_v3a_pblendw_xr, 128, VK_X, VK_X) \
    X(blend_ps128, amd64_v3a_blendps_xr, 128, VK_X, VK_X) X(blend_pd128, amd64_v3a_blendpd_xr, 128, VK_X, VK_X) \
    X(mpsadbw128, amd64_v3a_mpsadbw_xr, 128, VK_X, VK_X)
#define I386_VG_DECL(h, g, b, sk, dk) extern void gadget_##g(void);
I386_VG(I386_VG_DECL)
#define I386_VG_ROW(h, g, b, sk, dk) {(void (*)()) vec_##h, gadget_##g, IVK_SD, b, sk, dk},
static const struct i386_vec_gadget i386_vec_map[] = {
    I386_VI_BOTH(I386_VI_ROW_BOTH) I386_VI_XMM(I386_VI_ROW_XMM) I386_VI_MMX(I386_VI_ROW_MMX)
    I386_VSH_IMM_BOTH(I386_VI_ROW_IBOTH) I386_VSH_IMM_XMM(I386_VI_ROW_IXMM)
    I386_XF(I386_XF_ROW)
    I386_VG(I386_VG_ROW)
};

static const struct i386_vec_gadget *i386_vec_lookup(void (*helper)()) {
    for (size_t i = 0; i < sizeof(i386_vec_map) / sizeof(i386_vec_map[0]); i++)
        if (i386_vec_map[i].helper == helper)
            return &i386_vec_map[i];
    return NULL;
}

// A general register into amd64_regs[slot] (zero-extended) or out of it
// (misc.S vec_gpr_in_* / vec_gpr_out_*), x86 register order.
extern void gadget_vec_gpr_in_reg_a(void), gadget_vec_gpr_in_reg_c(void), gadget_vec_gpr_in_reg_d(void),
       gadget_vec_gpr_in_reg_b(void), gadget_vec_gpr_in_reg_sp(void), gadget_vec_gpr_in_reg_bp(void),
       gadget_vec_gpr_in_reg_si(void), gadget_vec_gpr_in_reg_di(void);
extern void gadget_vec_gpr_out_reg_a(void), gadget_vec_gpr_out_reg_c(void), gadget_vec_gpr_out_reg_d(void),
       gadget_vec_gpr_out_reg_b(void), gadget_vec_gpr_out_reg_sp(void), gadget_vec_gpr_out_reg_bp(void),
       gadget_vec_gpr_out_reg_si(void), gadget_vec_gpr_out_reg_di(void);
static void gen_i386_gpr_in(struct gen_state *state, unsigned r, unsigned slot) {
    static void (*const in[8])(void) = {
        gadget_vec_gpr_in_reg_a, gadget_vec_gpr_in_reg_c, gadget_vec_gpr_in_reg_d, gadget_vec_gpr_in_reg_b,
        gadget_vec_gpr_in_reg_sp, gadget_vec_gpr_in_reg_bp, gadget_vec_gpr_in_reg_si, gadget_vec_gpr_in_reg_di,
    };
    GEN(in[r & 7]);
    GEN(slot);
}
static void gen_i386_gpr_out(struct gen_state *state, unsigned r, unsigned slot) {
    static void (*const out[8])(void) = {
        gadget_vec_gpr_out_reg_a, gadget_vec_gpr_out_reg_c, gadget_vec_gpr_out_reg_d, gadget_vec_gpr_out_reg_b,
        gadget_vec_gpr_out_reg_sp, gadget_vec_gpr_out_reg_bp, gadget_vec_gpr_out_reg_si, gadget_vec_gpr_out_reg_di,
    };
    GEN(out[r & 7]);
    GEN(slot);
}

// Emits m for the instruction; false if this shape is not one it handles.
static bool gen_i386_vec_mapped(struct gen_state *state, const struct i386_vec_gadget *m,
        enum arg src, enum arg dst, struct modrm *modrm, uint8_t imm, bool seg_tls, bool has_imm, int size) {
    static const enum arg val[] = {[VK_X] = arg_xmm_modrm_val, [VK_M] = arg_mm_modrm_val, [VK_G] = arg_modrm_val};
    static const enum arg reg[] = {[VK_X] = arg_xmm_modrm_reg, [VK_M] = arg_mm_modrm_reg, [VK_G] = arg_modrm_reg};
    extern void gadget_vec_ldtmp16(void), gadget_vec_ldtmp32(void), gadget_vec_ldtmp64(void),
           gadget_vec_ldtmp128(void), gadget_vec_mm_stash(void), gadget_vec_mm_unstash(void),
           gadget_vec_align16(void);
    unsigned r = modrm->rm_opcode & 7, d = modrm->opcode & 7;
    if (m->kind == IVK_IMM) {
        if (src != arg_imm || dst != reg[m->dst] || modrm->type != modrm_reg)
            return false;
        GEN(m->gadget);
        GEN(r | ((unsigned long) imm << 8));
        return true;
    }
    if (src != val[m->src] || dst != reg[m->dst])
        return false;
    bool mem = modrm->type != modrm_reg;
    if (mem && m->mem_bits == 0)
        return false;                  // a register-only form
    unsigned long word_imm = has_imm ? (unsigned long) imm << 8 : 0;
    unsigned s_idx = r, t = 8;
    if (mem) {
        void (*ld)(void) = m->mem_bits == 16 ? gadget_vec_ldtmp16 : m->mem_bits == 32 ? gadget_vec_ldtmp32
                : m->mem_bits == 64 ? gadget_vec_ldtmp64 : gadget_vec_ldtmp128;
        uint16_t slot;
        bool align = false;
        if (m->src == VK_X) {
            align = m->mem_bits == 128 && (size == 128 || state->vec_align128) && !state->vec_noalign;
            s_idx = 15;
            slot = CPU_OFFSET(xmm[15]);
        } else if (m->src == VK_M) {
            t = m->dst == VK_M && d == 0 ? 1 : 0;   // a register to park the operand in
            GEN(gadget_vec_mm_stash);
            GEN(t);
            s_idx = t;
            slot = CPU_OFFSET(fp[t]);
        } else {
            s_idx = 0;
            slot = CPU_OFFSET(amd64_regs[0]);
        }
        // the address straight before the load, folded into it when it can
        // be (gen_i386_vec_access); the MMX stash above never touches it
        if (align) {
            gen_addr(state, modrm, seg_tls);
            GEN(gadget_vec_align16);
            GEN(state->orig_ip);
            GEN(ld);
        } else {
            gen_i386_vec_access(state, modrm, seg_tls, ld);
        }
        GEN(state->orig_ip);
        GEN(slot);
    } else if (m->src == VK_G) {
        gen_i386_gpr_in(state, r, 0);
        s_idx = 0;
    }
    if (m->src == VK_X && m->dst == VK_X && !has_imm &&
            gen_xf_pair(state, m->gadget, s_idx | (d << 4), i386_jit_fuse_mask() & JIT_FUSE_SSEPAIR))
        return true;
    GEN(m->gadget);
    GEN(s_idx | ((m->dst == VK_G ? 0 : d) << 4) | word_imm);
    if (xf_comis_kind(m->gadget, false) >= 0) {
        state->x86_fuse_op = 9;         // (u)comis + jcc (gen_try_fuse_jcc)
        state->x86_fuse_end = state->size;
    }
    if (m->dst == VK_G)
        gen_i386_gpr_out(state, d, 0);
    if (t != 8) {
        GEN(gadget_vec_mm_unstash);
        GEN(t);
    }
    return true;
}
#endif

#if defined(__aarch64__)
// The shapes the map's two-operand word cannot say, as the amd64 engine's
// gadgets too: the shuffles (math.S amd64_v_tbl1/tbl2, the imm8 turned into a
// tbl index here), PEXTRB/W/D and EXTRACTPS to a register or memory, PINSRB/D,
// INSERTPS, CRC32, PCMPESTRx/PCMPISTRx. A general register goes through
// amd64_regs[] as in gen_i386_vec_mapped, a memory source through xmm15 or
// amd64_regs[0], a memory destination from amd64_regs[0] (misc.S vec_st*).
// False for a helper that is not one of them.
static bool gen_i386_vec_special(struct gen_state *state, void (*helper)(), enum arg src, enum arg dst,
        struct modrm *modrm, uint8_t imm, bool seg_tls, int size) {
    extern void gadget_amd64_v_tbl1_reg(void), gadget_amd64_v_tbl2_reg(void),
           gadget_amd64_s4_pextrb_r(void), gadget_amd64_s4_pextrw_r(void), gadget_amd64_s4_pextrd_r(void),
           gadget_amd64_s4_pinsrb_r(void), gadget_amd64_s4_pinsrd_r(void), gadget_amd64_s4_insertps_r(void),
           gadget_amd64_s4_crc32_r(void), gadget_amd64_s4_crc32_soft_r(void),
           gadget_amd64_pcmpestrm_r(void), gadget_amd64_pcmpestri_r(void),
           gadget_amd64_pcmpistrm_r(void), gadget_amd64_pcmpistri_r(void);
    extern void gadget_vec_ldtmp8(void), gadget_vec_ldtmp16(void), gadget_vec_ldtmp32(void),
           gadget_vec_ldtmp128(void), gadget_vec_align16(void),
           gadget_vec_st8(void), gadget_vec_st16(void), gadget_vec_st32(void),
           gadget_vec_pcmpstr_enter(void), gadget_vec_pcmpstr_leave(void), gadget_vec_pcmpstr_leave_ecx(void);
#define IS(h) (helper == (void (*)()) vec_##h)
    unsigned r = modrm->rm_opcode & 7, d = modrm->opcode & 7;
    bool mem = modrm->type != modrm_reg;
    uint16_t slot0 = CPU_OFFSET(amd64_regs[0]);
    // an xmm source: the register, or the m128 staged in xmm15
#define XMM_SRC(s) do { \
        if (mem) { \
            gen_addr(state, modrm, seg_tls); \
            if ((size == 128 || state->vec_align128) && !state->vec_noalign) { \
                GEN(gadget_vec_align16); \
                GEN(state->orig_ip); \
            } \
            GEN(gadget_vec_ldtmp128); \
            GEN(state->orig_ip); \
            GEN(CPU_OFFSET(xmm[15])); \
            s = 15; \
        } else { \
            s = r; \
        } \
    } while (0)
    bool xx = src == arg_xmm_modrm_val && dst == arg_xmm_modrm_reg;

    int kind = IS(shuffle_ps128) ? 0 : IS(shuffle_pd128) ? 1 : IS(shuffle_d128) ? 2
            : IS(shuffle_lw128) ? 3 : IS(shuffle_hw128) ? 4 : -1;
    if (kind >= 0) {
        if (!xx)
            return false;
        unsigned s;
        XMM_SRC(s);
        unsigned long lo, hi;
        x86_shuffle_index(kind, imm, &lo, &hi);
        GEN(kind < 2 ? gadget_amd64_v_tbl2_reg : gadget_amd64_v_tbl1_reg);
        GEN(s | (d << 4));
        GEN(lo);
        GEN(hi);
        return true;
    }

    // PEXTRB/W/D, EXTRACTPS: lane imm of xmm[reg] to r/m
    if (IS(extract_b_reg128) || IS(extract_b8) || IS(extract_w128) || IS(extract_w_mem16) || IS(extract_d32)) {
        if (src != arg_xmm_modrm_reg || dst != arg_modrm_val)
            return false;
        bool b = IS(extract_b_reg128) || IS(extract_b8), w = IS(extract_w128) || IS(extract_w_mem16);
        GEN(b ? gadget_amd64_s4_pextrb_r : w ? gadget_amd64_s4_pextrw_r : gadget_amd64_s4_pextrd_r);
        GEN(d | ((unsigned long) (imm & (b ? 15 : w ? 7 : 3)) << 8));
        if (mem) {
            gen_addr(state, modrm, seg_tls);
            GEN(b ? gadget_vec_st8 : w ? gadget_vec_st16 : gadget_vec_st32);
            GEN(state->orig_ip);
            GEN(slot0);
        } else {
            gen_i386_gpr_out(state, r, 0);
        }
        return true;
    }

    // PINSRB/D: r/m (its low byte or dword) to lane imm of xmm[reg]
    if (IS(insert_b8) || IS(insert_d32)) {
        if (src != arg_modrm_val || dst != arg_xmm_modrm_reg)
            return false;
        bool b = IS(insert_b8);
        if (mem) {
            gen_addr(state, modrm, seg_tls);
            GEN(b ? gadget_vec_ldtmp8 : gadget_vec_ldtmp32);
            GEN(state->orig_ip);
            GEN(slot0);
        } else {
            gen_i386_gpr_in(state, r, 0);
        }
        GEN(b ? gadget_amd64_s4_pinsrb_r : gadget_amd64_s4_pinsrd_r);
        GEN((d << 4) | ((unsigned long) (imm & (b ? 15 : 3)) << 8));
        return true;
    }

    // INSERTPS: from an xmm lane imm[7:6], or an m32 (staged as xmm15's lane 0)
    if (IS(insertps128) || IS(insertps32)) {
        unsigned s;
        uint8_t i = imm;
        if (IS(insertps128) && xx && !mem) {
            s = r;
        } else if (IS(insertps32) && src == arg_modrm_val && dst == arg_xmm_modrm_reg && mem) {
            gen_addr(state, modrm, seg_tls);
            GEN(gadget_vec_ldtmp32);
            GEN(state->orig_ip);
            GEN(CPU_OFFSET(xmm[15]));
            s = 15;
            i &= 0x3f;
        } else {
            return false;
        }
        GEN(gadget_amd64_s4_insertps_r);
        GEN(s | (d << 4) | ((unsigned long) i << 8));
        return true;
    }

    // CRC32 r32, r/m8/16/32: the source in amd64_regs[0], the crc in [1]
    if (IS(crc32_8) || IS(crc32_16) || IS(crc32_32)) {
        if (src != arg_modrm_val || dst != arg_modrm_reg)
            return false;
        unsigned lg = IS(crc32_8) ? 0 : IS(crc32_16) ? 1 : 2;
        unsigned long high = 0;
        if (mem) {
            gen_addr(state, modrm, seg_tls);
            GEN(lg == 0 ? gadget_vec_ldtmp8 : lg == 1 ? gadget_vec_ldtmp16 : gadget_vec_ldtmp32);
            GEN(state->orig_ip);
            GEN(slot0);
        } else if (lg == 0 && r >= 4) {
            gen_i386_gpr_in(state, r - 4, 0);          // AH..BH
            high = 1ul << 10;
        } else {
            gen_i386_gpr_in(state, r, 0);
        }
        gen_i386_gpr_in(state, d, 1);
        GEN(arm64_host_has_crc32 ? gadget_amd64_s4_crc32_r : gadget_amd64_s4_crc32_soft_r);
        GEN((1 << 4) | (lg << 8) | high);
        gen_i386_gpr_out(state, d, 1);
        return true;
    }

    // PCMPESTRx/PCMPISTRx: EAX and EDX the lengths, ECX or xmm0 the result
    if (IS(pcmpestrm128) || IS(pcmpestri128) || IS(pcmpistrm128) || IS(pcmpistri128)) {
        if (!xx)
            return false;
        unsigned s;
        XMM_SRC(s);
        bool index = IS(pcmpestri128) || IS(pcmpistri128);
        GEN(gadget_vec_pcmpstr_enter);
        GEN(IS(pcmpestrm128) ? gadget_amd64_pcmpestrm_r : IS(pcmpestri128) ? gadget_amd64_pcmpestri_r
                : IS(pcmpistrm128) ? gadget_amd64_pcmpistrm_r : gadget_amd64_pcmpistri_r);
        GEN(s | (d << 4) | ((unsigned long) imm << 16));
        GEN(index ? gadget_vec_pcmpstr_leave_ecx : gadget_vec_pcmpstr_leave);
        return true;
    }
#undef XMM_SRC
#undef IS
    return false;
}
#endif

#if defined(__aarch64__)
// The moves decode.h's VMOV and VMOV_MERGE_REG name (emu/vec.c's zeroN_copyM
// and mergeN), every shape, as misc.S gadgets: false for a helper that is
// not one of them.
static bool gen_i386_vec_move(struct gen_state *state, void (*helper)(), enum arg src, enum arg dst,
        bool rm_is_src, struct modrm *modrm, bool seg_tls, int size) {
    extern void gadget_vec_movd_to_reg_a(void), gadget_vec_movd_to_reg_c(void),
            gadget_vec_movd_to_reg_d(void), gadget_vec_movd_to_reg_b(void),
            gadget_vec_movd_to_reg_sp(void), gadget_vec_movd_to_reg_bp(void),
            gadget_vec_movd_to_reg_si(void), gadget_vec_movd_to_reg_di(void);
    extern void gadget_vec_movd_mm_to_reg_a(void), gadget_vec_movd_mm_to_reg_c(void),
            gadget_vec_movd_mm_to_reg_d(void), gadget_vec_movd_mm_to_reg_b(void),
            gadget_vec_movd_mm_to_reg_sp(void), gadget_vec_movd_mm_to_reg_bp(void),
            gadget_vec_movd_mm_to_reg_si(void), gadget_vec_movd_mm_to_reg_di(void);
    extern void gadget_vec_movd_from_reg_a(void), gadget_vec_movd_from_reg_c(void),
            gadget_vec_movd_from_reg_d(void), gadget_vec_movd_from_reg_b(void),
            gadget_vec_movd_from_reg_sp(void), gadget_vec_movd_from_reg_bp(void),
            gadget_vec_movd_from_reg_si(void), gadget_vec_movd_from_reg_di(void);
    extern void gadget_vec_ld32z(void), gadget_vec_ld64z(void), gadget_vec_ld32z8(void),
            gadget_vec_ldtmp64(void), gadget_vec_ldtmp128(void),
            gadget_vec_st32(void), gadget_vec_st64(void), gadget_vec_st128(void),
            gadget_vec_copy32(void), gadget_vec_copy64(void), gadget_vec_copy128(void),
            gadget_vec_copy64z(void), gadget_vec_align16(void);
    static void (*const movd_to[8])(void) = { // x86 register order
        gadget_vec_movd_to_reg_a, gadget_vec_movd_to_reg_c, gadget_vec_movd_to_reg_d,
        gadget_vec_movd_to_reg_b, gadget_vec_movd_to_reg_sp, gadget_vec_movd_to_reg_bp,
        gadget_vec_movd_to_reg_si, gadget_vec_movd_to_reg_di,
    };
    static void (*const movd_mm_to[8])(void) = {
        gadget_vec_movd_mm_to_reg_a, gadget_vec_movd_mm_to_reg_c, gadget_vec_movd_mm_to_reg_d,
        gadget_vec_movd_mm_to_reg_b, gadget_vec_movd_mm_to_reg_sp, gadget_vec_movd_mm_to_reg_bp,
        gadget_vec_movd_mm_to_reg_si, gadget_vec_movd_mm_to_reg_di,
    };
    static void (*const movd_from[8])(void) = {
        gadget_vec_movd_from_reg_a, gadget_vec_movd_from_reg_c, gadget_vec_movd_from_reg_d,
        gadget_vec_movd_from_reg_b, gadget_vec_movd_from_reg_sp, gadget_vec_movd_from_reg_bp,
        gadget_vec_movd_from_reg_si, gadget_vec_movd_from_reg_di,
    };
#define IS(h) (helper == (void (*)()) vec_##h)
    // MOVLPS/MOVHPS/MOVLPD/MOVHPD with memory: a quadword into or out of one
    // half of the register
    if ((IS(movl_p64) || IS(movh_p64) || IS(movl_pm64) || IS(movh_pm64)) && modrm->type != modrm_reg) {
        bool load = IS(movl_p64) || IS(movh_p64);
        uint16_t off = CPU_OFFSET(xmm[modrm->opcode & 7]) + (IS(movh_p64) || IS(movh_pm64) ? 8 : 0);
        gen_i386_vec_access(state, modrm, seg_tls, load ? gadget_vec_ldtmp64 : gadget_vec_st64);
        GEN(state->orig_ip);
        GEN(off);
        return true;
    }
    if (!(IS(zero128_copy128) || IS(zero128_copy64) || IS(zero128_copy32) || IS(zero64_copy64) ||
            IS(zero64_copy32) || IS(zero32_copy32) || IS(merge128) || IS(merge64) || IS(merge32)))
        return false;
    enum arg rm = rm_is_src ? src : dst;
    bool rm_reg = modrm->type == modrm_reg;
    bool gpr = rm == arg_modrm_val;          // the r/m operand a general register (or memory)
    unsigned r = modrm->rm_opcode & 7;
    // the vector registers' cpu_state offsets (the reg side, and r/m's when a register)
    uint16_t src_off = cpu_reg_offset(src, rm_is_src ? r : (modrm->opcode & 7));
    uint16_t dst_off = cpu_reg_offset(dst, rm_is_src ? (modrm->opcode & 7) : r);
    if (rm_reg) {
        if (gpr) {
            if (rm_is_src && IS(zero128_copy32)) {           // movd xmm, r32
                GEN(movd_to[r]);
                GEN(dst_off);
            } else if (rm_is_src && IS(zero64_copy32)) {     // movd mm, r32
                GEN(movd_mm_to[r]);
                GEN(dst_off);
            } else if (!rm_is_src && IS(zero32_copy32)) {    // movd r32, xmm/mm
                GEN(movd_from[r]);
                GEN(src_off);
            } else {
                return false;
            }
            return true;
        }
        void (*g)(void) = IS(zero128_copy128) ? gadget_vec_copy128
                : IS(zero128_copy64) ? gadget_vec_copy64z
                : IS(zero64_copy64) || IS(merge64) ? gadget_vec_copy64
                : IS(merge32) ? gadget_vec_copy32 : NULL;
        if (g == NULL)
            return false;
        GEN(g);
        GEN(src_off | ((uint64_t) dst_off << 16));
        return true;
    }
    bool align = (IS(zero128_copy128) || IS(merge128)) && (size == 128 || state->vec_align128) &&
            !state->vec_noalign;
    void (*g)(void);
    uint16_t off;
    if (rm_is_src) {
        off = dst_off;
        g = IS(zero128_copy128) ? gadget_vec_ldtmp128 : IS(zero128_copy64) ? gadget_vec_ld64z
                : IS(zero128_copy32) ? gadget_vec_ld32z : IS(zero64_copy64) ? gadget_vec_ldtmp64
                : IS(zero64_copy32) ? gadget_vec_ld32z8 : NULL;
    } else {
        off = src_off;
        g = IS(merge128) ? gadget_vec_st128 : IS(merge64) ? gadget_vec_st64
                : IS(merge32) ? gadget_vec_st32 : NULL;
    }
    if (g == NULL)
        return false;
    if (align) {
        gen_addr(state, modrm, seg_tls);
        GEN(gadget_vec_align16);
        GEN(state->orig_ip);
        GEN(g);
    } else {
        gen_i386_vec_access(state, modrm, seg_tls, g);   // folded when it can be
    }
    GEN(state->orig_ip);
    GEN(off);
    if (g == gadget_vec_ld32z || g == gadget_vec_ld64z)  // a scalar op may follow (gen_xf_pair)
        gen_xf_pair_note_mem(state, g, i386_jit_fuse_mask() & JIT_FUSE_SSEPAIR);
    return true;
#undef IS
}
#endif

static inline bool gen_vec(enum arg src, enum arg dst, void (*helper)(), gadget_t read_mem_gadget, gadget_t write_mem_gadget, struct gen_state *state, struct modrm *modrm, uint8_t imm, bool seg_tls, bool has_imm, int size) {
    bool rm_is_src = !could_be_memory(dst);
    enum arg rm = rm_is_src ? src : dst;
    enum arg reg = rm_is_src ? dst : src;

#if defined(__aarch64__)
    {
        const struct i386_vec_gadget *m = i386_vec_lookup(helper);
        if (m != NULL && gen_i386_vec_mapped(state, m, src, dst, modrm, imm, seg_tls, has_imm, size))
            return true;
        if (gen_i386_vec_special(state, helper, src, dst, modrm, imm, seg_tls, size))
            return true;
        if (!has_imm && gen_i386_vec_move(state, helper, src, dst, rm_is_src, modrm, seg_tls, size))
            return true;
        // every vector op decode.h names has a gadget: one without is a
        // decoder change that needs one
        printk("jit: i386 vector op with no gadget at ip %#x\n", (unsigned) state->orig_ip);
        UNDEFINED;
    }
#endif

    uint16_t reg_offset = cpu_reg_offset(reg, modrm->opcode);
    uint16_t rm_reg_offset = cpu_reg_offset(rm, modrm->rm_opcode);
    assert(reg_offset != 0);

    if (could_be_memory(rm) && modrm->type != modrm_reg)
        rm = arg_mem;

    uint64_t imm_arg = 0;
    if (has_imm)
        imm_arg = (uint64_t) imm << 32;

    switch (rm) {
        case arg_xmm_modrm_val:
        case arg_mm_modrm_val:
        case arg_modrm_val:
            assert(rm_reg_offset != 0);
            if (!has_imm)
                g(vec_helper_reg);
            else
                g(vec_helper_reg_imm);
            GEN(helper);
            // first byte is src, second byte is dst
            uint64_t arg;
            if (rm_is_src)
                arg = rm_reg_offset | (reg_offset << 16);
            else
                arg = reg_offset | (rm_reg_offset << 16);
            GEN(arg | imm_arg);
            break;

        case arg_mem:
            gen_addr(state, modrm, seg_tls);
            // Legacy SSE: a 128-bit memory operand must be 16-byte aligned
            // unless the instruction says otherwise (vec_noalign).
            if ((size == 128 || state->vec_align128) && !state->vec_noalign) {
                extern void gadget_vec_align16(void);
                GEN(gadget_vec_align16);
                GEN(state->orig_ip);
            }
            GEN(rm_is_src ? read_mem_gadget : write_mem_gadget);
            GEN(state->orig_ip);
            GEN(helper);
            GEN(reg_offset | imm_arg);
            break;

        case arg_imm:
            // TODO: support immediates and opcode
            g(vec_helper_imm);
            GEN(helper);
            // This is rm_opcode instead of opcode because PSRLQ is weird like that
            GEN(((uint16_t) imm) | (cpu_reg_offset(reg, modrm->rm_opcode) << 16));
            break;

        default:
            printk("jit: unimplemented vector op at ip %#x\n", (unsigned) state->orig_ip);
            UNDEFINED;
    }
    return true;
}

#define VEC_NOALIGN state->vec_noalign = true
#define VEC_ALIGN128 state->vec_align128 = true
#define has_imm_ false
#define has_imm__imm true
#define _v(src, dst, helper, _imm, z) do { \
    extern void gadget_vec_helper_read##z##_imm(void); \
    extern void gadget_vec_helper_write##z##_imm(void); \
    if (!gen_vec(src, dst, (void (*)()) helper, gadget_vec_helper_read##z##_imm, gadget_vec_helper_write##z##_imm, state, &modrm, imm, seg_tls, has_imm_##_imm, z)) return false; \
} while (0)
#define v_(op, src, dst, _imm,z) _v(arg_##src, arg_##dst, vec_##op##z, _imm,z)
#define v(op, src, dst,z) v_(op, src, dst,,z)
#define v_imm(op, src, dst,z) v_(op, src, dst, _imm,z)

#define vec_dst_size_modrm_val 32
#define vec_dst_size_mm_modrm_val 64
#define vec_dst_size_mm_modrm_reg 64
#define vec_dst_size_xmm_modrm_val 128
#define vec_dst_size_xmm_modrm_reg 128
// you always want to merge when storing to memory
// default is to never merge otherwise
#define VMOV(src, dst, z) \
    if (could_be_memory(arg_##dst) && modrm.type != modrm_reg) { \
        v(merge, src, dst,z); \
    } else { \
        v(glue3(zero, vec_dst_size_##dst, _copy), src, dst,z); \
    }
// this will additionally merge if both src and dst are registers, e.g. movss
#define VMOV_MERGE_REG(src, dst, z) \
    if (modrm.type == modrm_reg || could_be_memory(arg_##dst)) { \
        v(merge, src, dst,z); \
    } else { \
        v(glue3(zero, vec_dst_size_##dst, _copy), src, dst,z); \
    }

#define VCOMPARE(src, dst,z) v(compare, src, dst,z)
#define V_OP(op, src, dst, z) v(op, src, dst, z)
#define V_OP_IMM(op, src, dst, z) v_imm(op, src, dst, z)
// An op with a gadget and no emu/vec.c helper (decode.h's SSSE3 MMX forms):
// gen_i386_vec_mapped with the gadget named directly; #UD on an x86_64 host,
// whose i386 backend has only the helpers.
#if defined(__aarch64__)
#define vk_mm_modrm_val VK_M
#define vk_mm_modrm_reg VK_M
#define vk_xmm_modrm_val VK_X
#define vk_xmm_modrm_reg VK_X
#define v_gop(g, src, dst, z, hi) do { \
    extern void gadget_##g(void); \
    static const struct i386_vec_gadget m_ = {NULL, gadget_##g, IVK_SD, z, vk_##src, vk_##dst}; \
    if (!gen_i386_vec_mapped(state, &m_, arg_##src, arg_##dst, &modrm, imm, seg_tls, hi, z)) UNDEFINED; \
} while (0)
#else
#define v_gop(g, src, dst, z, hi) UNDEFINED
#endif
#define V_GOP(g, src, dst, z) v_gop(g, src, dst, z, false)
#define V_GOP_IMM(g, src, dst, z) v_gop(g, src, dst, z, true)
