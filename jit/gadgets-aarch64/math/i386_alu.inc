# Part of math.S, which #includes it here: the i386 ALU: register moves, the
# operations and their fused forms, atomics, the unary operations and DIV. Not
# assembled on its own: the pieces share math.S's macros, defined as it goes,
# and its AMD64_NF switch, so they are assembled in order as one file into
# libish_emu_math.

.macro mov32_reg_reg dst_name, dst, src_name, src
    .gadget mov32_reg_reg_\dst_name\()_\src_name
        mov \dst, \src
        gret_nomem
.endm

.macro mov32_reg_reg_row dst_name, dst
    .macro mov32_reg_reg_col src_name, src
        mov32_reg_reg \dst_name, \dst, \src_name, \src
    .endm
    .each_reg mov32_reg_reg_col
    .purgem mov32_reg_reg_col
.endm

.each_reg mov32_reg_reg_row

.pushsection_rodata
.global.name mov32_reg_reg_gadgets
.irp dst, REG_LIST
    .irp src, REG_LIST
        .quad NAME(gadget_mov32_reg_reg_\dst\()_\src)
    .endr
.endr
.popsection

# this would have been just a few nice compact nested loops, but gas said "nuh uh"

# \dst is the register the operation accumulates into. It is _tmp for every
# ordinary gadget (the load/store gadgets move the guest register in and out of
# _tmp around it); a fused reg,imm gadget passes the guest register itself so no
# load or store gadget is needed. Only the add/sub/adc/sbc and and/orr/eor paths
# honour \dst -- load, store, xchg, imul, the shifts and the bit ops still use
# _tmp explicitly, and must not be given a guest destination.
.macro _do_op op, arg, dst, size, s
    .ifc \op,load
        movs _tmp, \arg, \s
        uxts _tmp, _tmp, \s
        .exitm
    .else N .ifc \op,store
        movs \arg, _tmp, \s
        .exitm
    .endif N .endif

    .ifin(\op, add,sub,adc,sbc)
        setf_ops \arg, \dst, \s
    .endifin
    .ifin(\op, and,orr,eor)
        clearf_oc
    .endifin
    .ifin(\op, adc,sbc)
        ldrb w10, [_cpu, CPU_cf]
        .ifc \op,adc
            cmp w10, 1
        .else
            mvn w10, w10
            cmn w10, 1
        .endif
    .endifin

    .ifin(\op, and,orr,eor)
        \op \dst, \dst, \arg
    .endifin

    .ifin(\op, add,sub,adc,sbc)
        do_add \op, \dst, \arg, \s
    .endifin

    .ifc \op,imul
        .ifnb \s
            sxt\s w10, \arg
            sxt\s _tmp, _tmp            /* dst is zero-extended on load; sign-extend it for the signed multiply */
            mul _tmp, _tmp, w10
            cmp _tmp, _tmp, sxt\s
        .else
            smull _xtmp, _tmp, \arg
            cmp _xtmp, _tmp, sxtw
        .endif
        cset w10, ne
        strb w10, [_cpu, CPU_cf]
        strb w10, [_cpu, CPU_of]
    .endif

    .ifin(\op, bsf,bsr)
        .ifnb \s
            uxt\s w10, \arg
        .else
            mov w10, \arg
        .endif
        .ifc \op,bsf
            .if \size != 32
                orr w10, w10, 1<<\size
            .endif
            rbit w10, w10
            clz w10, w10
            cmp w10, \size
        .else
            clz w10, w10
            .if \size != 32
                sub w10, w10, 32-\size
            .endif
            cmp w10, \size
            mov w9, \size-1
            sub w10, w9, w10
        .endif
        csel _tmp, w10, _tmp, ne
        cset w10, eq
        ldrb w9, [_cpu, CPU_eflags]
        bic w9, w9, ZF_FLAG
        orr w9, w9, w10, lsl 6
        strb w9, [_cpu, CPU_eflags]
        ldrb w9, [_cpu, CPU_flags_res]
        bic w9, w9, ZF_RES
        strb w9, [_cpu, CPU_flags_res]
    .endifin

    # POPCNT: no scalar GPR popcount on aarch64, so bounce through NEON --
    # this is the first NEON use in this macro; d0/v0 are caller-saved, dead
    # after gret, and no C call happens in between, so they're free scratch
    # (see the identical reasoning next to the amd64 scalar-double gadgets
    # above). fmov d0,x10 zero-extends the size-masked value into all 8
    # bytes of v0 (upper bytes already 0 from the uxt/mov above), cnt.8b
    # gives a per-byte popcount, addv sums the 8 lanes into b0 (max 32, fits
    # a byte), and the addv write zeroes the rest of v0 per the AArch64
    # upper-bits-zeroed rule so the fmov back out needs no masking.
    .ifc \op,popcnt
        .ifnb \s
            uxt\s w10, \arg
        .else
            mov w10, \arg
        .endif
        fmov d0, x10
        cnt v0.8b, v0.8b
        addv b0, v0.8b
        fmov w10, s0
        mov _tmp, w10
        strb wzr, [_cpu, CPU_cf]
        strb wzr, [_cpu, CPU_of]
        cmp w10, 0
        cset w9, eq
        ldrb w8, [_cpu, CPU_eflags]
        # bic's immediate form only accepts AArch64 logical-immediate bit
        # patterns, and this OR of four single-bit flags isn't one -- clear
        # each bit individually instead.
        bic w8, w8, PF_FLAG
        bic w8, w8, AF_FLAG
        bic w8, w8, ZF_FLAG
        bic w8, w8, SF_FLAG
        orr w8, w8, w9, lsl 6
        strb w8, [_cpu, CPU_eflags]
        ldrb w8, [_cpu, CPU_flags_res]
        bic w8, w8, PF_RES
        bic w8, w8, ZF_RES
        bic w8, w8, SF_RES
        bic w8, w8, AF_OPS
        strb w8, [_cpu, CPU_flags_res]
    .endif

    # TZCNT/LZCNT: unlike bsf/bsr, the result is architecturally defined as
    # the operand size when the source is zero, and CF mirrors that
    # zero-source condition (ZF mirrors the result instead). The rbit+clz
    # (tzcnt) / clz (lzcnt) sequences below already yield exactly that
    # zero-defined value by construction -- see the bsf/bsr block above,
    # which computes the identical intermediate before converting it to a
    # bit-index; tzcnt/lzcnt use it directly with no conversion or csel.
    .ifin(\op, tzcnt,lzcnt)
        .ifnb \s
            uxt\s w11, \arg
        .else
            mov w11, \arg
        .endif
        mov w10, w11
        .ifc \op,tzcnt
            .if \size != 32
                orr w10, w10, 1<<\size
            .endif
            rbit w10, w10
            clz w10, w10
        .else
            clz w10, w10
            .if \size != 32
                sub w10, w10, 32-\size
            .endif
        .endif
        mov _tmp, w10
        cmp w11, 0
        cset w9, eq
        strb w9, [_cpu, CPU_cf]
        cmp w10, 0
        cset w9, eq
        ldrb w8, [_cpu, CPU_eflags]
        bic w8, w8, ZF_FLAG
        orr w8, w8, w9, lsl 6
        strb w8, [_cpu, CPU_eflags]
        ldrb w8, [_cpu, CPU_flags_res]
        bic w8, w8, ZF_RES
        strb w8, [_cpu, CPU_flags_res]
    .endifin

    .ifc \op,xchg
        mov w9, _tmp
        mov _tmp, \arg
        movs \arg, w9, \s
    .endif

    .ifin(\op, add,sub,adc,sbc)
        setf_all_res \s, \dst
    .endifin
    .ifin(\op, and,orr,eor)
        setf_logic_res \s, \dst
    .endifin
.endm
# dst defaults to _tmp, so every existing caller is unchanged. It exists so a
# FUSED gadget can run the op directly on a guest register instead of the scratch,
# collapsing load(dst)+op(src)+store(dst) into one dispatch. `ss` expands to
# `\macro \args, \size, <suffix>`, so \dst must be the last of \args to land in
# _do_op's third parameter.
.macro do_op op, size, arg, dst=_tmp
    ss \size, _do_op, \op, \arg, \dst
.endm

.macro do_reg_op op, armop, size, reg
    .gadget \op\size\()_reg_\reg
        do_op \armop, \size, e\reg\()x
        gret_nomem
.endm

.macro do_hi_op op, size, reg
    ubfx w12, e\reg\()x, 8, 8
    do_op \op, \size, w12
    bfi e\reg\()x, w12, 8, 8
.endm

.macro do_op_size op, armop, size, s
    .ifnc \op,store
        .gadget \op\size\()_imm
            ldr\s w8, [_ip]
            do_op \armop, \size, w8
            gret_nomem 1
    .endif

    .ifnc \op,xchg
        .gadget \op\size\()_mem
            .ifc \op,store
                write_prep \size, \op\size\()_mem
            .else N .ifc \op,xchg
                write_prep \size, \op\size\()_mem
            .else
                read_prep \size, \op\size\()_mem
            .endif N .endif
            ldr\s w8, [_xaddr]
            do_op \armop, \size, w8
            .ifc \op,store
                str\s w8, [_xaddr]
                write_done \size, \op\size\()_mem
            .endif
            gret 1
            .ifc \op,store
                write_bullshit \size, \op\size\()_mem
            .else N .ifc \op,xchg
                write_bullshit \size, \op\size\()_mem
            .else
                read_bullshit \size, \op\size\()_mem
            .endif N .endif
    .else
        # xchg must be atomic
        .gadget \op\size\()_mem
            .if \size != 8   // on the guest address, before write_prep
                tst _addr, (\size/8)-1
                b.eq 9f
                ua_rmw UA_XCHG, \size/8
                mov _tmp, w12
                gret 1
            9:
            .endif
            write_prep \size, \op\size\()_mem
            dmb ish
        1:
            ldaxr\s w8, [_xaddr]
            stlxr\s w10, _tmp, [_xaddr]
            cbnz w10, 1b
            movs _tmp, w8
            dmb ish
            write_done \size, \op\size\()_mem
            gret 1
            write_bullshit \size, \op\size\()_mem
    .endif

    .irp reg, a,b,c,d
        do_reg_op \op, \armop, \size, \reg
    .endr

    .irp reg, si,di,sp,bp
        .gadget \op\size\()_reg_\reg
            .if \size == 8
                .ifc \reg,sp N do_hi_op \armop, \size, a N .else
                .ifc \reg,bp N do_hi_op \armop, \size, c N .else
                .ifc \reg,si N do_hi_op \armop, \size, d N .else
                .ifc \reg,di N do_hi_op \armop, \size, b
                .endif N .endif N .endif N .endif
            .else
                do_op \armop, \size, e\reg
            .endif
            gret_nomem
    .endr

.endm

.irp op, load,store,xchg,add,sub,adc,sbb,and,or,xor
    .irp size, SIZE_LIST
        # a couple operations have slightly different names on arm
        .ifc \op,xor
            ss \size, do_op_size, \op, eor
        .else N .ifc \op,sbb
            ss \size, do_op_size, \op, sbc
        .else N .ifc \op,or
            ss \size, do_op_size, \op, orr
        .else
            ss \size, do_op_size, \op, \op
        .endif N .endif N .endif
    .endr
    .gadget_array \op
.endr
.irp op, imul,bsf,bsr,popcnt,tzcnt,lzcnt
    .irp size, 16,32
        ss \size, do_op_size, \op, \op
    .endr
    .gadget_array \op
.endr

# ---- FUSED reg,imm ALU: load(dst) + op(imm) + store(dst) collapsed to ONE gadget ----
#
# Emitted by gen_alu_imm_fused() in jit/gen.c. The stream goes from
#     [load32_reg_<dst>][<op>32_imm][imm][store32_reg_<dst>]   4 words, 3 dispatches
# to
#     [fused_<op>32_imm_<dst>][imm]                            2 words, 1 dispatch
#
# Why this shape and not the reg,reg one: measured emission on a real gcc compile
# (207139 MOVs, 102510 ALU load-op-store trios) says reg,imm is ~60% of all ALU
# trios -- `add reg,imm` alone is 35.3% and `sub reg,imm` 18.1% -- while reg,reg
# is ~21%. reg,imm needs 7 ops x 8 destinations = 56 gadgets; reg,reg would need
# 7 x 64 = 448 for a third of the benefit, i.e. ~22x worse per byte of gadget text,
# which is I-cache this project cannot spend freely on old devices.
#
# The body is the ordinary imm-form gadget with the accumulator re-pointed from the
# _tmp scratch to the guest register itself, via do_op's dst parameter. All the rest
# of it -- the eager CF/OF, the lazy op1/op2/res/flags_res deposit, the per-family
# differences between the add group and the and/orr/eor group -- comes from the same
# _do_op expansion the unfused gadgets use, so the flag state is identical by
# construction rather than by inspection. Do NOT hand-write a flag epilogue here:
# the logic family also clears AF in CPU_eflags, which is easy to omit and invisible
# until af_ops happens to be 0.
#
# 32-bit ONLY, and that is load-bearing, not conservatism:
#   - at size 8 the gadget names reg_sp/bp/si/di mean the HIGH BYTES ah/ch/dh/bh
#     (see do_hi_op above and arg_reg_ah = arg_reg_sp in jit/gen.c), so an
#     8-register generator would silently operate on esp instead of ah;
#   - at 8/16 the load is a bfxil partial write and do_add's sized path writes a
#     sign-extended out-of-range intermediate into its destination to detect
#     overflow, so it cannot accumulate straight into a guest register.
# mov32_reg_reg is 32-bit only for the same reasons.
#
# CMP and TEST are deliberately absent: they use lo() (no store-back), and the
# cmp/test+jcc fusion identifies its target by pointer-matching the op word against
# sub_gadgets/and_gadgets. A fused cmp would not match, silently disabling a fusion
# worth far more than this one.
.macro xfa_add name, reg
    .gadget fused_add32_imm_\name
        ldr w8, [_ip]
        do_op add, 32, w8, \reg
        gret_nomem 1
.endm
.each_reg xfa_add
.purgem xfa_add

.macro xfa_or name, reg
    .gadget fused_or32_imm_\name
        ldr w8, [_ip]
        do_op orr, 32, w8, \reg
        gret_nomem 1
.endm
.each_reg xfa_or
.purgem xfa_or

.macro xfa_adc name, reg
    .gadget fused_adc32_imm_\name
        ldr w8, [_ip]
        do_op adc, 32, w8, \reg
        gret_nomem 1
.endm
.each_reg xfa_adc
.purgem xfa_adc

.macro xfa_sbb name, reg
    .gadget fused_sbb32_imm_\name
        ldr w8, [_ip]
        do_op sbc, 32, w8, \reg
        gret_nomem 1
.endm
.each_reg xfa_sbb
.purgem xfa_sbb

.macro xfa_and name, reg
    .gadget fused_and32_imm_\name
        ldr w8, [_ip]
        do_op and, 32, w8, \reg
        gret_nomem 1
.endm
.each_reg xfa_and
.purgem xfa_and

.macro xfa_sub name, reg
    .gadget fused_sub32_imm_\name
        ldr w8, [_ip]
        do_op sub, 32, w8, \reg
        gret_nomem 1
.endm
.each_reg xfa_sub
.purgem xfa_sub

.macro xfa_xor name, reg
    .gadget fused_xor32_imm_\name
        ldr w8, [_ip]
        do_op eor, 32, w8, \reg
        gret_nomem 1
.endm
.each_reg xfa_xor
.purgem xfa_xor

# One 8-entry array per op, indexed by (dst_reg - arg_reg_a). MUST be built from
# REG_LIST (a,c,d,b,sp,bp,si,di), which is enum arg's order -- NOT .each_reg's
# order (a,b,c,d,si,di,bp,sp), which is what instantiated the bodies above. Using
# the wrong order here yields a silently permuted table: the wrong register on
# every single operation, with no build error.
.gadget_list fused_add32_imm, REG_LIST
.gadget_list fused_or32_imm, REG_LIST
.gadget_list fused_adc32_imm, REG_LIST
.gadget_list fused_sbb32_imm, REG_LIST
.gadget_list fused_and32_imm, REG_LIST
.gadget_list fused_sub32_imm, REG_LIST
.gadget_list fused_xor32_imm, REG_LIST

# ---- FUSED reg,reg ALU: load(dst) + op(src) + store(dst) in ONE gadget ----
#
# Emitted by gen_alu_rr_fused() in jit/gen.c: [fused_<op>32_rr_<dst>_<src>],
# 1 word and 1 dispatch instead of 3 words and 3. The reg,imm note above priced
# this family out on a gcc profile (reg,reg ~21% of ALU trios); 7-Zip's LZMA
# loop is register ALU for a third of its instructions, and the staging
# load32_reg_*/store32_reg_* gadgets were ~30% of its i386 JIT time
# (2026-10-04). Same do_op body and the same 32-bit-only and no-CMP/TEST rules
# as the reg,imm family. src == dst (xor eax,eax) is fine: setf_ops records both
# operands before the op writes the destination.
.macro xfrr op, armop, dst_name, dst, src_name, src
    .gadget fused_\op\()32_rr_\dst_name\()_\src_name
        do_op \armop, 32, \src, \dst
        gret_nomem
.endm
.macro xfrr_ops dst_name, dst, src_name, src
    xfrr add, add, \dst_name, \dst, \src_name, \src
    xfrr or, orr, \dst_name, \dst, \src_name, \src
    xfrr adc, adc, \dst_name, \dst, \src_name, \src
    xfrr sbb, sbc, \dst_name, \dst, \src_name, \src
    xfrr and, and, \dst_name, \dst, \src_name, \src
    xfrr sub, sub, \dst_name, \dst, \src_name, \src
    xfrr xor, eor, \dst_name, \dst, \src_name, \src
.endm
.macro xfrr_row dst_name, dst
    .macro xfrr_col src_name, src
        xfrr_ops \dst_name, \dst, \src_name, \src
    .endm
    .each_reg xfrr_col
    .purgem xfrr_col
.endm
.each_reg xfrr_row
.purgem xfrr_row
.purgem xfrr_ops
.purgem xfrr

# [dst * 8 + src], both in REG_LIST order -- see the note above.
# (The name pasting lives in macros: clang consumes a \() at the outermost
# .irp, so a third nesting level would see "\dst_" instead of "\dst".)
.macro xfrr_quad op, dst, src
    .quad NAME(gadget_fused_\op\()32_rr_\dst\()_\src)
.endm
.macro xfrr_table op
    .global.name fused_\op\()32_rr_gadgets
.endm
.pushsection_rodata
.irp op, add,or,adc,sbb,and,sub,xor
    xfrr_table \op
    .irp dst, REG_LIST
        .irp src, REG_LIST
            xfrr_quad \op, \dst, \src
        .endr
    .endr
.endr
.popsection
.purgem xfrr_quad
.purgem xfrr_table

# ---- FUSED `mov <reg>, imm32`: [fused_movi32_<reg>][imm], 1 dispatch instead of 2 ----
# load32_imm + store32_reg_<reg> loaded the immediate into _tmp and moved it out.
# 1.6% of 7-Zip's i386 instructions (2026-10-04). No flags, no memory.
.macro xfmovi name, reg
    .gadget fused_movi32_\name
        ldr \reg, [_ip]
        gret_nomem 1
.endm
.each_reg xfmovi
.purgem xfmovi
.gadget_list fused_movi32, REG_LIST

# ---- FUSED `imul <dst>, <src>` (32-bit registers): 1 dispatch instead of 3 ----
# [fused_imul32_rr_<dst>_<src>], table [dst * 8 + src]. The imul body works on
# _tmp (see _do_op), so the destination is moved through it inside the gadget,
# exactly as load32_reg/store32_reg did around it. 1.85% of 7-Zip's i386
# instructions (2026-10-04).
.macro xfimul dst_name, dst, src_name, src
    .gadget fused_imul32_rr_\dst_name\()_\src_name
        mov _tmp, \dst
        do_op imul, 32, \src
        mov \dst, _tmp
        gret_nomem
.endm
.macro xfimul_row dst_name, dst
    .macro xfimul_col src_name, src
        xfimul \dst_name, \dst, \src_name, \src
    .endm
    .each_reg xfimul_col
    .purgem xfimul_col
.endm
.each_reg xfimul_row
.purgem xfimul_row
.purgem xfimul
.pushsection_rodata
.global.name fused_imul32_rr_gadgets
.irp dst, REG_LIST
    .irp src, REG_LIST
        .quad NAME(gadget_fused_imul32_rr_\dst\()_\src)
    .endr
.endr
.popsection

# ---- FUSED inc/dec reg (32-bit): [fused_<op>32_<reg>], 1 dispatch instead of 3 ----
# The do_inc/do_dec body on _tmp with the guest register moved in and out.
.macro xfincdec op, name, reg
    .gadget fused_\op\()32_\name
        mov _tmp, \reg
        do_\op 32,
        mov \reg, _tmp
        gret_nomem
.endm
.macro xfinc name, reg
    xfincdec inc, \name, \reg
.endm
.macro xfdec name, reg
    xfincdec dec, \name, \reg
.endm

# atomics. oof

.macro do_op_size_atomic opname, op, size, s
    .gadget atomic_\opname\size\()_mem
        # There's so much stuff going on inside most of these operations that
        # the implementation is a compare-and-swap loop, instead of just ldaxr/stlxr
        # Alignment first, on the GUEST address: write_prep replaces _addr
        # with the host pointer. Misaligned, x86_lock_rmw does the operation
        # and the body below runs once on the old value for the flags (and
        # xadd's register), with x15 set so it stores nothing.
        .if \size != 8
            tst _addr, (\size/8)-1
            b.eq 9f
            .ifc \op,add N ua_rmw UA_ADD, \size/8 N .endif
            .ifc \op,sub N ua_rmw UA_SUB, \size/8 N .endif
            .ifc \op,adc N ua_rmw UA_ADC, \size/8 N .endif
            .ifc \op,sbc N ua_rmw UA_SBB, \size/8 N .endif
            .ifc \op,and N ua_rmw UA_AND, \size/8 N .endif
            .ifc \op,orr N ua_rmw UA_OR, \size/8 N .endif
            .ifc \op,eor N ua_rmw UA_XOR, \size/8 N .endif
            .ifc \op,inc N ua_rmw UA_INC, \size/8 N .endif
            .ifc \op,dec N ua_rmw UA_DEC, \size/8 N .endif
            .ifc \op,xadd N ua_rmw UA_ADD, \size/8 N .endif
            .ifc \op,not N ua_rmw UA_NOT, \size/8 N .endif
            .ifc \op,neg N ua_rmw UA_NEG, \size/8 N .endif
            .ifin(\op, adc,sbc)
                ldrb w14, [_cpu, CPU_cf]
            .endifin
            mov x15, 1
            b 1f
        9:
        .endif
        write_prep \size, atomic_\opname\size\()_mem
        dmb ish
        mov x15, 0
        ldr\s w12, [_xaddr]
        .ifin(\op, adc,sbc)
            # CF is an INPUT to adc/sbb -- but do_add below OVERWRITES CPU_cf
            # with the carry the operation produces. This is a compare-exchange
            # loop, so a contended retry re-enters the body at 1b and would
            # read that result CF as its input, silently computing a different
            # instruction. Snapshot the real input once, out here.
            #
            # Only ever wrong under contention, which is why every
            # single-threaded atomics test passed over it: measured as ~841 of
            # 80000 `stc; lock sbbl` iterations taking the wrong carry with
            # four guest threads on one word.
            ldrb w14, [_cpu, CPU_cf]
        .endifin
    1:
        mov w8, w12

        # do the operation
        # dest = w8, src = _tmp
        .ifin(\op, add,sub,adc,sbc)
            setf_a src=_tmp, dst=w8, s=\s
        .endifin
        .ifin(\op, and,orr,eor)
            clearf_a
            clearf_oc
        .endifin
        .ifin(\op, adc,sbc)
            mov w10, w14
            .ifc \op,adc
                cmp w10, 1
            .else
                mvn w10, w10
                cmn w10, 1
            .endif
        .endifin

        .ifin(\op, and,orr,eor)
            \op w8, w8, _tmp
        .endifin
        .ifin(\op, add,sub,adc,sbc)
            do_add \op, w8, _tmp, \s
        .endifin
        .ifc \op,xadd
            # exchange, then add
            mov w9, w8
            mov w8, _tmp
            setf_a src=w9, dst=w8, s=\s
            do_add add, w8, w9, \s
        .endif

        .ifin(\op, add,sub,adc,sbc,and,orr,eor,xadd)
            setf_zsp \s, val=w8
        .endifin

        .ifin(\op, inc,dec)
            mov w10, 1
            setf_a src=w10, dst=w8, s=\s
            .ifb \s
                .ifc \op,inc
                    adds w8, w8, 1
                .else
                    subs w8, w8, 1
                .endif
                cset w9, vs
            .else
                sxt\s w8, w8
                .ifc \op,inc
                    adds w8, w8, 1
                .else
                    subs w8, w8, 1
                .endif
                cmp w8, w8, sxt\s
                cset w9, ne
            .endif
            strb w9, [_cpu, CPU_of]
            setf_zsp \s, val=w8
        .endifin

        # The two group-3 members LOCK is legal on. Both ignore _tmp: like
        # inc/dec they have one operand, the memory word itself.
        #
        # not changes NO flags, so it must not touch the lazy-flag state
        # either -- a flag an earlier instruction left pending has to survive
        # it. mvn on the whole register is fine for 8/16: the sized stlxr
        # below stores only the low bits.
        .ifc \op,not
            mvn w8, w8
        .endif
        # neg is 0 - operand with the whole sub flag rule, exactly what the
        # unlocked NEG gets from the sub gadget: setf_a with the operand as
        # op1 and 0 as op2, then do_add sub for CF/OF, then ZF/SF/PF from the
        # result. w11 holds the operand; nothing on this path uses it.
        .ifc \op,neg
            mov w11, w8
            mov w8, wzr
            setf_a src=w11, dst=w8, s=\s
            do_add sub, w8, w11, \s
            setf_zsp \s, val=w8
        .endif

    2:
        cbnz x15, 4f
        ldaxr\s w13, [_xaddr]
        cmp w12, w13
        b.ne 3f
        stlxr\s w13, w8, [_xaddr]
        cbnz w13, 2b
        .ifc \op,xadd
            mov _tmp, w9
        .endif
        dmb ish
        write_done \size, atomic_\opname\size\()_mem
        gret 1
        write_bullshit \size, atomic_\opname\size\()_mem
    3:
        dmb ish
        mov w12, w13
        b 1b
    4:
        .ifc \op,xadd
            mov _tmp, w9
        .endif
        gret 1
.endm

.irp op, add,sub,adc,sbb,and,or,xor,inc,dec,xadd,not,neg
    .irp size, SIZE_LIST
        .ifc \op,xor
            ss \size, do_op_size_atomic, \op, eor
        .else N .ifc \op,sbb
            ss \size, do_op_size_atomic, \op, sbc
        .else N .ifc \op,or
            ss \size, do_op_size_atomic, \op, orr
        .else
            ss \size, do_op_size_atomic, \op, \op
        .endif N .endif N .endif
    .endr
    .gadget_array atomic_\op
.endr

# unary operations (well, only one explicit operand)

.macro do_inc size, s
    mov w10, 1
    setf_ops w10, _tmp, \s
    .ifb \s
        adds _tmp, _tmp, 1
        cset w8, vs
    .else
        sxt\s _tmp, _tmp
        add _tmp, _tmp, 1
        cmp _tmp, _tmp, sxt\s
        cset w8, ne
    .endif
    strb w8, [_cpu, CPU_of]
    setf_all_res \s
.endm
.macro do_dec size, s
    mov w10, 1
    setf_ops w10, _tmp, \s
    .ifb \s
        subs _tmp, _tmp, 1
        cset w8, vs
    .else
        sxt\s _tmp, _tmp
        sub _tmp, _tmp, 1
        cmp _tmp, _tmp, sxt\s
        cset w8, ne
    .endif
    strb w8, [_cpu, CPU_of]
    setf_all_res \s
.endm

.each_reg xfinc
.each_reg xfdec
.purgem xfinc
.purgem xfdec
.purgem xfincdec
.gadget_list fused_inc32, REG_LIST
.gadget_list fused_dec32, REG_LIST

.macro do_sign_extend size, s
    .if \size != 32
        # movs\ss\()l %tmp\s, %tmpd
        sxt\s _tmp, _tmp
    .endif
.endm
.macro do_zero_extend size, s
    .if \size != 32
        uxt\s _tmp, _tmp
    .endif
.endm
.macro do_div fault, size, s
    .if \size == 8
        uxth w8, eax
        uxtb _tmp, _tmp
        cbz _tmp, \fault
        udiv w9, w8, _tmp
        cmp w9, w9, uxtb
        b.ne \fault
        msub w10, w9, _tmp, w8
        bfi eax, w9, 0, 8
        bfi eax, w10, 8, 8
    .elseif \size == 16
        bfi w8, eax, 0, 16
        bfi w8, edx, 16, 16
        uxth _tmp, _tmp
        cbz _tmp, \fault
        udiv w9, w8, _tmp
        cmp w9, w9, uxth
        b.ne \fault
        msub w10, w9, _tmp, w8
        bfi eax, w9, 0, 16
        bfi edx, w10, 0, 16
    .elseif \size == 32
        bfi x8, xax, 0, 32
        bfi x8, xdx, 32, 32
        uxtw _xtmp, _tmp
        cbz _xtmp, \fault
        udiv x9, x8, _xtmp
        cmp x9, w9, uxtw
        b.ne \fault
        msub x10, x9, _xtmp, x8
        mov eax, w9
        mov edx, w10
    .endif
.endm
.macro do_idiv fault, size, s
    # another lazy ass copy paste job
    .if \size == 8
        sxth w8, eax
        sxtb _tmp, _tmp
        cbz _tmp, \fault
        sdiv w9, w8, _tmp
        cmp w9, w9, sxtb
        b.ne \fault
        msub w10, w9, _tmp, w8
        bfi eax, w9, 0, 8
        bfi eax, w10, 8, 8
    .elseif \size == 16
        bfi w8, eax, 0, 16
        bfi w8, edx, 16, 16
        sxth _tmp, _tmp
        cbz _tmp, \fault
        sdiv w9, w8, _tmp
        cmp w9, w9, sxth
        b.ne \fault
        msub w10, w9, _tmp, w8
        bfi eax, w9, 0, 16
        bfi edx, w10, 0, 16
    .elseif \size == 32
        bfi x8, xax, 0, 32
        bfi x8, xdx, 32, 32
        sxtw _xtmp, _tmp
        cbz _xtmp, \fault
        sdiv x9, x8, _xtmp
        cmp x9, w9, sxtw
        b.ne \fault
        msub x10, x9, _xtmp, x8
        mov eax, w9
        mov edx, w10
    .endif
.endm
.macro do_mul size, s
    .ifb \s
        umull xax, eax, _tmp
        lsr xdx, xax, 32
        cmp xax, eax, uxtw
    .else
        uxt\s w8, eax
        uxt\s _tmp, _tmp
        mul w8, w8, _tmp
        cmp w8, w8, uxt\s
        .if \size == 8
            bfxil eax, w8, 0, \size*2
        .else
            bfxil eax, w8, 0, \size
            bfxil edx, w8, \size, \size
        .endif
    .endif
    cset w8, ne
    strb w8, [_cpu, CPU_cf]
    strb w8, [_cpu, CPU_of]
.endm
.macro do_imul1 size, s
    .ifb \s
        smull xax, eax, _tmp
        lsr xdx, xax, 32
        cmp xax, eax, sxtw
    .else
        sxt\s w8, eax
        sxt\s _tmp, _tmp
        mul w8, w8, _tmp
        cmp w8, w8, sxt\s
        .if \size == 8
            bfxil eax, w8, 0, \size*2
        .else
            bfxil eax, w8, 0, \size
            bfxil edx, w8, \size, \size
        .endif
    .endif
    cset w8, ne
    strb w8, [_cpu, CPU_cf]
    strb w8, [_cpu, CPU_of]
.endm
.macro do_not size, s
    .ifb \s
        mvn _tmp, _tmp
    .else
        movs w10, _tmp, \s
        mvn w10, w10
        movs _tmp, w10, \s
    .endif
.endm

.irp op, inc,dec,sign_extend,zero_extend,mul,imul1,not
    .irp size, SIZE_LIST
        .gadget \op\()_\size
            ss \size, do_\op
            gret_nomem
    .endr
    .gadget_list \op, SIZE_LIST
.endr

# div/idiv carry the faulting instruction IP as operand 0 so a #DE (zero divisor
# or quotient overflow) can set eip and raise INT_DIV. ARM udiv/sdiv don't trap;
# do_div/do_idiv branch to the per-gadget fault label on those conditions.
.irp op, div, idiv
    .irp size, SIZE_LIST
        .gadget \op\()_\size
            ss \size, do_\op, .Lde_\op\()_\size
            gret 1
        .Lde_\op\()_\size:
            ldr eip, [_ip]
            mov x0, INT_DIV
            b jit_exit
    .endr
    .gadget_list \op, SIZE_LIST
.endr

.gadget cvt_16
    tst eax, 0x8000
    cinv w8, wzr, ne
    bfxil edx, w8, 0, 16
    gret
.gadget cvt_32
    tst eax, 0x80000000
    cinv edx, wzr, ne
    gret
.gadget_list cvt, SIZE_LIST

.gadget cvte_16
    sxtb w8, eax
    bfxil eax, w8, 0, 16
    gret
.gadget cvte_32
    sxth eax, eax
    gret
.gadget_list cvte, SIZE_LIST
