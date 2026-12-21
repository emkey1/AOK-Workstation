# x87 registers held as doubles.
#
# A program that sets precision control to double (0x27f, a Windows program's
# default) or single (Direct3D 9's) asks of + - * / and FSQRT exactly what
# the host's double arithmetic gives, and the 80-bit format -- unpacking,
# integer arithmetic, packing -- was most of what they cost. So while such a
# program runs, a register may hold its value as a host double:
#
#   fp[i]  as 80 bits   [significand][sign and exponent, the rest zero]
#          as a double  [the double ][XD_MARK: bit 63 of the second word]
#
# Each register says for itself which it is, so the fast paths here and the
# 80-bit ones (x87-reg.S, x87-mem.S, x87-trans.S) mix freely: x87_get1 and
# x87_get2 turn a double back into 80 bits as they load it. A double held so
# is zero or a normal with an exponent of -500..500 (XD_LO, XD_SPAN), which
# is what lets an operation run without a check beforehand: nothing it does
# can overflow, underflow, or be invalid, and its result is only checked to
# fit the same range before it is stored. Everything else -- NaNs,
# infinities, denormals, the far exponents, 64-bit significands, an empty or
# full stack -- takes the 80-bit way, from the start, with nothing changed.
#
# cpu->x87_mode: bit 0 (ARMED), registers may hold doubles; bit 1 (DBL), the
# control word is double precision, to nearest, PM masked; bit 2 (SGL), the
# same at single. Whoever stores the control word sets the last two
# (x87_set_class). ARMED is x87_arm's, and is what makes the exception flags
# right without computing them:
#
#   PE of the status word is set already. It is sticky, and the only flag an
#   operation done here can raise, so there is nothing to record. (FNCLEX,
#   FNINIT and the rest that clear it disarm, and the next inexact operation
#   takes the 80-bit way and sets it.)
#
#   MXCSR's PE is set already too, so that the host FPSR's inexact flag,
#   which is the guest's SSE's and which these operations also raise, has
#   nothing to say. If it is clear, x87_owed: the flag is the x87's while
#   armed, and x87_settle takes it back. SSE arithmetic must then not run
#   until it has: an i386 block has x87_apart ahead of it. amd64's do not
#   (its x87 is `long double`, 64-bit precision, never held here), and a
#   program that has any (cpu->x87_sse_fp bit 0) does not arm so.
#
#   MXCSR rounds to nearest, and so the host does. (LDMXCSR disarms.)
#
# cpu->x87_lazy: what the stored status word lacks. TOP is right only in the
# TOP byte (x87_ld_fsw puts it in), and C1 -- "the last result was rounded
# up" -- is worked out only if something looks, which is almost never:
#
#   0                       nothing: the word is right
#   XD_C1_0, XD_C1_1        C1 is 0, or 1; TOP is stale
#   XD_C1_KEPT              the word's own C1; TOP is stale
#   XD_OP + op (+ XD_SGLOP) C1 is that operation's, on the doubles in
#                           cpu->x87_rec: x87_settle_c1 does it again, the
#                           80-bit way, for the bit
#
# Outside the JIT none of this shows: jit_exit calls x87_settle, and C sees
# 80-bit registers and a whole status word, as before. So does every gadget
# that reads the registers or control words raw (FXSAVE, MMX, LDMXCSR...),
# which calls it first.

#define XD_MARK 0x8000000000000000
#define XD_LO (1023 - 500)
#define XD_SPAN 1000
#define XD_SGL_LO (1023 - 126)
#define XD_SGL_SPAN 252
#define XD_ARMED 0
#define XD_DBL 1
#define XD_SGL 2
#define XD_C1_0 1
#define XD_C1_1 2
#define XD_C1_KEPT 3
#define XD_OP 8
#define XD_SGLOP 16

.macro xd_lazy r
    strb \r, [_cpu, CPU_x87_lazy]
.endm
# TOP moved and C1 did not: note it, unless something is noted already.
.macro xd_lazy_keep t, u
    ldrb \t, [_cpu, CPU_x87_lazy]
    mov \u, XD_C1_KEPT
    cmp \t, 0
    csel \t, \u, \t, eq
    strb \t, [_cpu, CPU_x87_lazy]
.endm

# x87_mode's precision bits from the control word in w15 (emu/cpu.h
# cpu_x87_enter does the same). Clobbers \t and \u.
.macro x87_set_class t=w8, u=w10
    ldrb \t, [_cpu, CPU_x87_mode]
    and \t, \t, 1
    mov \u, 0xf20                   // RC, PC, PM
    and \u, w15, \u
    cmp \u, 0x220
    b.ne .Lsc1\@
    orr \t, \t, (1 << XD_DBL)
.Lsc1\@:
    cmp \u, 0x020
    b.ne .Lsc2\@
    orr \t, \t, (1 << XD_SGL)
.Lsc2\@:
    strb \t, [_cpu, CPU_x87_mode]
.endm

# (\m, \se) = 80 bits, from the double in \m (zero or normal). Clobbers x0
# and \t.
.macro xd_to80 m, se, t
    lsr x0, \m, 63
    lsl w\se, w0, 15
    lsl x0, \m, 1
    cbz x0, .Lt80z\@
    ubfx x\t, \m, 52, 11
    add w\t, w\t, 3, lsl 12          // 16383 - 1023
    add w\t, w\t, 3072
    orr w\se, w\se, w\t
    lsl \m, \m, 11
    orr \m, \m, 0x8000000000000000
    b .Lt80e\@
.Lt80z\@:
    mov \m, 0
.Lt80e\@:
.endm

# ---------------------------------------------------------------------------
# Out of line: arming, promoting, settling.
# ---------------------------------------------------------------------------

# Arm, if everything above holds: w0 = 1 if so. The caller has seen a
# precision bit. Clobbers w5.
x87_arm:
    mov w0, 0
    ldrh w5, [_cpu, CPU_fsw]
    tbz w5, 5, 9f                   // PE
    ldrb w5, [_cpu, CPU_x87_sse_fp]
    tbnz w5, 1, 9f                  // switched off
    ldr w5, [_cpu, CPU_mxcsr]
    tst w5, 0x6000                  // RC
    b.ne 9f
    tbnz w5, 5, 2f                  // PE
    mrs x0, fpsr
    tbz x0, 4, 1f
    orr w5, w5, 0x20                // SSE's own, not folded in yet
    str w5, [_cpu, CPU_mxcsr]
    b 2f
1:  mov w0, 0
    ldrb w5, [_cpu, CPU_x87_sse_fp]
    tbnz w5, 0, 9f                  // SSE arithmetic without x87_apart
    mov w0, 1
    strb w0, [_cpu, CPU_x87_owed]
    b 3f
2:  strb wzr, [_cpu, CPU_x87_owed]
3:  ldrb w5, [_cpu, CPU_x87_mode]
    orr w5, w5, 1
    strb w5, [_cpu, CPU_x87_mode]
    mov w0, 1
9:  ret

# Ahead of SSE arithmetic that may follow x87 code (gen_mmx_enter): the
# host's inexact flag is SSE's again.
.gadget x87_apart
    ldrb w16, [_cpu, CPU_x87_owed]
    cbnz w16, 1f
    gret_nomem
1:  bl x87_settle
    gret_nomem

# Every register whose 80-bit value a double can hold (see above) becomes
# one: w0 = 1 if any did. An operation that finds an 80-bit operand comes
# here and, if it helped, starts again. Clobbers x5, x6, x8, x10-x14.
x87_promote:
    mov w0, 0
    ldrb w8, [_cpu, CPU_x87_valid]
    add x10, _cpu, CPU_fp
1:  cbz w8, 9f
    tbz w8, 0, 3f
    ldp x5, x6, [x10]
    tbnz x6, 63, 3f
    ubfx x11, x6, 15, 1
    lsl x11, x11, 63
    and w12, w6, 0x7fff
    cbnz w12, 2f
    cbnz x5, 3f                     // a denormal
    b 4f
2:  tbz x5, 63, 3f                  // unnormal
    tst x5, 0x7ff
    b.ne 3f                         // more than 53 bits
    sub w12, w12, 3, lsl 12
    sub w12, w12, 3072              // less 16383 - 1023
    sub w13, w12, XD_LO
    cmp w13, XD_SPAN
    b.hi 3f
    ubfx x13, x5, 11, 52
    orr x11, x11, x13
    orr x11, x11, x12, lsl 52
4:  mov x12, XD_MARK
    stp x11, x12, [x10]
    mov w0, 1
3:  add x10, x10, 16
    lsr w8, w8, 1
    b 1b
9:  ret

# The stored status word's C1 made right (its TOP may stay stale):
# x87_lazy is 0 or XD_C1_KEPT after. Clobbers x16, x17, v0-v4.
.global NAME(x87_settle_c1)
NAME(x87_settle_c1):
#ifdef __APPLE__
x87_settle_c1:                 // (elsewhere NAME is the plain name)
#endif
    ldrb w16, [_cpu, CPU_x87_lazy]
    cbz w16, 9f
    cmp w16, XD_C1_KEPT
    b.eq 9f
    ldrh w17, [_cpu, CPU_fsw]
    b.hi 2f
    sub w16, w16, XD_C1_0
    bfi w17, w16, 9, 1
1:  strh w17, [_cpu, CPU_fsw]
    mov w16, XD_C1_KEPT
    strb w16, [_cpu, CPU_x87_lazy]
9:  ret
2:  // the operation again, for its C1
    stp x3, x4, [sp, -128]!
    stp x5, x6, [sp, 16]
    stp x7, x8, [sp, 32]
    stp x9, x10, [sp, 48]
    stp x11, x12, [sp, 64]
    stp x13, x14, [sp, 80]
    stp x15, x0, [sp, 96]
    stp x17, lr, [sp, 112]
    ldr x3, [_cpu, CPU_x87_rec]
    ldr x5, [_cpu, CPU_x87_rec + 8]
    xd_to80 x3, 4, 9
    xd_to80 x5, 6, 9
    mov w7, 0
    mov w15, 0x27f
    tbz w16, 4, 3f
    mov w15, 0x07f
3:  and w16, w16, 7
    adr x9, 4f
    add x9, x9, w16, uxtw 3
    br x9
4:  bl x87_add
    b 5f
    bl x87_sub
    b 5f
    bl x87_subr
    b 5f
    bl x87_mul
    b 5f
    bl x87_div
    b 5f
    bl x87_divr
    b 5f
    bl x87_sqrt
5:  ubfx w16, w7, 9, 1
    ldp x17, lr, [sp, 112]
    ldp x15, x0, [sp, 96]
    ldp x13, x14, [sp, 80]
    ldp x11, x12, [sp, 64]
    ldp x9, x10, [sp, 48]
    ldp x7, x8, [sp, 32]
    ldp x5, x6, [sp, 16]
    ldp x3, x4, [sp], 128
    bfi w17, w16, 9, 1
    b 1b

# The whole x87 state as C and the raw readers know it: the status word
# right, every register 80 bits, disarmed. Clobbers x16, x17, v0-v4.
.global NAME(x87_settle)
NAME(x87_settle):
#ifdef __APPLE__
x87_settle:                 // (elsewhere NAME is the plain name)
#endif
    stp x0, lr, [sp, -48]!
    stp x3, x4, [sp, 16]
    stp x5, x6, [sp, 32]
    ldrb w16, [_cpu, CPU_x87_lazy]
    cbz w16, 1f
    bl x87_settle_c1
    ldrh w17, [_cpu, CPU_fsw]
    ldrb w16, [_cpu, CPU_x87_top]
    bfi w17, w16, 11, 3
    strh w17, [_cpu, CPU_fsw]
    strb wzr, [_cpu, CPU_x87_lazy]
1:  ldrb w16, [_cpu, CPU_x87_mode]
    tbz w16, XD_ARMED, 9f
    and w16, w16, ~1
    strb w16, [_cpu, CPU_x87_mode]
    add x16, _cpu, CPU_fp
    mov w17, 8
2:  ldp x3, x4, [x16]
    tbz x4, 63, 3f
    xd_to80 x3, 4, 5
    stp x3, x4, [x16]
3:  add x16, x16, 16
    subs w17, w17, 1
    b.ne 2b
    ldrb w16, [_cpu, CPU_x87_owed]
    cbz w16, 9f
    strb wzr, [_cpu, CPU_x87_owed]
    mrs x16, fpsr
    tbz x16, 4, 9f
    bic x16, x16, 0x10
    msr fpsr, x16
9:  ldp x5, x6, [sp, 32]
    ldp x3, x4, [sp, 16]
    ldp x0, lr, [sp], 48
    ret

# ... if there is anything to settle. For a gadget's start.
.macro x87_settled
    ldrh w16, [_cpu, CPU_x87_mode]  // x87_mode and x87_lazy
    mov w17, 0xff01
    tst w16, w17
    b.eq .Lstl\@
    bl x87_settle
.Lstl\@:
.endm

// void jit_x87_settle(struct cpu_state *cpu): for C, after a host fault left
// a gadget half way.
.global NAME(jit_x87_settle)
.type_compat jit_x87_settle,function
NAME(jit_x87_settle):
    str lr, [sp, -16]!
    mov x1, x0
    x87_settled
    ldr lr, [sp], 16
    ret

# ---------------------------------------------------------------------------
# The pieces of a fast path. Throughout: x17 = &fp[0], w8 = TOP, w15 = the
# tags, x12 = the register written, d0 = A, d1 = B. Each goes to \old, the
# 80-bit way, or \slow, which tries x87_promote first, with nothing changed.
# ---------------------------------------------------------------------------
.macro xd_stack
    ldrb w8, [_cpu, CPU_x87_top]
    ldrb w15, [_cpu, CPU_x87_valid]
    add x17, _cpu, CPU_fp
.endm
# \p = &ST(0), which holds a value
.macro xd_st0 p, old
    lsr w10, w15, w8
    tbz w10, 0, \old
    add \p, x17, w8, uxtw 4
.endm
# \p = &ST(\i mod 8), which holds a value; \i becomes its physical number
.macro xd_sti p, i, old
    add \i, \i, w8
    and \i, \i, 7
    lsr w10, w15, \i
    tbz w10, 0, \old
    add \p, x17, \i, uxtw 4
.endm
# \d = the double at \p, or \slow if it is not one
.macro xd_ldd d, p, slow
    ldr x10, [\p, 8]
    tbz x10, 63, \slow
    ldr \d, [\p]
.endm
# Pop \n (1 or 2), or w0 (0-2) when \n is w0's name
.macro xd_popn n
    .ifc \n,1
        mov w5, 1
        lsl w5, w5, w8
        bic w15, w15, w5
        add w8, w8, 1
    .else
        mov w5, 1
        lsl w5, w5, \n
        sub w5, w5, 1
        lsl w5, w5, w8
        orr w5, w5, w5, lsr 8
        bic w15, w15, w5
        add w8, w8, \n
    .endif
    and w8, w8, 7
    strb w15, [_cpu, CPU_x87_valid]
    strb w8, [_cpu, CPU_x87_top]
.endm
# x12 = the register below TOP, which must be empty; TOP and the tags moved
.macro xd_pushslot old
    sub w8, w8, 1
    and w8, w8, 7
    lsr w10, w15, w8
    tbnz w10, 0, \old
    add x12, x17, w8, uxtw 4
    mov w10, 1
    lsl w10, w10, w8
    orr w15, w15, w10
.endm
.macro xd_push_done
    strb w15, [_cpu, CPU_x87_valid]
    strb w8, [_cpu, CPU_x87_top]
    mov w10, XD_C1_0
    xd_lazy w10
.endm
# The memory operand at x9 as a double in \d, exactly, or \old. Clobbers x5, x6.
.macro xd_ldm kind, d, old
    .ifc \kind,f32
        ldr w5, [x9]
        ubfx w6, w5, 23, 8
        sub w6, w6, 1
        cmp w6, 253
        b.ls .Lxm\@
        lsl w6, w5, 1
        cbnz w6, \old
.Lxm\@:
        fmov s\d, w5
        fcvt d\d, s\d
    .endif
    .ifc \kind,f64
        ldr x5, [x9]
        ubfx x6, x5, 52, 11
        sub w6, w6, XD_LO
        cmp w6, XD_SPAN
        b.ls .Lxm\@
        lsl x6, x5, 1
        cbnz x6, \old
.Lxm\@:
        fmov d\d, x5
    .endif
    .ifc \kind,i16
        ldrsh x5, [x9]
        scvtf d\d, x5
    .endif
    .ifc \kind,i32
        ldrsw x5, [x9]
        scvtf d\d, x5
    .endif
    .ifc \kind,i64
        ldr x5, [x9]
        mov x6, (1 << 53)
        add x6, x5, x6
        lsr x6, x6, 54
        cbnz x6, \old
        scvtf d\d, x5
    .endif
.endm
# \d zero or a normal of \lo..\lo + \span, or \slow. Clobbers x5, x6.
.macro xd_inrange d, lo, span, slow
    fmov x5, \d
    ubfx x6, x5, 52, 11
    sub w6, w6, \lo
    cmp w6, \span
    b.ls .Lxr\@
    lsl x6, x5, 1
    cbnz x6, \slow
.Lxr\@:
.endm
.macro xd_op1 op, old
    .ifc \op,add
        fadd d2, d0, d1
        .set xd_opn, 0
    .endif
    .ifc \op,sub
        fsub d2, d0, d1
        .set xd_opn, 1
    .endif
    .ifc \op,subr
        fsub d2, d1, d0
        .set xd_opn, 2
    .endif
    .ifc \op,mul
        fmul d2, d0, d1
        .set xd_opn, 3
    .endif
    .ifc \op,div
        fcmp d1, 0.0
        b.eq \old
        fdiv d2, d0, d1
        .set xd_opn, 4
    .endif
    .ifc \op,divr
        fcmp d0, 0.0
        b.eq \old
        fdiv d2, d1, d0
        .set xd_opn, 5
    .endif
    .ifc \op,sqrt
        fsqrt d2, d0
        .set xd_opn, 6
    .endif
.endm
# *x12 = d0 op d1, by the precision in w16, and the operands kept for C1. A
# single is the double rounded again, which is RN24 of the exact result when
# both operands are singles (53 >= 2 * 24 + 2); the exact result must be in
# a normal single's range. xd_arith_cold is the rest of it, out of the way.
.macro xd_arith op, id
    tbz w16, XD_DBL, .Lxs_\id
    xd_op1 \op, .Lxo_\id
    xd_inrange d2, XD_LO, XD_SPAN, .Lxo_\id
    mov w6, (XD_OP + xd_opn)
.Lxd_\id:
    str d2, [x12]
    str d0, [_cpu, CPU_x87_rec]
    str d1, [_cpu, CPU_x87_rec + 8]
    xd_lazy w6
.endm
.macro xd_arith_cold op, id
.Lxs_\id:
    tbz w16, XD_SGL, .Lxo_\id
    fmov x5, d0
    fmov x6, d1
    orr x5, x5, x6
    tst x5, 0x1fffffff
    b.ne .Lxo_\id
    xd_op1 \op, .Lxo_\id
    xd_inrange d2, XD_SGL_LO, XD_SGL_SPAN, .Lxo_\id
    fcvt s2, d2
    fcvt d2, s2
    mov w6, (XD_OP + XD_SGLOP + xd_opn)
    b .Lxd_\id
.endm

# A fast path is .Lxa_ID (from its start) ... and leaves for .Lxu_ID, not
# armed; .Lxp_ID, an operand in 80 bits; or .Lxo_ID, the 80-bit way, which
# must follow. The first two start it again if they changed anything.
# x3, x9 (a memory operand) and x19 are kept.
.macro xd_begin id
.Lxa_\id:
    ldrb w16, [_cpu, CPU_x87_mode]
    tbz w16, XD_ARMED, .Lxu_\id
    xd_stack
.endm
.macro xd_otherwise id
.Lxu_\id:
    tst w16, ((1 << XD_DBL) | (1 << XD_SGL))
    b.eq .Lxo_\id
    bl x87_arm
    cbnz w0, .Lxa_\id
    b .Lxo_\id
.Lxp_\id:
    bl x87_promote
    cbnz w0, .Lxa_\id
.Lxo_\id:
.endm

# C0, C2 and C3 (and C1, clear) from d0 against d1.
.macro xd_compare
    fcmp d0, d1
    ldrh w5, [_cpu, CPU_fsw]
    cset w10, mi
    cset w11, eq
    mov w6, X87_CC
    bic w5, w5, w6
    orr w5, w5, w10, lsl 8
    orr w5, w5, w11, lsl 14
    strh w5, [_cpu, CPU_fsw]
    mov w10, XD_C1_KEPT
    xd_lazy w10
.endm

# A store's conversions: d0 -> x0 or w0, and in w7 bit 0 whether it was
# rounded away from zero, with bit 31 set to say the store was done here.
.macro xd_up a, b
    fabs d4, \a
    fabs d3, \b
    fcmp d3, d4
    cset w7, gt
    orr w7, w7, 0x80000000
.endm
.macro xdc_f64 old
    fmov x0, d0
    mov w7, 0x80000000
.endm
.macro xdc_f32 old
    tst w16, ((1 << XD_DBL) | (1 << XD_SGL))
    b.eq \old                       // (rounding to nearest)
    xd_inrange d0, XD_SGL_LO, XD_SGL_SPAN, \old
    fcvt s1, d0
    fcvt d2, s1
    xd_up d0, d2
    fmov w0, s1
.endm
.macro xdc_toint bits, trunc, old
    .if \trunc == 0
        ldrh w5, [_cpu, CPU_fcw]
        ubfx w5, w5, 10, 2
    .endif
    fmov x6, d0
    ubfx x6, x6, 52, 11
    cmp w6, (1023 + 62)
    b.hi \old
    .if \trunc
        fcvtzs x0, d0
    .else
        fcvtns x0, d0
        cbz w5, .Lxti\@
        cmp w5, 3
        b.ne \old
        fcvtzs x0, d0
.Lxti\@:
    .endif
    .if \bits == 32
        cmp x0, w0, sxtw
        b.ne \old
    .endif
    .if \bits == 16
        cmp x0, w0, sxth
        b.ne \old
    .endif
    scvtf d2, x0
    xd_up d0, d2
.endm
.macro xdc_i16 old
    xdc_toint 16, 0, \old
.endm
.macro xdc_i32 old
    xdc_toint 32, 0, \old
.endm
.macro xdc_i64 old
    xdc_toint 64, 0, \old
.endm
.macro xdc_tt16 old
    xdc_toint 16, 1, \old
.endm
.macro xdc_tt32 old
    xdc_toint 32, 1, \old
.endm
.macro xdc_tt64 old
    xdc_toint 64, 1, \old
.endm
