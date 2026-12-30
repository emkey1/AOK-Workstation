# Part of math.S, which #includes it here: SSE floating point exact to x86, its
# conversions, and PCMPESTRI and its siblings. Not assembled on its own: the
# pieces share math.S's macros, defined as it goes, and its AMD64_NF switch, so
# they are assembled in order as one file into libish_emu_math.

# ===========================================================================
# SSE/SSE2/SSE3 floating point for the amd64 guest, exact to x86
# (math.S amd64_xf_*): ADD SUB MUL DIV MIN MAX SQRT CMPcc (U)COMIS ADDSUB
# HADD HSUB, packed (ps/pd) and scalar (ss/sd), register and memory sources.
#
# The host does the arithmetic under MXCSR's rounding mode (emu/fpenv.c puts
# it on FPCR, with FZ off for amd64) and its IE ZE OE UE PE flags fold into
# MXCSR. What x86 does differently is done here, in the integer domain so it
# raises nothing itself:
#  - DAZ: denormal operands become signed zeros first; without DAZ a lane
#    with a denormal operand raises DE -- unless the lane has a NaN operand,
#    or (DIV) a zero divisor, or (SQRT) a negative operand: those exceptions
#    come first and DE is not reported.
#  - FTZ: a denormal result becomes a signed zero, raising UE and PE.
#  - NaNs: a NaN result is the first operand's NaN, quieted, else the
#    second's, else the default NaN -- which on x86 is negative (0xffc00000,
#    0xfff8...), where aarch64's is positive.
#  - MIN/MAX: a < b ? a : b (a > b for MAX) -- the second operand when
#    either is a NaN or both are zeros, as a signalling compare.
# Scalar forms compute lane 0 alone (so no other lane raises a flag) and
# keep the rest of the destination.
#
# v0 = the first (destination) operand, v1 = the second; v4/v5 = the same
# after DAZ; v2 = the result; v7 = the active lanes; v16 exponent mask, v17
# mantissa mask, v19 quiet bit; v3 v6 v18 scratch. x14 = &xmm[dst]; the
# bodies use x9 x11 x12 w15-w17 and leave x10 and x14.
# Gadgets: _r [src (0-3) | dst (4-7) | imm (8-15)], gret 1;
#          _m [meta][disp][next_ip][imm], dst in meta 8-11, gret 4.
# ===========================================================================

.macro xf_consts t
.ifc \t,s
    mov  w9, 0x7f800000
    dup  v16.4s, w9
    mov  w9, 0x7fffff
    dup  v17.4s, w9
    mov  w9, 0x400000
    dup  v19.4s, w9
.else
    mov  x9, 0x7ff0000000000000
    dup  v16.2d, x9
    mov  x9, 0xfffffffffffff
    dup  v17.2d, x9
    mov  x9, 0x8000000000000
    dup  v19.2d, x9
.endif
.endm

.macro xf_lanes t, p                    /* v7: the lanes the op writes */
.if \p
    movi v7.16b, 0xff
.else
  .ifc \t,s
    movi d7, 0x00000000ffffffff
  .else
    movi d7, 0xffffffffffffffff
  .endif
.endif
.endm

.macro xf_denorm m, x, a, tmp           /* exponent 0, mantissa not */
    cmtst \tmp\().\a, \x\().\a, v16.\a
    cmtst \m\().\a, \x\().\a, v17.\a
    bic  \m\().16b, \m\().16b, \tmp\().16b
.endm

.macro xf_isnan m, x, a                 /* |x| above infinity */
    shl  \m\().\a, \x\().\a, 1
    ushr \m\().\a, \m\().\a, 1
    cmhi \m\().\a, \m\().\a, v16.\a
.endm

.macro xf_any m, label                  /* branch if no byte of \m is set */
    umaxv b18, \m\().16b
    fmov w11, s18
    cbz  w11, \label
.endm

# Both operands: DAZ, or DE. excl 1 = DIV (a zero divisor comes first).
.macro xf_pre2 a, excl
    mov  v4.16b, v0.16b
    mov  v5.16b, v1.16b
    xf_denorm v3, v0, \a, v2
    xf_denorm v6, v1, \a, v2
    orr  v2.16b, v3.16b, v6.16b
    and  v2.16b, v2.16b, v7.16b
    xf_any v2, .Lxp2_done_\@
    ldr  w9, [_cpu, CPU_mxcsr]
    tbz  w9, 6, .Lxp2_de_\@
    orr  v18.16b, v16.16b, v17.16b      /* DAZ: signed zeros */
    and  v3.16b, v3.16b, v18.16b
    and  v6.16b, v6.16b, v18.16b
    bic  v4.16b, v4.16b, v3.16b
    bic  v5.16b, v5.16b, v6.16b
    b    .Lxp2_done_\@
.Lxp2_de_\@:
    xf_isnan v3, v0, \a
    xf_isnan v6, v1, \a
    orr  v3.16b, v3.16b, v6.16b
    bic  v2.16b, v2.16b, v3.16b
.if \excl == 1
    shl  v6.\a, v1.\a, 1
    cmeq v6.\a, v6.\a, 0
    bic  v2.16b, v2.16b, v6.16b
.endif
    xf_any v2, .Lxp2_done_\@
    orr  w9, w9, 2
    str  w9, [_cpu, CPU_mxcsr]
.Lxp2_done_\@:
.endm

# The second operand only (SQRT): a negative one is invalid first.
.macro xf_pre1 a
    mov  v5.16b, v1.16b
    xf_denorm v6, v1, \a, v2
    and  v2.16b, v6.16b, v7.16b
    xf_any v2, .Lxp1_done_\@
    ldr  w9, [_cpu, CPU_mxcsr]
    tbz  w9, 6, .Lxp1_de_\@
    orr  v18.16b, v16.16b, v17.16b
    and  v6.16b, v6.16b, v18.16b
    bic  v5.16b, v5.16b, v6.16b
    b    .Lxp1_done_\@
.Lxp1_de_\@:
    cmlt v3.\a, v1.\a, 0
    bic  v2.16b, v2.16b, v3.16b
    xf_any v2, .Lxp1_done_\@
    orr  w9, w9, 2
    str  w9, [_cpu, CPU_mxcsr]
.Lxp1_done_\@:
.endm

.macro xf_ftz a                         /* FTZ: denormal results -> signed zeros, UE PE */
    ldr  w9, [_cpu, CPU_mxcsr]
    tbz  w9, 15, .Lxz_done_\@
    xf_denorm v3, v2, \a, v6
    and  v3.16b, v3.16b, v7.16b
    xf_any v3, .Lxz_done_\@
    orr  v18.16b, v16.16b, v17.16b
    and  v3.16b, v3.16b, v18.16b
    bic  v2.16b, v2.16b, v3.16b
    orr  w9, w9, 0x30
    str  w9, [_cpu, CPU_mxcsr]
.Lxz_done_\@:
.endm

.macro xf_minnorm m, x, t               /* lanes that are exactly +-the smallest normal */
.ifc \t,s
    mov  w9, 0x7fffffff
    dup  \m\().4s, w9
    and  \m\().16b, \x\().16b, \m\().16b
    mov  w9, 0x00800000
    dup  v31.4s, w9
    cmeq \m\().4s, \m\().4s, v31.4s
.else
    mov  x9, 0x7fffffffffffffff
    dup  \m\().2d, x9
    and  \m\().16b, \x\().16b, \m\().16b
    mov  x9, 0x0010000000000000
    dup  v31.2d, x9
    cmeq \m\().2d, \m\().2d, v31.2d
.endif
.endm
.macro xf_pow2 m, t, e                  /* every lane 2^\e */
.ifc \t,s
    mov  w9, ((\e + 127) << 23)
    dup  \m\().4s, w9
.else
    mov  x9, ((\e + 1023) << 52)
    dup  \m\().2d, x9
.endif
.endm
.macro xf_lanebits_sign m, t             /* every lane's sign bit. Clobbers x15 (not x9: */
.ifc \t,s                                /* both callers hold MXCSR there) */
    movi \m\().4s, 0x80, lsl 24
.else
    mov  x15, 0x8000000000000000
    dup  \m\().2d, x15
.endif
.endm

# Tininess: x86 decides it after rounding (to the precision, the exponent
# unbounded), the host before. They differ only where the result came out
# exactly +-the smallest normal (v21, of the lanes v7). The tail: x17 holds
# the op's FPSR, x16 the FPSR before it, v22 the candidates x86 has tiny, and
# x9 the other lanes' UFC; rebuild UFC from those and flush the tiny ones
# under FTZ (the sign kept, UE PE).
.macro xf_tiny_tail t, a, ftz=1
    and  x15, x16, 8
    orr  x9, x9, x15                     /* or from before the op */
    bic  x17, x17, 8
    orr  x17, x17, x9
    umaxv b31, v22.16b
    fmov w15, s31
    cbz  w15, 1f
    orr  x17, x17, 8                     /* a candidate x86 has tiny */
.if \ftz
    ldr  w9, [_cpu, CPU_mxcsr]
    tbz  w9, 15, 1f
    xf_lanebits_sign v3, \t
    and  v3.16b, v3.16b, v22.16b
    and  v3.16b, v3.16b, v2.16b
    bic  v2.16b, v2.16b, v22.16b
    orr  v2.16b, v2.16b, v3.16b
    orr  w9, w9, 0x30
    str  w9, [_cpu, CPU_mxcsr]
.endif
1:  msr  fpsr, x17
.endm
.macro xf_tiny_test t, a                 /* v22: v21's lanes whose v28 (scaled by 2^64) is tiny */
    fabs v28.\a, v28.\a
.ifc \t,s
    xf_pow2 v30, s, -62
.else
    xf_pow2 v30, d, -958
.endif
    fcmgt v22.\a, v30.\a, v28.\a
    and  v22.16b, v22.16b, v21.16b
.endm

# MUL/DIV of v4, v5 into v2 (x16: FPSR before the op): redo the candidates
# with an operand scaled by 2^64 -- exact, the result normal, so rounded as
# unbounded -- and the op again with them zeroed for the other lanes' UFC.
# Clobbers v20-v31, x9, x15-x17.
.macro xf_tiny op, t, a, p
    xf_minnorm v21, v2, \t
    and  v21.16b, v21.16b, v7.16b
    xf_any v21, .Lxt_done\@
    mrs  x17, fpsr
    xf_pow2 v30, \t, 64
.ifc \op,fmul                            /* scale the smaller */
    fabs v27.\a, v4.\a
    fabs v31.\a, v5.\a
    fcmge v29.\a, v31.\a, v27.\a
    fmul v27.\a, v4.\a, v30.\a
    fmul v28.\a, v5.\a, v30.\a
    bsl  v29.16b, v27.16b, v4.16b
    mov  v27.16b, v5.16b
    fabs v31.\a, v4.\a
    fabs v26.\a, v5.\a
    fcmge v31.\a, v26.\a, v31.\a
    bif  v27.16b, v28.16b, v31.16b
    fmul v28.\a, v29.\a, v27.\a
.else                                    /* the dividend */
    fmul v29.\a, v4.\a, v30.\a
    fdiv v28.\a, v29.\a, v5.\a
.endif
    xf_tiny_test \t, \a
    mov  x9, 0
.if \p
    bic  v27.16b, v4.16b, v21.16b
    bic  v28.16b, v5.16b, v21.16b
    msr  fpsr, xzr
    \op v27.\a, v27.\a, v28.\a
    mrs  x9, fpsr
    and  x9, x9, 8
.endif
    xf_tiny_tail \t, \a
.Lxt_done\@:
.endm

# CVTPD2PS/CVTSD2SS of v5 into v2's singles (v7 their lanes).
.macro xf_tiny_cvt p
    xf_minnorm v21, v2, s
    and  v21.16b, v21.16b, v7.16b
    xf_any v21, .Lxtc_done\@
    mrs  x17, fpsr
    xf_pow2 v30, d, 64
    fmul v29.2d, v5.2d, v30.2d
    fcvtn v28.2s, v29.2d
    xf_tiny_test s, 4s
    mov  x9, 0
.if \p
    sxtl v27.2d, v21.2s
    bic  v27.16b, v5.16b, v27.16b
    msr  fpsr, xzr
    fcvtn v28.2s, v27.2d
    mrs  x9, fpsr
    and  x9, x9, 8
.endif
    xf_tiny_tail s, 4s
.Lxtc_done\@:
.endm

.macro xf_defnan t                      /* v18: x86's default NaN */
.ifc \t,s
    mov  w9, 0xffc00000
    dup  v18.4s, w9
.else
    mov  x9, 0xfff8000000000000
    dup  v18.2d, x9
.endif
.endm

# A NaN result: the first operand's NaN (quieted), else the second's, else
# the default NaN. n = 2 (v0, v1) or 1 (v1).
.macro xf_nanfix t, a, n
    xf_isnan v3, v2, \a
    and  v3.16b, v3.16b, v7.16b
    xf_any v3, .Lxn_done_\@
    xf_defnan \t
    xf_isnan v5, v1, \a
    orr  v6.16b, v1.16b, v19.16b
    bsl  v5.16b, v6.16b, v18.16b
.if \n == 2
    xf_isnan v4, v0, \a
    orr  v6.16b, v0.16b, v19.16b
    bsl  v4.16b, v6.16b, v5.16b
    bit  v2.16b, v4.16b, v3.16b
.else
    bit  v2.16b, v5.16b, v3.16b
.endif
.Lxn_done_\@:
.endm

.macro xf_merge t, p                    /* the result into v2, whole */
.if \p == 0
    mov  v0.\t[0], v2.\t[0]
    mov  v2.16b, v0.16b
.endif
.endm

# MUL/DIV: v20 = the active lanes whose result could round to exactly
# +-the smallest normal, the only ones xf_tiny has work for -- decided from
# the exponent fields beforehand, so that the common case never reads FPSR.
# A product's exponent is ea + eb - bias, plus 0 or 1; a quotient's ea - eb
# + bias, minus 0 or 1. The result rounds to the smallest normal only from
# exponent emin - 1 or emin, so ea + eb - bias (ea - eb + bias) is within
# +-1 of 0: within +-2 is taken. A lane with a denormal operand (field 0,
# not zero: its exponent is not its field) is taken too.
.macro xf_tiny_window op, t, a
.ifc \t,s
    shl  v20.4s, v0.4s, 1
    ushr v20.4s, v20.4s, 24              /* ea */
    shl  v21.4s, v1.4s, 1
    ushr v21.4s, v21.4s, 24              /* eb */
  .ifc \op,fmul
    add  v22.4s, v20.4s, v21.4s
    mvni v23.4s, 124                     /* 2 - bias, as -125 */
  .else
    sub  v22.4s, v20.4s, v21.4s
    movi v23.4s, 129                     /* bias + 2 */
  .endif
    add  v22.4s, v22.4s, v23.4s
    movi v23.4s, 4
    cmhi v22.4s, v22.4s, v23.4s
    mvn  v22.16b, v22.16b                /* in the window */
    shl  v24.4s, v0.4s, 1
    shl  v25.4s, v1.4s, 1
    cmeq v20.4s, v20.4s, 0
    cmeq v21.4s, v21.4s, 0
    cmtst v24.4s, v24.4s, v24.4s
    cmtst v25.4s, v25.4s, v25.4s
.else
    shl  v20.2d, v0.2d, 1
    ushr v20.2d, v20.2d, 53
    shl  v21.2d, v1.2d, 1
    ushr v21.2d, v21.2d, 53
  .ifc \op,fmul
    add  v22.2d, v20.2d, v21.2d
    mov  x9, -1021                       /* 2 - bias */
  .else
    sub  v22.2d, v20.2d, v21.2d
    mov  x9, 1025                        /* bias + 2 */
  .endif
    dup  v23.2d, x9
    add  v22.2d, v22.2d, v23.2d
    mov  x9, 4
    dup  v23.2d, x9
    cmhi v22.2d, v22.2d, v23.2d
    mvn  v22.16b, v22.16b
    shl  v24.2d, v0.2d, 1
    shl  v25.2d, v1.2d, 1
    cmeq v20.2d, v20.2d, 0
    cmeq v21.2d, v21.2d, 0
    cmtst v24.2d, v24.2d, v24.2d
    cmtst v25.2d, v25.2d, v25.2d
.endif
    and  v20.16b, v20.16b, v24.16b       /* a denormal operand */
    and  v21.16b, v21.16b, v25.16b
    orr  v20.16b, v20.16b, v21.16b
    orr  v20.16b, v20.16b, v22.16b
    and  v20.16b, v20.16b, v7.16b
.endm

# ---- bodies (v0, v1 loaded; result v2) ----
# FPSR holds the guest's live MXCSR flags, and reading it waits for every FP
# op in flight, so each read chains an op to the one before it. ADD and SUB
# never need it; MUL and DIV only for xf_tiny, and only in its window.
.macro xf_arith_op op, t, a, p
.if \p
    \op  v2.\a, v4.\a, v5.\a
.else
    \op  \t\()2, \t\()4, \t\()5
.endif
.endm
.macro xf_op_tiny op, t, a, p          /* MUL/DIV, xf_tiny only in its window */
    xf_tiny_window \op, \t, \a
    xf_any v20, .Lxw_fast\@
    mrs  x16, fpsr
    xf_arith_op \op, \t, \a, \p
    xf_tiny \op, \t, \a, \p
    b    .Lxw_done\@
.Lxw_fast\@:
    xf_arith_op \op, \t, \a, \p
.Lxw_done\@:
.endm
.macro xf_body_arith op, t, a, p, excl
    xf_consts \t
    xf_lanes \t, \p
    xf_pre2 \a, \excl
.ifc \op,fmul
    xf_op_tiny \op, \t, \a, \p
.else
  .ifc \op,fdiv
    xf_op_tiny \op, \t, \a, \p
  .else
    xf_arith_op \op, \t, \a, \p
  .endif
.endif
    xf_ftz \a
    xf_nanfix \t, \a, 2
    xf_merge \t, \p
.endm

.macro xf_body_minmax max, t, a, p
    xf_consts \t
    xf_lanes \t, \p
    xf_pre2 \a, 0
.if \p
  .if \max
    fcmgt v3.\a, v4.\a, v5.\a
  .else
    fcmgt v3.\a, v5.\a, v4.\a
  .endif
.else
  .if \max
    fcmgt \t\()3, \t\()4, \t\()5
  .else
    fcmgt \t\()3, \t\()5, \t\()4
  .endif
.endif
    bsl  v3.16b, v4.16b, v5.16b
    mov  v2.16b, v3.16b
    xf_merge \t, \p
.endm

.macro xf_body_sqrt t, a, p
    xf_consts \t
    xf_lanes \t, \p
    xf_pre1 \a
.if \p
    fsqrt v2.\a, v5.\a
.else
    fsqrt \t\()2, \t\()5
.endif
    xf_nanfix \t, \a, 1
    xf_merge \t, \p
.endm

# CMPcc: imm in w12 (0-7): EQ LT LE UNORD NEQ NLT NLE ORD. EQ/UNORD/NEQ/ORD
# are quiet (IE for an SNaN), LT/LE/NLT/NLE signalling (IE for any NaN).
.macro xf_body_cmp t, a, p
    xf_consts \t
    xf_lanes \t, \p
    xf_pre2 \a, 0
    and  w12, w12, 7
    cmp  w12, 4
    b.lo 1f
    sub  w12, w12, 4
    mov  w15, 1                          /* NEQ NLT NLE ORD: the complements */
    b    2f
1:  mov  w15, 0
2:  cbz  w12, 10f
    cmp  w12, 1
    b.eq 11f
    cmp  w12, 2
    b.eq 12f
.if \p                                   /* UNORD / ORD */
    fcmeq v2.\a, v4.\a, v4.\a
    fcmeq v3.\a, v5.\a, v5.\a
.else
    fcmeq \t\()2, \t\()4, \t\()4
    fcmeq \t\()3, \t\()5, \t\()5
.endif
    and  v2.16b, v2.16b, v3.16b
    eor  w15, w15, 1                     /* UNORD is the complement of ORD */
    b    13f
10:
.if \p
    fcmeq v2.\a, v4.\a, v5.\a
.else
    fcmeq \t\()2, \t\()4, \t\()5
.endif
    b    13f
11:
.if \p
    fcmgt v2.\a, v5.\a, v4.\a
.else
    fcmgt \t\()2, \t\()5, \t\()4
.endif
    b    13f
12:
.if \p
    fcmge v2.\a, v5.\a, v4.\a
.else
    fcmge \t\()2, \t\()5, \t\()4
.endif
13: cbz  w15, 14f
    mvn  v2.16b, v2.16b
14: xf_merge \t, \p
.endm

# ADDSUB: the even lanes subtract (as an add of the negated second operand:
# the same rounding and zero signs; the NaN fix sees the original).
.macro xf_body_addsub t, a
    xf_consts \t
    xf_lanes \t, 1
    xf_pre2 \a, 0
.ifc \t,s
    mov  x9, 0x80000000
    dup  v3.2d, x9
.else
    mov  x9, 0x8000000000000000
    fmov d3, x9
.endif
    eor  v5.16b, v5.16b, v3.16b
    fadd v2.\a, v4.\a, v5.\a
    xf_ftz \a
    xf_nanfix \t, \a, 2
.endm

# HADD / HSUB: the pairs of each operand, regrouped into first (the lower
# element) and second (the upper) operands: r = lo + hi, lo - hi. The lower
# is the first operand for the NaN choice too (hardware: an AMD Ryzen).
.macro xf_body_hadd sub, t, a
    uzp1 v2.\a, v0.\a, v1.\a             /* lo elements */
    uzp2 v3.\a, v0.\a, v1.\a             /* hi elements */
    mov  v0.16b, v2.16b
    mov  v1.16b, v3.16b
.if \sub
    xf_body_arith fsub, \t, \a, 1, 0
.else
    xf_body_arith fadd, \t, \a, 1, 0
.endif
.endm

# ---- the gadget frames ----
.macro xf_frame_r name
.gadget amd64_xf_\name\()_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx w12, w8, 8, 8
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x14, x11, x10, lsl 4
    ldr  q0, [x14]
    ldr  q1, [x9]
.endm
.macro xf_frame_m name, vb
.gadget amd64_xf_\name\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep \vb, xf_\name\()_m
.if \vb == 16
    ldr  q1, [x9]
.elseif \vb == 8
    ldr  d1, [x9]
.else
    ldr  s1, [x9]
.endif
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    ldr  w12, [_ip, 24]
.endm

.macro amd64_xf name, body, t, a, p, arg1=0, arg2=0
    xf_frame_r \name
.ifc \body,arith
    xf_body_arith \arg1, \t, \a, \p, \arg2
.endif
.ifc \body,minmax
    xf_body_minmax \arg1, \t, \a, \p
.endif
.ifc \body,sqrt
    xf_body_sqrt \t, \a, \p
.endif
.ifc \body,cmp
    xf_body_cmp \t, \a, \p
.endif
.ifc \body,addsub
    xf_body_addsub \t, \a
.endif
.ifc \body,hadd
    xf_body_hadd \arg1, \t, \a
.endif
    str  q2, [x14]
    gret_nomem 1
.if \p
    xf_frame_m \name, 16
.else
  .ifc \t,s
    xf_frame_m \name, 4
  .else
    xf_frame_m \name, 8
  .endif
.endif
.ifc \body,arith
    xf_body_arith \arg1, \t, \a, \p, \arg2
.endif
.ifc \body,minmax
    xf_body_minmax \arg1, \t, \a, \p
.endif
.ifc \body,sqrt
    xf_body_sqrt \t, \a, \p
.endif
.ifc \body,cmp
    xf_body_cmp \t, \a, \p
.endif
.ifc \body,addsub
    xf_body_addsub \t, \a
.endif
.ifc \body,hadd
    xf_body_hadd \arg1, \t, \a
.endif
    str  q2, [x14]
    gret 4
.if \p
    amd64_vread_bullshit 16, xf_\name\()_m
.else
  .ifc \t,s
    amd64_vread_bullshit 4, xf_\name\()_m
  .else
    amd64_vread_bullshit 8, xf_\name\()_m
  .endif
.endif
.endm

.irp op, add, sub, mul, div
  .ifc \op,div
    amd64_xf \op\()ps, arith, s, 4s, 1, fdiv, 1
    amd64_xf \op\()pd, arith, d, 2d, 1, fdiv, 1
    amd64_xf \op\()ss, arith, s, 4s, 0, fdiv, 1
    amd64_xf \op\()sd, arith, d, 2d, 0, fdiv, 1
  .else
    amd64_xf \op\()ps, arith, s, 4s, 1, f\op, 0
    amd64_xf \op\()pd, arith, d, 2d, 1, f\op, 0
    amd64_xf \op\()ss, arith, s, 4s, 0, f\op, 0
    amd64_xf \op\()sd, arith, d, 2d, 0, f\op, 0
  .endif
.endr
# Two scalar ADD/SUB/MUL SS (or SD) in a row as one gadget (the i386 and amd64
# front ends' pair fusion, jit/gen.c gen_xf_pair): the first op whole, its
# result stored, then the second op whole -- two roundings and both ops'
# flags, exactly the pair, one dispatch fewer. The second is a register form;
# the first a register form (_rr: [s1 | d1<<4 | s2<<8 | d2<<12], gret 1) or
# amd64's memory-source form (_mr: [meta][disp][next_ip][imm][s2 | d2<<4],
# gret 5, as amd64_xf_*_m and then the second's word; a fault in its load
# comes before either op has changed anything, at the first one's rip). On
# i386 a memory source is a load into xmm15 and then the register form, so
# _rr covers it.
# When the second reads the first's destination, it takes the result from v2
# instead of loading it back: a load of a q register just stored, in the same
# gadget, waits on the store (dependent pairs ran 45% slower that way). fw:
# 0 neither, 1 the source is d1, 2 the destination is d1, 3 both (the front
# end knows which, and picks the gadget).

# The second op: x8 = [s2 | d2<<4] (above bit 7 ignored), v2 = d1's new value.
# p = 1 for a packed op.
.macro xf_pair_second op, t, a, fw, p=0
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x14, x11, x10, lsl 4
.if \fw & 2
    mov  v0.16b, v2.16b
.else
    ldr  q0, [x14]
.endif
.if \fw & 1
    mov  v1.16b, v2.16b
.else
    ldr  q1, [x9]
.endif
    xf_body_arith \op, \t, \a, \p, 0
    str  q2, [x14]
.endm
.macro amd64_xf_pair op1, op2, t, a, fw
.gadget amd64_xf_\op1\()\op2\()s\t\()_rr\fw
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x14, x11, x10, lsl 4
    ldr  q0, [x14]
    ldr  q1, [x9]
    xf_body_arith f\op1, \t, \a, 0, 0
    str  q2, [x14]
    lsr  x8, x8, 8
    xf_pair_second f\op2, \t, \a, \fw
    gret_nomem 1
.endm
.macro amd64_xf_pair_m op1, op2, t, a, fw, vb
.gadget amd64_xf_\op1\()\op2\()s\t\()_mr\fw
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep \vb, xf_\op1\()\op2\()s\t\()_mr\fw
.if \vb == 8
    ldr  d1, [x9]
.else
    ldr  s1, [x9]
.endif
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    xf_body_arith f\op1, \t, \a, 0, 0
    str  q2, [x14]
    ldr  x8, [_ip, 32]
    xf_pair_second f\op2, \t, \a, \fw
    gret 5
    amd64_vread_bullshit \vb, xf_\op1\()\op2\()s\t\()_mr\fw
.endm
# amd64 code that works on float pairs clears the upper half with a register
# MOVQ around each packed op (gcc: movq %xmm0,%xmm0; mulps %xmm2,%xmm0; movq
# %xmm0,%xmm0; addps ...), so those pairs are one gadget too (gen_xf_pair):
#  amd64_xf_zq_<op>p{s,d}_rr<fw>: MOVQ xmm, xmm (the low quadword, the high
#    one zeroed), then the packed op: [sm | dm<<4 | s2<<8 | d2<<12], gret 1.
#  amd64_xf_lq_<op>p{s,d}_mr<fw>: MOVQ xmm, m64 (amd64_xm_load64z), then the
#    packed op: [meta][disp][next_ip][s2 | d2<<4], gret 4. A fault in the load
#    comes before either has changed anything, at the MOVQ's rip.
#  amd64_xf_<op>p{s,d}_zq_rr<z>: the packed op, then MOVQ: [s1 | d1<<4 | sm<<8
#    | dm<<12], gret 1; z = 1 when the MOVQ reads the op's destination.
# fw as for the scalar pairs, against the MOVQ's destination.
.macro amd64_xf_zq op, t, a, fw
.gadget amd64_xf_zq_\op\()p\t\()_rr\fw
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x14, x11, x10, lsl 4
    ldr  d2, [x9]
    str  q2, [x14]
    lsr  x8, x8, 8
    xf_pair_second f\op, \t, \a, \fw, 1
    gret_nomem 1
.endm
.macro amd64_xf_lq op, t, a, fw
.gadget amd64_xf_lq_\op\()p\t\()_mr\fw
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 8, xf_lq_\op\()p\t\()_mr\fw
    ldr  d2, [x9]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    str  q2, [x14]
    ldr  x8, [_ip, 24]
    xf_pair_second f\op, \t, \a, \fw, 1
    gret 4
    amd64_vread_bullshit 8, xf_lq_\op\()p\t\()_mr\fw
.endm
.macro amd64_xf_pzq op, t, a, z
.gadget amd64_xf_\op\()p\t\()_zq_rr\z
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x14, x11, x10, lsl 4
    ldr  q0, [x14]
    ldr  q1, [x9]
    xf_body_arith f\op, \t, \a, 1, 0
    str  q2, [x14]
    ubfx x9, x8, 8, 4
    ubfx x10, x8, 12, 4
    add  x11, _cpu, CPU_xmm
    add  x10, x11, x10, lsl 4
.if \z
    fmov d0, d2
.else
    add  x9, x11, x9, lsl 4
    ldr  d0, [x9]
.endif
    str  q0, [x10]
    gret_nomem 1
.endm
# A MOVSS/MOVSD load (MOVD/MOVQ from memory too: the same zero-extended
# load) and the scalar add/sub/mul after it as one gadget, or the two scalar
# ops after it as one (gen_xf_pair):
#  amd64_xf_ls_<op>s{s,d}_mr<fw>: amd64_xm_load32z/load64z, then the op:
#    [meta][disp][next_ip][s2 | d2<<4], gret 4.
#  amd64_xf_ls2_<op><op3>s{s,d}_mr<fw><fw3>: then a third, its [s3 | d3<<4]
#    above the second's in the last word.
#  i386_xf_ld_<op>s{s,d}_<fw>: misc.S vec_ld32z/vec_ld64z (an address gadget
#    before it), then the op: [orig_ip][xmm offset][s2 | d2<<4], gret 3.
#  i386_xf_ld2_<op><op3>s{s,d}_<fw><fw3>: the same with a third.
# fw against the loaded register (the three-op forms only 0 and 2: gcc loads
# into the op's destination, and 0, a reload, is right for 1 and 3 too), fw3
# against the second's destination. A fault in the load comes first, at the
# load's ip, before anything has changed.
.macro xf_ld_ops op, t, a, fw, nx, gx
    xf_pair_second f\op, \t, \a, \fw
.ifnb \nx
    lsr  x8, x8, 8
    xf_pair_second f\nx, \t, \a, \gx
.endif
.endm
.macro amd64_xf_ls_g nm, op, t, a, fw, nx, gx
.gadget amd64_xf_\nm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
.ifc \t,s
    amd64_vread_prep 4, xf_\nm
    ldr  s2, [x9]
.else
    amd64_vread_prep 8, xf_\nm
    ldr  d2, [x9]
.endif
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    str  q2, [x14]
    ldr  x8, [_ip, 24]
    xf_ld_ops \op, \t, \a, \fw, \nx, \gx
    gret 4
.ifc \t,s
    amd64_vread_bullshit 4, xf_\nm
.else
    amd64_vread_bullshit 8, xf_\nm
.endif
.endm
.macro i386_xf_ld_g nm, op, t, a, fw, nx, gx
.gadget i386_xf_\nm
.ifc \t,s
    read_prep 32, i386_xf_\nm
    ldr  s2, [_xaddr]
.else
    read_prep 64, i386_xf_\nm
    ldr  d2, [_xaddr]
    dmb  ish                    /* as vec_ld64z */
.endif
    ldrh w8, [_ip, 8]
    add  x14, _cpu, x8
    str  q2, [x14]
    ldr  x8, [_ip, 16]
    xf_ld_ops \op, \t, \a, \fw, \nx, \gx
    gret 3
.ifc \t,s
    read_bullshit 32, i386_xf_\nm
.else
    read_bullshit 64, i386_xf_\nm
.endif
.endm
.macro xf_ld_inst op, fw, nx, gx
.ifb \nx
    amd64_xf_ls_g ls_\op\()ss_mr\fw, \op, s, 4s, \fw
    amd64_xf_ls_g ls_\op\()sd_mr\fw, \op, d, 2d, \fw
    i386_xf_ld_g ld_\op\()ss_\fw, \op, s, 4s, \fw
    i386_xf_ld_g ld_\op\()sd_\fw, \op, d, 2d, \fw
.else
    amd64_xf_ls_g ls2_\op\()\nx\()ss_mr\fw\()\gx, \op, s, 4s, \fw, \nx, \gx
    amd64_xf_ls_g ls2_\op\()\nx\()sd_mr\fw\()\gx, \op, d, 2d, \fw, \nx, \gx
    i386_xf_ld_g ld2_\op\()\nx\()ss_\fw\()\gx, \op, s, 4s, \fw, \nx, \gx
    i386_xf_ld_g ld2_\op\()\nx\()sd_\fw\()\gx, \op, d, 2d, \fw, \nx, \gx
.endif
.endm
.irp op, add, sub, mul
  .irp fw, 0, 1, 2, 3
    xf_ld_inst \op, \fw
  .endr
  .irp nx, add, sub, mul
    .irp fw, 0, 2
      .irp gx, 0, 1, 2, 3
        xf_ld_inst \op, \fw, \nx, \gx
      .endr
    .endr
  .endr
.endr

.irp op, add, sub, mul
  .irp fw, 0, 1, 2, 3
    amd64_xf_zq \op, s, 4s, \fw
    amd64_xf_zq \op, d, 2d, \fw
    amd64_xf_lq \op, s, 4s, \fw
    amd64_xf_lq \op, d, 2d, \fw
  .endr
  .irp z, 0, 1
    amd64_xf_pzq \op, s, 4s, \z
    amd64_xf_pzq \op, d, 2d, \z
  .endr
.endr

.irp fw, 0, 1, 2, 3
  .irp op1, add, sub, mul
    .irp op2, add, sub, mul
      amd64_xf_pair \op1, \op2, s, 4s, \fw
      amd64_xf_pair \op1, \op2, d, 2d, \fw
      amd64_xf_pair_m \op1, \op2, s, 4s, \fw, 4
      amd64_xf_pair_m \op1, \op2, d, 2d, \fw, 8
    .endr
  .endr
.endr

amd64_xf minps, minmax, s, 4s, 1, 0
amd64_xf minpd, minmax, d, 2d, 1, 0
amd64_xf minss, minmax, s, 4s, 0, 0
amd64_xf minsd, minmax, d, 2d, 0, 0
amd64_xf maxps, minmax, s, 4s, 1, 1
amd64_xf maxpd, minmax, d, 2d, 1, 1
amd64_xf maxss, minmax, s, 4s, 0, 1
amd64_xf maxsd, minmax, d, 2d, 0, 1
amd64_xf sqrtps, sqrt, s, 4s, 1
amd64_xf sqrtpd, sqrt, d, 2d, 1
amd64_xf sqrtss, sqrt, s, 4s, 0
amd64_xf sqrtsd, sqrt, d, 2d, 0
amd64_xf cmpps, cmp, s, 4s, 1
amd64_xf cmppd, cmp, d, 2d, 1
amd64_xf cmpss, cmp, s, 4s, 0
amd64_xf cmpsd, cmp, d, 2d, 0
amd64_xf addsubps, addsub, s, 4s, 1
amd64_xf addsubpd, addsub, d, 2d, 1
amd64_xf haddps, hadd, s, 4s, 1, 0
amd64_xf haddpd, hadd, d, 2d, 1, 0
amd64_xf hsubps, hadd, s, 4s, 1, 1
amd64_xf hsubpd, hadd, d, 2d, 1, 1

# ---- conversions, RCP/RSQRT, MOVMSK, the 64-bit-half moves (amd64_xf_*) ----
#
# float -> int: NaN, or a value out of range after rounding, is the integer
# indefinite (0x80000000 / 0x8000...) with IE -- aarch64 saturates and gives
# 0 for a NaN. The range check is made on the rounded value (FRINTI, no
# flags); the conversion then runs on the in-range lanes only, so an invalid
# lane does not also raise PE. DAZ applies; DE does not (x86 raises none).
# float -> float: DAZ, DE, and FTZ on the narrowing ones.

# DE for a denormal source operand (no exclusion), or DAZ.
.macro xf_pre1n a
    mov  v5.16b, v1.16b
    xf_denorm v6, v1, \a, v2
    and  v2.16b, v6.16b, v7.16b
    xf_any v2, .Lxq_done_\@
    ldr  w9, [_cpu, CPU_mxcsr]
    tbz  w9, 6, .Lxq_de_\@
    orr  v18.16b, v16.16b, v17.16b
    and  v6.16b, v6.16b, v18.16b
    bic  v5.16b, v5.16b, v6.16b
    b    .Lxq_done_\@
.Lxq_de_\@:
    orr  w9, w9, 2
    str  w9, [_cpu, CPU_mxcsr]
.Lxq_done_\@:
.endm

# DAZ only (float -> int)
.macro xf_daz a
    mov  v5.16b, v1.16b
    ldr  w9, [_cpu, CPU_mxcsr]
    tbz  w9, 6, .Lxd_done_\@
    xf_denorm v6, v1, \a, v2
    orr  v18.16b, v16.16b, v17.16b
    and  v6.16b, v6.16b, v18.16b
    bic  v5.16b, v5.16b, v6.16b
.Lxd_done_\@:
.endm

# Packed float -> int32 (s: 4 lanes; d: 2 lanes, narrowed into the low half).
# v5 the (DAZ'd) source; out v2. trunc: CVTT. Clobbers v3 v4 v6 v18.
.macro xf_f2i_packed t, a, trunc
.ifc \t,s
    mov  w9, 0x4f000000                  /* 2^31 */
    dup  v4.4s, w9
    mov  w9, 0xcf000000                  /* -2^31 */
    dup  v18.4s, w9
.else
    mov  x9, 0x41e0000000000000
    dup  v4.2d, x9
    mov  x9, 0xc1e0000000000000
    dup  v18.2d, x9
.endif
.if \trunc
    frintz v3.\a, v5.\a
.else
    frinti v3.\a, v5.\a
.endif
    fcmgt v6.\a, v4.\a, v3.\a            /* r < 2^31 (false for a NaN: IE) */
    fcmge v3.\a, v3.\a, v18.\a           /* r >= -2^31 */
    and  v6.16b, v6.16b, v3.16b          /* valid */
    xf_isnan v3, v5, \a
    orr  v3.16b, v3.16b, v6.16b
    mvn  v3.16b, v3.16b                  /* out of range and not a NaN: IE by hand */
    and  v3.16b, v3.16b, v7.16b
    xf_any v3, .Lxfi_ok_\@
    ldr  w9, [_cpu, CPU_mxcsr]
    orr  w9, w9, 1
    str  w9, [_cpu, CPU_mxcsr]
.Lxfi_ok_\@:
    and  v4.16b, v5.16b, v6.16b          /* in-range lanes only (0 elsewhere) */
.if \trunc == 0
    frintx v4.\a, v4.\a
.endif
    fcvtzs v4.\a, v4.\a
.ifc \t,s
    movi v3.4s, 0x80, lsl 24
.else
    mov  x9, 0x80000000                  /* the int32 indefinite, in the half xtn keeps */
    dup  v3.2d, x9
.endif
    bsl  v6.16b, v4.16b, v3.16b
.ifc \t,s
    mov  v2.16b, v6.16b
.else
    xtn  v2.2s, v6.2d                    /* the 64-bit results fit 32 bits; upper half 0 */
.endif
.endm

# Scalar float (lane 0 of v5) -> a GPR (w12/x12): iw 32 or 64.
.macro xf_f2i_scalar t, iw, trunc
.ifc \t,s
  .if \iw == 32
    mov  w9, 0x4f000000
  .else
    mov  w9, 0x5f000000
  .endif
    fmov s4, w9
    eor  w9, w9, 0x80000000
    fmov s18, w9
.else
  .if \iw == 32
    mov  x9, 0x41e0000000000000
  .else
    mov  x9, 0x43e0000000000000
  .endif
    fmov d4, x9
    eor  x9, x9, 0x8000000000000000
    fmov d18, x9
.endif
.if \trunc
    frintz \t\()3, \t\()5
.else
    frinti \t\()3, \t\()5
.endif
    fcmp \t\()3, \t\()3
    b.vs 8f                              /* NaN */
    fcmp \t\()3, \t\()4
    b.ge 7f
    fcmp \t\()3, \t\()18
    b.lt 7f
.if \trunc == 0
    frintx \t\()3, \t\()5
.else
    fmov \t\()3, \t\()5
.endif
.if \iw == 32
    fcvtzs w12, \t\()3
.else
    fcvtzs x12, \t\()3
.endif
    b    9f
7:  ldr  w9, [_cpu, CPU_mxcsr]           /* out of range: IE by hand (not the host's */
    orr  w9, w9, 1                       /* conversion: truncating, it can land in range, */
    str  w9, [_cpu, CPU_mxcsr]           /* inexact, and raise PE) */
    b    6f
8:  fcvtzs w12, \t\()5                   /* a NaN: the host raises IE (result unused) */
6:  mov  x12, 0x8000000000000000
.if \iw == 32
    mov  w12, 0x80000000
.endif
9:
.endm

# xmm -> xmm conversions: [src | dst | -] / [meta][disp][next][-], v0 dst, v1 src
.macro xf_cvt name, vb, body
    xf_frame_r \name
    \body
    str  q2, [x14]
    gret_nomem 1
    xf_frame_m \name, \vb
    \body
    str  q2, [x14]
    gret 4
    amd64_vread_bullshit \vb, xf_\name\()_m
.endm

.macro xfb_cvtps2pd
    xf_consts s
    movi d7, 0xffffffffffffffff          /* the two low singles */
    xf_pre1n 4s
    fcvtl v2.2d, v5.2s
.endm
.macro xf_cvt_window                  /* v20: v7's doubles that could round to +-2^-126 */
    shl  v20.2d, v5.2d, 1
    ushr v20.2d, v20.2d, 53              /* 896 is just below 2^-126 */
    mov  x9, -894
    dup  v21.2d, x9
    add  v20.2d, v20.2d, v21.2d
    mov  x9, 4
    dup  v21.2d, x9
    cmhi v20.2d, v20.2d, v21.2d
    bic  v20.16b, v7.16b, v20.16b
.endm
.macro xfb_cvtpd2ps
    xf_consts d
    movi v7.16b, 0xff
    xf_pre1n 2d
    xf_cvt_window
    xf_any v20, .Lxc_fast\@
    mrs  x16, fpsr
    fcvtn v2.2s, v5.2d
    xf_consts s
    movi d7, 0xffffffffffffffff
    xf_tiny_cvt 1
    b    .Lxc_done\@
.Lxc_fast\@:
    fcvtn v2.2s, v5.2d
    xf_consts s
    movi d7, 0xffffffffffffffff
.Lxc_done\@:
    xf_ftz 4s
.endm
.macro xfb_cvtss2sd
    xf_consts s
    movi d7, 0x00000000ffffffff
    xf_pre1n 4s
    fcvt d2, s5
    mov  v0.d[0], v2.d[0]
    mov  v2.16b, v0.16b
.endm
.macro xfb_cvtsd2ss
    xf_consts d
    movi d7, 0xffffffffffffffff
    xf_pre1n 2d
    xf_cvt_window
    xf_any v20, .Lxc_fast\@
    mrs  x16, fpsr
    fcvt s2, d5
    xf_consts s
    movi d7, 0x00000000ffffffff
    xf_tiny_cvt 0
    b    .Lxc_done\@
.Lxc_fast\@:
    fcvt s2, d5
    xf_consts s
    movi d7, 0x00000000ffffffff
.Lxc_done\@:
    xf_ftz 4s
    mov  v0.s[0], v2.s[0]
    mov  v2.16b, v0.16b
.endm
.macro xfb_cvtdq2ps
    scvtf v2.4s, v1.4s
.endm
.macro xfb_cvtdq2pd
    sxtl v2.2d, v1.2s
    scvtf v2.2d, v2.2d
.endm
.macro xfb_cvtps2dq
    xf_consts s
    movi v7.16b, 0xff
    xf_daz 4s
    xf_f2i_packed s, 4s, 0
.endm
.macro xfb_cvttps2dq
    xf_consts s
    movi v7.16b, 0xff
    xf_daz 4s
    xf_f2i_packed s, 4s, 1
.endm
.macro xfb_cvtpd2dq
    xf_consts d
    movi v7.16b, 0xff
    xf_daz 2d
    xf_f2i_packed d, 2d, 0
.endm
.macro xfb_cvttpd2dq
    xf_consts d
    movi v7.16b, 0xff
    xf_daz 2d
    xf_f2i_packed d, 2d, 1
.endm
xf_cvt cvtps2pd, 8, xfb_cvtps2pd
xf_cvt cvtpd2ps, 16, xfb_cvtpd2ps
xf_cvt cvtss2sd, 4, xfb_cvtss2sd
xf_cvt cvtsd2ss, 8, xfb_cvtsd2ss
xf_cvt cvtdq2ps, 16, xfb_cvtdq2ps
xf_cvt cvtdq2pd, 8, xfb_cvtdq2pd
xf_cvt cvtps2dq, 16, xfb_cvtps2dq
xf_cvt cvttps2dq, 16, xfb_cvttps2dq
xf_cvt cvtpd2dq, 16, xfb_cvtpd2dq
xf_cvt cvttpd2dq, 16, xfb_cvttpd2dq

# CVT(T)SS2SI / CVT(T)SD2SI: xmm or memory -> a GPR. reg [xmm (0-3) | gpr
# (4-7)], gret 1; mem [meta][disp][next_ip][-], the GPR in meta 8-11, gret 4.
.macro xf_cvt2gpr name, t, vb, iw, trunc, a
.gadget amd64_xf_\name\()_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    ldr  q1, [x9]
    xf_consts \t
    xf_daz \a
    xf_f2i_scalar \t, \iw, \trunc
    add  x11, _cpu, CPU_amd64_regs
.if \iw == 32
    mov  w12, w12
.endif
    str  x12, [x11, x10, lsl 3]
    gret_nomem 1
.gadget amd64_xf_\name\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep \vb, xf_\name\()_m
.if \vb == 4
    ldr  s1, [x9]
.else
    ldr  d1, [x9]
.endif
    xf_consts \t
    xf_daz \a
    xf_f2i_scalar \t, \iw, \trunc
    add  x11, _cpu, CPU_amd64_regs
.if \iw == 32
    mov  w12, w12
.endif
    str  x12, [x11, x10, lsl 3]
    gret 4
    amd64_vread_bullshit \vb, xf_\name\()_m
.endm
xf_cvt2gpr cvtss2si32, s, 4, 32, 0, 4s
xf_cvt2gpr cvtss2si64, s, 4, 64, 0, 4s
xf_cvt2gpr cvttss2si32, s, 4, 32, 1, 4s
xf_cvt2gpr cvttss2si64, s, 4, 64, 1, 4s
xf_cvt2gpr cvtsd2si32, d, 8, 32, 0, 2d
xf_cvt2gpr cvtsd2si64, d, 8, 64, 0, 2d
xf_cvt2gpr cvttsd2si32, d, 8, 32, 1, 2d
xf_cvt2gpr cvttsd2si64, d, 8, 64, 1, 2d

# CVTSI2SS / CVTSI2SD: a GPR or memory (32/64) -> lane 0, the rest kept.
# reg [gpr (0-3) | xmm (4-7) | 64-bit (8)], gret 1; mem [meta][disp][next_ip][64-bit], gret 4.
.macro xf_cvtsi name, t
.gadget amd64_xf_\name\()_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x9, lsl 3]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    tbnz x8, 8, 1f
    scvtf \t\()2, w12
    b    2f
1:  scvtf \t\()2, x12
2:  mov  v0.\t[0], v2.\t[0]
    str  q0, [x14]
    gret_nomem 1
.gadget amd64_xf_\name\()_m4
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 4, xf_\name\()_m4
    ldr  w12, [x9]
    scvtf \t\()2, w12
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    mov  v0.\t[0], v2.\t[0]
    str  q0, [x14]
    gret 4
    amd64_vread_bullshit 4, xf_\name\()_m4
.gadget amd64_xf_\name\()_m8
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 8, xf_\name\()_m8
    ldr  x12, [x9]
    scvtf \t\()2, x12
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    mov  v0.\t[0], v2.\t[0]
    str  q0, [x14]
    gret 4
    amd64_vread_bullshit 8, xf_\name\()_m8
.endm
xf_cvtsi cvtsi2ss, s
xf_cvtsi cvtsi2sd, d

# The MMX conversions. CVTPI2PS: two int32 (mm or m64) -> the low two singles,
# the high half kept; CVTPI2PD: -> two doubles. CVT(T)PS2PI: the low two
# singles (xmm or m64) -> mm; CVT(T)PD2PI: two doubles (xmm or m128) -> mm.
# reg [src (0-3) | dst (4-7)], gret 1; mem [meta][disp][next_ip][-], dst in meta, gret 4.
.macro xf_mmxcvt name, kind, vb
.gadget amd64_xf_\name\()_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
.ifc \kind,pi2
    add  x11, _cpu, CPU_fp
    add  x16, x11, x9, lsl 4
    ldr  d1, [x16]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
.else
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    ldr  q1, [x9]
    add  x14, _cpu, CPU_fp
    add  x14, x14, x10, lsl 4
.endif
    xf_mmxcvt_body \name
    gret_nomem 1
.gadget amd64_xf_\name\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep \vb, xf_\name\()_m
.if \vb == 16
    ldr  q1, [x9]
.else
    ldr  d1, [x9]
.endif
.ifc \kind,pi2
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
.else
    and  x10, x10, 7
    add  x14, _cpu, CPU_fp
    add  x14, x14, x10, lsl 4
.endif
    xf_mmxcvt_body \name
    gret 4
    amd64_vread_bullshit \vb, xf_\name\()_m
.endm
.macro xf_mmxcvt_body name
.ifc \name,cvtpi2ps
    ldr  q0, [x14]
    scvtf v2.2s, v1.2s
    mov  v0.d[0], v2.d[0]
    str  q0, [x14]
.endif
.ifc \name,cvtpi2pd
    sxtl v2.2d, v1.2s
    scvtf v2.2d, v2.2d
    str  q2, [x14]
.endif
.ifc \name,cvtps2pi
    mov  v1.d[1], xzr                    /* only the low two lanes: the others' flags would leak into MXCSR */
    xf_consts s
    movi d7, 0xffffffffffffffff
    xf_daz 4s
    xf_f2i_packed s, 4s, 0
    str  d2, [x14]
.endif
.ifc \name,cvttps2pi
    mov  v1.d[1], xzr                    /* only the low two lanes: the others' flags would leak into MXCSR */
    xf_consts s
    movi d7, 0xffffffffffffffff
    xf_daz 4s
    xf_f2i_packed s, 4s, 1
    str  d2, [x14]
.endif
.ifc \name,cvtpd2pi
    xf_consts d
    movi v7.16b, 0xff
    xf_daz 2d
    xf_f2i_packed d, 2d, 0
    str  d2, [x14]
.endif
.ifc \name,cvttpd2pi
    xf_consts d
    movi v7.16b, 0xff
    xf_daz 2d
    xf_f2i_packed d, 2d, 1
    str  d2, [x14]
.endif
.endm
xf_mmxcvt cvtpi2ps, pi2, 8
xf_mmxcvt cvtpi2pd, pi2, 8
xf_mmxcvt cvtps2pi, 2pi, 8
xf_mmxcvt cvttps2pi, 2pi, 8
xf_mmxcvt cvtpd2pi, 2pi, 16
xf_mmxcvt cvttpd2pi, 2pi, 16

# RCPPS/SS, RSQRTPS/SS: the host estimate (8 bits) and one Newton step
# (~16 bits; x86 guarantees 12). x86 raises no flag for these, so FPSR is
# put back afterwards. Zeros, infinities, NaNs keep the estimate's answer.
.macro xf_recip_body rsq, p
    mrs  x12, fpsr
.if \rsq
  .if \p
    frsqrte v2.4s, v1.4s
    fmul v3.4s, v1.4s, v2.4s
    frsqrts v3.4s, v3.4s, v2.4s
  .else
    frsqrte s2, s1
    fmul s3, s1, s2
    frsqrts s3, s3, s2
  .endif
.else
  .if \p
    frecpe v2.4s, v1.4s
    frecps v3.4s, v1.4s, v2.4s
  .else
    frecpe s2, s1
    frecps s3, s1, s2
  .endif
.endif
    fmul v3.4s, v2.4s, v3.4s
    msr  fpsr, x12
    mov  w9, 0x7f800000
    dup  v16.4s, w9
    cmtst v4.4s, v2.4s, v16.4s           /* exponent nonzero */
    and  v5.16b, v2.16b, v16.16b
    cmeq v5.4s, v5.4s, v16.4s            /* exponent all ones */
    bic  v4.16b, v4.16b, v5.16b          /* finite, nonzero, normal: refine */
    bit  v2.16b, v3.16b, v4.16b
.if \rsq                                 /* a negative (non-zero, non-NaN) operand: */
    cmlt v3.4s, v1.4s, 0                 /* x86's default NaN, which is negative */
    shl  v4.4s, v1.4s, 1
    cmeq v5.4s, v4.4s, 0
    bic  v3.16b, v3.16b, v5.16b          /* not -0 */
    mov  w9, 0xff000000
    dup  v5.4s, w9
    cmhi v4.4s, v4.4s, v5.4s             /* |x| << 1 above inf << 1: a NaN */
    bic  v3.16b, v3.16b, v4.16b
    mov  w9, 0xffc00000
    dup  v5.4s, w9
    bit  v2.16b, v5.16b, v3.16b
.endif
.if \p == 0
    mov  v0.s[0], v2.s[0]
    mov  v2.16b, v0.16b
.endif
.endm
.macro xf_recip name, rsq, p, vb
    xf_frame_r \name
    xf_recip_body \rsq, \p
    str  q2, [x14]
    gret_nomem 1
    xf_frame_m \name, \vb
    xf_recip_body \rsq, \p
    str  q2, [x14]
    gret 4
    amd64_vread_bullshit \vb, xf_\name\()_m
.endm
xf_recip rcpps, 0, 1, 16
xf_recip rcpss, 0, 0, 4
xf_recip rsqrtps, 1, 1, 16
xf_recip rsqrtss, 1, 0, 4

# MOVMSKPS / MOVMSKPD r32, xmm: the sign bits. [xmm (0-3) | gpr (4-7)], gret 1.
.gadget amd64_xf_movmskps
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    ldr  q1, [x9]
    ushr v2.4s, v1.4s, 31
    usra v2.2d, v2.2d, 31
    umov w12, v2.b[0]
    umov w13, v2.b[8]
    orr  w12, w12, w13, lsl 2
    add  x11, _cpu, CPU_amd64_regs
    str  x12, [x11, x10, lsl 3]
    gret_nomem 1
.gadget amd64_xf_movmskpd
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    ldr  q1, [x9]
    ushr v2.2d, v1.2d, 63
    umov x12, v2.d[0]
    umov x13, v2.d[1]
    orr  x12, x12, x13, lsl 1
    add  x11, _cpu, CPU_amd64_regs
    str  x12, [x11, x10, lsl 3]
    gret_nomem 1

# The 64-bit halves (0F 12/13/16/17 with memory, 66 too): load into the low
# or high quadword (the other kept), or store it. MOVSLDUP/MOVSHDUP/MOVDDUP
# (F3 0F 12, F3 0F 16, F2 0F 12): register or memory sources.
# load/dup: [meta][disp][next_ip][-], gret 4 (mem) / [src | dst], gret 1 (reg)
.macro xf_half_load name, hi
.gadget amd64_xf_\name\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 8, xf_\name\()_m
    ldr  d1, [x9]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    mov  v0.d[\hi], v1.d[0]
    str  q0, [x14]
    gret 4
    amd64_vread_bullshit 8, xf_\name\()_m
.endm
xf_half_load movlps, 0
xf_half_load movhps, 1
.macro xf_half_store name, hi
.gadget amd64_xf_\name\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vwrite_prep 8, xf_\name\()_m
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  x12, [x14, (8 * \hi)]
    str  x12, [x9]
    amd64_vwrite_done 8, xf_\name\()_m
    gret 4
    amd64_vwrite_bullshit 8, xf_\name\()_m
.endm
xf_half_store movlps_st, 0
xf_half_store movhps_st, 1
.macro xf_dup_body kind
.ifc \kind,sl
    trn1 v2.4s, v1.4s, v1.4s
.endif
.ifc \kind,sh
    trn2 v2.4s, v1.4s, v1.4s
.endif
.ifc \kind,dd
    dup  v2.2d, v1.d[0]
.endif
.endm
.macro xf_dup name, kind, vb
    xf_frame_r \name
    xf_dup_body \kind
    str  q2, [x14]
    gret_nomem 1
    xf_frame_m \name, \vb
    xf_dup_body \kind
    str  q2, [x14]
    gret 4
    amd64_vread_bullshit \vb, xf_\name\()_m
.endm
xf_dup movsldup, sl, 16
xf_dup movshdup, sh, 16
xf_dup movddup, dd, 8

# ROUNDPS/PD/SS/SD (66 0F 3A 08-0B): imm[1:0] the mode (nearest, down, up,
# zero) unless imm[2], which takes MXCSR's; imm[3] suppresses PE. DAZ
# applies; DE is not raised. An SNaN raises IE and comes back quieted (the
# host's FRINT* do both); PE, which they never raise, is set here when a
# result differs from its (non-NaN) operand. imm in w12. Frames as amd64_xf.
.macro xf_round_op t, a, p, insn
.if \p
    \insn v2.\a, v5.\a
.else
    \insn \t\()2, \t\()5
.endif
.endm
.macro xf_body_round t, a, p
    xf_consts \t
    xf_lanes \t, \p
    xf_daz \a
    tbnz w12, 2, 14f
    and  w9, w12, 3
    cbz  w9, 10f
    cmp  w9, 1
    b.eq 11f
    cmp  w9, 2
    b.eq 12f
    xf_round_op \t, \a, \p, frintz
    b    15f
10: xf_round_op \t, \a, \p, frintn
    b    15f
11: xf_round_op \t, \a, \p, frintm
    b    15f
12: xf_round_op \t, \a, \p, frintp
    b    15f
14: xf_round_op \t, \a, \p, frinti
15: tbnz w12, 3, 16f                     /* PE suppressed */
    cmeq v3.\a, v2.\a, v5.\a             /* (integer compare: no flags) */
    xf_isnan v4, v5, \a
    orr  v3.16b, v3.16b, v4.16b
    mvn  v3.16b, v3.16b                  /* changed, not a NaN */
    and  v3.16b, v3.16b, v7.16b
    xf_any v3, 16f
    ldr  w9, [_cpu, CPU_mxcsr]
    orr  w9, w9, 0x20
    str  w9, [_cpu, CPU_mxcsr]
16: xf_merge \t, \p
.endm
.macro amd64_xf_round name, t, a, p, vb
    xf_frame_r \name
    xf_body_round \t, \a, \p
    str  q2, [x14]
    gret_nomem 1
    xf_frame_m \name, \vb
    xf_body_round \t, \a, \p
    str  q2, [x14]
    gret 4
    amd64_vread_bullshit \vb, xf_\name\()_m
.endm
amd64_xf_round roundps, s, 4s, 1, 16
amd64_xf_round roundpd, d, 2d, 1, 16
amd64_xf_round roundss, s, 4s, 0, 4
amd64_xf_round roundsd, d, 2d, 0, 8

# DPPS / DPPD (66 0F 3A 40 41): the lanes imm[7:4] (DPPD imm[5:4]) select are
# multiplied -- the others are +0, so they raise nothing -- then summed as x86
# does, (p0 + p1) + (p2 + p3) for DPPS, each step rounded and given the same
# DAZ/DE, FTZ and NaN treatment as a lone op; the sum goes to the lanes
# imm[3:0] (imm[1:0]) select, zero elsewhere. imm in w12.
.macro xf_lanebits t, sh, dst            /* \dst: the lanes whose bit of imm >> \sh is set */
.ifc \t,s
    movz x9, 1
    movk x9, 2, lsl 32
    mov  v18.d[0], x9
    movz x9, 4
    movk x9, 8, lsl 32
    mov  v18.d[1], x9
    lsr  w9, w12, \sh
    and  w9, w9, 0xf
    dup  \dst\().4s, w9
    cmtst \dst\().4s, \dst\().4s, v18.4s
.else
    mov  x9, 1
    mov  v18.d[0], x9
    mov  x9, 2
    mov  v18.d[1], x9
    lsr  w9, w12, \sh
    and  w9, w9, 3
    dup  \dst\().2d, x9
    cmtst \dst\().2d, \dst\().2d, v18.2d
.endif
.endm
.macro xf_body_dpps
    xf_consts s
    xf_lanebits s, 4, v7
    and  v0.16b, v0.16b, v7.16b
    and  v1.16b, v1.16b, v7.16b
    xf_pre2 4s, 0
    xf_op_tiny fmul, s, 4s, 1
    xf_ftz 4s
    xf_nanfix s, 4s, 2
    uzp1 v0.4s, v2.4s, v2.4s             /* p0 p2 */
    uzp2 v1.4s, v2.4s, v2.4s             /* p1 p3 */
    movi d7, 0xffffffffffffffff
    xf_pre2 4s, 0                        /* the products are operands now: DAZ, DE */
    fadd v2.4s, v4.4s, v5.4s
    xf_ftz 4s
    xf_nanfix s, 4s, 2
    mov  v0.16b, v2.16b
    dup  v1.4s, v2.s[1]
    movi d7, 0x00000000ffffffff
    xf_pre2 4s, 0
    fadd s2, s4, s5
    xf_ftz 4s
    xf_nanfix s, 4s, 2
    dup  v2.4s, v2.s[0]
    xf_lanebits s, 0, v3
    and  v2.16b, v2.16b, v3.16b
.endm
.macro xf_body_dppd
    xf_consts d
    xf_lanebits d, 4, v7
    and  v0.16b, v0.16b, v7.16b
    and  v1.16b, v1.16b, v7.16b
    xf_pre2 2d, 0
    xf_op_tiny fmul, d, 2d, 1
    xf_ftz 2d
    xf_nanfix d, 2d, 2
    mov  v0.16b, v2.16b
    dup  v1.2d, v2.d[1]
    movi d7, 0xffffffffffffffff
    xf_pre2 2d, 0
    fadd d2, d4, d5
    xf_ftz 2d
    xf_nanfix d, 2d, 2
    dup  v2.2d, v2.d[0]
    xf_lanebits d, 0, v3
    and  v2.16b, v2.16b, v3.16b
.endm
.macro amd64_xf_dp name, body
    xf_frame_r \name
    \body
    str  q2, [x14]
    gret_nomem 1
    xf_frame_m \name, 16
    \body
    str  q2, [x14]
    gret 4
    amd64_vread_bullshit 16, xf_\name\()_m
.endm
amd64_xf_dp dpps, xf_body_dpps
amd64_xf_dp dppd, xf_body_dppd

# ---- PCMPESTRI/ESTRM/ISTRI/ISTRM (66 0F 3A 60-63), the SDM's algorithm ----
# v1 = the first operand (xmm1), v2 = the second (xmm2 or m128); w12 = imm.
# Lengths: implicit, the first null element (or n); explicit, |EAX| and |EDX|
# (|RAX|, |RDX| with REX.W: packed/word bit 8) saturated to n. Elements are
# compared through NEON (one column of the 16x16 matrix per first-operand
# element, its bits gathered into a GPR mask) and the aggregation, polarity
# and output done on the masks:
#   equal any:     OR over j < l1 of col_j, then i < l2
#   ranges:        OR over pairs j, j+1 < l1 of (a[j] <= b[i] <= a[j+1])
#   equal each:    a[i] == b[i] where both valid, true where neither is
#   equal ordered: AND over k < l1 of (col_k & (i < l2)) >> k, past n true
# polarity 1 inverts, 3 inverts the valid part. Index: n if none, else the
# lowest (imm[6]=0) or highest set bit, into ECX (zero-extended); mask: the
# bits (imm[6]=0) or each expanded to its element, into XMM0. CF = IntRes2 !=
# 0, ZF = l2 < n, SF = l1 < n, OF = IntRes2[0], AF = PF = 0.
# x24 = l1, x25 = l2, x26 = IntRes, x27 = n (the reg cache is flushed). The
# first operand is spilled to the stack so its elements can be indexed.

.macro str_colmask w                     /* v4 (compare result) -> w13 (one bit per element) */
.if \w
    ushr v4.8h, v4.8h, 15
    usra v4.4s, v4.4s, 15
    usra v4.2d, v4.2d, 30
    umov w13, v4.b[0]
    umov w14, v4.b[8]
    orr  w13, w13, w14, lsl 4
.else
    ushr v4.16b, v4.16b, 7
    usra v4.8h, v4.8h, 7
    usra v4.4s, v4.4s, 14
    usra v4.2d, v4.2d, 28
    umov w13, v4.b[0]
    umov w14, v4.b[8]
    orr  w13, w13, w14, lsl 8
.endif
.endm

.macro str_body w, explicit, mask
.if \w
  .set n, 8
.else
  .set n, 16
.endif
    mov  x27, n
    sub  sp, sp, 16
    str  q1, [sp]
    /* ---- the lengths ---- */
.if \explicit
    add  x9, _cpu, CPU_amd64_regs
    ldr  x24, [x9]                       /* rax */
    ldr  x25, [x9, 16]                   /* rdx */
    tbnz x8, 8, .Ls1_\@
    sxtw x24, w24
    sxtw x25, w25
.Ls1_\@:  cmp  x24, 0
    cneg x24, x24, lt
    cmp  x25, 0
    cneg x25, x25, lt
    cmp  x24, n                          /* unsigned: |INT64_MIN| stays huge */
    csel x24, x27, x24, hi
    cmp  x25, n
    csel x25, x27, x25, hi
.else
  .if \w
    cmeq v4.8h, v1.8h, 0
  .else
    cmeq v4.16b, v1.16b, 0
  .endif
    str_colmask \w
    orr  w13, w13, (1 << n)              /* none: n */
    rbit w13, w13
    clz  w24, w13
  .if \w
    cmeq v4.8h, v2.8h, 0
  .else
    cmeq v4.16b, v2.16b, 0
  .endif
    str_colmask \w
    orr  w13, w13, (1 << n)
    rbit w13, w13
    clz  w25, w13
.endif
    mov  w9, 1
    lsl  w15, w9, w25
    sub  w15, w15, 1                     /* w15: the valid second-operand elements */
    mov  w16, (1 << n) - 1               /* w16: all of them */
    ubfx w9, w12, 2, 2
    cbz  w9, .Ls20_\@
    cmp  w9, 2
    b.lo .Ls30_\@
    b.eq .Ls40_\@
    /* ---- equal ordered ---- */
    mov  w26, w16
    mov  x10, 0                          /* k */
.Ls50_\@: cmp  x10, x24
    b.hs .Ls59_\@
.if \w
    ldrh w13, [sp, x10, lsl 1]
    dup  v3.8h, w13
    cmeq v4.8h, v2.8h, v3.8h
.else
    ldrb w13, [sp, x10]
    dup  v3.16b, w13
    cmeq v4.16b, v2.16b, v3.16b
.endif
    str_colmask \w
    and  w13, w13, w15
    lsr  w13, w13, w10                   /* bit i: b[i + k] == a[k] */
    mov  w14, n
    sub  w14, w14, w10
    mov  w9, 1
    lsl  w14, w9, w14
    sub  w14, w14, 1
    orn  w13, w13, w14                   /* i + k past n: true */
    and  w26, w26, w13
    add  x10, x10, 1
    b    .Ls50_\@
.Ls59_\@: and  w26, w26, w16
    b    .Ls60_\@
.Ls20_\@: /* ---- equal any ---- */
    mov  w26, 0
    mov  x10, 0
.Ls21_\@: cmp  x10, x24
    b.hs .Ls29_\@
.if \w
    ldrh w13, [sp, x10, lsl 1]
    dup  v3.8h, w13
    cmeq v4.8h, v2.8h, v3.8h
.else
    ldrb w13, [sp, x10]
    dup  v3.16b, w13
    cmeq v4.16b, v2.16b, v3.16b
.endif
    str_colmask \w
    orr  w26, w26, w13
    add  x10, x10, 1
    b    .Ls21_\@
.Ls29_\@: and  w26, w26, w15
    b    .Ls60_\@
.Ls30_\@: /* ---- ranges ---- */
    mov  w26, 0
    mov  x10, 0
.Ls31_\@: add  x11, x10, 1
    cmp  x11, x24
    b.hs .Ls39_\@
.if \w
    ldrh w13, [sp, x10, lsl 1]
    ldrh w14, [sp, x11, lsl 1]
    dup  v3.8h, w13                      /* lower bound */
    dup  v5.8h, w14                      /* upper */
    tbnz w12, 1, .Ls32_\@
    cmhs v4.8h, v2.8h, v3.8h
    cmhs v6.8h, v5.8h, v2.8h
    b    .Ls33_\@
.Ls32_\@: cmge v4.8h, v2.8h, v3.8h
    cmge v6.8h, v5.8h, v2.8h
.Ls33_\@: and  v4.16b, v4.16b, v6.16b
.else
    ldrb w13, [sp, x10]
    ldrb w14, [sp, x11]
    dup  v3.16b, w13
    dup  v5.16b, w14
    tbnz w12, 1, .Ls32_\@
    cmhs v4.16b, v2.16b, v3.16b
    cmhs v6.16b, v5.16b, v2.16b
    b    .Ls33_\@
.Ls32_\@: cmge v4.16b, v2.16b, v3.16b
    cmge v6.16b, v5.16b, v2.16b
.Ls33_\@: and  v4.16b, v4.16b, v6.16b
.endif
    str_colmask \w
    orr  w26, w26, w13
    add  x10, x10, 2
    b    .Ls31_\@
.Ls39_\@: and  w26, w26, w15
    b    .Ls60_\@
.Ls40_\@: /* ---- equal each ---- */
.if \w
    cmeq v4.8h, v1.8h, v2.8h
.else
    cmeq v4.16b, v1.16b, v2.16b
.endif
    str_colmask \w
    mov  w9, 1
    lsl  w14, w9, w24
    sub  w14, w14, 1                     /* valid first-operand elements */
    and  w13, w13, w14
    and  w13, w13, w15                   /* both valid and equal */
    orr  w14, w14, w15
    bic  w14, w16, w14                   /* neither valid */
    orr  w26, w13, w14
.Ls60_\@: /* ---- polarity ---- */
    ubfx w9, w12, 4, 2
    cmp  w9, 1
    b.ne .Ls61_\@
    eor  w26, w26, w16
.Ls61_\@: cmp  w9, 3
    b.ne .Ls62_\@
    eor  w26, w26, w15
.Ls62_\@: add  sp, sp, 16
    /* ---- flags ---- */
    cmp  w26, 0
    cset w13, ne                         /* CF */
    cmp  x25, n
    cset w14, lo                         /* ZF */
    cmp  x24, n
    cset w15, lo                         /* SF */
    and  w16, w26, 1                     /* OF */
    lsl  w17, w14, 6
    orr  w17, w17, w15, lsl 7
    strb w17, [_cpu, CPU_eflags]
    strb w13, [_cpu, CPU_cf]
    strb w16, [_cpu, CPU_of]
    strb wzr, [_cpu, CPU_flags_res]
    /* ---- the output ---- */
.if \mask
    add  x9, _cpu, CPU_xmm
    tbnz w12, 6, .Ls70_\@
    fmov s0, w26                         /* the bits, zero-extended */
    str  q0, [x9]
    b    .Ls79_\@
.Ls70_\@:
  .if \w
    movz x13, 0x0001
    movk x13, 0x0002, lsl 16
    movk x13, 0x0004, lsl 32
    movk x13, 0x0008, lsl 48
    mov  v5.d[0], x13
    movz x13, 0x0010
    movk x13, 0x0020, lsl 16
    movk x13, 0x0040, lsl 32
    movk x13, 0x0080, lsl 48
    mov  v5.d[1], x13
    dup  v3.8h, w26
    cmtst v3.8h, v3.8h, v5.8h
  .else
    movz x13, 0x0201
    movk x13, 0x0804, lsl 16
    movk x13, 0x2010, lsl 32
    movk x13, 0x8040, lsl 48
    mov  v5.d[0], x13
    mov  v5.d[1], x13
    dup  v3.8b, w26                      /* bits 0-7 for lanes 0-7 */
    lsr  w13, w26, 8
    dup  v6.8b, w13                      /* bits 8-15 for lanes 8-15 */
    mov  v3.d[1], v6.d[0]
    cmtst v3.16b, v3.16b, v5.16b
  .endif
    str  q3, [x9]
.Ls79_\@:
.else
    mov  x13, n
    cbz  w26, .Ls72_\@
    tbnz w12, 6, .Ls71_\@
    rbit w13, w26
    clz  w13, w13                        /* the lowest */
    b    .Ls72_\@
.Ls71_\@: clz  w13, w26
    mov  w14, 31
    sub  w13, w14, w13                   /* the highest */
.Ls72_\@: add  x9, _cpu, CPU_amd64_regs
    str  x13, [x9, 8]                    /* rcx: ECX, zero-extended */
.endif
.endm

.macro amd64_pcmpstr name, explicit, mask
.gadget amd64_\name\()_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx w12, w8, 16, 8
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q2, [x9]
    ldr  q1, [x10]
    tbnz w12, 0, 1f
    str_body 0, \explicit, \mask
    gret_nomem 1
1:  str_body 1, \explicit, \mask
    gret_nomem 1
.gadget amd64_\name\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, \name\()_m
    ldr  q2, [x9]
    add  x11, _cpu, CPU_xmm
    add  x10, x11, x10, lsl 4
    ldr  q1, [x10]
    ldr  x8, [_ip, 24]                   /* imm (0-7) | REX.W (8) */
    and  w12, w8, 0xff
    tbnz w12, 0, 1f
    str_body 0, \explicit, \mask
    gret 4
1:  str_body 1, \explicit, \mask
    gret 4
    amd64_vread_bullshit 16, \name\()_m
.endm
amd64_pcmpstr pcmpestrm, 1, 1
amd64_pcmpstr pcmpestri, 1, 0
amd64_pcmpstr pcmpistrm, 0, 1
amd64_pcmpstr pcmpistri, 0, 0



# ---- SSE data moves (amd64_xm_*): MOVUPS/APS/UPD/APD, MOVSS/SD, MOVDQA/DQU,
# MOVD/MOVQ, LDDQU, MOVNTPS/PD. reg [src (0-3) | dst (4-7) | 64-bit (8)],
# gret 1; mem [meta][disp][next_ip], the xmm in meta 8-11, gret 3. FS/GS ride
# in meta; the alignment rule is decode_mem_meta's.
.gadget amd64_xm_mov_rr
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q0, [x9]
    str  q0, [x10]
    gret_nomem 1
.macro amd64_xm_lane_rr name, lane     /* MOVSS / MOVSD reg: the low lane only */
.gadget amd64_xm_\name
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q0, [x10]
    ldr  q1, [x9]
    mov  v0.\lane[0], v1.\lane[0]
    str  q0, [x10]
    gret_nomem 1
.endm
amd64_xm_lane_rr movss_rr, s
amd64_xm_lane_rr movsd_rr, d
.gadget amd64_xm_movq_rr                  /* the low quadword, the high one zeroed */
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  d0, [x9]
    str  q0, [x10]
    gret_nomem 1
.gadget amd64_xm_from_gpr                 /* MOVD/MOVQ xmm, r32/r64: zero-extended */
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x9, lsl 3]
    tbnz x8, 8, 1f
    mov  w12, w12
1:  fmov d0, x12
    add  x11, _cpu, CPU_xmm
    add  x10, x11, x10, lsl 4
    str  q0, [x10]
    gret_nomem 1
.gadget amd64_xm_to_gpr                   /* MOVD/MOVQ r32/r64, xmm */
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    ldr  x12, [x9]
    tbnz x8, 8, 1f
    mov  w12, w12
1:  add  x11, _cpu, CPU_amd64_regs
    str  x12, [x11, x10, lsl 3]
    gret_nomem 1
.macro amd64_xm_load name, vb            /* xmm <- m (16: whole; 4/8: zero-extended) */
.gadget amd64_xm_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep \vb, xm_\name
.if \vb == 16
    ldr  q0, [x9]
.elseif \vb == 8
    ldr  d0, [x9]
.else
    ldr  s0, [x9]
.endif
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    str  q0, [x14]
    gret 3
    amd64_vread_bullshit \vb, xm_\name
.endm
amd64_xm_load load128, 16
amd64_xm_load load64z, 8
amd64_xm_load load32z, 4
.macro amd64_xm_store name, vb           /* m <- xmm's low \vb bytes */
.gadget amd64_xm_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vwrite_prep \vb, xm_\name
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
.if \vb == 16
    ldr  q0, [x14]
    str  q0, [x9]
.elseif \vb == 8
    ldr  x12, [x14]
    str  x12, [x9]
.else
    ldr  w12, [x14]
    str  w12, [x9]
.endif
    amd64_vwrite_done \vb, xm_\name
    gret 3
    amd64_vwrite_bullshit \vb, xm_\name
.endm
amd64_xm_store store128, 16
amd64_xm_store store64, 8
amd64_xm_store store32, 4

# LDMXCSR m32 / STMXCSR m32 (0F AE /2 /3). [meta][disp][next_ip], gret 3.
# LDMXCSR: a reserved bit (16-31; MXCSR_MASK is 0xffff) is #GP(0), as on
# hardware; otherwise MXCSR is replaced, the host's sticky flags with it, and
# the rounding mode goes onto FPCR (x86 RC 0 nearest 1 down 2 up 3 zero ->
# RMode 0 2 1 3; FZ stays off for amd64, emu/fpenv.c).
# STMXCSR: the host's flags (IOC DZC OFC UFC IXC IDC) fold into MXCSR first.
# The x87 may lean on MXCSR and the host's flags (x87-dbl.S): put it back.
.macro x87_settle_first
    ldrh w16, [_cpu, CPU_x87_mode]
    mov  w17, 0xff01
    tst  w16, w17
    b.eq .Lxsf\@
    bl   NAME(x87_settle)
.Lxsf\@:
.endm
.macro mxcsr_install                     /* w12 = the new MXCSR, its reserved bits clear */
    str  w12, [_cpu, CPU_mxcsr]
    msr  fpsr, xzr
    ubfx w13, w12, 13, 1
    ubfx w14, w12, 14, 1
    orr  w13, w14, w13, lsl 1
    mrs  x14, fpcr
    bic  x14, x14, (7 << 22)             /* RMode and FZ */
    orr  x14, x14, x13, lsl 22
    msr  fpcr, x14
.endm
.macro mxcsr_fold                        /* w12 = MXCSR with the host's flags in it, which are cleared */
    mrs  x13, fpsr
    ldr  w12, [_cpu, CPU_mxcsr]
    and  w14, w13, 1                     /* IOC -> IE */
    orr  w12, w12, w14
    ubfx w14, w13, 1, 1                  /* DZC -> ZE */
    orr  w12, w12, w14, lsl 2
    ubfx w14, w13, 2, 1                  /* OFC -> OE */
    orr  w12, w12, w14, lsl 3
    ubfx w14, w13, 3, 1                  /* UFC -> UE */
    orr  w12, w12, w14, lsl 4
    ubfx w14, w13, 4, 1                  /* IXC -> PE */
    orr  w12, w12, w14, lsl 5
    ubfx w14, w13, 7, 1                  /* IDC -> DE */
    orr  w12, w12, w14, lsl 1
    str  w12, [_cpu, CPU_mxcsr]
    msr  fpsr, xzr
.endm
# RDTSC (0F 31): RAX, RDX = the counter's halves, zero-extended (gadgets-generic.h
# host_counter_ns). No operand; gen.c flushes the register cache first.
.gadget amd64_rdtsc
    host_counter_ns x8, x9, x10, x11
    add  x14, _cpu, CPU_amd64_regs
    mov  w9, w8
    str  x9, [x14]
    lsr  x8, x8, 32
    str  x8, [x14, 2*8]
    gret_nomem

# RDTSCP (0F 01 F9): RDTSC, and ECX = IA32_TSC_AUX (cpu_state tsc_aux,
# getcpu's CPU number); the upper halves zeroed. RDPID r64 (F3 0F C7 /7):
# [reg], the register = TSC_AUX, zero-extended.
.gadget amd64_rdtscp
    host_counter_ns x8, x9, x10, x11
    add  x14, _cpu, CPU_amd64_regs
    mov  w9, w8
    str  x9, [x14]
    lsr  x8, x8, 32
    str  x8, [x14, 2*8]
    ldr  w9, [_cpu, CPU_tsc_aux]
    str  x9, [x14, 1*8]
    gret_nomem
.gadget amd64_rdpid
    ldr  x8, [_ip]
    ldr  w9, [_cpu, CPU_tsc_aux]
    add  x14, _cpu, CPU_amd64_regs
    str  x9, [x14, x8, lsl 3]
    gret_nomem 1

# RDFSBASE, RDGSBASE, WRFSBASE and WRGSBASE (F3 0F AE /0 to /3, register
# form): [reg | (1 for 64 bits, from REX.W) << 4]. 32 bits are zero-extended,
# both ways. A base that is not canonical is #GP(0).
.macro amd64_rdbase name, field
.gadget amd64_rd\name\()base
    ldr  x8, [_ip]
    ldr  x9, [_cpu, \field]
    add  x14, _cpu, CPU_amd64_regs
    tbnz x8, 4, 1f
    mov  w9, w9
1:  and  x8, x8, 0xf
    str  x9, [x14, x8, lsl 3]
    gret_nomem 1
.endm
.macro amd64_wrbase name, field
.gadget amd64_wr\name\()base
    ldr  x8, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    and  x10, x8, 0xf
    ldr  x9, [x14, x10, lsl 3]
    tbnz x8, 4, 1f
    mov  w9, w9
1:  sbfx x10, x9, 0, 48
    cmp  x10, x9
    b.ne 2f
    str  x9, [_cpu, \field]
    gret_nomem 1
2:  str  xzr, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    strb wzr, [_cpu, CPU_segfault_reported]
    mov  x0, INT_GPF
    b    jit_exit
.endm
amd64_rdbase fs, CPU_tls_ptr
amd64_rdbase gs, CPU_amd64_gs_base
amd64_wrbase fs, CPU_tls_ptr
amd64_wrbase gs, CPU_amd64_gs_base

.gadget amd64_ldmxcsr_m
    x87_settle_first
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep 4, ldmxcsr_m
    ldr  w12, [x9]
    lsr  w13, w12, 16
    cbnz w13, 1f
    mxcsr_install
    gret 3
1:  str  xzr, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    strb wzr, [_cpu, CPU_segfault_reported]
    mov  x0, INT_GPF
    b    jit_exit
    amd64_vread_bullshit 4, ldmxcsr_m

.gadget amd64_stmxcsr_m
    x87_settle_first
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vwrite_prep 4, stmxcsr_m
    mxcsr_fold
    str  w12, [x9]
    amd64_vwrite_done 4, stmxcsr_m
    gret 3
    amd64_vwrite_bullshit 4, stmxcsr_m

# The same for the i386 guest, the address in _addr. [orig_ip], gret 1.
# (The host FZ is off for it too on an aarch64 host: emu/fpenv.c.)
.gadget i386_ldmxcsr
    x87_settle_first
    read_prep 32, i386_ldmxcsr
    ldr  w12, [_xaddr]
    lsr  w13, w12, 16
    cbnz w13, 1f
    mxcsr_install
    gret 1
1:  str  xzr, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    strb wzr, [_cpu, CPU_segfault_reported]
    ldr  x8, [_ip]
    mov  eip, w8
    mov  x0, INT_GPF
    b    jit_exit
    read_bullshit 32, i386_ldmxcsr

.gadget i386_stmxcsr
    x87_settle_first
    write_prep 32, i386_stmxcsr
    mxcsr_fold
    str  w12, [_xaddr]
    write_done 32, i386_stmxcsr
    gret 1
    write_bullshit 32, i386_stmxcsr








# 0F 90+cc SETcc m8 -- the memory form. Same condition encoding as the register
# form in control.S; this one lives here because it needs amd64_vmem_addr and
# amd64_vwrite_prep, and amd64_do_jump was moved to gadgets.h so both files can
# reach it.
#
# The condition is evaluated FIRST: amd64_do_jump clobbers w8/w9, and those are
# exactly the meta word and the resolved host pointer. x10 carries the 0/1
# across the address resolution, which only touches x0/x8/x11-x15 (and its miss
# helpers bracket their C calls with save_c/restore_c, which preserves x10).
.macro amd64_gen_setcc_mem name, cond, pol
    .gadget amd64_set\pol\()_\name\()_mem
        amd64_do_jump \cond, 1f
        .ifc \pol,n
            mov  x10, 1
        .else
            mov  x10, 0
        .endif
        b    2f
    1:
        .ifc \pol,n
            mov  x10, 0
        .else
            mov  x10, 1
        .endif
    2:  ldr  x8, [_ip]
        ldr  x9, [_ip, 8]
        amd64_vmem_addr
        amd64_vwrite_prep 1, set\pol\()\name
        strb w10, [x9]
        amd64_vwrite_done 1, set\pol\()\name
        gret 3
        amd64_vwrite_bullshit 1, set\pol\()\name
.endm

.irp cond, o,c,z,cz,s,p,sxo,sxoz
    amd64_gen_setcc_mem \cond, \cond,
    amd64_gen_setcc_mem \cond, \cond, n
.endr


# movq xmm, m64 (F3 0F 7E mem form, or 66 0F 6E with REX.W): load 8 bytes into
# the low lane of xmm[reg], zero the high lane.
# movd xmm, m32 (66 0F 6E without REX.W): load 4 bytes, zero the other 12.
# movq m64, xmm (66 0F D6 mem form, or 66 0F 7E with REX.W): store the low 8
# bytes of xmm[reg].
# movd m32, xmm (66 0F 7E without REX.W): store the low 4 bytes of xmm[reg].
# Memory-source variant of amd64_v_tbl_reg (pshufd/pshuflw/pshufhw xmm, m128,
# imm8): dst = tbl([addr], mask). Operands: [meta][disp][next_ip][mask 0-7]
# [mask 8-15] -- next_ip (which includes the imm8 byte) keeps the RIP-relative
# path in amd64_vmem_addr correct, and the mask rides after it.
.gadget amd64_v_tbl_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, tblm
    ldr  q0, [x9]
    ldr  q1, [_ip, 24]
    tbl  v0.16b, {v0.16b}, v1.16b
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    str  q0, [x14]
    gret 5
    amd64_vread_bullshit 16, tblm

# amd64 push reg (0x50+r; REX.B selects r8-r15): always a 64-bit stack push in
# long mode -- the 0x66 operand-size form is excluded by gen.c. The reg cache and
# rip are flushed before this gadget, so guest registers live in CPU_amd64_regs
# (memory) and a page fault re-executes the instruction. RSP is regs[4].
# Operand 0: source register number (0-15). `push rsp` pushes the pre-decrement
# RSP because the value is read before RSP is updated.
.gadget amd64_push_reg
    ldr  x8, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14, x8, lsl 3]        /* x10 = value (survives prep via save_c) */
    ldr  x9, [x14, 4*8]               /* x9 = RSP (regs[4]) */
    sub  x9, x9, 8                    /* x9 = new RSP = store address */
    amd64_vwrite_prep 8, push_reg
    str  x10, [x9]
    amd64_vwrite_done 8, push_reg
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]               /* re-read original RSP (still unmodified) */
    sub  x8, x8, 8
    str  x8, [x14, 4*8]               /* commit RSP -= 8 only after the store */
    gret 1
    amd64_vwrite_bullshit 8, push_reg

# amd64 pop reg (0x58+r; REX.B selects r8-r15): always a 64-bit stack pop.
# Operand 0: destination register number (0-15). `pop rsp` works because regs[rsp]
# is written first and then overwritten by the popped value.
.gadget amd64_pop_reg
    ldr  x8, [_ip]
    mov  x10, x8                      /* x10 = dest reg (survives prep via save_c) */
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]               /* x9 = RSP = read address */
    amd64_vread_prep 8, pop_reg
    ldr  x11, [x9]                    /* x11 = popped value */
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    add  x8, x8, 8
    str  x8, [x14, 4*8]               /* regs[rsp] = rsp + 8 */
    str  x11, [x14, x10, lsl 3]       /* regs[dest] = value (pop rsp: value wins) */
    gret 1
    amd64_vread_bullshit 8, pop_reg

# 16-bit stack pushes and pops (0x66): PUSH r16 (50+r), PUSH imm16 (68 iw /
# 6A ib), POP r16 (58+r), LEAVE (C9). RSP moves by 2; a register keeps bits
# 16-63 (so `pop %sp` keeps RSP's upper 48 bits, after the +2). RSP is
# committed only after the access. push16_reg: [reg], push16_imm: [imm],
# pop16_reg: [reg]; gret 1. leave16: gret 0.
.gadget amd64_push16_reg
    ldr  x8, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14, x8, lsl 3]
    ldr  x9, [x14, 4*8]
    sub  x9, x9, 2
    amd64_vwrite_prep 2, push16_reg
    strh w10, [x9]
    amd64_vwrite_done 2, push16_reg
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, 2
    str  x8, [x14, 4*8]
    gret 1
    amd64_vwrite_bullshit 2, push16_reg
.gadget amd64_push16_imm
    ldr  x10, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    sub  x9, x9, 2
    amd64_vwrite_prep 2, push16_imm
    strh w10, [x9]
    amd64_vwrite_done 2, push16_imm
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, 2
    str  x8, [x14, 4*8]
    gret 1
    amd64_vwrite_bullshit 2, push16_imm
.gadget amd64_pop16_reg
    ldr  x8, [_ip]
    mov  x10, x8
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    amd64_vread_prep 2, pop16_reg
    ldrh w11, [x9]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    add  x8, x8, 2
    str  x8, [x14, 4*8]
    ldr  x12, [x14, x10, lsl 3]
    bfi  x12, x11, 0, 16
    str  x12, [x14, x10, lsl 3]
    gret 1
    amd64_vread_bullshit 2, pop16_reg
.gadget amd64_leave16
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 5*8]               /* RBP: the new RSP, and the read address */
    amd64_vread_prep 2, leave16
    ldrh w11, [x9]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 5*8]
    add  x12, x8, 2
    str  x12, [x14, 4*8]              /* RSP = RBP + 2 */
    bfi  x8, x11, 0, 16
    str  x8, [x14, 5*8]               /* BP = the popped word */
    gret 0
    amd64_vread_bullshit 2, leave16

# amd64 push imm (0x68 imm32 / 0x6a imm8): push a sign-extended 64-bit immediate.
# gen.c has already sign-extended the immediate to 64 bits and emits it as
# operand 0, so the gadget just stores it. Same flush/fault contract as push_reg.
.gadget amd64_push_imm
    ldr  x10, [_ip]                   /* x10 = sign-extended 64-bit immediate */
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]               /* x9 = RSP */
    sub  x9, x9, 8                    /* x9 = new RSP = store address */
    amd64_vwrite_prep 8, push_imm
    str  x10, [x9]
    amd64_vwrite_done 8, push_imm
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, 8
    str  x8, [x14, 4*8]
    gret 1
    amd64_vwrite_bullshit 8, push_imm

# PUSHF (9C) / POPF (9D), 64-bit and, with 0x66, 16-bit. PUSHF pushes the
# flags as collapse_flags would picture them: CF and OF from their bytes (set
# when nonzero), bit 1 set, bits 3 and 5 clear, IF set, the rest as eflags has
# them; 16-bit pushes the low word. POPF loads CF PF AF ZF SF TF DF OF NT, and
# in 64-bit AC and ID too -- what Linux lets user mode change (IF, IOPL and the
# rest stay); CF and OF go to their bytes as well. A POPF that leaves TF set
# ends the block, so the frontend single-steps from the next instruction and
# the trap comes after it, as on hardware. RSP moves only once the access
# succeeded, so a fault re-executes cleanly. PUSHF: no operands, gret 0.
# POPF: [next_ip], gret 1.
.macro amd64_pushf_value
    ldr  w10, [_cpu, CPU_eflags]
    ldrb w11, [_cpu, CPU_cf]
    ldrb w12, [_cpu, CPU_of]
    bic  w10, w10, 1
    bic  w10, w10, (1 << 11)
    cmp  w11, 0
    cset w11, ne
    orr  w10, w10, w11
    cmp  w12, 0
    cset w12, ne
    orr  w10, w10, w12, lsl 11
    orr  w10, w10, 2
    bic  w10, w10, 8
    bic  w10, w10, 32
    orr  w10, w10, (1 << 9)
    str  w10, [_cpu, CPU_eflags]
.endm
.gadget amd64_pushf64
    amd64_pushf_value
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    sub  x9, x9, 8
    amd64_vwrite_prep 8, pushf64
    str  x10, [x9]
    amd64_vwrite_done 8, pushf64
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, 8
    str  x8, [x14, 4*8]
    gret 0
    amd64_vwrite_bullshit 8, pushf64
.gadget amd64_pushf16
    amd64_pushf_value
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    sub  x9, x9, 2
    amd64_vwrite_prep 2, pushf16
    strh w10, [x9]
    amd64_vwrite_done 2, pushf16
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, 2
    str  x8, [x14, 4*8]
    gret 0
    amd64_vwrite_bullshit 2, pushf16
.macro amd64_gen_popf name, vbytes, writable_hi
.gadget amd64_\name
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    amd64_vread_prep \vbytes, \name
.if \vbytes == 2
    ldrh w10, [x9]
.else
    ldr  x10, [x9]
.endif
    ldr  w11, [_cpu, CPU_eflags]
    mov  w12, 0x4dd5                 /* CF PF AF ZF SF TF DF OF NT */
    movk w12, \writable_hi, lsl 16   /* 64-bit: AC (18), ID (21) */
    bic  w11, w11, w12
    and  w13, w10, w12
    orr  w11, w11, w13
    str  w11, [_cpu, CPU_eflags]
    and  w13, w11, 1
    strb w13, [_cpu, CPU_cf]
    ubfx w13, w11, 11, 1
    strb w13, [_cpu, CPU_of]
    strb wzr, [_cpu, CPU_flags_res]  /* the eager bits are authoritative now */
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    add  x8, x8, \vbytes
    str  x8, [x14, 4*8]
    tbz  w11, 8, 1f                  /* TF: leave the JIT (a yield), so */
    ldr  x10, [_ip]                  /* the frontend single-steps on */
    str  x10, [_cpu, CPU_amd64_rip]
    str  w10, [_cpu, CPU_eip]
    mov  w0, INT_TIMER
    b    jit_exit
1:  gret 1
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_popf popf64, 8, 0x24
amd64_gen_popf popf16, 2, 0

# i386: the address gadget folded into a vector memory access, as memory.S's
# fused_load32_mem: [addr_<base>][disp][<target>][orig_ip]... becomes
# [fold_<target>_<base>][disp][orig_ip]..., one indirect dispatch replaced by
# a direct branch into the unchanged target (gen.c gen_i386_fold_addr). The
# prologue computes _addr exactly as addr_<base> does (32-bit, wrapping) and
# steps _ip over disp to where the target expects it. Rows in
# fold_addr_table: the target, then its eight prologues in modrm base order.
.macro fold_addr_one target, rname, reg
    .gadget fold_\target\()_\rname
        ldr  _addr, [_ip]
        add  _addr, _addr, \reg
        add  _ip, _ip, 8
        b    NAME(gadget_\target)
.endm
.macro fold_addr target
    .macro fold_addr_r rname, reg
        fold_addr_one \target, \rname, \reg
    .endm
    .each_reg fold_addr_r
    .purgem fold_addr_r
    .pushsection_rodata
    .quad NAME(gadget_\target)
    .quad NAME(gadget_fold_\target\()_reg_a), NAME(gadget_fold_\target\()_reg_c)
    .quad NAME(gadget_fold_\target\()_reg_d), NAME(gadget_fold_\target\()_reg_b)
    .quad NAME(gadget_fold_\target\()_reg_sp), NAME(gadget_fold_\target\()_reg_bp)
    .quad NAME(gadget_fold_\target\()_reg_si), NAME(gadget_fold_\target\()_reg_di)
    .popsection
.endm
.macro fold_xf_ld op, fw, nx, gx
.ifb \nx
    fold_addr i386_xf_ld_\op\()ss_\fw
    fold_addr i386_xf_ld_\op\()sd_\fw
.else
    fold_addr i386_xf_ld2_\op\()\nx\()ss_\fw\()\gx
    fold_addr i386_xf_ld2_\op\()\nx\()sd_\fw\()\gx
.endif
.endm
.pushsection_rodata
.global.name fold_addr_table
.popsection
fold_addr vec_ld32z
fold_addr vec_ld64z
fold_addr vec_st32
fold_addr vec_st64
fold_addr vec_st128
fold_addr vec_ldtmp16
fold_addr vec_ldtmp32
fold_addr vec_ldtmp64
fold_addr vec_ldtmp128
.irp op, add, sub, mul
  .irp fw, 0, 1, 2, 3
    fold_xf_ld \op, \fw
  .endr
  .irp nx, add, sub, mul
    .irp fw, 0, 2
      .irp gx, 0, 1, 2, 3
        fold_xf_ld \op, \fw, \nx, \gx
      .endr
    .endr
  .endr
.endr
# the x87 memory forms (x87-mem.S), the same layout: [x87m_<form>][orig_ip]
fold_addr x87m_add_f32
fold_addr x87m_mul_f32
fold_addr x87m_com_f32
fold_addr x87m_comp_f32
fold_addr x87m_sub_f32
fold_addr x87m_subr_f32
fold_addr x87m_div_f32
fold_addr x87m_divr_f32
fold_addr x87m_add_f64
fold_addr x87m_mul_f64
fold_addr x87m_com_f64
fold_addr x87m_comp_f64
fold_addr x87m_sub_f64
fold_addr x87m_subr_f64
fold_addr x87m_div_f64
fold_addr x87m_divr_f64
fold_addr x87m_add_i16
fold_addr x87m_mul_i16
fold_addr x87m_com_i16
fold_addr x87m_comp_i16
fold_addr x87m_sub_i16
fold_addr x87m_subr_i16
fold_addr x87m_div_i16
fold_addr x87m_divr_i16
fold_addr x87m_add_i32
fold_addr x87m_mul_i32
fold_addr x87m_com_i32
fold_addr x87m_comp_i32
fold_addr x87m_sub_i32
fold_addr x87m_subr_i32
fold_addr x87m_div_i32
fold_addr x87m_divr_i32
fold_addr x87m_fld_f32
fold_addr x87m_fst_f32
fold_addr x87m_fstp_f32
fold_addr x87m_fldenv32
fold_addr x87m_fldenv16
fold_addr x87m_fldcw
fold_addr x87m_fnstenv32
fold_addr x87m_fnstenv16
fold_addr x87m_fnstcw
fold_addr x87m_fild_i32
fold_addr x87m_fisttp_i32
fold_addr x87m_fist_i32
fold_addr x87m_fistp_i32
fold_addr x87m_fld_f80
fold_addr x87m_fstp_f80
fold_addr x87m_fld_f64
fold_addr x87m_fisttp_i64
fold_addr x87m_fst_f64
fold_addr x87m_fstp_f64
fold_addr x87m_frstor32
fold_addr x87m_frstor16
fold_addr x87m_fnsave32
fold_addr x87m_fnsave16
fold_addr x87m_fnstsw
fold_addr x87m_fild_i16
fold_addr x87m_fisttp_i16
fold_addr x87m_fist_i16
fold_addr x87m_fistp_i16
fold_addr x87m_fbld
fold_addr x87m_fild_i64
fold_addr x87m_fbstp
fold_addr x87m_fistp_i64
# and those fused with what follows them (x87-chain.S)
fold_addr x87m_ldmul_f32
fold_addr x87m_ldmuladd_f32
fold_addr x87m_muladd_f32
fold_addr x87m_ldmulsub_f32
fold_addr x87m_mulsub_f32
fold_addr x87m_ldmulsubr_f32
fold_addr x87m_mulsubr_f32
fold_addr x87m_ldmul_f64
fold_addr x87m_ldmuladd_f64
fold_addr x87m_muladd_f64
fold_addr x87m_ldmulsub_f64
fold_addr x87m_mulsub_f64
fold_addr x87m_ldmulsubr_f64
fold_addr x87m_mulsubr_f64
# and those that know their registers (x87-known.S)
fold_addr kx_add_f32
fold_addr kx_sub_f32
fold_addr kx_subr_f32
fold_addr kx_mul_f32
fold_addr kx_div_f32
fold_addr kx_divr_f32
fold_addr kx_add_f64
fold_addr kx_sub_f64
fold_addr kx_subr_f64
fold_addr kx_mul_f64
fold_addr kx_div_f64
fold_addr kx_divr_f64
fold_addr kx_add_i32
fold_addr kx_sub_i32
fold_addr kx_subr_i32
fold_addr kx_mul_i32
fold_addr kx_div_i32
fold_addr kx_divr_i32
fold_addr kx_com_f32
fold_addr kx_com_f64
fold_addr kx_ld_f32
fold_addr kx_ld_f64
fold_addr kx_ld_i16
fold_addr kx_ld_i32
fold_addr kx_ld_i64
fold_addr kx_st_f32
fold_addr kx_st_f64
fold_addr kx_st_i16
fold_addr kx_st_i32
fold_addr kx_st_i64
fold_addr kx_ldmul_f32
fold_addr kx_ldmuladd_f32
fold_addr kx_ldmulsub_f32
fold_addr kx_ldmulsubr_f32
fold_addr kx_muladd_f32
fold_addr kx_mulsub_f32
fold_addr kx_mulsubr_f32
fold_addr kx_ldmul_f64
fold_addr kx_ldmuladd_f64
fold_addr kx_ldmulsub_f64
fold_addr kx_ldmulsubr_f64
fold_addr kx_muladd_f64
fold_addr kx_mulsub_f64
fold_addr kx_mulsubr_f64
fold_addr kx_xst_f32
fold_addr kx_xst_f64
fold_addr kx_xadd_f32
fold_addr kx_xsub_f32
fold_addr kx_xsubr_f32
fold_addr kx_xmul_f32
fold_addr kx_ldmuladdadd_f32
.pushsection_rodata
.global.name fold_addr_table_end
.popsection
