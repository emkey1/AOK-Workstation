// Enabled floating-point exceptions (FPSCR's VE, OE, UE, ZE and XE).
//
// As for the x86 guests (gadgets-aarch64/math/fp_traps.inc): the gadgets
// compute with nothing enabled, and only once a process has enabled an
// exception (jit.fp_traps) does each instruction that can raise one sit
// between these two, which do what the enable changes:
//
//   fpx_before [word][ip]   the target as it was, and the sticky flags out of
//                           the host's FPSR, which is then this instruction's
//   fpx_after  [word][ip]   VE, ZE: the target stays as it was. OE, UE: the
//                           result with its exponent wrapped, by 1536 in
//                           double and 192 in single. A vector instruction
//                           with any of the five: the target stays. FPSCR and
//                           (record form) CR1; then the signal
//
// The signal is INT_XM at the instruction's own address, and only in a thread
// that asked for it (ppc64_fpexc, prctl PR_SET_FPEXC): MSR's FE0 and FE1. It
// comes whenever FPSCR has an enabled exception recorded, so a program that
// returns from its handler to the next instruction with that still there gets
// another at the next one of these, before it runs.
//
// One thing differs from the hardware: a vector instruction whose element
// overflows or underflows with OE or UE set also records XX.
//
// Word: [target VSR (0-5) | A (6-11) | C (12-17) | B (18-23) | rounds to
//        single (24) | vector (25) | no target, a compare (26) | record form
//        (27) | how to compute it again: 0 not at all, 1 A * C + B, 2 A / B
//        (28-29) | what an exact tiny result would be: 0 nothing, 1 doubles,
//        2 a single held as a double, 3 singles (30-31) | negate the result
//        (32) | negate B (33) | C is 1 (35) | B is 0 (36) | A is 1 (37) | the
//        result is held as a single, twice (38)]

#define FPX_SAVE LOCAL_xm

// \out = the exceptions the host's flags in \in (w) say, as FPSCR's.
.macro fpx_flags out, in
    mov \out, #0
    tbz \in, #0, 1f             // IOC: VX, VXSOFT
    orr \out, \out, #0x20000000
    orr \out, \out, #0x400
1:  tbz \in, #1, 1f             // DZC: ZX
    orr \out, \out, #0x04000000
1:  tbz \in, #2, 1f             // OFC: OX
    orr \out, \out, #0x10000000
1:  tbz \in, #3, 1f             // UFC: UX
    orr \out, \out, #0x08000000
1:  tbz \in, #4, 1f             // IXC: XX
    orr \out, \out, #0x02000000
1:
.endm
// \out = the enable bits of the exceptions in \x that FPSCR \fpscr enables.
.macro fpx_enabled out, x, fpscr
    lsr \out, \x, #22
    and \out, \out, \fpscr
    and \out, \out, #0xf8
.endm
// \x (a double's bits) = operand \n of the word in x8, as it was
.macro fpx_operand x, n
    ubfx x11, x8, #\n, #6
    ubfx x15, x8, #0, #6
    mov x10, #CPU_ppc64_vsr
    add x10, _cpu, x10
    add x10, x10, x11, lsl #4
    cmp x11, x15
    mov x11, FPX_SAVE
    add x11, _cpu, x11
    csel x10, x11, x10, eq
    ldr \x, [x10, #8]
.endm

.gadget fpx_before
    fpscr_take
    str w13, [_cpu, #CPU_ppc64_fpscr]
    ldrb w9, [_cpu, #CPU_ppc64_fpexc]
    cbz w9, 1f
    fpx_enabled w10, w13, w13
    cbz w10, 1f
    ldr x9, [_ip, #8]
    b fpx_raise
1:  ldr x8, [_ip]
    and x8, x8, #63
    mov x9, #CPU_ppc64_vsr
    add x9, _cpu, x9
    ldr q0, [x9, x8, lsl #4]
    mov x9, FPX_SAVE
    str q0, [_cpu, x9]
    gret 2

.gadget fpx_after
    ldr x8, [_ip]
    ldr w13, [_cpu, #CPU_ppc64_fpscr]
    mrs x10, fpsr
    fpx_flags w12, w10
    bic x10, x10, #0x1f
    bic x10, x10, #0x80
    msr fpsr, x10
    tbz w13, #5, 2f                     // UE: tiny is enough, inexact or not
    tbnz w12, #27, 2f
    ubfx w9, w8, #30, #2
    cbz w9, 2f
    bl fpx_tiny
    cbz w9, 2f
    orr w12, w12, #0x08000000
2:  fpx_enabled w14, w12, w13
    cbz w14, 5f
    tbnz w8, #26, 5f                    // a compare
    tbnz w8, #25, 3f                    // a vector: nothing is written
    mov w9, #0x90                       // VE, ZE
    tst w14, w9
    b.eq 4f
3:  and x9, x8, #63                     // the target as it was
    mov x10, #CPU_ppc64_vsr
    add x10, _cpu, x10
    mov x11, FPX_SAVE
    ldr q0, [_cpu, x11]
    str q0, [x10, x9, lsl #4]
    b 5f
4:  tst w14, #0x60
    b.eq 5f
    tst w8, #(3 << 28)
    b.eq 5f
    bl fpx_wrap
5:  bics wzr, w12, w13                  // new exceptions: FX
    b.eq 6f
    orr w12, w12, #FPSCR_FX
6:  orr w13, w13, w12
    bic w13, w13, #FPSCR_FEX
    fpx_enabled w14, w13, w13
    cbz w14, 7f
    orr w13, w13, #FPSCR_FEX
7:  str w13, [_cpu, #CPU_ppc64_fpscr]
    tbz w8, #27, 8f
    lsr w9, w13, #28
    mov x10, #CPU_ppc64_cr
    add x10, _cpu, x10
    str w9, [x10, #4]
8:  cbz w14, 9f
    ldrb w9, [_cpu, #CPU_ppc64_fpexc]
    cbz w9, 9f
    ldr x9, [_ip, #8]
    b fpx_raise
9:  gret 2

// After mtfsf and its kin, whose write may have made an enabled exception and
// a recorded one meet, and may have enabled the first: [ip][the next one's ip
// where the block does not check for exceptions, 0 where it does]
.gadget fpx_written
    ldr w13, [_cpu, #CPU_ppc64_fpscr]
    tst w13, #0xf8
    b.eq 9f
    fpx_enabled w10, w13, w13
    cbz w10, 1f
    ldrb w9, [_cpu, #CPU_ppc64_fpexc]
    cbz w9, 1f
    ldr x9, [_ip]
    b fpx_raise
1:  ldr x9, [_ip, #8]
    cbz x9, 9f
    str x9, [_cpu, #CPU_ppc64_pc]       // C translates the process again
    mov w0, #INT_TIMER
    b jit_exit
9:  gret 2

// Leaves with the signal at x9.
fpx_raise:
    str x9, [_cpu, #CPU_ppc64_pc]
    mov w0, #INT_XM
    b jit_exit

// w9 (the word's kind, 1-3) = whether the target holds a denormal.
fpx_tiny:
    and x10, x8, #63
    mov x11, #CPU_ppc64_vsr
    add x11, _cpu, x11
    ldr q0, [x11, x10, lsl #4]
    tbnz w8, #25, 1f
    dup v0.2d, v0.d[1]                  // a scalar: its doubleword alone
1:  cmp w9, #3
    b.eq 3f
    mov x10, #0x0010000000000000        // the least normal double
    mov x11, #0x3810000000000000        // the least normal single
    cmp w9, #1
    csel x10, x10, x11, eq
    dup v1.2d, x10
    shl v0.2d, v0.2d, #1
    ushr v0.2d, v0.2d, #1
    cmhi v1.2d, v1.2d, v0.2d
    cmtst v0.2d, v0.2d, v0.2d
    b 4f
3:  movi v1.4s, #0x80, lsl #16          // 0x00800000
    shl v0.4s, v0.4s, #1
    ushr v0.4s, v0.4s, #1
    cmhi v1.4s, v1.4s, v0.4s
    cmtst v0.4s, v0.4s, v0.4s
4:  and v0.16b, v0.16b, v1.16b
    umaxv b0, v0.16b
    fmov w9, s0
    ret

// x9, a finite double's bits: x9 = the same with its exponent 0 (magnitude 1
// to 2) and x10 = the exponent it had, any it needs; a zero stays, with 0.
// Clobbers x11, x15.
fpx_norm:
    ubfx x10, x9, #52, #11
    cbnz x10, 1f
    and x11, x9, #0x000fffffffffffff
    cbz x11, 2f
    clz x15, x11
    sub x15, x15, #11
    lsl x11, x11, x15
    mov x10, #1
    sub x10, x10, x15
    and x9, x9, #0x8000000000000000
    and x11, x11, #0x000fffffffffffff
    orr x9, x9, x11
1:  sub x10, x10, #1023
    and x9, x9, #0x800fffffffffffff
    orr x9, x9, #0x3ff0000000000000
2:  ret
// x \x, normalised, times 2 to the \e; a zero stays.
.macro fpx_scale x, e
    lsl x15, \x, #1
    cbz x15, 1f
    add \x, \x, \e, lsl #52
1:
.endm
// x \e within what a normalised number can be scaled by. What is that far
// below the other operand counts only as something that is not 0.
.macro fpx_clamp e
    mov x15, #-1000
    cmp \e, x15
    csel \e, \e, x15, gt
    neg x15, x15
    cmp \e, x15
    csel \e, \e, x15, lt
.endm

// The scalar result again from its operands, times 2^-1536 or 2^-192 (w14 has
// OE) or 2^1536 or 2^192, exactly as that rounds, into the target; w12's XX
// says whether that was inexact. Keeps x8, w12 otherwise, w13, w14.
fpx_wrap:
    mov x27, lr
    mov x17, #1536
    mov x9, #192
    tst w8, #(1 << 24)
    csel x17, x17, x9, eq
    tst w14, #0x40
    cneg x17, x17, ne                   // x17: what to scale by

    mov x9, #0x3ff0000000000000
    tbnz x8, #37, 1f
    fpx_operand x9, 6
1:  bl fpx_norm
    mov x16, x9                         // A
    add x17, x17, x10
    mov x9, #0
    tbnz x8, #36, 1f
    fpx_operand x9, 18
1:  tbz x8, #33, 1f
    eor x9, x9, #0x8000000000000000
1:  bl fpx_norm
    mov x20, x9                         // B, and its exponent
    mov x0, x10
    tbz w8, #28, 2f

    // A * C + B
    mov x9, #0x3ff0000000000000
    tbnz x8, #35, 1f
    fpx_operand x9, 12
1:  bl fpx_norm
    mov x19, x9                         // C
    // B is scaled as the product is: what x17 has besides A's exponent
    mov x9, #1536
    mov x11, #192
    tst w8, #(1 << 24)
    csel x9, x9, x11, eq
    tst w14, #0x40
    cneg x9, x9, ne
    add x0, x0, x9
    add x17, x17, x10
    fpx_clamp x0
    fpx_clamp x17
    asr x9, x17, #1
    sub x17, x17, x9
    fpx_scale x16, x9
    fpx_scale x19, x17
    fpx_scale x20, x0
    b 3f
2:  sub x17, x17, x0                    // A / B
    fpx_clamp x17
    fpx_scale x16, x17
3:  fmov d0, x16
    fmov d1, x19
    fmov d2, x20

    mrs x15, fpcr
    bic x9, x15, #(1 << 24)             // denormals as they are
    mov x11, x9
    tbz w8, #24, 1f
    orr x9, x9, #(3 << 22)              // to be rounded again: truncated here
1:  msr fpcr, x9
    tbz w8, #28, 1f
    fmadd d0, d0, d1, d2
    b 2f
1:  fdiv d0, d0, d2
2:  mrs x9, fpsr
    ubfx w16, w9, #4, #1                // inexact
    tbz w8, #24, 4f
    // to single: with the last bit set for what was cut off, which the second
    // rounding then sees; and with the exponent put aside, which may be one
    // a single has not
    fmov x9, d0
    orr x9, x9, x16
    mov x17, x15                        // (fpx_norm clobbers x15)
    mov x19, x11
    bl fpx_norm
    mov x15, x17
    msr fpcr, x19
    fmov d0, x9
    fcvt s0, d0
    fcvt d0, s0
    mrs x9, fpsr
    ubfx w9, w9, #4, #1
    orr w16, w16, w9
    fmov x9, d0
    add x9, x9, x10, lsl #52
    fmov d0, x9
4:  msr fpcr, x15
    mrs x9, fpsr
    bic x9, x9, #0x1f
    bic x9, x9, #0x80
    msr fpsr, x9
    bfi w12, w16, #25, #1               // XX
    tbz x8, #32, 1f
    fneg d0, d0
1:  and x9, x8, #63
    mov x10, #CPU_ppc64_vsr
    add x10, _cpu, x10
    add x10, x10, x9, lsl #4
    tbz x8, #38, 1f
    fcvt s0, d0
    dup v0.2s, v0.s[0]
    mrs x9, fpsr
    bic x9, x9, #0x1f
    msr fpsr, x9
1:  str d0, [x10, #8]
    mov lr, x27
    ret
