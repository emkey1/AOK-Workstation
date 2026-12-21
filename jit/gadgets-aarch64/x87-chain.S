# x87 instructions fused while registers are held as doubles (x87-dbl.S), i386:
#
#   fld m/ST(k); fmul ST(0), ST(i) [; faddp/fsubp/fsubrp ST(j), ST(0)]
#   fmul ST(0), m/ST(i); faddp/fsubp/fsubrp ST(j), ST(0)
#   f(u)comi(p) ST(0), ST(i); jcc
#
# A fused gadget only replaces the first instruction's gadget word: the stream
# behind it still holds every instruction as it was emitted, each gadget with
# its words. It does the whole run if all of it is easy -- armed, every
# operand a double, every result in range -- and changes nothing until it
# knows. Otherwise it goes to the first instruction's own gadget, and the run
# goes one at a time. So whatever is awkward (a pending exception, a stack
# fault, an unusual value) is still answered in one place. What it leaves
# behind is exactly what the separate gadgets leave: also in the register
# that was popped, which MMX and FXSAVE see.
#
# The memory operand is the first instruction's, so a fault restarts the run
# from its start. gen/fusion.inc x87_fuse_mem and x87_fuse_reg emit these; the
# switch is x87pair.

# \r = \a \op \b, both singles and the result rounded to one if \sgl, or \slow.
.macro xc_bin op, r, a, b, sgl, slow
    .if \sgl
        fmov x5, \a
        fmov x6, \b
        orr x5, x5, x6
        tst x5, 0x1fffffff
        b.ne \slow
    .endif
    .ifc \op,mul
        fmul \r, \a, \b
        .set xc_opn, 3
    .endif
    .ifc \op,add
        fadd \r, \a, \b
        .set xc_opn, 0
    .endif
    .ifc \op,sub
        fsub \r, \a, \b
        .set xc_opn, 1
    .endif
    .ifc \op,subr
        fsub \r, \b, \a
        .set xc_opn, 2
    .endif
    .ifc \op,div
        fcmp \b, 0.0
        b.eq \slow
        fdiv \r, \a, \b
        .set xc_opn, 4
    .endif
    .ifc \op,divr
        fcmp \a, 0.0
        b.eq \slow
        fdiv \r, \b, \a
        .set xc_opn, 5
    .endif
    .if \sgl
        xd_inrange \r, XD_SGL_LO, XD_SGL_SPAN, \slow
        fcvt s5, \r
        fcvt \r, s5
        .set xc_opn, xc_opn + XD_SGLOP
    .else
        xd_inrange \r, XD_LO, XD_SPAN, \slow
    .endif
.endm

# The run past its operands: d0 * d1, x12 = where the product goes (the new
# TOP if \push, else ST(0), the TOP in w8 either way), then \op3 if there is one.
.macro xc_body push, op3, sgl, slow
    xc_bin mul, d2, d0, d1, \sgl, \slow
    .ifb \op3
        mov x6, XD_MARK
        str d2, [x12]
        str x6, [x12, 8]
        mov w5, 1
        lsl w5, w5, w8
        orr w15, w15, w5
        strb w15, [_cpu, CPU_x87_valid]
        strb w8, [_cpu, CPU_x87_top]
        str d0, [_cpu, CPU_x87_rec]
        str d1, [_cpu, CPU_x87_rec + 8]
        mov w6, (XD_OP + xc_opn)
        xd_lazy w6
        gret 3
    .else
        .if \push
            ldr w14, [_ip, 32]
        .else
            ldr w14, [_ip, 16]
        .endif
        ubfx w14, w14, 3, 3
        xd_sti x11, w14, \slow
        xd_ldd d3, x11, \slow
        xc_bin \op3, d4, d3, d2, \sgl, \slow
        str d2, [x12]
        .if \push
            mov x6, XD_MARK
            str x6, [x12, 8]        // (popped again: TOP and the tags stay)
        .else
            xd_popn 1
        .endif
        str d4, [x11]
        str d3, [_cpu, CPU_x87_rec]
        str d2, [_cpu, CPU_x87_rec + 8]
        mov w6, (XD_OP + xc_opn)
        xd_lazy w6
        .if \push
            gret 5
        .else
            gret 3
        .endif
    .endif
.endm

# kind: f32, f64 (memory) or rr. orig: the first instruction's own gadget.
.macro x87_chain name, orig, kind, push, op3
.gadget \name
    ldrb w16, [_cpu, CPU_x87_mode]
    ldrh w8, [_cpu, CPU_fsw]
    tbz w16, XD_ARMED, .Lxcb_\name
    tbnz w8, 7, .Lxcb_\name
    .ifc \kind,f32
        mov x13, _xaddr
        read_prep 32, \name
        mov x9, _xaddr
    .endif
    .ifc \kind,f64
        mov x13, _xaddr
        read_prep 64, \name
        mov x9, _xaddr
    .endif
    xd_stack
    .ifc \kind,rr
        ldr w14, [_ip]
        xd_sti x12, w14, .Lxcs_\name
        xd_ldd d1, x12, .Lxcs_\name
    .else
        xd_ldm \kind, 1, .Lxcs_\name
    .endif
    .if \push
        sub w8, w8, 1
        and w8, w8, 7
        lsr w10, w15, w8
        tbnz w10, 0, .Lxcs_\name    // full
        add x12, x17, w8, uxtw 4
        ldr w14, [_ip, 16]
        xd_sti x11, w14, .Lxcs_\name
        xd_ldd d0, x11, .Lxcs_\name
    .else
        xd_st0 x12, .Lxcs_\name
        xd_ldd d0, x12, .Lxcs_\name
    .endif
    tbz w16, XD_DBL, .Lxc1_\name
    xc_body \push, \op3, 0, .Lxcs_\name
.Lxc1_\name:
    tbz w16, XD_SGL, .Lxcs_\name
    xc_body \push, \op3, 1, .Lxcs_\name
.Lxcs_\name:
    .ifnc \kind,rr
        mov _xaddr, x13
    .endif
.Lxcb_\name:
    b NAME(gadget_\orig)
    .ifc \kind,f32
        read_bullshit 32, \name
    .endif
    .ifc \kind,f64
        read_bullshit 64, \name
    .endif
.endm

x87_chain x87m_ldmul_f32, x87m_fld_f32, f32, 1
x87_chain x87m_ldmul_f64, x87m_fld_f64, f64, 1
x87_chain x87_ldmul_rr, x87_fld_rr, rr, 1
.irp op, add, sub, subr
    x87_chain x87m_ldmul\op\()_f32, x87m_fld_f32, f32, 1, \op
    x87_chain x87m_ldmul\op\()_f64, x87m_fld_f64, f64, 1, \op
    x87_chain x87_ldmul\op\()_rr, x87_fld_rr, rr, 1, \op
    x87_chain x87m_mul\op\()_f32, x87m_mul_f32, f32, 0, \op
    x87_chain x87m_mul\op\()_f64, x87m_mul_f64, f64, 0, \op
    x87_chain x87_mul\op\()_rr, x87_mul_rr, rr, 0, \op
.endr

# [this][word][jmp_<cond>][taken][else]: FCOMI's fast path, EFLAGS and all,
# then the branch on the host's flags, which x87_comi_flags leaves alone. The
# operands are numbers, so "unordered" does not come up.
.macro x87_comi_jcc name, cond, hcond
.gadget x87_\name\()_j_\cond
    ldrb w16, [_cpu, CPU_x87_mode]
    ldrh w8, [_cpu, CPU_fsw]
    tbz w16, XD_ARMED, .Lxcs_\name\()_\cond
    tbnz w8, 7, .Lxcs_\name\()_\cond
    xd_stack
    ldr w0, [_ip]
    mov w14, w0
    xd_st0 x12, .Lxcs_\name\()_\cond
    xd_sti x13, w14, .Lxcs_\name\()_\cond
    xd_ldd d0, x12, .Lxcs_\name\()_\cond
    xd_ldd d1, x13, .Lxcs_\name\()_\cond
    xd_comi_fast
    b.\hcond 1f
    ldr _ip, [_ip, 24]
    chain_ip
1:  ldr _ip, [_ip, 16]
    chain_ip
.Lxcs_\name\()_\cond:
    b NAME(gadget_x87_\name\()_rr)
.endm
.irp name, comi, ucomi
    x87_comi_jcc \name, c, mi
    x87_comi_jcc \name, z, eq
    x87_comi_jcc \name, cz, ls
.endr
