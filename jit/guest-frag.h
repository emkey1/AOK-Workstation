// The macros gadget bodies are written with, and the fused pairs made of them:
// for the guests whose gadgets are f_<gadget>_body and f_<gadget>_stub,
// riscv64 and ppc64 (their frag.h; riscv64's says what a body is, and
// jit/guest-arm64/frag.h why there are pairs). They use _cpu, _ip, .gadget,
// gret, gret_ahead and the read_prep family, which are each guest's own.

// Forwarding (jit/guest-arm64/frag.h's fuse2 has the reasoning). A body that
// produces a register leaves the value in x12 as well when the body after
// it will take it from there (`res`, f_res), and a body's source operand comes from its cpu_state
// slot or -- `fw` 12 -- from there (f_src). No body touches x12 before it has
// taken its operands.
.macro f_res res, reg
.if \res
    mov x12, \reg
.endif
.endm
.macro f_src dst, slotreg, fw
.ifc \fw,_
    ldr x\dst, [_cpu, \slotreg]
.else
    mov x\dst, x\fw
.endif
.endm
// (the same, for a destination that is a name: _addr, _sav)
.macro f_src_r dst, slotreg, fw
.ifc \fw,_
    ldr \dst, [_cpu, \slotreg]
.else
    mov \dst, x\fw
.endif
.endm

// A body that cannot fault: one update of _ip, in the dispatch when it is last.
.macro f_end last, n
.if \last
    gret \n
.else
    add _ip, _ip, #(\n * 8)
.endif
.endm

// A body that can fault moves _ip before its access, past its `n` parameters
// (the fault paths find the instruction's address in the last of them) and,
// when it is the last body, past the next gadget's word in the same move,
// dispatching through gret_ahead (gadgets.h).
.macro f_ip_past last, n
.if \last
    add _ip, _ip, #(\n * 8 + 8)
.else
    add _ip, _ip, #(\n * 8)
.endif
.endm
.macro f_end_ahead last
.if \last
    gret_ahead
.endif
.endm
// `more`: parameter words of this body that lie beyond the access's own
// address word (a gadget with two accesses: the second's).
.macro f_read_prep last, bits, id, more=0
.if \last
    read_prep \bits, \id, (\more + 8)
.else
    read_prep \bits, \id, \more
.endif
.endm
.macro f_write_prep last, bits, id, more=0
.if \last
    write_prep \bits, \id, (\more + 8)
.else
    write_prep \bits, \id, \more
.endif
.endm
.macro f_read_bullshit last, bits, id, more=0
.if \last
    read_bullshit \bits, \id, (\more + 8)
.else
    read_bullshit \bits, \id, \more
.endif
.endm
.macro f_write_bullshit last, bits, id, more=0
.if \last
    write_bullshit \bits, \id, (\more + 8)
.else
    write_bullshit \bits, \id, \more
.endif
.endm

// A gadget with no out-of-line code.
.macro f_nostub name
.macro f_\name\()_stub id, last
.endm
.endm

// The standalone gadget, and a fused pair of two.
.macro f_gadget name
.gadget \name
    f_\name\()_body \name, 1
    f_\name\()_stub \name, 1
.endm

.macro fuse2_one sym, a, b, fn, fm, res=0
.gadget \sym
    f_\a\()_body \sym\()_a, 0, _, _, \res
    f_\b\()_body \sym\()_b, 1, \fn, \fm
    f_\a\()_stub \sym\()_a, 0
    f_\b\()_stub \sym\()_b, 1
.endm
// `hr`: the first leaves a result in x12; `kb`: how many operands the second
// can take from there. f2n_ forwards the second's first operand, f2m_ its
// second.
.macro fuse2 a, b, hr, kb
    fuse2_one f2_\a\()__\b, \a, \b, _, _
.if \hr
.if \kb >= 1
    fuse2_one f2n_\a\()__\b, \a, \b, 12, _, 1
.endif
.if \kb >= 2
    fuse2_one f2m_\a\()__\b, \a, \b, _, 12, 1
.endif
.endif
.endm
