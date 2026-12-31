// ppc64's gadget bodies as macros, one body for the gadget it always was and
// for the fused pairs of pairs.h: jit/guest-riscv64/frag.h's scheme, whose
// comment says what a body is. x12 carries a result from the first body of a
// pair to the second, so no body touches it before it has taken its operands.
//
// Here are the bodies of the gadgets that more than one file needs: alu.S
// builds the pairs.

#include "../guest-frag.h"

// A way out of a block, each its own copy, so that each has an indirect branch
// of its own to be predicted by (riscv64's branch_dispatch). The rare ways
// stay shared (core.S).
.macro chain_ip
    ldr x8, [_cpu, #CPU_poked_ptr]
    ldrb w8, [x8]
    cbnz w8, 8f
    ldr x8, [_cpu, #LOCAL_chain_budget]
    subs x8, x8, #1
    str x8, [_cpu, #LOCAL_chain_budget]
    b.le 8f
    sub x8, _ip, #JIT_BLOCK_code
    str x8, [_cpu, #LOCAL_last_block]
#if !defined(ISH_ARM64_GRET_LDAR)
    dmb ishld
#endif
    gret
    // (a conditional branch cannot leave the object file)
8:  b ppc64_chain_poked
.endm
// To the tagged target at [_ip, #off].
.macro take off
    ldr _ip, [_ip, #\off]
    tbnz _ip, #63, 9f
    chain_ip
9:  b ppc64_branch_unchained
.endm
// To the address in x8 (blr, bctr and their kin), once any LR the branch
// writes is written. The block is found in the return cache, which the
// frontend fills as it dispatches; its entry has to be for this address and
// not retired. That is riscv64's jalr_cached (guest-riscv64/alu.S, where the
// why of each test is), and the hash must be LINKREG_RET_CACHE_HASH's
// (jit/frame.h). A miss is the frontend's to find.
.macro jump_x8
    and x8, x8, #~3
    eor x9, x8, x8, lsr #12
    ubfx x9, x9, #1, #12
    mov x10, LOCAL_ret_cache
    add x10, _cpu, x10
    ldr x10, [x10, x9, lsl #3]
    cbz x10, 7f
    ldur x11, [x10, #(JIT_BLOCK_addr - JIT_BLOCK_code)]
    cmp x11, x8
    b.ne 7f
    ldurb w11, [x10, #(JIT_BLOCK_is_jetsam - JIT_BLOCK_code)]
    cbnz w11, 7f
    mov _ip, x10
    chain_ip
7:  str x8, [_cpu, #CPU_ppc64_pc]
    b jit_ret
.endm

// rd = a constant (li, lis, an addis of r0, a link value): [rd][value]
.macro f_mov_const_body id, last, fn=_, fm=_, res=0
    ldp x9, x10, [_ip]
    str x10, [_cpu, x9]
    f_res \res, x10
    f_end \last, 2
.endm
f_nostub mov_const

// b: [target]. bl: [link][target], LR = the link.
.macro f_b_body id, last, fn=_, fm=_, res=0
    take 0
.endm
f_nostub b
.macro f_bl_body id, last, fn=_, fm=_, res=0
    ldr x8, [_ip]
    str x8, [_cpu, #CPU_ppc64_lr]
    take 8
.endm
f_nostub bl

// bc on one CR bit: [crf][mask][taken][fall]. The field may come from the
// compare before it.
.macro def_bc name, skip
.macro f_\name\()_body id, last, fn=_, fm=_, res=0
    ldp x9, x10, [_ip]
    f_src 9, x9, \fn
    tst w9, w10
    \skip 1f
    take 16
1:  take 24
.endm
f_nostub \name
.endm
def_bc bc_t, b.eq
def_bc bc_f, b.ne

// blr, bctr: nothing. bctrl: [link]
.macro f_blr_body id, last, fn=_, fm=_, res=0
    ldr x8, [_cpu, #CPU_ppc64_lr]
    jump_x8
.endm
f_nostub blr
.macro f_bctr_body id, last, fn=_, fm=_, res=0
    ldr x8, [_cpu, #CPU_ppc64_ctr]
    jump_x8
.endm
f_nostub bctr
.macro f_bctrl_body id, last, fn=_, fm=_, res=0
    ldr x9, [_ip]
    str x9, [_cpu, #CPU_ppc64_lr]
    ldr x8, [_cpu, #CPU_ppc64_ctr]
    jump_x8
.endm
f_nostub bctrl

// Loads and stores: memory.S has their streams and emits the gadgets.
.macro nopost
.endm
.macro def_load name, bits, insn, reg, mode, upd, post=nopost
.macro f_\name\()_body id, last, fn=_, fm=_, res=0
    ldr x19, [_ip]
    ldp x9, x10, [_ip, #8]
    f_ip_past \last, 4
    f_src 7, x9, \fn
    .ifc \mode,x
    f_src 10, x10, \fm
    .endif
    add x7, x7, x10
    .if \upd
    mov x20, x7
    mov x21, x9
    .endif
    f_read_prep \last, \bits, \id
    \insn \reg, [x7]
    \post
    str x11, [_cpu, x19]
    f_res \res, x11
    .if \upd
    str x20, [_cpu, x21]
    .endif
    f_end_ahead \last
.endm
.macro f_\name\()_stub id, last
    f_read_bullshit \last, \bits, \id
.endm
.endm
.macro def_store name, bits, insn, reg, mode, upd, pre=nopost
.macro f_\name\()_body id, last, fn=_, fm=_, res=0
    ldr x11, [_ip]
    ldp x9, x10, [_ip, #8]
    f_ip_past \last, 4
    f_src 7, x9, \fm
    f_src 19, x11, \fn
    \pre
    .ifc \mode,x
    ldr x10, [_cpu, x10]
    .endif
    add x7, x7, x10
    .if \upd
    mov x20, x7
    mov x21, x9
    .endif
    f_write_prep \last, \bits, \id
    \insn \reg, [x7]
    write_done \bits, \id
    .if \upd
    str x20, [_cpu, x21]
    .endif
    f_end_ahead \last
.endm
.macro f_\name\()_stub id, last
    f_write_bullshit \last, \bits, \id
.endm
.endm
// every form: plain, indexed, and the two with update
.macro def_loads base, bits, insn, reg
    def_load \base, \bits, \insn, \reg, d, 0
    def_load \base\()x, \bits, \insn, \reg, x, 0
    def_load \base\()u, \bits, \insn, \reg, d, 1
    def_load \base\()ux, \bits, \insn, \reg, x, 1
.endm
.macro def_stores base, bits, insn, reg
    def_store \base, \bits, \insn, \reg, d, 0
    def_store \base\()x, \bits, \insn, \reg, x, 0
    def_store \base\()u, \bits, \insn, \reg, d, 1
    def_store \base\()ux, \bits, \insn, \reg, x, 1
.endm
def_loads lbz, 8, ldrb, w11
def_loads lhz, 16, ldrh, w11
def_loads lha, 16, ldrsh, x11
def_loads lwz, 32, ldr, w11
def_loads lwa, 32, ldrsw, x11
def_loads ld, 64, ldr, x11
def_stores stb, 8, strb, w19
def_stores sth, 16, strh, w19
def_stores stw, 32, str, w19
def_stores std, 64, str, x19
