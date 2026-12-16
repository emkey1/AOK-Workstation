// RISC-V guest load/store gadgets.
//
// The TLB miss/slow/crosspage helper routines are arm64's and ppc64's too,
// from jit/guest-tlb-helpers.h, under riscv64_ names and with the segfault
// paths writing CPU_riscv64_pc (same register convention; that file keeps
// the bug-history comments). The fault-restart contract is the same for all
// three: every memory gadget's LAST code-stream word is its instruction's
// guest address, and the segfault paths rewind CPU_riscv64_pc from [_ip,
// #-8] so a kernel-resolved fault (CoW after fork) resumes at the FAULTING
// instruction, not block start.
//
// Load code stream:  [gadget][rd_off][rs1_off][imm][orig_ip]
// Store code stream: [gadget][rs2_off][rs1_off][imm][orig_ip]
// Offsets are byte offsets into cpu_state (gadgets.h header). The store
// value is loaded into callee-saved x19 BEFORE write_prep (prep may bl
// into C, clobbering x0-x18; x27 is the helpers' scratch). Loads keep
// rd_off in x19 across read_prep for the same reason.

#include "gadgets.h"
#include "frag.h"
#include "../guest-tlb-helpers.h"

.text

.extern tlb_handle_miss
.extern tlb_write_ptr_slow
.extern __tlb_read_cross_page
.extern __tlb_write_cross_page

guest_tlb_miss_helpers riscv64, CPU_riscv64_pc
guest_tlb_write_helpers riscv64


// ---- Loads ---------------------------------------------------------------
.macro load_gadget name, size, lid, ld_insn, reg
    f_gadget \name
.endm

// add t, ra, rb ; l{b,h,w,d}[u] rd, imm(t) -- an indexed load, the second
// instruction consuming the first's sum: [gadget][t_off][ra_off][rb_off][imm]
// [rd_off][pc_of_load]. t is written before the access, so a fault restarts
// at the load's own pc (last word, as for every memory gadget) with the add
// already done, exactly as unfused.
.macro add_load_gadget name, size, id, ld_insn, reg
.gadget \name
    ldp x9, x10, [_ip]        // t_off, ra_off
    ldp x11, x12, [_ip, #16]  // rb_off, imm
    ldr x19, [_ip, #32]       // rd_off (callee-saved across prep)
    add _ip, _ip, #48
    ldr x10, [_cpu, x10]
    ldr x11, [_cpu, x11]
    add x10, x10, x11
    str x10, [_cpu, x9]
    add x7, x10, x12
    read_prep \size, \id
    \ld_insn \reg, [x7]
    str x11, [_cpu, x19]
    gret
    read_bullshit \size, \id
.endm
add_load_gadget add_lb,  8,  rvalb,  ldrsb, x11
add_load_gadget add_lbu, 8,  rvalbu, ldrb,  w11
add_load_gadget add_lh,  16, rvalh,  ldrsh, x11
add_load_gadget add_lhu, 16, rvalhu, ldrh,  w11
add_load_gadget add_lw,  32, rvalw,  ldrsw, x11
add_load_gadget add_lwu, 32, rvalwu, ldr,   w11
add_load_gadget add_ld,  64, rvald,  ldr,   x11

load_gadget lb,  8,  rvlb,  ldrsb, x11
load_gadget lbu, 8,  rvlbu, ldrb,  w11
load_gadget lh,  16, rvlh,  ldrsh, x11
load_gadget lhu, 16, rvlhu, ldrh,  w11
load_gadget lw,  32, rvlw,  ldrsw, x11
load_gadget lwu, 32, rvlwu, ldr,   w11
load_gadget ld,  64, rvld,  ldr,   x11

// ---- Stores --------------------------------------------------------------
.macro store_gadget name, size, lid, st_insn, reg
    f_gadget \name
.endm

store_gadget sb, 8,  rvsb, strb, w19
store_gadget sh, 16, rvsh, strh, w19
store_gadget sw, 32, rvsw, str,  w19
store_gadget sd, 64, rvsd, str,  x19

// ---- Pairs: two 64-bit loads, or two 64-bit stores, off one base ----------
// RV64 has no ldp/stp, so a function's register saves and restores are runs
// of sd and ld: ld->ld and sd->sd are 12% of adjacent pairs in a gcc compile
// (tools/jitprof-report.py). gen_riscv64_try_pair folds each pair into one
// gadget; fld/fsd take part too, through their f-register slot offsets.
// Code stream: [gadget][r1_off][rs1_off][imm1][r2_off][imm2][pc2][pc1]
// pc1 is last, as for every memory gadget, so a fault in the first access
// restarts there. The second access steps _ip back a word first, so a fault
// in it reports -- and a kernel-resolved one restarts at -- its own pc2, with
// the first access already done, exactly as unfused. The base register is
// read once: gen refuses a pair whose first load replaces it.
.gadget ld_ld
    ldr x19, [_ip]            // r1_off
    ldr x9, [_ip, #8]         // rs1_off
    ldr x10, [_ip, #16]       // imm1
    ldr x20, [_ip, #24]       // r2_off
    ldr x22, [_ip, #32]       // imm2
    add _ip, _ip, #56
    ldr x21, [_cpu, x9]       // base
    add x7, x21, x10
    read_prep 64, rvldld1
    ldr x11, [x7]
    str x11, [_cpu, x19]
    sub _ip, _ip, #8          // [_ip, #-8] = pc2 for the second access
    add x7, x21, x22
    read_prep 64, rvldld2
    ldr x11, [x7]
    str x11, [_cpu, x20]
    add _ip, _ip, #8
    gret
    read_bullshit 64, rvldld1
    read_bullshit 64, rvldld2

.gadget sd_sd
    ldr x9, [_ip]             // r1_off (first value)
    ldr x10, [_ip, #8]        // rs1_off
    ldr x11, [_ip, #16]       // imm1
    ldr x12, [_ip, #24]       // r2_off (second value)
    ldr x22, [_ip, #32]       // imm2
    add _ip, _ip, #56
    ldr x19, [_cpu, x9]       // both values and the base survive prep in
    ldr x20, [_cpu, x12]      // callee-saved registers
    ldr x21, [_cpu, x10]
    add x7, x21, x11
    write_prep 64, rvsdsd1
    str x19, [x7]
    write_done 64, rvsdsd1
    sub _ip, _ip, #8          // [_ip, #-8] = pc2 for the second access
    add x7, x21, x22
    write_prep 64, rvsdsd2
    str x20, [x7]
    write_done 64, rvsdsd2
    add _ip, _ip, #8
    gret
    write_bullshit 64, rvsdsd1
    write_bullshit 64, rvsdsd2

// ---- FP loads/stores (F/D extension) --------------------------------------
// fld/fsd/fsw reuse the integer ld/sd/sw gadgets directly: gen passes the
// f-register slot's byte offset instead of an x-register's, and the byte
// semantics are identical. Only flw needs its own body: a 32-bit FP load
// NaN-boxes into the 64-bit register (high 32 bits all-ones) per the ISA.
.gadget flw
    ldr x19, [_ip]            // fd_off
    ldr x9, [_ip, #8]         // rs1_off
    ldr x10, [_ip, #16]       // imm
    add _ip, _ip, #32
    ldr x7, [_cpu, x9]
    add x7, x7, x10
    read_prep 32, rvflw
    ldr w11, [x7]
    orr x11, x11, #0xffffffff00000000  // NaN-box
    str x11, [_cpu, x19]
    gret
    read_bullshit 32, rvflw

// ISH_JIT_PROFILE (jit/jitprof.c): count one entry of this block; see
// jit/guest-arm64/memory.S. Code stream: [&counter].
.gadget block_count
    ldr x8, [_ip], #8
    ldr x9, [x8]
    add x9, x9, #1
    str x9, [x8]
    gret

// ---- Zicboz: cbo.zero, zero the 64-byte cache block holding rs1 ----------
// [gadget][rs1_off][pc]; an aligned block never crosses a page, so one
// write_prep covers it (its size only sizes the page-crossing check).
.gadget cbo_zero
    ldr x10, [_ip]            // rs1_off
    add _ip, _ip, #16
    ldr x7, [_cpu, x10]
    and x7, x7, #~63
    write_prep 512, rvcboz
    stp xzr, xzr, [x7]
    stp xzr, xzr, [x7, #16]
    stp xzr, xzr, [x7, #32]
    stp xzr, xzr, [x7, #48]
    write_done 512, rvcboz
    gret
    write_bullshit 512, rvcboz

// ---- Zfhmin: flh, a 16-bit load NaN-boxed into an f-register (fsh is the
// integer sh with the f-register's slot). Stream as flw.
.gadget flh
    ldr x19, [_ip]            // fd_off
    ldr x9, [_ip, #8]         // rs1_off
    ldr x10, [_ip, #16]       // imm
    add _ip, _ip, #32
    ldr x7, [_cpu, x9]
    add x7, x7, x10
    read_prep 16, rvflh
    ldrh w11, [x7]
    orr x11, x11, #0xffffffffffff0000  // NaN-box
    str x11, [_cpu, x19]
    gret
    read_bullshit 16, rvflh
