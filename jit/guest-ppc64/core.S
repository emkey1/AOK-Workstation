// ppc64 guest core gadgets: the ways out of a block (an interrupt, `sc`, the
// branches that end one), constants, and the TLB helpers every memory gadget
// calls. Operands: gadgets.h.

#include "gadgets.h"
#include "frag.h"
#include "../guest-tlb-helpers.h"

// Exit to the kernel with an interrupt code. [gadget][code][pc][addr]
.gadget interrupt
    ldr _tmp, [_ip]
    ldr x8, [_ip, #8]
    str x8, [_cpu, #CPU_ppc64_pc]
    ldr x8, [_ip, #16]
    str x8, [_cpu, #CPU_segfault_addr]
    strb wzr, [_cpu, #CPU_segfault_was_write]
    // An INT_GPF from here is a fetch from an unmapped page, and its address
    // is the fault's even when it is 0 (a call through NULL): reported, so
    // the kernel delivers SEGV_MAPERR at it rather than SI_KERNEL.
    cmp _tmp, #INT_GPF
    cset w8, eq
    strb w8, [_cpu, #CPU_segfault_reported]
    b jit_exit

// A whole libc function, by the C of jit/hle.c: riscv64's hle_call
// (guest-riscv64/core.S). hle_call leaves the pc at the address LR has, and
// the return goes there as a blr does. [fn | abi<<8][entry pc]
.gadget hle_call
    ldr x8, [_ip]
    hle_small_copy CPU_ppc64_gpr+24, CPU_ppc64_lr, CPU_ppc64_pc, 1f, 2f
2:  ldr x9, [_ip, #8]
    save_c
    mov x0, _cpu                // before x1, which _cpu is, is written
    sub x1, _tlb, #TLB_entries
    mov x2, x8
    mov x3, x9
    bl NAME(hle_call)
    mov x20, x0
    restore_c
    tbnz w20, #31, 1f           // INT_NONE (-1)
    mov w0, w20
    b jit_exit
1:  ldr x8, [_cpu, #CPU_ppc64_pc]
    b ppc64_jump_x8
.extern hle_call

// sc: [gadget][next_pc]. The pc is the instruction after, as Linux has it
// during a system call; a restart steps back over the 4 bytes.
.gadget sc
    ldr x8, [_ip]
    str x8, [_cpu, #CPU_ppc64_pc]
    mov w0, #INT_PPC64_SC
    b jit_exit

// ISH_JIT_PROFILE's count of this block's entries: [gadget][&counter]
.gadget block_count
    ldr x8, [_ip], #8
    ldr x9, [x8]
    add x9, x9, #1
    str x9, [x8]
    gret

f_gadget mov_const
// A branch to a constant address, and the block's end when it is cut off at
// its size limit: the target is tagged with bit 63 until the frontend chains
// it to the block there (jit.c, as for riscv64).
f_gadget b
f_gadget bl

.global ppc64_branch_unchained
ppc64_branch_unchained:
    and x8, _ip, #0x7fffffffffffffff
    str x8, [_cpu, #CPU_ppc64_pc]
    b jit_ret
.global ppc64_chain_poked
ppc64_chain_poked:
    ldur x8, [_ip, #(JIT_BLOCK_addr - JIT_BLOCK_code)]
    str x8, [_cpu, #CPU_ppc64_pc]
    b jit_ret

// frag.h's jump_x8, for the gadgets that seldom run.
.global ppc64_jump_x8
ppc64_jump_x8:
    jump_x8

// ---- TLB helpers (jit/guest-tlb-helpers.h's, for ppc64's pc) ---------------
//
// The fault-restart contract is the other guests': every memory gadget's LAST
// code stream word is its instruction's guest address, and _ip is past it when
// a helper runs, so the segfault paths take the pc from [_ip, #-8].

.extern tlb_handle_miss
.extern tlb_write_ptr_slow
.extern __tlb_read_cross_page
.extern __tlb_write_cross_page

guest_tlb_miss_helpers ppc64, CPU_ppc64_pc
guest_tlb_write_helpers ppc64


