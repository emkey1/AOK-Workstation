// The TLB helpers of the three gadget-only 64-bit guests, arm64, riscv64 and
// ppc64: the two segfault exits, the read and write miss handlers, the slow
// write-pointer path and the page-crossing load and store. Each guest's
// memory gadgets reach them by name, \g\()_handle_read_miss and so on.
//
// riscv64's and ppc64's were copies of arm64's under their own names, with
// the segfault paths writing their own pc field; arm64's alone stashes the
// storing pc for its store watchpoint. They are these two macros now:
//
//   guest_tlb_miss_helpers g, pc      the segfault exits and miss handlers
//   guest_tlb_write_helpers g, watch_ip=0
//                                     the slow write pointer and crosspage
//
// two because arm64's file has two gadgets of its own between the halves,
// and the helpers branch to one another: kept in place, every branch keeps
// its length. Same register convention for all three guests (each guest's
// gadgets.h): x0/x1/x2 are _tmp/_cpu/_tlb, x7 is _addr, and x27 is these
// helpers' own scratch. The fault-restart contract is the same too: every
// memory gadget's LAST code-stream word is its instruction's guest address.

.macro guest_tlb_miss_helpers g, pc
// Both segfault paths also rewind the guest PC to the FAULTING
// INSTRUCTION, read from the fixed [-8] slot of the just-consumed code
// stream: every memory-touching gadget's LAST parameter word is its
// instruction's guest address (emitted by gen_step_arm64, _riscv64 or _ppc64), and every
// gadget advances _ip past all its params before any prep macro can
// fault, so [_ip, #-8] is always that address here. Without this, an
// INT_PF resolved by the kernel (the everyday case: first write to a
// copy-on-write page after fork) resumed at the BLOCK-START pc,
// re-executing every instruction before the faulting one — real bug:
// busybox sh crashed post-fork because musl's __syscall_ret block did
// `mov x0,#-1` before the errno store, the store CoW-faulted, and the
// rerun computed the errno pointer from the clobbered x0. Re-executing
// just the faulting instruction is sound: its inputs are untouched at
// fault time (writeback in the load/store gadgets happens after the
// access).
.global \g\()_segfault_read
\g\()_segfault_read:
    ldur x9, [_ip, #-8]
    str x9, [_cpu, #\pc]
    ldr x8, [_tlb, #(-TLB_entries+TLB_segfault_addr)]
    str x8, [_cpu, #CPU_segfault_addr]
    strb wzr, [_cpu, #CPU_segfault_was_write]
    mov w0, #INT_PF
    b jit_exit

.global \g\()_segfault_write
\g\()_segfault_write:
    ldur x9, [_ip, #-8]
    str x9, [_cpu, #\pc]
    ldr x8, [_tlb, #(-TLB_entries+TLB_segfault_addr)]
    str x8, [_cpu, #CPU_segfault_addr]
    mov w9, #1
    strb w9, [_cpu, #CPU_segfault_was_write]
    mov w0, #INT_PF
    b jit_exit

// Real bug caught by testing: these routines used x19 as their own scratch
// to stash the C call's return value across restore_c. But x19 (like
// x19-x26 generally) is exactly the register range ldp_gadget/stp_gadget
// (memory.S) hold their own live cross-call state in (rt/rt2/rn/mode/
// offset -- chosen specifically because x19-x28 are callee-saved and
// "guaranteed to survive any well-behaved C function call", per this
// file's own earlier header comment). These hand-written routines are not
// "well-behaved" in that sense: they clobber x19 without saving/restoring
// it, silently corrupting a caller's live offset (e.g. ldp/stp's
// pre/post-index displacement) on every miss/slow-path/crosspage call.
// restore_c only reloads x0-x18+lr, so x19 can't be used as scratch here
// either without permanently losing the caller's value. Fixed by using
// x27 instead -- unused by every gadget in this port so far, genuinely
// free for these routines' own internal use.
.global \g\()_handle_read_miss
\g\()_handle_read_miss:
    // The second chance (emu/tlb.h, TLB_VICTIMS): the page most recently
    // evicted from the table is the other of two pages that share an entry
    // and are used in turn. Found, it changes places with the one in the
    // entry, here, without the trip to C. A real miss pays the four
    // instructions down to the branch. x27 is this helper's own; x9-x11 are
    // the probe's scratch.
    ldur x11, [_tlb, #(TLB_victim - TLB_entries + TLB_ENTRY_page)]
    and x9, x7, #0xfffffffffffff000
    cmp x9, x11
    b.ne 1f
    eor x10, x7, x7, lsr #10
    ubfx x10, x10, #12, #10
    add x10, x10, x10, lsl #1
    add x10, _tlb, x10, lsl #3          // the page's entry
    sub x27, _tlb, #(TLB_entries - TLB_victim)
    .irp field, TLB_ENTRY_page, TLB_ENTRY_page_if_writable, TLB_ENTRY_data_minus_addr
    ldr x9, [x27, #\field]
    ldr x11, [x10, #\field]
    str x9, [x10, #\field]
    str x11, [x27, #\field]
    .endr
    add x7, x9, x7                      // x9: the found entry's data_minus_addr
    ret
1:
    save_c
    sub x0, _tlb, #TLB_entries
    mov x1, _addr
    mov x2, #MEM_READ
    bl NAME(tlb_handle_miss)
    mov x27, x0
    restore_c
    cbz x27, \g\()_segfault_read
    mov _addr, x27
    ret

.global \g\()_handle_write_miss
\g\()_handle_write_miss:
    // The second chance (emu/tlb.h, TLB_VICTIMS): the page most recently
    // evicted from the table is the other of two pages that share an entry
    // and are used in turn. Found, it changes places with the one in the
    // entry, here, without the trip to C. A real miss pays the four
    // instructions down to the branch. x27 is this helper's own; x9-x11 are
    // the probe's scratch.
    // (write_prep has already found the table current and no revalidation due.)
    ldur x11, [_tlb, #(TLB_victim - TLB_entries + TLB_ENTRY_page_if_writable)]
    and x9, x7, #0xfffffffffffff000
    cmp x9, x11
    b.ne 1f
    str x9, [_tlb, #(-TLB_entries+TLB_dirty_page)]
    eor x10, x7, x7, lsr #10
    ubfx x10, x10, #12, #10
    add x10, x10, x10, lsl #1
    add x10, _tlb, x10, lsl #3          // the page's entry
    sub x27, _tlb, #(TLB_entries - TLB_victim)
    .irp field, TLB_ENTRY_page, TLB_ENTRY_page_if_writable, TLB_ENTRY_data_minus_addr
    ldr x9, [x27, #\field]
    ldr x11, [x10, #\field]
    str x9, [x10, #\field]
    str x11, [x27, #\field]
    .endr
    add x7, x9, x7                      // x9: the found entry's data_minus_addr
    ret
1:
    save_c
    sub x0, _tlb, #TLB_entries
    mov x1, _addr
    mov x2, #MEM_WRITE
    bl NAME(tlb_handle_miss)
    mov x27, x0
    restore_c
    cbz x27, \g\()_segfault_write
    mov _addr, x27
    ret
.endm

.macro guest_tlb_write_helpers g, watch_ip=0
.global \g\()_resolve_write_ptr
\g\()_resolve_write_ptr:
    // Stash the storing instruction's guest pc for the ISH_ARM64_WATCH_LO16
    // store watchpoint (tlb_write_ptr_slow), arm64 only. [_ip, #-8] is the
    // gadget's trailing orig_ip word, the same convention the segfault paths
    // above rely on; x9 is prep-macro scratch, dead at this point.
    .if \watch_ip
    ldur x9, [_ip, #-8]
    str x9, [_tlb, #(-TLB_entries+TLB_watch_ip)]
    .endif
    save_c
    sub x0, _tlb, #TLB_entries
    mov x1, _addr
    bl NAME(tlb_write_ptr_slow)
    mov x27, x0
    restore_c
    cbz x27, \g\()_segfault_write
    mov _addr, x27
    ret

// Real bug caught by testing: _cpu is aliased to x1 (gadgets.h), the same
// TWO real register-aliasing bugs caught here, one by testing, one by
// the fix for the first: the AAPCS64 argument registers x0/x1/x2 ARE the
// gadget convention's _tmp/_cpu/_tlb, so argument setup order is load-
// bearing in both directions. The original wrote x1 (arg1 = addr) first,
// clobbering _cpu before arg2 (= _cpu + LOCAL_value) read it. The first
// "fix" moved the arg2 computation to the top -- which writes x2,
// clobbering _tlb before arg0 (= _tlb - TLB_entries) read it, sending a
// wild tlb pointer into __tlb_read_cross_page (caught by the page-
// straddling case in tests/arm64/arm64_dpextra.s, host-crashing on
// tlb->mmu). The only safe order consumes x2 first and writes x1 last:
//   x0 <- f(x2)   (reads _tlb; x0/_tmp holds nothing live)
//   x2 <- f(x1)   (reads _cpu, overwrites _tlb -- already consumed)
//   x3 <- x27
//   x1 <- x7      (overwrites _cpu -- already consumed; x7/_addr last-read here)
// Also uses x27 (not x19) for the size argument gadgets.h's bullshit macro
// passes in -- same x19-corrupts-the-caller's-live-offset bug as the miss
// handlers above, just via argument-passing instead of return-stash.
//
// Serves BOTH reads and crosspage WRITES (i386's design, mirrored): for a
// write, this fills LOCAL_value with the current guest bytes, stashes the
// guest address in LOCAL_value_addr, and redirects _addr to the buffer so
// the gadget's store writes into it; write_done then detects the redirect
// and crosspage_store (below) flushes the buffer back to guest
// memory at the stashed address.
.global \g\()_crosspage_load
\g\()_crosspage_load:
    save_c
    sub x0, _tlb, #TLB_entries
    mov x2, LOCAL_value
    add x2, _cpu, x2
    mov x3, x27             // size in bytes, set by the caller (gadgets.h's bullshit macro)
    mov x1, _addr
    bl NAME(__tlb_read_cross_page)
    mov x27, x0
    restore_c
    cbz x27, \g\()_segfault_read
    str _addr, [_cpu, #LOCAL_value_addr]
    mov _addr, LOCAL_value
    add _addr, _cpu, _addr
    ret

// Real bug caught by re-reading i386's flow (not by a failing test --
// nothing exercises crosspage writes yet): this used `mov x1, _addr` for
// the guest address, but by flush time _addr has been REDIRECTED to the
// LOCAL_value buffer by crosspage_load above -- the guest address
// only survives in LOCAL_value_addr, which is where i386's own
// crosspage_store (jit/gadgets-aarch64/memory.S:138) reloads it from.
// LOCAL_value_addr was also widened to 64 bits (jit/frame.h) since arm64
// guest addresses don't fit the old 32-bit addr_t field.
.global \g\()_crosspage_store
\g\()_crosspage_store:
    save_c
    // Same argument-order constraint as crosspage_load above:
    // consume x2 (_tlb) before writing it, write x1 (_cpu) last.
    sub x0, _tlb, #TLB_entries
    ldr x3, [_cpu, #LOCAL_value_addr] // guest addr, staged in x3 while _cpu is intact
    mov x2, LOCAL_value
    add x2, _cpu, x2
    mov x1, x3
    mov x3, x27             // size in bytes, set by the caller (gadgets.h's write_bullshit)
    bl NAME(__tlb_write_cross_page)
    mov x27, x0
    restore_c
    cbz x27, \g\()_segfault_write
    ret
.endm

// ---- Short copies in one go: hle_call's (the three guests') and arm64's MOPS ----

// Branch to \fail unless page_if_writable in the TLB is good as it stands
// (what write_prep asks before each store). Clobbers x11-x13.
.macro writes_as_probed fail
    ldr x11, [_tlb, #(-TLB_entries+TLB_mmu)]
    ldr x12, [_tlb, #(-TLB_entries+TLB_mem_changes)]
    ldr x13, [x11, #MMU_changes]
    cmp x12, x13
    b.ne \fail
    ldrb w13, [x11, #MMU_requires_write_revalidate]
    cbnz w13, \fail
.endm

// \out = host pointer for guest \addr if the TLB entry's \field holds its
// page, else branch to \fail. Clobbers x11-x13.
.macro host_ptr addr, out, field, fail
    and x11, \addr, #0xfffffffffffff000
    ubfx x12, \addr, #12, #10
    eor x12, x12, \addr, lsr #22
    and x12, x12, #(1 << TLB_BITS) - 1
    mov w13, #TLB_ENTRY_SIZE
    madd x12, x12, x13, _tlb
    ldr x13, [x12, #\field]
    cmp x11, x13
    b.ne \fail
    ldr x13, [x12, #TLB_ENTRY_data_minus_addr]
    add \out, x13, \addr
.endm

// Copy x14 bytes, 1 to 64, from x17 to x16, host pointers: every load before
// any store, so a memmove whichever way the two overlap. Clobbers x11-x13,
// x16, x17 and v0-v3.
.macro copy_1_to_64
    add x12, x17, x14          // source end
    add x13, x16, x14          // destination end
    cmp x14, #16
    b.lo .Lcopy3_\@
    cmp x14, #32
    b.ls .Lcopy2_\@
    ldp q0, q1, [x17]          // 33..64
    ldp q2, q3, [x12, #-32]
    stp q0, q1, [x16]
    stp q2, q3, [x13, #-32]
    b .Lcopied_\@
.Lcopy2_\@:
    ldr q0, [x17]              // 16..32
    ldr q1, [x12, #-16]
    str q0, [x16]
    str q1, [x13, #-16]
    b .Lcopied_\@
.Lcopy3_\@:
    cmp x14, #8
    b.lo .Lcopy4_\@
    ldr x11, [x17]             // 8..15
    ldr x12, [x12, #-8]
    str x11, [x16]
    str x12, [x13, #-8]
    b .Lcopied_\@
.Lcopy4_\@:
    cmp x14, #4
    b.lo .Lcopy6_\@
    ldr w11, [x17]             // 4..7
    ldr w12, [x12, #-4]
    str w11, [x16]
    str w12, [x13, #-4]
    b .Lcopied_\@
.Lcopy6_\@:
    lsr x11, x14, #1           // 1..3: first, middle, last
    ldrb w12, [x17]
    ldrb w13, [x17, x11]
    add x17, x17, x14
    ldurb w17, [x17, #-1]
    strb w12, [x16]
    strb w13, [x16, x11]
    add x16, x16, x14
    sturb w17, [x16, #-1]
.Lcopied_\@:
.endm

// hle_call with a memcpy or memmove of 1 to 64 bytes, each side inside one
// page the TLB has: done here, since the way to the C and back costs several
// times the copy. That is most calls: a sort moves its elements by 8 bytes a
// call. x8 is the function word (jit/hle.c: 0 and 1 are the two, 0x300 the
// ABI, and 0x400 stands for "to the C", where calls are counted). Goes to
// \done with the pc at the return address, which \ret is the offset of, or
// to \fail with nothing done; \args is the first argument's offset, and it
// is the result too.
.macro hle_small_copy args, ret, pc, done, fail
    and w9, w8, #0xfffffcff
    cmp w9, #1
    b.hi \fail
    mov x10, #\args            // past an add's 12 bits on ppc64
    add x10, _cpu, x10
    ldp x15, x22, [x10]        // destination, source
    ldr x14, [x10, #16]
    sub x11, x14, #1
    cmp x11, #63
    b.hi \fail
    writes_as_probed \fail
    and x11, x15, #0xfff
    add x11, x11, x14
    cmp x11, #0x1000
    b.hi \fail
    and x11, x22, #0xfff
    add x11, x11, x14
    cmp x11, #0x1000
    b.hi \fail
    host_ptr x15, x16, TLB_ENTRY_page_if_writable, \fail
    host_ptr x22, x17, TLB_ENTRY_page, \fail
    and x11, x15, #0xfffffffffffff000
    str x11, [_tlb, #(-TLB_entries+TLB_dirty_page)]
    copy_1_to_64
    ldr x10, [_cpu, #\ret]
    str x10, [_cpu, #\pc]
    b \done
.endm
