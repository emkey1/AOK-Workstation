#ifndef JIT_H
#define JIT_H
#define ENGINE_JIT 1
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include "misc.h"
#include "emu/mmu.h"
#include "util/list.h"
#include "util/sync.h"

#if ENGINE_JIT

#define JIT_INITIAL_HASH_SIZE (1 << 10)
#define JIT_LOOKUP_STRIPES 64
#define JIT_CACHE_SIZE (1 << 10)
#define JIT_INITIAL_PAGE_HASH_SIZE (1 << 10)

struct jit {
    // there is one jit per address space
    struct mmu *mmu;
    size_t mem_used;
    size_t num_blocks;
    // Set when an amd64 SSE or AVX instruction that can round is translated,
    // and never cleared: see x87_arm in jit/gadgets-aarch64/x87-dbl.S.
    atomic_bool x86_sse_fp;
    // Set once a thread has a floating-point exception unmasked (x86's MXCSR,
    // ppc64's FPSCR), and never cleared: from then on this address space's
    // blocks check for it. Changed under `lock`. See jit_fp_traps_on.
    atomic_bool fp_traps;

    // Buckets of blocks by address, each a chain through jit_block.next.
    struct jit_block **hash;
    size_t hash_size;
    struct jit_block **hash_old;    // outgrown; freed with the jetsam

    // list of jit_blocks that should be freed soon (at the next RCU grace
    // period, if we had such a thing)
    struct jit_block *jetsam;
    // What they come to. Changed under `lock`.
    size_t jetsam_bytes;

    // A way to look up blocks in a page: page_hash_size buckets (a power of
    // two, grown with num_blocks -- see jit_insert), each listing the blocks
    // that start in a page congruent to it. One that ends in the next page is
    // found from there by looking in this one too.
    uintptr_t *page_hash;
    // How many blocks start or end in the pages congruent to each index, for
    // the kernel's writes to guest memory: nearly all are to pages no block is
    // in, and those need not take `lock` to find that out. Changed under it.
#define JIT_PAGE_COUNTS (1 << 12)
    // (page_blocks, the last member)

    struct {
        pthread_mutex_t lock;
        int count; // If positive, don't delete yet, wait_to_delete
        bool ready_to_be_freed; // Should be false initially
    } reference;

    lock_t lock;
    // The block hash's buckets, in JIT_LOOKUP_STRIPES groups, each with a lock
    // of its own, so that a thread whose own cache missed can look a block up
    // without the lock above (nor, if it is there, this one: jit_lookup_shared). Every thread of a process shares one jit, and a
    // miss used to take that one mutex just to read: under sysbench with eight
    // clients, 77% of MariaDB's lock waiting was there. Whoever changes a
    // bucket's chain holds `lock` AND the bucket's stripe; a resize holds them
    // all. Bucket b is in stripe b % JIT_LOOKUP_STRIPES, which the hash sizes
    // (1024 doubled) keep the same across a resize.
    pthread_mutex_t lookup_lock[JIT_LOOKUP_STRIPES];
    wrlock_t jetsam_lock;
    // Set once jit_teardown_lock has acquired jetsam_lock for write, ahead
    // of mem_destroy's own pt_unmap_always call -- see jit_invalidate_lock's
    // comment in jit.c for why pt_unmap_always must skip re-acquiring in
    // that case (the write lock is not recursive).
    bool teardown_locked;
    // Incremented after each jit_free_jetsam in OOM paths; frames compare
    // against last_block_cleanup_seq to detect stale last_block pointers.
    atomic_uint cleanup_seq;
    // How many threads are currently trying to take jetsam_lock for write.
    // Raised before the attempt and lowered after; the JIT loops check it at
    // every block boundary and exit jit_enter while it is non-zero, releasing
    // their read locks promptly -- even if a linked-block cycle somehow forms.
    //
    // A COUNT rather than a flag, because the threads of one process reach the
    // write lock independently and constantly: every return from the JIT runs
    // jit_cleanup_jetsam_if_needed, so two siblings both find jetsam pending
    // whenever an mmap has just invalidated blocks. As a flag, the first of
    // them to finish stored 0 while the second was still waiting -- and with
    // nothing then asking readers to stand aside, a sibling burning CPU in
    // guest code re-took the read lock between every one of the waiter's 5ms
    // trywrlock polls, so the waiter ran out its full 5s timeout having freed
    // nothing.
    //
    // Measured on tests/manual/exec_de_thread.c against a glibc root: a
    // pthread_create next to a compute-bound sibling took 6-7 SECONDS, one
    // whole timeout, several times per run. Every raise in jit.c is paired
    // with exactly one matching lower on every path out.
    atomic_uint write_wanted;
    size_t page_hash_size;

    // x86 self-modifying code. See jit_note_code_write in jit.c. Set by the
    // first x86 compile; stores to executable pages are noted from then on.
    atomic_bool track_code_writes;
    // Bumped under lock by each noted store; a compile that finds it moved
    // for one of its pages ran against bytes that were being rewritten.
    uint64_t code_write_seq;
    // JIT_CODE_WRITE_SLOTS entries, allocated by the first noted store.
    struct jit_code_write *code_writes;
    // Code reached through more than one mapping. See jit_shared_code in
    // jit.c. Set by the first compile from a MAP_SHARED page; stores to shared
    // pages are noted from then on, by what they map.
    atomic_bool track_shared_code;
    // The guest pages holding blocks compiled from shared memory, findable by
    // what they map. NULL until the first.
    struct jit_shared_code *shared_code;

    // Fork inheritance (jit_fork in jit.c). `lineage` is shared with the
    // children forked from this address space, NULL until the first fork;
    // `origin` is the parent's, which this jit's misses consult first.
    struct jit_lineage *lineage;
    struct jit_lineage *origin;

    // Set by a thread that enters translated code, taken back by jit_idle_age.
    atomic_bool ran;
    // kernel/jit_idle.c's: ticks since it last ran, and the last pass that
    // visited this.
    unsigned idle_ticks;
    unsigned long idle_pass;

    // Shared text (jit/jit/text.inc). For a table of blocks that address spaces share,
    // what it is the table of: it has no mmu, no page lists, and no page_blocks. For an
    // address space's own, those it uses, and those it has left, which wait for its
    // threads to be out of them. Changed under `lock`.
    struct jit_text *text;
    struct jit_texts *_Atomic texts;
    struct jit_texts *texts_old;
    struct jit_text_use *texts_left;

    atomic_uint page_blocks[JIT_PAGE_COUNTS];
};

// this is roughly the average number of instructions in a basic block according to anonymous sources
// times 4, roughly the average number of gadgets/parameters in an instruction, according to anonymous sources
#define JIT_BLOCK_INITIAL_CAPACITY 16

// Lists that take two words in an entry and one in the head, where struct list takes
// two in both. A word is the address of the next entry's struct jit_link, or 0, and its
// lowest bit is the list's own to use.
struct jit_link {
    uintptr_t next;
    uintptr_t *at; // the word that leads here; NULL if it is on no list
};

static inline struct jit_link *jit_link_of(uintptr_t word) {
    return (struct jit_link *) (word & ~(uintptr_t) 1);
}

static inline void jit_link_add(uintptr_t *head, struct jit_link *link, unsigned bit) {
    link->next = *head;
    link->at = head;
    if (link->next != 0)
        jit_link_of(link->next)->at = &link->next;
    *head = (uintptr_t) link | bit;
}

static inline void jit_link_remove(struct jit_link *link) {
    if (link->at == NULL)
        return;
    *link->at = link->next;
    if (link->next != 0)
        jit_link_of(link->next)->at = link->at;
    link->next = 0;
    link->at = NULL;
}

// There are millions of these, most with fewer than twenty words of code, and all
// of a device's are kept to a limit (kernel/jit_idle.c): what comes before code[]
// was once more than half of them.
struct jit_block {
    guest_addr_t addr;
    // Words in code[], and there is no room for more.
    unsigned used;
    // The last byte it was translated from, less addr: jit_block_end.
    unsigned short span;
    // The code[] slot holding this block's own address (i386 call gadgets), and
    // those of the ip values in the last gadget (jit_block_jump_ip): how far from
    // the end of code[], or 0. A copy of the block must point the first at itself.
    unsigned short patch_back;
    unsigned short jump_back[2];
    bool is_jetsam;
    // How many passes of jit_age_blocks it has been through since a thread last
    // looked it up. 0 if anything jumps to it directly: a pass undoes those jumps,
    // so that whoever runs it again has to look it up. Written by many at once.
    unsigned char age;
    // And how often it was looked up again after such a pass, up to JIT_USES_MOST.
    unsigned char uses;
    // Not a function of the code bytes alone, so not for the exec cache
    // (jit.c): an hle_call gadget, chosen by which library the mapping is, or
    // a block carrying ISH_JIT_PROFILE's counters.
    bool no_share : 1;
    // Made while a page of its code was not there: it ends in that fault, or
    // was made without looking past it. This address space drops it when the
    // page comes (swap_fault_page_locked, pt_unmap, pt_set_flags); a copy in
    // another, where the page may be there already, would fault for ever.
    bool fetch_failed : 1;
    // Translated with jit.fp_traps set. No block is kept that differs from it.
    bool fp_traps : 1;
    // Fork inheritance (jit_inherit, jit_donate): the parent had this one as well,
    // or a child took a copy of it or gave it.
    bool copied : 1;
    bool lent : 1;
    // In a table that address spaces share (jit/jit/text.inc): `page`, which those
    // have no use for, then holds the table.
    bool in_text : 1;
    // Has an SSE operation that rounds: see jit.x86_sse_fp.
    bool sse_fp : 1;

    // Blocks that jump to this block: their jump_links[the lowest bit].
    uintptr_t jumps_from;
    struct jit_link jump_links[2];
    // The next in its bucket of the hash table, or, once it has left that, on the
    // list of those to be freed.
    struct jit_block *next;
    // The others that start in its page, and in those congruent to it.
    struct jit_link page;

    unsigned long code[];
};

static inline guest_addr_t jit_block_end(const struct jit_block *block) {
    return block->addr + block->span;
}

static inline unsigned long *jit_block_jump_ip(struct jit_block *block, int i) {
    return block->jump_back[i] != 0 ? &block->code[block->used - block->jump_back[i]] : NULL;
}

// What is there while the block does not jump straight to another: where the guest
// goes, and the tag that tells that from the address of another block's code.
#define JIT_JUMP_TAG (1ul << 63)
static inline unsigned long jit_jump_word(const struct jit_block *target) {
    return (unsigned long) target->addr | JIT_JUMP_TAG;
}

static inline size_t jit_block_size(const struct jit_block *block) {
    return sizeof(struct jit_block) + block->used * sizeof(unsigned long);
}

// Create a new jit
struct jit *jit_new(struct mmu *mmu);
void jit_free(struct jit *jit);

// Exclude any CLONE_VM sibling thread still executing chained JIT code in
// this jit before a full-address-space teardown (mem_destroy) invalidates
// and frees every block. Returns true if the exclusion was actually
// acquired; false on timeout, in which case the caller must proceed
// without it (the teardown cannot be abandoned). The lock is NEVER
// released: jit_free frees the struct the lock lives inside, so the only
// safe shapes are "free while holding" or "never acquired" -- an unlock
// after jit_free is a use-after-free (this happened; see mem_destroy's
// comment). By mem_destroy time the mm refcount is zero, so no thread can
// legitimately be left waiting on it. Mirrors the write_wanted + jetsam
// write-lock protocol every other block-freeing path already uses.
bool jit_teardown_lock(struct jit *jit);

// Same exclusion as jit_teardown_lock, for a live invalidation sweep that
// must release the lock afterward instead of freeing the jit while holding
// it. See jit_invalidate_lock's comment in jit.c for the race this closes.
// Returns false on timeout (caller proceeds unprotected); jit_invalidate_unlock
// is a safe no-op to call even when the paired lock call returned false.
bool jit_invalidate_lock(struct jit *jit);
void jit_invalidate_unlock(struct jit *jit);

// Invalidate all jit blocks in pages start (inclusive) to end (exclusive).
// Locks the jit. Should only be called by memory.c in conjunction with
// mem_changed.
void jit_invalidate_range(struct jit *jit, page_t start, page_t end);
void jit_invalidate_page(struct jit *jit, page_t page);
void jit_invalidate_rect(struct jit *jit, guest_addr_t start, uint64_t stride,
        uint64_t row_bytes, uint32_t rows);
void jit_invalidate_all(struct jit *jit);

// Free every block, for the memory (kernel/jit_idle.c). What is run again is
// translated again. Returns the bytes freed: 0 if a thread would not leave
// translated code in the time this is prepared to wait. The caller keeps the
// address space from going away, and is not in translated code itself.
size_t jit_drop_blocks(struct jit *jit);
// Translations that address spaces share (jit/jit/text.inc). The pages [start, end) are
// about to be something else in this one, or not to be run.
void jit_texts_changed(struct jit *jit, page_t start, page_t end);
// The program says that the code there may have changed.
void jit_texts_flushed(struct jit *jit, page_t start, page_t end);
// A file some program can write through a mapping.
void jit_text_file_written(uint64_t dev, uint64_t ino);
// For jit_idle.c: a pass over those, like jit_age_blocks or jit_drop_blocks; then each
// address space's threads out of them once; then what the pass took out is freed.
size_t jit_texts_pass(bool over, size_t least, unsigned keep, unsigned oldest,
        unsigned long long by_age[], unsigned ticks);
void jit_texts_catch_up(struct jit *jit);
void jit_texts_free_retired(void);
struct jit_texts_stats {
    bool on;                    // (ISH_JIT_SHARE=0 is off)
    unsigned texts;             // stretches of code
    unsigned long uses;         // address spaces that use one, over all of them
    unsigned long long bytes;
};
void jit_texts_get(struct jit_texts_stats *stats);
// Count one more tick without running, or start from 0 if it has run.
void jit_idle_age(struct jit *jit);
// Count one more pass against every block no thread has looked up since the last, and
// free those that have gone without for more than `oldest` of them or are staler than
// `keep`: the passes, weighed by what the block would cost to do without (jit_block_stale).
// The bytes of the others are added to by_age[how stale]. Returns the bytes freed. As
// for jit_drop_blocks, but in parts, and a running program loses nothing it is using.
#define JIT_AGES 256
#define JIT_USES_MOST 3
size_t jit_age_blocks(struct jit *jit, unsigned keep, unsigned oldest,
        unsigned long long by_age[JIT_AGES]);
// What its blocks come to, near enough: read without the lock.
size_t jit_bytes(const struct jit *jit);
// What the blocks of all programs come to.
void jit_blocks_get(unsigned long *blocks, unsigned long long *bytes);
// What they have come to since the start, with those that were freed.
unsigned long long jit_blocks_made(void);
// Call jit_idle_wake (kernel/jit_idle.c) once, when they come to more than this.
void jit_blocks_wake_above(unsigned long long bytes);

// A guest store has just made `page` writable in `tlb`. Called by
// tlb_handle_miss, after the entry is installed, while jit->track_code_writes
// is set (an x86 guest). For an executable page, or a MAP_SHARED one once code
// has been compiled from shared memory, drops the blocks compiled from the
// page -- through every mapping of it -- and records the store, so the next
// compile from the page takes the writable entry away again. Returns false if
// the store could not be recorded, and then the caller must not leave the
// entry writable.
struct tlb;
bool jit_note_code_write(struct jit *jit, page_t page, const struct tlb *tlb);

// A write through mem_ptr (a syscall, a ptrace poke) to a MAP_SHARED page:
// drop the blocks compiled from any mapping of it. A no-op until code has been
// compiled from shared memory. Call with mem locked.
struct pt_entry;
void jit_note_shared_write(struct jit *jit, const struct pt_entry *entry);

// i386 gadget-fusion switches, readable and writable at RUNTIME via
// /proc/ish/i386_jit_fuse. Each bit enables one fused gadget family in
// jit/gen.c; clearing it makes gen fall back to the unfused multi-dispatch
// expansion, so both sides of a fusion live in one binary.
//
// The point of making these live rather than build-time or env-only is
// MEASUREMENT. An env var can only be changed by relaunching, which on a device
// means killing the app (and with it sshd, and the guest /tmp), and it cannot be
// read back to prove it took effect -- two failure modes that silently produced
// meaningless "flat" A/B results before this existed. Here the value that gen.c
// consults and the value `cat` prints are the SAME variable, so a read-back is
// proof of plumbing by construction, and flipping arms costs a file write
// instead of a launch cycle. That makes rep-level interleaving possible, which
// is the only way to keep thermal drift and host load out of a 1-2% result.
//
// Affects NEWLY COMPILED blocks only: already-translated blocks keep whatever
// they were compiled with. A freshly exec'd guest process gets a fresh mm and
// therefore a fresh jit, so running each benchmark rep as its own process is
// enough to pick up a change; nothing invalidates live blocks here on purpose,
// since sweeping another thread's cache from a proc write buys nothing for
// measurement and is a concurrency hazard.
#define JIT_FUSE_ADDR    (1u << 0)  // addr_* folded into the mem load/store gadget
#define JIT_FUSE_MOVMR   (1u << 1)  // mov reg<->[base+disp] in one gadget
#define JIT_FUSE_LEA     (1u << 2)  // lea reg,[base+disp] in one gadget
#define JIT_FUSE_ALU     (1u << 3)  // ALU reg,imm (32-bit) in one gadget
#define JIT_FUSE_PUSHPOP (1u << 4)  // push/pop of a register in one gadget
#define JIT_FUSE_JCC8    (1u << 5)  // 8-bit cmp/test + jcc in one gadget
#define JIT_FUSE_ALURR   (1u << 6)  // ALU reg,reg (32-bit) in one gadget
#define JIT_FUSE_SHIFT   (1u << 7)  // shl/shr/sar reg,imm (32-bit) in one gadget
#define JIT_FUSE_INCDEC  (1u << 8)  // inc/dec reg (32-bit) in one gadget
#define JIT_FUSE_MOVI    (1u << 9)  // mov reg, imm32 in one gadget
#define JIT_FUSE_MOVX    (1u << 10) // movzx reg32, [base+disp] and mov word [base+disp], reg
#define JIT_FUSE_IMUL    (1u << 11) // imul reg32, reg32 in one gadget
#define JIT_FUSE_ADDRSI  (1u << 12) // [base+index*scale+disp] address in one gadget
#define JIT_FUSE_CMPRR   (1u << 13) // cmp/test reg,reg + jcc in one gadget
#define JIT_FUSE_SSEPAIR (1u << 14) // two scalar SSE add/sub/mul reg forms in one gadget
#define JIT_FUSE_COMISJCC (1u << 15) // (u)comiss/sd + jcc in one gadget
#define JIT_FUSE_VADDR (1u << 16) // base+disp folded into vector memory accesses
#define JIT_FUSE_X87ADDR (1u << 17) // base+disp folded into x87 memory accesses
#define JIT_FUSE_X87DBL (1u << 18) // x87 registers held as doubles (x87-dbl.S; the amd64 guest too)
#define JIT_FUSE_X87PAIR (1u << 19) // x87 runs in one gadget: fld fmul faddp, fcomi jcc (x87-chain.S)
#define JIT_FUSE_X87TOP (1u << 20) // x87 registers found when the block is translated (x87-known.S)
#define JIT_FUSE_ALL (JIT_FUSE_ADDR | JIT_FUSE_MOVMR | JIT_FUSE_LEA | \
                      JIT_FUSE_ALU | JIT_FUSE_PUSHPOP | JIT_FUSE_JCC8 | \
                      JIT_FUSE_ALURR | JIT_FUSE_SHIFT | JIT_FUSE_INCDEC | \
                      JIT_FUSE_MOVI | JIT_FUSE_MOVX | JIT_FUSE_IMUL | \
                      JIT_FUSE_ADDRSI | JIT_FUSE_CMPRR | JIT_FUSE_SSEPAIR | JIT_FUSE_COMISJCC | \
                      JIT_FUSE_VADDR | JIT_FUSE_X87ADDR | JIT_FUSE_X87DBL | \
                      JIT_FUSE_X87PAIR | JIT_FUSE_X87TOP)

// The arm64 and riscv64 guests get the same treatment, with their own bit
// namespaces (the values overlap; the arch selects which table applies).
//
// arm64's three lookahead passes shared ONE env var, ISH_ARM64_NO_FUSE, so they
// could only be turned off together. Each has its own bit here so a lever can be
// sized on its own; the env var still clears them all, preserving its meaning as
// the whole-arch bisection hatch -- which now covers four bits, not three.
#define JIT_FUSE_A64_BCOND (1u << 0)  // gen_arm64_peek_bcond: compare + branch
#define JIT_FUSE_A64_LDST  (1u << 1)  // gen_arm64_try_ldst_fusion: load/store RMW
#define JIT_FUSE_A64_LDCMP (1u << 2)  // gen_arm64_try_ld_cmp_fusion: load + compare
// br/blr/ret dispatch straight into an already-translated block at the computed
// target instead of exiting to C. Not a fusion, but the same A/B in the shape
// that matters. Same design as riscv64's (JIT_FUSE_RV_RETCACHE); both engines
// return through a link register and share LINKREG_RET_CACHE_HASH.
#define JIT_FUSE_A64_RETCACHE (1u << 3)
// SIMD element moves through gadgets specialised by element size, fed
// precomputed cpu_state offsets (jit/guest-arm64/simd_spec.S) instead of the
// generic gadgets that decode registers, size and lane at run time.
#define JIT_FUSE_A64_VSPEC (1u << 4)
// Scalar ALU gadgets fed precomputed cpu_state offsets (SP included), the
// same idea for the integer side (jit/guest-arm64/alu_spec.S).
#define JIT_FUSE_A64_OSPEC (1u << 5)
// Loads/stores with writeback (post/pre-index) and register offsets through
// fast gadgets fed slot offsets (jit/guest-arm64/memory.S's _post/_pre/_rx*).
#define JIT_FUSE_A64_LSPEC (1u << 6)
// Not a fusion: backward conditional branches use the gadget layout whose taken
// path is straight-line (loops); see JIT_FUSE_RV_BTFN.
#define JIT_FUSE_A64_BTFN (1u << 7)
// Two gadgets that follow each other in a block become one that does both and
// dispatches once (jit/guest-arm64/frag.h, pairs.h; gen.c's arm64_pair_fuse).
#define JIT_FUSE_A64_PAIR (1u << 8)
// In such a pair, an operand of the second gadget that is the first one's
// result comes over in a host register, not through its cpu_state slot.
#define JIT_FUSE_A64_FWD (1u << 9)
// A run of gadgets the table lists becomes one stitched gadget that runs their
// bodies and dispatches once (jit/guest-arm64/stitch.inc, from stitch.tab;
// docs/gadget_stitching_plan.md). With it on, a block's steps are fused when
// the block ends (gen.c's arm64_block_fuse): stitched runs first, then the
// pairs, as `pair` and `fwd` say, on what is left. `fwd` also lets a stitched
// body take an operand from the body before it (the table's "+n"/"+m").
#define JIT_FUSE_A64_STITCH (1u << 10)
#define JIT_FUSE_A64_ALL (JIT_FUSE_A64_BCOND | JIT_FUSE_A64_LDST | \
                          JIT_FUSE_A64_LDCMP | JIT_FUSE_A64_RETCACHE | \
                          JIT_FUSE_A64_VSPEC | JIT_FUSE_A64_OSPEC | \
                          JIT_FUSE_A64_LSPEC | JIT_FUSE_A64_BTFN | \
                          JIT_FUSE_A64_PAIR | JIT_FUSE_A64_FWD | \
                          JIT_FUSE_A64_STITCH)

// riscv64 had NO switch at all for either of its fusions, so neither could be
// A/B'd without rebuilding. ISH_RISCV64_NO_FUSE now clears both.
#define JIT_FUSE_RV_FOLD (1u << 0)  // gen_riscv64_fold_const: lui/auipc + addi/load
#define JIT_FUSE_RV_JAL  (1u << 1)  // jal_link: call = link write + branch in one
// jalr_cached: dispatch straight into an already-translated block at the
// computed target instead of exiting to C. Not a fusion either, but the same
// A/B in the shape that matters -- clearing the bit emits the old jalr gadget
// and stops the frontend publishing entries, so both arms live in one binary.
// The gadget half is chosen at TRANSLATION time, so a mid-run flip only affects
// newly compiled blocks: an interleaved A/B must start a fresh guest process
// per rep (fresh jit, fresh translations) after flipping the knob.
#define JIT_FUSE_RV_RETCACHE (1u << 2)
// gen_riscv64_try_pair: two 64-bit loads (or stores) off one base in one gadget,
// the ldp/stp RV64 lacks -- register saves and restores in every prologue.
#define JIT_FUSE_RV_PAIR (1u << 3)
// gen_riscv64_try_after_slli/_after_add: slli+srli/srai, slli+add and
// add+load pairs in one gadget each (the shifts RV64GC uses for zext.w/sext
// and shNadd, and indexed loads).
#define JIT_FUSE_RV_ALU (1u << 4)
// gen_riscv64_try_li_branch/_andi_branch: li t,K or andi t,rs,K followed by a
// conditional branch on t, as one compare-and-branch gadget.
#define JIT_FUSE_RV_BRANCH (1u << 5)
// Not a fusion: backward conditional branches use the gadget layout whose taken
// path is straight-line (loops), forward ones the fallthrough-straight layout.
#define JIT_FUSE_RV_BTFN (1u << 6)
// gen_riscv64_try_rcache_run: straight register-only runs keep up to four guest
// registers in host x23-x26 (jit/guest-riscv64/rcache.S).
#define JIT_FUSE_RV_RCACHE (1u << 7)
// Two gadgets that follow each other in a block become one that does both and
// dispatches once: the arm64 guest's JIT_FUSE_A64_PAIR for this one
// (jit/guest-riscv64/frag.h, pairs.h). "fuse2", since "pair" was taken by the
// hand-written ld+ld and sd+sd.
#define JIT_FUSE_RV_FUSE2 (1u << 8)
// ...and hands the first one's result to the second in a host register when
// the second uses it (JIT_FUSE_A64_FWD).
#define JIT_FUSE_RV_FWD (1u << 9)
#define JIT_FUSE_RV_ALL (JIT_FUSE_RV_FOLD | JIT_FUSE_RV_JAL | JIT_FUSE_RV_RETCACHE | \
                         JIT_FUSE_RV_PAIR | JIT_FUSE_RV_ALU | JIT_FUSE_RV_BRANCH | \
                         JIT_FUSE_RV_BTFN | JIT_FUSE_RV_RCACHE | JIT_FUSE_RV_FUSE2 | \
                         JIT_FUSE_RV_FWD)

// The ppc64 guest's: the same two (jit/guest-ppc64/pairs.h).
#define JIT_FUSE_PPC_FUSE2 (1u << 0)
#define JIT_FUSE_PPC_FWD (1u << 1)
#define JIT_FUSE_PPC_ALL (JIT_FUSE_PPC_FUSE2 | JIT_FUSE_PPC_FWD)

// The amd64 guest's bits are not fusions in the i386 sense (two gadgets folded
// into one) but NATIVE-vs-BRIDGE switches, which is the same A/B in the shape
// that matters here: clearing a bit sends the family back to the C helper it
// used to reach through gadget_helper_tlb_N_retint, so both implementations
// live in one binary and the arms differ by a file write.
//
// A bridged amd64 instruction costs three things -- a gadget_amd64_set_rip
// dispatch (the helper re-decodes at CPU_amd64_rip, so every bridge emitter
// must flush the deferred rip), the bridge dispatch itself, and a C helper
// that re-derives operands the translator already knew. A native gadget
// removes all three, which is why these are worth measuring separately.
#define JIT_FUSE_AMD64_INCDEC_REG (1u << 0)  // FF /0,/1 mod==3: inc/dec of a register
#define JIT_FUSE_AMD64_DEADFLAGS  (1u << 1)  // skip flags the next writer overwrites unread
#define JIT_FUSE_AMD64_MOVR       (1u << 2)  // mov r32/r64,r32/r64 specialised per register pair
#define JIT_FUSE_AMD64_ARITHR     (1u << 3)  // add/sub/or/and/xor reg,reg|imm specialised per register
#define JIT_FUSE_AMD64_MEMR       (1u << 4)  // mov r,[base+disp] / mov [base+disp],r on the register cache
#define JIT_FUSE_AMD64_SHIFTR     (1u << 5)  // shl/shr/sar reg,imm (and by 1), rol/ror reg,imm, specialised per register
#define JIT_FUSE_AMD64_INCDECR    (1u << 6)  // inc/dec reg specialised per register
#define JIT_FUSE_AMD64_RESIDENT   (1u << 7)  // the register cache stays unwritten across chained branches
#define JIT_FUSE_AMD64_RETCACHE   (1u << 8)  // ret enters the target block through jit_frame.ret_cache
#define JIT_FUSE_AMD64_SSEPAIR    (1u << 9)  // two scalar SSE add/sub/mul reg forms in one gadget
#define JIT_FUSE_AMD64_COMISJCC   (1u << 10) // (u)comiss/sd + jcc in one gadget
#define JIT_FUSE_AMD64_CMPJCC    (1u << 11) // cmp/test + jcc for r8-r15, bytes and the accumulator forms too
#define JIT_FUSE_AMD64_ALL (JIT_FUSE_AMD64_INCDEC_REG | JIT_FUSE_AMD64_DEADFLAGS | \
                            JIT_FUSE_AMD64_MOVR | JIT_FUSE_AMD64_ARITHR | JIT_FUSE_AMD64_MEMR | \
                            JIT_FUSE_AMD64_SHIFTR | JIT_FUSE_AMD64_INCDECR | JIT_FUSE_AMD64_RESIDENT | \
                            JIT_FUSE_AMD64_RETCACHE | JIT_FUSE_AMD64_SSEPAIR | \
                            JIT_FUSE_AMD64_COMISJCC | JIT_FUSE_AMD64_CMPJCC)

// Live masks. Seeded on first use from the ISH_NO_*_FUSE / ISH_*_NO_FUSE
// environment variables, whose existing semantics are unchanged (set to ANY value
// = that family off; ISH_NO_MOVMR_FUSE still covers LEA, which shared its gate
// before LEA got its own bit).
unsigned i386_jit_fuse_mask(void);
unsigned arm64_jit_fuse_mask(void);
// /proc/ish/arm64_stitch: the stitch table's entries, then the blocks with a
// stitched gadget, the stitched gadgets made and the steps they took in, since
// start (gen.c's arm64_block_fuse). Zeros on a host without the arm64 guest.
void arm64_stitch_stats(unsigned long long out[4]);
unsigned riscv64_jit_fuse_mask(void);
unsigned ppc64_jit_fuse_mask(void);
unsigned amd64_jit_fuse_mask(void);

// Generic access for the /proc/ish/<arch>_jit_fuse nodes. One implementation
// serves all four; the arch picks the mask and the name table.
enum jit_fuse_arch {
    JIT_FUSE_ARCH_I386, JIT_FUSE_ARCH_ARM64, JIT_FUSE_ARCH_RISCV64, JIT_FUSE_ARCH_AMD64,
    JIT_FUSE_ARCH_PPC64,
};
unsigned jit_fuse_mask_get(enum jit_fuse_arch arch);
void jit_fuse_mask_set(enum jit_fuse_arch arch, unsigned mask);
// Walks the arch's table for the show handler; returns NULL past the end.
const char *jit_fuse_name(enum jit_fuse_arch arch, unsigned index, unsigned *bit_out);
// Returns false for a name this arch does not have ("all" is accepted).
bool jit_fuse_set_by_name(enum jit_fuse_arch arch, const char *name, bool on);

// A forked child starts with no blocks; jit_fork lets its misses copy the
// parent's block at the same address when the code under it is still the
// same memory in both. Call jit_lineage_detach before the parent's page tables
// go away, and jit_inherit_set to switch it (/proc/ish/jit_inherit).
void jit_fork(struct jit *parent, struct jit *child);
void jit_lineage_detach(struct jit *jit);
void jit_inherit_set(bool on);
bool jit_inherit_enabled(void);
// The exec cache (jit.c, "The exec cache"), off unless it is turned on.
// Counters for /proc/ish/jit_timing and jit_cache.
struct jit_xcache_stats {
    bool enabled;
    unsigned long hits, misses, stored, refused, dropped;
    unsigned long long bytes;
};
void jit_xcache_get(struct jit_xcache_stats *stats);
// Turn the cache on or off. On also sets randomize_va_space to 0 and holds it
// there; off puts it back and frees the cache. See jit.c.
void jit_xcache_set_enabled(bool on);
// Let go what has not been used since the last time.
void jit_xcache_trim(void);

// Block translation time, per guest architecture (i386, amd64, arm64, riscv64):
// ISH_JIT_TIMING at start-up, or /proc/ish/jit_timing at run time.
// One per guest architecture: i386, amd64, arm64, riscv64, ppc64.
#define JIT_TIMING_ARCHS 5
struct jit_timing_stats {
    bool enabled;
    unsigned long long bytes;
    const char *arch[JIT_TIMING_ARCHS];
    unsigned long long ns[JIT_TIMING_ARCHS];
    unsigned long blocks[JIT_TIMING_ARCHS];
    // Of those, how many were copied from the parent (jit_fork).
    unsigned long inherited[JIT_TIMING_ARCHS];
};
void jit_timing_set(bool on);
void jit_timing_get(struct jit_timing_stats *stats);

// Fault injection for the crash-recovery test (/proc/ish/jit_fault,
// tests/manual/jit_null_dispatch.c): the next JIT entry on the calling thread
// branches to address 0, the fault a null gadget or code pointer causes.
// False, and nothing armed, where that fault cannot be survived (an iOS
// device).
bool jit_null_dispatch_arm(void);
unsigned long jit_null_dispatch_count(void);

bool amd64_jit_is_enabled(void);
void amd64_jit_set_enabled(bool enabled);
// Block-compile accounting for the amd64 frontend, published through
// /proc/ish/amd64_jit. Every compile attempt ends in exactly one of these
// three, so `attempts - successes - fallbacks` is the OOM count -- which is
// what makes a reported zero trustworthy rather than merely quiet.
//
// It exists because the interpreter is being retired and "does the JIT ever
// fail to compile a block?" is the question that decides what a failure has to
// become. ISH_TRACE_AMD64_JIT_STATS only prints its histogram at eight or more
// fallbacks and only to stderr, so it cannot tell a genuine zero from a small
// number, which is the distinction that matters here.
void amd64_jit_compile_stats(unsigned long *attempts, unsigned long *successes,
        unsigned long *fallbacks);
bool i386_single_step_comm_matches(const char *comm);
void i386_single_step_comm_set(const char *comm);
void i386_single_step_comm_get(char *buf, size_t bufsize);
bool i386_no_cache_comm_matches(const char *comm);
void i386_no_cache_comm_set(const char *comm);
void i386_no_cache_comm_get(char *buf, size_t bufsize);
void i386_special_trace_reset(pid_t_ tgid, const char *comm);
void i386_trace_special_op(const char *op, addr_t ip);
void i386_trace_special_reg_op(const char *op, addr_t ip, int reg);
struct cpu_state;
void dump_amd64_cc1_jit_trace(const struct cpu_state *cpu);
void jit_cleanup_jetsam_after_interrupt(struct cpu_state *cpu);

// ISH_TRACE_AMD64_JIT, read once per file that asks. forceinline: in jit.c this
// gates ~5 amd64_jit_debug() points per executed block in the hottest emulator
// loop. As a plain (un-inlined) call the cached check still cost a measurable
// slice; inlined it is a single static load + compare.
static inline __attribute__((always_inline)) bool amd64_jit_debug_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_TRACE_AMD64_JIT") != NULL ? 1 : 0;
    return enabled == 1;
}

#endif

#endif
