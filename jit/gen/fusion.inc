// Part of jit/gen.c, which #includes it here: the live fusion masks, the arm64
// and riscv64 fused pairs, and the arm64 stitched runs. Not compiled on its
// own: kept in gen.c's translation unit, which every part of the translator
// shares: gen() and the gadget macros inline into each emission.

// ---- Live fusion mask (see jit/jit.h and /proc/ish/i386_jit_fuse) ----------
//
// -1 means "not yet seeded from the environment". Every gate below reads this
// through i386_jit_fuse_mask() on each call rather than caching the answer in a
// per-site `static`, which is the whole point: a cached gate would consult a
// stale value after the first block compiled and silently ignore every later
// write to the proc node, turning the knob into a liar. That is exactly the
// silent-plumbing failure mode this facility exists to eliminate, so it must not
// be reintroduced here for the sake of one relaxed atomic load per translated
// operand (translation-time, not execution-time).
static atomic_int i386_fuse_mask = -1;
static atomic_int arm64_fuse_mask = -1;
static atomic_int riscv64_fuse_mask = -1;
static atomic_int amd64_fuse_mask = -1;
static atomic_int ppc64_fuse_mask = -1;

// One table-driven implementation for all three guests. Each domain carries its
// live mask, its full-on value, its name table, and a seeder that reads the
// arch's existing env vars so their documented behaviour is untouched.
//
// -1 means "not yet seeded". Every gate reads through jit_fuse_mask_get() on each
// call and NEVER caches the answer in a per-site static. A cached gate consults a
// stale value after the first block compiles and then silently ignores every later
// write to the proc node -- the knob becomes a liar, which is the exact failure
// class this facility exists to remove. arm64's old arm64_fusion_disabled() had
// precisely that cache. Worth one relaxed atomic load per translated instruction,
// which is translation time, not execution time.
struct jit_fuse_entry { const char *name; unsigned bit; };
struct jit_fuse_domain {
    atomic_int *mask;
    unsigned all;
    const struct jit_fuse_entry *names;
    unsigned n_names;
    unsigned (*seed)(void);
};

static unsigned i386_fuse_seed(void) {
    unsigned v = JIT_FUSE_ALL;
    // Existing semantics preserved exactly: set to ANY value disables.
    // ISH_NO_MOVMR_FUSE still covers LEA, which shared movmr's gate before LEA
    // was given its own bit for independent A/B.
    if (getenv("ISH_NO_ADDR_FUSE") != NULL)    v &= ~JIT_FUSE_ADDR;
    if (getenv("ISH_NO_MOVMR_FUSE") != NULL)   v &= ~(JIT_FUSE_MOVMR | JIT_FUSE_LEA);
    if (getenv("ISH_NO_ALU_FUSE") != NULL)     v &= ~JIT_FUSE_ALU;
    if (getenv("ISH_NO_PUSHPOP_FUSE") != NULL) v &= ~JIT_FUSE_PUSHPOP;
    return v;
}
// ---- arm64, riscv64 and ppc64 guests: fused pairs ------------------------------------
// When a translation step's gadget and the previous step's are a pair in the
// guest's pairs.h, the two become the one gadget that does both: the first
// gadget's word is replaced, and the second's is taken out from between the
// two sets of parameters. See jit/guest-arm64/frag.h.
static inline unsigned jit_pair_slot(unsigned long a, unsigned long b) {
    uint64_t h = (uint64_t) a * 0x9e3779b97f4a7c15ull ^ (uint64_t) b * 0xc2b2ae3d27d4eb4full;
    return (unsigned) (h >> 40) & (JIT_PAIR_HASH - 1);
}
static void jit_pair_set_init(struct jit_pair_set *set) {
    for (unsigned i = 0; i < set->n; i++) {
        unsigned slot = jit_pair_slot((unsigned long) set->pairs[i].a, (unsigned long) set->pairs[i].b);
        while (set->hash[slot] != 0)
            slot = (slot + 1) & (JIT_PAIR_HASH - 1);
        set->hash[slot] = (uint16_t) (i + 1);
    }
}

// The pair of these two gadgets, the first with `a_words` words to its step
// (itself and its parameters, and nothing after them: or what follows the
// parameters is not the second), or NULL.
static const struct jit_pair *jit_pair_find(const struct jit_pair_set *set, unsigned long a, unsigned long b, unsigned a_words) {
    unsigned slot = jit_pair_slot(a, b);
    for (unsigned i; (i = set->hash[slot]) != 0; slot = (slot + 1) & (JIT_PAIR_HASH - 1)) {
        const struct jit_pair *p = &set->pairs[i - 1];
        if ((unsigned long) p->a == a && (unsigned long) p->b == b)
            return p->a_words == a_words ? p : NULL;
    }
    return NULL;
}
// The cpu_state slot an operand reads, from its parameter word: kind is
// pairs.h's OPS_ kind (PAIR_OP_*), reg_base the offset of the guest's register
// 0. ~0ul: none (a register-31 operand of PAIR_OP_REG_NOT31 reads zero).
static inline unsigned long jit_pair_op_slot(unsigned long reg_base, unsigned kind, unsigned long word) {
    switch (kind) {
        case PAIR_OP_SLOT: return word;
        case PAIR_OP_REG: return reg_base + 8 * (word & 0x1f);
        case PAIR_OP_REG8: return reg_base + 8 * ((word >> 8) & 0x1f);
        case PAIR_OP_REG_NOT31:
            if ((word & 0x1f) != 31)
                return reg_base + 8 * (word & 0x1f);
            return ~0ul;
    }
    return ~0ul;
}

// Forwarding: the first gadget's result goes to the slot named by its first
// parameter (`dest`); if an operand of the second (its parameters at
// `params`) is that slot, the pair that hands it over in a host register does
// the same thing without the trip through memory. Which operand, 0 or 1; -1
// for neither, or for a pair with no such form.
static int jit_pair_forwards(const struct jit_pair_set *set, const struct jit_pair *p, const unsigned long *params, unsigned long dest) {
    for (unsigned k = 0; k < 2 && p->fused_fw[k] != NULL; k++)
        if (jit_pair_op_slot(set->reg_base, p->op[k].kind, params[p->op[k].index]) == dest)
            return (int) k;
    return -1;
}

// `from`: where the step that just ran put its first word. The set's hash is
// already built (the callers' pthread_once).
static void jit_pair_fuse(struct gen_state *state, unsigned from, const struct jit_pair_set *set, bool forward) {
    unsigned prev = state->pair_prev;
    state->pair_prev = UINT_MAX;
    if (state->size == from)
        return;
    unsigned long *code = state->block->code;
    if (unlikely(state->jitprof != NULL)) {
        // For the profile: could this step have been fused onto the one
        // before it, had that one not been taken by a pair of its own? (The
        // pass fuses the first pair it comes to; this is what a different
        // choice would have had to choose from.)
        if (state->pair_seen_words != 0) {
            const struct jit_pair *p = jit_pair_find(set, state->pair_seen, code[from], state->pair_seen_words);
            if (p != NULL)
                jitprof_note_fusable(state->jitprof, forward ? 2 + (unsigned) jit_pair_forwards(set, p, &code[from + 1], state->pair_seen_dest) : 1);
        }
        state->pair_seen = code[from];
        state->pair_seen_dest = state->size > from + 1 ? code[from + 1] : ~0ul;
        state->pair_seen_words = state->size - from;
    }
    if (prev != UINT_MAX) {
        const struct jit_pair *p = jit_pair_find(set, code[prev], code[from], from - prev);
        if (p != NULL) {
            void (*fused)(void) = p->fused;
            int fw = forward ? jit_pair_forwards(set, p, &code[from + 1], code[prev + 1]) : -1;
            if (fw >= 0)
                fused = p->fused_fw[fw];
            if (unlikely(state->jitprof != NULL))
                jitprof_note_fused(state->jitprof, 2 + (unsigned) fw);
            code[prev] = (unsigned long) fused;
            memmove(&code[from], &code[from + 1], (state->size - from - 1) * sizeof(code[0]));
            state->size--;
            // The step's own records of where its words are (the chain links
            // of a branch) moved down with them.
            for (unsigned j = 0; j < 2; j++)
                if (state->jump_ip[j] > from)
                    state->jump_ip[j]--;
            return; // a pair is not the head of another
        }
    }
    state->pair_prev = from;
}

#if defined(ISH_JIT_ARM64_GUEST)
// FUSE2(a, b) by whether a leaves a result in a register (HR_a) and how many
// operands b can take from one (K_b): which gadgets exist, and b's operands.
#define FUSE2(a, b) A64_FUSE2_SEL(HR_##a, K_##b)(a, b)
#define A64_FUSE2_SEL(h, k) A64_FUSE2_SEL_(h, k)
#define A64_FUSE2_SEL_(h, k) A64_FUSE2_##h##_##k
#define A64_FUSE2_0_0(a, b) A64_PAIR(a, b, NULL, NULL, {0, PAIR_OP_NONE}, {0, PAIR_OP_NONE})
#define A64_FUSE2_0_1(a, b) A64_FUSE2_0_0(a, b)
#define A64_FUSE2_0_2(a, b) A64_FUSE2_0_0(a, b)
#define A64_FUSE2_1_0(a, b) A64_FUSE2_0_0(a, b)
#define A64_FUSE2_1_1(a, b) A64_FW1(a, b) A64_PAIR(a, b, gadget_arm64_f2n_##a##__##b, NULL, OPS_##b, {0, PAIR_OP_NONE})
#define A64_FUSE2_1_2(a, b) A64_FW1(a, b) A64_FW2(a, b) \
    A64_PAIR(a, b, gadget_arm64_f2n_##a##__##b, gadget_arm64_f2m_##a##__##b, OPS_##b)

#define A64_PAIR(a, b, fn, fm, ...) extern void gadget_arm64_##a(void); extern void gadget_arm64_##b(void); \
    extern void gadget_arm64_f2_##a##__##b(void);
#define A64_FW1(a, b) extern void gadget_arm64_f2n_##a##__##b(void);
#define A64_FW2(a, b) extern void gadget_arm64_f2m_##a##__##b(void);
#include "jit/guest-arm64/pairs.h"
#undef A64_PAIR
#undef A64_FW1
#undef A64_FW2
static const struct jit_pair arm64_pairs[] = {
#define A64_PAIR(a, b, fn, fm, ...) {gadget_arm64_##a, gadget_arm64_##b, gadget_arm64_f2_##a##__##b, \
    {fn, fm}, 1 + NP_##a, {__VA_ARGS__}},
#define A64_FW1(a, b)
#define A64_FW2(a, b)
#include "jit/guest-arm64/pairs.h"
#undef A64_PAIR
#undef A64_FW1
#undef A64_FW2
#undef FUSE2
};
_Static_assert(sizeof(arm64_pairs) / sizeof(arm64_pairs[0]) * 3 < JIT_PAIR_HASH, "arm64 pair table: raise JIT_PAIR_HASH");
static struct jit_pair_set arm64_pair_set = {arm64_pairs, sizeof(arm64_pairs) / sizeof(arm64_pairs[0]),
    offsetof(struct cpu_state, arm64_regs), {0}};
static pthread_once_t arm64_pair_once = PTHREAD_ONCE_INIT;
static void arm64_pair_init(void) {
    jit_pair_set_init(&arm64_pair_set);
}
static void arm64_pair_fuse(struct gen_state *state, unsigned from) {
    unsigned mask = arm64_jit_fuse_mask();
    if (state->single_step || !(mask & JIT_FUSE_A64_PAIR)) {
        state->pair_prev = UINT_MAX;
        return;
    }
    pthread_once(&arm64_pair_once, arm64_pair_init);
    jit_pair_fuse(state, from, &arm64_pair_set, (mask & JIT_FUSE_A64_FWD) != 0);
}

// ---- arm64 guest: stitched runs, and the block-end pass ----------------------
// A stitched gadget runs the bodies of a run of gadgets one after another and
// dispatches once (jit/guest-arm64/stitch.inc; docs/gadget_stitching_plan.md).
// Which runs is a table chosen from profiles (stitch.tab -> stitch.h). A run
// can only be matched whole, which the step-at-a-time pair pass cannot do, so
// with JIT_FUSE_A64_STITCH each step's place is recorded as it is made
// (arm64_note_step) and the block is fused when it ends (arm64_block_fuse,
// from gen_end): first the longest runs the table has, left to right, each
// becoming its stitched gadget; then the pairs, made from what is left exactly
// as jit_pair_fuse makes them. Then the stream is closed up: a stitched
// gadget's or a pair's first word is replaced, the others' words are taken out
// from between the parameters, and the chain links (jump_ip) move with them.
//
// A step is what one gen_step_arm64 put in the stream: its gadget's word, then
// its parameters. A step that put nothing (a NOP, BTI, PACIASP) keeps two
// pairs apart, as in jit_pair_fuse, and does not keep a run apart: the
// profiles the table comes from never see it. arm64 steps only append, never
// rewrite what an earlier step put (only the x86 front ends shrink the stream),
// so the recorded places hold until the block ends.
//
// Forwarding. A body may take either of its first two operands from the
// result of a body before it in the run, in a host register, instead of from
// the operand's slot: from the body just before, the register that body left
// it in (pairs.h's R_: x12 for what computes, x17 for what loads), as the
// second of a pair does (frag.h's fuse2); from further back, a copy of it the
// stitched gadget keeps in a register no body writes (tools/gen-stitch.py) --
// whichever gadgets they are, since every body takes a forwarded operand the
// same way. An operand can take the result of step i when step i is the last
// before it to write the operand's slot, and leaves what it wrote in a
// register. That is a property of the steps' parameters, so it is part of the
// key: a table entry is a run of (gadget, shape), the shape how many steps
// back each operand's result is, 0 none (stitch.h's arm64_stitch_shape; in
// stitch.tab "+n<d>", "+m<d>"), counted inside the run. The profiles record
// the shape of every step against the block (arm64_chain_note,
// jitprof_note_shape). A body that does not forward is always correct, so an
// entry without the shape is the fallback.
// What a gadget writes in cpu_state besides NZCV (stitch.h's arm64_chain_info):
// anything (or unknown), no register, the slot its first parameter names, the
// two slots packed in its first (ldp), those and its second's (ldp with
// write-back), its second's (stp with write-back), its first two parameters'
// (a load with write-back), the one in its first's low half (rmw_*).
enum { ARM64_WR_ANY, ARM64_WR_NONE, ARM64_WR_P1, ARM64_WR_LDP, ARM64_WR_LDP_WB, ARM64_WR_P2,
    ARM64_WR_P1P2, ARM64_WR_P1LO };
#define ARM64_FP_RES 30 // R_ of what makes an FP value: v30, for the next body only
struct arm64_chain_info {
    void (*gadget)(void);
    uint8_t r, k;  // R_ (0: no result in a register), K_
    uint8_t wr;    // ARM64_WR_*
    struct { uint8_t index, kind; } op[2]; // OPS_
};
#include "jit/guest-arm64/stitch.h"

static const struct arm64_chain_info **arm64_chain_hash;
static unsigned arm64_chain_mask;
static pthread_once_t arm64_chain_once = PTHREAD_ONCE_INIT;
static inline unsigned arm64_chain_slot(unsigned long gadget) {
    return (unsigned) (((uint64_t) gadget * 0x9e3779b97f4a7c15ull) >> 40) & arm64_chain_mask;
}
static void arm64_chain_init(void) {
    unsigned size = 1;
    while (size < 2 * ARM64_CHAIN_N + 2)
        size <<= 1;
    const struct arm64_chain_info **hash = calloc(size, sizeof(*hash));
    if (hash == NULL)
        return; // nothing forwards
    arm64_chain_mask = size - 1;
    for (unsigned i = 0; i < ARM64_CHAIN_N; i++) {
        unsigned j = arm64_chain_slot((unsigned long) arm64_chain_info[i].gadget);
        while (hash[j] != NULL)
            j = (j + 1) & arm64_chain_mask;
        hash[j] = &arm64_chain_info[i];
    }
    arm64_chain_hash = hash;
}
static const struct arm64_chain_info *arm64_chain_find(unsigned long gadget) {
    for (unsigned j = arm64_chain_slot(gadget);; j = (j + 1) & arm64_chain_mask) {
        const struct arm64_chain_info *c = arm64_chain_hash[j];
        if (c == NULL || (unsigned long) c->gadget == gadget)
            return c;
    }
}
// A step as the shapes of the steps after it see it: its gadget's entry
// (NULL: not known, so it may write anything) and its first two parameters.
// The last ARM64_SHAPE_MAX of a block's steps are kept in a ring.
#define ARM64_SHAPE_MAX 15
#define ARM64_RING 16
struct arm64_chain_step {
    const struct arm64_chain_info *info;
    unsigned long p1, p2;
};
static inline struct arm64_chain_step arm64_chain_step_of(const unsigned long *code, unsigned pos, unsigned words) {
    return (struct arm64_chain_step) {arm64_chain_find(code[pos]),
        words > 1 ? code[pos + 1] : ~0ul, words > 2 ? code[pos + 2] : ~0ul};
}
static inline bool arm64_chain_writes(const struct arm64_chain_step *st, unsigned long slot) {
    if (st->info == NULL)
        return true;
    switch (st->info->wr) {
        case ARM64_WR_NONE: return false;
        case ARM64_WR_P1: return st->p1 == slot;
        case ARM64_WR_LDP: return (st->p1 & 0xffff) == slot || ((st->p1 >> 16) & 0xffff) == slot;
        case ARM64_WR_LDP_WB:
            return (st->p1 & 0xffff) == slot || ((st->p1 >> 16) & 0xffff) == slot || st->p2 == slot;
        case ARM64_WR_P2: return st->p2 == slot;
        case ARM64_WR_P1P2: return st->p1 == slot || st->p2 == slot;
        case ARM64_WR_P1LO: return (st->p1 & 0xffff) == slot;
    }
    return true;
}
// The shape of the step whose gadget's entry is b and whose parameters are
// params: for its first operand (bits 0-3) and its second (4-7), how many
// steps back the one whose result it reads is, when that step is the last to
// write the operand's slot and leaves what it wrote in a host register (R_);
// 0 otherwise. ring holds the steps before it, `count` of them, the last at
// ring[(count - 1) % ARM64_RING]. Call arm64_chain_init first.
static unsigned arm64_chain_shape(const struct arm64_chain_step *ring, unsigned count,
        const struct arm64_chain_info *b, const unsigned long *params) {
    if (b == NULL)
        return 0;
    unsigned long reg_base = offsetof(struct cpu_state, arm64_regs);
    unsigned shape = 0;
    for (unsigned k = 0; k < b->k && k < 2; k++) {
        unsigned long slot = jit_pair_op_slot(reg_base, b->op[k].kind, params[b->op[k].index]);
        if (slot == ~0ul)
            continue;
        for (unsigned d = 1; d <= count && d <= ARM64_SHAPE_MAX; d++) {
            const struct arm64_chain_step *st = &ring[(count - d) % ARM64_RING];
            if (!arm64_chain_writes(st, slot))
                continue;
            if (st->info != NULL && st->info->r != 0 && (d == 1 || st->info->r != ARM64_FP_RES) &&
                    (st->info->wr == ARM64_WR_P1 || st->info->wr == ARM64_WR_P1LO ||
                     (st->info->wr == ARM64_WR_P1P2 && st->p1 == slot)))
                shape |= d << (4 * k);
            break;
        }
    }
    return shape;
}
// The shape as a run that begins `depth` steps before the step sees it: what
// comes from before the run is read from its slot.
static inline unsigned arm64_shape_in_run(unsigned shape, unsigned depth) {
    unsigned dn = shape & 15, dm = shape >> 4;
    return (dn <= depth ? dn : 0) | (dm <= depth ? dm : 0) << 4;
}
// ISH_JIT_PROFILE: note the shape of the step just made (from its first
// word), against the steps before it in the block -- and, as before shapes,
// which operand could take the result of the step just before (1 the first,
// 2 the second), for the tools that read only that.
static __thread struct arm64_chain_step arm64_chain_ring[ARM64_RING];
static void arm64_chain_note(struct gen_state *state, unsigned from) {
    if (state->size == from)
        return;
    pthread_once(&arm64_chain_once, arm64_chain_init);
    if (arm64_chain_hash == NULL)
        return;
    unsigned long *code = state->block->code;
    unsigned words = state->size - from;
    struct arm64_chain_step st = arm64_chain_step_of(code, from, words);
    unsigned shape = arm64_chain_shape(arm64_chain_ring, state->arm64_chain_count, st.info, &code[from + 1]);
    if (shape != 0) {
        jitprof_note_shape(state->jitprof, shape);
        if ((shape & 15) == 1)
            jitprof_note_chain(state->jitprof, 1);
        else if ((shape >> 4) == 1)
            jitprof_note_chain(state->jitprof, 2);
    }
    arm64_chain_ring[state->arm64_chain_count % ARM64_RING] = st;
    state->arm64_chain_count++;
}

#define ARM64_MAX_STEPS 1100 // a block is at most a page: 1024 instructions
struct arm64_step {
    uint32_t pos;          // its gadget's word
    uint16_t words;        // its gadget and its parameters; 0: it put nothing
    uint8_t role;          // in the pass: ARM64_STEP_*
    uint8_t shape;         // in the pass: arm64_chain_shape against the block
    unsigned long gadget;  // ARM64_STEP_HEAD: what its word becomes
};
enum { ARM64_STEP_AS_IS, ARM64_STEP_HEAD, ARM64_STEP_FOLLOWS };
// One block is translated start to finish on one thread.
static struct thread_buffer arm64_steps_buffer =
    THREAD_BUFFER(ARM64_MAX_STEPS * sizeof(struct arm64_step), NULL);
static struct arm64_step *arm64_steps_get(void) {
    return thread_buffer_get(&arm64_steps_buffer);
}

static void arm64_note_step(struct gen_state *state, unsigned from) {
    unsigned n = state->arm64_nsteps;
    // Past the cap (it cannot be reached) the rest of the block is left as made.
    if (n >= ARM64_MAX_STEPS || state->arm64_steps == NULL)
        return;
    state->arm64_steps[n].pos = from;
    state->arm64_steps[n].words = (uint16_t) (state->size - from);
    state->arm64_nsteps = n + 1;
}

// The table as a trie over (gadget word, shape): node 0 is the root, and a
// node's child for a key is found by hashing the three. arm64_st_entry[node]:
// the entry a run ending there is, plus one (0: none). arm64_st_words[node]:
// the words the step that reached it must take (stitch.h's
// arm64_stitch_words; 0: any).
struct arm64_st_slot { unsigned long gadget; uint32_t parent, child; uint8_t shape; };
static struct arm64_st_slot *arm64_st_hash;
static unsigned arm64_st_mask;
static uint32_t *arm64_st_entry;
static uint8_t *arm64_st_words;
static pthread_once_t arm64_stitch_once = PTHREAD_ONCE_INIT;
// /proc/ish/arm64_stitch: blocks with a stitched gadget, stitched gadgets made,
// and the steps they took in. Translation time, relaxed.
static atomic_ullong arm64_stitch_blocks, arm64_stitch_pieces, arm64_stitch_steps;

static inline unsigned arm64_st_slot(unsigned long gadget, uint32_t parent, unsigned shape) {
    uint64_t h = (uint64_t) gadget * 0x9e3779b97f4a7c15ull ^
        ((uint64_t) parent << 8 | shape) * 0xc2b2ae3d27d4eb4full;
    return (unsigned) (h >> 32) & arm64_st_mask;
}
static uint32_t arm64_st_child(uint32_t parent, unsigned long gadget, unsigned shape) {
    for (unsigned i = arm64_st_slot(gadget, parent, shape);; i = (i + 1) & arm64_st_mask) {
        const struct arm64_st_slot *sl = &arm64_st_hash[i];
        if (sl->child == 0)
            return 0;
        if (sl->gadget == gadget && sl->parent == parent && sl->shape == shape)
            return sl->child;
    }
}
static void arm64_stitch_init(void) {
    unsigned size = 1;
    while (size < 2 * ARM64_STITCH_ELEMS + 2)
        size <<= 1;
    struct arm64_st_slot *hash = calloc(size, sizeof(*hash));
    uint32_t *entry = calloc(ARM64_STITCH_ELEMS + 1, sizeof(*entry));
    uint8_t *words = calloc(ARM64_STITCH_ELEMS + 1, sizeof(*words));
    if (hash == NULL || entry == NULL || words == NULL) {
        // No table: nothing is stitched, and the pairs are made as always.
        free(hash);
        free(entry);
        free(words);
        return;
    }
    pthread_once(&arm64_chain_once, arm64_chain_init);
    arm64_st_hash = hash;
    arm64_st_mask = size - 1;
    uint32_t nodes = 0;
    unsigned at = 0;
    for (unsigned e = 0; e < ARM64_STITCH_N; e++) {
        uint32_t node = 0;
        for (unsigned k = 0; k < arm64_stitch_len[e]; k++) {
            unsigned long g = (unsigned long) arm64_stitch_elem[at + k];
            unsigned shape = arm64_stitch_shape[at + k];
            uint32_t c = arm64_st_child(node, g, shape);
            if (c == 0) {
                c = ++nodes;
                unsigned i = arm64_st_slot(g, node, shape);
                while (hash[i].child != 0)
                    i = (i + 1) & arm64_st_mask;
                hash[i] = (struct arm64_st_slot) {g, node, c, (uint8_t) shape};
                words[c] = arm64_stitch_words[at + k];
            }
            node = c;
        }
        if (entry[node] == 0)
            entry[node] = e + 1;
        at += arm64_stitch_len[e];
    }
    arm64_st_words = words;
    arm64_st_entry = entry;
}

static void arm64_block_fuse(struct gen_state *state) {
    unsigned n = state->arm64_nsteps;
    state->arm64_nsteps = 0;
    if (n == 0 || state->single_step)
        return;
    unsigned mask = arm64_jit_fuse_mask();
    struct arm64_step *s = state->arm64_steps;
    unsigned long *code = state->block->code;
    bool changed = false;
    unsigned pieces = 0, covered = 0;
    for (unsigned k = 0; k < n; k++)
        s[k].role = ARM64_STEP_AS_IS;

    if (mask & JIT_FUSE_A64_STITCH) {
        pthread_once(&arm64_stitch_once, arm64_stitch_init);
        bool forward = (mask & JIT_FUSE_A64_FWD) != 0 && arm64_chain_hash != NULL;
        // Each step's shape against the block, once.
        unsigned count = 0;
        for (unsigned k = 0; k < n; k++) {
            s[k].shape = 0;
            if (!forward || s[k].words == 0 || arm64_st_entry == NULL)
                continue;
            struct arm64_chain_step st = arm64_chain_step_of(code, s[k].pos, s[k].words);
            s[k].shape = (uint8_t) arm64_chain_shape(arm64_chain_ring, count, st.info, &code[s[k].pos + 1]);
            arm64_chain_ring[count++ % ARM64_RING] = st;
        }
        for (unsigned i = 0; arm64_st_entry != NULL && i < n;) {
            if (s[i].words == 0) {
                i++;
                continue;
            }
            // The longest run from step i that the table has: each step after
            // the first with the forwarding its parameters allow if the table
            // has that; else with part of it (any part is correct: what is
            // not forwarded is read from its slot), the more the better, and
            // from the step just before before from further back; else
            // without.
            uint32_t node = 0, best = 0;
            unsigned end = 0, elems = 0;
            for (unsigned j = i; j < n; j++) {
                if (s[j].words == 0)
                    continue;
                unsigned long g = code[s[j].pos];
                uint32_t c = 0;
                unsigned shape = arm64_shape_in_run(s[j].shape, elems);
                if (shape != 0) {
                    unsigned dn = shape & 15, dm = shape & 0xf0;
                    unsigned near = (dn == 1 ? 1 : 0) | (dm == 1 << 4 ? 1 << 4 : 0);
                    const unsigned tries[] = {shape, near, dn, dm, near & 15, near & 0xf0};
                    for (unsigned t = 0; c == 0 && t < sizeof(tries) / sizeof(tries[0]); t++) {
                        bool again = tries[t] == 0;
                        for (unsigned u = 0; u < t && !again; u++)
                            again = tries[u] == tries[t];
                        if (!again)
                            c = arm64_st_child(node, g, tries[t]);
                    }
                }
                if (c == 0)
                    c = arm64_st_child(node, g, 0);
                if (c == 0)
                    break;
                // A body falls through to the next with _ip at the next one's
                // parameters: its step must be its gadget and NP_ parameters,
                // nothing more.
                uint8_t w = arm64_st_words[c];
                if (w != 0 && w != s[j].words)
                    break;
                node = c;
                elems++;
                if (arm64_st_entry[c] != 0 && elems >= 2) {
                    best = arm64_st_entry[c];
                    end = j + 1;
                }
                if (w == 0)
                    break; // it ends the block
            }
            if (best == 0) {
                i++;
                continue;
            }
            s[i].role = ARM64_STEP_HEAD;
            s[i].gadget = (unsigned long) arm64_stitch_fn[best - 1];
            covered++;
            for (unsigned j = i + 1; j < end; j++)
                if (s[j].words != 0) {
                    s[j].role = ARM64_STEP_FOLLOWS;
                    covered++;
                }
            pieces++;
            changed = true;
            i = end;
        }
    }

    if (mask & JIT_FUSE_A64_PAIR) {
        pthread_once(&arm64_pair_once, arm64_pair_init);
        bool forward = (mask & JIT_FUSE_A64_FWD) != 0;
        unsigned prev = UINT_MAX;
        for (unsigned k = 0; k < n; k++) {
            if (s[k].words == 0 || s[k].role != ARM64_STEP_AS_IS) {
                prev = UINT_MAX;
                continue;
            }
            if (prev != UINT_MAX) {
                const struct jit_pair *p = jit_pair_find(&arm64_pair_set, code[s[prev].pos], code[s[k].pos], s[prev].words);
                if (p != NULL) {
                    void (*fused)(void) = p->fused;
                    int fw = forward ? jit_pair_forwards(&arm64_pair_set, p, &code[s[k].pos + 1], code[s[prev].pos + 1]) : -1;
                    if (fw >= 0)
                        fused = p->fused_fw[fw];
                    s[prev].role = ARM64_STEP_HEAD;
                    s[prev].gadget = (unsigned long) fused;
                    s[k].role = ARM64_STEP_FOLLOWS;
                    changed = true;
                    prev = UINT_MAX; // a pair is not the head of another
                    continue;
                }
            }
            prev = k;
        }
    }
    if (!changed)
        return;

    // Close the stream up. Words only ever move down, so in place.
    unsigned jump_old[2] = {state->jump_ip[0], state->jump_ip[1]};
    unsigned r = 0, w = 0;
    for (unsigned k = 0; k < n; k++) {
        if (s[k].words == 0)
            continue;
        while (r < s[k].pos)
            code[w++] = code[r++];
        unsigned end = s[k].pos + s[k].words;
        if (s[k].role == ARM64_STEP_FOLLOWS) {
            for (unsigned j = 0; j < 2; j++)
                if (jump_old[j] > r)
                    state->jump_ip[j]--;
            r++;
        } else if (s[k].role == ARM64_STEP_HEAD) {
            code[w++] = s[k].gadget;
            r++;
        }
        while (r < end)
            code[w++] = code[r++];
    }
    while (r < state->size)
        code[w++] = code[r++];
    state->size = w;
    if (pieces != 0) {
        atomic_fetch_add_explicit(&arm64_stitch_blocks, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&arm64_stitch_pieces, pieces, memory_order_relaxed);
        atomic_fetch_add_explicit(&arm64_stitch_steps, covered, memory_order_relaxed);
    }
}

void arm64_stitch_stats(unsigned long long out[4]) {
    out[0] = ARM64_STITCH_N;
    out[1] = atomic_load_explicit(&arm64_stitch_blocks, memory_order_relaxed);
    out[2] = atomic_load_explicit(&arm64_stitch_pieces, memory_order_relaxed);
    out[3] = atomic_load_explicit(&arm64_stitch_steps, memory_order_relaxed);
}
#else
static void arm64_pair_fuse(struct gen_state *state, unsigned from) {
    (void) state; (void) from;
}
static void arm64_note_step(struct gen_state *state, unsigned from) {
    (void) state; (void) from;
}
static void arm64_block_fuse(struct gen_state *state) {
    state->arm64_nsteps = 0;
}
static void arm64_chain_note(struct gen_state *state, unsigned from) {
    (void) state; (void) from;
}
void arm64_stitch_stats(unsigned long long out[4]) {
    out[0] = out[1] = out[2] = out[3] = 0;
}
#endif

#if defined(ISH_JIT_RISCV64_GUEST)
// FUSE2(a, b) by whether a leaves a result in a register (HR_a) and how many
// operands b can take from one (K_b): which gadgets exist, and b's operands.
#define FUSE2(a, b) RV_FUSE2_SEL(HR_##a, K_##b)(a, b)
#define RV_FUSE2_SEL(h, k) RV_FUSE2_SEL_(h, k)
#define RV_FUSE2_SEL_(h, k) RV_FUSE2_##h##_##k
#define RV_FUSE2_0_0(a, b) RV_PAIR(a, b, NULL, NULL, {0, PAIR_OP_NONE}, {0, PAIR_OP_NONE})
#define RV_FUSE2_0_1(a, b) RV_FUSE2_0_0(a, b)
#define RV_FUSE2_0_2(a, b) RV_FUSE2_0_0(a, b)
#define RV_FUSE2_1_0(a, b) RV_FUSE2_0_0(a, b)
#define RV_FUSE2_1_1(a, b) RV_FW1(a, b) RV_PAIR(a, b, gadget_riscv64_f2n_##a##__##b, NULL, OPS_##b, {0, PAIR_OP_NONE})
#define RV_FUSE2_1_2(a, b) RV_FW1(a, b) RV_FW2(a, b) \
    RV_PAIR(a, b, gadget_riscv64_f2n_##a##__##b, gadget_riscv64_f2m_##a##__##b, OPS_##b)

#define RV_PAIR(a, b, fn, fm, ...) extern void gadget_riscv64_##a(void); extern void gadget_riscv64_##b(void); \
    extern void gadget_riscv64_f2_##a##__##b(void);
#define RV_FW1(a, b) extern void gadget_riscv64_f2n_##a##__##b(void);
#define RV_FW2(a, b) extern void gadget_riscv64_f2m_##a##__##b(void);
// (Two gadgets have the same name in both guests, and the F_ lines -- the
// assembler's on arm64, a mark for the tool on riscv64, nothing read here --
// differ: without this a build with both guests warns of the redefinition.)
#undef F_mov_const
#undef F_b
#include "jit/guest-riscv64/pairs.h"
#undef RV_PAIR
#undef RV_FW1
#undef RV_FW2
static const struct jit_pair riscv64_pairs[] = {
#define RV_PAIR(a, b, fn, fm, ...) {gadget_riscv64_##a, gadget_riscv64_##b, gadget_riscv64_f2_##a##__##b, \
    {fn, fm}, 1 + NP_##a, {__VA_ARGS__}},
#define RV_FW1(a, b)
#define RV_FW2(a, b)
#include "jit/guest-riscv64/pairs.h"
#undef RV_PAIR
#undef RV_FW1
#undef RV_FW2
#undef FUSE2
};
_Static_assert(sizeof(riscv64_pairs) / sizeof(riscv64_pairs[0]) * 3 < JIT_PAIR_HASH, "riscv64 pair table: raise JIT_PAIR_HASH");
static struct jit_pair_set riscv64_pair_set = {riscv64_pairs, sizeof(riscv64_pairs) / sizeof(riscv64_pairs[0]),
    offsetof(struct cpu_state, riscv64_regs), {0}};
static pthread_once_t riscv64_pair_once = PTHREAD_ONCE_INIT;
static void riscv64_pair_init(void) {
    jit_pair_set_init(&riscv64_pair_set);
}
static void riscv64_pair_fuse(struct gen_state *state, unsigned from) {
    unsigned mask = riscv64_jit_fuse_mask();
    if (state->single_step || !(mask & JIT_FUSE_RV_FUSE2)) {
        state->pair_prev = UINT_MAX;
        return;
    }
    pthread_once(&riscv64_pair_once, riscv64_pair_init);
    jit_pair_fuse(state, from, &riscv64_pair_set, (mask & JIT_FUSE_RV_FWD) != 0);
}
#else
static void riscv64_pair_fuse(struct gen_state *state, unsigned from) {
    (void) state; (void) from;
}
#endif

#if defined(ISH_JIT_PPC64_GUEST)
// The table is gen_ppc64.c's: pairs.h's names are riscv64's too.
static pthread_once_t ppc64_pair_once = PTHREAD_ONCE_INIT;
static void ppc64_pair_init(void) {
    jit_pair_set_init(&ppc64_pair_set);
}
static void ppc64_pair_fuse(struct gen_state *state, unsigned from) {
    unsigned mask = ppc64_jit_fuse_mask();
    // (nor across the checks for enabled exceptions: ppc64_fpx)
    if (state->single_step || state->fp_traps || !(mask & JIT_FUSE_PPC_FUSE2)) {
        state->pair_prev = UINT_MAX;
        return;
    }
    pthread_once(&ppc64_pair_once, ppc64_pair_init);
    jit_pair_fuse(state, from, &ppc64_pair_set, (mask & JIT_FUSE_PPC_FWD) != 0);
}
#else
static void ppc64_pair_fuse(struct gen_state *state, unsigned from) {
    (void) state; (void) from;
}
#endif

static unsigned arm64_fuse_seed(void) {
    // ISH_ARM64_NO_FUSE was the single bisection hatch for all three passes and
    // keeps that meaning; the per-pass bits are new granularity, not a change.
    // stitch is on: with each body taking an operand from the one before it
    // as a pair does, it is 5-10% faster than the pairs alone on the Mac CLI
    // (docs/gadget_stitching_plan.md); `echo stitch=0 > /proc/ish/arm64_jit_fuse`
    // turns it off.
    return getenv("ISH_ARM64_NO_FUSE") != NULL ? 0 : JIT_FUSE_A64_ALL;
}
static unsigned riscv64_fuse_seed(void) {
    // rcache starts off: correct, and twice as fast on dependent chains, but
    // with four cached registers a net loss on translation-heavy programs
    // (gcc +0.5-1%) for small gains elsewhere (gzip -1.5..-3%); `echo
    // rcache=1 > /proc/ish/riscv64_jit_fuse` turns it on.
    return getenv("ISH_RISCV64_NO_FUSE") != NULL ? 0 : JIT_FUSE_RV_ALL & ~JIT_FUSE_RV_RCACHE;
}
static unsigned ppc64_fuse_seed(void) {
    return getenv("ISH_PPC64_NO_FUSE") != NULL ? 0 : JIT_FUSE_PPC_ALL;
}
static unsigned amd64_fuse_seed(void) {
    // New namespace, so ISH_AMD64_NO_FUSE has no prior meaning to preserve; it
    // clears every native-vs-bridge switch, i.e. sends all of them back through
    // the C helpers, which is the bisection hatch.
    return getenv("ISH_AMD64_NO_FUSE") != NULL ? 0 : JIT_FUSE_AMD64_ALL;
}

static const struct jit_fuse_entry i386_fuse_names[] = {
    {"addr", JIT_FUSE_ADDR}, {"movmr", JIT_FUSE_MOVMR}, {"lea", JIT_FUSE_LEA},
    {"alu", JIT_FUSE_ALU}, {"pushpop", JIT_FUSE_PUSHPOP}, {"jcc8", JIT_FUSE_JCC8},
    {"alurr", JIT_FUSE_ALURR}, {"shift", JIT_FUSE_SHIFT}, {"incdec", JIT_FUSE_INCDEC},
    {"movimm", JIT_FUSE_MOVI}, {"movx", JIT_FUSE_MOVX}, {"imul", JIT_FUSE_IMUL},
    {"addrsi", JIT_FUSE_ADDRSI}, {"cmprr", JIT_FUSE_CMPRR}, {"ssepair", JIT_FUSE_SSEPAIR},
    {"comisjcc", JIT_FUSE_COMISJCC},
    {"vaddr", JIT_FUSE_VADDR},
    {"x87addr", JIT_FUSE_X87ADDR},
    {"x87dbl", JIT_FUSE_X87DBL},
    {"x87pair", JIT_FUSE_X87PAIR},
    {"x87top", JIT_FUSE_X87TOP},
};
static const struct jit_fuse_entry arm64_fuse_names[] = {
    {"bcond", JIT_FUSE_A64_BCOND}, {"ldst", JIT_FUSE_A64_LDST},
    {"ldcmp", JIT_FUSE_A64_LDCMP}, {"retcache", JIT_FUSE_A64_RETCACHE},
    {"vspec", JIT_FUSE_A64_VSPEC}, {"ospec", JIT_FUSE_A64_OSPEC},
    {"lspec", JIT_FUSE_A64_LSPEC}, {"btfn", JIT_FUSE_A64_BTFN},
    {"pair", JIT_FUSE_A64_PAIR}, {"fwd", JIT_FUSE_A64_FWD},
    {"stitch", JIT_FUSE_A64_STITCH},
};
static const struct jit_fuse_entry riscv64_fuse_names[] = {
    {"fold", JIT_FUSE_RV_FOLD}, {"jal", JIT_FUSE_RV_JAL},
    {"retcache", JIT_FUSE_RV_RETCACHE}, {"pair", JIT_FUSE_RV_PAIR},
    {"alu", JIT_FUSE_RV_ALU}, {"br", JIT_FUSE_RV_BRANCH}, {"btfn", JIT_FUSE_RV_BTFN},
    {"rcache", JIT_FUSE_RV_RCACHE}, {"fuse2", JIT_FUSE_RV_FUSE2},
    {"fwd", JIT_FUSE_RV_FWD},
};
static const struct jit_fuse_entry ppc64_fuse_names[] = {
    {"fuse2", JIT_FUSE_PPC_FUSE2}, {"fwd", JIT_FUSE_PPC_FWD},
};
static const struct jit_fuse_entry amd64_fuse_names[] = {
    {"incdec_reg", JIT_FUSE_AMD64_INCDEC_REG}, {"deadflags", JIT_FUSE_AMD64_DEADFLAGS},
    {"movr", JIT_FUSE_AMD64_MOVR}, {"arithr", JIT_FUSE_AMD64_ARITHR},
    {"memr", JIT_FUSE_AMD64_MEMR}, {"shiftr", JIT_FUSE_AMD64_SHIFTR},
    {"incdecr", JIT_FUSE_AMD64_INCDECR}, {"resident", JIT_FUSE_AMD64_RESIDENT},
    {"retcache", JIT_FUSE_AMD64_RETCACHE}, {"ssepair", JIT_FUSE_AMD64_SSEPAIR},
    {"comisjcc", JIT_FUSE_AMD64_COMISJCC}, {"cmpjcc", JIT_FUSE_AMD64_CMPJCC},
};

static const struct jit_fuse_domain jit_fuse_domains[] = {
    [JIT_FUSE_ARCH_I386] = {&i386_fuse_mask, JIT_FUSE_ALL, i386_fuse_names,
        sizeof(i386_fuse_names) / sizeof(i386_fuse_names[0]), i386_fuse_seed},
    [JIT_FUSE_ARCH_ARM64] = {&arm64_fuse_mask, JIT_FUSE_A64_ALL, arm64_fuse_names,
        sizeof(arm64_fuse_names) / sizeof(arm64_fuse_names[0]), arm64_fuse_seed},
    [JIT_FUSE_ARCH_RISCV64] = {&riscv64_fuse_mask, JIT_FUSE_RV_ALL, riscv64_fuse_names,
        sizeof(riscv64_fuse_names) / sizeof(riscv64_fuse_names[0]), riscv64_fuse_seed},
    [JIT_FUSE_ARCH_AMD64] = {&amd64_fuse_mask, JIT_FUSE_AMD64_ALL, amd64_fuse_names,
        sizeof(amd64_fuse_names) / sizeof(amd64_fuse_names[0]), amd64_fuse_seed},
    [JIT_FUSE_ARCH_PPC64] = {&ppc64_fuse_mask, JIT_FUSE_PPC_ALL, ppc64_fuse_names,
        sizeof(ppc64_fuse_names) / sizeof(ppc64_fuse_names[0]), ppc64_fuse_seed},
};
#define JIT_FUSE_N_DOMAINS (sizeof(jit_fuse_domains) / sizeof(jit_fuse_domains[0]))

unsigned jit_fuse_mask_get(enum jit_fuse_arch arch) {
    if ((unsigned) arch >= JIT_FUSE_N_DOMAINS)
        return 0;
    const struct jit_fuse_domain *d = &jit_fuse_domains[arch];
    int m = atomic_load_explicit(d->mask, memory_order_relaxed);
    if (m < 0) {
        // Benign race: concurrent seeders derive the same value from the same
        // environment, so whoever wins stores an identical mask.
        m = (int) d->seed();
        atomic_store_explicit(d->mask, m, memory_order_relaxed);
    }
    return (unsigned) m;
}

void jit_fuse_mask_set(enum jit_fuse_arch arch, unsigned mask) {
    if ((unsigned) arch >= JIT_FUSE_N_DOMAINS)
        return;
    const struct jit_fuse_domain *d = &jit_fuse_domains[arch];
    atomic_store_explicit(d->mask, (int) (mask & d->all), memory_order_relaxed);
}

const char *jit_fuse_name(enum jit_fuse_arch arch, unsigned index, unsigned *bit_out) {
    if ((unsigned) arch >= JIT_FUSE_N_DOMAINS)
        return NULL;
    const struct jit_fuse_domain *d = &jit_fuse_domains[arch];
    if (index >= d->n_names)
        return NULL;
    if (bit_out != NULL)
        *bit_out = d->names[index].bit;
    return d->names[index].name;
}

bool jit_fuse_set_by_name(enum jit_fuse_arch arch, const char *name, bool on) {
    if ((unsigned) arch >= JIT_FUSE_N_DOMAINS)
        return false;
    const struct jit_fuse_domain *d = &jit_fuse_domains[arch];
    if (strcmp(name, "all") == 0) {
        jit_fuse_mask_set(arch, on ? d->all : 0);
        return true;
    }
    for (unsigned i = 0; i < d->n_names; i++) {
        if (strcmp(name, d->names[i].name) != 0)
            continue;
        unsigned m = jit_fuse_mask_get(arch);
        if (on)
            m |= d->names[i].bit;
        else
            m &= ~d->names[i].bit;
        jit_fuse_mask_set(arch, m);
        return true;
    }
    return false;
}

unsigned i386_jit_fuse_mask(void) { return jit_fuse_mask_get(JIT_FUSE_ARCH_I386); }
unsigned arm64_jit_fuse_mask(void) { return jit_fuse_mask_get(JIT_FUSE_ARCH_ARM64); }
unsigned riscv64_jit_fuse_mask(void) { return jit_fuse_mask_get(JIT_FUSE_ARCH_RISCV64); }
unsigned ppc64_jit_fuse_mask(void) { return jit_fuse_mask_get(JIT_FUSE_ARCH_PPC64); }
unsigned amd64_jit_fuse_mask(void) { return jit_fuse_mask_get(JIT_FUSE_ARCH_AMD64); }

#if defined(__aarch64__)
// i386 x87 runs (x87-chain.S). Each instruction is emitted whole; when it
// carries on the one before it, that run's first gadget word becomes the
// fused gadget's and the rest of the stream stays.
enum x87_run {
    X87_RUN_NONE,
    X87_RUN_LD32, X87_RUN_LD64, X87_RUN_LDRR,           // FLD
    X87_RUN_LDMUL32, X87_RUN_LDMUL64, X87_RUN_LDMULRR,  // and FMUL ST(0), ST(i)
    X87_RUN_MUL32, X87_RUN_MUL64, X87_RUN_MULRR,        // FMUL into ST(0)
    // and with a memory operand after them (x87_known.inc only)
    X87_RUN_FXCH, X87_RUN_LDMULADD32,
};
extern void gadget_x87m_fld_f32(void), gadget_x87m_fld_f64(void), gadget_x87_fld_rr(void),
       gadget_x87m_mul_f32(void), gadget_x87m_mul_f64(void), gadget_x87_mul_rr(void),
       gadget_x87_add_rr(void), gadget_x87_sub_rr(void), gadget_x87_subr_rr(void),
       gadget_x87_comi_rr(void), gadget_x87_ucomi_rr(void);
extern void gadget_x87m_ldmul_f32(void), gadget_x87m_ldmul_f64(void), gadget_x87_ldmul_rr(void);
#define X(op) extern void gadget_x87m_ldmul##op##_f32(void), gadget_x87m_ldmul##op##_f64(void), \
    gadget_x87_ldmul##op##_rr(void), gadget_x87m_mul##op##_f32(void), gadget_x87m_mul##op##_f64(void), \
    gadget_x87_mul##op##_rr(void);
X(add) X(sub) X(subr)
#undef X

static void x87_run_set(struct gen_state *state, enum x87_run run, unsigned slot, unsigned fold) {
    state->x87_run = run;
    state->x87_run_slot = slot;
    state->x87_run_fold = fold;
    state->x87_run_end = state->size;
}

// After a memory form: [xg][orig_ip], or [fold_xg_<base>][disp][orig_ip].
static void x87_fuse_mem(struct gen_state *state, void (*xg)(void)) {
    enum x87_run run = xg == gadget_x87m_fld_f32 ? X87_RUN_LD32 : xg == gadget_x87m_fld_f64 ? X87_RUN_LD64 :
        xg == gadget_x87m_mul_f32 ? X87_RUN_MUL32 : xg == gadget_x87m_mul_f64 ? X87_RUN_MUL64 : X87_RUN_NONE;
    unsigned fold = state->xf_pair_fold;
    x87_run_set(state, run, state->size - (fold ? 3 : 2), fold);
}

// After a register form, [xg][word] with word's low bits imm.
static void x87_fuse_reg(struct gen_state *state, void (*xg)(void), unsigned long imm) {
    unsigned long *code = state->block->code;
    enum x87_run prev = state->x87_run_end == state->size - 2 ? state->x87_run : X87_RUN_NONE;
    unsigned slot = state->x87_run_slot, fold = state->x87_run_fold;
    x87_run_set(state, X87_RUN_NONE, 0, 0);
    // Doubles are what the fused gadgets work on.
    if ((i386_jit_fuse_mask() & (JIT_FUSE_X87PAIR | JIT_FUSE_X87DBL)) != (JIT_FUSE_X87PAIR | JIT_FUSE_X87DBL))
        return;
    if (xg == gadget_x87_comi_rr || xg == gadget_x87_ucomi_rr) {
        state->x86_fuse_op = 11;        // with a jcc (gen_try_fuse_jcc)
        state->x86_fuse_end = state->size;
        return;
    }
    if (xg == gadget_x87_fld_rr) {
        x87_run_set(state, X87_RUN_LDRR, state->size - 2, 0);
        return;
    }
    unsigned s = imm & 7, d = (imm >> 3) & 7, pop = (imm >> 6) & 1;
    void (*f)(void) = NULL;
    enum x87_run run = X87_RUN_NONE;
    if (xg == gadget_x87_mul_rr && d == 0 && !pop) {
        // (squaring what was just loaded reads the register being pushed)
        if (s != 0 && prev >= X87_RUN_LD32 && prev <= X87_RUN_LDRR) {
            static void (*const t[3])(void) = {gadget_x87m_ldmul_f32, gadget_x87m_ldmul_f64, gadget_x87_ldmul_rr};
            f = t[prev - X87_RUN_LD32];
            run = X87_RUN_LDMUL32 + (prev - X87_RUN_LD32);
        } else {
            x87_run_set(state, X87_RUN_MULRR, state->size - 2, 0);
            return;
        }
    } else if (s == 0 && d != 0 && pop && prev >= X87_RUN_LDMUL32) {
        static void (*const t[3][6])(void) = {
#define X(op) {gadget_x87m_ldmul##op##_f32, gadget_x87m_ldmul##op##_f64, gadget_x87_ldmul##op##_rr, \
               gadget_x87m_mul##op##_f32, gadget_x87m_mul##op##_f64, gadget_x87_mul##op##_rr},
            X(add) X(sub) X(subr)
#undef X
        };
        int op = xg == gadget_x87_add_rr ? 0 : xg == gadget_x87_sub_rr ? 1 : xg == gadget_x87_subr_rr ? 2 : -1;
        if (op >= 0)
            f = t[op][prev - X87_RUN_LDMUL32];
    }
    if (f != NULL && fold)
        f = i386_fold_for(f, fold - 1);
    if (f == NULL)
        return;
    code[slot] = (unsigned long) f;
    if (run != X87_RUN_NONE)
        x87_run_set(state, run, slot, fold);
}
#endif

#include "jit/gen/x87_known.inc"
