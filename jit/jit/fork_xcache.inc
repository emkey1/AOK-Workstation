// Part of jit/jit.c, which #includes it here: fork inheritance of translated
// blocks, and the exec cache. Not compiled on its own: kept in jit.c's
// translation unit, which the run loops share: their helpers inline into the
// hottest path there is.

// ---- Fork inheritance -------------------------------------------------------
// A forked child starts with an empty jit, and used to translate again every
// block its parent already had: a `( : )` subshell spent ~20% of its CPU on
// that (2026-10-01, docs/TODO.md). Instead, a miss in the child first looks
// for the parent's block at the same address and copies it.
//
// The copy is right only if the child's code is the bytes the parent's block
// was made from. A parent block in the parent's hash matches the parent's
// current memory (the parent's own invalidation keeps it so), so it is enough
// that each page the block covers is still the SAME memory in both: the same
// struct data at the same offset, with the same flags. A store to a
// copy-on-write page by either side gives the writer a private copy, so after
// one the entries differ and the child translates for itself. MAP_SHARED
// pages are left out: both sides can store to them in place.
//
// The parent may exec or exit while a child is copying. struct jit_lineage
// is the link: the child takes its lock and finds the parent's jit there, or
// NULL once jit_lineage_detach ran; detach runs before the parent's page
// tables are torn down and waits for a copy in progress. While holding it the
// child only TRIES the parent's locks, so it can never wait on a parent that
// waits on it -- a failed try just means translating, as before.
struct jit_lineage {
    pthread_mutex_t lock;
    struct jit *jit;
    atomic_int refs;
};

static atomic_bool jit_inherit_on = true;

void jit_inherit_set(bool on) {
    atomic_store_explicit(&jit_inherit_on, on, memory_order_relaxed);
}

bool jit_inherit_enabled(void) {
    static atomic_int env = -1;
    int e = atomic_load_explicit(&env, memory_order_relaxed);
    if (e == -1) {
        const char *v = getenv("ISH_JIT_INHERIT");
        e = v != NULL && strcmp(v, "0") == 0 ? 0 : 1;
        if (e == 0)
            jit_inherit_set(false);
        atomic_store_explicit(&env, e, memory_order_relaxed);
    }
    return atomic_load_explicit(&jit_inherit_on, memory_order_relaxed);
}

static void jit_lineage_put(struct jit_lineage *lineage) {
    if (lineage != NULL && atomic_fetch_sub_explicit(&lineage->refs, 1, memory_order_acq_rel) == 1) {
        pthread_mutex_destroy(&lineage->lock);
        free(lineage);
    }
}

void jit_fork(struct jit *parent, struct jit *child) {
    if (parent == NULL || child == NULL)
        return;
    lock(&parent->lock, 0);
    struct jit_lineage *lineage = parent->lineage;
    if (lineage == NULL) {
        lineage = calloc(1, sizeof(*lineage));
        if (lineage != NULL) {
            pthread_mutex_init(&lineage->lock, NULL);
            lineage->jit = parent;
            atomic_init(&lineage->refs, 1); // the parent's
            parent->lineage = lineage;
        }
    }
    if (lineage != NULL)
        atomic_fetch_add_explicit(&lineage->refs, 1, memory_order_relaxed);
    atomic_store_explicit(&child->fp_traps, atomic_load_explicit(&parent->fp_traps, memory_order_relaxed),
            memory_order_relaxed);
    // The child runs the parent's blocks, without having translated them.
    atomic_store_explicit(&child->x86_sse_fp, atomic_load_explicit(&parent->x86_sse_fp, memory_order_relaxed),
            memory_order_relaxed);
    unlock(&parent->lock);
    child->origin = lineage;
}

void jit_lineage_detach(struct jit *jit) {
    if (jit == NULL)
        return;
    struct jit_lineage *lineage = jit->lineage;
    if (lineage != NULL) {
        pthread_mutex_lock(&lineage->lock);
        lineage->jit = NULL;
        pthread_mutex_unlock(&lineage->lock);
        jit->lineage = NULL;
        jit_lineage_put(lineage);
    }
    jit_lineage_put(jit->origin);
    jit->origin = NULL;
}

// Are the pages under `block` the same memory in both address spaces? Both
// read locks are held: the child's by its run loop, the parent's tried.
static bool jit_same_code(struct mem *mem, struct mem *pmem, const struct jit_block *block) {
    for (page_t page = PAGE(block->addr); page <= PAGE(jit_block_end(block)); page++) {
        if (page >= mem->page_limit || page >= pmem->page_limit)
            return false;
        struct pt_entry *entry = mem_pt(mem, page);
        struct pt_entry *pentry = mem_pt(pmem, page);
        if (entry == NULL || pentry == NULL || entry->data != pentry->data ||
                pt_offset(entry) != pt_offset(pentry) || entry->flags != pentry->flags ||
                (entry->flags & P_SHARED))
            return false;
    }
    return true;
}

// The block as gen_end leaves it: unchained, on no list.
// Caller holds the lock of the jit `from` is in, if any.
static struct jit_block *jit_block_clone(const struct jit_block *from) {
    size_t size = jit_block_size(from);
    struct jit_block *block = malloc(size);
    if (block == NULL)
        return NULL;
    memcpy(block, from, size);
    for (int i = 0; i <= 1; i++) {
        unsigned long *slot = jit_block_jump_ip(block, i);
        if (slot != NULL && (*slot & JIT_JUMP_TAG) == 0)
            *slot = jit_jump_word(container_of((void *) *slot, struct jit_block, code));
        block->jump_links[i] = (struct jit_link) {0};
    }
    block->jumps_from = 0;
    block->next = NULL;
    block->page = (struct jit_link) {0};
    block->is_jetsam = false;
    block->age = 0;
    block->uses = 0;
    block->copied = false;
    block->lent = false;
    if (block->patch_back != 0)
        block->code[block->used - block->patch_back] = (unsigned long) block;
    return block;
}

static struct jit_block *jit_inherit(struct jit *jit, guest_addr_t ip) {
    struct jit_lineage *origin = jit->origin;
    if (origin == NULL || !jit_inherit_enabled())
        return NULL;
    struct jit_block *copy = NULL;
    pthread_mutex_lock(&origin->lock);
    struct jit *pjit = origin->jit;
    if (pjit != NULL) {
        struct mem *mem = container_of(jit->mmu, struct mem, mmu);
        struct mem *pmem = container_of(pjit->mmu, struct mem, mmu);
        if (trylockr(&pmem->lock) == 0) {
            if (trylock(&pjit->lock) == 0) {
                struct jit_block *block = jit_lookup(pjit, ip);
                if (block != NULL && !block->is_jetsam && !block->fetch_failed &&
                        block->fp_traps == atomic_load_explicit(&jit->fp_traps, memory_order_relaxed) &&
                        jit_same_code(mem, pmem, block) && (copy = jit_block_clone(block)) != NULL) {
                    copy->copied = true;
                    block->lent = true;
                }
                unlock(&pjit->lock);
            }
            read_unlock(&pmem->lock);
        }
    }
    pthread_mutex_unlock(&origin->lock);
    return copy;
}

// A block this child translated goes to the parent as well, when its code is
// still the same memory in both: the parent never runs a child's fork-return
// and exit paths, so without this every sibling translated them again (half
// of a `( : )` child's blocks). The parent drops it like one of its own: any
// store of its to that page faults first (copy-on-write), and the fault
// invalidates the page's blocks (mem_ptr's write path). arm64 and riscv64
// only: their guests must also run IC IVAU / FENCE.I before executing changed
// code, which drops it again. x86 has no such barrier and relies on
// jit_code_write_prepare/jit_insert_checked around each compile, which a block
// arriving from another address space did not go through.
static void jit_donate(struct jit *jit, struct jit_block *block) {
    struct jit_lineage *origin = jit->origin;
    if (origin == NULL || block->fetch_failed || !jit_inherit_enabled())
        return;
    pthread_mutex_lock(&origin->lock);
    struct jit *pjit = origin->jit;
    if (pjit != NULL) {
        struct mem *mem = container_of(jit->mmu, struct mem, mmu);
        struct mem *pmem = container_of(pjit->mmu, struct mem, mmu);
        if (trylockr(&pmem->lock) == 0) {
            if (jit_same_code(mem, pmem, block) && trylock(&pjit->lock) == 0) {
                struct jit_block *theirs = jit_lookup(pjit, block->addr);
                if (theirs == NULL &&
                        block->fp_traps == atomic_load_explicit(&pjit->fp_traps, memory_order_relaxed) &&
                        (theirs = jit_block_clone(block)) != NULL)
                    jit_insert(pjit, theirs);
                if (theirs != NULL)
                    block->copied = theirs->lent = true;
                unlock(&pjit->lock);
            }
            read_unlock(&pmem->lock);
        }
    }
    pthread_mutex_unlock(&origin->lock);
}

// ---- The exec cache (off by default; jit_xcache_set_enabled) ---------------
// Fork inheritance reaches a child that goes on running its parent's code. An
// exec starts with nothing, so `sh -c true`, a configure script or a build
// translates ld.so, libc and each program again for every process: 19-23% of
// the CPU of a fork+exec loop, 8-10% of a configure script (docs/TODO.md,
// 2026-10-01). This keeps translated blocks beyond the process that made
// them, for the next one that maps the same code at the same address.
//
// A block is a function of the guest bytes it was translated from and the
// address they sit at: the stream holds absolute guest addresses (branch
// targets, adrp results, return addresses) and gadget pointers, and nothing of
// the process. So the key is the address, and a hit is confirmed by comparing
// the bytes: the block's own, plus XC_TAIL beyond it, because the translator
// may have looked that far to decide a fusion it did not take. Blocks that are
// not such a function are left out (jit_block.no_share).
//
// ITS LIMITS, which are why it is off by default: the same address means the
// guest's ASLR must put the file where it was before, so turning it on turns
// ASLR off (jit_xcache_set_enabled) -- until blocks can be rebased or images
// get one base per boot, that is the price, and it is the user's to choose;
// it is the arm64 guest only; and a run-time change to what the translator
// emits (/proc/ish/arm64_jit_fuse, hle) does not flush it.
#define XC_TAIL 8
#define XC_BUCKETS (1u << 16)
#define XC_MAX_BYTES (48u << 20)

struct xc_entry {
    struct xc_entry *next;
    guest_addr_t addr;
    unsigned len;               // guest bytes compared, tail included
    bool used;                  // since xc_drop_unused last looked; under xc_lock
    struct jit_block *block;    // unchained, on no list: a template
    unsigned char bytes[];
};

static pthread_mutex_t xc_lock = PTHREAD_MUTEX_INITIALIZER;
static struct xc_entry *xc_table[XC_BUCKETS];
static unsigned long long xc_bytes;
static atomic_ulong xc_hits, xc_misses, xc_stored, xc_refused, xc_dropped;
static unsigned long xc_count;      // entries; under xc_lock, like the next
static unsigned long xc_since_drop; // stored or refused since xc_drop_unused

// -1: nobody has said (the CLI: ISH_JIT_XCACHE decides, and leaves the guest's
// ASLR as it finds it). 0 or 1 once jit_xcache_set_enabled has been called.
static atomic_int xc_enabled = -1;
// What randomize_va_space was when the cache turned it off; -1: it did not.
static int xc_aslr_before = -1;

static bool jit_xcache_enabled(void) {
    int e = atomic_load_explicit(&xc_enabled, memory_order_relaxed);
    if (e == -1) {
        const char *v = getenv("ISH_JIT_XCACHE");
        e = v != NULL && strcmp(v, "1") == 0 ? 1 : 0;
        int expected = -1;
        if (!atomic_compare_exchange_strong(&xc_enabled, &expected, e))
            e = expected;
    }
    return e == 1;
}

// The switch a user has: the app's "Cache Translated Code" setting, and
// /proc/ish/jit_cache. A cached block is found by the address its code was
// at, so the cache only pays when every process puts a file where the last
// one did -- and turning it on turns the guest's ASLR off
// (/proc/sys/kernel/randomize_va_space 0), for processes started from then
// on, and holds it off: the guest cannot write another value there until the
// cache is off again. Turning it off puts randomize_va_space back and lets
// the cached blocks go.
void jit_xcache_set_enabled(bool on) {
    pthread_mutex_lock(&xc_lock);
    bool was = atomic_load_explicit(&xc_enabled, memory_order_relaxed) == 1;
    atomic_store_explicit(&xc_enabled, on ? 1 : 0, memory_order_relaxed);
    if (on && !was) {
        xc_aslr_before = aslr_randomize_va_space();
        aslr_set_randomize_va_space(0);
        aslr_lock_randomize_va_space(true);
    } else if (!on && was) {
        aslr_lock_randomize_va_space(false);
        if (xc_aslr_before >= 0)
            aslr_set_randomize_va_space(xc_aslr_before);
        xc_aslr_before = -1;
        for (unsigned b = 0; b < XC_BUCKETS; b++) {
            struct xc_entry *e = xc_table[b];
            xc_table[b] = NULL;
            while (e != NULL) {
                struct xc_entry *next = e->next;
                free(e->block);
                free(e);
                e = next;
            }
        }
        xc_bytes = 0;
        xc_count = 0;
    }
    pthread_mutex_unlock(&xc_lock);
}

void jit_xcache_get(struct jit_xcache_stats *stats) {
    stats->enabled = jit_xcache_enabled();
    stats->hits = atomic_load_explicit(&xc_hits, memory_order_relaxed);
    stats->misses = atomic_load_explicit(&xc_misses, memory_order_relaxed);
    stats->stored = atomic_load_explicit(&xc_stored, memory_order_relaxed);
    stats->refused = atomic_load_explicit(&xc_refused, memory_order_relaxed);
    stats->dropped = atomic_load_explicit(&xc_dropped, memory_order_relaxed);
    stats->bytes = xc_bytes;
}

static unsigned xc_bucket(guest_addr_t addr) {
    unsigned long long h = (unsigned long long) addr * 0x9e3779b97f4a7c15ull;
    return (unsigned) (h >> 48) & (XC_BUCKETS - 1);
}

static size_t xc_cost(const struct jit_block *block, unsigned len) {
    return sizeof(struct xc_entry) + len + jit_block_size(block);
}

// Most of what is stored is never asked for again: code a program ran once. Let
// go what was not used since the last time, and ask the same of the rest.
// Caller holds xc_lock.
static void xc_drop_unused(void) {
    unsigned long dropped = 0;
    for (unsigned b = 0; b < XC_BUCKETS; b++) {
        struct xc_entry **link = &xc_table[b];
        while (*link != NULL) {
            struct xc_entry *e = *link;
            if (e->used) {
                e->used = false;
                link = &e->next;
                continue;
            }
            *link = e->next;
            xc_bytes -= xc_cost(e->block, e->len);
            free(e->block);
            free(e);
            dropped++;
        }
    }
    xc_count -= dropped;
    xc_since_drop = 0;
    atomic_fetch_add_explicit(&xc_dropped, dropped, memory_order_relaxed);
}

void jit_xcache_trim(void) {
    pthread_mutex_lock(&xc_lock);
    if (xc_count != 0)
        xc_drop_unused();
    pthread_mutex_unlock(&xc_lock);
}

static struct jit_block *jit_xcache_lookup(guest_addr_t ip, struct tlb *tlb) {
    unsigned char now[PAGE_SIZE + XC_TAIL];
    unsigned have = 0;          // bytes of `now` read so far
    struct jit_block *copy = NULL;
    pthread_mutex_lock(&xc_lock);
    for (struct xc_entry *e = xc_table[xc_bucket(ip)]; e != NULL; e = e->next) {
        if (e->addr != ip)
            continue;
        if (have < e->len) {
            if (!tlb_fetch(tlb, ip + have, now + have, e->len - have))
                continue;
            have = e->len;
        }
        if (memcmp(now, e->bytes, e->len) != 0)
            continue;
        copy = jit_block_clone(e->block);
        e->used = true;
        break;
    }
    pthread_mutex_unlock(&xc_lock);
    atomic_fetch_add_explicit(copy != NULL ? &xc_hits : &xc_misses, 1, memory_order_relaxed);
    return copy;
}

static void jit_xcache_store(const struct jit_block *block, struct tlb *tlb) {
    if (block->no_share || block->fetch_failed || jit_block_end(block) < block->addr)
        return;
    unsigned len = (unsigned) (jit_block_end(block) - block->addr + 1) + XC_TAIL;
    size_t cost = xc_cost(block, len);
    struct xc_entry *e = NULL;
    pthread_mutex_lock(&xc_lock);
    // Full: make room, unless that was done too lately for the entries to have
    // been asked for.
    xc_since_drop++;
    if (xc_bytes + cost > XC_MAX_BYTES && xc_since_drop > xc_count / 4)
        xc_drop_unused();
    bool room = xc_bytes + cost <= XC_MAX_BYTES;
    pthread_mutex_unlock(&xc_lock);
    if (len <= PAGE_SIZE + XC_TAIL && room)
        e = malloc(sizeof(*e) + len);
    // The tail has to be readable now for the comparison to mean anything
    // later; a block that ends at the edge of its mapping is not kept.
    if (e == NULL || !tlb_fetch(tlb, block->addr, e->bytes, len) ||
            (e->block = jit_block_clone(block)) == NULL) {
        free(e);
        atomic_fetch_add_explicit(&xc_refused, 1, memory_order_relaxed);
        return;
    }
    e->addr = block->addr;
    e->len = len;
    e->used = false;
    pthread_mutex_lock(&xc_lock);
    unsigned b = xc_bucket(e->addr);
    e->next = xc_table[b];
    xc_table[b] = e;
    xc_bytes += cost;
    xc_count++;
    pthread_mutex_unlock(&xc_lock);
    atomic_fetch_add_explicit(&xc_stored, 1, memory_order_relaxed);
}
