// Part of emu/memory.c, which #includes it here: exact ownership of a struct
// data: the frame reference counts and owner tables that pt_map and
// data_destroy keep. Not compiled on its own: kept in memory.c's translation
// unit, whose static helpers inline into the guest-memory paths.

// ---- exact ownership of a struct data -------------------------------------
//
// docs/simulated_swap_plan.md section 3.8, with the two corrections section 2.5
// made to it. The question the pager must answer before it releases a host
// frame is "is this struct data reachable from exactly ONE address space, and
// is that address space the one I hold the barrier on?". Everything else about
// eviction is recoverable; getting this wrong releases a frame a sibling
// process still believes it owns, and on Apple that failure is silent.
//
// `refcount` cannot answer it, and the gate prototype's approximation
// (refcount == size / PAGE_SIZE) is only right for a mapping that never forked
// AND never had a page unmapped out of it, because refcount counts page-table
// ENTRIES with no record of whose they are. So each struct data carries the
// owners itself, maintained at the SIX and only six sites where refcount
// changes -- pt_map, pt_unmap_always_unlocked, pt_alias, pt_move,
// pt_copy_on_write and pt_share. That the list is complete is not an assumption: section 2.5
// re-derived it three times independently, over every write to
// data::refcount and every assignment of a pt_entry's data field in the tree,
// and closed the back doors (there is no structural copy of entries anywhere,
// mm_copy's whole-struct copy is repaired by mem_init's fresh pgdir_root
// before the child is reachable, and mem_set_page_limit only runs on an empty
// mem). pt_share came later, for a restored session's shared memory, and keeps
// the records as pt_copy_on_write does. A site that did not would silently
// break this; there must not be one.
//
// TWO RULES make the two-slots-plus-overflow encoding exact rather than merely
// conservative, and both were found by attacking the original design:
//
//  1. A slot is never freed while overflow_entries != 0. Without it: A in slot
//     0, B in slot 1, C overflowed; A unmaps, slot 0 is freed, and the data
//     reads exclusive to B while C still maps it. That is unsafe, not
//     conservative.
//  2. While overflow_entries != 0 a newcomer NEVER takes a free slot, it goes
//     to the overflow. Otherwise one mem can end up counted in both a slot and
//     the overflow, and the release side has no way to tell which to decrement.
//
// Together they make the encoding monotone: once anything overflows, the slots
// freeze and every acquire goes to the overflow, until the overflow drains to
// zero -- at which point every overflowed owner is provably gone, empty slots
// are swept, and the record is exact again. Ordinary shell use reaches three
// owners in under a second, so that recovery is the point: a fork-and-exec
// family stops being unevictable milliseconds after the exec, instead of
// staying pinned for the life of the process.
//
// Locking: a striped mutex, taken and released with nothing else held. It is a
// LEAF -- see section 3.9's ordering -- and deliberately not "the mapping mem's
// write lock", because the pure-growth mmap fast path runs pt_map under
// pt_alloc_lock plus the mem READ lock (kernel/mmap.c). What serialises that
// path against the swap barrier is pt_alloc_lock, which
// mem_write_lock_with_pokes takes first; this lock only has to make each
// record's own read-modify-write atomic. Measured cost of the whole hook (lock,
// slot compare, two increments, unlock): 7.6 ns, which is 0.6-1.1% of a guest
// fork.
#define DATA_OWNER_STRIPES 64
// Statically initialised rather than built in a constructor: PTHREAD_MUTEX_
// INITIALIZER is not all-zero on Darwin, and a constructor would put this
// path's correctness at the mercy of initialiser ordering.
#define DATA_OWNER_L1 PTHREAD_MUTEX_INITIALIZER
#define DATA_OWNER_L4 DATA_OWNER_L1, DATA_OWNER_L1, DATA_OWNER_L1, DATA_OWNER_L1
#define DATA_OWNER_L16 DATA_OWNER_L4, DATA_OWNER_L4, DATA_OWNER_L4, DATA_OWNER_L4
static pthread_mutex_t data_owner_locks[DATA_OWNER_STRIPES] = {
    DATA_OWNER_L16, DATA_OWNER_L16, DATA_OWNER_L16, DATA_OWNER_L16,
};
#undef DATA_OWNER_L16
#undef DATA_OWNER_L4
#undef DATA_OWNER_L1

static pthread_mutex_t *data_owner_lock_for(struct data *data) {
    // Mix two shifts: a struct data is malloc'd, so the low bits are alignment
    // padding and the allocator hands out runs whose next-higher bits move
    // together. One shift alone put whole mappings' worth of neighbours on the
    // same stripe.
    uintptr_t key = (uintptr_t) data;
    key = (key >> 4) ^ (key >> 12);
    return &data_owner_locks[key % DATA_OWNER_STRIPES];
}

size_t mem_frame_size(void) {
    return real_page_size > PAGE_SIZE ? real_page_size : PAGE_SIZE;
}

static size_t mem_frame_count(size_t size) {
    size_t frame = mem_frame_size();
    return (size + frame - 1) / frame;
}

// Adjust the per-frame entry counts for the `pages` entries covering data
// offsets [offset, offset + pages * PAGE_SIZE). Caller holds the stripe lock,
// or owns a struct data no other thread can reach yet (see data_owner_init).
//
// Counts saturate at 255 and, once saturated, are never changed again: the true
// count is unrecoverable at that point, and a frame whose count is unknown must
// read as unevictable forever rather than as evictable once by accident. 255
// entries in one 16 KiB frame is 64 address spaces sharing it, four guest pages
// each -- a fork family far past anything phase 1 would evict anyway, since it
// evicts exclusively-owned data only.
#define DATA_FRAME_REFS_SATURATED 255
static void data_frame_refs_add_locked(struct data *data, size_t offset,
                                       pages_t pages, int delta) {
    if (data->frame_refs == NULL || pages == 0)
        return;
    size_t frame = mem_frame_size();
    size_t frames = mem_frame_count(data->size);
    // Walk FRAMES, not pages: a run covering a whole frame contributes the same
    // amount to every page of it, so the four (or one) pages of a frame are one
    // add rather than four. Offsets are always guest-page multiples -- pt_map's
    // `offset` argument is host_fd_mmap's page-aligned `correction` (fs/real.c)
    // and zero everywhere else -- so a frame's share of the run is just how
    // many of the run's pages fall inside it.
    size_t first = offset;
    size_t last = offset + (size_t) (pages - 1) * PAGE_SIZE;   // inclusive
    for (size_t f = first / frame; f <= last / frame; f++) {
        if (f >= frames)
            return;     // past the end of the mapping; nothing to count
        size_t frame_start = f * frame;
        size_t frame_end = frame_start + frame;               // exclusive
        size_t lo = first > frame_start ? first : frame_start;
        size_t hi = last + PAGE_SIZE < frame_end ? last + PAGE_SIZE : frame_end;
        unsigned n = (unsigned) ((hi - lo) / PAGE_SIZE);
        uint8_t *slot = &data->frame_refs[f];
        // Saturated stays saturated: the true count is unrecoverable once it
        // does, and a frame whose count is unknown must read as unevictable for
        // ever rather than as evictable once by accident.
        if (*slot == DATA_FRAME_REFS_SATURATED)
            continue;
        if (delta > 0) {
            unsigned sum = *slot + n;
            *slot = sum >= DATA_FRAME_REFS_SATURATED ?
                    DATA_FRAME_REFS_SATURATED : (uint8_t) sum;
        } else {
            *slot = n >= *slot ? 0 : (uint8_t) (*slot - n);
        }
    }
}

// pages_t is 64-bit and an entry count is 32-bit, so clamp rather than
// truncate. A single mapping of more than 2^32 guest pages is 16 TiB and no
// guest ABI's page_limit reaches it, but a truncation here would be a wrap to a
// small number -- and a wrap is the one arithmetic error that can turn "shared"
// into "exclusive". Clamping can only ever over-count, which reads as
// not-exclusive, which refuses to evict.
static uint32_t data_owner_count(pages_t pages) {
    return pages > UINT32_MAX ? UINT32_MAX : (uint32_t) pages;
}

// Seed the records for a brand-new struct data whose entire mapping is about to
// be published into one mem. pt_map only.
//
// No lock, and that is safe for a reason worth stating rather than assuming:
// `data` is a local malloc that no page-table entry names yet, so no other
// thread has any way to reach it. The publication loop that follows is what
// makes it reachable, and every reader of these fields either holds that mem's
// lock or, in the evictor's case, the address-space barrier -- both of which
// order after the publication of the first entry. Taking the stripe lock here
// instead would hold a lock shared with 1/64 of every other mapping in the
// process across a 262144-iteration loop for a 1 GiB mmap.
static void data_owner_init(struct data *data, struct mem *mem, size_t offset, pages_t pages) {
    if (pages == 0)
        return;
    data->owners[0].mem = mem;
    data->owners[0].entries = data_owner_count(pages);
    data->n_owners = 1;
    data->overflow_entries = 0;
    data_frame_refs_add_locked(data, offset, pages, +1);
}

// Record that `pages` more page-table entries of `mem`, covering data offsets
// [offset, offset + pages * PAGE_SIZE), now point at `data`.
static void data_owner_acquire(struct data *data, struct mem *mem, size_t offset, pages_t pages) {
    if (data == NULL || pages == 0)
        return;
    pthread_mutex_t *stripe = data_owner_lock_for(data);
    pthread_mutex_lock(stripe);
    unsigned i;
    for (i = 0; i < data->n_owners; i++) {
        if (data->owners[i].mem == mem) {
            data->owners[i].entries += data_owner_count(pages);
            break;
        }
    }
    if (i == data->n_owners) {
        // Rule 2: while anything is overflowed, a newcomer goes to the
        // overflow even when a slot is free, so no mem is ever counted in both
        // a slot and the overflow.
        if (data->overflow_entries != 0 || data->n_owners >= 2) {
            data->overflow_entries += data_owner_count(pages);
        } else {
            data->owners[data->n_owners].mem = mem;
            data->owners[data->n_owners].entries = data_owner_count(pages);
            data->n_owners++;
        }
    }
    data_frame_refs_add_locked(data, offset, pages, +1);
    pthread_mutex_unlock(stripe);
}

// The inverse. `mem` may legitimately have no slot: it is then one of the
// overflowed owners, which are counted but not named.
static void data_owner_release(struct data *data, struct mem *mem, size_t offset, pages_t pages) {
    if (data == NULL || pages == 0)
        return;
    pthread_mutex_t *stripe = data_owner_lock_for(data);
    pthread_mutex_lock(stripe);
    unsigned i;
    for (i = 0; i < data->n_owners; i++)
        if (data->owners[i].mem == mem)
            break;
    if (i < data->n_owners) {
        // The clamps are defensive, not expected: a release with no matching
        // acquire would mean a sixth refcount site exists. Saturating beats
        // wrapping a uint32 into "billions of owners", which reads as
        // permanently-not-exclusive and would be invisible.
        if (data->owners[i].entries >= data_owner_count(pages))
            data->owners[i].entries -= data_owner_count(pages);
        else
            data->owners[i].entries = 0;
    } else if (data->overflow_entries >= data_owner_count(pages)) {
        data->overflow_entries -= data_owner_count(pages);
    } else {
        data->overflow_entries = 0;
    }
    // Rule 1: empty slots are swept only once the overflow is empty, because
    // only then is every unnamed owner provably gone. This is also what makes
    // the record recover: the sweep is how a forked-and-exec'd mapping becomes
    // exclusive again.
    if (data->overflow_entries == 0) {
        unsigned kept = 0;
        for (unsigned j = 0; j < data->n_owners; j++)
            if (data->owners[j].entries != 0)
                data->owners[kept++] = data->owners[j];
        data->n_owners = (uint8_t) kept;
    }
    data_frame_refs_add_locked(data, offset, pages, -1);
    pthread_mutex_unlock(stripe);
}

bool data_is_exclusive_to(struct data *data, struct mem *mem) {
    if (data == NULL || mem == NULL)
        return false;
    pthread_mutex_t *stripe = data_owner_lock_for(data);
    pthread_mutex_lock(stripe);
    bool exclusive = data->overflow_entries == 0 &&
                     data->n_owners == 1 &&
                     data->owners[0].mem == mem &&
                     data->owners[0].entries != 0;
    pthread_mutex_unlock(stripe);
    return exclusive;
}

uint32_t data_owner_entries(struct data *data, struct mem *mem) {
    if (data == NULL || mem == NULL)
        return 0;
    pthread_mutex_t *stripe = data_owner_lock_for(data);
    pthread_mutex_lock(stripe);
    uint32_t entries = 0;
    for (unsigned i = 0; i < data->n_owners; i++)
        if (data->owners[i].mem == mem)
            entries = data->owners[i].entries;
    pthread_mutex_unlock(stripe);
    return entries;
}

int data_frame_ref_count(struct data *data, size_t offset) {
    if (data == NULL || data->frame_refs == NULL)
        return -1;
    size_t f = offset / mem_frame_size();
    if (f >= mem_frame_count(data->size))
        return -1;
    pthread_mutex_t *stripe = data_owner_lock_for(data);
    pthread_mutex_lock(stripe);
    uint8_t count = data->frame_refs[f];
    pthread_mutex_unlock(stripe);
    return count == DATA_FRAME_REFS_SATURATED ? -1 : (int) count;
}

// A run of consecutive page-table entries of ONE struct data at CONSECUTIVE
// data offsets, so the ownership record is updated once per run instead of once
// per page.
//
// It exists because data_owner_acquire/release take the struct data's stripe
// mutex, and the four sites that maintain the record are all per-page loops
// over whole address spaces -- every munmap, every exec teardown, every process
// exit, every fork, every mremap. One lock and one unlock per page of those is
// a cost paid by every guest whether or not swap is ever enabled.
//
// MEASURED, interleaved A/B, median of 7 on a quiet machine: mmap+munmap of a
// 512 MiB file mapping on a guest with swap off and nothing ever evicted.
//
//   6.2 ms  without the ownership records at all
//   8.3 ms  with them, updated per page       (+34%, 16 ns a page -- one
//                                              uncontended lock/unlock pair)
//   6.5 ms  with them, updated per run        (+5%)
//
// The residual is the per-page run bookkeeping and two callocs per mapping, on
// what is deliberately an extreme case: 131072 pages torn down at once.
//
// The offset test is not decoration. pt_move copies `offset` verbatim, so
// guest-adjacent entries are not necessarily offset-adjacent, and
// data_frame_refs_add_locked walks a run by stepping the offset -- a run that
// lied about contiguity would count the wrong frames.
//
// Deferring the update is safe in both directions, and for different reasons.
// A deferred RELEASE leaves the record over-counting, which reads as "shared",
// which refuses to evict. A deferred ACQUIRE would leave it under-counting,
// which is the dangerous direction -- but the only site that acquires across
// address spaces is pt_copy_on_write, which runs under the SOURCE's
// mem_write_lock_with_pokes barrier for its whole loop, and whose destination
// is a child mm no task can reach yet. So no evictor can observe either.
struct data_owner_run {
    struct data *data;
    size_t offset;
    pages_t pages;
};

static void data_owner_run_flush(struct data_owner_run *run, struct mem *mem, int delta) {
    if (run->pages == 0)
        return;
    if (delta > 0)
        data_owner_acquire(run->data, mem, run->offset, run->pages);
    else
        data_owner_release(run->data, mem, run->offset, run->pages);
    run->pages = 0;
}

static void data_owner_run_add(struct data_owner_run *run, struct mem *mem,
                               struct data *data, size_t offset, int delta) {
    if (run->pages != 0 &&
            (run->data != data ||
             offset != run->offset + (size_t) run->pages * PAGE_SIZE))
        data_owner_run_flush(run, mem, delta);
    if (run->pages == 0) {
        run->data = data;
        run->offset = offset;
    }
    run->pages++;
}
