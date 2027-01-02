// Part of emu/memory.c, which #includes it here: the swap prototype: evicting a
// guest frame and faulting it back, and its ledger. Not compiled on its own:
// kept in memory.c's translation unit, whose static helpers inline into the
// guest-memory paths.

// ---- Phase 1 gate prototype: evict a guest frame and fault it back ---------
//
// See the header for what this is and, more importantly, what it is not. The
// one property it exists to establish is that an evicted frame FAULTS on a
// stale access rather than returning the bytes that used to be there. That is
// the failure the C2 refutation of this design was about, and on Apple it is
// completely silent without help: MADV_FREE_REUSABLE leaves the frame mapped,
// readable and byte-identical, so a missed pointer holder reads plausible old
// data and a write is silently reverted by the swap-in. So the release is
// REUSABLE *followed by mprotect(PROT_NONE)*, in production and not only under
// a debug knob, which the day-1 device probe measured as both holding the
// footprint drop and costing 2.53 us per frame.

// Storage -- the file, the slot bitmap and the on/off switch -- is
// kernel/swap.c's. This file owns the page table and the frames, and the two
// meet only at swap_slot_alloc/free/read/write.
//
// That line is where it is because of what happened when it was not drawn. An
// earlier attempt put a second pager in kernel/swap.c with its own view of the
// page table; two owners of one piece of state produced measured silent
// corruption. And the prototype's own storage, a lazily-opened file behind an
// unlocked `if (fd < 0)`, let two concurrent evictions create two files and
// interleave slots across them, so the guest read ZEROS for pages it had
// written. One owner each, and a narrow interface between them.
// ATOMIC, all of them. Every evictor and every faulting guest thread bumps
// these, and two evictions of two processes run concurrently -- the barrier
// each takes is its own address space's. Plain increments here quietly
// under-reported, which for a diagnostic whose whole job is to say whether the
// release did anything is not a cosmetic problem.
static _Atomic unsigned long swap_stat_evicted, swap_stat_faulted;
static _Atomic unsigned long swap_stat_out, swap_stat_in;
// Faults that found the frame already back and did no I/O at all. A high ratio
// to frames evicted means either healthy sharing (a forked sibling faulted it
// first) or that eviction is choosing frames that are not cold.
static _Atomic unsigned long swap_stat_cancelled;
static _Atomic unsigned long swap_stat_adv_fail, swap_stat_prot_fail;
static _Atomic unsigned long swap_stat_ledger_refused;
static int swap_stat_adv_errno, swap_stat_prot_errno;
unsigned long swap_prototype_ledger_refused(void) { return swap_stat_ledger_refused; }

// Consecutive sweeps whose release moved the ledger by essentially nothing, and
// the latch they raise. A release that does not move phys_footprint is not a
// release: the pages are still charged to the process, jetsam still counts
// them, and all the eviction bought was a disk write, a slice of the user's
// 24h write budget, and a fault to bring the page back. Continuing to evict in
// that state is strictly worse than not having swap at all.
//
// A RUN, not a single observation, because phys_footprint is process-wide.
// Another thread -- the UI, fakefs, a second guest process -- can allocate
// during the sweep and mask a real drop, and one masked sweep is a coincidence.
// Three in a row is a property of the address space. At kswapd's 500 ms that is
// 1.5 s to notice, which is fast enough to matter and slow enough not to fire
// on one unlucky sample.
// Three conditions, all required, because ANY ONE of them alone produces false
// positives on a healthy system:
//
//   count  -- three consecutive judgeable sweeps found no ledger movement;
//   time   -- those sweeps span at least SWAP_LEDGER_MIN_RUN_MS of wall clock;
//   bytes  -- they released at least SWAP_LEDGER_MIN_RUN_BYTES between them.
//
// The time condition is the one a first version got wrong. "Three sweeps at
// kswapd's 500 ms interval is 1.5 s of evidence" is FALSE: a single kswapd pass
// walks every address space in its snapshot, so on a guest running a build
// (make, cc, sh) three sweeps complete in some milliseconds inside ONE pass.
// Without the clock, one 32 MB image decode on the app's UI thread can mask
// three consecutive sweeps and switch reclaim off. phys_footprint is
// process-wide and nothing here owns it.
#define SWAP_LEDGER_INEFFECTIVE_RUN 3
#define SWAP_LEDGER_MIN_RUN_MS 2000
#define SWAP_LEDGER_MIN_RUN_BYTES (8u << 20)
// How long the latch holds before it lapses on its own and the next sweep gets
// to re-decide. A DEADLINE rather than a flag someone else must clear: an
// earlier version could only be cleared by kswapd, so on a device where
// pthread_create for kswapd0 had failed -- direct-reclaim-only mode, which
// swap_enable explicitly supports -- the latch was permanent and direct reclaim
// disabled itself for the life of the process. A deadline also means swapoff /
// swapon cannot inherit a stale latch.
#define SWAP_LEDGER_LATCH_MS 60000
// ...doubling up to this on each re-latch, because the condition is usually
// PERMANENT for the run of the process (a debugger stays attached; a shadow
// chain is not collapsed by wishing). Re-probing is not free: re-latching costs
// at least SWAP_LEDGER_MIN_RUN_BYTES of eviction I/O that by definition buys
// nothing, and at a flat 60 s that is 1440 probes x 8 MiB = 11.2 GiB a day
// against a 4 GiB budget -- the pager would spend the user's entire daily flash
// allowance, three times over, proving repeatedly that it cannot reclaim.
// Backing off to 30 minutes makes it ~380 MiB a day, and costs only that the
// pager takes longer to notice a condition that has cleared. The backoff is
// reset the moment a sweep does move the ledger.
#define SWAP_LEDGER_LATCH_MAX_MS 1800000

static _Atomic unsigned swap_ledger_refused_run;
static _Atomic uint64_t swap_ledger_run_started_ms;
static _Atomic uint64_t swap_ledger_run_bytes;
static _Atomic uint64_t swap_ledger_latched_until_ms;
static _Atomic uint64_t swap_ledger_latch_hold_ms;   // current backoff step
// What the LAST judgeable sweep found, and nothing older. 0 = there has not
// been one since the last reset, 1 = it moved the ledger, 2 = it did not.
//
// A tri-state rather than a bool because "we have not measured" and "we
// measured and it was fine" are different claims and only one of them is
// supported at startup, on a non-Apple build (swap_footprint_now() is
// Apple-only and returns 0 everywhere else), and immediately after swapoff
// clears a standing verdict. Reporting the unmeasured state as "yes" is the
// kind of capability lie this project refuses elsewhere -- and it read exactly
// that way in testing: swapoff cleared a latch and the file promptly claimed
// release was working, on no evidence at all.
#define SWAP_LEDGER_UNKNOWN 0
#define SWAP_LEDGER_OK      1
#define SWAP_LEDGER_REFUSED 2
static _Atomic unsigned swap_ledger_verdict;

static uint64_t swap_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

bool swap_release_ineffective(void) {
    uint64_t until = atomic_load_explicit(&swap_ledger_latched_until_ms,
            memory_order_relaxed);
    if (until == 0)
        return false;
    return swap_monotonic_ms() < until;
}

unsigned swap_release_verdict(void) {
    return atomic_load_explicit(&swap_ledger_verdict, memory_order_relaxed);
}

// Only for a caller that wants the latch gone NOW rather than at its deadline --
// swapoff does, so a re-enabled pager starts from a clean slate instead of
// inheriting up to a minute of someone else's verdict.
void swap_release_ineffective_reset(void) {
    atomic_store_explicit(&swap_ledger_refused_run, 0, memory_order_relaxed);
    atomic_store_explicit(&swap_ledger_run_bytes, 0, memory_order_relaxed);
    atomic_store_explicit(&swap_ledger_latched_until_ms, 0, memory_order_relaxed);
    atomic_store_explicit(&swap_ledger_latch_hold_ms, 0, memory_order_relaxed);
    atomic_store_explicit(&swap_ledger_verdict, SWAP_LEDGER_UNKNOWN, memory_order_relaxed);
}

// Judge ONE sweep's own before/after samples. Called with values local to that
// sweep -- never the published swap_fp_* globals, which any concurrent sweep on
// another address space overwrites (the barrier in swap_evict_common is
// per-mem, not global), so pairing one sweep's `before` with another's `after`
// would compute `moved` across a window neither of them owns.
static void swap_ledger_judge(unsigned long long fp_before,
                              unsigned long long fp_after, long released) {
    if (fp_before == 0 || fp_after == 0 || released <= 0)
        return;                     // not measurable, or nothing to judge
    long long moved = (long long) fp_before - (long long) fp_after;
    // Under a tenth of what was released is not a rounding difference.
    if (moved >= released / 10) {
        // A judgeable sweep that DID move the ledger ends the run. A sweep that
        // released nothing is not evidence of health and never gets here.
        atomic_store_explicit(&swap_ledger_verdict, SWAP_LEDGER_OK, memory_order_relaxed);
        // Release is working, so forget how long we have been backing off. A
        // condition that clears and later returns starts again at 60 s.
        atomic_store_explicit(&swap_ledger_latch_hold_ms, 0, memory_order_relaxed);
        atomic_store_explicit(&swap_ledger_refused_run, 0, memory_order_relaxed);
        atomic_store_explicit(&swap_ledger_run_bytes, 0, memory_order_relaxed);
        return;
    }
    swap_stat_ledger_refused++;
    atomic_store_explicit(&swap_ledger_verdict, SWAP_LEDGER_REFUSED, memory_order_relaxed);
    uint64_t now = swap_monotonic_ms();
    unsigned run = atomic_fetch_add_explicit(&swap_ledger_refused_run, 1,
            memory_order_relaxed) + 1;
    uint64_t bytes = atomic_fetch_add_explicit(&swap_ledger_run_bytes,
            (uint64_t) released, memory_order_relaxed) + (uint64_t) released;
    if (run == 1) {
        atomic_store_explicit(&swap_ledger_run_started_ms, now, memory_order_relaxed);
        return;
    }
    uint64_t started = atomic_load_explicit(&swap_ledger_run_started_ms,
            memory_order_relaxed);
    if (run < SWAP_LEDGER_INEFFECTIVE_RUN)
        return;
    if (started == 0 || now < started + SWAP_LEDGER_MIN_RUN_MS)
        return;                     // not enough wall clock to rule out a burst
    if (bytes < SWAP_LEDGER_MIN_RUN_BYTES)
        return;                     // too little released to be sure
    uint64_t hold = atomic_load_explicit(&swap_ledger_latch_hold_ms, memory_order_relaxed);
    if (hold == 0)
        hold = SWAP_LEDGER_LATCH_MS;
    atomic_store_explicit(&swap_ledger_latched_until_ms, now + hold, memory_order_relaxed);
    uint64_t next = hold * 2;
    atomic_store_explicit(&swap_ledger_latch_hold_ms,
            next > SWAP_LEDGER_LATCH_MAX_MS ? SWAP_LEDGER_LATCH_MAX_MS : next,
            memory_order_relaxed);
    atomic_store_explicit(&swap_ledger_refused_run, 0, memory_order_relaxed);
    atomic_store_explicit(&swap_ledger_run_bytes, 0, memory_order_relaxed);
}
void swap_prototype_failures(unsigned long *adv, unsigned long *prot, int *adv_e, int *prot_e) {
    if (adv) *adv = swap_stat_adv_fail;
    if (prot) *prot = swap_stat_prot_fail;
    if (adv_e) *adv_e = swap_stat_adv_errno;
    if (prot_e) *prot_e = swap_stat_prot_errno;
}

// Passes a frame must survive untouched before it is a candidate. Two, which
// is section 3.7's figure: one is barely a clock at all (a page touched just
// before the sweep and not since would go), and more delays reclaim past the
// point where a guard is already refusing allocations.
#define SWAP_AGE_CANDIDATE 2
// An age no pass counts up to: the pool has refused this frame because it does
// not compress. It stays until the frame is touched, so that a sweep for the
// pool does not compress the same memory again every few seconds for nothing. A
// sweep that may write the file takes the frame like any other.
#define SWAP_AGE_POOR 0xff
// Another: the frame has never held anything, so there is nothing to give back.
#define SWAP_AGE_EMPTY 0xfe

// How long a frame must lie unused before it goes to the pool, once it has been
// wanted again too soon.
//
// Two passes are some seconds, and what a program uses every ten or twenty
// seconds has gone out by then every time. Nothing remembered that. An A10X iPad
// with a desktop and one QEMU machine put 4.5 GB away in 9 hours, 89% of it came
// back, and 24 MB was away at the end of them.
//
// So a frame remembers. Each time it is wanted again after less than half a
// minute unused it has to lie unused longer before it goes again: 15 s, then 30,
// by which it does not go. After a longer time it was worth putting away, at some
// 50 us for the round trip, and the wait comes down again. So what is used every
// half minute stays, and all else goes.
//
// It is the time unused that counts, not the time away. By that, the longer wait
// makes the time away shorter, and memory used every 45 s ended up staying too:
// 17 MB of 120 less compressed, and it is the size iOS goes by.
//
// Only for reclaim nobody is waiting for. Off the screen, when iOS says memory
// is low, and for an allocation that would fail, it goes by the two passes
// alone; and a frame taken so is not judged by when it comes back.
//
// frame_wait: seconds in the high 28 bits, SWAP_WAIT_HURRY, and the level: 0,
// or how many times 15 s.
#define SWAP_WAIT_LEVEL    7u
#define SWAP_WAIT_LEVEL_MAX 2u
#define SWAP_WAIT_HURRY    8u
#define SWAP_WAIT_SHIFT    4
#define SWAP_WAIT_STEP     15u          // seconds, for each level
#define SWAP_WAIT_SOON     (SWAP_WAIT_STEP * SWAP_WAIT_LEVEL_MAX)
// What the thrash guard counts (kernel/swap.c).
#define SWAP_WAIT_STRAIGHT_BACK 10u

static _Atomic uint64_t swap_stat_soon, swap_stat_straight_back;

static uint32_t swap_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t) ts.tv_sec & (UINT32_MAX >> SWAP_WAIT_SHIFT);
}
static uint32_t swap_wait_since(uint32_t word, uint32_t now) {
    return (now - (word >> SWAP_WAIT_SHIFT)) & (UINT32_MAX >> SWAP_WAIT_SHIFT);
}
static uint32_t swap_wait_word(uint32_t now, uint32_t flags) {
    return now << SWAP_WAIT_SHIFT | flags;
}

// A frame has come back. Called under its frame lock.
static void swap_wait_came_back(struct data *data, size_t f) {
    uint32_t word = atomic_load_explicit(&data->frame_wait[f], memory_order_relaxed);
    // Unused since a pass last saw it in use, or, with no wait of its own, since
    // it went out some seconds after that.
    uint32_t now = swap_seconds(), unused = swap_wait_since(word, now);
    uint32_t level = word & SWAP_WAIT_LEVEL;
    if (unused < SWAP_WAIT_STRAIGHT_BACK)
        swap_stat_straight_back++;
    if (!(word & SWAP_WAIT_HURRY)) {
        if (unused < SWAP_WAIT_SOON) {
            swap_stat_soon++;
            if (level < SWAP_WAIT_LEVEL_MAX)
                level++;
        } else if (level > 0) {
            level--;
        }
    }
    atomic_store_explicit(&data->frame_wait[f], swap_wait_word(now, level), memory_order_relaxed);
}

void swap_return_stats(uint64_t *soon, uint64_t *straight_back) {
    if (soon) *soon = swap_stat_soon * mem_frame_size();
    if (straight_back) *straight_back = swap_stat_straight_back * mem_frame_size();
}

// A frame is one HOST page: the unit the host will actually release. On Apple
// silicon that is 16 KiB, so four guest pages, which is why the eviction below
// only ever considers four consecutive guest pages at a time.
//
// One definition, shared with the frame_refs bookkeeping in the ownership
// section above -- these two must never be able to disagree about which entries
// share a frame, or the count and the release would be measuring different
// things.
static size_t swap_frame_size(void) {
    return mem_frame_size();
}
static size_t swap_pages_per_frame(void) {
    return swap_frame_size() / PAGE_SIZE;
}

// Is this guest page the base of a frame this prototype may evict?
//
// The restrictions are deliberately narrow, because a gate that evicts more
// than it can reason about proves less: anonymous private only, and the whole
// frame must be four consecutive guest pages of ONE struct data at consecutive
// offsets. What changed since the gate is the two tests that used to be
// approximations:
//
//  - EXCLUSIVITY. The gate asked whether refcount equalled the mapping's own
//    page count, which is right only for a mapping that never forked and never
//    had a page unmapped out of it. It now asks the owner records, which answer
//    exactly (struct data::owners). That is strictly broader as well as
//    strictly safer: a partially-unmapped mapping used to be refused for no
//    reason.
//  - FRAME OCCUPANCY. The entries found must be ALL the entries pointing
//    into this host frame, and frame_refs is what makes that a measurement.
//    There may be fewer than four (swap_frame_member).
//
// Exclusive struct data implies an exclusive host frame only because nothing
// hands pt_map memory that another struct data maps too (Section 2.5 makes it
// a written-down precondition of what the ownership record means). The i386
// vDSO's static array was the exception, excluded here by identity, until
// each process got its own copy (kernel/exec.c).
//
// The remaining struct-data exclusions are section 3.4's, gating on fields
// rather than on the guest-visible flag: a mapping with an fd, a
// never-writable-file cache entry, a shared key or a name is not AOK's
// anonymous memory to release. A private file page's copy is, whatever it says
// it is a copy of (struct data::copied), and goes out since 2027-01-02, as does
// what a fork left copy-on-write and nobody else has any more
// (tests/manual/swap_cow_pages.c). Of a browser's 530 MB that went out, 10 were a
// fork's, 16 copies of file pages, and 48 frames that are not all in use.
// Does the host hold anything for this frame? A guest maps far more than it
// uses, stacks and heaps above all, and what it has not touched takes no memory.
// Compressing that reads it, which gives it a page of zeros, and then releases
// the page: work for nothing, and swap_ledger_judge, seeing the footprint stay
// where it was, stops reclaim. A desktop's first 53 MB on an iPad were this.
// Memory that Darwin has compressed itself is held, and counts as much.
static bool swap_frame_is_empty(const char *host) {
#if defined(__APPLE__)
    char vec[16];
    size_t pages = swap_frame_size() / real_page_size;
    if (pages == 0 || pages > sizeof vec ||
            mincore((void *) host, swap_frame_size(), vec) != 0)
        return false;           // cannot say
    for (size_t i = 0; i < pages; i++)
        if (vec[i] & (MINCORE_INCORE | MINCORE_PAGED_OUT))
            return false;
    return true;
#else
    (void) host;                // elsewhere it does not say what is swapped out
    return false;
#endif
}

// The entry for page `i` of the frame at `offset` of `data` whose first page belongs at
// `base`, or NULL where there is none: nothing is mapped, or something else is.
static struct pt_entry *swap_frame_member(struct mem *mem, page_t base, size_t i,
                                          const struct data *data, size_t offset) {
    struct pt_entry *pt = mem_pt(mem, base + i);
    return pt != NULL && pt->data == data && pt->offset == offset + i * PAGE_SIZE ? pt : NULL;
}

static void swap_frame_set_age(struct mem *mem, page_t base, const struct data *data,
                               size_t offset, uint8_t age) {
    for (size_t i = 0; i < swap_pages_per_frame(); i++) {
        struct pt_entry *pt = swap_frame_member(mem, base, i, data, offset);
        if (pt != NULL)
            pt->age = age;
    }
}

// May the frame whose first entry is `page`'s go out? *base_out is where its first page
// belongs, which is `page` unless there is no entry for that.
static bool swap_frame_eligible(struct mem *mem, page_t page, unsigned min_age,
                                bool pool_only, bool hurry, uint32_t now,
                                struct data **data_out, size_t *offset_out, page_t *base_out) {
    size_t per = swap_pages_per_frame(), frame = swap_frame_size();
    struct pt_entry *first = mem_pt(mem, page);
    if (first == NULL || first->data->data == NULL)
        return false;
    struct data *data = first->data;
    size_t first_offset = first->offset & ~(frame - 1);
    size_t at = (first->offset - first_offset) / PAGE_SIZE;
    // A mapping of a file, a segment, a device's memory: not this process's alone. Its
    // own copies of a private mapping's pages are, and keep the file and the name only
    // to say what they are copies of.
    if (data->cache_entry != NULL || data->shared_key != 0 || data->host_file_known ||
            data->secret != NULL || (!data->copied && (data->fd != NULL || data->name != NULL)))
        return false;
    // The frame must sit on a host-page boundary inside the mapping, or
    // releasing it would take bytes that belong to a neighbour. (A mapping that
    // ends part way into its last host page has the rest of it.)
    if ((((uintptr_t) data->data + first_offset) & (frame - 1)) != 0 || page < at)
        return false;
    page_t base = page - (page_t) at;
    // Every entry pointing into this frame must be found here, where the offsets of
    // the frame put them. There need not be one for each page of it: a private file
    // page is copied into its own quarter of a host page, and its neighbours' stay
    // empty until they are written; and part of any mapping may be gone.
    unsigned found = 0;
    for (size_t i = 0; i < per; i++) {
        struct pt_entry *pt = swap_frame_member(mem, base, i, data, first_offset);
        if (pt == NULL)
            continue;
        if (base + i < page)
            return false;       // judged when the sweep came to that one
        if ((!(pt->flags & P_ANONYMOUS) && !data->copied) || (pt->flags & P_SHARED))
            return false;
        // mlock(2). Refused per ENTRY rather than per frame, because one locked
        // guest page has to keep its whole 16 KiB host frame resident -- the
        // frame is what gets released, so releasing it would page out the
        // locked page along with its neighbours. Section 8 records that
        // granularity as the cost of the unit; here it is the caller's gain.
        if (pt->locked)
            return false;
        found++;
    }
    // Reachable from a second address space. Asked of the owners and not of P_COW,
    // which a fork leaves on every page of the parent until it is written, long after
    // the child has gone. One that is out and then written is brought back before it
    // is copied, as one that was out at the fork always was.
    if (!data_is_exclusive_to(data, mem))
        return false;
    // -1 is "not known", which has to read as "do not touch it".
    if (data_frame_ref_count(data, first_offset) != (int) found)
        return false;
    // No frame_slot means the frame has nowhere to record where its
    // bytes went, so it can never be brought back. Allocation failure
    // in pt_map drops the pair together, so this and frame_refs are
    // never separately absent -- the test is here because the swap-in
    // path dereferences it and must not have to wonder.
    if (data->frame_slot == NULL || data->frame_wait == NULL)
        return false;
    // Is the frame OUT already? Asked of the frame, not of the entries'
    // swap_state bytes, which are a conservative hint: after a forked
    // sibling faults a frame back, this address space's entries can
    // stay PT_SWAPPED over memory that is resident and holding the
    // right bytes, and a hint test here would make that frame
    // unevictable for the life of the process -- measured as two full
    // sweeps releasing nothing at all. The frame's slot is the truth.
    if (atomic_load_explicit(&data->frame_slot[first_offset / frame],
                memory_order_acquire) != SWAP_SLOT_NONE)
        return false;
    // The clock, LAST -- only once this really is a frame.
    //
    // And once for each frame in a pass, which cost a working direct reclaim to
    // learn. The sweep tries every page, and aged a window of four from each, so
    // windows overlapped and every one undid its predecessor: no frame ever
    // reached candidate age. Measured: direct
    // reclaim freed 0 bytes and a guest that had been holding 1168 MiB against
    // a 512 MB budget fell back to the 288 MiB the guard alone allows.
    //
    // Judged as a whole frame, because the frame is what gets released: one hot
    // guest page keeps its three neighbours resident, which section 8 records
    // as the price of a 16 KiB unit.
    bool touched = false;
    for (size_t i = 0; i < per; i++) {
        struct pt_entry *e = swap_frame_member(mem, base, i, data, first_offset);
        if (e != NULL && (e->accessed & PT_ACCESSED))
            touched = true;
    }
    for (size_t i = 0; i < per; i++) {
        struct pt_entry *e = swap_frame_member(mem, base, i, data, first_offset);
        if (e == NULL)
            continue;
        if (touched) {
            // The clock's bit only: PT_TOUCHED is the resident set's.
            __atomic_fetch_and(&e->accessed, (uint8_t) ~PT_ACCESSED, __ATOMIC_RELAXED);
            e->age = 0;
        } else if (e->age < SWAP_AGE_CANDIDATE) {
            e->age++;
        }
    }
    // Second chance: only a frame that has survived SWAP_AGE_CANDIDATE passes
    // without being touched is offered. Without it the sweep evicts whatever it
    // meets first, which on a real working set is the pages the guest is using
    // -- it faults them straight back and the pager becomes a thrash engine
    // that also writes to flash. Measured on a 32 MiB region with a hot 4 MiB:
    // 1536 frames faulted back during the run without the clock, 6 with it.
    // `touched` is absolute and `min_age` is not, and that difference is the
    // whole policy. A frame the guest has read since the last pass is never
    // taken, however hard the caller is pressing -- that is what stops the
    // pager thrashing. How long an UNTOUCHED frame must wait is a preference,
    // and direct reclaim lowers it when an allocation is about to fail with
    // cold memory sitting there: Linux's direct reclaim raises its scan
    // priority in the same situation and for the same reason.
    unsigned age = first->age;
    // The frame's own wait. It is timed from when a pass last saw the frame in
    // use, so a frame that has none is never written to here.
    _Atomic uint32_t *wait = &data->frame_wait[first_offset / swap_frame_size()];
    uint32_t word = atomic_load_explicit(wait, memory_order_relaxed);
    uint32_t level = word & SWAP_WAIT_LEVEL;
    if (touched && level != 0)
        atomic_store_explicit(wait, swap_wait_word(now, level), memory_order_relaxed);
    if (touched || age < min_age || age == SWAP_AGE_EMPTY ||
            (pool_only && age == SWAP_AGE_POOR))
        return false;
    if (!hurry && level != 0 &&
            swap_wait_since(word, now) < SWAP_WAIT_STEP * level)
        return false;
    if (swap_frame_is_empty((const char *) data->data + first_offset)) {
        swap_frame_set_age(mem, base, data, first_offset, SWAP_AGE_EMPTY);
        return false;
    }

    *data_out = data;
    *offset_out = first_offset;
    *base_out = base;
    return true;
}

// The per-frame lock, striped. It serialises the transition of ONE frame
// between "in host memory" and "in slot N", and is held across the pread that
// brings a frame back.
//
// A separate stripe set from the ownership locks, deliberately: those are taken
// on every mmap and munmap of every mapping and must stay short, while this one
// is held for the length of a disk read. Both are leaves -- nothing is ever
// taken under either -- so there is no order between them to get wrong.
//
// It is needed because after a fork, two address spaces hold entries into one
// released frame and each faults under only its OWN write lock. Without this
// they would both mprotect, both madvise and both pread the same host memory,
// and the second would overwrite whatever the first had already handed back to
// its guest.
#define SWAP_FRAME_STRIPES 64
#define SWAP_FRAME_L1 PTHREAD_MUTEX_INITIALIZER
#define SWAP_FRAME_L4 SWAP_FRAME_L1, SWAP_FRAME_L1, SWAP_FRAME_L1, SWAP_FRAME_L1
#define SWAP_FRAME_L16 SWAP_FRAME_L4, SWAP_FRAME_L4, SWAP_FRAME_L4, SWAP_FRAME_L4
static pthread_mutex_t swap_frame_locks[SWAP_FRAME_STRIPES] = {
    SWAP_FRAME_L16, SWAP_FRAME_L16, SWAP_FRAME_L16, SWAP_FRAME_L16,
};
#undef SWAP_FRAME_L16
#undef SWAP_FRAME_L4
#undef SWAP_FRAME_L1

static pthread_mutex_t *swap_frame_lock_for(struct data *data, size_t frame_index) {
    uintptr_t key = (uintptr_t) data;
    key = (key >> 4) ^ (key >> 12) ^ (frame_index * 2654435761u);
    return &swap_frame_locks[key % SWAP_FRAME_STRIPES];
}

// Evict one frame. Everything happens under the caller's write lock, including
// the write to the swap file. The shipping design (section 2.4) does the I/O
// outside the barrier, which it can because the entries already read as absent
// by then; doing it inside is slower and obviously correct, and correctness is
// what this stage is measuring.
//
// 0, or why the frame stayed: _ENOSPC when there is no room for any frame,
// _E2BIG when this one does not compress and there is nowhere else for it.
static int swap_evict_frame(struct mem *mem, page_t base, struct data *data, size_t offset,
                            bool pool_only, bool hurry, uint32_t now) {
    size_t frame = swap_frame_size();
    char *host = (char *) data->data + offset;

    uint32_t slot;
    int err = swap_slot_alloc(&slot, pool_only);
    if (err < 0)
        return err;     // the area the user asked for is full; keep the frame
    err = swap_slot_write(slot, host, frame, pool_only);
    if (err < 0) {
        // Nothing has been published yet, so the frame is untouched and the
        // slot has no owner. Give it straight back rather than leaking it --
        // the slot pool is a fixed size the user chose, and a leak there is a
        // pager that quietly stops being able to evict.
        swap_slot_free(slot);
        if (err == _E2BIG)
            swap_frame_set_age(mem, base, data, offset, SWAP_AGE_POOR);
        return err;
    }

    // The frame records where its bytes went; the entries only record that
    // they are not here. Order matters: the slot has to be readable before any
    // entry says "go and read it", so it is published first and the entries
    // second, with release ordering on each store.
    //
    // No frame lock is taken. Eviction runs under the address-space barrier of
    // the ONLY address space that reaches this mapping (data_is_exclusive_to
    // was just checked), and every reader of frame_slot is a fault in some
    // address space that reaches it -- so there is no second party to race
    // with. Swap-in is the asymmetric case, because a fork after eviction can
    // create one.
    // A frame with a wait keeps the time a pass last saw it in use. One without
    // has none to keep, and one taken in a hurry is not judged by it.
    _Atomic uint32_t *wait = &data->frame_wait[offset / frame];
    uint32_t level = atomic_load_explicit(wait, memory_order_relaxed) & SWAP_WAIT_LEVEL;
    if (hurry || level == 0)
        atomic_store_explicit(wait, swap_wait_word(now, level | (hurry ? SWAP_WAIT_HURRY : 0)),
                memory_order_relaxed);
    atomic_store_explicit(&data->frame_slot[offset / frame], slot,
            memory_order_release);
    for (size_t i = 0; i < swap_pages_per_frame(); i++) {
        struct pt_entry *pt = swap_frame_member(mem, base, i, data, offset);
        if (pt == NULL)
            continue;
        atomic_store_explicit(&pt->swap_state, PT_SWAPPED, memory_order_release);
        // Out on storage is out of the resident set, as a swapped-out page is
        // out of Linux's RSS. It comes back into it when next used.
        mem_pt_untouch(mem, pt);
    }
    mem_changed(mem);

    // Now give the host its page back, and make a stale pointer FAULT. Both
    // calls, in this order: REUSABLE is what moves the ledger, PROT_NONE is
    // what turns a missed pointer holder into a SIGBUS at the guilty
    // instruction instead of silent corruption. mprotect first would be EPERM.
    //
    // MEASURED, and it is the reason the knobs above exist. Run with only the
    // madvise and task_vm_info.reusable rises by exactly the region size
    // (67108864 for a 64 MiB region). Run with both, as production does, and
    // reusable reads 0 while phys_footprint drops by the same amount either
    // way. So the PROT_NONE is not free: it takes the pages back out of the
    // reusable state that madvise just put them in.
    //
    // That leaves a question this prototype cannot settle on macOS, where
    // phys_footprint has no consequence: does the pair still let the kernel
    // RECLAIM the pages, or does it only stop the ledger counting them? The
    // two are indistinguishable here and are very much not on iOS, where that
    // ledger is what jetsam kills on. The day-1 device probe measured the pair
    // releasing byte-exact and returning every vm_map entry on restore, which
    // says the pair is fine there -- but that probe restored immediately, so it
    // never asked whether the pages stay reclaimable while held. Settle it on
    // the device with ISH_SWAP_NO_MPROTECT=1 as the control.
    // Diagnostic knobs: which of the two calls actually releases anything?
    // ISH_SWAP_NO_MADVISE=1 leaves only the mprotect, ISH_SWAP_NO_MPROTECT=1
    // leaves only the madvise. A release that only moves the ledger under
    // PROT_NONE, with the `reusable` counter never rising, is not a release at
    // all -- the pages are still resident and the ledger is just not counting
    // protected ones.
    static int no_madvise = -1, no_mprotect = -1;
    if (no_madvise < 0) {
        const char *a = getenv("ISH_SWAP_NO_MADVISE");
        const char *m = getenv("ISH_SWAP_NO_MPROTECT");
        no_madvise = (a != NULL && a[0] == '1') ? 1 : 0;
        no_mprotect = (m != NULL && m[0] == '1') ? 1 : 0;
    }
#if defined(__APPLE__)
    int adv = no_madvise ? 0 : madvise(host, frame, MADV_FREE_REUSABLE);
#else
    // Darwin-only pair. Elsewhere the frame's bytes are already in its slot by
    // this point and the next fault refills them from there, so discarding is
    // exactly right -- and on Linux MADV_DONTNEED is what actually returns the
    // pages, where MADV_FREE only marks them reclaimable and moves no counter.
    int adv = no_madvise ? 0 : madvise(host, frame, MADV_DONTNEED);
#endif
    int adv_errno = adv == 0 ? 0 : errno;
    int prot = no_mprotect ? 0 : mprotect(host, frame, PROT_NONE);
    int prot_errno = prot == 0 ? 0 : errno;
    if (adv != 0 && swap_stat_adv_fail == 0)
        swap_stat_adv_errno = adv_errno;
    if (prot != 0 && swap_stat_prot_fail == 0)
        swap_stat_prot_errno = prot_errno;
    if (adv != 0) swap_stat_adv_fail++;
    if (prot != 0) swap_stat_prot_fail++;

    swap_stat_evicted++;
    swap_stat_out += frame;
    return 0;
}

// Prototype diagnostic: the ledger, read the same way the day-1 probe reads it.
// Measured INSIDE the barrier and around the release loop, because measuring it
// from outside cannot tell "the release did nothing" apart from "something
// faulted it straight back".
static unsigned long long swap_footprint_now(void) {
#if __APPLE__
    // Zeroed, and the returned count checked, both for the reason
    // platform/darwin.c's read_host_mem() spells out: phys_footprint arrived in
    // revision 1 of this struct, a kernel older than the SDK fills fewer fields
    // and says so in count, and the rest is then whatever the caller left on
    // the stack. The first version of this helper did neither and produced a
    // measurement that disagreed with footprint(1), vmmap and ps by 5x while
    // looking entirely plausible.
    task_vm_info_data_t info = {};
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t) &info, &count) != KERN_SUCCESS)
        return 0;
    if (count < TASK_VM_INFO_REV1_COUNT)
        return 0;   // no phys_footprint in this reply; 0 means "did not measure"
    return info.phys_footprint;
#else
    return 0;
#endif
}
static unsigned long long swap_fp_before, swap_fp_after, swap_fp_post;
unsigned long long swap_footprint_live(void) { return swap_footprint_now(); }
// The other ledger fields, so a disagreement with an external tool can be
// attributed to a specific one rather than argued about.
void swap_footprint_detail(unsigned long long *internal, unsigned long long *resident,
                           unsigned long long *reusable, unsigned long long *compressed) {
#if __APPLE__
    task_vm_info_data_t i = {};
    mach_msg_type_number_t c = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t) &i, &c) == KERN_SUCCESS &&
        c >= TASK_VM_INFO_REV1_COUNT) {
        if (internal) *internal = i.internal;
        if (resident) *resident = i.resident_size;
        if (reusable) *reusable = i.reusable;
        if (compressed) *compressed = i.compressed;
        return;
    }
#endif
    if (internal) *internal = 0;
    if (resident) *resident = 0;
    if (reusable) *reusable = 0;
    if (compressed) *compressed = 0;
}
void swap_prototype_ledger(unsigned long long *before, unsigned long long *after,
                           unsigned long long *post) {
    if (before) *before = swap_fp_before;
    if (after) *after = swap_fp_after;
    if (post) *post = swap_fp_post;
}

// Evict from `mem` until `want_bytes` have been released, or the sweep has been
// all the way round. `want_bytes` of 0 means "everything eligible", which is
// what the /proc control asks for.
// `judge` says whether this sweep's measurement may move the ineffectiveness
// latch. The explicit /proc/ish/swap_evict control passes false: it is an
// operator's unbounded whole-address-space sweep, the most masking-prone window
// in the system, and it exists precisely to be run WHILE investigating -- it
// must not be able to switch the automatic pager off as a side effect, nor to
// clear a latch the automatic pager just set.
//
// `more`, when it is not NULL, says that a sweep for the pool stopped at its
// limit on frames that did not compress. Without one a process full of
// incompressible memory would be compressed from end to end inside the barrier,
// with its threads stopped, to free nothing.
#define SWAP_POOR_LIMIT 4       // times want_bytes
static long swap_evict_common(struct mem *mem, uint64_t want_bytes, unsigned min_age,
                              bool judge, bool pool_only, bool hurry, bool *more) {
    if (mem == NULL)
        return _EINVAL;
    // The switch is consulted HERE and nowhere on the fault path. Turning swap
    // off has to stop new eviction at once, but a frame that went out before it
    // was turned off still has to be answerable until it is back -- refusing
    // there would be a SIGBUS on memory the guest mapped correctly.
    if (!swap_enabled())
        return _ENODEV;
    size_t per = swap_pages_per_frame();
    long released = 0;
    uint64_t poor = 0;
    uint32_t now = swap_seconds();
    if (swap_area_ram_only())
        pool_only = true;

    mem_write_lock_pokes_external(mem);
    // Local, because the decision below must be made from THIS sweep's pair.
    // The globals are published alongside purely so /proc/ish/swap_evict can
    // print the last sweep's numbers; a concurrent sweep overwriting them
    // corrupts a diagnostic, which is survivable, and must not be allowed to
    // corrupt a control-path decision, which is not.
    unsigned long long fp_before = swap_footprint_now();
    swap_fp_before = fp_before;
    // The step on a miss is mem_next_page, not page + 1, and the difference is
    // not a micro-optimisation: page_limit is 2^35 pages for a 64-bit guest and
    // the mappings live near the top of it, so a linear probe walks tens of
    // billions of empty pages. Measured on the arm64 test root before this
    // change: 7.5 minutes of pure scanning to evict a 16 MiB region, which made
    // the gate's own regression test impractical to re-run. mem_next_page
    // bit-scans the pgdir_root and leaf bitmaps and never skips a page that has
    // a leaf, so it cannot miss an eligible frame.
    //
    // The real pager does not scan at all -- section 3.7's clock hand walks
    // allocated leaves in bounded chunks under mem_read_lock_quiesce_aware --
    // so this stays a prototype's whole-address-space sweep, just not a
    // pathological one.
    // Start where the last sweep stopped, and stop when we get back there. A
    // bounded caller asks for a few MiB at a time, and restarting at page 0
    // every time would evict the same first frames of the same first mapping --
    // exactly the pages the guest is using, which it then faults straight back
    // in. The cursor is what turns repeated small calls into a sweep.
    page_t start = mem->swap_hand;
    if (start >= mem->page_limit)
        start = 0;
    page_t page = start;
    bool wrapped = false;
    while (!(wrapped && page >= start)) {
        if (page + per > mem->page_limit) {
            if (wrapped)
                break;          // nothing left above; go round once
            page = 0;
            wrapped = true;
            continue;
        }
        struct data *data;
        size_t offset;
        page_t base;
        int err = -1;
        if (swap_frame_eligible(mem, page, min_age, pool_only, hurry, now, &data, &offset, &base))
            err = swap_evict_frame(mem, base, data, offset, pool_only, hurry, now);
        if (err == 0) {
            released += (long) swap_frame_size();
            page = base + per;
            if (want_bytes != 0 && (uint64_t) released >= want_bytes)
                break;
        } else if (err == _ENOSPC) {
            break;          // and no room for the next one either
        } else if (err == _E2BIG) {
            page = base + per;
            poor += swap_frame_size();
            if (want_bytes != 0 && poor >= want_bytes * SWAP_POOR_LIMIT) {
                if (more != NULL)
                    *more = true;
                break;
            }
        } else {
            page_t before = page;
            mem_next_page(mem, &page);
            // mem_next_page stops advancing once there is nothing above; that
            // is the end of this pass.
            if (page <= before) {
                if (wrapped)
                    break;
                page = 0;
                wrapped = true;
            }
        }
    }
    mem->swap_hand = page >= mem->page_limit ? 0 : page;
    // Bump the change count whether or not anything moved, so every thread's
    // next block boundary flushes its TLB and re-stamps what it actually
    // touches before the next pass looks.
    //
    // Without it the clock is blind to exactly the pages it most needs to see.
    // The accessed byte is written in mem_ptr_nofault, which the JIT and the
    // interpreters reach only on a TLB FILL -- a read that hits the TLB touches
    // no C code at all. So a tight loop over a hot working set stamps its pages
    // once and then never again, the sweep clears the byte, and by the next
    // pass the hottest memory in the process looks untouched.
    //
    // MEASURED on a 32 MiB region with a hot 4 MiB and a thread reading it
    // continuously: 506 frames faulted back during the run without this line,
    // 6 with it. Section 3.7 calls the refresh a part of the clock rather than
    // an optimisation, and this is why.
    mem_changed(mem);
    unsigned long long fp_after = swap_footprint_now();
    swap_fp_after = fp_after;
    // Trust the ledger, not the return codes. Both calls above can report
    // success and release nothing -- MADV_FREE_REUSABLE does exactly that on a
    // copy-on-write shared or shadowed VM object, which is the failure mode
    // section 4.1 of the plan warns about and which an attached debugger
    // induces. A release that did not move the ledger is a release that did not
    // happen, and the caller has to be able to see that.
    if (judge)
        swap_ledger_judge(fp_before, fp_after, released);
    mem_write_unlock_pokes_external(mem);
    // Third sample, after the barrier is gone. If the drop is visible at
    // swap_fp_after but not here, the undo is something the release path does,
    // not a guest fault -- which is a different bug entirely.
    swap_fp_post = swap_footprint_now();
    return released;
}

long swap_evict_mem(struct mem *mem) {
    return swap_evict_common(mem, 0, SWAP_AGE_CANDIDATE, false, false, true, NULL);
}

long swap_evict_bytes(struct mem *mem, uint64_t want_bytes) {
    // Argument and state validation FIRST, so this keeps returning the errnos
    // its contract promises. Returning 0 ("nothing to reclaim") for a NULL mem
    // or for swap-is-off would tell a caller that branches on `released < 0`
    // exactly the wrong thing.
    if (mem == NULL)
        return _EINVAL;
    if (!swap_enabled())
        return _ENODEV;
    // The automatic callers -- kswapd and direct reclaim -- stop here when the
    // host is not actually taking the pages back. The explicit control in
    // /proc/ish/swap_evict deliberately does NOT check this: when release has
    // stopped working, forcing a sweep and reading the ledger counters is how
    // you find out why, so the diagnostic has to stay usable.
    if (swap_release_ineffective())
        return 0;
    // One pass at the ordinary age bar, and if that frees nothing, one more
    // that will take any frame the guest has not touched since the last pass.
    //
    // The retry is not impatience. A bounded caller is an allocation that is
    // about to fail, and the clock needs SWAP_AGE_CANDIDATE passes before
    // anything is a candidate at all -- so the first allocation to hit the
    // guard would be refused with the address space full of cold memory, and a
    // caller that gives up on one ENOMEM (which grow.c and plenty of real
    // programs do) never gets a second pass. Measured: a guest that held
    // 1168 MiB against a 512 MB budget fell back to the guard's own 288 MiB
    // when the first pass was the only one.
    long released = swap_evict_common(mem, want_bytes, SWAP_AGE_CANDIDATE, true, false, true, NULL);
    if (released == 0)
        released = swap_evict_common(mem, want_bytes, 0, true, false, true, NULL);
    return released;
}

long swap_evict_cold(struct mem *mem, uint64_t want_bytes, bool hurry, bool *more) {
    if (mem == NULL)
        return _EINVAL;
    if (!swap_enabled())
        return _ENODEV;
    if (swap_release_ineffective())
        return 0;
    // No second pass at age 0. Nothing is waiting for this memory, and that pass
    // takes what the guest used a moment ago.
    return swap_evict_common(mem, want_bytes, SWAP_AGE_CANDIDATE, true, true, hurry, more);
}

// Bring one evicted frame back, with the address-space WRITE lock already held.
//
// The write lock is what makes this correct rather than merely usual: the
// evictor takes the same lock, so while it is held no frame of this mem can be
// released, and the entry this function inspects, refills and publishes cannot
// change underneath it. Every caller that instead drops a lock and re-takes one
// has to re-walk and re-check afterwards, which is why mem_ptr_fault calls this
// form directly.
static int swap_fault_page_locked(struct mem *mem, page_t page) {
    int err = 0;
    struct pt_entry *pt = mem_pt(mem, page);
    if (pt != NULL &&
        atomic_load_explicit(&pt->swap_state, memory_order_acquire) == PT_SWAPPED) {
        struct data *data = pt->data;
        size_t frame = swap_frame_size();
        size_t offset = pt->offset & ~(frame - 1);
        char *host = (char *) data->data + offset;
        size_t f = offset / frame;

        // Ask the FRAME where its bytes are, not the entry. The entry only
        // said "not here", which may be stale -- a sibling entry's fault, or
        // the same frame's fault in a forked sibling process, can have brought
        // it back since. Under the frame lock so the answer cannot change
        // while it is being acted on.
        pthread_mutex_t *fl = swap_frame_lock_for(data, f);
        pthread_mutex_lock(fl);
        uint32_t slot = data->frame_slot == NULL ? SWAP_SLOT_NONE :
                atomic_load_explicit(&data->frame_slot[f], memory_order_acquire);

        if (slot == SWAP_SLOT_NONE) {
            // CANCELLED: the frame is already in host memory, so there is
            // nothing to read and -- this is the part that matters -- nothing
            // to overwrite. Re-reading the slot here is exactly the silent
            // revert that made the slot the frame's property: it would put the
            // on-disk copy back over whatever the guest has written through a
            // sibling entry since the frame returned.
            swap_stat_cancelled++;
        } else if (mprotect(host, frame, PROT_READ | PROT_WRITE) != 0) {
            // Reverse of the eviction, in reverse order: make it writable, tell
            // the host we want the page back, then refill it.
            err = _EIO;
        } else {
#if defined(__APPLE__)
            // Undo the REUSABLE above: tell Darwin we are taking the pages
            // back. Nothing to undo elsewhere -- MADV_DONTNEED discarded them
            // outright, and the read below is what puts the contents back.
            madvise(host, frame, MADV_FREE_REUSE);
#endif
            err = swap_slot_read(slot, host, frame);
            if (err == 0) {
                // The frame is home. Clear the slot BEFORE the lock is dropped
                // and before any entry is published, so that the next fault on
                // any entry of this frame -- in this address space or a forked
                // sibling's -- takes the cancelled path above instead of
                // reading the slot a second time.
                atomic_store_explicit(&data->frame_slot[f], SWAP_SLOT_NONE,
                        memory_order_release);
                // Only THEN give the slot back. The other order would let
                // another frame's eviction take this slot and overwrite it
                // while entries here still named it.
                swap_slot_free(slot);
                swap_wait_came_back(data, f);
                swap_stat_faulted++;
                swap_stat_in += frame;
            }
        }
        pthread_mutex_unlock(fl);

        if (err == 0) {
            // Publish every page of the frame, not just the faulting one: they
            // were evicted together and their bytes are all back.
            //
            // The frame's first guest page is found from the DATA OFFSET, not
            // from the guest page number. Section 3.2 states the rule -- "a
            // frame (D, f) is the set of pt_entrys with entry->data == D and
            // entry->offset >> 14 == f; membership is by data offset, not guest
            // adjacency" -- and the gate prototype broke it with
            // `page - (page % pages_per_frame)`, which is only the same thing
            // when the mapping's first guest page happens to be a multiple of
            // four.
            //
            // MEASURED, and it is why this is not a theoretical tidy-up. The
            // arm64 test root put the verifier's 16 MiB region at guest page
            // 0x7fffbcf1c, a multiple of 4, and it passed. The amd64 root put
            // the identical region at 0x7ffffcf59, which is 1 mod 4, so every
            // base came out one page LOW: the swap-in marked the last page of
            // the PREVIOUS frame resident while that frame was still released,
            // and the next read of it took a host fault on a PROT_NONE page.
            // Deterministic, single-threaded, and it killed the verifier with
            // SIGBUS after three faults.
            size_t page_in_frame = (pt->offset & (frame - 1)) / PAGE_SIZE;
            page_t base = page - (page_t) page_in_frame;
            for (size_t i = 0; i < swap_pages_per_frame(); i++) {
                struct pt_entry *e = mem_pt(mem, base + i);
                // Same mapping AND the exact offset this position in the
                // frame must have. Testing only "same frame" would publish a
                // neighbour an mremap moved in from elsewhere, calling bytes
                // resident that this pread never wrote.
                if (e != NULL && e->data == data && e->offset == offset + i * PAGE_SIZE) {
                    // Back, and hot: something wanted it enough to fault. A
                    // frame that returned with age intact would be a candidate
                    // again on the very next pass, which is the thrash loop the
                    // clock exists to prevent.
                    __atomic_fetch_or(&e->accessed, PT_ACCESSED, __ATOMIC_RELAXED);
                    e->age = 0;
                    atomic_store_explicit(&e->swap_state, PT_RESIDENT, memory_order_release);
                }
            }
#if ENGINE_JIT
            // Code translated while these pages were out ends in the fault its
            // fetch met, and would meet it for ever: QEMU's own CPU loop hung
            // so, in the code it had made. A block that ran into the first page
            // starts in the one below it, as for pt_set_flags. What was made
            // before they went out is dropped with it, and made again.
            jit_invalidate_range(mem->mmu.jit, base > 0 ? base - 1 : 0, base + swap_pages_per_frame());
            if (page < base || page >= base + swap_pages_per_frame())
                jit_invalidate_range(mem->mmu.jit, page > 0 ? page - 1 : 0, page + 1);
#endif
            // An entry an mremap moved out of this frame is not adjacent any
            // more, so this loop does not reach it and it stays PT_SWAPPED.
            // That is now a hint that is merely stale rather than a bug: its
            // own fault takes the cancelled path above, reads nothing, and
            // publishes just itself. It used to be the silent-revert case,
            // because the entry carried a copy of the slot and would refill
            // the whole frame from it -- over three siblings the guest had
            // written since. scratch mrem.c drives exactly that ordering.
        }
    }
    return err;
}

int swap_fault_page(struct mem *mem, page_t page) {
    // Called with the READ lock held. Upgrade, because bringing a frame back
    // changes host protections and the page table, then drop back to a reader
    // the way every other fault path here does.
    //
    // read_to_write_lock releases the reader before it waits (util/rw_locks.h),
    // so the caller's view of the page table is stale on return and it MUST
    // re-walk. mem_ptr does: its prologue runs before it resolves anything, and
    // for the read case it holds the read lock continuously from here to
    // mem_ptr_nofault, which the evictor cannot get past. A caller that cannot
    // hold the lock across both should call swap_fault_page_locked instead.
    read_to_write_lock(&mem->lock);
    int err = swap_fault_page_locked(mem, page);
    write_to_read_lock(&mem->lock);
    return err;
}

// Does the host hold nothing for private anonymous memory at `p`? swap_frame_is_empty,
// asked for a stretch at a time, as a save asks it of all there is.
static bool mem_look_is_empty(struct mem_look *look, const struct data *data, const char *p) {
#if defined(__APPLE__)
    uintptr_t at = (uintptr_t) p & ~(uintptr_t) (real_page_size - 1);
    if (at < look->held_from || at >= look->held_to) {
        uintptr_t end = (uintptr_t) data->data + data->size;
        if (end - at > sizeof(look->held) * real_page_size)
            end = at + sizeof(look->held) * real_page_size;
        look->held_from = look->held_to = 0;
        if (mincore((void *) at, end - at, look->held) != 0)
            return false;       // cannot say
        look->held_from = at;
        look->held_to = end;
    }
    return !(look->held[(at - look->held_from) / real_page_size] & (MINCORE_INCORE | MINCORE_PAGED_OUT));
#else
    (void) look; (void) data; (void) p;
    return false;
#endif
}

int mem_page_look(struct mem *mem, page_t page, struct mem_look *look, const char **out) {
    *out = NULL;
    struct pt_entry *pt = mem_pt(mem, page);
    if (pt == NULL || pt->data->data == NULL)
        return 0;
    struct data *data = pt->data;
    const char *host = (const char *) data->data + pt->offset;
    size_t frame = swap_frame_size(), f = pt->offset / frame;
    if (data->frame_slot != NULL) {
        // The frame is asked, not the entry (swap_fault_page_locked).
        pthread_mutex_t *fl = swap_frame_lock_for(data, f);
        pthread_mutex_lock(fl);
        uint32_t slot = atomic_load_explicit(&data->frame_slot[f], memory_order_acquire);
        int err = 0;
        if (slot != SWAP_SLOT_NONE && (look->data != data || look->index != f)) {
            look->data = NULL;
            err = swap_slot_read(slot, look->frame, frame);
            if (err == 0) {
                look->data = data;
                look->index = f;
            }
        }
        pthread_mutex_unlock(fl);
        if (err < 0)
            return err;
        if (slot != SWAP_SLOT_NONE) {
            *out = look->frame + pt->offset % frame;
            return 0;
        }
    }
    if ((pt->flags & (P_ANONYMOUS | P_SHARED)) == P_ANONYMOUS && data->fd == NULL &&
            data->cache_entry == NULL && data->shared_key == 0 && data->name == NULL &&
            mem_look_is_empty(look, data, host))
        return 0;
    *out = host;
    return 0;
}

void swap_prototype_stats(unsigned long *evicted_frames, unsigned long *faulted_frames,
                          unsigned long *bytes_out, unsigned long *bytes_in) {
    if (evicted_frames) *evicted_frames = swap_stat_evicted;
    if (faulted_frames) *faulted_frames = swap_stat_faulted;
    if (bytes_out) *bytes_out = swap_stat_out;
    if (bytes_in) *bytes_in = swap_stat_in;
}

unsigned long swap_prototype_cancelled(void) { return swap_stat_cancelled; }

// Bring EVERY evicted frame of one address space back. This is what swapoff
// means: stop using the file, and make sure nothing still needs it.
//
// Under the same barrier eviction takes, for the same reason -- it changes host
// protections and page-table state for an address space whose threads are
// running guest code, and a plain write_lock can stall behind a guest busy-loop
// indefinitely.
//
// Returns the number of frames still out afterwards, which should be zero. It
// can be non-zero honestly: a frame whose entries were all unmapped while it
// was out has no entry left to fault, and its slot is freed by data_destroy
// rather than here.
long swap_fault_mem_all(struct mem *mem) {
    if (mem == NULL)
        return 0;
    long still_out = 0;
    mem_write_lock_pokes_external(mem);
    for (page_t page = 0; page < mem->page_limit; ) {
        struct pt_entry *pt = mem_pt(mem, page);
        if (pt != NULL && pt->data != NULL &&
                atomic_load_explicit(&pt->swap_state, memory_order_acquire) != PT_RESIDENT) {
            if (swap_fault_page_locked(mem, page) < 0)
                still_out++;
        }
        // mem_next_page, not page + 1: page_limit is 2^35 pages for a 64-bit
        // guest, so a linear probe walks tens of billions of empty pages.
        mem_next_page(mem, &page);
    }
    mem_write_unlock_pokes_external(mem);
    return still_out;
}
