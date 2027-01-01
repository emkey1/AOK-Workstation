// Part of emu/memory.c, which #includes it here: lazy anonymous reservations:
// reserving, materializing, protecting, locking and faulting them, and finding
// holes. Not compiled on its own: kept in memory.c's translation unit, whose
// static helpers inline into the guest-memory paths.

// ---- lazy anonymous reservations ---------------------------------------
// See struct mem_lazy_map in emu/memory.h for the contract. The rule that
// makes this safe: a page inside a reservation has NO page-table entry, so
// every reader that reads "no entry" as "not mapped" must consult these ranges
// too. Those readers are the hole finder, the fault paths, pt_unmap, pt_move
// and mremap's checks, madvise, mincore and msync, mlock, munlock and mlockall,
// /proc/pid/maps and smaps, the checkpoint image, and a shared futex's key. A
// reader missing from that list only ever looked at reservations nobody had
// split: a split leaves its remainders reserved, where materialising used to
// give them entries.
//
// Every entry made from a reservation is made by mem_lazy_map_pages, which
// carries the lock marks (MEM_LAZY_LOCK_MARKS) onto the entries.

static bool lazy_trace(void) {
    static int on = -1;
    if (on < 0) { const char *e = getenv("ISH_LAZY_TRACE"); on = (e && *e == '1'); }
    return on == 1;
}
#define LAZY_TRACE(...) do { if (lazy_trace()) fprintf(stderr, "[lazy] " __VA_ARGS__); } while (0)

struct mem_lazy_map *mem_lazy_find(struct mem *mem, page_t page) {
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start < l->end && page >= l->start && page < l->end)
            return l;
    }
    return NULL;
}

bool mem_lazy_overlaps(struct mem *mem, page_t start, page_t end) {
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start < l->end && start < l->end && l->start < end)
            return true;
    }
    return false;
}

// Record [start, end) in a free slot; false when the table is full.
static bool mem_lazy_add(struct mem *mem, page_t start, page_t end, unsigned flags) {
    for (unsigned i = 0; i < MEM_LAZY_MAX; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (i >= mem->lazy_count || l->start >= l->end) {
            l->start = start; l->end = end; l->flags = flags;
            if (i >= mem->lazy_count)
                mem->lazy_count = i + 1;
            return true;
        }
    }
    return false;
}

bool mem_lazy_reserve(struct mem *mem, page_t start, pages_t pages, unsigned flags) {
    if (pages < MEM_LAZY_MIN_PAGES)
        return false;
    return mem_lazy_reserve_any_size(mem, start, pages, flags);
}

bool mem_lazy_reserve_any_size(struct mem *mem, page_t start, pages_t pages, unsigned flags) {
    if (pages == 0)
        return false;
    page_t end = start + pages;
    // A new mapping REPLACES whatever occupied these pages, so existing
    // reservation coverage has to go first. Without this the range ends up
    // covered twice with different flags and mem_lazy_find returns whichever
    // came first -- which is how the JVM died: it reserves its heap PROT_NONE
    // and commits sub-ranges RW with MAP_FIXED, the commit added a second
    // overlapping reservation, and a later fault materialised the PROT_NONE
    // one over the committed pages. SEGV_ACCERR at the first write.
    //
    // A commit strictly inside a reservation splits it. When the split is
    // refused, materialise the commit's range (and the reservation's smaller
    // side) and decline, so the caller's eager
    // pt_map replaces the entries under the commit. Materialising and then
    // reserving anyway is what this used to do, and it left the commit over
    // PROT_NONE entries: the same SEGV_ACCERR, at old-gen start under
    // -XX:+UseSerialGC and -XX:+UseParallelGC. Materialising here rather than
    // leaving it to that pt_map only saves it refusing the same split again.
    // Safe to map: a reservation overlaps the range, so this is not the growth
    // fast path, which only ever gets here with a hole.
    if (mem->lazy_count != 0 && !mem_lazy_drop(mem, start, end)) {
        mem_lazy_materialize_range(mem, start, end);
        return false;
    }
    // The same goes for real page-table entries, from an eager mapping or a
    // materialised one. A reservation over them is never consulted, so the
    // guest kept the OLD pages -- their bytes and their protection -- after a
    // MAP_FIXED that promised fresh zero pages. The pure-growth fast path only
    // gets here with a hole, so this unmap, and the JIT lock it takes, only
    // happens under the full barrier, as it does for munmap.
    page_t mapped = mem_next_mapped_page(mem, start);
    if (mapped != BAD_PAGE && mapped < end && pt_unmap_always(mem, start, pages) < 0)
        return false;
    if (!mem_lazy_add(mem, start, end, flags))
        return false;   // table full: caller maps eagerly, i.e. today's behaviour
    LAZY_TRACE("reserve [%llx,%llx) flags=%#x\n",
               (unsigned long long) start, (unsigned long long) end, flags);
    mem_note_vm_peak(mem);
    return true;
}

static unsigned mem_lazy_in_use(struct mem *mem) {
    unsigned n = 0;
    for (unsigned i = 0; i < mem->lazy_count; i++)
        if (mem->lazy[i].start < mem->lazy[i].end)
            n++;
    return n;
}

_Static_assert(MEM_LAZY_SPLIT_LIMIT < MEM_LAZY_MAX,
               "an allowed split must always find a free slot");

// Pure range math, no mapping, so safe to call with any lock held. A
// reservation strictly containing [start, end) is split into its two sides,
// only while fewer than MEM_LAZY_SPLIT_LIMIT slots are in use (see its
// comment); otherwise this returns false having changed nothing.
bool mem_lazy_drop(struct mem *mem, page_t start, page_t end) {
    if (start >= end)
        return true;    // an empty range inside a reservation is not a split
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start < l->end && start > l->start && end < l->end) {
            // Reservations never overlap one another, so this is the only one
            // the range touches.
            unsigned in_use = mem_lazy_in_use(mem);
            if (in_use >= MEM_LAZY_SPLIT_LIMIT || !mem_lazy_add(mem, end, l->end, l->flags)) {
                LAZY_TRACE("split [%llx,%llx) around [%llx,%llx) refused, %u slots in use\n",
                           (unsigned long long) l->start, (unsigned long long) l->end,
                           (unsigned long long) start, (unsigned long long) end, in_use);
                return false;
            }
            LAZY_TRACE("split [%llx,%llx) around [%llx,%llx), %u slots in use\n",
                       (unsigned long long) l->start, (unsigned long long) l->end,
                       (unsigned long long) start, (unsigned long long) end, in_use + 1);
            l->end = start;
            return true;
        }
    }
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end || end <= l->start || l->end <= start)
            continue;
        if (start <= l->start && end >= l->end)
            l->start = l->end = 0;
        else if (start <= l->start)
            l->start = end;
        else if (end >= l->end)
            l->end = start;
        // strictly inside cannot occur here; the loop above split it
    }
    return true;
}

// Entries for [start, start + pages) of a reservation whose flags were
// `lazy_flags`: the pt flags without the marks, and entries with the lock the
// marks stand for.
static int mem_lazy_map_pages(struct mem *mem, page_t start, pages_t pages, unsigned lazy_flags) {
    int err = pt_map_nothing(mem, start, pages, lazy_flags & ~MEM_LAZY_LOCK_MARKS);
    uint8_t lock = mem_lazy_lock(lazy_flags);
    if (err == 0 && lock != 0) {
        for (pages_t i = 0; i < pages; i++) {
            struct pt_entry *pt = mem_pt(mem, start + i);
            if (pt != NULL)
                mem_pt_set_lock(mem, pt, lock);
        }
    }
    return err;
}

// Give [start, end) entries without materialising more of any reservation than
// the range itself. The exception is a reservation strictly containing the
// range when the split that would leave both of its sides reserved is refused
// (MEM_LAZY_SPLIT_LIMIT): then the SMALLER side is materialised with the range,
// and the larger stays reserved, which needs no slot.
//
// It used to be the whole reservation, here and in every caller of
// mem_lazy_materialize_range, and a reservation can be enormous: Bun's
// JavaScriptCore reserves 64 GiB and mprotects 622 MiB at its top, which
// materialised all 64 GiB -- 16 million entries, 1.1 GB of host page tables and
// two seconds under the address-space write lock, with every guest thread
// stopped. OpenCode's server sat at a 2.2 GB footprint for it.
//
// Bounded by MEM_LAZY_MAX, never by the page count: fork called this with the
// WHOLE address space, and a per-page scan there took a one-second compile to
// 216 seconds.
static void mem_lazy_materialize_only(struct mem *mem, page_t start, page_t end) {
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end || end <= l->start || l->end <= start)
            continue;
        page_t s = l->start > start ? l->start : start;
        page_t e = l->end < end ? l->end : end;
        if (s > l->start && e < l->end) {
            // Reservations never overlap, so this is the only one in range.
            // The split leaves [l->start, s) in this slot and [e, l->end) in
            // another; the range between is the caller's to have entries.
            unsigned flags = l->flags;
            if (mem_lazy_drop(mem, s, e)) {
                LAZY_TRACE("materialize [%llx,%llx) split out for req [%llx,%llx) flags=%#x\n",
                           (unsigned long long) s, (unsigned long long) e,
                           (unsigned long long) start, (unsigned long long) end, flags);
                mem_lazy_map_pages(mem, s, e - s, flags);
                continue;
            }
            if (s - l->start <= l->end - e)
                s = l->start;
            else
                e = l->end;
        }
        unsigned flags = l->flags;
        LAZY_TRACE("materialize [%llx,%llx) of [%llx,%llx) for req [%llx,%llx) flags=%#x\n",
                   (unsigned long long) s, (unsigned long long) e,
                   (unsigned long long) l->start, (unsigned long long) l->end,
                   (unsigned long long) start, (unsigned long long) end, flags);
        // Trim BEFORE mapping, as mem_lazy_materialize_range clears.
        if (s == l->start && e == l->end)
            l->start = l->end = 0;
        else if (s == l->start)
            l->start = e;
        else
            l->end = s;
        mem_lazy_map_pages(mem, s, e - s, flags);
    }
}

void mem_lazy_materialize_range(struct mem *mem, page_t start, page_t end) {
    mem_lazy_materialize_only(mem, start, end);
}

// The reservations of [start, end) for a fork's child, whose table is empty.
//
// Nobody has written to a private one, so the child gets the same reservation:
// zero pages in both, each to be materialised in its own address space. Fork
// used to materialise them all and share the entries, which made it cost what
// the reservation did. AddressSanitizer's shadow on amd64 is 15 TiB: its
// programs took 8 GB of host memory in the first second of a fork and never
// came back from it.
//
// A SHARED one has to be the same pages in both, so those are materialised
// first, and the caller's pass over the entries shares them.
//
// A child of fork holds no locks (see locked_pages in mem_init), so the lock
// marks stay behind.
static bool mem_lazy_fork(struct mem *src, struct mem *dst, page_t start, page_t end) {
    for (unsigned i = 0; i < src->lazy_count; i++) {
        struct mem_lazy_map *l = &src->lazy[i];
        page_t s = l->start > start ? l->start : start;
        page_t e = l->end < end ? l->end : end;
        if (s >= e || (l->flags & P_DONTFORK))
            continue;
        if (l->flags & P_SHARED)
            mem_lazy_materialize_only(src, s, e);
        else if (!mem_lazy_add(dst, s, e, l->flags & ~(MEM_LAZY_LOCK_MARKS | P_WATCH_MARKS)))
            return false;
    }
    return true;
}

void mem_lazy_join(struct mem *mem, page_t page) {
    struct mem_lazy_map *below = NULL, *above = NULL;
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end)
            continue;
        if (l->end == page)
            below = l;
        else if (l->start == page)
            above = l;
    }
    if (below == NULL || above == NULL || below->flags != above->flags)
        return;
    LAZY_TRACE("join [%llx,%llx) + [%llx,%llx)\n",
               (unsigned long long) below->start, (unsigned long long) below->end,
               (unsigned long long) above->start, (unsigned long long) above->end);
    below->end = above->end;
    above->start = above->end = 0;
}

// mprotect of the reserved pages of [start, end): the protection is the
// reservation's, so change the reservation -- splitting off the part in range
// while MEM_LAZY_SPLIT_LIMIT allows -- rather than build entries for it. Linux
// changes a VMA's flags and touches no page tables either. Returns whether any
// reserved page's exec permission changed, which the caller's JIT invalidation
// has to cover. Pure range math except where it falls back to
// mem_lazy_materialize_only, so it maps, with that function's locking rule.
//
// Materialising first, which this replaces, turned JavaScriptCore's mprotect of
// 622 MiB at the top of its 64 GiB reservation into 16 million entries.
//
// And MADV_DONTFORK, another flag of the VMA's.
static bool mem_lazy_change(struct mem *mem, page_t start, page_t end, unsigned clear, unsigned set) {
    bool exec_changed = false;
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end || end <= l->start || l->end <= start)
            continue;
        unsigned flags = l->flags;
        unsigned new_flags = (flags & ~clear) | set;
        if (new_flags == flags)
            continue;
        page_t s = l->start > start ? l->start : start;
        page_t e = l->end < end ? l->end : end;
        // A locked reservation made accessible is populated (mlock's rule,
        // mem_mprotect_populates), which is the entries' business: give it
        // entries and let pt_set_flags handle them as it always has.
        unsigned pieces = (s > l->start) + (e < l->end);
        if (((flags & MEM_LAZY_LOCKED) && (clear & P_RWX)) ||
                (pieces != 0 && mem_lazy_in_use(mem) + pieces > MEM_LAZY_SPLIT_LIMIT)) {
            mem_lazy_materialize_only(mem, s, e);
            continue;
        }
        // The pieces outside the range keep the old flags. Added before this
        // slot narrows, as mem_lazy_drop does, so a lock-free reader of the
        // table (VmSize, maps) sees a page twice for a moment rather than not
        // at all. Neither overlaps [start, end), so the loop skips them.
        page_t old_start = l->start, old_end = l->end;
        if (e < old_end)
            mem_lazy_add(mem, e, old_end, flags);
        if (s > old_start)
            mem_lazy_add(mem, old_start, s, flags);
        l->flags = new_flags;
        l->start = s;
        l->end = e;
        if ((flags ^ new_flags) & P_EXEC)
            exec_changed = true;
        LAZY_TRACE("change [%llx,%llx) of [%llx,%llx) flags %#x -> %#x\n",
                   (unsigned long long) s, (unsigned long long) e,
                   (unsigned long long) old_start, (unsigned long long) old_end,
                   flags, new_flags);
        // Rejoin neighbours the change made equal -- a protection put back,
        // as a guard page's often is -- so toggling does not use up slots.
        mem_lazy_join(mem, s);
        mem_lazy_join(mem, e);
    }
    return exec_changed;
}

void mem_set_dontfork(struct mem *mem, page_t start, page_t end, bool dontfork) {
    unsigned set = dontfork ? P_DONTFORK : 0;
    mem_lazy_change(mem, start, end, P_DONTFORK, set);
    for (page_t page = mem_next_mapped(mem, start, end); page < end; page = mem_next_mapped(mem, page + 1, end)) {
        struct pt_entry *entry = mem_pt(mem, page);
        entry->flags = (entry->flags & ~P_DONTFORK) | set;
    }
}

void mem_watch_change(struct mem *mem, page_t start, page_t end, unsigned clear, unsigned set) {
    mem_lazy_change(mem, start, end, clear, set);
    for (page_t page = mem_next_mapped(mem, start, end); page < end; page = mem_next_mapped(mem, page + 1, end)) {
        struct pt_entry *entry = mem_pt(mem, page);
        entry->flags = (entry->flags & ~clear) | set;
    }
    // Nobody may go on writing by what it looked up before.
    if (set & P_UNWRITTEN)
        mem_changed(mem);
}

void mem_watch_start(struct mem *mem, page_t start, page_t end) {
    // What is reserved nobody has written, and the entries it becomes say so. It
    // is the same on Linux, which has no page table there to say "written" in.
    mem_lazy_change(mem, start, end, 0, P_WATCH_MARKS);
    mem_watch_change(mem, start, end, 0, P_WATCHED);
}

page_t mem_next_occupied(struct mem *mem, page_t page, struct mem_lazy_map **lazy) {
    page_t next = mem_next_mapped_page(mem, page);
    *lazy = NULL;
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end || l->end <= page || l->start >= next)
            continue;
        next = l->start > page ? l->start : page;
        *lazy = l;
    }
    return next;
}

// True iff every page of [start, start + pages) has an entry or is reserved.
// Steps over a reservation in one go: a per-page lookup in a large untouched
// one costs MEM_LAZY_MAX comparisons a page.
static bool mem_range_is_mapped(struct mem *mem, page_t start, pages_t pages) {
    page_t end = start + pages;
    for (page_t page = start; page < end; ) {
        // Steps over a run of entries in one go too, on the occupancy bitmaps.
        page = mem_next_unmapped_page(mem, page);
        if (page >= end)
            break;
        struct mem_lazy_map *l = mem_lazy_find(mem, page);
        if (l == NULL)
            return false;
        page = l->end;
    }
    return true;
}

void mem_lazy_populate(struct mem *mem, page_t start, page_t end) {
    // mem_lazy_materialize_only splits a reservation strictly containing the
    // range before it gives up anything more: an mlock of one page in a 1 GiB
    // reservation must not build page tables for the gigabyte.
    if (start < end)
        mem_lazy_materialize_only(mem, start, end);
}

bool mem_lazy_lock_range_needed(struct mem *mem, page_t start, page_t end, uint8_t lock,
                                bool populate) {
    unsigned want = mem_lazy_lock_marks(lock);
    bool populating = lock == PT_LOCKED && populate;
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end || end <= l->start || l->end <= start)
            continue;
        if ((l->flags & MEM_LAZY_LOCK_MARKS) != want || (populating && (l->flags & P_RWX) != 0))
            return true;
    }
    return false;
}

// Where Linux's populate of [start, end) stops: the first page the process
// cannot access, entry or reservation, special mappings aside -- or a hole,
// past which nothing is populated either. `end` if there is none. Under the
// mem lock.
static page_t mem_first_unpopulatable(struct mem *mem, page_t start, page_t end) {
    for (page_t page = start; page < end; ) {
        struct pt_entry *pt = mem_pt(mem, page);
        if (pt != NULL) {
            if (!(pt->flags & P_RWX) && !mem_entry_is_special(pt))
                return page;
            page++;
            continue;
        }
        struct mem_lazy_map *l = mem_lazy_find(mem, page);
        if (l == NULL || !(l->flags & P_RWX))
            return page;
        page = l->end < end ? l->end : end;
    }
    return end;
}

// Give the part of reservation l inside [start, end) the lock marks `marks`
// (MEM_LAZY_LOCK_MARKS bits), which l does not have. Splitting l at the range's
// edges adds a slot per edge inside it, held to MEM_LAZY_SPLIT_LIMIT like any
// split; past it that part is populated instead (all of l, when the part is
// strictly inside it), for pt_set_locked to lock or unlock. Any piece this adds
// lies outside the range or already has the marks, so a walk of the table can
// go on past it.
static void mem_lazy_mark(struct mem *mem, struct mem_lazy_map *l, page_t start, page_t end,
                          unsigned marks) {
    page_t s = start > l->start ? start : l->start;
    page_t e = end < l->end ? end : l->end;
    unsigned flags = l->flags;
    unsigned want = (flags & ~MEM_LAZY_LOCK_MARKS) | marks;
    if (s == l->start && e == l->end) {
        l->flags = want;
        return;
    }
    unsigned in_use = mem_lazy_in_use(mem);
    unsigned added = (s > l->start) + (e < l->end);
    if (in_use + added > MEM_LAZY_SPLIT_LIMIT) {
        LAZY_TRACE("mark %#x [%llx,%llx) of [%llx,%llx) refused, %u slots in use\n",
                   marks, (unsigned long long) s, (unsigned long long) e,
                   (unsigned long long) l->start, (unsigned long long) l->end, in_use);
        mem_lazy_populate(mem, s, e);
        return;
    }
    LAZY_TRACE("mark %#x [%llx,%llx) of [%llx,%llx), %u slots in use\n",
               marks, (unsigned long long) s, (unsigned long long) e,
               (unsigned long long) l->start, (unsigned long long) l->end, in_use + added);
    // Cannot fail: in_use + added is within MEM_LAZY_SPLIT_LIMIT, which is
    // below MEM_LAZY_MAX.
    page_t old_end = l->end;
    if (s > l->start) {
        l->end = s;
        mem_lazy_add(mem, s, e, want);
    } else {
        l->end = e;
        l->flags = want;
    }
    if (e < old_end)
        mem_lazy_add(mem, e, old_end, flags);
}

bool mem_lazy_lock_range(struct mem *mem, page_t start, page_t end, uint8_t lock, bool populate) {
    if (start >= end || !mem_range_is_mapped(mem, start, end - start))
        return false;
    // Linux populates what mlock locks, in address order, up to the first
    // mapping it cannot populate, which a PROT_NONE one is; that one and what
    // follows stay locked for when they are made accessible. So a lock
    // populates the part of an accessible reservation below that point, and
    // marks everything of the range still reserved after that. Populating only
    // changes the reservation at i and adds pieces outside [start, stop).
    //
    // An unlock, and an on-fault lock, populate nothing: they only change the
    // marks, an on-fault lock's to both.
    page_t stop = lock == PT_LOCKED && populate ? mem_first_unpopulatable(mem, start, end)
                                                : start;
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end || stop <= l->start || l->end <= start || !(l->flags & P_RWX))
            continue;
        mem_lazy_populate(mem, start > l->start ? start : l->start,
                          stop < l->end ? stop : l->end);
    }
    // Marking only adds pieces outside the range or already marked as asked,
    // so the walk can go on past them.
    unsigned marks = mem_lazy_lock_marks(lock);
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start < l->end && start < l->end && l->start < end &&
                (l->flags & MEM_LAZY_LOCK_MARKS) != marks)
            mem_lazy_mark(mem, l, start, end, marks);
    }
    return true;
}

void mem_lazy_lock_all(struct mem *mem, uint8_t lock, bool populate) {
    unsigned marks = mem_lazy_lock_marks(lock);
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end)
            continue;
        l->flags = (l->flags & ~MEM_LAZY_LOCK_MARKS) | marks;
    }
    if (lock != PT_LOCKED || !populate)
        return;
    // Linux populates every mapping it can read, write or execute, and leaves
    // PROT_NONE ones alone, still locked. So does this, with the mark standing
    // in for the lock until something materialises them.
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end || !(l->flags & P_RWX))
            continue;
        page_t s = l->start, e = l->end;
        unsigned flags = l->flags;
        LAZY_TRACE("mlockall populates [%llx,%llx) flags=%#x\n",
                   (unsigned long long) s, (unsigned long long) e, flags);
        l->start = l->end = 0;          // clear BEFORE mapping, as above
        mem_lazy_map_pages(mem, s, e - s, flags);
    }
}

bool mem_range_flags(struct mem *mem, page_t start, pages_t pages,
                     unsigned *flags_out, struct data **data_out, uint8_t *lock_out) {
    bool have = false;
    unsigned want = 0;
    uint8_t want_lock = 0;
    struct data *first_data = NULL;
    page_t end = start + pages;
    if (end < start)
        return false;
    for (page_t page = start; page < end; ) {
        struct pt_entry *entry = mem_pt(mem, page);
        unsigned flags;
        uint8_t lock;
        page_t next;
        if (entry != NULL) {
            flags = entry->flags;
            lock = __atomic_load_n(&entry->locked, __ATOMIC_RELAXED);
            next = page + 1;
            if (!have)
                first_data = entry->data;
        } else {
            struct mem_lazy_map *l = mem_lazy_find(mem, page);
            if (l == NULL)
                return false;
            // What materialising it would give: pt_map_nothing adds P_ANONYMOUS,
            // and the lock marks go on the entry's locked byte, not its flags.
            flags = (l->flags & ~MEM_LAZY_LOCK_MARKS) | P_ANONYMOUS;
            lock = mem_lazy_lock(l->flags);
            next = l->end;
        }
        flags &= ~(P_COW | P_UNWRITTEN);
        if (!have) {
            want = flags;
            want_lock = lock;
            have = true;
        } else if (flags != want || lock != want_lock) {
            return false;
        }
        page = next;
    }
    if (!have)
        return false;
    if (flags_out != NULL)
        *flags_out = want;
    if (data_out != NULL)
        *data_out = first_data;
    if (lock_out != NULL)
        *lock_out = want_lock;
    return true;
}

// The reservation coverage of [start, end), clipped to the range, into `out`
// (MEM_LAZY_MAX long); returns how many pieces. Moving them as reservations
// leaves the source's sides reserved and adds a reservation per piece at the
// destination. Where that would add slots, it counts as a split and is held to
// MEM_LAZY_SPLIT_LIMIT: past it the range is materialised instead and nothing
// is returned. Only the range is materialised, apart from a reservation
// strictly containing it (see mem_lazy_materialize_only).
static unsigned mem_lazy_take_pieces(struct mem *mem, page_t start, page_t end,
                                     struct mem_lazy_map *out) {
    unsigned n = 0, whole = 0, inside = 0;
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end || end <= l->start || l->end <= start)
            continue;
        out[n].start = l->start > start ? l->start : start;
        out[n].end = l->end < end ? l->end : end;
        out[n].flags = l->flags;
        n++;
        if (start <= l->start && l->end <= end)
            whole++;                // its slot frees
        else if (l->start < start && end < l->end)
            inside++;               // its split takes one
    }
    if (n == 0)
        return 0;
    unsigned in_use = mem_lazy_in_use(mem);
    unsigned after = in_use - whole + inside + n;
    if (after > in_use && after > MEM_LAZY_SPLIT_LIMIT) {
        LAZY_TRACE("move of [%llx,%llx) as %u reservations refused, %u slots in use\n",
                   (unsigned long long) start, (unsigned long long) end, n, in_use);
        mem_lazy_materialize_only(mem, start, end);
        return 0;
    }
    return n;
}

// How far into a reservation a fault may materialise everything below it rather
// than split the reservation around its chunk: 16 chunks, 32 MiB, half a MiB of
// entries. A sequential walk -- the common case -- faults at the front and
// never gets near it.
#define MEM_LAZY_FAULT_PREFIX_PAGES (16 * MEM_LAZY_CHUNK_PAGES)

// Fault handler. Materialises the chunk holding `page`. A chunk at or near the
// front of the reservation takes everything below it too, trimming the front,
// which costs no slot; one further in is split out, leaving both sides
// reserved, while MEM_LAZY_SPLIT_LIMIT allows, and otherwise takes the smaller
// of the prefix and the suffix around it.
//
// It used to take the prefix always: a first touch 39 GiB into a 64 GiB
// reservation built 39 GiB of entries, 675 MB of host page tables and 1.5 s
// under the write lock, where Linux maps one page. JavaScriptCore's allocator
// lives in exactly such a reservation. Caller holds the write lock.
static bool mem_lazy_fault(struct mem *mem, page_t page) {
    struct mem_lazy_map *l = mem_lazy_find(mem, page);
    if (l == NULL)
        return false;
    page_t e = page + MEM_LAZY_CHUNK_PAGES;
    e -= (e - l->start) % MEM_LAZY_CHUNK_PAGES;   // round up to a chunk edge
    if (e <= page)
        e = page + 1;
    if (e > l->end)
        e = l->end;
    page_t s = e - l->start > MEM_LAZY_CHUNK_PAGES ? e - MEM_LAZY_CHUNK_PAGES : l->start;
    if (s > page)
        s = page;   // only when e was clamped to page + 1
    unsigned flags = l->flags;
    if (s - l->start <= MEM_LAZY_FAULT_PREFIX_PAGES) {
        s = l->start;
    } else if (e < l->end) {
        if (!mem_lazy_drop(mem, s, e)) {
            // No slot for the split: give up the smaller side with the chunk.
            if (s - l->start <= l->end - e)
                s = l->start;
            else
                e = l->end;
        } else {
            LAZY_TRACE("fault page=%llx -> split out [%llx,%llx) flags=%#x\n",
                       (unsigned long long) page, (unsigned long long) s,
                       (unsigned long long) e, flags);
            return mem_lazy_map_pages(mem, s, e - s, flags) == 0;
        }
    }
    LAZY_TRACE("fault page=%llx -> materialize [%llx,%llx) flags=%#x (res was [%llx,%llx))\n",
               (unsigned long long) page, (unsigned long long) s, (unsigned long long) e,
               flags, (unsigned long long) l->start, (unsigned long long) l->end);
    if (s == l->start && e >= l->end)
        l->start = l->end = 0;      // consumed entirely
    else if (s == l->start)
        l->start = e;               // front trim
    else
        l->end = s;                 // back trim: e is l->end here
    return mem_lazy_map_pages(mem, s, e - s, flags) == 0;
}

// True iff `mem` currently has an active brk-headroom reservation (see
// struct mem's brk_reserve_start/end) that overlaps [start, start+pages).
// A plain range check -- O(1), no page-table walk -- since the reservation
// is bookkeeping, not real page-table entries.
static bool overlaps_brk_reservation(struct mem *mem, page_t start, page_t end) {
    return mem->brk_reserve_start < mem->brk_reserve_end &&
        start < mem->brk_reserve_end && mem->brk_reserve_start < end;
}

// mem_next_mapped_page/mem_next_unmapped_page wrappers that also treat the
// brk-headroom reservation range as occupied, for pt_find_hole's search --
// so a fresh mmap() can't land inside headroom that's earmarked for the
// heap to grow into later. Just range math on top of the real page-table
// scan (O(1) extra), so pt_find_hole keeps its usual cost even though the
// reservation itself has no page-table entries to walk.
static page_t next_mapped_page_with_reservation(struct mem *mem, page_t page) {
    page_t real = mem_next_mapped_page(mem, page);
    // Lazy reservations occupy address space with no page-table entries, just
    // like the brk headroom below, so a fresh mmap must not land inside one.
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end)
            continue;
        if (page >= l->start && page < l->end)
            return page;
        if (page <= l->start && l->start < real)
            real = l->start;
    }
    if (mem->brk_reserve_start < mem->brk_reserve_end) {
        if (page <= mem->brk_reserve_start && mem->brk_reserve_start < real)
            return mem->brk_reserve_start;
        if (page >= mem->brk_reserve_start && page < mem->brk_reserve_end)
            return page;
    }
    return real;
}

// First page >= `page` that has no entry AND is not reserved. Iterates to a
// fixed point: reservations are in no particular order in lazy[], and the end
// of one run can be the start of the next -- entries, then a reservation, then
// entries again.
static page_t next_unmapped_page_with_reservation(struct mem *mem, page_t page) {
    for (;;) {
        page_t before = page;
        for (unsigned i = 0; i < mem->lazy_count; i++) {
            struct mem_lazy_map *l = &mem->lazy[i];
            if (l->start < l->end && page >= l->start && page < l->end)
                page = l->end;
        }
        if (mem->brk_reserve_start < mem->brk_reserve_end &&
                page >= mem->brk_reserve_start && page < mem->brk_reserve_end)
            page = mem->brk_reserve_end;
        page = mem_next_unmapped_page(mem, page);
        if (page == before || page >= mem->page_limit)
            return page;
    }
}

page_t pt_find_hole(struct mem *mem, pages_t size) {
    if (size == 0 || mem->mmap_ceiling <= mem->mmap_floor)
        return BAD_PAGE;
    if (size > mem->mmap_ceiling - mem->mmap_floor)
        return BAD_PAGE;

    page_t best = BAD_PAGE;
    page_t prev_end = mem->mmap_floor;
    page_t page = next_mapped_page_with_reservation(mem, mem->mmap_floor);
    while (page != BAD_PAGE && page < mem->mmap_ceiling) {
        if (page > prev_end && page - prev_end >= size)
            best = page - size;

        page_t region_end = next_unmapped_page_with_reservation(mem, page + 1);
        if (region_end > mem->mmap_ceiling)
            region_end = mem->mmap_ceiling;
        prev_end = region_end;
        page = region_end >= mem->mmap_ceiling ? BAD_PAGE
             : next_mapped_page_with_reservation(mem, region_end);
    }
    if (mem->mmap_ceiling - prev_end >= size)
        best = mem->mmap_ceiling - size;
    return best;
}

page_t pt_find_hole_in(struct mem *mem, pages_t size, page_t lo, page_t hi) {
    if (size == 0 || hi <= lo)
        return BAD_PAGE;
    page_t start = lo;
    while (start < hi && hi - start >= size) {
        page_t next = next_mapped_page_with_reservation(mem, start);
        if (next == BAD_PAGE || next >= start + size)
            return start;
        start = next_unmapped_page_with_reservation(mem, next + 1);
    }
    return BAD_PAGE;
}

bool pt_is_unmapped(struct mem *mem, page_t start, pages_t pages) {
    if (!mem_page_range_valid(mem, start, pages))
        return false;
    if (mem_lazy_overlaps(mem, start, start + pages))
        return false;
    page_t mapped = mem_next_mapped_page(mem, start);
    return mapped == BAD_PAGE || mapped >= start + pages;
}

bool pt_is_hole(struct mem *mem, page_t start, pages_t pages) {
    return !overlaps_brk_reservation(mem, start, start + pages) &&
        pt_is_unmapped(mem, start, pages);
}

pages_t pt_mapped_prefix(struct mem *mem, page_t start, pages_t pages) {
    pages_t done = 0;
    while (done < pages && start + done < mem->page_limit) {
        page_t next = mem_next_unmapped_page(mem, start + done);
        if (next > start + done) {
            done = next - start;
            continue;
        }
        struct mem_lazy_map *l = mem_lazy_find(mem, start + done);
        if (l == NULL)
            break;
        done = l->end - start;
    }
    return done < pages ? done : pages;
}
