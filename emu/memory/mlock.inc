// Part of emu/memory.c, which #includes it here: mlock(2): the locked-page bits
// and their counts. Not compiled on its own: kept in memory.c's translation
// unit, whose static helpers inline into the guest-memory paths.

// ---- mlock(2) ------------------------------------------------------------
//
// Before the pager, locking was a range check and nothing else, and the comment
// in kernel/mmap.c said why: "a lock is advisory against swap, which iOS
// manages itself". That was true, and the moment AOK itself started moving
// guest pages to storage it stopped being true -- mlock's entire purpose is
// keeping something (a key, a passphrase, a decrypted secret) out of swap, and
// a kernel that answers 0 and then writes the page to a file has told the
// caller a lie about the one thing it asked for.
//
// So the lock is real now: swap_frame_eligible refuses a frame any of whose
// entries is locked. It is still not a HOST pin -- AOK cannot stop iOS paging
// its own memory, and never could -- which is a genuine limit and is documented
// where a guest can read it. What it does guarantee is the thing mlock is for
// here, that AOK will not be the one to write the page out.
//
// And it is reported. The lock is the mapping's (see pt_entry::locked): it
// follows every page that replaces or extends a locked one, and VmLck, smaps'
// Locked and "lo", and the region boundaries in maps show it as Linux shows
// VM_LOCKED. VmLck is a counter, mem->locked_pages, because status is read by
// top and ps for every process on every refresh, and by mlock itself for
// RLIMIT_MEMLOCK: what it replaces walked every mapped page each time.

// Pages of the reservations marked MEM_LAZY_LOCKED: mapped and locked as far as
// Linux is concerned, with no entries yet. Lock-free, as mem_reserved_pages is.
static size_t mem_locked_reserved_pages(struct mem *mem) {
    size_t n = 0;
    for (unsigned i = 0; i < mem->lazy_count && i < MEM_LAZY_MAX; i++)
        if (mem->lazy[i].start < mem->lazy[i].end && (mem->lazy[i].flags & MEM_LAZY_LOCKED))
            n += (size_t) (mem->lazy[i].end - mem->lazy[i].start);
    return n;
}

size_t mem_locked_page_count(struct mem *mem) {
    if (mem == NULL)
        return 0;
    return atomic_load_explicit(&mem->locked_pages, memory_order_relaxed) +
            mem_locked_reserved_pages(mem);
}

bool mem_page_locked(struct mem *mem, page_t page) {
    struct pt_entry *pt = mem_pt(mem, page);
    if (pt != NULL)
        return __atomic_load_n(&pt->locked, __ATOMIC_RELAXED) != 0;
    struct mem_lazy_map *l = mem_lazy_find(mem, page);
    return l != NULL && (l->flags & MEM_LAZY_LOCKED);
}

// The first page of [page, end) with an entry, or `end`: steps over holes and
// reservations alike without visiting them page by page.
page_t mem_next_mapped(struct mem *mem, page_t page, page_t end) {
    if (page >= end)
        return end;
    page_t next = mem_next_mapped_page(mem, page);
    return next == BAD_PAGE || next > end ? end : next;
}

// The first page of [page, end) with an entry or in a reservation, or `end`:
// steps over a hole without visiting it page by page.
page_t mem_next_mapped_or_reserved(struct mem *mem, page_t page, page_t end) {
    page_t next = mem_next_mapped(mem, page, end);
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map *l = &mem->lazy[i];
        if (l->start >= l->end)
            continue;
        if (page >= l->start && page < l->end)
            return page;
        if (page < l->start && l->start < next)
            next = l->start;
    }
    return next;
}

size_t mem_locked_page_count_range(struct mem *mem, page_t start, pages_t pages) {
    if (mem == NULL || !mem_page_range_valid(mem, start, pages))
        return 0;
    size_t count = 0;
    page_t end = start + pages;
    for (page_t page = start; page < end; ) {
        struct pt_entry *pt = mem_pt(mem, page);
        if (pt != NULL) {
            if (pt->locked)
                count++;
            page++;
            continue;
        }
        struct mem_lazy_map *l = mem_lazy_find(mem, page);
        if (l == NULL) {
            page = mem_next_mapped_or_reserved(mem, page + 1, end);
            continue;
        }
        page_t stop = l->end < end ? l->end : end;
        if (l->flags & MEM_LAZY_LOCKED)
            count += (size_t) (stop - page);
        page = stop;
    }
    return count;
}

long pt_set_locked(struct mem *mem, page_t start, pages_t pages, uint8_t lock, bool populate) {
    if (mem == NULL)
        return _EINVAL;
    if (!mem_page_range_valid(mem, start, pages))
        return _ENOMEM;
    long changed = 0;
    // The READ lock, not the barrier, and that is deliberate: mlock used to be
    // a read-locked range check and must not get more expensive for a guest
    // that never turns swap on.
    //
    // It is sufficient. The read lock is what stops the entries disappearing
    // (pt_unmap needs the write lock), which is all the walk needs. The byte
    // has two kinds of reader: the evictor, which holds the address-space
    // barrier and so cannot overlap a reader at all, and the lock-free counts
    // behind /proc, which mem_pt_set_lock keeps exact against a sibling
    // thread's mlock of the same page.
    mem_read_lock_quiesce_aware(mem);
    // Two passes. The first finds how much of the range is mapped: Linux locks
    // VMA by VMA and stops with ENOMEM at the first gap, leaving the ones
    // before it locked (MEASURED on 6.12: mlock of [page, hole, page] is
    // ENOMEM with VmLck up by the first page; munlock unlocks it the same
    // way). The caller has handed mem_lazy_lock_range the same prefix.
    //
    // A reserved page is mapped, but has no entry to lock or unlock. The
    // caller's mem_lazy_lock_range has already populated or marked it for an
    // mlock and cleared its mark for an munlock; one it did not see was
    // reserved since, by a sibling's MAP_FIXED over the range, and a new
    // mapping is not locked. Both passes step over a reservation whole: page by
    // page, a large one costs MEM_LAZY_MAX comparisons a page.
    pages_t mapped = 0;
    while (mapped < pages) {
        if (mem_pt(mem, start + mapped) != NULL) {
            mapped++;
            continue;
        }
        struct mem_lazy_map *l = mem_lazy_find(mem, start + mapped);
        if (l == NULL)
            break;
        mapped = l->end - start < pages ? l->end - start : pages;
    }
    // Populating is Linux's second step, taken only when the first found no
    // gap, and it stops at the first mapping it cannot populate -- one with no
    // access, which PROT_NONE is. That is ENOMEM as well, though every page of
    // the range is locked by then (MEASURED: mlock of [rw, none, rw] is ENOMEM,
    // VmLck up by all three, and only the first page resident).
    //
    // Populating here is only joining the resident set (mem_pt_populated).
    // Linux write-faults a locked private writable page, which also copies it
    // if it is shared copy-on-write with a fork's other process; AOK leaves it
    // shared until one of them writes it, so until then smaps counts it at half
    // in Pss, and so in Locked.
    //
    // An on-fault lock skips the step whole, before it looks at protections:
    // populate_vma_page_range returns at VM_LOCKONFAULT first, so no page comes
    // in and a PROT_NONE one is no failure (MEASURED: mlock2(MLOCK_ONFAULT) of
    // [rw, none, rw] is 0, all three locked, none resident).
    bool populating = lock == PT_LOCKED && populate && mapped == pages;
    bool unpopulated = false;
    for (pages_t i = 0; i < mapped; ) {
        struct pt_entry *pt = mem_pt(mem, start + i);
        if (pt == NULL) {
            struct mem_lazy_map *l = mem_lazy_find(mem, start + i);
            if (l == NULL)
                break;      // unmapped since the first pass; cannot be, under the lock
            if (populating && !(l->flags & P_RWX)) {
                populating = false;
                unpopulated = true;
            }
            i = l->end - start < mapped ? l->end - start : mapped;
            continue;
        }
        i++;
        if (mem_entry_is_special(pt))
            continue;
        // Secret memory (memfd_secret) keeps the lock it was mapped with, and
        // cannot be populated from here: mlock of it is ENOMEM, and munlock 0
        // with nothing unlocked (MEASURED on 6.12).
        if (mem_entry_is_secret(pt)) {
            if (populating) {
                populating = false;
                unpopulated = true;
            }
            continue;
        }
        if (mem_pt_set_lock(mem, pt, lock))
            changed++;
        if (populating && !(pt->flags & P_RWX)) {
            populating = false;
            unpopulated = true;
        }
        if (populating)
            mem_pt_populated(mem, pt);
    }
    mem_read_unlock_quiesce_aware(mem);
    if (mapped < pages || unpopulated)
        return _ENOMEM;
    return changed;
}

long pt_set_locked_all(struct mem *mem, uint8_t lock, bool populate) {
    if (mem == NULL)
        return 0;
    long now_locked = 0;
    // An on-fault lock populates nothing, as in pt_set_locked; MCL_ONFAULT
    // leaves the pages that were resident resident, and brings in no others
    // (MEASURED on 6.12, a mapping mlock had populated included).
    bool populating = lock == PT_LOCKED && populate;
    // Read lock, for the reason pt_set_locked gives. It also matters more here:
    // this walks the WHOLE address space, and holding the barrier across that
    // would stop every sibling thread of the process for the length of the
    // walk.
    mem_read_lock_quiesce_aware(mem);
    for (page_t page = 0; page < mem->page_limit; ) {
        struct pt_entry *pt = mem_pt(mem, page);
        if (pt != NULL && !mem_entry_is_special(pt) && !mem_entry_is_secret(pt)) {
            mem_pt_set_lock(mem, pt, lock);
            if (lock)
                now_locked++;
            if (populating)
                mem_pt_populated(mem, pt);
        }
        page_t before = page;
        mem_next_page(mem, &page);
        if (page <= before)
            break;
    }
    mem_read_unlock_quiesce_aware(mem);
    return now_locked;
}

void mem_lock_new_range(struct mem *mem, page_t start, pages_t pages, uint8_t lock,
                        bool populate) {
    if (mem == NULL || !mem_page_range_valid(mem, start, pages))
        return;
    // Nothing brings an on-fault mapping in, its growth included (MEASURED on
    // 6.12: an mremap that grows one, anonymous or file, in place or moving
    // it, leaves the growth out of Rss).
    if (lock & PT_LOCKONFAULT)
        populate = false;
    page_t end = start + pages;
    for (page_t page = start; page < end; ) {
        struct pt_entry *pt = mem_pt(mem, page);
        if (pt == NULL) {
            // A reservation, made with its mark, or a hole: step over either.
            struct mem_lazy_map *l = mem_lazy_find(mem, page);
            page = l != NULL ? (l->end < end ? l->end : end)
                             : mem_next_mapped_or_reserved(mem, page + 1, end);
            continue;
        }
        page++;
        if (mem_entry_is_special(pt))
            continue;
        mem_pt_set_lock(mem, pt, lock);
        if (populate)
            mem_pt_populated(mem, pt);
    }
}

bool mem_page_is_swapped(const struct pt_entry *entry) {
    if (entry == NULL || entry->data == NULL)
        return false;
    // The hint first, because it is the cheap test and a resident entry is the
    // common case; then the frame, which owns the truth. See the walk above and
    // struct pt_entry::swap_state for why the hint alone is not enough.
    if (atomic_load_explicit(&entry->swap_state, memory_order_relaxed) == PT_RESIDENT)
        return false;
    if (entry->data->frame_slot == NULL)
        return false;
    size_t f = entry->offset / mem_frame_size();
    return atomic_load_explicit(&entry->data->frame_slot[f],
            memory_order_relaxed) != SWAP_SLOT_NONE;
}
