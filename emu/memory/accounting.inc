// Part of emu/memory.c, which #includes it here: the usage counters: reserved,
// resident, locked and per-class page counts, and the walks that answer them.
// Not compiled on its own: kept in memory.c's translation unit, whose static
// helpers inline into the guest-memory paths.

// ---- usage counters --------------------------------------------------------
//
// VmSize, VmRSS and their peaks, as counts rather than walks. They were walks:
// VmSize and VmRSS both counted page-table entries, so VmSize missed every
// lazy reservation (the anonymous mappings of 64 MiB and more, which have no
// entries until touched), and VmRSS counted every entry whether or not its
// page had ever been used -- PROT_NONE guard regions and untouched mappings
// included -- which made it equal VmSize, so `ps` showed VSZ = RSS. The peaks
// were the same figure printed again, so they fell as soon as memory was
// freed. Nothing kept a high-water mark because nothing could afford to walk
// the page table at every change.
//
// vm_entries moves where entries are published (pt_map, pt_dup, pt_move, the
// fork copy) and where they are cleared (mem_pt_del, which every unmap goes
// through); reservations are summed from lazy[] on demand, at most
// MEM_LAZY_MAX slots. rss_pages moves where PT_TOUCHED is set -- the first
// access to a page through mem_ptr_nofault, which every engine and the
// syscall side reach -- and where it goes: mem_pt_del, and eviction to swap. A
// move carries it with the page, and a fork copies it, as Linux's fork copies
// the present entries. This is Linux's resident set: a page mapped and never
// used is not in it, however it was mapped.
//
// The peaks are raised only where the totals are consistent: vm_hwm at the end
// of each primitive that grows the address space (a pt_move publishes the
// destination before it drops the source, and a peak read mid-move would count
// the region twice -- Linux's move_vma restores hiwater_vm for the same
// reason), and rss_hwm when a page is first touched, the only thing that makes
// the resident set grow.
static size_t mem_reserved_pages(struct mem *mem) {
    size_t n = 0;
    for (unsigned i = 0; i < mem->lazy_count && i < MEM_LAZY_MAX; i++)
        if (mem->lazy[i].start < mem->lazy[i].end)
            n += (size_t) (mem->lazy[i].end - mem->lazy[i].start);
    return n;
}

static void mem_hwm_raise(_Atomic size_t *hwm, size_t value) {
    size_t seen = atomic_load_explicit(hwm, memory_order_relaxed);
    while (value > seen &&
           !atomic_compare_exchange_weak_explicit(hwm, &seen, value,
                   memory_order_relaxed, memory_order_relaxed))
        ;
}

static void mem_note_vm_peak(struct mem *mem) {
    mem_hwm_raise(&mem->vm_hwm, mem_vm_pages_now(mem));
}

// `pages` entries with these flags were published, or one was cleared: the
// only two ways vm_entries and class_entries move, so they move together.
static inline void mem_entries_published(struct mem *mem, unsigned flags, size_t pages) {
    atomic_fetch_add_explicit(&mem->vm_entries, pages, memory_order_relaxed);
    atomic_fetch_add_explicit(&mem->class_entries[mem_page_class(flags)], pages,
            memory_order_relaxed);
}

static inline void mem_entry_cleared(struct mem *mem, unsigned flags) {
    atomic_fetch_sub_explicit(&mem->vm_entries, 1, memory_order_relaxed);
    atomic_fetch_sub_explicit(&mem->class_entries[mem_page_class(flags)], 1,
            memory_order_relaxed);
}

// Memory a cgroup is charged for (struct mem's anon_pages). Fixed for as long as
// the entry has its data: P_ANONYMOUS never changes on a live entry, and
// `copied` is set before a copy's pages are first touched.
static inline bool mem_pt_is_anon(const struct pt_entry *entry) {
    return (entry->flags & P_ANONYMOUS) || entry->data->copied;
}

// The first access to a mapped page since it was mapped: into the resident set.
static inline void mem_pt_touch(struct mem *mem, struct pt_entry *entry) {
    if (entry->accessed & PT_TOUCHED)
        return;
    if (__atomic_fetch_or(&entry->accessed, PT_TOUCHED, __ATOMIC_RELAXED) & PT_TOUCHED)
        return;     // another thread got here first and counted it
    size_t rss = atomic_fetch_add_explicit(&mem->rss_pages, 1, memory_order_relaxed) + 1;
    mem_hwm_raise(&mem->rss_hwm, rss);
    if (mem_pt_is_anon(entry)) {
        size_t anon = atomic_fetch_add_explicit(&mem->anon_pages, 1, memory_order_relaxed) + 1;
        mem_hwm_raise(&mem->anon_hwm, anon);
        cgroup_mem_charged();
    }
}

// ...and out of it: unmapped, or its bytes sent to swap.
static inline void mem_pt_untouch(struct mem *mem, struct pt_entry *entry) {
    if ((entry->accessed & PT_TOUCHED) &&
            (__atomic_fetch_and(&entry->accessed, (uint8_t) ~PT_TOUCHED, __ATOMIC_RELAXED) &
             PT_TOUCHED)) {
        atomic_fetch_sub_explicit(&mem->rss_pages, 1, memory_order_relaxed);
        if (mem_pt_is_anon(entry))
            atomic_fetch_sub_explicit(&mem->anon_pages, 1, memory_order_relaxed);
    }
}

// Brought into memory without the guest touching it: mlock and mlockall
// populate what they lock, and Linux counts a populated page as resident --
// except one the process may not access, which neither populates. (A page that
// has no host memory yet, MEM_BACK_LATER_MIN_PAGES, counts too, and gets it when
// it is touched. One with a name is a device's.)
static void mem_pt_populated(struct mem *mem, struct pt_entry *entry) {
    if ((entry->flags & P_RWX) != 0 && entry->data != NULL &&
            (entry->data->data != NULL || entry->data->name == NULL))
        mem_pt_touch(mem, entry);
}

size_t mem_vm_pages_now(struct mem *mem) {
    if (mem == NULL)
        return 0;
    return atomic_load_explicit(&mem->vm_entries, memory_order_relaxed) + mem_reserved_pages(mem);
}

size_t mem_vm_pages_peak(struct mem *mem) {
    if (mem == NULL)
        return 0;
    size_t now = mem_vm_pages_now(mem);
    size_t hwm = atomic_load_explicit(&mem->vm_hwm, memory_order_relaxed);
    return hwm > now ? hwm : now;
}

size_t mem_rss_pages_now(struct mem *mem) {
    if (mem == NULL)
        return 0;
    return atomic_load_explicit(&mem->rss_pages, memory_order_relaxed);
}

size_t mem_anon_pages_now(struct mem *mem) {
    return mem == NULL ? 0 : atomic_load_explicit(&mem->anon_pages, memory_order_relaxed);
}

size_t mem_anon_pages_peak(struct mem *mem) {
    if (mem == NULL)
        return 0;
    size_t now = mem_anon_pages_now(mem);
    size_t hwm = atomic_load_explicit(&mem->anon_hwm, memory_order_relaxed);
    return hwm > now ? hwm : now;
}

size_t mem_rss_pages_peak(struct mem *mem) {
    if (mem == NULL)
        return 0;
    size_t now = mem_rss_pages_now(mem);
    size_t hwm = atomic_load_explicit(&mem->rss_hwm, memory_order_relaxed);
    return hwm > now ? hwm : now;
}

void mem_rss_pages_peak_reset(struct mem *mem) {
    atomic_store_explicit(&mem->rss_hwm, mem_rss_pages_now(mem), memory_order_relaxed);
}

size_t mem_class_pages_now(struct mem *mem, enum mem_page_class class) {
    if (mem == NULL || class >= MEM_PAGE_CLASSES)
        return 0;
    return atomic_load_explicit(&mem->class_entries[class], memory_order_relaxed);
}

bool mem_class_pages_verify(struct mem *mem, size_t walked[MEM_PAGE_CLASSES],
                            size_t counted[MEM_PAGE_CLASSES]) {
    // The growth path's lock set (kernel/mmap.c mem_growth_lock): pt_alloc_lock
    // holds off every structural writer that takes it, and the read lock the
    // fault path's write-locked ones (a COW break, stack growth), so no entry
    // is published or cleared between the walk and the counter reads.
    pthread_mutex_lock(&mem->pt_alloc_lock);
    read_lock(&mem->lock);
    memset(walked, 0, sizeof(size_t) * MEM_PAGE_CLASSES);
    for (page_t page = 0; page < mem->page_limit; mem_next_page(mem, &page)) {
        struct pt_entry *entry = mem_pt(mem, page);
        if (entry != NULL)
            walked[mem_page_class(entry->flags)]++;
    }
    bool same = true;
    for (unsigned c = 0; c < MEM_PAGE_CLASSES; c++) {
        counted[c] = atomic_load_explicit(&mem->class_entries[c], memory_order_relaxed);
        if (counted[c] != walked[c])
            same = false;
    }
    read_unlock(&mem->lock);
    pthread_mutex_unlock(&mem->pt_alloc_lock);
    return same;
}

// Set a live entry's lock (see pt_entry::locked), keeping mem->locked_pages.
// Every change to the byte of an entry that has data goes through here, which
// is what lets VmLck be a counter. An exchange, not a store: mlock runs under
// the READ lock, and two threads locking one page at once must count it once.
// The counter moves only when the page goes from unlocked to locked or back:
// an on-fault lock is a lock, so mlock2(MLOCK_ONFAULT) over a plain one, or
// mlock over an on-fault one, leaves VmLck alone (MEASURED on 6.12). Returns
// whether the byte changed.
static bool mem_pt_set_lock(struct mem *mem, struct pt_entry *entry, uint8_t lock) {
    if (__atomic_load_n(&entry->locked, __ATOMIC_RELAXED) == lock)
        return false;
    uint8_t was = __atomic_exchange_n(&entry->locked, lock, __ATOMIC_RELAXED);
    if (was == lock)
        return false;   // another thread made the same change first
    if (was == 0)
        atomic_fetch_add_explicit(&mem->locked_pages, 1, memory_order_relaxed);
    else if (lock == 0)
        atomic_fetch_sub_explicit(&mem->locked_pages, 1, memory_order_relaxed);
    return true;
}

static void mem_pt_del(struct mem *mem, page_t page) {
    struct pt_entry *entry = mem_pt_raw(mem, page);
    if (entry == NULL)
        return;
    if (entry->data != NULL) {
        mem_entry_cleared(mem, entry->flags);
        mem_pt_untouch(mem, entry);
        // Out of VmLck with the page. A leaf is reused, so a stale lock would
        // also silently pin some future mapping's page against eviction for
        // ever, with no mlock to explain it.
        mem_pt_set_lock(mem, entry, 0);
    }
    // An entry with no data has no swap state either. This matters because the
    // entry is not freed, only emptied: leaves are immortal, so this slot comes
    // back as some future mapping's page. Leaving PT_SWAPPED behind would make
    // that future page read as evicted to every engine at once. pt_map
    // re-establishes the same invariant on the way in; this is the resting
    // state on the way out.
    atomic_store_explicit(&entry->swap_state, PT_RESIDENT, memory_order_relaxed);
    entry->accessed = 0;
    entry->age = 0;
    entry->data = NULL;
    mem_pt_vacate(mem, page);
}

// The next MAPPED page after *page, or page_limit. It used to stop at every
// page of every allocated leaf, mapped or not, and leaves are immortal -- so
// every caller, all of which skip pages without an entry, paid for each page
// of each 4 MiB the process had ever touched.
void mem_next_page(struct mem *mem, page_t *page) {
    (*page)++;
    if (*page >= mem->page_limit) {
        *page = mem->page_limit;
        return;
    }
    page_t next = mem_next_mapped_page(mem, *page);
    *page = next == BAD_PAGE ? mem->page_limit : next;
}

// Count the pages with a live entry. Guest-visible through /proc/<pid>/stat,
// statm and status, and through ru_maxrss, so top/htop/ps pay this every
// refresh.
//
// The walk is driven by pgdir_root_bitmap and the chunk bitmaps rather than by
// a linear probe of every slot, which is what it used to do. Page-table chunks
// and leaves are immortal (nothing below mem_destroy ever frees one), so the
// linear version's cost was set by the process's HIGH-WATER footprint and never
// came back down: measured at 4.9-11.6 ms per pass for a 4 GiB address space
// with 512 KiB touched, and still 4.0-7.1 ms per pass after all of it was
// unmapped, at 236 kB resident -- almost all of it spent loading the 64 KiB of
// leaves[] pointers behind each allocated chunk to find a handful of non-NULL
// ones. Reading 1 KiB of bitmap per chunk instead brings that to roughly 38 us
// per allocated chunk.
//
// The occupancy bitmaps (see the top of this file) finish the job: an empty
// leaf is skipped on leaf_used without being entered, and within a leaf only
// the mapped entries are visited. A plain count is a popcount per word.
//
// `resident_only` skips entries the pager has evicted; see
// mem_resident_page_count. One walk rather than two copies of it, because the
// bitmap skipping is the only interesting part and it should exist once.
static size_t mem_page_count_walk(struct mem *mem, bool resident_only) {
    if (mem == NULL)
        return 0;
    // Hoisted: a function call per live entry of the address space otherwise.
    const size_t frame = mem_frame_size();

    size_t count = 0;
    for (page_t root = mem_next_chunk_root(mem, 0); root < MEM_PGDIR_ROOT_SIZE;
            root = mem_next_chunk_root(mem, root + 1)) {
        // Roots ascend, so the first one whose lowest page is past the limit
        // ends the walk -- a 32-bit address space only ever populates root 0.
        if (PGDIR_LEAF_BASE(root, 0) >= mem->page_limit)
            return count;
        struct pt_directory_chunk *chunk =
            atomic_load_explicit(&mem->pgdir_root[root], memory_order_acquire);
        if (chunk == NULL)
            continue; // defensive: mem_pgdir_chunk_new publishes the chunk before setting the bit
        for (page_t mid = bitmap_next(chunk->leaf_used, MEM_PGDIR_MID_SIZE, 0, true);
                mid < MEM_PGDIR_MID_SIZE;
                mid = bitmap_next(chunk->leaf_used, MEM_PGDIR_MID_SIZE, mid + 1, true)) {
            struct pt_entry *entries =
                atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire);
            if (entries == NULL)
                continue;
            page_t base = PGDIR_LEAF_BASE(root, mid);
            if (base >= mem->page_limit)
                return count;
            size_t limit = MEM_PTDIR_SIZE;
            if (base + MEM_PTDIR_SIZE > mem->page_limit)
                limit = (size_t) (mem->page_limit - base);
            struct pt_leaf *leaf = pt_leaf_of(entries);
            if (!resident_only && limit == MEM_PTDIR_SIZE) {
                for (unsigned w = 0; w < PT_LEAF_WORDS; w++)
                    count += (size_t) __builtin_popcountll(
                            atomic_load_explicit(&leaf->mapped[w], memory_order_relaxed));
                continue;
            }
            for (size_t i = bitmap_next(leaf->mapped, MEM_PTDIR_SIZE, 0, true); i < limit;
                    i = bitmap_next(leaf->mapped, MEM_PTDIR_SIZE, i + 1, true)) {
                struct data *data = entries[i].data;
                if (data == NULL)
                    continue;   // a lockless walk can meet a page mid-unmap
                if (resident_only &&
                        atomic_load_explicit(&entries[i].swap_state,
                                memory_order_relaxed) != PT_RESIDENT) {
                    // The entry only claims "not here", and that claim is a
                    // conservative HINT (struct pt_entry::swap_state). Ask the
                    // frame, which owns the slot: a sibling entry's fault --
                    // or a FORKED SIBLING ADDRESS SPACE's -- brings the frame
                    // back and publishes only its own entries, leaving these
                    // saying SWAPPED over memory that is resident and holding
                    // the right bytes.
                    //
                    // MEASURED: evict 8 MiB, fork, let the child read it all
                    // back, then sample the parent -- 2048 pages reported out
                    // while every one of those host frames was mprotect(RW)
                    // and resident. A residency figure that wrong is not a
                    // rounding error, it is the number /proc would print.
                    //
                    // A NULL frame_slot means the mapping was never evictable,
                    // so its bytes are in host memory by definition.
                    if (data->frame_slot != NULL &&
                            atomic_load_explicit(
                                &data->frame_slot[entries[i].offset / frame],
                                memory_order_relaxed) != SWAP_SLOT_NONE)
                        continue;   // really out
                    // NOT written back into the entry. This walk holds no mem
                    // lock -- proc_ish_update_swap_evict calls it after the
                    // barrier has been released -- and the evictor may be
                    // releasing that frame right now. PT_RESIDENT over a
                    // released frame is the one direction that must never
                    // happen. Reconciliation belongs where a write lock is
                    // held.
                }
                count++;
            }
        }
    }
    return count;
}

// Call `cb` once for every RESIDENT page of this address space, with a host
// pointer to that page's bytes.
//
// Exists so a caller outside this file can iterate real guest pages without
// the page-table internals being exported -- mem_next_chunk_root,
// PGDIR_LEAF_BASE and struct pt_directory_chunk are deliberately private, and
// the first consumer (kernel/memcomp.c) tried to reach them and could not.
//
// Resident only, and that is not a filter but a correctness requirement: a page
// the pager has taken has no host bytes to read, and touching it through the
// guest would fault it back in and change the state being examined. Same
// conservative-hint caveat as mem_resident_page_count -- the entry's
// swap_state can say SWAPPED over a frame a forked sibling brought back -- so
// this UNDER-reports rather than handing out a pointer that is not there.
//
// The caller must hold the mm alive (mm_retain); this takes no lock of its own,
// exactly as the page-count walks above do, and for the same reason: a page
// that changes under a sampler is a page either counted or not, and no caller
// of a whole-address-space walk can mean anything more precise.
void mem_walk_resident_pages(struct mem *mem, mem_page_visitor_t cb, void *ctx) {
    if (mem == NULL || cb == NULL)
        return;
    for (page_t root = mem_next_chunk_root(mem, 0); root < MEM_PGDIR_ROOT_SIZE;
            root = mem_next_chunk_root(mem, root + 1)) {
        if (PGDIR_LEAF_BASE(root, 0) >= mem->page_limit)
            return;
        struct pt_directory_chunk *chunk =
            atomic_load_explicit(&mem->pgdir_root[root], memory_order_acquire);
        if (chunk == NULL)
            continue;
        for (page_t mid = bitmap_next(chunk->leaf_used, MEM_PGDIR_MID_SIZE, 0, true);
                mid < MEM_PGDIR_MID_SIZE;
                mid = bitmap_next(chunk->leaf_used, MEM_PGDIR_MID_SIZE, mid + 1, true)) {
            struct pt_entry *entries =
                atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire);
            if (entries == NULL)
                continue;
            page_t base = PGDIR_LEAF_BASE(root, mid);
            if (base >= mem->page_limit)
                return;
            size_t limit = MEM_PTDIR_SIZE;
            if (base + MEM_PTDIR_SIZE > mem->page_limit)
                limit = (size_t) (mem->page_limit - base);
            struct pt_leaf *leaf = pt_leaf_of(entries);
            for (size_t i = bitmap_next(leaf->mapped, MEM_PTDIR_SIZE, 0, true); i < limit;
                    i = bitmap_next(leaf->mapped, MEM_PTDIR_SIZE, i + 1, true)) {
                struct data *data = entries[i].data;
                if (data == NULL)
                    continue;
                if (atomic_load_explicit(&entries[i].swap_state,
                            memory_order_relaxed) != PT_RESIDENT)
                    continue;
                if (data->data == NULL)
                    continue;
                // ANONYMOUS ONLY, and this is a safety requirement rather than
                // a preference. A file-backed page's host bytes may not exist:
                // reading past the end of a mapping whose file was truncated
                // raises SIGBUS, which is what tests/manual/mmap_truncate_sigbus
                // exists to check the guest survives -- and a HOST read of the
                // same page kills the emulator outright, with no guest signal
                // to catch it.
                //
                // MEASURED: the first consumer walked cc1's 101 MB and died
                // with EXC_BAD_ACCESS / KERN_MEMORY_ERROR in _platform_memmove
                // under memcomp_visit_page. The 64 MB malloc-only workload
                // before it was pure anonymous memory and never hit one.
                //
                // It is also the right filter for the question being asked: the
                // pager evicts anonymous memory, and a file-backed page is
                // re-read from its file rather than compressed or swapped.
                if (data->fd != NULL)
                    continue;
                // And the host mapping has to be readable. A guest
                // mprotect(PROT_NONE) region, or a page the pager has protected
                // on its way out, is mapped without PROT_READ; host_page_prot
                // is the cached mirror of that, when the platform mirrors at
                // all. NULL means "not tracked", which is the pre-mirroring
                // behaviour and no worse than before.
                if (data->host_page_prot != NULL &&
                        !(data->host_page_prot[mem_host_page_index(&entries[i])] & P_READ))
                    continue;
                cb((const char *) data->data + entries[i].offset, ctx);
            }
        }
    }
}

// The same walk for a cgroup's charge: the pages anon_pages counts, whatever
// their protection, as nothing here reads them. An untouched page is not there,
// and an evicted one left the resident set as it went.
void mem_walk_charged_pages(struct mem *mem, mem_page_visitor_t cb, void *ctx) {
    if (mem == NULL || mem_anon_pages_now(mem) == 0)
        return;
    for (page_t page = mem_next_mapped_page(mem, 0); page != BAD_PAGE && page < mem->page_limit;
            page = mem_next_mapped_page(mem, page + 1)) {
        struct pt_entry *entry = mem_pt_raw(mem, page);
        struct data *data = entry != NULL ? entry->data : NULL;
        if (data == NULL || data->data == NULL || !mem_page_is_touched(entry))
            continue;
        if ((entry->flags & P_ANONYMOUS) || data->copied)
            cb((const char *) data->data + entry->offset, ctx);
    }
}

size_t mem_mapped_page_count(struct mem *mem) {
    return mem_page_count_walk(mem, false);
}

size_t mem_page_table_bytes(struct mem *mem) {
    return mem == NULL ? 0 : atomic_load_explicit(&mem->pt_bytes, memory_order_relaxed);
}

bool mmu_page_executable(struct mmu *mmu, page_t page) {
    struct mem *mem = container_of(mmu, struct mem, mmu);
    if (page >= mem->page_limit)
        return true;
    struct pt_entry *entry = mem_pt(mem, page);
    if (entry != NULL)
        return (entry->flags & P_EXEC) != 0;
    struct mem_lazy_map *lazy = mem_lazy_find(mem, page);
    if (lazy != NULL)
        return (lazy->flags & P_EXEC) != 0;
    return true;
}

unsigned mmu_page_code_flags(struct mmu *mmu, page_t page) {
    struct mem *mem = container_of(mmu, struct mem, mmu);
    if (page >= mem->page_limit)
        return P_EXEC;
    struct pt_entry *entry = mem_pt(mem, page);
    if (entry != NULL)
        return entry->flags & (P_EXEC | P_SHARED);
    struct mem_lazy_map *lazy = mem_lazy_find(mem, page);
    if (lazy != NULL)
        return lazy->flags & (P_EXEC | P_SHARED);
    return P_EXEC;
}

bool mem_shared_page_id(const struct pt_entry *entry, struct mem_shared_id *id) {
    if (entry == NULL || !(entry->flags & P_SHARED) || entry->data == NULL)
        return false;
    const struct data *data = entry->data;
    if (data->host_file_known) {
        *id = (struct mem_shared_id) {
            MEM_SHARED_FILE, {data->host_dev, data->host_ino},
            (data->host_offset + entry->offset) >> PAGE_BITS,
        };
    } else if (data->shared_key != 0) {
        *id = (struct mem_shared_id) {
            MEM_SHARED_SYSV, {data->shared_key, 0}, entry->offset >> PAGE_BITS,
        };
    } else {
        *id = (struct mem_shared_id) {
            MEM_SHARED_ANON, {(uintptr_t) data, 0}, entry->offset >> PAGE_BITS,
        };
    }
    return true;
}

// Linux's is_data_mapping(): private, writable, and not the stack.
static bool mem_flags_are_data(unsigned flags) {
    return (flags & (P_WRITE | P_SHARED | P_GROWSDOWN)) == P_WRITE;
}

void mem_vm_pages_range(struct mem *mem, page_t start, page_t end,
                        size_t *total, size_t *data) {
    mem_vm_pages_range_ex(mem, start, end, total, data, NULL);
}

void mem_vm_pages_range_ex(struct mem *mem, page_t start, page_t end,
                           size_t *total, size_t *data, size_t *private_nonstack) {
    size_t unused;
    if (private_nonstack == NULL)
        private_nonstack = &unused;
    *total = *data = *private_nonstack = 0;
    if (mem == NULL || start >= end)
        return;
    if (end > mem->page_limit)
        end = mem->page_limit;
    // Mapped pages. Skips empty roots and leaves through the bitmaps, as
    // mem_page_count_walk does, and within a leaf visits only mapped entries.
    page_t start_root = PGDIR_ROOT_INDEX(start);
    for (page_t root = mem_next_chunk_root(mem, start_root);
            root < MEM_PGDIR_ROOT_SIZE; root = mem_next_chunk_root(mem, root + 1)) {
        if (PGDIR_LEAF_BASE(root, 0) >= end)
            break;
        struct pt_directory_chunk *chunk =
            atomic_load_explicit(&mem->pgdir_root[root], memory_order_acquire);
        if (chunk == NULL)
            continue;
        page_t first_mid = root == start_root ? PGDIR_MID_INDEX(start) : 0;
        for (page_t mid = bitmap_next(chunk->leaf_used, MEM_PGDIR_MID_SIZE, first_mid, true);
                mid < MEM_PGDIR_MID_SIZE;
                mid = bitmap_next(chunk->leaf_used, MEM_PGDIR_MID_SIZE, mid + 1, true)) {
            page_t base = PGDIR_LEAF_BASE(root, mid);
            if (base >= end)
                break;
            if (base + MEM_PTDIR_SIZE <= start)
                continue;
            struct pt_entry *entries =
                atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire);
            if (entries == NULL)
                continue;
            page_t lo = base < start ? start - base : 0;
            page_t hi = base + MEM_PTDIR_SIZE > end ? end - base : MEM_PTDIR_SIZE;
            struct pt_leaf *leaf = pt_leaf_of(entries);
            for (page_t i = bitmap_next(leaf->mapped, MEM_PTDIR_SIZE, lo, true); i < hi;
                    i = bitmap_next(leaf->mapped, MEM_PTDIR_SIZE, i + 1, true)) {
                if (entries[i].data == NULL)
                    continue;
                (*total)++;
                if (mem_flags_are_data(entries[i].flags))
                    (*data)++;
                if (!(entries[i].flags & (P_SHARED | P_GROWSDOWN)))
                    (*private_nonstack)++;
            }
        }
    }
    // Reserved pages are mapped as far as the guest is concerned, and never
    // also have entries (the invariant at struct mem_lazy_map).
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        const struct mem_lazy_map *l = &mem->lazy[i];
        page_t s = l->start > start ? l->start : start;
        page_t e = l->end < end ? l->end : end;
        if (s >= e)
            continue;
        *total += e - s;
        if (mem_flags_are_data(l->flags & ~MEM_LAZY_LOCK_MARKS))
            *data += e - s;
        if (!(l->flags & (P_SHARED | P_GROWSDOWN)))
            *private_nonstack += e - s;
    }
}

void mem_vm_pages(struct mem *mem, size_t *total, size_t *data) {
    mem_vm_pages_range(mem, 0, mem != NULL ? mem->page_limit : 0, total, data);
}

// Mapped pages minus the ones the pager has evicted.
//
// WHAT THIS IS. With the per-frame slot record in place, a page whose frame
// holds a slot is definitively not in host memory, which is the first real
// residency signal this tree has ever had. The per-entry swap_state byte is
// NOT that signal -- it is a conservative hint, and this walk uses it only to
// decide which entries are worth asking the frame about. Every "resident" figure AOK reports today --
// /proc/<pid>/status VmRSS and VmHWM, statm field 2, stat field 24, smaps and
// smaps_rollup Rss, getrusage's ru_maxrss, /proc/meminfo AnonPages and Mapped
// -- is mem_mapped_page_count, i.e. a count of mapped ADDRESS SPACE.
//
// WHAT IT STILL OVER-REPORTS, and nobody should mistake this for a true
// residency measure until it does not. AOK builds page-table entries EAGERLY at
// mmap() time: for file mappings in host_fd_mmap, and for anonymous mappings
// below the 64 MiB lazy threshold in pt_map_nothing. No pt_entry field records
// whether a page was ever TOUCHED, so an untouched mapping is counted here in
// full. Measured: an untouched 1 GiB file mapping takes VmRSS from 2124 kB to
// 1050700 kB. Only the lazy reservations above MEM_LAZY_MIN_PAGES escape it,
// and they escape it by having no entries at all rather than by being measured.
//
// WHY THAT MATTERS. docs/simulated_swap_plan.md section 11 records that
// "MemTotal := the app's jetsam budget" was deferred precisely on this: while
// MemTotal is the machine's RAM the over-reporting is invisible, but the moment
// MemTotal becomes a few hundred MiB every one of those figures can exceed it,
// which is a state Linux cannot produce. Bounding each surface against MemTotal
// independently was tried and rejected four times, because it replaces an
// impossible value with an inconsistent pair. Subtracting swapped pages is the
// half of the fix that can be built now; the other half is a touched bit, and
// until it exists this function is honestly named "resident" only relative to
// what the pager has taken away.
//
// Cost is mem_mapped_page_count's, plus one relaxed byte load per live entry.
// Relaxed is right: a page being evicted or faulted back concurrently may be
// counted either way, and no caller of a whole-address-space page count can
// mean anything more precise than that.
size_t mem_resident_page_count(struct mem *mem) {
    return mem_page_count_walk(mem, true);
}

// The pages whose frames the pager has taken. Two lock-free walks at two
// instants; a mapping made between them must not wrap the difference into
// sixteen exabytes of swap.
size_t mem_swapped_page_count(struct mem *mem) {
    size_t mapped = mem_mapped_page_count(mem);
    size_t resident = mem_resident_page_count(mem);
    return resident < mapped ? mapped - resident : 0;
}
