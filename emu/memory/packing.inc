// Part of emu/memory.c, which #includes it here: host-page packing: four guest
// pages to a 16 KiB host page, and the copy-on-write groups that come with it.
// Not compiled on its own: kept in memory.c's translation unit, whose static
// helpers inline into the guest-memory paths.

// ---- host-page packing --------------------------------------------------
//
// A guest page is 4 KiB. A host page on Apple silicon is 16 KiB, and the host
// charges a whole host page for a 4 KiB mapping: 4096 separate 4 KiB mmaps land
// with a minimum gap of exactly 16384, no two share a host page, and each costs
// 16.3 KiB resident (measured on this Mac; docs/simulated_swap_plan.md section
// 3.2). That is a 4.00x amplification of every guest page that gets a host
// allocation to itself.
//
// Five call sites in this file used to take exactly one guest page at a time:
// the copy-on-write break in mem_ptr and again in mem_ptr_fault, the
// MAP_GROWSDOWN stack extension in both, and the PROT_NONE-to-accessible commit
// in pt_set_flags. Measured before this change, on an arm64 Alpine guest that
// touches a 256 MiB private anonymous mapping, forks, and has the child rewrite
// every page of it: 1280 MB of untagged VM_ALLOCATE across 9500 host VM
// regions, for 512 MiB of guest data. 1024 MB of that is the child's 65536
// single-page mmaps at 16 KiB each; the same run with the grouping below costs
// 512 MB across 2477 regions. It is also faster, because three faults in four
// stop happening: on a 64 MiB version of the same test, interleaved A/B with
// seven samples each, the child's copy-on-write break went from a median of
// 3.03 us to 0.93 us per guest page.
//
// The allocation cannot be made smaller, so stop making one per guest page.
// Each of those sites now materialises every guest page that shares the
// faulting page's HOST page and is eligible for exactly the same treatment, in
// one pt_map: one host page, up to four guest pages, one struct data, four
// page-table entries at offsets 0, 4096, 8192 and 12288.
//
// Why a group of CONTIGUOUS guest pages, and not a slab allocator handing 4 KiB
// chunks of a host page to unrelated guest pages -- which is the shape the swap
// study (docs/simulated_swap_plan.md section 7, Phase 0) proposed. struct
// data::refcount counts page-table ENTRIES, and fs/proc/pid.c reads that as a
// sharer count: proc_smaps_region divides it by the region's page count and
// documents the invariant it depends on, that an unshared N-page region has
// refcount N. Four unrelated pages sharing one struct data breaks that -- a
// one-page region would report refcount 4, i.e. an exclusively-owned page shown
// as shared four ways with a quarter of its Pss, and the .data page a forked
// child writes to is exactly such a region. proc_maps_dump merges neighbours
// that share a struct data, so two adjacent unrelated pages that happened to
// land in one slab would also print as one region where there are two. Repairing
// either would mean changing fs/proc/pid.c. A group keeps both true by
// construction, because a group's entries ARE one contiguous region of one
// mapping, which is what refcount has always counted.
//
// The other properties this shape keeps, each of which a slab would have had to
// re-earn: teardown is unchanged (the last entry to go drops the refcount to 0
// and pt_unmap_always_unlocked munmaps data->data with data->size, exactly as
// for any other multi-page mapping), fork is unchanged (pt_copy_on_write shares
// the struct and bumps the refcount per entry), MADV_DONTNEED is unchanged (its
// pt_map_nothing over part of a group drops those entries and leaves the host
// page mapped for the siblings that survive -- it never hands back memory a
// live page is still using), and there is no new allocator state and so no new
// lock and no new lock ordering.

// Guest pages per host page, or 1 when there is nothing to pack: a host page no
// larger than a guest page (Linux x86-64) already fills exactly, and a ratio
// that is not a power of two would break the group-start mask below.
static pages_t mem_host_page_group(void) {
    if (real_page_size <= PAGE_SIZE || real_page_size % PAGE_SIZE != 0)
        return 1;
    size_t ratio = real_page_size / PAGE_SIZE;
    if ((ratio & (ratio - 1)) != 0)
        return 1;
    return (pages_t) ratio;
}

// First guest page of the host page `page` lives in.
static page_t mem_host_page_group_start(page_t page, pages_t group) {
    return page & ~(page_t) (group - 1);
}

static bool mem_page_packing_enabled(void) {
    static int disabled = -1;
    if (disabled < 0) {
        // ISH_MEM_NO_PAGE_PACKING=1 restores one mmap per guest page at these
        // sites, so an A/B run measures the packing and nothing else.
        const char *v = getenv("ISH_MEM_NO_PAGE_PACKING");
        disabled = (v != NULL && *v != '\0' && *v != '0') ? 1 : 0;
    }
    if (disabled == 1 || mem_host_page_group() == 1)
        return false;
    // ISH_MEM_QUARANTINE keeps a released page's address range and mprotects it
    // PROT_NONE so a stale host pointer faults at the instruction that makes the
    // write (see mem_quarantine_freed_pages). That only works while a released
    // guest page owns its host page: a page released out of the middle of a
    // group leaves the host page mapped for its live siblings, and mprotect
    // cannot protect 4 KiB of a 16 KiB host page. So the debug knob wins, and
    // with it on every one of these sites is a singleton again, exactly as
    // before -- a quarantine run is a debugging run and nothing else.
    return !mem_quarantine_freed_pages();
}

// Give `page`, which has none (mem_entry_is_unbacked), host memory, and with it
// the pages around it that have none and are the same otherwise, up to
// MEM_BACK_PAGES. Caller holds the write lock. On an error nothing has changed.
static int mem_back_page(struct mem *mem, page_t page) {
    struct pt_entry *entry = mem_pt(mem, page);
    unsigned flags = entry->flags;
    uint8_t lock = entry->locked;
    page_t first = page, last = page;
    // One page at a time for ISH_MEM_QUARANTINE, as in mem_page_packing_enabled.
    if (!mem_quarantine_freed_pages()) {
        page_t base = page & ~(page_t) (MEM_BACK_PAGES - 1);
        for (page_t p = base; p < base + MEM_BACK_PAGES; p++) {
            struct pt_entry *e = mem_pt(mem, p);
            bool same = e != NULL && mem_entry_is_unbacked(e) && e->flags == flags &&
                    e->locked == lock;
            if (p < page)
                first = same ? (first < page ? first : p) : page;
            else if (p > page && same && last == p - 1)
                last = p;
        }
    }
    // Resident without memory: what mlock populated (mem_pt_populated).
    uint64_t resident = 0;
    for (page_t p = first; p <= last; p++)
        if (mem_page_is_touched(mem_pt(mem, p)))
            resident |= (uint64_t) 1 << (p - first);
    pages_t pages = (pages_t) (last - first + 1);
    void *memory = mmap(NULL, (size_t) pages * PAGE_SIZE, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    // Not copy-on-write any more, if a fork had made it that: it is new.
    int err = pt_map(mem, first, pages, memory, 0, flags & ~P_COW);
    if (err < 0) {
        if (memory != MAP_FAILED)
            munmap(memory, (size_t) pages * PAGE_SIZE);
        return err;
    }
    for (page_t p = first; p <= last; p++) {
        struct pt_entry *e = mem_pt(mem, p);
        if (lock != 0)
            mem_pt_set_lock(mem, e, lock);
        if (resident & ((uint64_t) 1 << (p - first)))
            mem_pt_touch(mem, e);
    }
    return 0;
}

// May `p` join a copy-on-write group whose faulting page has flags `flags`?
//
// Flag EQUALITY, not a subset test, and that is what keeps the group invisible
// to the guest: pt_map takes one flags value for the whole range, so a
// neighbour may only join if it would have ended up with exactly those flags
// anyway. P_COW is part of the comparison, so only pages already waiting to be
// copied join. P_WRITE is too, so a read-only private page is never made
// private early. A debugger's forced write to a page the process may not
// write is never grouped at all (mem_break_cow_group's `forced`): one page,
// which is what a debugger's poke of a single page should be.
static bool mem_cow_group_member(struct mem *mem, page_t p, unsigned flags) {
    struct pt_entry *e = mem_pt(mem, p);
    if (e == NULL || e->flags != flags)
        return false;
    // A PROT_NONE anonymous reservation has no host backing to copy from. It
    // cannot reach here with P_RWX-equal flags, but mem_break_cow_group's memcpy
    // would dereference NULL if it did.
    if (e->data->data == NULL)
        return false;
    // Nor can an evicted page join, for the harder version of the same reason:
    // its host frame is mprotect(PROT_NONE), and mem_break_cow_group memcpy()s
    // straight out of `data->data + offset` with no page-table consultation, so
    // including one is a HOST fault inside emulator C code where the JIT's
    // crash recovery is not armed.
    //
    // The faulting page itself is always resident by the time the group is
    // formed -- both callers swap it in first -- but a neighbour need not be.
    // The group is built from GUEST page alignment (`page & ~(group-1)`) while
    // a host frame is aligned on the DATA OFFSET, and those differ whenever a
    // mapping's first guest page is not a multiple of four, which is the
    // ordinary case on the amd64 test root. So the group can straddle two host
    // frames, only one of which the fault brought back. Reachable by evicting a
    // page and then forking, which leaves it P_COW and SWAPPED at once -- that
    // ordering is exercised by the fork test, though this particular
    // straddling neighbour was not isolated, so this is a guard placed by
    // inspection rather than one a failure demanded.
    return atomic_load_explicit(&e->swap_state, memory_order_acquire) == PT_RESIDENT;
}

// memcpy, except that a host fault on either side is an answer rather than
// the end of the emulator. The fault that matters is a page of a FILE mapping
// past the end of its file: the host raises SIGBUS for it, and in kernel C
// code -- a syscall, a copy-on-write break -- nothing turned that into a guest
// signal, so it killed the app, where Linux answers EFAULT, EIO or SIGBUS. So
// the copy is guarded (emu/host_fault.h): a fault on either side resumes in
// host_copy_guarded, which returns false with dst partly written. It is a
// sigsetjmp rather than a system call per copy, so the copy-on-write break of a
// file page after a fork costs a memcpy again, where vm_read_overwrite cost
// 4-22 us a page. The recovery point is inside host_copy_guarded, so a caller
// holding the address-space lock -- mem_break_cow_group -- still holds it when
// this returns.
bool mem_host_copy(void *dst, const void *src, size_t size) {
    return host_copy_guarded(dst, src, size);
}

// Copy a private file page into the host page a neighbour of it was copied to,
// if one was: 0 when it is done, 1 when there is no such place, or a negative
// errno with nothing changed. Caller as for mem_break_cow_group.
//
// The neighbour is one of the up to three guest pages that share `page`'s
// host-page group. Its entry not being P_COW is what makes its memory this
// address space's alone: a fork marks every private entry on both sides. The
// slot is the page's position in the group, and data->copy_slots says whether
// it has ever been used.
static int mem_copy_beside_neighbour(struct mem *mem, page_t page) {
    pages_t group = mem_host_page_group();
    page_t base = mem_host_page_group_start(page, group);
    struct pt_entry *entry = mem_pt(mem, page);
    if (group > 8)
        return 1; // copy_slots is a byte
    size_t slot_offset = (size_t) (page - base) << PAGE_BITS;
    uint8_t slot = (uint8_t) (1u << (page - base));
    size_t file_offset = data_file_offset(entry->data, entry->offset);
    page_t neighbour;
    struct data *home = NULL;
    for (neighbour = base; neighbour < base + group; neighbour++) {
        struct pt_entry *e = neighbour == page ? NULL : mem_pt(mem, neighbour);
        if (e == NULL || (e->flags & (P_COW | P_ANONYMOUS | P_SHARED)) ||
                e->data->copy_slots == 0 || (e->data->copy_slots & slot) ||
                e->data->fd != entry->data->fd || e->data->name != entry->data->name ||
                data_file_offset(e->data, slot_offset) != file_offset)
            continue;
        home = e->data;
        break;
    }
    if (home == NULL)
        return 1;
    // What is written here goes round the page table, and the neighbour may be out.
    if (atomic_load_explicit(&mem_pt(mem, neighbour)->swap_state, memory_order_acquire) != PT_RESIDENT &&
            swap_fault_page_locked(mem, neighbour) < 0)
        return _EIO;
    if (!mem_host_copy((char *) home->data + slot_offset,
                (char *) entry->data->data + entry->offset, PAGE_SIZE))
        return _EIO;
    unsigned flags = entry->flags & ~P_COW;
    bool resident = mem_page_is_touched(entry);
    uint8_t locked = entry->locked;
    home->copy_slots |= slot;
    // The neighbour's memory gains an entry the way an alias does, which keeps
    // the ownership records at their six sites (ownership.inc); only which
    // page of it the entry shows, and that page's own flags, differ.
    pt_unmap(mem, page, 1);
    int err = pt_alias(mem, neighbour, page, 1);
    if (err < 0) // its leaf was there a moment ago, and leaves are immortal
        die("copy of page %llx beside its neighbour: %d", (unsigned long long) page, err);
    entry = mem_pt(mem, page);
    entry->offset = slot_offset;
    entry->flags = flags;
    if (resident)
        mem_pt_touch(mem, entry);
    if (locked != entry->locked)
        mem_pt_set_lock(mem, entry, locked);
    return 0;
}

// Break copy-on-write for `page`, and for every guest page sharing its host
// page that is eligible for the identical break. Returns 0, or a negative errno
// with nothing changed: _EIO when a page to copy cannot be read, which is a
// file page past the end of its file.
//
// Caller holds the mem write lock and has already established that `page` is
// mapped, P_COW, and writable for this access type. Both COW sites in this file
// (mem_ptr's lock-upgrade path and mem_ptr_fault's) call this with those
// preconditions met; one function rather than two, because they were two copies
// of the same dozen lines and this would otherwise be written twice.
//
// `forced` is the other caller: a debugger's write (MEM_WRITE_PTRACE) to a
// private page the process may not write, which Linux's FOLL_FORCE lets
// through by copying the page and writing the copy -- whether or not it was
// copy-on-write, since the page is not the process's own to write until it
// is copied (a text page is the file's, as mapped). The copy keeps the entry's
// flags, so the page stays exactly as writable as it was: the check is
// bypassed for the one access, not relaxed. It is always a group of one, and
// a PROT_NONE page with no memory behind it yet is copied from zeroes.
//
// A private FILE page is copied alone, into its own quarter of a host page, and
// the copies of its neighbours go in the other quarters as they are made
// (mem_copy_beside_neighbour). Every writable page of a private file mapping
// is copied on its first store (host_fd_mmap), so a host page each would cost
// a program's data segments four times their size.
static int mem_break_cow_group(struct mem *mem, page_t page, bool forced) {
    struct pt_entry *entry = mem_pt(mem, page);
    if (entry == NULL || (entry->data->data == NULL && !forced))
        return _EFAULT;
    unsigned flags = entry->flags;

    page_t first = page, last = page;
    // P_ANONYMOUS only, and that restriction is measured rather than cautious.
    // Grouping anonymous pages costs nothing in the region list: proc_maps_dump
    // already merges adjacent anonymous entries with equal permissions whether
    // or not they share a struct data, so it is byte-identical either way
    // (verified by diffing /proc/self/maps and smaps_rollup of a forked child
    // that breaks COW in three shapes, packed against unpacked, on all five test
    // roots -- the only lines that ever differ are the [stack] extent and the
    // smaps_rollup totals that follow from it, which come from the growsdown
    // grouping below and not from here).
    //
    // What that argument does NOT buy is an invariant, and the distinction
    // matters. A group's entries are one contiguous region of one mapping AT
    // CREATION. Afterwards mprotect or mremap can split a region away from its
    // struct data while refcount still counts every entry, and then
    // proc_smaps_region's refcount/region_pages sharer estimate is wrong.
    // Measured: a forked child that writes p[0] of a 16 KiB-aligned window and
    // then mprotect(p, 4096, PROT_READ) gets smaps `r--s` with Pss 1 kB and
    // Shared_Dirty 4 kB, on a page it exclusively owns, while /proc/maps says
    // `r--p` -- a maps/smaps disagreement Linux never produces.
    //
    // That is a PRE-EXISTING defect this widens rather than a new one: the same
    // output already appears for a one-page mprotect split of any ordinary
    // multi-page anonymous mapping from pt_map_nothing, with grouping off. The
    // real repair is to make that sharer estimate count the entries of the
    // REGION rather than the refcount of the whole struct data, in
    // fs/proc/pid.c. TODO, and it fixes both instances at once.
    //
    // It is still the reason to group rather than to slab-allocate: a slab
    // breaks the same invariant the moment the group is made, unconditionally,
    // for pages that were never related to each other.
    //
    // A PRIVATE FILE mapping stays out of it. The copy carries the file's fd,
    // offset and name now (below), so /proc/maps shows a broken page as part
    // of its file's region -- it used to print a nameless region splitting
    // the file's own, and grouping would have taken the name off up to three
    // more pages per host page. But a group copies pages the guest never
    // wrote, and for a file those are pages that stop being the file's for
    // nothing: the memory at stake is small -- the writable file-backed
    // segments of an executable and its libraries, tens of pages per process,
    // against the hundreds of megabytes of anonymous COW this is for.
    if (!forced && mem_page_packing_enabled() && (flags & P_ANONYMOUS)) {
        pages_t group = mem_host_page_group();
        page_t base = mem_host_page_group_start(page, group);
        while (first > base && mem_cow_group_member(mem, first - 1, flags))
            first--;
        while (last + 1 < base + group && mem_cow_group_member(mem, last + 1, flags))
            last++;
    }
    pages_t pages = (pages_t) (last - first + 1);
    size_t bytes = (size_t) pages * PAGE_SIZE;

    // Where in the new memory the first page goes: a file page's quarter.
    size_t copy_offset = 0;
    if (!forced && mem_page_packing_enabled() && !(flags & P_ANONYMOUS) &&
            entry->data->fd != NULL) {
        int err = mem_copy_beside_neighbour(mem, page);
        if (err <= 0)
            return err;
        copy_offset = (size_t) (page - mem_host_page_group_start(page,
                    mem_host_page_group())) << PAGE_BITS;
        bytes = real_page_size;
    }

    void *copy = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, 0, 0);
    if (copy == MAP_FAILED)
        return errno_map();
    // Every source is read BEFORE pt_map publishes anything. pt_map unmaps the
    // old entry of each page as it goes, and that can drop the last reference to
    // the very struct data being copied from -- for a group whose pages all come
    // from one parent mapping, unmapping page `first` can munmap the memory page
    // `first + 1` still needs to be read out of.
    //
    // Which of them are in the resident set is read here too: the fresh
    // entries start outside it, and a neighbour that was in it before its
    // host page was copied is in it still. (At most one host page of guest
    // pages, so a 64-bit mask holds them.) So is which are mlocked, and which
    // of those on fault: that is the mapping's, and a fresh entry is unlocked
    // -- a locked page lost its lock the first time it was written after a
    // fork.
    //
    // And what the copy is a copy OF, which is the mapping's too: a Linux COW
    // break replaces the page and leaves the VMA -- its file, offset and name
    // -- as it was, so /proc/<pid>/maps prints the same line before and after.
    // Kept only when every page of the group agrees: one fd at consecutive
    // file offsets, one name (names are static strings, compared by
    // identity). A group is anonymous pages, so the fd case is a single page.
    uint64_t resident = 0, locked = 0, onfault = 0;
    struct pt_entry *first_pt = mem_pt(mem, first);
    struct fd *fd = first_pt->data->fd;
    const char *name = first_pt->data->name;
    size_t file_offset = fd != NULL ? data_file_offset(first_pt->data, first_pt->offset) : 0;
    for (page_t p = first; p <= last; p++) {
        struct pt_entry *src = mem_pt(mem, p);
        char *to = (char *) copy + copy_offset + ((size_t) (p - first) << PAGE_BITS);
        char *from = src->data->data == NULL ? NULL :
                (char *) src->data->data + src->offset;
        // A file page past the end of its file cannot be read: Linux answers
        // SIGBUS to the store that wanted the copy (mem_ptr_fault notes it),
        // EFAULT to a system call, EIO to a debugger. An anonymous group is
        // plain memory, and the hot case, so it keeps memcpy.
        if (from != NULL && (flags & P_ANONYMOUS))
            memcpy(to, from, PAGE_SIZE);
        else if (from != NULL && !mem_host_copy(to, from, PAGE_SIZE)) {
            munmap(copy, bytes);
            return _EIO;
        }
        if (p - first < 64 && mem_page_is_touched(src))
            resident |= (uint64_t) 1 << (p - first);
        if (p - first < 64 && src->locked)
            locked |= (uint64_t) 1 << (p - first);
        if (p - first < 64 && (src->locked & PT_LOCKONFAULT))
            onfault |= (uint64_t) 1 << (p - first);
        if (src->data->name != name)
            name = NULL;
        if (fd != NULL && (src->data->fd != fd || data_file_offset(src->data, src->offset) !=
                    file_offset + ((size_t) (p - first) << PAGE_BITS)))
            fd = NULL;
    }
    // Retained before pt_map, which can drop the last reference the old
    // mapping held on it.
    if (fd != NULL)
        fd_retain(fd);
    int err = pt_map(mem, first, pages, copy, copy_offset, flags & ~P_COW);
    if (err < 0) {
        // pt_map maps nothing when it fails, so the copy is still ours to
        // release, and the pages it was for are all still copy-on-write.
        munmap(copy, bytes);
        if (fd != NULL)
            mem_defer_fd_close(mem, fd);
        return err;
    }
    struct data *copied = mem_pt(mem, first)->data;
    copied->copied = true;
    copied->name = name;
    if (fd != NULL) {
        copied->fd = fd;
        copied->file_offset = file_offset;
        if (bytes == real_page_size && pages == 1) {
            // All of the host page is this mapping's, for the neighbours.
            copied->size = bytes;
            copied->copy_slots = (uint8_t) (1u << (copy_offset >> PAGE_BITS));
        }
    }
    for (page_t p = first; p <= last && p - first < 64; p++) {
        if (resident & ((uint64_t) 1 << (p - first)))
            mem_pt_touch(mem, mem_pt(mem, p));
        if (locked & ((uint64_t) 1 << (p - first)))
            mem_pt_set_lock(mem, mem_pt(mem, p), PT_LOCKED |
                    ((onfault & ((uint64_t) 1 << (p - first))) ? PT_LOCKONFAULT : 0));
    }
    return 0;
}

// Extend a MAP_GROWSDOWN region onto `page`, and onto the rest of its host page
// where that is allowed. Caller holds the mem write lock and has already
// checked mem_growsdown_allowed(mem, page).
//
// The care this needs that the COW break does not: mapping a page the guest has
// not touched must never pre-empt a SIGSEGV it was entitled to. So a page below
// the faulting one joins only if it satisfies mem_growsdown_allowed on its own
// account -- which is the test that enforces mmap_min_addr, RLIMIT_STACK and
// the stack guard gap, and is exactly what a later fault on that page would
// have had to pass. RLIMIT_STACK in particular still bounds the stack at the
// same guest ADDRESS it did before, because that test is on the address and not
// on a page count.
//
// This is the one packed site the guest can see, and what it sees is a [stack]
// region in /proc/maps whose low edge is up to three guest pages below the
// deepest address actually touched, with Rss and Anonymous 12 kB higher to
// match (measured on the glibc guest: one 4 kB step, ffffd000 -> ffffc000).
// That is not a state Linux cannot produce -- a 16 KiB-page arm64 Linux grows
// its stack in 16 KiB steps for the same reason -- and the alternative is
// keeping the 4x amplification on the one mapping every process has: measured
// on a recursion 1400 frames deep, 21 MB of host memory for the stack against
// 5408 KB with the grouping, across 195 VM regions against 54.
static void mem_map_growsdown_group(struct mem *mem, page_t page) {
    page_t first = page, last = page;
    if (mem_page_packing_enabled()) {
        pages_t group = mem_host_page_group();
        page_t base = mem_host_page_group_start(page, group);
        while (first > base && mem_pt(mem, first - 1) == NULL &&
                mem_lazy_find(mem, first - 1) == NULL &&
                mem_growsdown_allowed(mem, first - 1))
            first--;
        // Upwards is the hole case: a frame with a large local skipped over a
        // page on its way down, and the stack is already mapped above it. Those
        // pages are closer to the stack than the faulting one, so the growsdown
        // test they would face is the one it has already passed.
        //
        // page_limit is checked explicitly because mem_pt returns NULL for a
        // page ABOVE the limit exactly as it does for an unmapped one, and
        // walking into that would hand pt_map a range it rejects -- turning a
        // stack growth that has already been allowed into a failed fault.
        while (last + 1 < base + group && last + 1 < mem->page_limit &&
                mem_pt(mem, last + 1) == NULL &&
                mem_lazy_find(mem, last + 1) == NULL)
            last++;
    }
    // One that mmap(MAP_GROWSDOWN) made takes everything up to itself, as Linux
    // extends a mapping: its size is what its limit is measured by.
    page_t above = mem_next_mapped_page(mem, last + 1);
    struct pt_entry *stack = above != BAD_PAGE ? mem_pt(mem, above) : NULL;
    if (stack != NULL && (stack->flags & P_GROWSMAPPED))
        last = above - 1;
    // A lazy reservation must never overlap a mapped page (see struct
    // mem_lazy_map), which is why the walks above skip reserved pages rather
    // than letting pt_map drop or materialise a reservation for the sake of
    // three stack pages.
    //
    // The new pages take the protection of the stack they extend -- read and
    // write, and execute only if exec gave the stack that (PT_GNU_STACK). A
    // fixed P_WRITE made every grown page non-executable, and would have made
    // them all executable had it been anything else.
    //
    // And its lock: the stack is one VMA on Linux, and expand_downwards keeps
    // VM_LOCKED on it and counts the growth in locked_vm (MEASURED on 6.12:
    // after mlockall, a 400 kB recursion raised VmLck by the same amount and
    // [stack] stayed one "lo" region). A new unlocked page here would split
    // [stack] in two in /proc/<pid>/maps and leave the pager free to take it.
    // An on-fault lock the same (after mlockall(MCL_CURRENT|MCL_ONFAULT) the
    // grown [stack] is one "lo lf" region).
    unsigned flags = P_READ | P_WRITE | P_GROWSDOWN;
    uint8_t lock = 0;
    if (stack != NULL && (stack->flags & P_GROWSDOWN)) {
        flags = (stack->flags & (P_READ | P_WRITE | P_EXEC | P_GROWSMAPPED)) | P_GROWSDOWN;
        lock = __atomic_load_n(&stack->locked, __ATOMIC_RELAXED);
    }
    pages_t pages = (pages_t) (last - first + 1);
    if (pt_map_nothing(mem, first, pages, flags) == 0 && lock != 0)
        mem_lock_new_range(mem, first, pages, lock, false);
}
