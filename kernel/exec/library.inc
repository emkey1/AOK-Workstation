// One address for each library.
//
// Programs that run the same code at the same address share its translation
// (jit/jit/text.inc), and with every exec laying itself out anew only a fork had that. So
// a library, and the loader, gets an address the first time it is loaded and has it in
// every program until AOK-Workstation ends, as on macOS and Windows. What moves with
// every exec still does: the stack, the heap, the program itself, and every mapping that
// is not a library's.
//
// What it costs is that a program knows where another's libraries are. So not for a
// set-id one, whose caller must not; nor under ADDR_NO_RANDOMIZE, which promises the same
// layout each time and not only until we end. /proc/ish/library_addresses turns it off.
//
// The addresses are in a region for each kind of guest, below the lowest the mmap base can
// be, at a random place. One that is taken in some program is not waited for: the library
// goes where any mapping would.
struct library_place {
    struct library_place *next;
    uint64_t dev, ino;
    enum guest_abi abi;
    page_t start;
    pages_t pages;
};
#define LIBRARY_BUCKETS 256
static struct library_place *library_places[LIBRARY_BUCKETS];
static struct library_region {
    page_t low, free;   // what is left of it: [low, free)
} library_regions[GUEST_ABI_PPC64 + 1];
static pthread_mutex_t library_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int library_addresses = -1;

int library_addresses_get(void) {
    int v = atomic_load_explicit(&library_addresses, memory_order_relaxed);
    if (v < 0) {
        const char *env = getenv("ISH_LIBRARY_ADDRESSES");
        v = env != NULL && strcmp(env, "0") == 0 ? 0 : 1;
        int expected = -1;
        if (!atomic_compare_exchange_strong(&library_addresses, &expected, v))
            v = expected;
    }
    return v;
}

// Every place is forgotten: the next library of each kind starts a region at a new place.
// With library_lock.
static void library_places_drop(void) {
    for (unsigned b = 0; b < LIBRARY_BUCKETS; b++) {
        for (struct library_place *p = library_places[b], *next; p != NULL; p = next) {
            next = p->next;
            free(p);
        }
        library_places[b] = NULL;
    }
    memset(library_regions, 0, sizeof(library_regions));
}

void library_addresses_set(int value) {
    pthread_mutex_lock(&library_lock);
    atomic_store(&library_addresses, value);
    library_places_drop();
    pthread_mutex_unlock(&library_lock);
}

// Whether a program being started has its libraries where others have them.
static bool library_addresses_wanted(dword_t personality, bool secure) {
    if (library_addresses_get() == 0 || secure || (personality & ADDR_NO_RANDOMIZE_))
        return false;
    // With the cache of translated code on nothing moves, but a library was still wherever
    // the ones before it left room.
    return aslr_randomize_va_space() > 0 || aslr_randomize_va_space_locked();
}

static uint64_t library_le(const unsigned char *at, unsigned size) {
    uint64_t v = 0;
    memcpy(&v, at, size);
    return v;
}

// Whether `pages` is what a loader asks for to put this file in, and the alignment of its
// segments. musl, and glibc for segments aligned to a page, ask for what they span; glibc
// asks for room to align them in otherwise, the bigger of the span and the alignment more.
static bool library_fits(int host_fd, pages_t pages, pages_t *align_out) {
    unsigned char h[2048];
    ssize_t n = pread(host_fd, h, sizeof(h), 0);
    if (n < 64 || memcmp(h, "\177ELF", 4) != 0 || h[5] != 1 || library_le(h + 16, 2) != ELF_DYNAMIC)
        return false;
    bool is_64bit = h[4] == 2;
    uint64_t at = is_64bit ? library_le(h + 32, 8) : library_le(h + 28, 4);
    unsigned size = (unsigned) library_le(h + (is_64bit ? 54 : 42), 2);
    unsigned count = (unsigned) library_le(h + (is_64bit ? 56 : 44), 2);
    if (size < (is_64bit ? 56 : 32) || at > sizeof(h) || (uint64_t) size * count > (uint64_t) n - at)
        return false;
    uint64_t first = UINT64_MAX, last = 0, align = PAGE_SIZE;
    for (unsigned i = 0; i < count; i++) {
        const unsigned char *ph = h + at + (uint64_t) i * size;
        if (library_le(ph, 4) != PT_LOAD)
            continue;
        uint64_t vaddr = is_64bit ? library_le(ph + 16, 8) : library_le(ph + 8, 4);
        uint64_t memsize = is_64bit ? library_le(ph + 40, 8) : library_le(ph + 20, 4);
        uint64_t a = is_64bit ? library_le(ph + 48, 8) : library_le(ph + 28, 4);
        if (vaddr + memsize < vaddr)
            return false;
        if (vaddr < first)
            first = vaddr;
        if (vaddr + memsize > last)
            last = vaddr + memsize;
        if (a > align)
            align = a;
    }
    if (first >= last || (align & (align - 1)) != 0 || align > (uint64_t) 1 << 30)
        return false;
    pages_t span = PAGE_ROUND_UP(last) - PAGE(first);
    pages_t room = align >> PAGE_BITS;
    // A huge alignment is a wish, for big pages we do not have.
    *align_out = room < 512 ? room : 512;
    return pages == span || (room > 1 && pages == (span >= room ? span + room : 2 * room));
}

static void library_region_start(struct library_region *region, enum guest_abi abi) {
    bool is_64bit = guest_abi_is_64bit(abi);
    unsigned bits = exec_mmap_rnd_bits(abi);
    // Below the program itself, which these two have among their mappings with 2 GiB for
    // its heap, and below what a program maps before its libraries.
    pages_t room = !is_64bit ? 0x100 :
            (abi == GUEST_ABI_RISCV64 || abi == GUEST_ABI_PPC64 ? 0x90000000 : 0x10000000) >> PAGE_BITS;
    // ThreadSanitizer wants an arm64 program's libraries in the top 4 GiB.
    pages_t size = (is_64bit ? 0x20000000 : 0x4000000) >> PAGE_BITS;
    region->free = guest_abi_vm_layout(abi).mmap_ceiling - ((page_t) 1 << bits) - room - aslr_pages(bits);
    region->low = region->free - size;
}

// Where the library in `fd` goes, for a loader that asked for `pages`; BAD_PAGE for
// anywhere. The caller has the address space's lock.
page_t library_place(struct mm *mm, struct fd *fd, enum guest_abi abi, pages_t pages) {
    if (!mm->library_addresses || fd == NULL || pages > 0x20000000 >> PAGE_BITS)
        return BAD_PAGE;
    // The file the host has: an overlay's is its layer's, so a container's own programs
    // and those outside agree.
    fd = fd_retain(fd);
    for (struct fd *layer; (layer = overlay_fd_layers(fd)) != NULL; fd = layer)
        fd_close(fd);
    page_t start = BAD_PAGE;
    struct stat st;
    if (fd->real_fd < 0 || fstat(fd->real_fd, &st) < 0 || !S_ISREG(st.st_mode))
        goto out;
    uint64_t dev = (uint64_t) st.st_dev, ino = (uint64_t) st.st_ino;
    unsigned b = (unsigned) ((ino ^ (ino >> 16) ^ dev) % LIBRARY_BUCKETS);
    pthread_mutex_lock(&library_lock);
    struct library_place *p = library_places[b];
    while (p != NULL && !(p->ino == ino && p->dev == dev && p->abi == abi))
        p = p->next;
    pages_t align = 1;
    if (p != NULL && pages <= p->pages) {
        start = p->start;
    } else if (library_fits(fd->real_fd, pages, &align)) {
        // New, or the file is another by now and longer.
        struct library_region *region = &library_regions[abi];
        for (int again = 0; again < 2; again++) {
            if (region->free == 0)
                library_region_start(region, abi);
            if (region->free - region->low >= pages + align)
                break;
            library_places_drop();
            p = NULL;
        }
        if (p == NULL && (p = calloc(1, sizeof(*p))) != NULL) {
            *p = (struct library_place) {.next = library_places[b], .dev = dev, .ino = ino, .abi = abi};
            library_places[b] = p;
        }
        if (p != NULL && region->free - region->low >= pages + align) {
            region->free = (region->free - pages) & ~((page_t) align - 1);
            start = p->start = region->free;
            p->pages = pages;
        }
    }
    pthread_mutex_unlock(&library_lock);
    if (start != BAD_PAGE && (start < mm->mem.mmap_floor || start + pages > mm->mem.mmap_ceiling ||
                !pt_is_hole(&mm->mem, start, pages)))
        start = BAD_PAGE;
out:
    fd_close(fd);
    return start;
}
