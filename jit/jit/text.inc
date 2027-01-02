// Part of jit/jit.c, which #includes it here: translations that programs share. Not
// compiled on its own (see fork_xcache.inc).

// ---- Shared text ------------------------------------------------------------
// Programs that run the same file share its code, and each used to have a translation
// of its own: of a browser's 371 MB, half were copies. A translation depends on the
// code and on the address it is at, and on nothing else of the program. So for a
// stretch of a file that is mapped at one address in several address spaces there is
// one table of blocks, a struct jit that no address space owns, and they are its users.
//
// WHAT IS SHARED: pages that are the file's own, and cannot be written: a private
// mapping follows its file here (host_fd_mmap), and whoever writes a page gets a copy,
// which is another struct data. The stretch is the run of such pages around the first
// one that is run, and the file, the place in it, the address, the protection and what
// the file's times say together are its name (struct jit_text_key). A file written in
// place gets another name, as it gets other code.
//
// WHO MAY USE IT: an address space in which that whole run is mapped. Its blocks jump
// to one another, so a program in one of them may come to any other without asking, and
// one that changes any page of the run stops using all of it (jit_texts_changed): what
// is left of the run is another run. Blocks of the program's own (struct jit) do not
// jump into it nor it to them; that goes through jit_loop, as an indirect jump does.
//
// WHEN A BLOCK IS FREED: when no thread can be in it or know of it. A thread in
// translated code holds its own jit's jetsam lock for reading. So a block is first
// retired (jit_block_retire), which takes the pointers to it away, and freed once each
// user has since held that lock for writing (jit_texts_settle).
//
// Locks, outermost first: a user's jetsam lock, its `lock`, texts_lock, the text's
// jit's `lock`, users_lock.
//
// Not here: a block that ends where no code could be read (fetch_failed), one
// with SSE arithmetic (which marks the address space it is made in, x86_sse_fp), and
// all code of a program that has a floating-point exception unmasked.
struct jit_text_key {
    uint64_t dev, ino, size;
    int64_t mtime, mtime_ns, ctime, ctime_ns;
    uint64_t file_at;
    uint64_t start, pages;
    uint64_t abi, prot;
};

struct jit_text {
    struct jit_text_key key;
    struct jit *jit;
    struct jit_text *next;      // in its bucket; under texts_lock
    unsigned refs;              // the users, and who is looking at it; under texts_lock
    atomic_ulong retired;       // how many of its blocks have been; under jit->lock
    pthread_mutex_t users_lock;
    struct jit_text_use *users;
};

struct jit_text_use {
    struct jit_text *text;
    struct jit *user;
    page_t start, end;
    struct jit_text_use *next, **at;    // among the users; under users_lock
    unsigned long passed;               // text->retired when no thread of it was in any
    struct jit_text_use *next_left;     // on user->texts_left
};

// A jit's, by address. Never changed: replaced under jit->lock, and freed where its
// uses are, so a thread that holds the jetsam lock for reading may look without more.
struct jit_texts {
    struct jit_texts *next_old;         // on user->texts_old
    unsigned count;
    struct jit_text_at {
        page_t start, end;  // the use's, here as every miss of a thread's cache looks
        struct jit_text_use *use;
    } at[];
};

#define TEXT_BUCKETS 1024
#define TEXT_TAIL 8     // the translator may have looked this far past a block
static pthread_mutex_t texts_lock = PTHREAD_MUTEX_INITIALIZER;
static struct jit_text *texts[TEXT_BUCKETS];
static unsigned texts_count;
static atomic_ulong texts_uses;

// (A Linux host maps a file privately as Linux does, and host_fd_mmap leaves it to it.)
static bool jit_text_enabled(void) {
#if !__APPLE__
    return false;
#endif
    static atomic_int enabled = -1;
    int e = atomic_load_explicit(&enabled, memory_order_relaxed);
    if (e == -1) {
        const char *v = getenv("ISH_JIT_SHARE");
        e = v == NULL || strcmp(v, "0") != 0;
        atomic_store_explicit(&enabled, e, memory_order_relaxed);
    }
    return e;
}

static struct jit_text **jit_text_bucket(const struct jit_text_key *key) {
    uint64_t h = (key->start ^ key->ino ^ key->file_at << 20) * 0x9E3779B97F4A7C15ull;
    return &texts[(h >> 32) % TEXT_BUCKETS];
}

// The use that covers `page`, or that is first above it. Caller keeps `all` there.
static unsigned jit_texts_find(const struct jit_texts *all, page_t page) {
    unsigned low = 0, high = all->count;
    while (low < high) {
        unsigned mid = (low + high) / 2;
        if (all->at[mid].end <= page)
            low = mid + 1;
        else
            high = mid;
    }
    return low;
}

// Caller holds the jetsam lock for reading, or jit->lock.
static struct jit_text_use *jit_text_use_at(struct jit *jit, guest_addr_t ip) {
    struct jit_texts *all = atomic_load_explicit(&jit->texts, memory_order_acquire);
    if (all == NULL)
        return NULL;
    unsigned i = jit_texts_find(all, PAGE(ip));
    return i < all->count && all->at[i].start <= PAGE(ip) ? all->at[i].use : NULL;
}

// The table `block` of `jit`'s program goes into, or NULL for its own. Caller holds
// jit->lock.
static struct jit *jit_text_for(struct jit *jit, const struct jit_block *block) {
    // (no_share is no matter: what it is set for depends on the file, which is the same.)
    if (block->fetch_failed || block->fp_traps || block->sse_fp)
        return NULL;
    struct jit_text_use *use = jit_text_use_at(jit, block->addr);
    return use != NULL && PAGE(jit_block_end(block) + TEXT_TAIL) < use->end ? use->text->jit : NULL;
}

// Put `block` into a text's table, or give back the one that came first. The caller holds
// the lock of a user's jit.
static struct jit_block *jit_text_insert(struct jit *table, struct jit_block *block) {
    lock(&table->lock, 0);
    struct jit_block *first = jit_lookup(table, block->addr);
    if (first == NULL) {
        block->in_text = true;
        block->page = (struct jit_link) {.next = (uintptr_t) table};
        jit_insert(table, block);
    }
    unlock(&table->lock);
    if (first == NULL)
        return block;
    jit_block_free(NULL, block);
    return first;
}

// One of its blocks has no pointers to it any more but those threads keep.
static void jit_text_note_retired(struct jit_text *text) {
    jit_note_block_freed();
    atomic_fetch_add_explicit(&text->retired, 1, memory_order_release);
}

static void jit_text_put(struct jit_text *text) {
    pthread_mutex_lock(&texts_lock);
    bool last = --text->refs == 0;
    if (last) {
        struct jit_text **at = jit_text_bucket(&text->key);
        while (*at != text)
            at = &(*at)->next;
        *at = text->next;
        texts_count--;
    }
    pthread_mutex_unlock(&texts_lock);
    if (!last)
        return;
    jit_free(text->jit);
    pthread_mutex_destroy(&text->users_lock);
    free(text);
}

static struct jit_text *jit_text_get(const struct jit_text_key *key) {
    pthread_mutex_lock(&texts_lock);
    struct jit_text **bucket = jit_text_bucket(key), *text = *bucket;
    while (text != NULL && memcmp(&text->key, key, sizeof(*key)) != 0)
        text = text->next;
    if (text == NULL && (text = calloc(1, sizeof(*text))) != NULL) {
        text->jit = jit_new_text(text);
        if (text->jit == NULL) {
            free(text);
            text = NULL;
        } else {
            text->key = *key;
            pthread_mutex_init(&text->users_lock, NULL);
            text->next = *bucket;
            *bucket = text;
            texts_count++;
        }
    }
    if (text != NULL)
        text->refs++;
    pthread_mutex_unlock(&texts_lock);
    return text;
}

// A file that is mapped to be written says by nothing what its code is: its times change
// when the host gets to it. What is run of one is each program's own, for good. Two files
// in one bit cost the second its sharing.
#define TEXT_WRITTEN_BITS (1u << 18)
static atomic_uchar texts_written[TEXT_WRITTEN_BITS / 8];

static uint32_t jit_text_written_bit(uint64_t dev, uint64_t ino) {
    return (uint32_t) (((ino ^ dev << 40) * 0x9E3779B97F4A7C15ull) >> 46);
}

void jit_text_file_written(uint64_t dev, uint64_t ino) {
    uint32_t bit = jit_text_written_bit(dev, ino);
    atomic_fetch_or_explicit(&texts_written[bit / 8], (unsigned char) (1u << bit % 8), memory_order_relaxed);
}

static bool jit_text_is_written(uint64_t dev, uint64_t ino) {
    uint32_t bit = jit_text_written_bit(dev, ino);
    return atomic_load_explicit(&texts_written[bit / 8], memory_order_relaxed) >> bit % 8 & 1;
}

// A page that is its file's own in this address space, and stays so until it is mapped
// again: what is written through an entry that is copy-on-write goes to another page.
static bool jit_text_page(const struct pt_entry *entry) {
    return entry != NULL && entry->data->host_file_known && entry->data->fd != NULL &&
        entry->data->data != NULL && !(entry->flags & (P_WRITE | P_SHARED));
}

// What the file's times and size say, for a key. By the descriptor the mapping has: the
// name may be another file's by now. A container's programs are all an overlay's, whose
// descriptor has the layer's.
static bool jit_text_stat(struct data *data, struct jit_text_key *key) {
    struct stat st;
    struct fd *fd = fd_retain(data->fd);
    for (struct fd *layer; (layer = overlay_fd_layers(fd)) != NULL; fd = layer)
        fd_close(fd);
    bool found = fd->real_fd >= 0 && fstat(fd->real_fd, &st) == 0 &&
        (uint64_t) st.st_dev == data->host_dev && (uint64_t) st.st_ino == data->host_ino;
    fd_close(fd);
    if (!found) {
        atomic_store_explicit(&data->text_refused, true, memory_order_relaxed);
        return false;
    }
    key->size = (uint64_t) st.st_size;
#if __APPLE__
    struct timespec m = st.st_mtimespec, c = st.st_ctimespec;
#else
    struct timespec m = st.st_mtim, c = st.st_ctim;
#endif
    key->mtime = m.tv_sec;
    key->mtime_ns = m.tv_nsec;
    key->ctime = c.tv_sec;
    key->ctime_ns = c.tv_nsec;
    return true;
}

// The run of pages around `page`, within [low, high). This is asked for every block that
// goes into no text, so whatever says no comes before the run is walked: a program has
// tens of thousands of pages. (Gitea in a container took three times as long to start.)
static bool jit_text_key_at(struct mem *mem, page_t page, page_t low, page_t high, struct jit_text_key *key) {
    struct pt_entry *entry = mem_pt(mem, page);
    if (!jit_text_page(entry))
        return false;
    struct data *data = entry->data;
    struct jit_text_key times = {0};
    if (atomic_load_explicit(&data->text_refused, memory_order_relaxed) ||
            jit_text_is_written(data->host_dev, data->host_ino) || !jit_text_stat(data, &times))
        return false;
    size_t offset = pt_offset(entry);
    unsigned prot = entry->flags & P_RWX;
#define SAME(at, off) (jit_text_page(entry = mem_pt(mem, (at))) && entry->data == data && \
        pt_offset(entry) == (off) && (entry->flags & P_RWX) == prot)
    page_t start = page, end = page + 1;
    while (start > low && offset >= (size_t) (page - start + 1) * PAGE_SIZE &&
            SAME(start - 1, offset - (size_t) (page - start + 1) * PAGE_SIZE))
        start--;
    while (end < high && SAME(end, offset + (size_t) (end - page) * PAGE_SIZE))
        end++;
#undef SAME
    *key = (struct jit_text_key) {
        .dev = data->host_dev, .ino = data->host_ino,
        .file_at = data->host_offset + offset - (size_t) (page - start) * PAGE_SIZE,
        .start = start, .pages = end - start,
        .abi = (uint64_t) current->abi, .prot = prot,
        .size = times.size, .mtime = times.mtime, .mtime_ns = times.mtime_ns,
        .ctime = times.ctime, .ctime_ns = times.ctime_ns,
    };
    return true;
}

static void jit_texts_replace(struct jit *jit, struct jit_texts *new) {
    struct jit_texts *old = atomic_load_explicit(&jit->texts, memory_order_relaxed);
    atomic_store_explicit(&jit->texts, new, memory_order_release);
    if (old != NULL) {
        old->next_old = jit->texts_old;
        jit->texts_old = old;
    }
}

// Start using the text `ip` is in, if it is in one. Returns whether it began to: then
// there may be a block. The caller holds the address space's lock for reading, as the run
// loop does, which keeps the pages as they are, and none of the jit's.
static bool jit_text_join(struct jit *jit, guest_addr_t ip) {
    struct jit_text_key key;
    if (!jit_text_enabled() || current == NULL || current->force_no_jit_cache ||
            atomic_load_explicit(&jit->fp_traps, memory_order_relaxed))
        return false;
    struct mem *mem = container_of(jit->mmu, struct mem, mmu);
    // Between those it uses already: a page that is the file's again was alone at first.
    page_t low = 0, high = mem->page_limit;
    lock(&jit->lock, 0);
    struct jit_texts *all = atomic_load_explicit(&jit->texts, memory_order_relaxed);
    if (all != NULL) {
        unsigned above = jit_texts_find(all, PAGE(ip));
        if (above > 0)
            low = all->at[above - 1].end;
        if (above < all->count)
            high = all->at[above].start;
    }
    unlock(&jit->lock);
    if (high <= PAGE(ip) || !jit_text_key_at(mem, PAGE(ip), low, high, &key))
        return false;
    struct jit_text_use *use = calloc(1, sizeof(*use));
    struct jit_text *text = use != NULL ? jit_text_get(&key) : NULL;
    if (text == NULL) {
        free(use);
        return false;
    }
    lock(&jit->lock, 0);
    struct jit_texts *old = atomic_load_explicit(&jit->texts, memory_order_relaxed);
    unsigned count = old != NULL ? old->count : 0;
    struct jit_texts *new = malloc(sizeof(*new) + (count + 1) * sizeof(new->at[0]));
    unsigned at = old != NULL ? jit_texts_find(old, (page_t) key.start) : 0;
    // A sibling thread came first, or the program unmasked an exception.
    if (new == NULL || (at < count && old->at[at].start < key.start + key.pages) ||
            atomic_load_explicit(&jit->fp_traps, memory_order_relaxed)) {
        unlock(&jit->lock);
        free(new);
        free(use);
        jit_text_put(text);
        return false;
    }
    *use = (struct jit_text_use) {
        .text = text, .user = jit,
        .start = (page_t) key.start, .end = (page_t) (key.start + key.pages),
    };
    pthread_mutex_lock(&text->users_lock);
    use->passed = atomic_load_explicit(&text->retired, memory_order_acquire);
    use->next = text->users;
    use->at = &text->users;
    if (use->next != NULL)
        use->next->at = &use->next;
    text->users = use;
    pthread_mutex_unlock(&text->users_lock);
    atomic_fetch_add_explicit(&texts_uses, 1, memory_order_relaxed);
    new->count = count + 1;
    for (unsigned i = 0; i < count; i++)
        new->at[i + (i >= at)] = old->at[i];
    new->at[at] = (struct jit_text_at) {use->start, use->end, use};
    jit_texts_replace(jit, new);
    unlock(&jit->lock);
    return true;
}

// Stop using those that have a page in [start, end). A thread that is in one leaves it
// at the next block that C looks up. Caller holds jit->lock.
static bool jit_texts_leave(struct jit *jit, page_t start, page_t end) {
    struct jit_texts *old = atomic_load_explicit(&jit->texts, memory_order_relaxed);
    if (old == NULL)
        return false;
    unsigned first = jit_texts_find(old, start), last = first;
    while (last < old->count && old->at[last].start < end)
        last++;
    if (first == last)
        return false;
    struct jit_texts *new = NULL;
    unsigned left = old->count - (last - first);
    if (left != 0) {
        new = malloc(sizeof(*new) + left * sizeof(new->at[0]));
        if (new == NULL) {  // no memory for the others: all of them, then
            first = 0;
            last = old->count;
        } else {
            new->count = left;
            memcpy(new->at, old->at, first * sizeof(new->at[0]));
            memcpy(new->at + first, old->at + last, (old->count - last) * sizeof(new->at[0]));
        }
    }
    jit_texts_replace(jit, new);
    // None of those blocks is out of date for the others, so nothing in one says that it
    // is for this program: whoever kept a pointer forgets it (jit_entry_scratch_refresh).
    jit_note_block_freed();
    for (unsigned i = first; i < last; i++) {
        old->at[i].use->next_left = jit->texts_left;
        __atomic_store_n(&jit->texts_left, old->at[i].use, __ATOMIC_RELAXED);
    }
    jit_invalidated(jit);
    return true;
}

void jit_texts_changed(struct jit *jit, page_t start, page_t end) {
    if (jit == NULL || atomic_load_explicit(&jit->texts, memory_order_relaxed) == NULL)
        return;
    lock(&jit->lock, 0);
    jit_texts_leave(jit, start, end);
    unlock(&jit->lock);
}

// No thread of `jit` is in translated code, and what each kept goes as it enters again
// (jit_block_free_generation). Caller holds the jetsam lock for writing, and jit->lock.
static void jit_texts_settle(struct jit *jit) {
    struct jit_texts *all = atomic_load_explicit(&jit->texts, memory_order_relaxed);
    bool news = jit->texts_left != NULL;
    for (unsigned i = 0; all != NULL && i < all->count; i++) {
        struct jit_text_use *use = all->at[i].use;
        unsigned long retired = atomic_load_explicit(&use->text->retired, memory_order_acquire);
        if (use->passed != retired) {
            pthread_mutex_lock(&use->text->users_lock);
            use->passed = retired;
            pthread_mutex_unlock(&use->text->users_lock);
            news = true;
        }
    }
    struct jit_text_use *use;
    while ((use = jit->texts_left) != NULL) {
        __atomic_store_n(&jit->texts_left, use->next_left, __ATOMIC_RELAXED);
        pthread_mutex_lock(&use->text->users_lock);
        *use->at = use->next;
        if (use->next != NULL)
            use->next->at = use->at;
        pthread_mutex_unlock(&use->text->users_lock);
        atomic_fetch_sub_explicit(&texts_uses, 1, memory_order_relaxed);
        jit_text_put(use->text);
        free(use);
    }
    struct jit_texts *old;
    while ((old = jit->texts_old) != NULL) {
        jit->texts_old = old->next_old;
        free(old);
    }
    if (news) {
        jit_note_block_freed();
        jit_invalidated(jit);
    }
}

// Has the file been written since its text was named?
static bool jit_text_stale(struct jit *jit, const struct jit_text_use *use) {
    const struct jit_text_key *key = &use->text->key;
    struct pt_entry *entry = mem_pt(container_of(jit->mmu, struct mem, mmu), use->start);
    struct jit_text_key now = *key;
    return !jit_text_page(entry) || jit_text_is_written(key->dev, key->ino) ||
        !jit_text_stat(entry->data, &now) || memcmp(&now, key, sizeof(now)) != 0;
}

// The program says that the code in [start, end) may have changed (arm64's IC IVAU,
// ppc64's icbi, riscv64's FENCE.I and its system call). In pages it has written itself
// that is the write's to see to, which took them out of any text. What is left is a file
// that was written: then the text goes by another name now. May run in translated code,
// with the locks that has.
void jit_texts_flushed(struct jit *jit, page_t start, page_t end) {
    if (atomic_load_explicit(&jit->texts, memory_order_relaxed) == NULL)
        return;
    bool left = false;
    lock(&jit->lock, 0);
    struct jit_texts *all = atomic_load_explicit(&jit->texts, memory_order_relaxed);
    for (unsigned i = all != NULL ? jit_texts_find(all, start) : 0;
            all != NULL && i < all->count && all->at[i].start < end; i++)
        if (jit_text_stale(jit, all->at[i].use))
            left |= jit_texts_leave(jit, all->at[i].use->start, all->at[i].use->end);
    unlock(&jit->lock);
    // This thread's block jumps on to others of the text.
    if (left)
        __atomic_store_n(current->cpu.poked_ptr, true, __ATOMIC_SEQ_CST);
}

// Has it uses whose blocks wait for its threads to have been out?
static bool jit_texts_behind(struct jit *jit) {
    if (atomic_load_explicit(&jit->texts, memory_order_relaxed) == NULL &&
            __atomic_load_n(&jit->texts_left, __ATOMIC_RELAXED) == NULL)
        return false;
    lock(&jit->lock, 0);
    bool behind = jit->texts_left != NULL;
    struct jit_texts *all = atomic_load_explicit(&jit->texts, memory_order_relaxed);
    for (unsigned i = 0; all != NULL && i < all->count && !behind; i++)
        behind = all->at[i].use->passed !=
            atomic_load_explicit(&all->at[i].use->text->retired, memory_order_relaxed);
    unlock(&jit->lock);
    return behind;
}

void jit_texts_catch_up(struct jit *jit) {
    if (jit_texts_behind(jit) && jit_idle_lock(jit)) {
        jit_texts_settle(jit);
        jit_idle_unlock(jit);
    }
}

// Every text there is, held. The caller puts each back, and frees the list.
static struct jit_text **jit_texts_all(unsigned *count) {
    pthread_mutex_lock(&texts_lock);
    struct jit_text **all = malloc((texts_count + 1) * sizeof(*all));
    *count = 0;
    for (unsigned b = 0; all != NULL && b < TEXT_BUCKETS; b++)
        for (struct jit_text *text = texts[b]; text != NULL; text = text->next) {
            text->refs++;
            all[(*count)++] = text;
        }
    pthread_mutex_unlock(&texts_lock);
    return all;
}

// What jit_idle.c does to a program's blocks, to those that programs share: for `over`
// as jit_age_blocks does it, else all of a text whose users have not run for `ticks`.
size_t jit_texts_pass(bool over, size_t least, unsigned keep, unsigned oldest,
        unsigned long long by_age[], unsigned ticks) {
    size_t freed = 0;
    unsigned count;
    struct jit_text **all = jit_texts_all(&count);
    for (unsigned i = 0; i < count; i++) {
        struct jit_text *text = all[i];
        if (over) {
            if (jit_bytes(text->jit) >= least)
                freed += jit_age_blocks(text->jit, keep, oldest, by_age);
        } else {
            bool idle = true;
            pthread_mutex_lock(&text->users_lock);
            for (struct jit_text_use *use = text->users; use != NULL && idle; use = use->next)
                idle = use->user->idle_ticks >= ticks;
            pthread_mutex_unlock(&text->users_lock);
            if (idle)
                freed += jit_drop_blocks(text->jit);
        }
        jit_text_put(text);
    }
    free(all);
    return freed;
}

// Free what was retired, where every user's threads have been out since.
void jit_texts_free_retired(void) {
    unsigned count;
    struct jit_text **all = jit_texts_all(&count);
    for (unsigned i = 0; i < count; i++) {
        struct jit_text *text = all[i];
        lock(&text->jit->lock, 0);
        bool out = text->jit->jetsam != NULL || text->jit->hash_old != NULL;
        unsigned long retired = atomic_load_explicit(&text->retired, memory_order_relaxed);
        pthread_mutex_lock(&text->users_lock);
        for (struct jit_text_use *use = text->users; use != NULL && out; use = use->next)
            out = use->passed == retired;
        pthread_mutex_unlock(&text->users_lock);
        if (out)
            jit_free_jetsam(text->jit);
        unlock(&text->jit->lock);
        jit_text_put(text);
    }
    free(all);
}

void jit_texts_get(struct jit_texts_stats *stats) {
    *stats = (struct jit_texts_stats) {.on = jit_text_enabled(), .uses = atomic_load_explicit(&texts_uses, memory_order_relaxed)};
    pthread_mutex_lock(&texts_lock);
    stats->texts = texts_count;
    for (unsigned b = 0; b < TEXT_BUCKETS; b++)
        for (struct jit_text *text = texts[b]; text != NULL; text = text->next)
            stats->bytes += jit_bytes(text->jit);
    pthread_mutex_unlock(&texts_lock);
}
