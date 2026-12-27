// See fake-cache.h.
//
// Lookups take no lock and write nothing, so threads asking about the same
// paths (every open asks about "/", "/usr", ...) do not pass a cache line
// around. They read under two version counts, as a seqlock's readers do: the
// cache's (`seq`, odd while the stamp and what a commit changed are being
// replaced) and that of the set the answer is in. A count that moved is a miss.

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "debug.h"
#include "fs/fake-cache.h"
#include "fs/fake-db.h"

#define STAMP_WORDS 6
#define WAYS 5
// 2 MiB for each of the two tables, touched as they fill, and up to 8 on a
// filesystem with more files. Past that the least of them are asked about again.
#define MIN_SETS 16384u
#define MAX_SETS 65536u
#define SET_LOCKS 64u
#define LINE 128
// WALINDEX_PGSZ. The -shm file is mapped in pieces of this size, by every
// connection to a database alike.
#define SHM_REGION 32768

// Of a path: its hash (two words), and its inode or 0 in the tag. Of an inode:
// its stat (two words), and itself in the tag. The tag's low half is the
// generation of the cache the entry belongs to; 0 is empty. Inode numbers fit
// the other half (fake-db.c's fakefs_inode_namespace_needs_compaction).
struct entry {
    _Atomic uint64_t word[2];
    _Atomic uint64_t tag;
};
struct answer {
    uint64_t word[2];
    uint64_t tag;
};
static uint64_t tag_make(uint64_t inode, uint32_t generation) {
    return inode << 32 | generation;
}
static uint64_t tag_inode(uint64_t tag) {
    return tag >> 32;
}
static uint32_t tag_generation(uint64_t tag) {
    return (uint32_t) tag;
}

struct set {
    _Atomic uint32_t version;
    uint32_t next;          // the entry to replace, under the set's lock
    struct entry entry[WAYS];
} __attribute__((aligned(LINE)));
_Static_assert(sizeof(struct set) == LINE, "a set is a cache line");
_Static_assert(sizeof(struct ish_stat) == 2 * sizeof(uint64_t), "a stat is two words");

// The kinds of attribute go in the half of the stat's mode that no mode uses.
#define XATTRS_KNOWN 0x10000u
#define XATTRS_SHIFT 17
#define MODE_MASK 0xffffu

struct fakefs_cache {
    const _Atomic uint64_t *header;     // two copies of it, in SQLite's mapping
    uint64_t hash_key[2];
    struct set *paths, *inodes;
    uint32_t sets;          // in each, a power of two
    void *memory;
    bool check;
    // Read by every lookup, written by commits and resets.
    _Atomic uint64_t seq __attribute__((aligned(LINE)));
    _Atomic uint32_t generation;
    _Atomic uint64_t stamp[STAMP_WORDS];
    // Serializes the writers of those.
    pthread_mutex_t lock __attribute__((aligned(LINE)));
    // Commits of this process between their COMMIT and the new stamp: the header
    // is about to be accounted for, so nobody drops the cache over it.
    atomic_uint committing;
    pthread_mutex_t set_lock[SET_LOCKS];
};

// ------------------------------------------------------------------- hashing

// SipHash-2-4 with a 128-bit result, keyed at random for each cache. The paths
// themselves are not kept, so two with one hash would be one file: with a key
// no guest can learn, 128 bits put that out of reach by chance or by design.
#define ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND do { \
    v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
    v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32); \
} while (0)

struct fakefs_path_key fakefs_cache_key(const struct fakefs_cache *cache, const char *path) {
    uint64_t k0 = cache->hash_key[0], k1 = cache->hash_key[1];
    uint64_t v0 = k0 ^ 0x736f6d6570736575, v1 = k1 ^ 0x646f72616e646f6d ^ 0xee;
    uint64_t v2 = k0 ^ 0x6c7967656e657261, v3 = k1 ^ 0x7465646279746573;
    size_t len = strlen(path), left = len;
    uint64_t m;
    for (; left >= 8; path += 8, left -= 8) {
        memcpy(&m, path, 8);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
    }
    m = 0;
    memcpy(&m, path, left);
    m |= (uint64_t) len << 56;
    v3 ^= m;
    SIPROUND; SIPROUND;
    v0 ^= m;
    struct fakefs_path_key key;
    v2 ^= 0xee;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    key.hash[0] = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xdd;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    key.hash[1] = v0 ^ v1 ^ v2 ^ v3;
    return key;
}

// --------------------------------------------------------------- the header

static void header_load(const _Atomic uint64_t *from, struct fakefs_stamp *stamp) {
    for (int i = 0; i < STAMP_WORDS; i++)
        stamp->word[i] = atomic_load_explicit(&from[i], memory_order_relaxed);
}

// SQLite writes the second copy, then the first, so two that agree are whole.
bool fakefs_cache_stamp(const struct fakefs_cache *cache, struct fakefs_stamp *stamp) {
    struct fakefs_stamp second;
    header_load(cache->header, stamp);
    atomic_thread_fence(memory_order_acquire);
    header_load(cache->header + STAMP_WORDS, &second);
    return fakefs_stamp_same(stamp, &second);
}

// The header's count of commits.
static uint32_t stamp_commits(const struct fakefs_stamp *stamp) {
    uint32_t commits;
    memcpy(&commits, (const char *) stamp->word + 8, sizeof(commits));
    return commits;
}

static bool cache_stamped(const struct fakefs_cache *cache, const struct fakefs_stamp *stamp) {
    for (int i = 0; i < STAMP_WORDS; i++)
        if (atomic_load_explicit(&cache->stamp[i], memory_order_relaxed) != stamp->word[i])
            return false;
    return true;
}

// ------------------------------------------------------------------- lookup

struct reading {
    uint64_t seq;
    uint32_t generation;
};

// Everything between these two is of one moment: that of the header compared
// here, if the second says so.
static bool read_begin(const struct fakefs_cache *cache, struct reading *reading) {
    reading->seq = atomic_load_explicit(&cache->seq, memory_order_acquire);
    if (reading->seq & 1)
        return false;
    reading->generation = atomic_load_explicit(&cache->generation, memory_order_relaxed);
    struct fakefs_stamp now;
    header_load(cache->header, &now);
    return cache_stamped(cache, &now);
}

static bool read_end(const struct fakefs_cache *cache, const struct reading *reading) {
    atomic_thread_fence(memory_order_acquire);
    return atomic_load_explicit(&cache->seq, memory_order_relaxed) == reading->seq;
}

static struct set *path_set(const struct fakefs_cache *cache, const struct fakefs_path_key *key) {
    return &cache->paths[key->hash[0] & (cache->sets - 1)];
}
static struct set *inode_set(const struct fakefs_cache *cache, uint64_t inode) {
    return &cache->inodes[inode & (cache->sets - 1)];
}

// Whether an entry is of this path, or, with none given, of this inode.
static bool answer_is(const struct answer *entry, const struct fakefs_path_key *path, uint64_t inode) {
    return path != NULL ? entry->word[0] == path->hash[0] && entry->word[1] == path->hash[1] :
                          tag_inode(entry->tag) == inode;
}

static struct answer entry_load(struct entry *entry) {
    return (struct answer) {
        .word = {atomic_load_explicit(&entry->word[0], memory_order_relaxed),
                 atomic_load_explicit(&entry->word[1], memory_order_relaxed)},
        .tag = atomic_load_explicit(&entry->tag, memory_order_relaxed),
    };
}

static bool set_find(struct set *set, uint32_t generation, const struct fakefs_path_key *path, uint64_t inode,
                     struct answer *answer) {
    uint32_t version = atomic_load_explicit(&set->version, memory_order_acquire);
    if (version & 1)
        return false;
    for (int way = 0; way < WAYS; way++) {
        *answer = entry_load(&set->entry[way]);
        if (tag_generation(answer->tag) != generation || !answer_is(answer, path, inode))
            continue;
        atomic_thread_fence(memory_order_acquire);
        return atomic_load_explicit(&set->version, memory_order_relaxed) == version;
    }
    return false;
}

static struct ish_stat answer_stat(const struct answer *answer) {
    struct ish_stat stat;
    memcpy(&stat, answer->word, sizeof(stat));
    return stat;
}

enum fakefs_cache_answer fakefs_cache_path(struct fakefs_cache *cache, const struct fakefs_path_key *key,
                                           uint64_t *inode, struct ish_stat *stat) {
    struct reading reading;
    struct answer path, of_inode;
    if (!read_begin(cache, &reading) || !set_find(path_set(cache, key), reading.generation, key, 0, &path))
        return FAKEFS_CACHE_MISS;
    uint64_t found = tag_inode(path.tag);
    if (found != 0 && stat != NULL &&
            !set_find(inode_set(cache, found), reading.generation, NULL, found, &of_inode))
        return FAKEFS_CACHE_MISS;
    if (!read_end(cache, &reading))
        return FAKEFS_CACHE_MISS;
    if (found == 0)
        return FAKEFS_CACHE_NONE;
    if (inode != NULL)
        *inode = found;
    if (stat != NULL) {
        *stat = answer_stat(&of_inode);
        stat->mode &= MODE_MASK;
    }
    return FAKEFS_CACHE_FOUND;
}

static bool inode_find(struct fakefs_cache *cache, uint64_t inode, struct ish_stat *stat) {
    struct reading reading;
    struct answer answer;
    if (!read_begin(cache, &reading) ||
            !set_find(inode_set(cache, inode), reading.generation, NULL, inode, &answer) ||
            !read_end(cache, &reading))
        return false;
    *stat = answer_stat(&answer);
    return true;
}

bool fakefs_cache_inode(struct fakefs_cache *cache, uint64_t inode, struct ish_stat *stat) {
    struct ish_stat found;
    if (!inode_find(cache, inode, &found))
        return false;
    *stat = found;
    stat->mode &= MODE_MASK;
    return true;
}

bool fakefs_cache_xattrs(struct fakefs_cache *cache, uint64_t inode, unsigned *kinds) {
    struct ish_stat found;
    if (!inode_find(cache, inode, &found) || !(found.mode & XATTRS_KNOWN))
        return false;
    *kinds = found.mode >> XATTRS_SHIFT;
    return true;
}

// ------------------------------------------------------------------ changes

// Around a change of the stamp and generation, under cache->lock.
static void change_begin(struct fakefs_cache *cache) {
    atomic_fetch_add_explicit(&cache->seq, 1, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
}
static void change_end(struct fakefs_cache *cache, const struct fakefs_stamp *stamp) {
    for (int i = 0; i < STAMP_WORDS; i++)
        atomic_store_explicit(&cache->stamp[i], stamp->word[i], memory_order_relaxed);
    atomic_fetch_add_explicit(&cache->seq, 1, memory_order_release);
}

static pthread_mutex_t *set_mutex(struct fakefs_cache *cache, const struct set *set) {
    return &cache->set_lock[(size_t) (set - cache->paths) % SET_LOCKS];
}

static void set_change_begin(struct set *set) {
    atomic_fetch_add_explicit(&set->version, 1, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
}
static void set_change_end(struct set *set) {
    atomic_fetch_add_explicit(&set->version, 1, memory_order_release);
}

static void set_drop(struct fakefs_cache *cache, struct set *set, const struct fakefs_path_key *path, uint64_t inode) {
    pthread_mutex_t *mutex = set_mutex(cache, set);
    pthread_mutex_lock(mutex);
    set_change_begin(set);
    for (int way = 0; way < WAYS; way++) {
        struct answer entry = entry_load(&set->entry[way]);
        if (answer_is(&entry, path, inode))
            atomic_store_explicit(&set->entry[way].tag, 0, memory_order_relaxed);
    }
    set_change_end(set);
    pthread_mutex_unlock(mutex);
}

// The next generation makes every entry one of the past. When the numbers have
// gone round, the entries go as well, or some would be of the present again.
static void drop_everything(struct fakefs_cache *cache, const struct fakefs_stamp *stamp) {
    change_begin(cache);
    uint32_t next = atomic_load_explicit(&cache->generation, memory_order_relaxed) + 1;
    if (next == 0) {
        for (uint32_t i = 0; i < 2 * cache->sets; i++) {
            struct set *set = &cache->paths[i];
            pthread_mutex_t *mutex = set_mutex(cache, set);
            pthread_mutex_lock(mutex);
            set_change_begin(set);
            for (int way = 0; way < WAYS; way++)
                atomic_store_explicit(&set->entry[way].tag, 0, memory_order_relaxed);
            set_change_end(set);
            pthread_mutex_unlock(mutex);
        }
        next = 1;
    }
    atomic_store_explicit(&cache->generation, next, memory_order_relaxed);
    change_end(cache, stamp);
}

// Makes the cache one of the database `before` stands for, dropping what it has
// if that is of another. False if it cannot be, now.
static bool cache_bring_to(struct fakefs_cache *cache, const struct fakefs_stamp *before) {
    struct fakefs_stamp now;
    if (!fakefs_cache_stamp(cache, &now) || !fakefs_stamp_same(&now, before))
        return false;
    // What this sees of a change being made may be mixed, and set_put looks again.
    if (cache_stamped(cache, before))
        return true;
    if (atomic_load(&cache->committing) != 0)
        return false;
    bool brought = false;
    pthread_mutex_lock(&cache->lock);
    if (cache_stamped(cache, before)) {
        brought = true;
    } else if (atomic_load(&cache->committing) == 0 &&
            fakefs_cache_stamp(cache, &now) && fakefs_stamp_same(&now, before)) {
        drop_everything(cache, before);
        brought = true;
    }
    pthread_mutex_unlock(&cache->lock);
    return brought;
}

// Whether what the database said when it was `before` is still so, and the
// generation it goes under. With the set's mutex: a commit that changes one of
// its entries makes `seq` odd and then takes that mutex to drop it. So either it
// has yet to come here, and will drop what is put now, or it shows here.
static bool still_so(struct fakefs_cache *cache, const struct fakefs_stamp *before, uint32_t *generation) {
    uint64_t seq = atomic_load_explicit(&cache->seq, memory_order_acquire);
    *generation = atomic_load_explicit(&cache->generation, memory_order_relaxed);
    bool same = (seq & 1) == 0 && cache_stamped(cache, before);
    atomic_thread_fence(memory_order_acquire);
    return same && atomic_load_explicit(&cache->seq, memory_order_relaxed) == seq;
}

static void entry_store(struct set *set, int way, const struct answer *answer) {
    set_change_begin(set);
    atomic_store_explicit(&set->entry[way].word[0], answer->word[0], memory_order_relaxed);
    atomic_store_explicit(&set->entry[way].word[1], answer->word[1], memory_order_relaxed);
    atomic_store_explicit(&set->entry[way].tag, answer->tag, memory_order_relaxed);
    set_change_end(set);
}

static void set_put(struct fakefs_cache *cache, struct set *set, const struct fakefs_stamp *before,
                    const struct fakefs_path_key *path, uint64_t inode, const uint64_t words[2]) {
    if (inode > UINT32_MAX || !cache_bring_to(cache, before))
        return;
    pthread_mutex_t *mutex = set_mutex(cache, set);
    pthread_mutex_lock(mutex);
    uint32_t generation;
    if (still_so(cache, before, &generation)) {
        int way = -1, old = -1;
        for (int i = 0; i < WAYS && way < 0; i++) {
            struct answer entry = entry_load(&set->entry[i]);
            if (tag_generation(entry.tag) != generation)
                old = i;
            else if (answer_is(&entry, path, inode))
                way = i;
        }
        if (way < 0)
            way = old >= 0 ? old : (int) (set->next++ % WAYS);
        entry_store(set, way, &(struct answer) {.word = {words[0], words[1]}, .tag = tag_make(inode, generation)});
    }
    pthread_mutex_unlock(mutex);
}

void fakefs_cache_put_path(struct fakefs_cache *cache, const struct fakefs_stamp *before,
                           const struct fakefs_path_key *key, uint64_t inode) {
    set_put(cache, path_set(cache, key), before, key, inode, key->hash);
}

void fakefs_cache_put_inode(struct fakefs_cache *cache, const struct fakefs_stamp *before,
                            uint64_t inode, const struct ish_stat *stat) {
    if (stat->mode > MODE_MASK)
        return;
    uint64_t words[2];
    memcpy(words, stat, sizeof(*stat));
    set_put(cache, inode_set(cache, inode), before, NULL, inode, words);
}

void fakefs_cache_put_xattrs(struct fakefs_cache *cache, const struct fakefs_stamp *before,
                             uint64_t inode, unsigned kinds) {
    if (!cache_bring_to(cache, before))
        return;
    struct set *set = inode_set(cache, inode);
    pthread_mutex_t *mutex = set_mutex(cache, set);
    pthread_mutex_lock(mutex);
    uint32_t generation;
    if (still_so(cache, before, &generation)) {
        for (int way = 0; way < WAYS; way++) {
            struct answer entry = entry_load(&set->entry[way]);
            if (tag_generation(entry.tag) != generation || !answer_is(&entry, NULL, inode))
                continue;
            struct ish_stat stat = answer_stat(&entry);
            stat.mode = (stat.mode & MODE_MASK) | XATTRS_KNOWN | kinds << XATTRS_SHIFT;
            memcpy(entry.word, &stat, sizeof(stat));
            entry_store(set, way, &entry);
            break;
        }
    }
    pthread_mutex_unlock(mutex);
}

// ------------------------------------------------- this process's own commits

void fakefs_cache_write_begin(struct fakefs_cache_write *write, struct fakefs_cache *cache, sqlite3 *db) {
    write->cache = cache;
    if (cache == NULL)
        return;
    write->db = db;
    write->changes_before = sqlite3_total_changes(db);
    write->count = 0;
    write->everything = !fakefs_cache_stamp(cache, &write->before);
}

static void changed(struct fakefs_cache_write *write, struct fakefs_changed what) {
    if (write->count == sizeof(write->changed) / sizeof(write->changed[0]))
        write->everything = true;
    else
        write->changed[write->count++] = what;
}

void fakefs_cache_changed_path(struct fakefs_cache_write *write, const char *path) {
    if (write->cache != NULL && !write->everything)
        changed(write, (struct fakefs_changed) {.path = true, .key = fakefs_cache_key(write->cache, path)});
}

void fakefs_cache_changed_inode(struct fakefs_cache_write *write, uint64_t inode) {
    if (write->cache != NULL && !write->everything)
        changed(write, (struct fakefs_changed) {.key = {{inode}}});
}

void fakefs_cache_changed_all(struct fakefs_cache_write *write) {
    write->everything = true;
}

void fakefs_cache_commit_begin(struct fakefs_cache_write *write) {
    if (write->cache != NULL)
        atomic_fetch_add(&write->cache->committing, 1);
}

void fakefs_cache_commit_end(struct fakefs_cache_write *write, bool committed) {
    struct fakefs_cache *cache = write->cache;
    if (cache == NULL)
        return;
    write->cache = NULL;
    // A transaction that changed no row commits nothing, and the header stays.
    if (committed && sqlite3_total_changes(write->db) != write->changes_before) {
        pthread_mutex_lock(&cache->lock);
        // Nobody could write between `before` and this commit. If the header has
        // counted one since, that was it; if more, someone wrote after it.
        struct fakefs_stamp now;
        bool whole = fakefs_cache_stamp(cache, &now);
        if (whole && !write->everything && cache_stamped(cache, &write->before) &&
                stamp_commits(&now) == stamp_commits(&write->before) + 1) {
            change_begin(cache);
            for (unsigned i = 0; i < write->count; i++) {
                const struct fakefs_changed *what = &write->changed[i];
                if (what->path)
                    set_drop(cache, path_set(cache, &what->key), &what->key, 0);
                else
                    set_drop(cache, inode_set(cache, what->key.hash[0]), NULL, what->key.hash[0]);
            }
            change_end(cache, &now);
        } else if (whole) {
            drop_everything(cache, &now);
        }
        // Otherwise the stamp is no longer the header, which is enough.
        pthread_mutex_unlock(&cache->lock);
    }
    atomic_fetch_sub(&cache->committing, 1);
}

// -------------------------------------------------------------------- set-up

static void random_key(uint64_t key[2]) {
#ifdef __APPLE__
    arc4random_buf(key, 16);
#else
    if (getentropy(key, 16) != 0)
        key[0] = key[1] = 0;
#endif
}

struct fakefs_cache *fakefs_cache_new(sqlite3 *db, uint64_t paths) {
    const char *knob = getenv("ISH_FAKEFS_CACHE");
    if (knob != NULL && strcmp(knob, "0") == 0)
        return NULL;

    // SQLite's own mapping of the header, through its own file methods. Opening
    // the -shm file here would not do: closing a descriptor of it drops every
    // lock this process has on it, SQLite's included.
    sqlite3_file *file = NULL;
    void volatile *header = NULL;
    if (sqlite3_file_control(db, "main", SQLITE_FCNTL_FILE_POINTER, &file) != SQLITE_OK ||
            file == NULL || file->pMethods == NULL || file->pMethods->iVersion < 2 ||
            file->pMethods->xShmMap == NULL ||
            file->pMethods->xShmMap(file, 0, SHM_REGION, 0, &header) != SQLITE_OK || header == NULL)
        return NULL;

    struct fakefs_cache *cache = NULL;
    if (posix_memalign((void **) &cache, LINE, sizeof(*cache)) != 0)
        return NULL;
    memset(cache, 0, sizeof(*cache));
    cache->header = (const _Atomic uint64_t *) (uintptr_t) header;
    // Half full with all of them, so that few sets have more than they hold.
    cache->sets = MIN_SETS;
    while (cache->sets < MAX_SETS && (uint64_t) cache->sets * WAYS / 2 < paths)
        cache->sets *= 2;
    // calloc, for pages that take no memory until they are used.
    cache->memory = calloc(2 * (size_t) cache->sets + 1, sizeof(struct set));
    random_key(cache->hash_key);
    if (cache->memory == NULL || cache->hash_key[0] == 0) {
        free(cache->memory);
        free(cache);
        return NULL;
    }
    cache->paths = (struct set *) (((uintptr_t) cache->memory + LINE - 1) & ~(uintptr_t) (LINE - 1));
    cache->inodes = cache->paths + cache->sets;
    cache->check = knob != NULL && strcmp(knob, "check") == 0;
    // Two before the numbers go round, so that this is not left for a day when
    // nobody is looking.
    atomic_init(&cache->generation, UINT32_MAX - 1);
    pthread_mutex_init(&cache->lock, NULL);
    for (unsigned i = 0; i < SET_LOCKS; i++)
        pthread_mutex_init(&cache->set_lock[i], NULL);
    // The stamp is all zeroes, which no header is (its first field is the
    // format's version), so the first answer put in brings the cache to life.
    return cache;
}

void fakefs_cache_free(struct fakefs_cache *cache) {
    if (cache == NULL)
        return;
    pthread_mutex_destroy(&cache->lock);
    for (unsigned i = 0; i < SET_LOCKS; i++)
        pthread_mutex_destroy(&cache->set_lock[i]);
    free(cache->memory);
    free(cache);
}

bool fakefs_cache_checked(const struct fakefs_cache *cache) {
    return cache->check;
}
