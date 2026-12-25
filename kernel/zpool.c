// The compressed-page pool. See kernel/zpool.h for why it exists and what the
// size-class design costs.
//
// STRUCTURE. One free list per size class, threaded through the free entries
// themselves so an empty pool costs nothing per entry. A slab is one
// ZPOOL_PAGE_SIZE block carved into equal entries of its class's size; slabs
// live in a growable table so a handle can name one by index rather than by
// pointer, which keeps handles stable and 64-bit.
//
// HANDLE ENCODING, and it is deliberately not a pointer:
//
//     bits 63..24  slab index      (40 bits -- 2^40 slabs is far past the cap)
//     bits 23..14  entry index     (10 bits -- at most 64 entries per slab, so
//                                   1024 is ample headroom)
//     bits 13..0   stored size     (14 bits -- 0..16383, and object_max itself
//                                   is impossible because that size is refused)
//
// The size field is 14 bits rather than 12 because the pager stores FRAMES, and
// a frame is mem_frame_size() -- 16 KiB on Apple Silicon, not 4 KiB. Sizing it
// for a guest page would have silently truncated every frame handle on the
// hardware this feature is for.
//
// A handle is therefore self-describing: freeing or loading needs no side
// table, and a zeroed page-table entry reads as ZPOOL_HANDLE_NONE. The +1 on
// the slab index is what makes an all-zero handle mean "nothing", so that
// sentinel does not cost a real slab.
//
// GIVING MEMORY BACK. A slab whose last entry goes belongs to no class any
// more: it waits on a short list of empty slabs that any class may take, and
// past ZPOOL_EMPTY_KEEP of those its memory goes back to the host. Its index is
// kept for the next slab, so the table never outgrows the most slabs the pool
// has held at once. Slabs were once kept for good, and a pool that had filled
// stayed full, and resident, with nothing in it.
//
// Slabs are mapped rather than malloc'd because the point is phys_footprint:
// munmap takes the pages out of it at once, and free() promises nothing.
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "kernel/zpool.h"

struct zpool_slab {
    uint8_t *mem;             // NULL once given back; the index awaits reuse
    uint16_t class_index;     // 0-based: entry size is (class_index+1)*GRANULE
    uint16_t entries;
    uint16_t used;
    uint16_t free_head;       // entry index, or ZPOOL_NO_ENTRY
    // Links in whichever list the slab is on: its class's partial list, the
    // empty list, or (next only) the unused indices. Slab index + 1, or 0.
    uint32_t next, prev;
};

#define ZPOOL_NO_ENTRY 0xFFFF
// Empty slabs kept mapped, so that a pool working near a steady size does not
// map and unmap one per frame. 1 MiB at a 16 KiB frame.
#define ZPOOL_EMPTY_KEEP 64

struct zpool {
    struct zpool_slab *slabs;
    size_t object_max;        // slab size, and the ceiling on a stored object
    uint16_t classes;         // object_max / ZPOOL_GRANULE
    uint32_t slab_count;
    uint32_t slab_capacity;
    // Head of each class's partial-slab list: slab index + 1, or 0.
    uint32_t partial[ZPOOL_CLASSES];
    uint32_t empty;           // mapped slabs with nothing in them
    uint32_t empty_count;
    uint32_t unused;          // indices whose slab was given back
    uint64_t max_bytes;
    struct zpool_stats stats;
};

static size_t class_entry_size(uint16_t class_index) {
    return ((size_t) class_index + 1) * ZPOOL_GRANULE;
}

static uint8_t *entry_ptr(struct zpool_slab *slab, uint16_t entry) {
    return slab->mem + (size_t) entry * class_entry_size(slab->class_index);
}

struct zpool *zpool_create(uint64_t max_bytes, size_t object_max) {
    // A ceiling that is not a whole number of granules, or larger than the
    // class table, would index past `partial` -- refuse rather than clamp, so a
    // caller passing a frame size this build cannot serve finds out here.
    if (object_max == 0 || object_max > ZPOOL_OBJECT_MAX ||
            object_max % ZPOOL_GRANULE != 0)
        return NULL;
    struct zpool *pool = calloc(1, sizeof *pool);
    if (pool == NULL)
        return NULL;
    pool->max_bytes = max_bytes;
    pool->object_max = object_max;
    pool->classes = (uint16_t) (object_max / ZPOOL_GRANULE);
    return pool;
}

void zpool_destroy(struct zpool *pool) {
    if (pool == NULL)
        return;
    for (uint32_t i = 0; i < pool->slab_count; i++)
        if (pool->slabs[i].mem != NULL)
            munmap(pool->slabs[i].mem, pool->object_max);
    free(pool->slabs);
    free(pool);
}

static void list_push(struct zpool *pool, uint32_t *head, uint32_t idx) {
    struct zpool_slab *slab = &pool->slabs[idx];
    slab->prev = 0;
    slab->next = *head;
    if (*head != 0)
        pool->slabs[*head - 1].prev = idx + 1;
    *head = idx + 1;
}

static void list_remove(struct zpool *pool, uint32_t *head, uint32_t idx) {
    struct zpool_slab *slab = &pool->slabs[idx];
    if (slab->prev != 0)
        pool->slabs[slab->prev - 1].next = slab->next;
    else
        *head = slab->next;
    if (slab->next != 0)
        pool->slabs[slab->next - 1].prev = slab->prev;
    slab->next = slab->prev = 0;
}

// Map a slab that belongs to no class yet and return its index, or UINT32_MAX.
static uint32_t slab_map(struct zpool *pool) {
    if (pool->max_bytes != 0 &&
            pool->stats.pool_bytes + pool->object_max > pool->max_bytes) {
        pool->stats.full = true;
        return UINT32_MAX;
    }

    if (pool->unused == 0 && pool->slab_count == pool->slab_capacity) {
        uint32_t want = pool->slab_capacity == 0 ? 16 : pool->slab_capacity * 2;
        struct zpool_slab *grown = realloc(pool->slabs, (size_t) want * sizeof *grown);
        if (grown == NULL)
            return UINT32_MAX;
        pool->slabs = grown;
        pool->slab_capacity = want;
    }

    uint8_t *mem = mmap(NULL, pool->object_max, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        return UINT32_MAX;

    uint32_t idx;
    if (pool->unused != 0) {
        idx = pool->unused - 1;
        pool->unused = pool->slabs[idx].next;
    } else {
        idx = pool->slab_count++;
    }
    pool->slabs[idx] = (struct zpool_slab) { .mem = mem };
    pool->stats.pool_bytes += pool->object_max;
    pool->stats.slabs++;
    return idx;
}

// Give an empty slab's memory back. `entries` goes to 0 with it, which is what
// makes handle_decode refuse a handle that still names this index.
static void slab_unmap(struct zpool *pool, uint32_t idx) {
    struct zpool_slab *slab = &pool->slabs[idx];
    munmap(slab->mem, pool->object_max);
    *slab = (struct zpool_slab) { .next = pool->unused };
    pool->unused = idx + 1;
    pool->stats.pool_bytes -= pool->object_max;
    pool->stats.slabs--;
}

// Cut a slab for `class_index`, an empty one if there is one, and return its
// index, or UINT32_MAX.
static uint32_t slab_new(struct zpool *pool, uint16_t class_index) {
    uint32_t idx;
    if (pool->empty != 0) {
        idx = pool->empty - 1;
        list_remove(pool, &pool->empty, idx);
        pool->empty_count--;
    } else {
        idx = slab_map(pool);
        if (idx == UINT32_MAX)
            return UINT32_MAX;
    }

    struct zpool_slab *slab = &pool->slabs[idx];
    slab->class_index = class_index;
    slab->entries = (uint16_t) (pool->object_max / class_entry_size(class_index));
    slab->used = 0;
    slab->free_head = 0;
    list_push(pool, &pool->partial[class_index], idx);

    // Thread the free list through the entries themselves: each free entry
    // holds the index of the next one. Every class is at least GRANULE bytes,
    // so there is always room for the uint16_t.
    for (uint16_t e = 0; e < slab->entries; e++) {
        uint16_t next = (uint16_t) (e + 1 == slab->entries ? ZPOOL_NO_ENTRY : e + 1);
        memcpy(entry_ptr(slab, e), &next, sizeof next);
    }
    return idx;
}

zpool_handle_t zpool_store(struct zpool *pool, const void *data, size_t size) {
    // An object that needs the whole ceiling or more saves nothing and cannot
    // be encoded. The caller stores those raw.
    if (pool == NULL || size == 0 || size >= pool->object_max) {
        if (pool != NULL)
            pool->stats.store_failures++;
        return ZPOOL_HANDLE_NONE;
    }

    uint16_t class_index = (uint16_t) ((size + ZPOOL_GRANULE - 1) / ZPOOL_GRANULE - 1);
    uint32_t idx;
    if (pool->partial[class_index] != 0) {
        idx = pool->partial[class_index] - 1;
    } else {
        idx = slab_new(pool, class_index);
        if (idx == UINT32_MAX) {
            pool->stats.store_failures++;
            return ZPOOL_HANDLE_NONE;
        }
    }

    struct zpool_slab *slab = &pool->slabs[idx];
    uint16_t entry = slab->free_head;
    uint16_t next;
    memcpy(&next, entry_ptr(slab, entry), sizeof next);
    slab->free_head = next;
    slab->used++;
    if (slab->free_head == ZPOOL_NO_ENTRY)
        list_remove(pool, &pool->partial[class_index], idx);

    memcpy(entry_ptr(slab, entry), data, size);

    pool->stats.objects++;
    pool->stats.stored_bytes += size;
    pool->stats.stores++;

    return ((zpool_handle_t) (idx + 1) << 24) |
           ((zpool_handle_t) entry << 14) |
           (zpool_handle_t) size;
}

// Decode, and validate hard enough that a corrupt handle cannot be turned into
// an out-of-bounds access. A page-table entry is guest-adjacent state, so a bad
// value here has to be an error rather than a memcpy from nowhere.
static bool handle_decode(struct zpool *pool, zpool_handle_t handle,
                          struct zpool_slab **slab_out, uint16_t *entry_out,
                          size_t *size_out) {
    if (pool == NULL || handle == ZPOOL_HANDLE_NONE)
        return false;
    uint64_t slab_id = handle >> 24;
    uint16_t entry = (uint16_t) ((handle >> 14) & 0x3FF);
    size_t size = (size_t) (handle & 0x3FFF);
    if (slab_id == 0 || slab_id > pool->slab_count || size == 0)
        return false;
    struct zpool_slab *slab = &pool->slabs[slab_id - 1];
    if (entry >= slab->entries)
        return false;
    if (size > class_entry_size(slab->class_index))
        return false;
    *slab_out = slab;
    *entry_out = entry;
    *size_out = size;
    return true;
}

bool zpool_load(struct zpool *pool, zpool_handle_t handle,
                void *out, size_t out_size, size_t *size_out) {
    struct zpool_slab *slab;
    uint16_t entry;
    size_t size;
    if (!handle_decode(pool, handle, &slab, &entry, &size))
        return false;
    if (out_size < size)
        return false;
    memcpy(out, entry_ptr(slab, entry), size);
    if (size_out != NULL)
        *size_out = size;
    pool->stats.loads++;
    return true;
}

void zpool_free(struct zpool *pool, zpool_handle_t handle) {
    struct zpool_slab *slab;
    uint16_t entry;
    size_t size;
    if (!handle_decode(pool, handle, &slab, &entry, &size))
        return;

    uint32_t idx = (uint32_t) (slab - pool->slabs);
    uint32_t *partial = &pool->partial[slab->class_index];
    bool was_full = slab->free_head == ZPOOL_NO_ENTRY;
    memcpy(entry_ptr(slab, entry), &slab->free_head, sizeof slab->free_head);
    slab->free_head = entry;
    slab->used--;
    if (slab->used == 0) {
        // Nothing left in it, so any class may have it next.
        if (!was_full)
            list_remove(pool, partial, idx);
        slab->entries = 0;
        if (pool->empty_count < ZPOOL_EMPTY_KEEP) {
            list_push(pool, &pool->empty, idx);
            pool->empty_count++;
        } else {
            slab_unmap(pool, idx);
        }
    } else if (was_full) {
        // Back onto its class's partial list, so the space is reused.
        list_push(pool, partial, idx);
    }

    pool->stats.full = false;
    pool->stats.objects--;
    pool->stats.stored_bytes -= size;
    pool->stats.frees++;
}

void zpool_get_stats(struct zpool *pool, struct zpool_stats *out) {
    if (pool == NULL) {
        memset(out, 0, sizeof *out);
        return;
    }
    *out = pool->stats;
}
