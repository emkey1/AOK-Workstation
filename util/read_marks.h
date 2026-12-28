#ifndef UTIL_READ_MARKS_H
#define UTIL_READ_MARKS_H

// Looking something up while another thread may take it away, without a lock.
//
// A reader marks itself, looks, takes a reference to what it found, and takes
// its mark off. Whoever takes a thing away unlinks it first, so that nobody new
// finds it, then waits until every mark has been seen off once (read_marks_wait),
// and only then drops the reference the reader may be about to add to. Either
// the reader sees the thing gone or the waiter sees the reader's mark: both
// write first and look second, sequentially consistent.
//
// A mark is held for a few loads and one increment, never across anything that
// can wait, so the waiting is nanoseconds, unless the reader's thread was taken
// off its processor in the middle. Threads mark themselves in different cache
// lines (wrlock_slot_plus1), so readers do not slow each other down.
//
// What a reader looks through is changed by threads that keep each other out
// some other way; this is only for the readers.
#include <sched.h>
#include "util/rw_locks.h"

struct read_marks {
    struct wrlock_slot slot[WRLOCK_SLOTS];
};

static inline atomic_int *read_mark(struct read_marks *marks) {
    unsigned n = wrlock_slot_plus1;
    if (__builtin_expect(n == 0, 0))
        n = wrlock_slot_choose();
    atomic_int *mine = &marks->slot[n - 1].readers;
    atomic_fetch_add_explicit(mine, 1, memory_order_seq_cst);
    return mine;
}

static inline void read_unmark(atomic_int *mine) {
    atomic_fetch_sub_explicit(mine, 1, memory_order_release);
}

static inline void read_marks_wait(struct read_marks *marks) {
    atomic_thread_fence(memory_order_seq_cst);
    for (int i = 0; i < WRLOCK_SLOTS; i++) {
        for (unsigned looks = 0; atomic_load_explicit(&marks->slot[i].readers, memory_order_seq_cst) != 0; looks++) {
            if (looks > 200)
                sched_yield();
        }
    }
}

#endif
