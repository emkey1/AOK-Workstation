// Translated code of programs that are not running.
//
// Every program has its own translation of the code it has run, a shared
// library's included, and used to keep all of it until it ended. Most of that is
// what it ran to start up. On an M4 iPad with an idle desktop it was 230 MB, the
// largest thing AOK-Workstation had, and iOS ends an app for its size.
//
// So a program that has run nothing for a while gives its translation back, all
// of it: which blocks are the useful ones is not known, and what is needed again
// is translated again when it runs. When memory is short, or the app has been off
// the screen for a moment, the wait is shorter and the programs that are running
// give theirs back too, once.
//
// And all of them together have a limit, which follows from the size of the
// device. A browser is never idle, and each of its processes translates the same
// library for itself: LibreWolf with one page open had 4.3 million blocks, 1.6 GB
// with their headers, and 2.6 GB in all, more than some devices let an app have.
// Nearly all of it had run once, as it started. So above half of the limit, each time
// what is translated has grown by an eighth of it, a pass over the programs with the
// most counts which blocks were not run since the one before. When the next eighth
// would not fit, those that have gone without for the most passes are freed, and no
// more of them than it takes: what is freed and run again costs its translation
// twice. And what was not run for as long as an idle program may keep its own goes too.
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>
#include "jit/jit.h"
#include "kernel/jit_idle.h"
#include "kernel/mm.h"
#include "kernel/swap.h"
#include "kernel/task.h"
#include "platform/platform.h"
#include "util/timer.h"

#define TICK_SECS 5            // GUEST_LOAD_PERIOD_NS, whose thread calls
#define IDLE_AFTER_SECS 60
#define IDLE_AFTER_SHORT_TICKS 2
#define HEAP_TRIM_BYTES (4u << 20)
// Not again within this, or a reading that wavers would keep every program
// translating.
#define EVERY_PROGRAM_TICKS (300 / TICK_SECS)
// The limit: this part of the device's memory, between these.
#define LIMIT_PART 16
#define LIMIT_LEAST (192ull << 20)
#define LIMIT_MOST (1024ull << 20)
// A pass for every such part of it that is translated, which is also how much is made
// room for; a program with less than the other is left alone.
#define PASS_PART 8
#define LEAST_PART 64
// And for the time alone, no more often than this.
#define PASS_SECS 15

static atomic_uint idle_after = IDLE_AFTER_SECS;
static atomic_ulong idle_programs;
static atomic_ullong idle_bytes;
static atomic_ullong limit_bytes = ULLONG_MAX; // not worked out yet
static atomic_ulong over_programs;

static unsigned long long jit_idle_limit(void) {
    unsigned long long limit = atomic_load_explicit(&limit_bytes, memory_order_relaxed);
    if (limit != ULLONG_MAX)
        return limit;
    limit = get_mem_usage().total / LIMIT_PART;
    if (limit < LIMIT_LEAST)
        limit = LIMIT_LEAST;
    if (limit > LIMIT_MOST)
        limit = LIMIT_MOST;
    atomic_store_explicit(&limit_bytes, limit, memory_order_relaxed);
    return limit;
}

static unsigned long long jit_all_bytes(void) {
    unsigned long blocks;
    unsigned long long bytes;
    jit_blocks_get(&blocks, &bytes);
    return bytes;
}

void jit_idle_get(struct jit_idle_stats *stats) {
    stats->after = atomic_load_explicit(&idle_after, memory_order_relaxed);
    stats->programs = atomic_load_explicit(&idle_programs, memory_order_relaxed);
    stats->bytes = atomic_load_explicit(&idle_bytes, memory_order_relaxed);
    stats->limit = jit_idle_limit();
    stats->over = atomic_load_explicit(&over_programs, memory_order_relaxed);
}

void jit_idle_set_limit(unsigned long long bytes) {
    atomic_store_explicit(&limit_bytes, bytes, memory_order_relaxed);
    jit_idle_wake();
}

void jit_idle_set_after(unsigned seconds) {
    atomic_store_explicit(&idle_after, seconds, memory_order_relaxed);
}

// What a visit to every address space lets go.
struct jit_idle_want {
    // What has not run for that many ticks; 0 is everything, whether it runs or not.
    unsigned ticks;
    bool age;
    // For the limit, and then `ticks` is not looked at: of programs with at least this
    // much, the blocks not run for `keep` passes.
    bool over;
    size_t least;
    unsigned keep;
    unsigned oldest;
};

// One pass at a time, for struct jit's `idle_ticks` and `idle_pass`, a block's `age`,
// and these: how many there were, when each of the last was, and what the last one left,
// by how many passes it has gone without running.
static pthread_mutex_t pass_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long pass;
static unsigned long ages;
static uint64_t age_at[JIT_AGES];
static unsigned long long by_age[JIT_AGES];

static uint64_t now_secs(void) {
    return (uint64_t) timespec_now(CLOCK_MONOTONIC).tv_sec;
}

// Visit every address space once. Caller holds pass_lock.
static void jit_idle_pass_locked(const struct jit_idle_want *want) {
    size_t total = 0;
    struct task_snapshot snapshot = {0};
    if (task_snapshot_collect(&snapshot, false) != 0)
        return;
    pass++;
    if (want->over) {
        memset(by_age, 0, sizeof(by_age));
        age_at[ages++ % JIT_AGES] = now_secs();
    }
    // First what they share, which each of them is then asked to be out of.
    if (want->over || want->ticks != UINT_MAX) {
        size_t freed = jit_texts_pass(want->over, want->least, want->keep, want->oldest, by_age,
                want->ticks);
        atomic_fetch_add_explicit(&idle_bytes, freed, memory_order_relaxed);
        total += freed;
    }
    for (unsigned i = 0; i < snapshot.count; i++) {
        // The pin, the trylock and why there is no mm_retain: kswapd's, see
        // swap_kswapd_main.
        struct task *task = snapshot.tasks[i];
        if (trylock(&task->general_lock) != 0)
            continue;
        struct mm *mm = task->mm;
        if (mm != NULL)
            mem_ref_cnt_mod(&mm->mem, 1);
        unlock(&task->general_lock);
        if (mm == NULL)
            continue;
        struct jit *jit = mm->mem.mmu.jit;
        if (jit != NULL && jit->idle_pass != pass) {
            jit->idle_pass = pass;
            if (want->age)
                jit_idle_age(jit);
            if (want->over ? jit_bytes(jit) >= want->least
                           : want->ticks == 0 || jit->idle_ticks >= want->ticks) {
                size_t freed = want->over ? jit_age_blocks(jit, want->keep, want->oldest, by_age) :
                    jit_drop_blocks(jit);
                if (want->over && freed != 0)
                    atomic_fetch_add_explicit(&over_programs, 1, memory_order_relaxed);
                if (freed != 0) {
                    atomic_fetch_add_explicit(&idle_programs, 1, memory_order_relaxed);
                    atomic_fetch_add_explicit(&idle_bytes, freed, memory_order_relaxed);
                    total += freed;
                }
            }
            jit_texts_catch_up(jit);
        }
        mem_ref_cnt_mod(&mm->mem, -1);
    }
    task_snapshot_release(&snapshot);
    jit_texts_free_retired();
    // The point was the size of the app, and what is freed is still in it.
    if (total > HEAP_TRIM_BYTES)
        host_heap_trim();
}

static void jit_idle_pass(const struct jit_idle_want *want) {
    pthread_mutex_lock(&pass_lock);
    jit_idle_pass_locked(want);
    pthread_mutex_unlock(&pass_lock);
}

void jit_idle_drop_all(void) {
    jit_idle_pass(&(struct jit_idle_want) {0});
    jit_xcache_trim();
}

void jit_idle_age_all(void) {
    jit_idle_pass(&(struct jit_idle_want) {.over = true});
}

// How many passes a block may have gone without running and stay, for `excess` to go
// and what was not run for `secs` (0: no matter). Caller holds pass_lock.
static unsigned jit_idle_keep(unsigned long long excess) {
    unsigned keep = JIT_AGES - 1;
    // What some have run since is counted here too, and then less goes than was asked:
    // the next pass finds it.
    for (unsigned long long old = 0; keep > 0 && old < excess; keep--)
        old += by_age[keep];
    return keep;
}

static unsigned jit_idle_oldest(unsigned secs) {
    unsigned keep = JIT_AGES - 1;
    // One that has gone without for n passes was not run since the nth last of them.
    uint64_t now = now_secs();
    for (unsigned n = 1; secs != 0 && n <= keep && n <= ages; n++)
        if (now - age_at[(ages - n) % JIT_AGES] >= secs)
            keep = n - 1;
    return keep;
}

// Programs with little are left alone: a desktop has dozens of them.
static void jit_idle_over(unsigned long long limit, bool grown) {
    unsigned long long part = limit / PASS_PART, next = limit / 2;
    if (limit == 0) {
        jit_blocks_wake_above(ULLONG_MAX);
        return;
    }
    pthread_mutex_lock(&pass_lock);
    unsigned long long bytes = jit_all_bytes();
    bool due = grown || ages == 0 || bytes > limit ||
        now_secs() - age_at[(ages - 1) % JIT_AGES] >= PASS_SECS;
    if (bytes > next && due) {
        unsigned long long room = limit - part;
        jit_idle_pass_locked(&(struct jit_idle_want) {
            .over = true, .least = (size_t) (limit / LEAST_PART),
            .keep = jit_idle_keep(bytes > room ? bytes - room : 0),
            .oldest = jit_idle_oldest(atomic_load_explicit(&idle_after, memory_order_relaxed)),
        });
        bytes = jit_all_bytes();
        if (bytes + part > next)
            next = bytes + part;
        jit_blocks_wake_above(next);
    } else if (bytes <= next) {
        jit_blocks_wake_above(next);
    }
    pthread_mutex_unlock(&pass_lock);
}

static bool jit_idle_low(void) {
    return swap_in_background() || host_mem_pressure_level() > HOST_MEM_PRESSURE_NORMAL ||
        host_mem_machine_short();
}

static pthread_mutex_t wake_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wake_cond = PTHREAD_COND_INITIALIZER;
static bool woken;

void jit_idle_wake(void) {
    pthread_mutex_lock(&wake_lock);
    woken = true;
    pthread_cond_signal(&wake_cond);
    pthread_mutex_unlock(&wake_lock);
}

void jit_idle_wait(unsigned long long ns) {
    struct timespec until = timespec_add(timespec_now(CLOCK_MONOTONIC), (struct timespec) {
        .tv_sec = (time_t) (ns / 1000000000), .tv_nsec = (long) (ns % 1000000000),
    });
    for (;;) {
        struct timespec left = timespec_subtract(until, timespec_now(CLOCK_MONOTONIC));
        if (!timespec_positive(left))
            return;
        pthread_mutex_lock(&wake_lock);
        if (!woken) {
#if __APPLE__
            pthread_cond_timedwait_relative_np(&wake_cond, &wake_lock, &left);
#else
            struct timespec at = timespec_add(timespec_now(CLOCK_REALTIME), left);
            pthread_cond_timedwait(&wake_cond, &wake_lock, &at);
#endif
        }
        bool grown = woken;
        woken = false;
        pthread_mutex_unlock(&wake_lock);
        if (grown) {
            unsigned long long limit = jit_idle_limit();
            jit_idle_over(jit_idle_low() ? limit / 2 : limit, true);
        }
    }
}

void jit_idle_tick(void) {
    static unsigned short_ticks, since_all = EVERY_PROGRAM_TICKS;
    unsigned after = atomic_load_explicit(&idle_after, memory_order_relaxed);
    unsigned long long most = jit_idle_limit();
    bool low = jit_idle_low();
    short_ticks = low ? short_ticks + 1 : 0;
    since_all++;
    // 0 is never. The visit is made all the same, for its count of the time.
    unsigned limit = after == 0 ? UINT_MAX : (after - 1) / TICK_SECS + 1;
    if (low && after != 0 && limit > IDLE_AFTER_SHORT_TICKS)
        limit = IDLE_AFTER_SHORT_TICKS;
    if (after != 0 && short_ticks == 2 && since_all > EVERY_PROGRAM_TICKS) {
        since_all = 0;
        jit_idle_pass(&(struct jit_idle_want) {.age = true});
        jit_xcache_trim();
        return;
    }
    jit_idle_pass(&(struct jit_idle_want) {.ticks = limit, .age = true});
    jit_idle_over(low ? most / 2 : most, false);
}
