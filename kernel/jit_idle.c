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
// Nearly all of it had run once, as it started. Above half of the limit the programs
// with the most give back what they have not run for three ticks, and above all of it
// what they have not run since the last one.
#include <limits.h>
#include <stdatomic.h>
#include "jit/jit.h"
#include "kernel/jit_idle.h"
#include "kernel/mm.h"
#include "kernel/swap.h"
#include "kernel/task.h"
#include "platform/platform.h"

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
#define OVER_HALF_TICKS 3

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
};

// Visit every address space once.
static void jit_idle_pass(const struct jit_idle_want *want) {
    size_t total = 0;
    // One pass at a time: `idle_ticks` and `idle_pass` in struct jit are its own.
    static pthread_mutex_t pass_lock = PTHREAD_MUTEX_INITIALIZER;
    static unsigned long pass;
    struct task_snapshot snapshot = {0};
    pthread_mutex_lock(&pass_lock);
    if (task_snapshot_collect(&snapshot, false) != 0) {
        pthread_mutex_unlock(&pass_lock);
        return;
    }
    pass++;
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
                size_t freed = want->over ? jit_age_blocks(jit, want->keep) : jit_drop_blocks(jit);
                if (want->over && freed != 0)
                    atomic_fetch_add_explicit(&over_programs, 1, memory_order_relaxed);
                if (freed != 0) {
                    atomic_fetch_add_explicit(&idle_programs, 1, memory_order_relaxed);
                    atomic_fetch_add_explicit(&idle_bytes, freed, memory_order_relaxed);
                    total += freed;
                }
            }
        }
        mem_ref_cnt_mod(&mm->mem, -1);
    }
    task_snapshot_release(&snapshot);
    // The point was the size of the app, and what is freed is still in it.
    if (total > HEAP_TRIM_BYTES)
        host_heap_trim();
    pthread_mutex_unlock(&pass_lock);
}

void jit_idle_drop_all(void) {
    jit_idle_pass(&(struct jit_idle_want) {0});
    jit_xcache_trim();
}

void jit_idle_age_all(void) {
    jit_idle_pass(&(struct jit_idle_want) {.over = true});
}

// Programs with little are left alone: a desktop has dozens of them.
static void jit_idle_over(unsigned long long limit) {
    unsigned long long bytes = jit_all_bytes();
    if (bytes > limit / 2)
        jit_idle_pass(&(struct jit_idle_want) {
            .over = true, .least = (size_t) (limit / 32), .keep = bytes > limit ? 0 : OVER_HALF_TICKS,
        });
}

void jit_idle_tick(void) {
    static unsigned short_ticks, since_all = EVERY_PROGRAM_TICKS;
    unsigned after = atomic_load_explicit(&idle_after, memory_order_relaxed);
    unsigned long long most = jit_idle_limit();
    bool low = swap_in_background() || host_mem_pressure_level() > HOST_MEM_PRESSURE_NORMAL ||
        host_mem_machine_short();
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
    if (most != 0)
        jit_idle_over(low ? most / 2 : most);
}
