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

static atomic_uint idle_after = IDLE_AFTER_SECS;
static atomic_ulong idle_programs;
static atomic_ullong idle_bytes;

void jit_idle_get(struct jit_idle_stats *stats) {
    stats->after = atomic_load_explicit(&idle_after, memory_order_relaxed);
    stats->programs = atomic_load_explicit(&idle_programs, memory_order_relaxed);
    stats->bytes = atomic_load_explicit(&idle_bytes, memory_order_relaxed);
}

void jit_idle_set_after(unsigned seconds) {
    atomic_store_explicit(&idle_after, seconds, memory_order_relaxed);
}

// Visit every address space once. `limit`: let go what has not run for that many
// ticks; 0 is everything, whether it runs or not.
static void jit_idle_pass(unsigned limit, bool age) {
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
            if (age)
                jit_idle_age(jit);
            if (limit == 0 || jit->idle_ticks >= limit) {
                size_t freed = jit_drop_blocks(jit);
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
    jit_idle_pass(0, false);
    jit_xcache_trim();
}

void jit_idle_tick(void) {
    static unsigned short_ticks, since_all = EVERY_PROGRAM_TICKS;
    unsigned after = atomic_load_explicit(&idle_after, memory_order_relaxed);
    if (after == 0)
        return;
    bool low = swap_in_background() || host_mem_pressure_level() > HOST_MEM_PRESSURE_NORMAL ||
        host_mem_machine_short();
    short_ticks = low ? short_ticks + 1 : 0;
    since_all++;
    unsigned limit = (after + TICK_SECS - 1) / TICK_SECS;
    if (low && limit > IDLE_AFTER_SHORT_TICKS)
        limit = IDLE_AFTER_SHORT_TICKS;
    if (short_ticks == 2 && since_all > EVERY_PROGRAM_TICKS) {
        since_all = 0;
        jit_idle_pass(0, true);
        jit_xcache_trim();
        return;
    }
    jit_idle_pass(limit, true);
}
