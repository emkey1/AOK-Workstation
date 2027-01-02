#ifndef KERNEL_JIT_IDLE_H
#define KERNEL_JIT_IDLE_H
#include <stdbool.h>

// Translated code of programs that are not running (kernel/jit_idle.c).

// Called every five seconds, by the thread that samples the load average.
void jit_idle_tick(void);
// What that thread does in between: wait this long, and see to the limit when what
// is translated grows. jit_idle_wake says that it has; any thread, with any lock.
void jit_idle_wait(unsigned long long ns);
void jit_idle_wake(void);

struct jit_idle_stats {
    unsigned after;              // seconds; 0: never
    unsigned long programs;      // how many times a program's was let go
    unsigned long long bytes;    // and how much that was
    unsigned long long limit;    // what all programs' may come to, in bytes; 0: no limit
    unsigned long over;          // how many of `programs` were for the limit
};
void jit_idle_get(struct jit_idle_stats *stats);
void jit_idle_set_after(unsigned seconds);
void jit_idle_set_limit(unsigned long long bytes);
// Every program's now, running or not.
void jit_idle_drop_all(void);
// Of every program's, what has not run since the last time.
void jit_idle_age_all(void);

#endif
