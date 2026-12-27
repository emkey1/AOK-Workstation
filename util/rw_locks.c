//
//  rw_locks.c
//  AOK-Workstation
//
//  Created by Michael Miller on 11/29/23.
//

#include "kernel/task.h"
#include "util/sync.h"

// The following are in log.c.  There should probably be in a log.h that gets included instead.
bool current_is_valid(void);

// See rw_locks.h for how the lock works.

__thread unsigned wrlock_slot_plus1;

// Threads made one after another, as a program's are, get different slots.
unsigned wrlock_slot_choose(void) {
    static atomic_uint next;
    return wrlock_slot_plus1 =
            atomic_fetch_add_explicit(&next, 1, memory_order_relaxed) % WRLOCK_SLOTS + 1;
}

void wrlock_init(wrlock_t *lock) {
    memset(lock, 0, sizeof(*lock));
    pthread_mutex_init(&lock->m, NULL);
    pthread_cond_init(&lock->c, NULL);
    lock->line = 0;
    lock->pid = -1;
    lock->file = NULL;
    lock->comm[0] = 0;
    lock->lname[0] = 0;
}

void _lock_destroy(wrlock_t *lock) {
    pthread_mutex_destroy(&lock->m);
    pthread_cond_destroy(&lock->c);
}

void lock_destroy(wrlock_t *lock) {
    while((task_ref_cnt_get(current, 0) > 1) && (current_pid(current) != 1)) { // Wait for now, task is in one or more critical sections
        nanosleep(&lock_pause, NULL);
    }
    
    _lock_destroy(lock);
}

//#define trylockw(lock) trylockw(lock, __FILE__, __LINE__)
