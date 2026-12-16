// Part of kernel/checkpoint.c, which #includes it here: the freezer, which holds every task at a safe point.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ------------------------------------------------------------------ freezer

// >0 while a freeze is in progress. One global rather than a per-task read,
// because kernel/calls.c consults it on EVERY syscall return: the common
// answer is "no" and it must cost a relaxed load and a branch.
static _Atomic int ckpt_freeze_active;
// Raised while a RESTORE holds its tasks, as distinct from a save's freeze.
//
// Both raise ckpt_freeze_active -- a restored task parks in the same place a
// checkpointed one does, which is the point. But the two want opposite things
// from a native program: a save needs it to describe itself, while a restore
// is putting state IN and has nothing to ask. Worse, the program being parked
// during a restore is one that has just been re-launched and may be a few
// instructions into its own startup, with none of the structures a dump reads
// built yet. That crashed on a device: a re-launched zsh reached its first
// syscall inside parseopts, parked, and was asked to serialise itself --
// aok_run_state_script read sigtrapped[SIGDEBUG] with sigtrapped still NULL,
// which is the 0x80 in the report.
static _Atomic int ckpt_restoring;
// The parking lot. A leaf lock -- nothing is ever taken under it.
static pthread_mutex_t ckpt_park_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ckpt_park_cond = PTHREAD_COND_INITIALIZER;
// One save or restore at a time, from before the freeze until the image is in
// place. A thaw is machine-wide, and the app starts a save each time it goes to the
// background, so a second save started during a long first was frozen for no time
// at all: the first one's thaw woke every task under it, and it walked tasks as they
// exited. 563 crashed that way in ckpt_save_task with no thread parked. Both also
// wrote the same temporary file.
static pthread_mutex_t ckpt_save_lock = PTHREAD_MUTEX_INITIALIZER;

// A task that will never park, because it is already leaving.
//
// A zombie has no thread left to reach the parking place, and a task inside
// do_exit is not going to get there either. Waiting for one is waiting for
// something that cannot happen: the freeze times out, the checkpoint refuses,
// and it looks like a bug in the freezer. It is the ordinary case -- a
// `( sleep 1; ... ) &` whose child finishes while the image is being taken.
//
// They are also not written to the image. A zombie IS real state -- its parent
// may be about to wait for it -- and losing one turns that wait into a hang,
// so it is recorded as a zombie and recreated rather than dropped. A task
// mid-exit is not recorded at all: it has already run its last instruction.
static bool ckpt_task_is_leaving(struct task *t) {
    return t->zombie || t->exiting ||
        atomic_load_explicit(&t->exit_finished, memory_order_acquire);
}

// Set while this thread is inside a program's ckpt_dump. See
// checkpoint_native_park, which sets it.
static __thread bool ckpt_dumping;

bool checkpoint_freeze_pending(void) {
    if (atomic_load_explicit(&ckpt_freeze_active, memory_order_relaxed) == 0)
        return false;
    // A program describing itself FOR the freeze is doing the freeze's work,
    // and every wait that asks this question would otherwise end early on its
    // behalf -- and the shim re-issues an interrupted call, so the description
    // spins and never finishes, and the task never parks.
    if (ckpt_dumping)
        return false;
    return current != NULL &&
        atomic_load_explicit(&current->ckpt_freeze_wanted, memory_order_acquire);
}

void checkpoint_park_if_frozen(void) {
    if (atomic_load_explicit(&ckpt_freeze_active, memory_order_relaxed) == 0)
        return;
    if (current == NULL ||
            !atomic_load_explicit(&current->ckpt_freeze_wanted, memory_order_acquire))
        return;

    // No missed wakeup: the flag is re-checked under the mutex the thawer
    // signals with, the same shape as emu/memory.c's quiesce parking lot.
    pthread_mutex_lock(&ckpt_park_lock);
    atomic_store_explicit(&current->ckpt_frozen, true, memory_order_release);
    pthread_cond_broadcast(&ckpt_park_cond);
    while (atomic_load_explicit(&current->ckpt_freeze_wanted, memory_order_acquire))
        pthread_cond_wait(&ckpt_park_cond, &ckpt_park_lock);
    atomic_store_explicit(&current->ckpt_frozen, false, memory_order_release);
    pthread_mutex_unlock(&ckpt_park_lock);

    // Leave the freeze's wake behind. task_wake_for_freeze marks
    // wait_interrupted on every task, and ckpt_freeze_all marks it again, every
    // 2ms, on whichever task it finds not yet parked -- including one whose
    // wait already returned and is on its way here. Nothing consumes the mark
    // but the next wait_for, which returns EINTR on it before looking at
    // anything else. So the call re-executed after the thaw failed with an
    // EINTR no signal and no freeze stood behind: of 43 tasks parked for one
    // checkpoint, 31 still carried the mark when they left this lot, and
    // semop, msgrcv, flock and rt_sigsuspend each failed with EINTR in one run
    // or another, on arm64 as well as amd64.
    //
    // Safe to drop, because no wait is in progress here -- a task parks at
    // the top of its loop, a native program at a syscall checkpoint -- and
    // nothing real is lost with it: a signal sent during the freeze is still
    // in the pending set, which every wait checks as well.
    __atomic_store_n(&current->wait_interrupted, false, __ATOMIC_RELEASE);
}

void (*checkpoint_suspended_hook)(const char *host_path) = NULL;

// Where the task that ASKED for a suspend stops, once the machine is frozen
// around it and the embedder has been told (checkpoint_run_pending).
//
// Not checkpoint_park_if_frozen: that waits for a thaw, and a suspend has
// none. Its own loop, so that nothing can let this task run on past the image
// -- a thaw that should never come, or a spurious wakeup, both land back in
// the wait. Marked parked like the others, so anything counting who has
// stopped counts this one too. ckpt_save_lock is not held here: the save
// returned before the hook ran.
static _Noreturn void ckpt_park_for_good(void) {
    pthread_mutex_lock(&ckpt_park_lock);
    atomic_store_explicit(&current->ckpt_frozen, true, memory_order_release);
    pthread_cond_broadcast(&ckpt_park_cond);
    for (;;)
        pthread_cond_wait(&ckpt_park_cond, &ckpt_park_lock);
}

// Set while this thread is inside a program's ckpt_dump.
//
// The dump is the program describing itself, and describing itself means
// making syscalls -- zsh's emitters write to a descriptor. Every syscall a
// native program makes goes through native_checkpoint(), which comes straight
// back here, which would call the dump again: the guard below is what stops
// that from being an infinite recursion off the end of the thread's stack,
// which took the whole app down rather than the shell.
//
// __thread rather than a task field, because it is a property of THIS call
// stack and nothing else can see it. Declared above checkpoint_freeze_pending,
// which reads it too.

// A native program describing itself, on its own thread: its state, and where
// its descriptors belong (struct native_program's ckpt_dump and ckpt_fds).
// Both are the task's until ckpt_native_forget.
static void ckpt_native_describe(const struct native_program *prog) {
    ckpt_dumping = true;
    current->ckpt_native_state = prog->ckpt_dump();
    if (prog->ckpt_fds != NULL) {
        int n = prog->ckpt_fds(NULL, 0);
        int *pairs = n > 0 ? calloc((size_t) n, 2 * sizeof(*pairs)) : NULL;
        if (pairs != NULL) {
            int got = prog->ckpt_fds(pairs, n);
            current->ckpt_native_fds = pairs;
            current->ckpt_native_nfds = got < n ? got : n;
        }
    }
    ckpt_dumping = false;
}

// Consumed, whichever way the save went: both describe a moment that has
// passed, and left behind the next checkpoint would write them again.
static void ckpt_native_forget(struct task *task) {
    free(task->ckpt_native_state);
    task->ckpt_native_state = NULL;
    free(task->ckpt_native_fds);
    task->ckpt_native_fds = NULL;
    task->ckpt_native_nfds = 0;
}

void checkpoint_native_park(void) {
    // Already describing itself: neither dump again nor park. Parking here
    // would stop the program halfway through producing the very state the
    // freeze is waiting for.
    if (ckpt_dumping)
        return;

    if (atomic_load_explicit(&ckpt_freeze_active, memory_order_relaxed) == 0)
        return;
    if (current == NULL ||
            !atomic_load_explicit(&current->ckpt_freeze_wanted, memory_order_acquire))
        return;

    // DESCRIBE YOURSELF FIRST, on this thread, because this is the only thread
    // the program's state exists on -- everything a native shell holds is
    // __thread (tools/dash-tls-rewrite.py and its bash/zsh predecessors). The
    // writer runs on the checkpointing task's thread and could not reach any
    // of it.
    //
    // A program with no ckpt_dump leaves this NULL, and ckpt_check_scope has
    // already refused on its behalf -- so reaching here with nothing is the
    // freeze that was allowed to start, not a silent loss.
    // Never during a restore: see ckpt_restoring. The task still parks below,
    // which is all the restore actually wants from it.
    const struct native_program *prog = native_program_running(current);
    if (atomic_load_explicit(&ckpt_restoring, memory_order_acquire) == 0 &&
            prog != NULL && prog->ckpt_dump != NULL &&
            // A stand-in comes back as its wait, so its program's state would
            // never be read -- and after a restore this thread is not running
            // that program at all, so there is no state here to describe.
            current->native_standin_child == 0 &&
            current->ckpt_native_state == NULL) {
        ckpt_native_describe(prog);
        CKPT_TRACE("native park: pid %d described itself in %zu bytes, "
                   "%d descriptors placed\n",
                   current->pid, current->ckpt_native_state != NULL
                   ? strlen(current->ckpt_native_state) : 0,
                   current->ckpt_native_nfds);
    }

    checkpoint_park_if_frozen();
}

// Ask every task but this one to reach a boundary and stop there.
//
// Returns 0 with every task parked, or _EBUSY with `blame` naming the one that
// would not stop. Thaws on failure, so a refusal leaves the guest exactly as
// it was.
// Where a task that would not park actually IS, on the host. The frames come
// from kernel/task.c, which can see the Mach headers: including them here made
// PAGE_SIZE a runtime variable and turned a later static array into a VLA.
static void ckpt_trace_host_backtrace(struct task *t) {
    uintptr_t frames[32];
    unsigned n = task_host_backtrace(t, frames, 32);
    for (unsigned i = 0; i < n; i++) {
        Dl_info info;
        if (dladdr((void *) frames[i], &info) && info.dli_fname != NULL) {
            const char *img = strrchr(info.dli_fname, '/');
            CKPT_TRACE("  host frame %2u: %s+%#lx %s\n", i,
                       img != NULL ? img + 1 : info.dli_fname,
                       (unsigned long) (frames[i] - (uintptr_t) info.dli_fbase),
                       info.dli_sname != NULL ? info.dli_sname : "?");
        } else {
            CKPT_TRACE("  host frame %2u: %#lx\n", i, (unsigned long) frames[i]);
        }
    }
}

static int ckpt_freeze_all(unsigned timeout_ms, char *blame, size_t blame_size) {
    struct task_snapshot snap = {0};
    if (task_snapshot_collect(&snap, false) < 0)
        return _EAGAIN;

    atomic_fetch_add_explicit(&ckpt_freeze_active, 1, memory_order_acq_rel);
    for (unsigned i = 0; i < snap.count; i++) {
        struct task *t = snap.tasks[i];
        if (t == current)
            continue;
        atomic_store_explicit(&t->ckpt_freeze_wanted, true, memory_order_release);
    }
    // Woken only AFTER every flag is set. A task woken while a sibling's flag
    // was still clear could run on, block again in something the freezer has
    // already passed, and never be asked a second time.
    for (unsigned i = 0; i < snap.count; i++) {
        struct task *t = snap.tasks[i];
        if (t != current)
            task_wake_for_freeze(t);
    }

    int err = 0;
    struct task *stuck = NULL;
    for (unsigned spins = 0; ; spins++) {
        stuck = NULL;
        for (unsigned i = 0; i < snap.count; i++) {
            struct task *t = snap.tasks[i];
            if (t == current)
                continue;
            if (ckpt_task_is_leaving(t))
                continue;   // see ckpt_task_is_leaving
            // Blocked in the GPU renderer, where no poke reaches (task.h,
            // ckpt_in_gpu_call). It holds the render node, so the save leaves
            // its process out or refuses, and checks after the leave-out that
            // every task it keeps did park.
            if (atomic_load_explicit(&t->ckpt_in_gpu_call, memory_order_acquire))
                continue;
            if (!atomic_load_explicit(&t->ckpt_frozen, memory_order_acquire)) {
                stuck = t;
                break;
            }
        }
        if (stuck == NULL)
            break;
        if (spins * 2 >= timeout_ms) {
            err = _EBUSY;
            break;
        }
        // Poked again on every pass. One wake can be lost -- a task that was
        // between waits when the first arrived takes the next one instead --
        // and a freeze that gives up because of a single dropped poke would
        // be a flake rather than a limit.
        task_wake_for_freeze(stuck);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 2 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }

    // Say which tasks went through unparked: without it a save that worked
    // cannot tell whether a GPU call was there to be passed at all.
    if (err == 0) {
        for (unsigned i = 0; i < snap.count; i++) {
            struct task *t = snap.tasks[i];
            if (t != current && !ckpt_task_is_leaving(t) &&
                    !atomic_load_explicit(&t->ckpt_frozen, memory_order_acquire) &&
                    atomic_load_explicit(&t->ckpt_in_gpu_call, memory_order_acquire))
                printk("checkpoint: pid %d (%s) is blocked in a GPU call; not waited for\n",
                       t->pid, t->comm);
        }
    }
    if (err != 0 && stuck != NULL && blame != NULL) {
        // WHICH syscall, when there is a guest register file to read it from.
        // The pid alone is not enough to act on: every untaught blocking path
        // looks identical from here, and the fix for each is in a different
        // file (kernel/calls.c task_blocked_syscall has the story).
        bool native = stuck->native_exec != NULL || stuck->native_cmdline != NULL;
        const char *abi = NULL;
        long nr = native ? -1 : task_blocked_syscall(stuck, &abi);
        if (nr >= 0)
            snprintf(blame, blame_size, "pid %d (%s) did not reach a syscall "
                     "boundary within %ums (blocked in %s syscall %ld)",
                     stuck->pid, stuck->comm, timeout_ms, abi, nr);
        else
            snprintf(blame, blame_size, "pid %d (%s) did not reach a syscall "
                     "boundary within %ums", stuck->pid, stuck->comm, timeout_ms);
        if (ckpt_debug()) {
            CKPT_TRACE("host backtrace of pid %d (%s), the task that would not park:\n",
                       stuck->pid, stuck->comm);
            ckpt_trace_host_backtrace(stuck);
        }
    }
    if (err != 0) {
        for (unsigned i = 0; i < snap.count; i++)
            atomic_store_explicit(&snap.tasks[i]->ckpt_freeze_wanted, false,
                                  memory_order_release);
        pthread_mutex_lock(&ckpt_park_lock);
        pthread_cond_broadcast(&ckpt_park_cond);
        pthread_mutex_unlock(&ckpt_park_lock);
        atomic_fetch_sub_explicit(&ckpt_freeze_active, 1, memory_order_acq_rel);
    }
    task_snapshot_release(&snap);
    return err;
}

static void ckpt_thaw_all(void) {
    struct task_snapshot snap = {0};
    if (task_snapshot_collect(&snap, false) == 0) {
        for (unsigned i = 0; i < snap.count; i++) {
            atomic_store_explicit(&snap.tasks[i]->ckpt_freeze_wanted, false,
                                  memory_order_release);
            // And drop what each native program said about itself.
            //
            // checkpoint_native_park fills this in per task, on that task's own
            // thread, and it is guarded by `== NULL` so a program describes
            // itself ONCE. Nothing cleared it: the guest-initiated path frees
            // only `current`'s copy, and the app's external save frees none at
            // all. So every native that parked kept its first description
            // forever, and the SECOND save of a session wrote the state from
            // the FIRST one -- a restored shell then came back holding a
            // snapshot of itself from a suspend ago.
            //
            // Reported as: resume a session, open more windows, suspend again,
            // and the next resume has nothing. A shell restored from a stale,
            // mismatched state exits on startup, and a workspace window whose
            // session ends closes itself, so the windows vanish rather than
            // arriving wrong.
            //
            // The guest path already had the rule right -- a description is
            // of a moment that has passed (ckpt_native_forget) -- it simply
            // could not reach the other tasks. Here it can: this is where every
            // parked task is released, on every path, success or refusal.
            //
            // Before the broadcast below, so the owning threads are still
            // parked and none of them can be reading it.
            ckpt_native_forget(snap.tasks[i]);
        }
        task_snapshot_release(&snap);
    }
    pthread_mutex_lock(&ckpt_park_lock);
    pthread_cond_broadcast(&ckpt_park_cond);
    pthread_mutex_unlock(&ckpt_park_lock);
    atomic_fetch_sub_explicit(&ckpt_freeze_active, 1, memory_order_acq_rel);
}
