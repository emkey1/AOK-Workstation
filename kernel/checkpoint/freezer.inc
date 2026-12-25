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

// ISH_CHECKPOINT_TEST_PAUSE=<birth|wake>:<microseconds>: stop for that long at a
// point where a freeze can arrive at the wrong moment, a few instructions wide
// otherwise. tests/manual/checkpoint_forking.sh is the only thing that sets it.
void checkpoint_test_pause(const char *where) {
    static _Atomic int known;   // 0 not looked, 1 off, 2 on
    int state = atomic_load_explicit(&known, memory_order_relaxed);
    if (state == 1)
        return;
    const char *knob = getenv("ISH_CHECKPOINT_TEST_PAUSE");
    atomic_store_explicit(&known, knob == NULL ? 1 : 2, memory_order_relaxed);
    size_t len = strlen(where);
    if (knob != NULL && strncmp(knob, where, len) == 0 && knob[len] == ':')
        usleep((useconds_t) atoi(knob + len + 1));
}

// A task being listed, with pids_lock held. What the parent was asked and answered is
// not the child's: a copied ckpt_frozen said a child was parked before it had a
// thread. While a freeze is on, though, it is asked from birth: the app opens
// terminals from threads no freeze stops.
void checkpoint_task_born(struct task *task) {
    atomic_store_explicit(&task->ckpt_frozen, false, memory_order_relaxed);
    atomic_store_explicit(&task->ckpt_in_gpu_call, false, memory_order_relaxed);
    atomic_store_explicit(&task->ckpt_freeze_wanted,
                          atomic_load_explicit(&ckpt_freeze_active, memory_order_acquire) != 0,
                          memory_order_release);
    cgroup_task_born(task);
}

bool checkpoint_freeze_pending(void) {
    // Not `asked` below by itself: a thaw takes ckpt_freeze_active down first.
    bool saving = atomic_load_explicit(&ckpt_freeze_active, memory_order_relaxed) != 0;
    if (!saving && atomic_load_explicit(&cgroup_freezes, memory_order_relaxed) == 0)
        return false;
    // A program describing itself FOR the freeze is doing the freeze's work,
    // and every wait that asks this question would otherwise end early on its
    // behalf -- and the shim re-issues an interrupted call, so the description
    // spins and never finishes, and the task never parks.
    if (ckpt_dumping || current == NULL)
        return false;
    bool asked = saving && atomic_load_explicit(&current->ckpt_freeze_wanted, memory_order_acquire);
    return asked || cgroup_freeze_wanted();
}

// The lot is where cgroup.freeze holds a task too (kernel/cgroup.c), which can
// last for days: a save can find the task in it, and signals go on reaching it.
void checkpoint_lot_lock(void) {
    pthread_mutex_lock(&ckpt_park_lock);
}

void checkpoint_lot_unlock(void) {
    pthread_cond_broadcast(&ckpt_park_cond);
    pthread_mutex_unlock(&ckpt_park_lock);
}

void checkpoint_lot_poke(struct task *task) {
    // Whatever was sent is on its queue by now, and a task says it is parked
    // before it looks at its queue: one of the two sees the other.
    if (!atomic_load(&task->cgroup_parked))
        return;
    checkpoint_lot_lock();
    task->cgroup_poke = true;
    checkpoint_lot_unlock();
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

// Consumed, whichever way the save went: both describe a moment that has
// passed, and left behind the next checkpoint would write them again.
static void ckpt_native_forget(struct task *task) {
    free(task->ckpt_native_state);
    task->ckpt_native_state = NULL;
    free(task->ckpt_native_fds);
    task->ckpt_native_fds = NULL;
    task->ckpt_native_nfds = 0;
}

// A native program describing itself, on its own thread: its state, and where
// its descriptors belong (struct native_program's ckpt_dump and ckpt_fds).
// Both are the task's until ckpt_native_forget.
static void ckpt_native_describe(const struct native_program *prog) {
    // A description is only ever this freeze's. One made for a freeze that gave
    // up before this thread reached the lot is still here.
    ckpt_native_forget(current);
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

// The program that has to describe itself before a save can have `current`, if it
// is running one that can.
//
// DESCRIBE YOURSELF FIRST, on this thread, because this is the only thread
// the program's state exists on -- everything a native shell holds is
// __thread (tools/dash-tls-rewrite.py and its bash/zsh predecessors). The
// writer runs on the checkpointing task's thread and could not reach any
// of it.
//
// A program with no ckpt_dump leaves its state NULL, and ckpt_check_scope has
// already refused on its behalf -- so reaching the lot with nothing is the
// freeze that was allowed to start, not a silent loss.
// Never during a restore: see ckpt_restoring. The task still parks,
// which is all the restore actually wants from it.
static const struct native_program *ckpt_describer(void) {
    const struct native_program *prog = native_program_running(current);
    if (atomic_load_explicit(&ckpt_restoring, memory_order_acquire) == 0 &&
            prog != NULL && prog->ckpt_dump != NULL &&
            // A stand-in comes back as its wait, so its program's state would
            // never be read -- and after a restore this thread is not running
            // that program at all, so there is no state here to describe.
            current->native_standin_child == 0)
        return prog;
    return NULL;
}

// What a task frozen by its cgroup still answers, as on Linux: its tracer, and a
// signal that ends it. Any other waits for the thaw. False when it has to leave
// the lot for that: a native program inside stdio, whose lock it would take with
// it (native_checkpoint).
static bool ckpt_lot_service(bool native) {
    ptrace_trap_stop_if_pending();
    if (!signal_ends_frozen())
        return true;
    if (native && native_exit_deferred())
        return false;
    receive_signals();
    return true;
}

// The lot: wait here while a save, a restore or the task's cgroup wants it to.
static void ckpt_park(bool native) {
    bool by_cgroup = false;
    // No missed wakeup: the flags are re-checked under the mutex the thawer
    // signals with, the same shape as emu/memory.c's quiesce parking lot.
    pthread_mutex_lock(&ckpt_park_lock);
    for (;;) {
        bool save = atomic_load_explicit(&current->ckpt_freeze_wanted, memory_order_acquire);
        bool cgroup = cgroup_freeze_wanted();
        if (!save && !cgroup)
            break;
        if (cgroup && !by_cgroup) {
            // Something sent before this said so is looked for once, below.
            by_cgroup = true;
            current->cgroup_poke = true;
            atomic_store(&current->cgroup_parked, true);
        }
        // Set once it holds still for a save. A thaw clears it, along with the
        // description, so a second save does not take the first one's for its
        // own. A task its cgroup holds is already where a save wants it, unless
        // it has yet to describe itself.
        bool frozen = atomic_load_explicit(&current->ckpt_frozen, memory_order_relaxed);
        const struct native_program *describer = native && !frozen ? ckpt_describer() : NULL;
        if (save && describer != NULL) {
            pthread_mutex_unlock(&ckpt_park_lock);
            ckpt_native_describe(describer);
            CKPT_TRACE("native park: pid %d described itself in %zu bytes, "
                       "%d descriptors placed\n",
                       current->pid, current->ckpt_native_state != NULL
                       ? strlen(current->ckpt_native_state) : 0,
                       current->ckpt_native_nfds);
            pthread_mutex_lock(&ckpt_park_lock);
            if (!atomic_load_explicit(&current->ckpt_freeze_wanted, memory_order_acquire))
                continue;
        } else if (!save) {
            if (current->cgroup_poke) {
                current->cgroup_poke = false;
                atomic_store_explicit(&current->ckpt_frozen, false, memory_order_release);
                pthread_mutex_unlock(&ckpt_park_lock);
                bool stay = ckpt_lot_service(native);
                if (stay)
                    cgroup_task_quiet();
                pthread_mutex_lock(&ckpt_park_lock);
                if (!stay)
                    break;
                continue;
            }
        }
        if (!frozen && (save || describer == NULL)) {
            atomic_store_explicit(&current->ckpt_frozen, true, memory_order_release);
            pthread_cond_broadcast(&ckpt_park_cond);
        }
        // Asleep, to anything that asks, when it is its cgroup that holds it.
        if (cgroup)
            task_may_block_start();
        pthread_cond_wait(&ckpt_park_cond, &ckpt_park_lock);
        if (cgroup)
            task_may_block_end();
    }
    checkpoint_test_pause("wake");
    atomic_store_explicit(&current->ckpt_frozen, false, memory_order_release);
    // With the decision to go, and so before another freeze can ask.
    atomic_store(&current->cgroup_quiet, false);
    atomic_store(&current->cgroup_parked, false);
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

// Is there anything to go into the lot for? Asked at the top of every task's
// loop. One that was stopped or in a vfork wait when its cgroup froze, and got
// here after the thaw, still says it is quiet, and is about not to be.
static bool ckpt_park_wanted(void) {
    if (atomic_load_explicit(&ckpt_freeze_active, memory_order_relaxed) != 0 && current != NULL &&
            atomic_load_explicit(&current->ckpt_freeze_wanted, memory_order_acquire))
        return true;
    if (cgroup_freeze_wanted())
        return true;
    if (current != NULL &&
            unlikely(atomic_load_explicit(&current->cgroup_quiet, memory_order_relaxed)))
        cgroup_task_active();
    return false;
}

void checkpoint_park_if_frozen(void) {
    if (ckpt_park_wanted())
        ckpt_park(false);
}

void checkpoint_native_park(void) {
    // Already describing itself: neither dump again nor park. Parking here
    // would stop the program halfway through producing the very state the
    // freeze is waiting for.
    if (!ckpt_dumping && ckpt_park_wanted())
        ckpt_park(true);
}

// Let everyone go: after a save or a restore, and after a freeze that gave up.
//
// `active` goes down first, and every flag after it, under pids_lock. A task made
// meanwhile takes its flag from `active` in the same hold of pids_lock that lists
// it (checkpoint_task_born), so either it is on the list here and is released, or it
// was born asking nothing. A flag this missed would park its task with nobody left
// to wake it.
static void ckpt_thaw_all(void) {
    atomic_fetch_sub_explicit(&ckpt_freeze_active, 1, memory_order_acq_rel);
    complex_lockt(&pids_lock, 0);
    pthread_mutex_lock(&ckpt_park_lock);
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct task *t = entry->task;
        if (t == NULL)
            continue;
        // And drop what each native program said about itself.
        //
        // checkpoint_native_park fills this in per task, on that task's own
        // thread, and used to do it only when it was empty, so a program
        // described itself ONCE. Nothing cleared it: the guest-initiated path frees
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
        // Only where the thread is in the lot, so that it cannot be writing it.
        // One the freeze gave up on may be; it starts afresh the next time it is
        // asked (ckpt_native_describe).
        if (atomic_load_explicit(&t->ckpt_frozen, memory_order_acquire))
            ckpt_native_forget(t);
        // A task its cgroup holds stays in the lot, and says again there that it
        // is ready for a save, or that it has to describe itself for one.
        atomic_store_explicit(&t->ckpt_frozen, false, memory_order_release);
        atomic_store_explicit(&t->ckpt_freeze_wanted, false, memory_order_release);
    }
    pthread_cond_broadcast(&ckpt_park_cond);
    pthread_mutex_unlock(&ckpt_park_lock);
    unlock(&pids_lock);
}

// Ask every task but this one to park, and find one that has not: NULL once nothing
// is running, otherwise that task, with a reference for the caller to drop.
//
// All in one hold of pids_lock, which a clone needs to list its child. A snapshot
// taken first and then waited on does not do: a clone under way as it was taken
// listed its child afterwards, that child was never asked, and it ran on through the
// save, which found it and refused. Here, everyone listed being parked means there
// is nobody left to make another.
//
// The flags are set under ckpt_park_lock as well. A task leaving the lot after the
// last thaw has made up its mind to go before it clears ckpt_frozen, and holds that
// lock across the two; without it, a save starting just then took the old
// ckpt_frozen for an answer to its own request.
static struct task *ckpt_find_running(bool *gpu) {
    struct task *stuck = NULL;
    *gpu = false;
    complex_lockt(&pids_lock, 0);
    pthread_mutex_lock(&ckpt_park_lock);
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct task *t = entry->task;
        if (t == NULL || t == current || ckpt_task_is_leaving(t))
            continue;
        atomic_store_explicit(&t->ckpt_freeze_wanted, true, memory_order_release);
        if (atomic_load_explicit(&t->ckpt_frozen, memory_order_acquire))
            continue;
        // Blocked in the GPU renderer, where no poke reaches (task.h,
        // ckpt_in_gpu_call). It holds the render node, so the save leaves
        // its process out or refuses, and checks after the leave-out that
        // every task it keeps did park.
        if (atomic_load_explicit(&t->ckpt_in_gpu_call, memory_order_acquire)) {
            *gpu = true;
            continue;
        }
        if (stuck == NULL) {
            task_ref_cnt_mod(t, 1);
            stuck = t;
        }
    }
    // Those their cgroups hold are in the lot already, asleep.
    if (stuck != NULL)
        pthread_cond_broadcast(&ckpt_park_cond);
    pthread_mutex_unlock(&ckpt_park_lock);
    unlock(&pids_lock);
    return stuck;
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
    atomic_fetch_add_explicit(&ckpt_freeze_active, 1, memory_order_acq_rel);
    // Woken only AFTER every flag is set. A task woken while a sibling's flag
    // was still clear could run on, block again in something the freezer has
    // already passed, and never be asked a second time.
    bool gpu;
    struct task *stuck = ckpt_find_running(&gpu);
    struct task_snapshot snap = {0};
    if (stuck != NULL) {
        task_ref_cnt_mod(stuck, -1);
        // Without the memory for it, the passes below wake them one by one.
        if (task_snapshot_collect(&snap, false) == 0) {
            for (unsigned i = 0; i < snap.count; i++)
                if (snap.tasks[i] != current)
                    task_wake_for_freeze(snap.tasks[i]);
            // Not held while waiting: a clone that fails waits for the
            // references to its child, and would never have reached the lot.
            task_snapshot_release(&snap);
        }
    }

    int err = 0;
    for (unsigned spins = 0; ; spins++) {
        stuck = ckpt_find_running(&gpu);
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
        task_ref_cnt_mod(stuck, -1);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 2 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }

    // Say which tasks went through unparked: without it a save that worked
    // cannot tell whether a GPU call was there to be passed at all.
    if (err == 0 && gpu && task_snapshot_collect(&snap, false) == 0) {
        for (unsigned i = 0; i < snap.count; i++) {
            struct task *t = snap.tasks[i];
            if (t != current && !ckpt_task_is_leaving(t) &&
                    !atomic_load_explicit(&t->ckpt_frozen, memory_order_acquire) &&
                    atomic_load_explicit(&t->ckpt_in_gpu_call, memory_order_acquire))
                printk("checkpoint: pid %d (%s) is blocked in a GPU call; not waited for\n",
                       t->pid, t->comm);
        }
        task_snapshot_release(&snap);
    }
    if (err != 0 && blame != NULL) {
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
        task_ref_cnt_mod(stuck, -1);
        ckpt_thaw_all();
    }
    return err;
}
