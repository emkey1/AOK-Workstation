// Part of kernel/task.c, which #includes it here: pid namespaces, pid lookup, task snapshots and counts.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- Pid namespaces (kernel/pid_ns.h) --------------------------------------

struct pid_namespace *pid_ns_retain(struct pid_namespace *ns) {
    if (ns != NULL)
        atomic_fetch_add(&ns->refcount, 1);
    return ns;
}

void pid_ns_release(struct pid_namespace *ns) {
    while (ns != NULL && atomic_fetch_sub(&ns->refcount, 1) == 1) {
        struct pid_namespace *parent = ns->parent;
        acct_pid_ns_gone(ns);
        user_ns_release(ns->user_ns);
        free(ns->nr_of);
        free(ns->by_nr);
        free(ns);
        ns = parent;
    }
}

struct pid_namespace *pid_ns_new(struct pid_namespace *parent, struct user_namespace *owner, int *err) {
    if (parent != NULL && parent->level >= PID_NS_MAX_LEVEL) {
        *err = _EINVAL;
        return NULL;
    }
    struct pid_namespace *ns = calloc(1, sizeof(*ns));
    if (ns == NULL) {
        *err = _ENOMEM;
        return NULL;
    }
    ns->nr_of = calloc(MAX_PID + 1, sizeof(*ns->nr_of));
    ns->by_nr = calloc(MAX_PID + 1, sizeof(*ns->by_nr));
    if (ns->nr_of == NULL || ns->by_nr == NULL) {
        free(ns->nr_of);
        free(ns->by_nr);
        free(ns);
        *err = _ENOMEM;
        return NULL;
    }
    atomic_init(&ns->refcount, 1);
    ns->inode = ns_alloc_inum();
    ns->parent = pid_ns_retain(parent);
    ns->level = parent != NULL ? parent->level + 1 : 1;
    ns->user_ns = user_ns_retain(owner);
    return ns;
}

// Take back every number machine pid `id` has: in the namespace that
// numbered it and in each one above. Caller holds pids_lock.
void pid_ns_unnumber(dword_t id) {
    if (id > MAX_PID)
        return;
    struct pid *slot = &pids[id];
    struct pid_namespace *innermost = slot->numbered_ns;
    if (innermost == NULL)
        return;
    slot->numbered_ns = NULL;
    for (struct pid_namespace *ns = innermost; ns != NULL; ns = ns->parent) {
        pid_t_ nr = ns->nr_of[id];
        if (nr > 0 && nr <= MAX_PID && ns->by_nr[nr] == (pid_t_) id)
            ns->by_nr[nr] = 0;
        ns->nr_of[id] = 0;
    }
    pid_ns_release(innermost);
}

void pid_ns_unnumber_if_empty(dword_t id) {
    if (id <= MAX_PID && pid_empty(&pids[id]))
        pid_ns_unnumber(id);
}

// The next free number in `ns`, from the one after the last handed out and
// round again at the machine's limit, as Linux allocates them. 0 when the
// namespace is full. Caller holds pids_lock.
static pid_t_ pid_ns_next_nr(struct pid_namespace *ns) {
    pid_t_ limit = (pid_t_) task_pid_wrap();
    for (pid_t_ tries = 1; tries < limit; tries++) {
        pid_t_ nr = ns->last_nr + 1;
        if (nr >= limit)
            nr = 1;
        ns->last_nr = nr;
        pid_t_ holder = ns->by_nr[nr];
        // Free, or left behind by a slot that has since been given away.
        if (holder == 0 || ns->nr_of[holder] != nr || pid_empty(&pids[holder]))
            return nr;
    }
    return 0;
}

int pid_ns_number_task(struct task *task) {
    dword_t id = (dword_t) task->pid;
    if (id > MAX_PID)
        return _EINVAL;
    pid_ns_unnumber(id);
    if (task->pid_ns == NULL)
        return 0;
    for (struct pid_namespace *ns = task->pid_ns; ns != NULL; ns = ns->parent) {
        pid_t_ nr = pid_ns_next_nr(ns);
        if (nr == 0) {
            // Undo what this call numbered: the namespaces from the task's
            // down to this one.
            for (struct pid_namespace *done = task->pid_ns; done != ns; done = done->parent) {
                pid_t_ was = done->nr_of[id];
                if (was > 0 && done->by_nr[was] == (pid_t_) id)
                    done->by_nr[was] = 0;
                done->nr_of[id] = 0;
            }
            return _EAGAIN;
        }
        ns->nr_of[id] = nr;
        ns->by_nr[nr] = (pid_t_) id;
    }
    pids[id].numbered_ns = pid_ns_retain(task->pid_ns);
    return 0;
}

pid_t_ pid_ns_ckpt_number(const struct pid_namespace *ns, pid_t_ pid) {
    if (pid <= 0 || pid > MAX_PID || pid_empty(&pids[pid]))
        return 0;
    const pid_t_ nr = ns->nr_of[pid];
    return nr > 0 && nr <= MAX_PID && ns->by_nr[nr] == pid ? nr : 0;
}

void pid_ns_ckpt_set_number(struct pid_namespace *ns, pid_t_ pid, pid_t_ nr) {
    // (A process that was left out has none.)
    if (pid <= 0 || pid > MAX_PID || nr <= 0 || nr > MAX_PID || pid_empty(&pids[pid]))
        return;
    struct pid *slot = &pids[pid];
    ns->nr_of[pid] = nr;
    ns->by_nr[nr] = pid;
    if (slot->numbered_ns == NULL || pid_ns_in(ns, slot->numbered_ns)) {
        struct pid_namespace *was = slot->numbered_ns;
        slot->numbered_ns = pid_ns_retain(ns);
        pid_ns_release(was);
    }
}

bool pid_ns_in(const struct pid_namespace *ns, const struct pid_namespace *ancestor) {
    for (;;) {
        if (ns == ancestor)
            return true;
        if (ns == NULL)
            return false;
        ns = ns->parent;
    }
}

static __thread struct pid_ns_view pid_ns_view;

struct pid_ns_view pid_ns_look_from(struct pid_namespace *ns) {
    const struct pid_ns_view was = pid_ns_view;
    pid_ns_view = (struct pid_ns_view) {.on = true, .ns = ns};
    return was;
}

void pid_ns_look_back(struct pid_ns_view was) {
    pid_ns_view = was;
}

struct pid_namespace *current_pid_ns(void) {
    if (pid_ns_view.on)
        return pid_ns_view.ns;
    return current != NULL ? current->pid_ns : NULL;
}

pid_t_ pid_ns_shown(struct pid_namespace *viewer, pid_t_ pid) {
    if (viewer == NULL || pid <= 0)
        return pid;
    return pid <= MAX_PID ? viewer->nr_of[pid] : 0;
}

pid_t_ pid_ns_global(struct pid_namespace *viewer, pid_t_ pid) {
    if (viewer == NULL || pid <= 0)
        return pid;
    if (pid > MAX_PID)
        return PID_NS_NO_PID;
    pid_t_ machine = viewer->by_nr[pid];
    // (An entry a slot left behind names nothing: see pid_ns_next_nr.)
    if (machine <= 0 || machine > MAX_PID || viewer->nr_of[machine] != pid)
        return PID_NS_NO_PID;
    return machine;
}

pid_t_ current_pid_shown(pid_t_ pid) { return pid_ns_shown(current_pid_ns(), pid); }
pid_t_ current_pid_global(pid_t_ pid) { return pid_ns_global(current_pid_ns(), pid); }
pid_t_ task_pid_shown(struct task *task, pid_t_ pid) { return pid_ns_shown(task->pid_ns, pid); }

bool task_visible(struct task *task) {
    return pid_ns_in(task->pid_ns, current_pid_ns());
}

void tgroup_parent_note(struct task *task) {
    struct tgroup *group = task->group;
    if (group == NULL || group->leader != task)
        return;
    // 0 for a parent outside the process's pid namespace: its init's is.
    struct task *parent = task->parent;
    pid_t_ shown = parent != NULL && pid_ns_in(parent->pid_ns, task->pid_ns) ?
        task_pid_shown(task, parent->tgid) : 0;
    atomic_store_explicit(&group->parent_shown, shown, memory_order_relaxed);
}

bool task_is_init_seen_from_inside(struct task *task) {
    struct pid_namespace *ns = task->pid_ns;
    if (ns == NULL || task->tgid != atomic_load(&ns->init_pid))
        return false;
    return pid_ns_in(current_pid_ns(), ns);
}

// The namespace a pid slot's holder is in: its task's, or -- a group or
// session that has outlived its leader keeps the number -- a member's.
// Caller holds pids_lock.
static bool pid_slot_visible(struct pid *pid, struct pid_namespace *viewer) {
    struct task *task = pid->task;
    if (task == NULL && !list_empty(&pid->pgroup))
        task = list_first_entry(&pid->pgroup, struct tgroup, pgroup)->leader;
    if (task == NULL && !list_empty(&pid->session))
        task = list_first_entry(&pid->session, struct tgroup, session)->leader;
    return task != NULL && pid_ns_in(task->pid_ns, viewer);
}

pid_t_ current_pid_shown_or_zero(pid_t_ pid) {
    struct pid_namespace *viewer = current_pid_ns();
    if (viewer == NULL || pid <= 0)
        return pid;
    complex_lockt(&pids_lock, 0);
    struct pid *slot = pid_get_global((dword_t) pid);
    bool visible = slot != NULL && pid_slot_visible(slot, viewer);
    unlock(&pids_lock);
    return visible ? pid_ns_shown(viewer, pid) : 0;
}

struct pid *pid_get(dword_t id) {
    struct pid_namespace *viewer = current_pid_ns();
    if (viewer == NULL)
        return pid_get_global(id);
    struct pid *pid = pid_get_global((dword_t) pid_ns_global(viewer, (pid_t_) id));
    if (pid != NULL && !pid_slot_visible(pid, viewer))
        return NULL;
    return pid;
}

struct task *pid_get_task_zombie(dword_t id) {
    struct pid *pid = pid_get(id);
    if (pid == NULL)
        return NULL;
    struct task *task = pid->task;
    return task;
}

struct task *pid_get_task(dword_t id) {
    struct task *task = pid_get_task_zombie(id);
    if (task != NULL && task->zombie)
        return NULL;
    return task;
}

struct task *pid_get_task_ref(dword_t id) {
    complex_lockt(&pids_lock, 0);
    struct task *task = pid_get_task(id);
    if (task != NULL)
        task_ref_cnt_mod(task, 1);
    unlock(&pids_lock);
    return task;
}

struct task *pid_get_task_zombie_ref(dword_t id) {
    complex_lockt(&pids_lock, 0);
    struct task *task = pid_get_task_zombie(id);
    if (task != NULL)
        task_ref_cnt_mod(task, 1);
    unlock(&pids_lock);
    return task;
}

// do_exit() takes the exiting task's general_lock and, still holding it, waits
// in exit_wait_needed() for every other reference on the task to go. So a
// caller that holds a reference -- which is every caller reaching another task
// through a pid -- and then blocks on that lock waits for the exit while the
// exit waits for it, and both stop for good: the reader, the exiting process,
// and whoever waits for that process. c0ccaed3 found it in /proc/meminfo and
// /proc/net, fs/sock/netlink.c in the socket walks, and /proc/<pid>/* had a dozen more
// copies, one per handler.
//
// Any other holder is an ordinary critical section and is waited out -- a busy
// process must not drop out of a listing, and a zombie, whose lock do_exit
// released, must stay readable even while another reader holds it. Only the
// exiting task holding its OWN lock is the teardown, and then the answer is
// false: whatever the caller wanted (mm, fd table, fs, credentials) is being
// released, and the caller treats it as the process having gone.
static bool task_lock_held_by_its_exit(struct task *task) {
    if (!task->exiting)
        return false;
    // The CLI's first task runs on the main thread and never had task->thread
    // pointed at it, so there is nothing to compare the owner with.
    if (!task->host_thread_started)
        return true;
    return pthread_equal(__atomic_load_n(&task->general_lock.owner, __ATOMIC_RELAXED),
                         task->thread);
}

bool task_lock_unless_exiting(struct task *task) {
    while (trylock(&task->general_lock) != 0) {
        if (task_lock_held_by_its_exit(task))
            return false;
        nanosleep(&lock_pause, NULL);
    }
    return true;
}

void task_snapshot_release(struct task_snapshot *snapshot) {
    for (unsigned i = 0; i < snapshot->count; i++)
        task_ref_cnt_mod(snapshot->tasks[i], -1);
    free(snapshot->tasks);
    snapshot->tasks = NULL;
    snapshot->count = 0;
}

static int task_snapshot_collect_common(struct task_snapshot *snapshot,
        bool leaders_only, bool with_leaving) {
    unsigned cap = 0;
    complex_lockt(&pids_lock, 0);
    struct pid *pid_entry;
    list_for_each_entry(&alive_pids_list, pid_entry, alive) {
        struct task *task = pid_entry->task;
        if (task == NULL)
            continue;
        if (!with_leaving && (task->zombie || task->exiting))
            continue;
        if (leaders_only && !task_is_leader(task))
            continue;
        if (snapshot->count == cap) {
            unsigned new_cap = cap ? cap * 2 : 64;
            struct task **new_tasks = realloc(snapshot->tasks, sizeof(*new_tasks) * new_cap);
            if (new_tasks == NULL) {
                unlock(&pids_lock);
                task_snapshot_release(snapshot);
                return _ENOMEM;
            }
            snapshot->tasks = new_tasks;
            cap = new_cap;
        }
        task_ref_cnt_mod(task, 1);
        snapshot->tasks[snapshot->count++] = task;
    }
    unlock(&pids_lock);
    return 0;
}

int task_snapshot_collect(struct task_snapshot *snapshot, bool leaders_only) {
    return task_snapshot_collect_common(snapshot, leaders_only, false);
}

// Zombies and tasks inside or past do_exit too. A checkpoint needs both: a
// zombie is a status its parent has not collected, and a thread group's
// leader that exited ahead of its threads stays in the pid table as the task
// the group's exit is reported as (kernel/exit.c). The collection above skips
// both -- right for everything else that walks tasks, and it is how a save
// silently lost every zombie in the image.
int task_snapshot_collect_all(struct task_snapshot *snapshot) {
    return task_snapshot_collect_common(snapshot, false, true);
}

// "aarch64(n)" on every Apple device: what a program compiled into AOK-Workstation
// and running as host code (/AOK/native) is, whichever root is booted.
#if defined(__aarch64__)
#define NATIVE_ARCH_ENTRY "aarch64(n)"
#elif defined(__x86_64__)
#define NATIVE_ARCH_ENTRY "x86_64(n)"
#else
#define NATIVE_ARCH_ENTRY "native(n)"
#endif

const char *task_arch_name(struct task *task) {
    if (task->native_running != NULL)
        return NATIVE_ARCH_ENTRY;
    if (task->mm == NULL)
        return "-";
    return guest_abi_desc(task->abi).uname_machine;
}

struct pid *pid_get_last_allocated(void) {
    if (!last_allocated_pid) {
        return NULL;
    }
    return pid_get(last_allocated_pid);
}

inline void task_ref_cnt_mod(struct task *task, int value) { // value should only be -1 or 1.
    // Keep track of how many threads are referencing this task. This used to
    // be skipped when doEnableExtraLocking was off, but the flag is a live
    // preference toggle: flipping it mid-run left counts taken under one
    // setting and released under the other permanently imbalanced. The count
    // gates task teardown, so it is now maintained unconditionally; as a
    // lock-free atomic it is cheap enough to always be on.
    if(task == NULL) {
        if(current != NULL) {
            task = current;
        } else {
            return;
        }
    }

    if (value != 1 && value != -1) {
        printk("ERROR: invalid task refcount delta %d for %s:%d\n",
               value, task->comm, task->pid);
        return;
    }

    int old_count = atomic_load_explicit(&task->reference.count, memory_order_relaxed);
    do {
        if(((old_count + value) < 0) && (task->pid > 9)) { // Prevent the count from going negative.
            void *caller = __builtin_return_address(0);
            Dl_info caller_info = {};
            const char *caller_name = "?";
            ptrdiff_t caller_offset = 0;
            if (caller != NULL && dladdr(caller, &caller_info) != 0 && caller_info.dli_sname != NULL) {
                caller_name = caller_info.dli_sname;
                caller_offset = (char *) caller - (char *) caller_info.dli_saddr;
            }
            printk("ERROR: Attempt to decrement task reference count to be negative, ignoring(%s:%d) (%d - %d) caller=%s+%td addr=%p\n",
                   task->comm, task->pid, old_count, value, caller_name, caller_offset, caller);
            return;
        }
    } while (!atomic_compare_exchange_weak_explicit(&task->reference.count, &old_count, old_count + value,
                                                    memory_order_acq_rel, memory_order_relaxed));
}

// How many PROCESSES one user has, for RLIMIT_NPROC. Thread group leaders
// only: a threaded process is one process however many host threads it runs.
dword_t task_count_for_uid(uid_t_ uid) {
    dword_t count = 0;
    complex_lockt(&pids_lock, 0);
    for (dword_t id = 1; id < MAX_PID; id++) {
        struct task *task = pid_get_task_global(id);
        if (task != NULL && task->uid == uid && task->pid == task->tgid)
            count++;
    }
    unlock(&pids_lock);
    return count;
}

// Would one more process for `task` take some user past RLIMIT_NPROC? Linux
// counts processes per (user namespace, real uid), and charges each one at
// every level up to the initial namespace: in its own namespace under its own
// uid, and in each namespace above under the owner of the namespace below it
// (inc_rlimit_ucounts). The limit at the first level is the task's own soft
// limit; at each one above, the one the namespace below was made with
// (user_namespace.nproc_max) -- so raising the soft limit inside a namespace
// buys nothing past what its creator had (is_rlimit_overlimit). Processes,
// not threads, as everywhere here.
bool task_nproc_exceeded(struct task *task, rlim_t_ soft) {
    struct user_namespace *chain_ns[USER_NS_MAX_LEVEL + 2];
    uid_t_ chain_uid[USER_NS_MAX_LEVEL + 2];
    rlim_t_ chain_max[USER_NS_MAX_LEVEL + 2];
    dword_t count[USER_NS_MAX_LEVEL + 2] = {0};
    int levels = 0;
    struct user_namespace *ns = task->user_ns;
    uid_t_ uid = task->uid;
    rlim_t_ max = soft;
    for (;;) {
        chain_ns[levels] = ns;
        chain_uid[levels] = uid;
        chain_max[levels] = max;
        levels++;
        if (ns == NULL || levels == USER_NS_MAX_LEVEL + 2)
            break;
        uid = ns->owner;
        max = ns->nproc_max;
        ns = ns->parent;
    }
    bool limited = false;
    for (int i = 0; i < levels; i++)
        limited |= chain_max[i] != RLIM_INFINITY_;
    if (!limited)
        return false;
    complex_lockt(&pids_lock, 0);
    for (dword_t id = 1; id < MAX_PID; id++) {
        struct task *other = pid_get_task_global(id);
        if (other == NULL || other->pid != other->tgid)
            continue;
        // Up its chain, against ours.
        struct user_namespace *at = other->user_ns;
        uid_t_ as = other->uid;
        for (int depth = 0; depth < USER_NS_MAX_LEVEL + 2; depth++) {
            for (int i = 0; i < levels; i++)
                if (chain_ns[i] == at && chain_uid[i] == as)
                    count[i]++;
            if (at == NULL)
                break;
            as = at->owner;
            at = at->parent;
        }
    }
    unlock(&pids_lock);
    for (int i = 0; i < levels; i++)
        if (chain_max[i] != RLIM_INFINITY_ && count[i] >= chain_max[i])
            return true;
    return false;
}

dword_t get_count_of_blocked_tasks(void) {
    // task_ref_cnt_mod(current, 1);  // Not needed?
    dword_t res = 0;
    struct pid *pid_entry;
    complex_lockt(&pids_lock, 0);
    list_for_each_entry(&alive_pids_list, pid_entry, alive) {
        if (pid_entry->task->io_block) {
            res++;
        }
    }
    // task_ref_cnt_mod(current, -1);
    unlock(&pids_lock);
    return res;
}

dword_t get_count_of_alive_tasks(void) {
    complex_lockt(&pids_lock, 0);
    dword_t res = 0;
    struct list *item;
    list_for_each(&alive_pids_list, item) {
        res++;
    }
    unlock(&pids_lock);
    return res;
}
