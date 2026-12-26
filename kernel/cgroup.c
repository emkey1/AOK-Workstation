// The cgroup v2 hierarchy: see kernel/cgroup.h. The files' names, contents,
// accepted values and errors are Linux 6.12's, measured (tests/manual/
// cgroup_freeze_kill.c and cgroup_memory.c hold the results).
#include <ctype.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "debug.h"
#include "emu/memory.h"
#include "kernel/calls.h"
#include "kernel/cgroup.h"
#include "kernel/checkpoint.h"
#include "kernel/errno.h"
#include "kernel/mm.h"
#include "kernel/pid_ns.h"
#include "kernel/signal.h"
#include "kernel/swap.h"
#include "kernel/task.h"
#include "util/list.h"

enum { CTL_CPU = 1, CTL_IO = 2, CTL_MEMORY = 4, CTL_PIDS = 8 };
#define CTL_ALL (CTL_CPU | CTL_IO | CTL_MEMORY | CTL_PIDS)
// The ones Linux calls domain controllers: a cgroup that hands these to its
// children may have no processes of its own. cpu and pids also work by thread.
#define CTL_DOMAIN (CTL_IO | CTL_MEMORY)
static const struct { const char *name; uint8_t bit; } controllers[] = {
    {"cpu", CTL_CPU}, {"io", CTL_IO}, {"memory", CTL_MEMORY}, {"pids", CTL_PIDS},
};

enum mem_event {
    EV_LOW, EV_HIGH, EV_MAX, EV_OOM, EV_OOM_KILL, EV_OOM_GROUP_KILL, EV_COUNT
};
#define MEM_NO_LIMIT UINT64_MAX
#define PIDS_NO_LIMIT UINT64_MAX
#define CPU_QUOTA_NO_LIMIT UINT64_MAX
#define CPU_WEIGHT_DEFAULT 100
#define IO_WEIGHT_DEFAULT 100

struct cgroup {
    atomic_uint refs;
    struct cgroup *parent;              // a reference
    struct list children, siblings;     // no references: gone from here at rmdir
    char *path;
    bool dead;
    bool freeze;                        // cgroup.freeze, this cgroup's own
    bool threaded;                      // cgroup.type == "threaded"
    uint8_t subtree_control;
    uint64_t kill_gen;                  // kill_seq at the last cgroup.kill
    // What cgroup.events said when it was last announced.
    bool populated_shown, frozen_shown;
    atomic_uint events_seq, mem_events_seq, mem_events_local_seq;

    _Atomic uint64_t mem_max;           // pages
    _Atomic uint64_t swap_max;          // pages
    _Atomic uint64_t mem_peak;          // pages
    _Atomic uint64_t mem_high;          // pages, soft limit: throttle, never OOM
    _Atomic uint64_t mem_low, mem_min;  // pages, reclaim/oom protection
    _Atomic bool oom_group;
    _Atomic uint64_t events[EV_COUNT], events_local[EV_COUNT];
    // Pages counted more than once when the processes' own counts are added up,
    // as of the last full look, and when that was.
    _Atomic uint64_t mem_shared;
    _Atomic uint64_t mem_shared_at_ns;

    // pids controller: tasks (threads) in this cgroup and below.
    _Atomic uint64_t pids_max, pids_peak;
    _Atomic uint64_t pids_events, pids_events_local;

    // cpu and io controllers: values are kept and reported faithfully; see the
    // notes beside write_cpu_max and write_io_max on what is and is not enforced.
    _Atomic uint64_t cpu_max_quota, cpu_max_period; // microseconds
    _Atomic uint32_t cpu_weight;                    // 1..10000
    _Atomic uint32_t io_weight;                     // 1..10000
    lock_t io_max_lock;
    char io_max_text[256];

    // Pressure (PSI) stall time actually spent waiting on this cgroup.
    atomic_uint_least64_t psi_some_total_ns;
};

static struct cgroup root_cgroup = {
    .refs = 1,
    .children = {&root_cgroup.children, &root_cgroup.children},
    .path = "/",
    .populated_shown = true,
    .events_seq = 1, .mem_events_seq = 1, .mem_events_local_seq = 1,
    .mem_max = MEM_NO_LIMIT, .swap_max = MEM_NO_LIMIT, .mem_high = MEM_NO_LIMIT,
    .pids_max = PIDS_NO_LIMIT,
    .cpu_max_quota = CPU_QUOTA_NO_LIMIT, .cpu_max_period = 100000,
    .cpu_weight = CPU_WEIGHT_DEFAULT, .io_weight = IO_WEIGHT_DEFAULT,
};
struct cgroup *const cgroup_root = &root_cgroup;

_Atomic int cgroup_freezes;
static uint64_t kill_seq;               // pids_lock
static _Atomic int mem_limits;          // cgroups with a memory.max
static _Atomic int swap_limits;         // and with a memory.swap.max
static _Atomic int mem_users;           // cgroups whose children have memory.*
static _Atomic int pids_limits;         // cgroups with a pids.max
static _Atomic int mem_highs;           // cgroups with a memory.high

struct cgroup *cgroup_retain(struct cgroup *cg) {
    atomic_fetch_add_explicit(&cg->refs, 1, memory_order_relaxed);
    return cg;
}

void cgroup_release(struct cgroup *cg) {
    while (cg != NULL && atomic_fetch_sub_explicit(&cg->refs, 1, memory_order_acq_rel) == 1) {
        struct cgroup *parent = cg->parent;
        free(cg->path);
        free(cg);
        cg = parent;
    }
}

const char *cgroup_path(const struct cgroup *cg) {
    return cg->path;
}

struct cgroup *cgroup_parent(const struct cgroup *cg) {
    return cg->parent;
}

bool cgroup_is_dead(const struct cgroup *cg) {
    return cg->dead;
}

static bool cgroup_within(const struct cgroup *cg, const struct cgroup *top) {
    while (cg != NULL && cg != top)
        cg = cg->parent;
    return cg == top;
}

struct cgroup *cgroup_common_ancestor(struct cgroup *a, struct cgroup *b) {
    while (!cgroup_within(b, a))
        a = a->parent;
    return a;
}

// A process with no cgroup of its own recorded is in the root.
static struct cgroup *group_cgroup(struct tgroup *group) {
    return group->cgroup != NULL ? group->cgroup : cgroup_root;
}

struct cgroup *cgroup_of_group(struct tgroup *group) {
    return cgroup_retain(group_cgroup(group));
}

// A thread's own cgroup, falling back to its process's domain cgroup.
static struct cgroup *task_cgroup(struct task *task) {
    if (task == NULL)
        return cgroup_root;
    return task->cgroup != NULL ? task->cgroup :
        (task->group != NULL ? group_cgroup(task->group) : cgroup_root);
}
struct cgroup *cgroup_of_task(struct task *task) {
    return cgroup_retain(task_cgroup(task));
}
bool cgroup_is_threaded(const struct cgroup *cg) {
    return cg->threaded;
}

void cgroup_path_of_task(struct task *task, char *buf, size_t size) {
    complex_lockt(&pids_lock, 0);
    struct cgroup *cg = task_cgroup(task);
    snprintf(buf, size, "%s%s", cg->path, cg->dead ? " (deleted)" : "");
    unlock(&pids_lock);
}

static uint8_t controllers_offered(const struct cgroup *cg) {
    return cg->parent == NULL ? CTL_ALL : cg->parent->subtree_control;
}

// A cgroup carries a controller's files when its parent enabled that
// controller. The root has no parent; AOK's accounting and event paths are
// written around root being a pure hierarchy anchor (as in upstream AOK).
static bool has_controller(const struct cgroup *cg, uint8_t bit) {
    if (cg->parent == NULL)
        return false;
    // Domain controllers cannot be enabled in a threaded subtree.
    if (cg->threaded && (bit & CTL_DOMAIN))
        return false;
    return (cg->parent->subtree_control & bit) != 0;
}

#define has_memory(cg) has_controller(cg, CTL_MEMORY)
#define has_pids(cg) has_controller(cg, CTL_PIDS)
#define has_cpu(cg) has_controller(cg, CTL_CPU)
#define has_io(cg) has_controller(cg, CTL_IO)

// Frozen by its own cgroup.freeze or by one above it.
static bool asked_to_freeze(const struct cgroup *cg) {
    for (; cg != NULL; cg = cg->parent)
        if (cg->freeze)
            return true;
    return false;
}

static bool mem_limited(const struct cgroup *cg) {
    for (; cg != NULL; cg = cg->parent)
        if (atomic_load_explicit(&cg->mem_max, memory_order_relaxed) != MEM_NO_LIMIT)
            return true;
    return false;
}

// The process an entry of alive_pids_list stands for, if it has threads left:
// a zombie is out of its cgroup, as on Linux.
static struct tgroup *process_of(struct pid *entry) {
    struct task *task = entry->task;
    if (task == NULL || task->group == NULL || task->group->leader != task ||
            list_empty(&task->group->threads))
        return NULL;
    return task->group;
}

struct task_list {
    struct task **tasks;
    unsigned count, cap;
};

static void task_list_add_locked(struct task_list *list, struct task *task) {
    if (list->count == list->cap) {
        unsigned cap = list->cap != 0 ? list->cap * 2 : 32;
        struct task **tasks = realloc(list->tasks, cap * sizeof(*tasks));
        if (tasks == NULL)
            return;
        list->tasks = tasks;
        list->cap = cap;
    }
    task_ref_cnt_mod(task, 1);
    list->tasks[list->count++] = task;
}

static void task_list_release(struct task_list *list) {
    for (unsigned i = 0; i < list->count; i++)
        task_ref_cnt_mod(list->tasks[i], -1);
    free(list->tasks);
    *list = (struct task_list) {};
}

// ---------------------------------------------------------------- events

static void cgroup_state_locked(struct cgroup *cg, bool *populated, bool *frozen) {
    *populated = false;
    *frozen = asked_to_freeze(cg);
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct tgroup *group = process_of(entry);
        if (group == NULL)
            continue;
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links) {
            if (!cgroup_within(task_cgroup(thread), cg))
                continue;
            *populated = true;
            if (!*frozen)
                return;
            *frozen = atomic_load(&thread->cgroup_quiet);
        }
    }
}

struct cgroup_list {
    struct cgroup **cgs;
    unsigned count, cap;
};

static void events_look_locked(struct cgroup *cg, struct cgroup_list *changed) {
    bool populated, frozen;
    cgroup_state_locked(cg, &populated, &frozen);
    if (populated == cg->populated_shown && frozen == cg->frozen_shown)
        return;
    cg->populated_shown = populated;
    cg->frozen_shown = frozen;
    atomic_fetch_add_explicit(&cg->events_seq, 1, memory_order_release);
    if (changed->count == changed->cap) {
        unsigned cap = changed->cap != 0 ? changed->cap * 2 : 8;
        struct cgroup **cgs = realloc(changed->cgs, cap * sizeof(*cgs));
        if (cgs == NULL)
            return;
        changed->cgs = cgs;
        changed->cap = cap;
    }
    changed->cgs[changed->count++] = cgroup_retain(cg);
}

static void events_look_below_locked(struct cgroup *cg, struct cgroup_list *changed) {
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings) {
        events_look_locked(child, changed);
        events_look_below_locked(child, changed);
    }
}

// cgroup.events of `cg`, of those above it and, for a freeze, of those below:
// announce the ones that now say something else. Nothing held.
static void events_update(struct cgroup *cg, bool below) {
    struct cgroup_list changed = {};
    complex_lockt(&pids_lock, 0);
    for (struct cgroup *c = cg; c != NULL; c = c->parent)
        events_look_locked(c, &changed);
    if (below)
        events_look_below_locked(cg, &changed);
    unlock(&pids_lock);
    for (unsigned i = 0; i < changed.count; i++) {
        cgroup2_file_changed(changed.cgs[i], "cgroup.events");
        cgroup_release(changed.cgs[i]);
    }
    free(changed.cgs);
}

void cgroup_note_exit(struct cgroup *cg) {
    events_update(cg, false);
}

// ---------------------------------------------------------------- tasks

// What its cgroup asks of a task, wherever that changes: pids_lock held.
static void task_follow_cgroup_locked(struct task *task, struct cgroup *cg) {
    atomic_store_explicit(&task->cgroup_freeze, asked_to_freeze(cg), memory_order_release);
    atomic_store_explicit(&task->cgroup_charge_left, 0, memory_order_relaxed);
    atomic_store_explicit(&task->cgroup_charged, mem_limited(cg), memory_order_release);
}

void cgroup_task_born(struct task *task) {
    atomic_store_explicit(&task->cgroup_quiet, false, memory_order_relaxed);
    atomic_store_explicit(&task->cgroup_parked, false, memory_order_relaxed);
    task->cgroup_mem_look = false;
    if (task->cgroup == NULL && task->group != NULL)
        task->cgroup = cgroup_retain(group_cgroup(task->group));
    task_follow_cgroup_locked(task, task_cgroup(task));
}

uint64_t cgroup_fork_begin(void) {
    complex_lockt(&pids_lock, 0);
    uint64_t seq = kill_seq;
    unlock(&pids_lock);
    return seq;
}

bool cgroup_fork_locked(struct tgroup *parent, struct tgroup *child, struct task *task,
        uint64_t began, struct cgroup *into) {
    struct cgroup *cg = into != NULL ? into : group_cgroup(parent);
    if (child != NULL)
        child->cgroup = cgroup_retain(cg);
    cgroup_release(task->cgroup);
    task->cgroup = cgroup_retain(cg);
    task_follow_cgroup_locked(task, cg);
    for (; cg != NULL; cg = cg->parent)
        if (cg->kill_gen > began)
            return true;
    return false;
}

// The tree's threads, or its processes' leaders, each with a reference.
static void tasks_below_locked(struct cgroup *cg, bool leaders, struct task_list *list) {
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct tgroup *group = process_of(entry);
        if (group == NULL)
            continue;
        if (leaders) {
            if (cgroup_within(group_cgroup(group), cg))
                task_list_add_locked(list, group->leader);
            continue;
        }
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links)
            if (cgroup_within(task_cgroup(thread), cg))
                task_list_add_locked(list, thread);
    }
}

// Every task that takes its orders from `cg`, those still being made included:
// they have their parent's group until they get their own.
static void follow_below_locked(struct cgroup *cg) {
    // Under the lot's lock: a task on its way out of the lot after a thaw has
    // cleared cgroup_quiet by the time a new freeze can ask it to stop.
    checkpoint_lot_lock();
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct tgroup *group = process_of(entry);
        if (group == NULL)
            continue;
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links)
            if (cgroup_within(task_cgroup(thread), cg))
                task_follow_cgroup_locked(thread, task_cgroup(thread));
    }
    checkpoint_lot_unlock();
}

// ---------------------------------------------------------------- the tree

struct cgroup *cgroup_create(struct cgroup *parent, const char *name) {
    if (strchr(name, '\n') != NULL)
        return ERR_PTR(_EINVAL);
    struct cgroup *cg = calloc(1, sizeof(*cg));
    if (cg == NULL)
        return ERR_PTR(_ENOMEM);
    size_t size = strlen(parent->path) + strlen(name) + 2;
    cg->path = malloc(size);
    if (cg->path == NULL) {
        free(cg);
        return ERR_PTR(_ENOMEM);
    }
    snprintf(cg->path, size, "%s/%s", parent->parent == NULL ? "" : parent->path, name);
    atomic_init(&cg->refs, 1);
    atomic_init(&cg->events_seq, 1);
    atomic_init(&cg->mem_events_seq, 1);
    atomic_init(&cg->mem_events_local_seq, 1);
    atomic_init(&cg->mem_max, MEM_NO_LIMIT);
    atomic_init(&cg->swap_max, MEM_NO_LIMIT);
    atomic_init(&cg->mem_high, MEM_NO_LIMIT);
    atomic_init(&cg->mem_low, 0);
    atomic_init(&cg->mem_min, 0);
    atomic_init(&cg->pids_max, PIDS_NO_LIMIT);
    atomic_init(&cg->pids_peak, 0);
    atomic_init(&cg->pids_events, 0);
    atomic_init(&cg->pids_events_local, 0);
    atomic_init(&cg->cpu_max_quota, CPU_QUOTA_NO_LIMIT);
    atomic_init(&cg->cpu_max_period, 100000);
    atomic_init(&cg->cpu_weight, CPU_WEIGHT_DEFAULT);
    atomic_init(&cg->io_weight, IO_WEIGHT_DEFAULT);
    atomic_init(&cg->psi_some_total_ns, 0);
    lock_init(&cg->io_max_lock, "cgroup_io_max\0\0");
    cg->threaded = parent->threaded;
    list_init(&cg->children);
    cg->parent = cgroup_retain(parent);
    complex_lockt(&pids_lock, 0);
    bool dead = parent->dead;
    if (!dead) {
        list_add_tail(&parent->children, &cg->siblings);
        cg->frozen_shown = asked_to_freeze(parent);
    }
    unlock(&pids_lock);
    if (dead) {
        cgroup_release(cg);
        return ERR_PTR(_ENODEV);
    }
    return cg;
}

static void limit_set(_Atomic uint64_t *limit, _Atomic int *limits, uint64_t pages) {
    uint64_t was = atomic_exchange(limit, pages);
    if ((was == MEM_NO_LIMIT) != (pages == MEM_NO_LIMIT))
        atomic_fetch_add(limits, pages == MEM_NO_LIMIT ? -1 : 1);
}

static void mem_max_set(struct cgroup *cg, uint64_t pages) {
    limit_set(&cg->mem_max, &mem_limits, pages);
}

static void swap_max_set(struct cgroup *cg, uint64_t pages) {
    limit_set(&cg->swap_max, &swap_limits, pages);
}

static void mem_high_set(struct cgroup *cg, uint64_t pages) {
    limit_set(&cg->mem_high, &mem_highs, pages);
}

static void pids_max_set(struct cgroup *cg, uint64_t max) {
    limit_set(&cg->pids_max, &pids_limits, max);
}

int cgroup_remove(struct cgroup *cg) {
    int err = 0;
    complex_lockt(&pids_lock, 0);
    bool populated, frozen;
    cgroup_state_locked(cg, &populated, &frozen);
    if (cg->parent == NULL || populated || !list_empty(&cg->children)) {
        err = _EBUSY;
    } else if (!cg->dead) {
        cg->dead = true;
        list_remove(&cg->siblings);
        if (cg->freeze)
            atomic_fetch_sub(&cgroup_freezes, 1);
        cg->freeze = false;
        if (cg->subtree_control & CTL_MEMORY)
            atomic_fetch_sub(&mem_users, 1);
        cg->subtree_control = 0;
        mem_max_set(cg, MEM_NO_LIMIT);
        swap_max_set(cg, MEM_NO_LIMIT);
        mem_high_set(cg, MEM_NO_LIMIT);
        pids_max_set(cg, PIDS_NO_LIMIT);
    }
    unlock(&pids_lock);
    return err;
}

// ---------------------------------------------------------------- moving

// Linux's strstrip.
static char *strip(char *s) {
    while (isspace((unsigned char) *s))
        s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char) s[len - 1]))
        s[--len] = '\0';
    return s;
}

// Linux's kstrtoint with base 0 on stripped text.
static int parse_int(char *text, int *out) {
    char *s = strip(text), *digits = s + (*s == '-' || *s == '+'), *end;
    if (!isdigit((unsigned char) *digits))
        return _EINVAL;
    errno = 0;
    long long v = strtoll(s, &end, 0);
    if (*end != '\0')
        return _EINVAL;
    if (errno == ERANGE || v > INT_MAX || v < INT_MIN)
        return _ERANGE;
    *out = (int) v;
    return 0;
}

int cgroup_move_parse(char *text, pid_t_ *pid, struct cgroup **from) {
    int value;
    if (parse_int(text, &value) < 0 || value < 0)
        return _EINVAL;
    int err = _ESRCH;
    complex_lockt(&pids_lock, 0);
    struct task *task = value == 0 ? current : pid_get_task((pid_t_) value);
    if (task != NULL && task->group != NULL) {
        *from = cgroup_of_task(task);
        *pid = (pid_t_) value;
        err = 0;
    }
    unlock(&pids_lock);
    return err;
}

int cgroup_threads_parse(char *text, pid_t_ *pid, struct cgroup **from) {
    return cgroup_move_parse(text, pid, from);
}

static bool has_populated_child(struct cgroup *cg) {
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings) {
        bool populated, frozen;
        cgroup_state_locked(child, &populated, &frozen);
        if (populated)
            return true;
    }
    return false;
}

int cgroup_move(pid_t_ pid, struct cgroup *to) {
    int err = 0;
    struct cgroup *from = NULL;
    struct task_list wake = {};
    complex_lockt(&pids_lock, 0);
    struct task *task = pid == 0 ? current : pid_get_task(pid);
    struct tgroup *group = task != NULL ? task->group : NULL;
    if (group == NULL)
        err = _ESRCH;
    else if (to->threaded)
        err = _EBUSY; // a process cannot be attached to a threaded cgroup
    else if (to->dead)
        err = _ENODEV;
    else if (group_cgroup(group) == to || list_empty(&group->threads))
        ;   // there already, or a zombie, which is nowhere
    else if (to->parent != NULL && ((to->subtree_control & CTL_DOMAIN) ||
                (to->subtree_control != 0 && has_populated_child(to))))
        err = _EBUSY;
    else {
        from = cgroup_of_group(group);
        cgroup_release(group->cgroup);
        group->cgroup = cgroup_retain(to);
        struct task *thread;
        checkpoint_lot_lock();
        list_for_each_entry(&group->threads, thread, group_links) {
            cgroup_release(thread->cgroup);
            thread->cgroup = cgroup_retain(to);
            task_follow_cgroup_locked(thread, to);
            if (atomic_load_explicit(&thread->cgroup_freeze, memory_order_relaxed))
                task_list_add_locked(&wake, thread);
        }
        checkpoint_lot_unlock();
    }
    unlock(&pids_lock);
    for (unsigned i = 0; i < wake.count; i++)
        task_wake_for_freeze(wake.tasks[i]);
    task_list_release(&wake);
    if (from != NULL) {
        events_update(from, false);
        events_update(to, false);
        cgroup_release(from);
    }
    return err;
}

// cgroup.threads: write a thread's tid. Into a threaded cgroup, that moves the
// one thread; into a domain cgroup it may only name a thread-group leader, in
// which case the whole process moves (Linux's cgroup_threads_write).
int cgroup_threads_move(pid_t_ pid, struct cgroup *to) {
    int err = 0;
    struct cgroup *from = NULL;
    struct task_list wake = {};
    complex_lockt(&pids_lock, 0);
    struct task *task = pid == 0 ? current : pid_get_task(pid);
    if (task == NULL || task->group == NULL || list_empty(&task->group->threads)) {
        err = _ESRCH;
    } else if (to->dead) {
        err = _ENODEV;
    } else if (!to->threaded) {
        if (task != task->group->leader)
            err = _EINVAL;
        else {
            unlock(&pids_lock);
            return cgroup_move(pid, to);
        }
    } else if (task_cgroup(task) == to) {
        ; // already there
    } else {
        from = cgroup_of_task(task);
        cgroup_release(task->cgroup);
        task->cgroup = cgroup_retain(to);
        checkpoint_lot_lock();
        task_follow_cgroup_locked(task, to);
        if (atomic_load_explicit(&task->cgroup_freeze, memory_order_relaxed))
            task_list_add_locked(&wake, task);
        checkpoint_lot_unlock();
    }
    unlock(&pids_lock);
    for (unsigned i = 0; i < wake.count; i++)
        task_wake_for_freeze(wake.tasks[i]);
    task_list_release(&wake);
    if (from != NULL) {
        events_update(from, false);
        events_update(to, false);
        cgroup_release(from);
    }
    return err;
}

// ---------------------------------------------------------------- freeze

bool cgroup_freeze_wanted(void) {
    return atomic_load_explicit(&cgroup_freezes, memory_order_relaxed) != 0 &&
        current != NULL && !current->exiting &&
        atomic_load_explicit(&current->cgroup_freeze, memory_order_acquire);
}

static void quiet_changed(void) {
    // Said first, then asked; the write of 1 asks first, then looks.
    if (atomic_load(&cgroup_freezes) == 0)
        return;
    complex_lockt(&pids_lock, 0);
    struct cgroup *cg = cgroup_of_task(current);
    unlock(&pids_lock);
    events_update(cg, false);
    cgroup_release(cg);
}

void cgroup_task_quiet(void) {
    if (current == NULL || atomic_load_explicit(&current->cgroup_quiet, memory_order_relaxed))
        return;
    atomic_store(&current->cgroup_quiet, true);
    quiet_changed();
}

// A task that comes out of a stop while its cgroup is frozen goes straight to
// the parking lot without running anything, so it goes on counting as frozen,
// as a stopped task sent SIGCONT does on Linux. The lot clears it.
void cgroup_task_active(void) {
    if (current == NULL || !atomic_load_explicit(&current->cgroup_quiet, memory_order_relaxed) ||
            cgroup_freeze_wanted())
        return;
    atomic_store(&current->cgroup_quiet, false);
    quiet_changed();
}

// How long the write of 1 goes on poking tasks that have not stopped. It
// answers on Linux before they have; what matters here is that a poke can be
// lost (ckpt_freeze_all), so one is not enough.
#define FREEZE_SETTLE_MS 200

static void freeze_settle(struct cgroup *cg) {
    for (unsigned ms = 0; ms < FREEZE_SETTLE_MS; ms += 2) {
        struct task_list list = {};
        unsigned running = 0;
        complex_lockt(&pids_lock, 0);
        tasks_below_locked(cg, false, &list);
        unlock(&pids_lock);
        for (unsigned i = 0; i < list.count; i++) {
            struct task *task = list.tasks[i];
            if (task == current || atomic_load_explicit(&task->cgroup_quiet, memory_order_acquire) ||
                    !atomic_load_explicit(&task->cgroup_freeze, memory_order_acquire))
                continue;
            task_wake_for_freeze(task);
            running++;
        }
        // Not held while waiting: a clone that fails waits for the references
        // to its child, and would never have reached the lot.
        task_list_release(&list);
        if (running == 0 || task_wake_signal_pending() || checkpoint_freeze_pending())
            return;
        nanosleep(&(struct timespec) {.tv_nsec = 2000000}, NULL);
    }
}

static int write_freeze(struct cgroup *cg, char *text) {
    int value;
    int err = parse_int(text, &value);
    if (err < 0)
        return err;
    if (value < 0 || value > 1)
        return _ERANGE;
    complex_lockt(&pids_lock, 0);
    if (cg->dead)
        err = _ENODEV;
    bool changed = err == 0 && cg->freeze != (value == 1);
    if (changed) {
        cg->freeze = value == 1;
        // Up before any flag, and down after every flag: a task that sees the
        // count at 0 does not look at its own.
        if (cg->freeze)
            atomic_fetch_add(&cgroup_freezes, 1);
        follow_below_locked(cg);
        if (!cg->freeze)
            atomic_fetch_sub(&cgroup_freezes, 1);
    }
    unlock(&pids_lock);
    if (changed) {
        events_update(cg, true);
        if (value == 1)
            freeze_settle(cg);
    }
    return err;
}

// ---------------------------------------------------------------- kill

static int write_kill(struct cgroup *cg, char *text) {
    int value;
    int err = parse_int(text, &value);
    if (err < 0)
        return err;
    if (value != 1)
        return _ERANGE;
    struct task_list list = {};
    complex_lockt(&pids_lock, 0);
    if (cg->dead) {
        err = _ENODEV;
    } else {
        // A process being forked is not on the list yet. It sees this instead
        // (cgroup_fork_locked).
        cg->kill_gen = ++kill_seq;
        tasks_below_locked(cg, true, &list);
    }
    unlock(&pids_lock);
    for (unsigned i = 0; i < list.count; i++)
        if (list.tasks[i]->pid != 1)    // SIGKILL does nothing to init
            send_signal_to_process(list.tasks[i], SIGKILL_, SIGINFO_NIL);
    task_list_release(&list);
    return err;
}

// ---------------------------------------------------------------- memory
//
// What a cgroup is charged is the memory its processes have used and still
// hold: their anonymous and shared-anonymous pages, each counted once however
// many of them map it. Worked out from the processes rather than kept as a
// running total, because AOK's page tables already keep each address space's
// figure (struct mem's anon_pages) and a total would have to follow every fork,
// move and exit. Not charged: pages of files, files on a tmpfs, and what a
// program under /AOK/native allocates, which is host memory.
//
// A limit is looked at after so many new pages, not at each: the fewer pages
// are left under it, the sooner (cgroup_mem_check). So a cgroup can go over by
// a few pages before its process is stopped, or by one system call's worth.
//
// memory.peak is the most that was seen: at each of those looks, at each read
// of memory.current or memory.peak, and as each process exits, its own most.

struct mem_user {
    struct mem *mem;    // a reference (mem_ref_cnt_mod)
    struct task *task;  // a reference: the process it is counted for
    struct cgroup *cg;  // a reference
    uint64_t pages;
};

struct mem_users {
    struct mem_user *users;
    unsigned count;
    unsigned threads;
    uint64_t sum;       // pages, shared ones counted for each user
};

static void mem_users_release(struct mem_users *u) {
    for (unsigned i = 0; i < u->count; i++) {
        mem_ref_cnt_mod(u->users[i].mem, -1);
        task_ref_cnt_mod(u->users[i].task, -1);
        cgroup_release(u->users[i].cg);
    }
    free(u->users);
    *u = (struct mem_users) {};
}

static void mem_users_collect(struct cgroup *cg, struct mem_users *u) {
    *u = (struct mem_users) {};
    struct task_list list = {};
    complex_lockt(&pids_lock, 0);
    tasks_below_locked(cg, false, &list);
    unlock(&pids_lock);
    u->threads = list.count;
    u->users = calloc(list.count + 1, sizeof(*u->users));
    for (unsigned i = 0; u->users != NULL && i < list.count; i++) {
        struct task *task = list.tasks[i];
        // The reference on the mem is taken under the lock do_exit takes to let
        // go of it, as every other reader of another process's memory does.
        if (!task_lock_unless_exiting(task))
            continue;
        struct mem *mem = task->mem;
        bool seen = mem == NULL;
        // Threads are listed together, so the last one is nearly always it.
        for (unsigned j = u->count; !seen && j > 0; j--)
            seen = u->users[j - 1].mem == mem;
        if (!seen)
            mem_ref_cnt_mod(mem, 1);
        unlock(&task->general_lock);
        if (seen)
            continue;
        struct mem_user *user = &u->users[u->count++];
        task_ref_cnt_mod(task, 1);
        user->mem = mem;
        user->task = task;
        user->pages = mem_anon_pages_now(mem);
        u->sum += user->pages;
    }
    task_list_release(&list);
    complex_lockt(&pids_lock, 0);
    for (unsigned i = 0; i < u->count; i++)
        u->users[i].cg = cgroup_of_task(u->users[i].task);
    unlock(&pids_lock);
}

struct page_set {
    uintptr_t *slots;
    size_t mask;
    uint64_t count;
};

static void page_set_add(const void *page, void *ctx) {
    struct page_set *set = ctx;
    uintptr_t key = (uintptr_t) page;
    size_t i = (size_t) ((key >> 12) * 0x9e3779b97f4a7c15ull >> 20) & set->mask;
    while (set->slots[i] != 0 && set->slots[i] != key)
        i = (i + 1) & set->mask;
    if (set->slots[i] == key || set->count >= set->mask)
        return;
    set->slots[i] = key;
    set->count++;
}

static uint64_t now_ns(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t) now.tv_sec * 1000000000ull + (uint64_t) now.tv_nsec;
}

// The charge, in pages. One address space's is its counter. Several can share
// pages, after a fork, and only walking them says how many.
static uint64_t mem_exact(struct cgroup *cg, struct mem_users *u) {
    if (u->count <= 1)
        return u->sum;
    size_t slots = 1024;
    while (slots < u->sum * 2)
        slots *= 2;
    struct page_set set = {.slots = calloc(slots, sizeof(uintptr_t)), .mask = slots - 1};
    if (set.slots == NULL)
        return u->sum;
    for (unsigned i = 0; i < u->count; i++)
        mem_walk_charged_pages(u->users[i].mem, page_set_add, &set);
    free(set.slots);
    atomic_store(&cg->mem_shared, u->sum > set.count ? u->sum - set.count : 0);
    atomic_store(&cg->mem_shared_at_ns, now_ns());
    return set.count;
}

static void peak_raise(struct cgroup *cg, uint64_t pages) {
    uint64_t seen = atomic_load_explicit(&cg->mem_peak, memory_order_relaxed);
    while (pages > seen && !atomic_compare_exchange_weak(&cg->mem_peak, &seen, pages))
        ;
}

static uint64_t mem_usage_now(struct cgroup *cg) {
    struct mem_users u;
    mem_users_collect(cg, &u);
    uint64_t pages = mem_exact(cg, &u);
    mem_users_release(&u);
    peak_raise(cg, pages);
    return pages;
}

// Is it over? The sum of the counters is cheap and never too low, so the walk
// is only for a cgroup whose sum is over, and what it finds shared stands for
// a moment: a cgroup close to its limit asks often.
#define MEM_SHARED_FRESH_NS 50000000ull
static uint64_t mem_usage_against(struct cgroup *cg, struct mem_users *u, uint64_t max) {
    uint64_t shared = atomic_load(&cg->mem_shared);
    if (u->sum <= max) {
        if (u->count == 1)
            peak_raise(cg, u->sum);
        return u->sum;
    }
    if (u->count > 1 && now_ns() - atomic_load(&cg->mem_shared_at_ns) < MEM_SHARED_FRESH_NS &&
            u->sum - (shared < u->sum ? shared : u->sum) <= max)
        return u->sum - shared;
    uint64_t pages = mem_exact(cg, u);
    peak_raise(cg, pages < max ? pages : max);
    return pages;
}

static void mem_event(struct cgroup *cg, enum mem_event event) {
    atomic_fetch_add(&cg->events_local[event], 1);
    atomic_fetch_add(&cg->mem_events_local_seq, 1);
    cgroup2_file_changed(cg, "memory.events.local");
    for (; cg->parent != NULL; cg = cg->parent) {
        atomic_fetch_add(&cg->events[event], 1);
        atomic_fetch_add(&cg->mem_events_seq, 1);
        cgroup2_file_changed(cg, "memory.events");
    }
}

static bool killed(void);

// PSI's "some" stall total is hierarchical, as in Linux: time a task spent
// waiting because of this cgroup's own limits counts in it and every ancestor.
static void psi_bump(struct cgroup *cg, uint64_t ns) {
    for (; cg != NULL; cg = cg->parent)
        atomic_fetch_add_explicit(&cg->psi_some_total_ns, ns, memory_order_relaxed);
}

// memory.high throttles instead of killing: reclaim what swap will take, then
// park for a bounded penalty while the cgroup is over its soft limit. Never
// calls mem_oom. Called with nothing held.
static void mem_high_throttle(struct cgroup *cg) {
    uint64_t high = atomic_load(&cg->mem_high);
    if (high == MEM_NO_LIMIT)
        return;
    struct mem_users u;
    mem_users_collect(cg, &u);
    uint64_t usage = mem_usage_against(cg, &u, high);
    mem_users_release(&u);
    if (usage <= high || killed())
        return;
    mem_event(cg, EV_HIGH);
    for (unsigned tries = 0; tries < 4 && !killed(); tries++) {
        mem_users_collect(cg, &u);
        bool reclaimed = false;
        for (unsigned i = 0; i < u.count && !reclaimed; i++)
            reclaimed = swap_direct_reclaim(u.users[i].task, u.users[i].mem,
                                           (usage - high) << PAGE_BITS) > 0;
        mem_users_release(&u);
        if (!reclaimed)
            break;
        usage = mem_usage_now(cg);
        if (usage <= high)
            return;
    }
    // Linux's high penalty ramps from 1 ms to at most 2 s.
    uint64_t ns = 1000000;
    for (unsigned tries = 0; tries < 11 && ns < 2000000000ull; tries++, ns *= 2)
        ;
    struct timespec req = {.tv_sec = (time_t) (ns / 1000000000ull),
                           .tv_nsec = (long) (ns % 1000000000ull)};
    struct timespec rem;
    if (nanosleep(&req, &rem) == 0)
        psi_bump(cg, ns);
}

static bool killed(void) {
    return current != NULL && sigset_has(current->pending | task_group_pending(current), SIGKILL_);
}

// Linux's __oom_kill_process: the process, and any other with its memory.
static void oom_kill(struct cgroup *limit, struct mem_user *victim) {
    struct task_list list = {};
    complex_lockt(&pids_lock, 0);
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct tgroup *group = process_of(entry);
        if (group == NULL || group->leader->pid == 1)
            continue;
        struct task *thread = list_first_entry(&group->threads, struct task, group_links);
        if (thread->mem == victim->mem)
            task_list_add_locked(&list, group->leader);
    }
    unlock(&pids_lock);
    printk("Memory cgroup out of memory: Killed process %d (%s) anon-rss:%llukB "
           "oom_score_adj:%d oom_memcg=%s task_memcg=%s\n",
           victim->task->tgid, victim->task->comm, (unsigned long long) victim->pages * 4,
           victim->task->oom_score_adj, limit->path, victim->cg->path);
    mem_event(victim->cg, EV_OOM_KILL);
    for (unsigned i = 0; i < list.count; i++)
        send_signal_to_process(list.tasks[i], SIGKILL_, SIGINFO_NIL);
    task_list_release(&list);
}

static bool oom_exempt(const struct mem_user *user) {
    return user->task->tgid == 1 || user->task->oom_score_adj == -1000;
}

// memory.min protects a cgroup from reclaim and from being chosen as an OOM
// victim while it is below its floor. AOK has no page reclaim to protect, so
// this is the only place memory.min can act.
static bool protected_by_min(struct cgroup *from, struct cgroup *limit) {
    for (struct cgroup *c = from; c != NULL; c = c->parent) {
        uint64_t min = atomic_load(&c->mem_min);
        if (min != 0 && mem_usage_now(c) < min)
            return true;
        if (c == limit)
            break;
    }
    return false;
}

// Kill what Linux's oom_badness would: the largest, oom_score_adj counting as
// thousandths of the limit. False when there is nothing it may kill.
static bool mem_oom(struct cgroup *cg, struct mem_users *u, uint64_t max) {
    struct mem_user *victim = NULL;
    int64_t worst = 0;
    for (unsigned i = 0; i < u->count; i++) {
        struct mem_user *user = &u->users[i];
        if (oom_exempt(user) || protected_by_min(user->cg, cg))
            continue;
        int64_t points = (int64_t) user->pages +
            user->task->oom_score_adj * (int64_t) (max < 1ull << 40 ? max : 1ull << 40) / 1000;
        if (victim == NULL || points > worst) {
            victim = user;
            worst = points;
        }
    }
    mem_event(cg, EV_OOM);
    if (victim == NULL)
        return false;
    // The highest cgroup with memory.oom.group, from the victim's to this one.
    struct cgroup *together = NULL;
    for (struct cgroup *c = victim->cg; c != NULL; c = c->parent) {
        if (atomic_load(&c->oom_group))
            together = c;
        if (c == cg)
            break;
    }
    if (together == NULL) {
        oom_kill(cg, victim);
        return true;
    }
    mem_event(together, EV_OOM_GROUP_KILL);
    for (unsigned i = 0; i < u->count; i++)
        if (!oom_exempt(&u->users[i]) && cgroup_within(u->users[i].cg, together))
            oom_kill(cg, &u->users[i]);
    return true;
}

// One kill at a time: two threads over one limit would each choose a victim.
static pthread_mutex_t oom_lock = PTHREAD_MUTEX_INITIALIZER;
#define MEM_RECLAIM_TRIES 16
// A killed process normally lets go within a few ms. One that is stuck does
// not hold the rest up for ever, nor have another killed in its place at once.
#define OOM_WAIT_MS 5000

// What the processes have in swap, in pages; one that several share is counted
// for each of them.
static uint64_t swap_usage_now(struct cgroup *cg) {
    struct mem_users u;
    uint64_t pages = 0;
    mem_users_collect(cg, &u);
    for (unsigned i = 0; i < u.count; i++)
        pages += mem_swapped_page_count(u.users[i].mem);
    mem_users_release(&u);
    return pages;
}

uint64_t cgroup_swap_room(struct task *task) {
    if (atomic_load_explicit(&swap_limits, memory_order_relaxed) == 0)
        return UINT64_MAX;
    complex_lockt(&pids_lock, 0);
    struct cgroup *own = cgroup_of_task(task);
    unlock(&pids_lock);
    uint64_t room = MEM_NO_LIMIT;
    for (struct cgroup *cg = own; cg != NULL && room != 0; cg = cg->parent) {
        uint64_t max = atomic_load(&cg->swap_max);
        if (max == MEM_NO_LIMIT)
            continue;
        uint64_t used = max != 0 ? swap_usage_now(cg) : 0;
        uint64_t left = max > used ? max - used : 0;
        if (left < room)
            room = left;
    }
    cgroup_release(own);
    return room < UINT64_MAX >> PAGE_BITS ? room << PAGE_BITS : UINT64_MAX;
}

// Bring `cg` under its limit: page out what swap will take, then kill. Returns
// the pages left under it. `writer`: from a write to memory.max, which reclaims
// from every process, not only its own.
static uint64_t mem_enforce(struct cgroup *cg, bool writer, unsigned *threads) {
    bool hit = false;
    unsigned tries = 0, waited = 0;
    for (;;) {
        uint64_t max = atomic_load(&cg->mem_max);
        struct mem_users u;
        mem_users_collect(cg, &u);
        *threads = u.threads;
        uint64_t usage = mem_usage_against(cg, &u, max);
        if (usage <= max || killed()) {
            mem_users_release(&u);
            return usage <= max ? max - usage : 0;
        }
        if (!hit && !writer)
            mem_event(cg, EV_MAX);
        hit = true;

        bool again = false;
        if (tries < MEM_RECLAIM_TRIES) {
            tries++;
            uint64_t want = (usage - max) << PAGE_BITS;
            for (unsigned i = 0; i < u.count && !again; i++)
                if (writer || u.users[i].mem == current->mem)
                    again = swap_direct_reclaim(u.users[i].task, u.users[i].mem, want) > 0;
        }
        bool victim = true;
        if (!again) {
            tries = MEM_RECLAIM_TRIES;
            if (pthread_mutex_trylock(&oom_lock) == 0) {
                // Asked again: the last holder may have settled it.
                struct mem_users fresh;
                mem_users_collect(cg, &fresh);
                if (mem_exact(cg, &fresh) > max)
                    victim = mem_oom(cg, &fresh, max);
                mem_users_release(&fresh);
                while (victim && !killed() && waited < OOM_WAIT_MS && mem_usage_now(cg) > max &&
                        !checkpoint_freeze_pending()) {
                    if (nanosleep(&(struct timespec) {.tv_nsec = 2000000}, NULL) == 0)
                        psi_bump(cg, 2000000);
                    waited += 2;
                }
                pthread_mutex_unlock(&oom_lock);
            } else {
                if (nanosleep(&(struct timespec) {.tv_nsec = 2000000}, NULL) == 0)
                    psi_bump(cg, 2000000);
                waited += 2;
            }
        }
        mem_users_release(&u);
        if (!victim || waited >= OOM_WAIT_MS || checkpoint_freeze_pending())
            return 0;
    }
}

#define CHARGE_LOOK_MIN 16
#define CHARGE_LOOK_MAX 4096

void cgroup_mem_charged(void) {
    struct task *task = current;
    if (task == NULL || !atomic_load_explicit(&task->cgroup_charged, memory_order_relaxed))
        return;
    if (atomic_fetch_sub_explicit(&task->cgroup_charge_left, 1, memory_order_relaxed) > 1 ||
            task->cgroup_mem_look)
        return;
    task->cgroup_mem_look = true;
    cpu_poke(&task->cpu);
}

void cgroup_mem_check(void) {
    if (!current->cgroup_mem_look)
        return;
    current->cgroup_mem_look = false;
    if (current->mem == NULL ||
            (atomic_load(&mem_limits) == 0 && atomic_load(&mem_highs) == 0))
        return;
    complex_lockt(&pids_lock, 0);
    struct cgroup *own = cgroup_of_task(current);
    unlock(&pids_lock);
    uint64_t left = CHARGE_LOOK_MAX;
    for (struct cgroup *cg = own; cg != NULL && !killed(); cg = cg->parent) {
        if (atomic_load(&cg->mem_max) == MEM_NO_LIMIT)
            continue;
        unsigned n = 1;
        uint64_t under = mem_enforce(cg, false, &n);
        // Shared out, and half of it, so that all of them together get to the
        // limit no sooner than one of them looks again.
        under /= 2 * (uint64_t) (n + 1);
        if (under < left)
            left = under;
    }
    // memory.high is a soft limit: throttle, never OOM. Keep the look interval
    // short so a task whose cgroup is over high sees it again promptly.
    if (atomic_load_explicit(&mem_highs, memory_order_relaxed) != 0) {
        for (struct cgroup *cg = own; cg != NULL && !killed(); cg = cg->parent) {
            if (atomic_load(&cg->mem_high) != MEM_NO_LIMIT) {
                mem_high_throttle(cg);
                if (left > CHARGE_LOOK_MIN)
                    left = CHARGE_LOOK_MIN;
            }
        }
    }
    cgroup_release(own);
    if (left < CHARGE_LOOK_MIN)
        left = CHARGE_LOOK_MIN;
    atomic_store_explicit(&current->cgroup_charge_left, (int) left, memory_order_relaxed);
}

void cgroup_mem_exit(struct task *task) {
    if (atomic_load_explicit(&mem_users, memory_order_relaxed) == 0 || task->mem == NULL)
        return;
    uint64_t pages = mem_anon_pages_peak(task->mem);
    complex_lockt(&pids_lock, 0);
    for (struct cgroup *cg = task_cgroup(task); cg->parent != NULL; cg = cg->parent) {
        uint64_t max = atomic_load(&cg->mem_max);
        peak_raise(cg, pages < max ? pages : max);
    }
    unlock(&pids_lock);
}

// Linux's memparse, which wraps where strtoull would stop.
static uint64_t parse_size(const char *s, const char **end) {
    unsigned base = 10;
    if (s[0] == '0') {
        base = 8;
        if ((s[1] | 0x20) == 'x' && isxdigit((unsigned char) s[2])) {
            base = 16;
            s += 2;
        }
    }
    uint64_t v = 0;
    for (;; s++) {
        unsigned digit = isdigit((unsigned char) *s) ? (unsigned) (*s - '0') :
            isxdigit((unsigned char) *s) ? (unsigned) ((*s | 0x20) - 'a' + 10) : 16;
        if (digit >= base)
            break;
        v = v * base + digit;
    }
    static const char units[] = "kmgtpe";
    const char *unit = *s != '\0' ? strchr(units, *s | 0x20) : NULL;
    if (unit != NULL) {
        v <<= 10 * (unit - units + 1);
        s++;
    }
    *end = s;
    return v;
}

static int parse_limit(char *text, uint64_t *pages) {
    const char *s = strip(text), *end;
    *pages = MEM_NO_LIMIT;
    if (strcmp(s, "max") == 0)
        return 0;
    *pages = parse_size(s, &end) >> PAGE_BITS;
    return *end == '\0' ? 0 : _EINVAL;
}

static int write_swap_max(struct cgroup *cg, char *text) {
    uint64_t pages;
    int err = parse_limit(text, &pages);
    if (err < 0)
        return err;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_memory(cg))
        err = _ENODEV;
    else
        swap_max_set(cg, pages);
    unlock(&pids_lock);
    return err;
}

static int write_mem_max(struct cgroup *cg, char *text) {
    uint64_t pages;
    int err = parse_limit(text, &pages);
    if (err < 0)
        return err;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_memory(cg)) {
        err = _ENODEV;
    } else {
        mem_max_set(cg, pages);
        follow_below_locked(cg);
    }
    unlock(&pids_lock);
    unsigned threads;
    if (err == 0 && pages != MEM_NO_LIMIT)
        mem_enforce(cg, true, &threads);
    return err;
}

static int write_oom_group(struct cgroup *cg, char *text) {
    int value;
    int err = parse_int(text, &value);
    if (err < 0)
        return err;
    if (value != 0 && value != 1)
        return _EINVAL;
    atomic_store(&cg->oom_group, value == 1);
    return 0;
}

// ---------------------------------------------------------------- the files

struct text {
    char *buf;
    size_t len, cap;
};

static void __attribute__((format(printf, 2, 3))) text_add(struct text *t, const char *fmt, ...) {
    char item[4096];
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(item, sizeof(item), fmt, args);
    va_end(args);
    if (n <= 0 || (size_t) n >= sizeof(item))
        return;
    if (t->len + (size_t) n > t->cap) {
        size_t cap = t->cap != 0 ? t->cap * 2 : 256;
        while (cap < t->len + (size_t) n)
            cap *= 2;
        char *buf = realloc(t->buf, cap);
        if (buf == NULL)
            return;
        t->buf = buf;
        t->cap = cap;
    }
    memcpy(t->buf + t->len, item, (size_t) n);
    t->len += (size_t) n;
}

static void show_members(struct cgroup *cg, struct text *t, bool threads) {
    complex_lockt(&pids_lock, 0);
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct tgroup *group = process_of(entry);
        if (!threads) {
            if (group == NULL || group_cgroup(group) != cg)
                continue;
            if (current_pid_shown(group->leader->pid) != 0)
                text_add(t, "%d\n", current_pid_shown(group->leader->pid));
            continue;
        }
        if (group == NULL)
            continue;
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links) {
            if (task_cgroup(thread) != cg)
                continue;
            if (current_pid_shown(thread->pid) != 0)
                text_add(t, "%d\n", current_pid_shown(thread->pid));
        }
    }
    unlock(&pids_lock);
}

static void show_procs(struct cgroup *cg, struct text *t) {
    show_members(cg, t, false);
}

static void show_threads(struct cgroup *cg, struct text *t) {
    show_members(cg, t, true);
}

static void show_controllers(struct text *t, uint8_t set) {
    const char *space = "";
    for (unsigned i = 0; i < array_size(controllers); i++) {
        if (!(set & controllers[i].bit))
            continue;
        text_add(t, "%s%s", space, controllers[i].name);
        space = " ";
    }
    if (set != 0)
        text_add(t, "\n");
}

static void show_offered(struct cgroup *cg, struct text *t) {
    show_controllers(t, controllers_offered(cg));
}

static void show_subtree_control(struct cgroup *cg, struct text *t) {
    show_controllers(t, cg->subtree_control);
}

static void show_events(struct cgroup *cg, struct text *t) {
    bool populated, frozen;
    complex_lockt(&pids_lock, 0);
    cgroup_state_locked(cg, &populated, &frozen);
    unlock(&pids_lock);
    text_add(t, "populated %d\nfrozen %d\n", populated, frozen);
}

static unsigned descendants_locked(struct cgroup *cg) {
    unsigned n = 0;
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings)
        n += 1 + descendants_locked(child);
    return n;
}

static void show_stat(struct cgroup *cg, struct text *t) {
    complex_lockt(&pids_lock, 0);
    unsigned n = descendants_locked(cg);
    unlock(&pids_lock);
    text_add(t, "nr_descendants %u\nnr_dying_descendants 0\n", n);
}

static void show_type(struct cgroup *cg, struct text *t) {
    if (cg->threaded) {
        text_add(t, "threaded\n");
        return;
    }
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings)
        if (child->threaded) {
            text_add(t, "domain threaded\n");
            return;
        }
    text_add(t, "domain\n");
}

static void threaded_mark_below_locked(struct cgroup *cg) {
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings) {
        child->threaded = true;
        threaded_mark_below_locked(child);
    }
}

static void show_freeze(struct cgroup *cg, struct text *t) {
    text_add(t, "%d\n", cg->freeze);
}

static void show_pages(struct text *t, uint64_t pages) {
    text_add(t, "%llu\n", (unsigned long long) pages << PAGE_BITS);
}

static void show_mem_current(struct cgroup *cg, struct text *t) {
    show_pages(t, mem_usage_now(cg));
}

static void show_mem_peak(struct cgroup *cg, struct text *t) {
    mem_usage_now(cg);
    show_pages(t, atomic_load(&cg->mem_peak));
}

static void show_limit(struct text *t, uint64_t max) {
    if (max == MEM_NO_LIMIT)
        text_add(t, "max\n");
    else
        show_pages(t, max);
}

static void show_mem_max(struct cgroup *cg, struct text *t) {
    show_limit(t, atomic_load(&cg->mem_max));
}

static void show_swap_max(struct cgroup *cg, struct text *t) {
    show_limit(t, atomic_load(&cg->swap_max));
}

static void show_swap_current(struct cgroup *cg, struct text *t) {
    show_pages(t, swap_usage_now(cg));
}

static void show_event_counts(struct text *t, _Atomic uint64_t *events) {
    text_add(t, "low %llu\nhigh %llu\nmax %llu\noom %llu\noom_kill %llu\noom_group_kill %llu\n",
             (unsigned long long) events[EV_LOW], (unsigned long long) events[EV_HIGH],
             (unsigned long long) events[EV_MAX], (unsigned long long) events[EV_OOM],
             (unsigned long long) events[EV_OOM_KILL], (unsigned long long) events[EV_OOM_GROUP_KILL]);
}

static void show_mem_events(struct cgroup *cg, struct text *t) {
    show_event_counts(t, cg->events);
}

static void show_mem_events_local(struct cgroup *cg, struct text *t) {
    show_event_counts(t, cg->events_local);
}

static void show_oom_group(struct cgroup *cg, struct text *t) {
    text_add(t, "%d\n", atomic_load(&cg->oom_group));
}

static void show_mem_stat(struct cgroup *cg, struct text *t) {
    unsigned long long bytes = (unsigned long long) mem_usage_now(cg) << PAGE_BITS;
    text_add(t, "anon %llu\nfile 0\nkernel 0\nkernel_stack 0\npagetables 0\n"
             "sec_pagetables 0\npercpu 0\nsock 0\nvmalloc 0\nshmem 0\n"
             "zswap 0\nzswapped 0\nfile_mapped 0\nfile_dirty 0\nfile_writeback 0\n"
             "swapcached 0\nanon_thp 0\nfile_thp 0\nshmem_thp 0\n"
             "inactive_anon 0\nactive_anon %llu\ninactive_file 0\nactive_file 0\n"
             "unevictable 0\nslab_reclaimable 0\nslab_unreclaimable 0\nslab 0\n"
             "workingset_refault_anon 0\nworkingset_refault_file 0\n"
             "workingset_activate_anon 0\nworkingset_activate_file 0\n"
             "workingset_restore_anon 0\nworkingset_restore_file 0\n"
             "workingset_nodereclaim 0\npgfault 0\npgmajfault 0\n"
             "pgrefill 0\npgscan 0\npgsteal 0\npgactivate 0\npgdeactivate 0\n"
             "pglazyfree 0\nthp_fault_alloc 0\nthp_collapse_alloc 0\n", bytes, bytes);
}

// ---- pids controller ----

// Tasks (threads, as Linux counts them) in this cgroup and its descendants.
// Caller holds pids_lock; takes no references.
static uint64_t pids_current_locked(struct cgroup *cg) {
    uint64_t count = 0;
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct tgroup *group = process_of(entry);
        if (group == NULL)
            continue;
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links)
            if (cgroup_within(task_cgroup(thread), cg))
                count++;
    }
    return count;
}

static void show_pids_current(struct cgroup *cg, struct text *t) {
    complex_lockt(&pids_lock, 0);
    uint64_t count = pids_current_locked(cg);
    uint64_t peak = atomic_load(&cg->pids_peak);
    unlock(&pids_lock);
    if (count > peak)
        peak = count;
    text_add(t, "%llu\n", (unsigned long long) count);
    (void) peak;
}

static void show_pids_peak(struct cgroup *cg, struct text *t) {
    complex_lockt(&pids_lock, 0);
    uint64_t peak = atomic_load(&cg->pids_peak);
    uint64_t count = pids_current_locked(cg);
    unlock(&pids_lock);
    if (count > peak)
        peak = count;
    text_add(t, "%llu\n", (unsigned long long) peak);
}

static void show_pids_events(struct cgroup *cg, struct text *t) {
    text_add(t, "%llu\n", (unsigned long long) atomic_load(&cg->pids_events));
}

static void show_pids_events_local(struct cgroup *cg, struct text *t) {
    text_add(t, "%llu\n", (unsigned long long) atomic_load(&cg->pids_events_local));
}

static void show_pids_max(struct cgroup *cg, struct text *t) {
    uint64_t max = atomic_load(&cg->pids_max);
    if (max == PIDS_NO_LIMIT)
        text_add(t, "max\n");
    else
        text_add(t, "%llu\n", (unsigned long long) max);
}

static int parse_u64_plain(char *text, uint64_t *out) {
    char *s = strip(text);
    if (*s == '\0')
        return _EINVAL;
    uint64_t v = 0;
    for (; *s != '\0'; s++) {
        if (*s < '0' || *s > '9')
            return _EINVAL;
        if (v > (UINT64_MAX - (uint64_t) (*s - '0')) / 10)
            return _ERANGE;
        v = v * 10 + (uint64_t) (*s - '0');
    }
    *out = v;
    return 0;
}

static int write_pids_max(struct cgroup *cg, char *text) {
    char *s = strip(text);
    uint64_t max = PIDS_NO_LIMIT;
    if (strcmp(s, "max") != 0) {
        int err = parse_u64_plain(s, &max);
        if (err < 0)
            return err;
    }
    complex_lockt(&pids_lock, 0);
    int err = (cg->dead || !has_pids(cg)) ? _ENODEV : 0;
    if (err == 0)
        pids_max_set(cg, max);
    unlock(&pids_lock);
    return err;
}

static int pids_can_fork_common(struct cgroup *start) {
    if (current == NULL || atomic_load_explicit(&pids_limits, memory_order_relaxed) == 0)
        return 0;
    // Collect the cgroups whose event files need notifying; cgroup2_file_changed
    // takes other locks and must not be called under pids_lock.
    struct cgroup *notify[64];
    const char *notify_file[64];
    unsigned nnotify = 0;
    int err = 0;
    complex_lockt(&pids_lock, 0);
    struct cgroup *own = cgroup_retain(start);
    for (struct cgroup *cg = own; cg != NULL; cg = cg->parent) {
        uint64_t max = atomic_load(&cg->pids_max);
        if (max == PIDS_NO_LIMIT)
            continue;
        uint64_t count = pids_current_locked(cg);
        if (count > atomic_load(&cg->pids_peak))
            atomic_store(&cg->pids_peak, count);
        if (count >= max) {
            atomic_fetch_add(&cg->pids_events_local, 1);
            if (nnotify < array_size(notify)) {
                notify[nnotify] = cgroup_retain(cg);
                notify_file[nnotify++] = "pids.events.local";
            }
            for (struct cgroup *a = cg; a != NULL; a = a->parent) {
                atomic_fetch_add(&a->pids_events, 1);
                if (nnotify < array_size(notify)) {
                    notify[nnotify] = cgroup_retain(a);
                    notify_file[nnotify++] = "pids.events";
                }
            }
            err = _EAGAIN;
            break;
        }
    }
    cgroup_release(own);
    unlock(&pids_lock);
    for (unsigned i = 0; i < nnotify; i++) {
        cgroup2_file_changed(notify[i], notify_file[i]);
        cgroup_release(notify[i]);
    }
    return err;
}

int cgroup_pids_can_fork(void) {
    complex_lockt(&pids_lock, 0);
    struct cgroup *own = cgroup_of_task(current);
    unlock(&pids_lock);
    int err = pids_can_fork_common(own);
    cgroup_release(own);
    return err;
}

int cgroup_pids_can_fork_into(struct cgroup *target) {
    return pids_can_fork_common(target);
}

// ---- memory.high / memory.low / memory.min ----

static void show_mem_high(struct cgroup *cg, struct text *t) {
    show_limit(t, atomic_load(&cg->mem_high));
}
static void show_mem_low(struct cgroup *cg, struct text *t) {
    show_limit(t, atomic_load(&cg->mem_low));
}
static void show_mem_min(struct cgroup *cg, struct text *t) {
    show_limit(t, atomic_load(&cg->mem_min));
}

static int write_mem_high(struct cgroup *cg, char *text) {
    uint64_t pages;
    int err = parse_limit(text, &pages);
    if (err < 0)
        return err;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_memory(cg))
        err = _ENODEV;
    else {
        mem_high_set(cg, pages);
        follow_below_locked(cg);
    }
    unlock(&pids_lock);
    return err;
}

static int write_mem_low(struct cgroup *cg, char *text) {
    uint64_t pages;
    int err = parse_limit(text, &pages);
    if (err < 0)
        return err;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_memory(cg))
        err = _ENODEV;
    else
        atomic_store(&cg->mem_low, pages);
    unlock(&pids_lock);
    return err;
}

static int write_mem_min(struct cgroup *cg, char *text) {
    uint64_t pages;
    int err = parse_limit(text, &pages);
    if (err < 0)
        return err;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_memory(cg))
        err = _ENODEV;
    else
        atomic_store(&cg->mem_min, pages);
    unlock(&pids_lock);
    return err;
}

// ---- cpu and io controllers ----
// AOK's guest scheduler is the host's: it does not apportion CPU time or
// throttle block I/O itself. These values are stored and reported back, as
// Linux's files do, so systemd and container managers can configure and read
// them without ENOENT; write_cpu_max says plainly what is not enforced.

static void show_cpu_max(struct cgroup *cg, struct text *t) {
    uint64_t quota = atomic_load(&cg->cpu_max_quota);
    uint64_t period = atomic_load(&cg->cpu_max_period);
    if (quota == CPU_QUOTA_NO_LIMIT)
        text_add(t, "max %llu\n", (unsigned long long) period);
    else
        text_add(t, "%llu %llu\n", (unsigned long long) quota, (unsigned long long) period);
}

static int write_cpu_max(struct cgroup *cg, char *text) {
    char *s = strip(text);
    char *sp = strchr(s, ' ');
    if (sp == NULL)
        return _EINVAL;
    *sp = '\0';
    uint64_t quota = CPU_QUOTA_NO_LIMIT, period;
    if (strcmp(s, "max") != 0) {
        int err = parse_u64_plain(s, &quota);
        if (err < 0)
            return err;
    }
    int err = parse_u64_plain(strip(sp + 1), &period);
    if (err < 0)
        return err;
    if (period < 1000 || period > 1000000)
        return _EINVAL;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_cpu(cg))
        err = _ENODEV;
    else {
        atomic_store(&cg->cpu_max_quota, quota);
        atomic_store(&cg->cpu_max_period, period);
    }
    unlock(&pids_lock);
    return err;
}

static void show_cpu_weight(struct cgroup *cg, struct text *t) {
    text_add(t, "%u\n", atomic_load(&cg->cpu_weight));
}

static int write_cpu_weight(struct cgroup *cg, char *text) {
    uint64_t w;
    int err = parse_u64_plain(text, &w);
    if (err < 0)
        return err;
    if (w < 1 || w > 10000)
        return _ERANGE;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_cpu(cg))
        err = _ENODEV;
    else
        atomic_store(&cg->cpu_weight, (uint32_t) w);
    unlock(&pids_lock);
    return err;
}

static void show_cpu_weight_nice(struct cgroup *cg, struct text *t) {
    // Linux's weight-to-nice inverse, rounded to nearest.
    uint32_t w = atomic_load(&cg->cpu_weight);
    int nice = (int) lround(10.0 * log2(100.0 / (double) w));
    if (nice < -20) nice = -20;
    if (nice > 19) nice = 19;
    text_add(t, "%d\n", nice);
}

static int write_cpu_weight_nice(struct cgroup *cg, char *text) {
    int n;
    int err = parse_int(text, &n);
    if (err < 0)
        return err;
    if (n < -20 || n > 19)
        return _ERANGE;
    double w = 100.0 * pow(2.0, -n / 10.0);
    uint32_t weight = (uint32_t) lround(w);
    if (weight < 1) weight = 1;
    if (weight > 10000) weight = 10000;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_cpu(cg))
        err = _ENODEV;
    else
        atomic_store(&cg->cpu_weight, weight);
    unlock(&pids_lock);
    return err;
}

static void show_cpu_stat(struct cgroup *cg, struct text *t) {
    uint64_t user = 0, system = 0;
    complex_lockt(&pids_lock, 0);
    struct task_list list = {};
    tasks_below_locked(cg, false, &list);
    for (unsigned i = 0; i < list.count; i++) {
        uint64_t u = 0, s = 0;
        task_thread_cpu_time_ns(list.tasks[i], &u, &s);
        user += u;
        system += s;
    }
    unlock(&pids_lock);
    task_list_release(&list);
    text_add(t, "usage_usec %llu\nuser_usec %llu\nsystem_usec %llu\n"
             "nr_periods 0\nnr_throttled 0\nthrottled_usec 0\n",
             (unsigned long long) ((user + system) / 1000),
             (unsigned long long) (user / 1000),
             (unsigned long long) (system / 1000));
}

static void show_io_weight(struct cgroup *cg, struct text *t) {
    text_add(t, "%u\n", atomic_load(&cg->io_weight));
}

static int write_io_weight(struct cgroup *cg, char *text) {
    uint64_t w;
    int err = parse_u64_plain(text, &w);
    if (err < 0)
        return err;
    if (w < 1 || w > 10000)
        return _ERANGE;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_io(cg))
        err = _ENODEV;
    else
        atomic_store(&cg->io_weight, (uint32_t) w);
    unlock(&pids_lock);
    return err;
}

static void show_io_max(struct cgroup *cg, struct text *t) {
    lock(&cg->io_max_lock, 0);
    if (cg->io_max_text[0] != '\0')
        text_add(t, "%s\n", cg->io_max_text);
    unlock(&cg->io_max_lock);
}

static int write_io_max(struct cgroup *cg, char *text) {
    char *s = strip(text);
    if (*s != '\0') {
        // Linux's io.max is one or more lines of "MAJ:MIN key=value ...".
        // Validate the syntax so systemd/container tools get Linux's EINVAL
        // for mistakes, then keep the text for readback (not enforced).
        char *line, *save;
        for (line = strtok_r(s, "\n", &save); line != NULL; line = strtok_r(NULL, "\n", &save)) {
            char *p = strip(line);
            if (*p == '\0')
                continue;
            char *colon = strchr(p, ':');
            if (colon == NULL)
                return _EINVAL;
            for (char *q = p; q < colon; q++)
                if (*q < '0' || *q > '9')
                    return _EINVAL;
            if (*(colon + 1) == '\0')
                return _EINVAL;
            for (char *q = colon + 1; *q != '\0' && *q != ' '; q++)
                if (*q < '0' || *q > '9')
                    return _EINVAL;
        }
    }
    complex_lockt(&pids_lock, 0);
    bool dead = cg->dead, has = has_io(cg);
    unlock(&pids_lock);
    if (dead || !has)
        return _ENODEV;
    if (strlen(s) >= sizeof(cg->io_max_text))
        return _E2BIG;
    lock(&cg->io_max_lock, 0);
    snprintf(cg->io_max_text, sizeof(cg->io_max_text), "%s", s);
    unlock(&cg->io_max_lock);
    return 0;
}

static void show_io_stat(struct cgroup *UNUSED(cg), struct text *t) {
    // No block layer in AOK: guest file I/O goes to host descriptors, so there
    // are no per-device counters to report. An empty io.stat is valid Linux.
    (void) t;
}

static void show_pressure(struct cgroup *cg, struct text *t, bool full) {
    uint64_t ns = atomic_load_explicit(&cg->psi_some_total_ns, memory_order_relaxed);
    text_add(t, "some avg10=0.00 avg60=0.00 avg300=0.00 total=%llu\n",
             (unsigned long long) (ns / 1000));
    if (full)
        text_add(t, "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
}
static void show_memory_pressure(struct cgroup *cg, struct text *t) { show_pressure(cg, t, true); }
static void show_cpu_pressure(struct cgroup *cg, struct text *t) { show_pressure(cg, t, false); }
static void show_io_pressure(struct cgroup *cg, struct text *t) { show_pressure(cg, t, true); }

static int write_threads(struct cgroup *cg, char *text) {
    struct cgroup *from;
    pid_t_ pid;
    int err = cgroup_threads_parse(text, &pid, &from);
    if (err < 0)
        return err;
    cgroup_release(from);
    return cgroup_threads_move(pid, cg);
}

static int write_type(struct cgroup *cg, char *text) {
    char *s = strip(text);
    bool want_threaded = strcmp(s, "threaded") == 0;
    if (!want_threaded && strcmp(s, "domain") != 0)
        return _EINVAL;
    if (want_threaded && cg->parent == NULL)
        return _EBUSY; // the root cannot become threaded
    int err = 0;
    complex_lockt(&pids_lock, 0);
    if (cg->dead) {
        err = _ENODEV;
    } else if (want_threaded) {
        if (!cg->threaded) {
            if ((controllers_offered(cg) & (CTL_CPU | CTL_PIDS)) == 0)
                err = _EBUSY; // parent must offer a threadable controller
            else if (cg->subtree_control & CTL_DOMAIN)
                err = _EBUSY; // domain controllers on this cgroup
            else {
                struct cgroup *child;
                list_for_each_entry(&cg->children, child, siblings)
                    if (child->subtree_control & CTL_DOMAIN) {
                        err = _EBUSY;
                        break;
                    }
            }
            if (err == 0) {
                // Linux forces the whole subtree below a threaded cgroup into
                // threaded mode, and refreshes every task's freeze/charge flags.
                cg->threaded = true;
                threaded_mark_below_locked(cg);
                follow_below_locked(cg);
            }
        }
    } else if (cg->threaded) {
        err = _EBUSY; // a threaded cgroup cannot go back to domain
    }
    unlock(&pids_lock);
    return err;
}

static int write_subtree_control(struct cgroup *cg, char *text) {
    uint8_t on = 0, off = 0;
    char *save, *s = strip(text);
    for (char *word = strtok_r(s, " ", &save); word != NULL; word = strtok_r(NULL, " ", &save)) {
        uint8_t bit = 0;
        for (unsigned i = 0; i < array_size(controllers); i++)
            if (strcmp(word + 1, controllers[i].name) == 0)
                bit = controllers[i].bit;
        if (bit == 0 || (*word != '+' && *word != '-'))
            return _EINVAL;
        if (*word == '+') {
            on |= bit;
            off &= (uint8_t) ~bit;
        } else {
            off |= bit;
            on &= (uint8_t) ~bit;
        }
    }

    int err = 0;
    bool unlimited = false;
    complex_lockt(&pids_lock, 0);
    on &= (uint8_t) ~cg->subtree_control;
    off &= cg->subtree_control;
    struct cgroup *child;
    if (cg->dead)
        err = _ENODEV;
    else if (cg->threaded && (on & CTL_DOMAIN))
        err = _EBUSY; // domain controllers are refused in a threaded subtree
    else if (on & ~controllers_offered(cg))
        err = _ENOENT;
    list_for_each_entry(&cg->children, child, siblings)
        if (err == 0 && (child->subtree_control & off))
            err = _EBUSY;
    // No process beside the cgroups it would compete with. The root is
    // excused, as on Linux.
    if (err == 0 && (on & CTL_DOMAIN) && cg->parent != NULL) {
        struct pid *entry;
        list_for_each_entry(&alive_pids_list, entry, alive) {
            struct tgroup *group = process_of(entry);
            if (group != NULL && group_cgroup(group) == cg) {
                err = _EBUSY;
                break;
            }
        }
    }
    if (err == 0) {
        cg->subtree_control = (uint8_t) ((cg->subtree_control | on) & ~off);
        if (on & CTL_MEMORY)
            atomic_fetch_add(&mem_users, 1);
        if (off & CTL_MEMORY) {
            // The children's limits go with their files.
            atomic_fetch_sub(&mem_users, 1);
            list_for_each_entry(&cg->children, child, siblings) {
                unlimited |= atomic_load(&child->mem_max) != MEM_NO_LIMIT;
                mem_max_set(child, MEM_NO_LIMIT);
                swap_max_set(child, MEM_NO_LIMIT);
                mem_high_set(child, MEM_NO_LIMIT);
                atomic_store(&child->mem_low, 0);
                atomic_store(&child->mem_min, 0);
                atomic_store(&child->mem_peak, 0);
                atomic_store(&child->oom_group, false);
                for (unsigned i = 0; i < EV_COUNT; i++) {
                    atomic_store(&child->events[i], 0);
                    atomic_store(&child->events_local[i], 0);
                }
            }
        }
        if (off & CTL_PIDS) {
            list_for_each_entry(&cg->children, child, siblings) {
                pids_max_set(child, PIDS_NO_LIMIT);
                atomic_store(&child->pids_peak, 0);
                atomic_store(&child->pids_events, 0);
                atomic_store(&child->pids_events_local, 0);
            }
        }
        if (off & CTL_CPU) {
            list_for_each_entry(&cg->children, child, siblings) {
                atomic_store(&child->cpu_max_quota, CPU_QUOTA_NO_LIMIT);
                atomic_store(&child->cpu_max_period, 100000);
                atomic_store(&child->cpu_weight, CPU_WEIGHT_DEFAULT);
            }
        }
        if (off & CTL_IO) {
            list_for_each_entry(&cg->children, child, siblings)
                atomic_store(&child->io_weight, IO_WEIGHT_DEFAULT);
        }
        if (unlimited)
            follow_below_locked(cg);
    }
    unlock(&pids_lock);
    return err;
}

struct cgroup_file {
    const char *name;
    mode_t_ mode;
    // Root carries every controller's files, as Linux does; the older
    // ANYWHERE/NOT_ROOT/MEMORY gating was missing root-level accounting.
    enum { ANYWHERE, NOT_ROOT, MEMORY, PIDS, CPU, IO } where;
    void (*show)(struct cgroup *cg, struct text *t);
    int  (*write)(struct cgroup *cg, char *text);
};

static const struct cgroup_file files[] = {
    {"cgroup.procs", 0644, ANYWHERE, show_procs, NULL},
    {"cgroup.threads", 0644, ANYWHERE, show_threads, write_threads},
    {"cgroup.controllers", 0444, ANYWHERE, show_offered, NULL},
    {"cgroup.subtree_control", 0644, ANYWHERE, show_subtree_control, write_subtree_control},
    {"cgroup.events", 0444, ANYWHERE, show_events, NULL},
    {"cgroup.stat", 0444, ANYWHERE, show_stat, NULL},
    {"cgroup.type", 0644, ANYWHERE, show_type, write_type},
    {"cgroup.freeze", 0644, NOT_ROOT, show_freeze, write_freeze},
    {"cgroup.kill", 0200, NOT_ROOT, NULL, write_kill},
    {"memory.current", 0444, MEMORY, show_mem_current, NULL},
    {"memory.max", 0644, MEMORY, show_mem_max, write_mem_max},
    {"memory.high", 0644, MEMORY, show_mem_high, write_mem_high},
    {"memory.low", 0644, MEMORY, show_mem_low, write_mem_low},
    {"memory.min", 0644, MEMORY, show_mem_min, write_mem_min},
    {"memory.peak", 0444, MEMORY, show_mem_peak, NULL},
    {"memory.events", 0444, MEMORY, show_mem_events, NULL},
    {"memory.events.local", 0444, MEMORY, show_mem_events_local, NULL},
    {"memory.oom.group", 0644, MEMORY, show_oom_group, write_oom_group},
    {"memory.swap.current", 0444, MEMORY, show_swap_current, NULL},
    {"memory.swap.max", 0644, MEMORY, show_swap_max, write_swap_max},
    {"memory.stat", 0444, MEMORY, show_mem_stat, NULL},
    {"memory.pressure", 0444, MEMORY, show_memory_pressure, NULL},
    {"pids.current", 0444, PIDS, show_pids_current, NULL},
    {"pids.max", 0644, PIDS, show_pids_max, write_pids_max},
    {"pids.peak", 0444, PIDS, show_pids_peak, NULL},
    {"pids.events", 0444, PIDS, show_pids_events, NULL},
    {"pids.events.local", 0444, PIDS, show_pids_events_local, NULL},
    {"cpu.max", 0644, CPU, show_cpu_max, write_cpu_max},
    {"cpu.weight", 0644, CPU, show_cpu_weight, write_cpu_weight},
    {"cpu.weight.nice", 0644, CPU, show_cpu_weight_nice, write_cpu_weight_nice},
    {"cpu.stat", 0444, CPU, show_cpu_stat, NULL},
    {"cpu.pressure", 0444, CPU, show_cpu_pressure, NULL},
    {"io.weight", 0644, IO, show_io_weight, write_io_weight},
    {"io.max", 0644, IO, show_io_max, write_io_max},
    {"io.stat", 0444, IO, show_io_stat, NULL},
    {"io.pressure", 0444, IO, show_io_pressure, NULL},
};

const struct cgroup_file *cgroup_file_at(unsigned i) {
    return i < array_size(files) ? &files[i] : NULL;
}

const char *cgroup_file_name(const struct cgroup_file *file) {
    return file->name;
}

mode_t_ cgroup_file_mode(const struct cgroup_file *file) {
    return file->mode;
}

bool cgroup_file_present(const struct cgroup_file *file, struct cgroup *cg) {
    if (cg->dead)
        return false;
    switch (file->where) {
        case ANYWHERE: return true;
        case NOT_ROOT: return cg->parent != NULL;
        case MEMORY: return has_memory(cg);
        case PIDS: return has_pids(cg);
        case CPU: return has_cpu(cg);
        case IO: return has_io(cg);
    }
    return false;
}

ssize_t cgroup_file_read(const struct cgroup_file *file, struct cgroup *cg, char **text) {
    if (!cgroup_file_present(file, cg))
        return _ENODEV;
    if (file->show == NULL)
        return _EINVAL;
    struct text t = {};
    file->show(cg, &t);
    *text = t.buf;
    return (ssize_t) t.len;
}

int cgroup_file_write(const struct cgroup_file *file, struct cgroup *cg, char *text) {
    if (!cgroup_file_present(file, cg))
        return _ENODEV;
    return file->write != NULL ? file->write(cg, text) : _EINVAL;
}

bool cgroup_file_is_procs(const struct cgroup_file *file) {
    return file->show == show_procs;
}

bool cgroup_file_is_subtree_control(const struct cgroup_file *file) {
    return file->show == show_subtree_control;
}

unsigned cgroup_file_event_seq(const struct cgroup_file *file, struct cgroup *cg) {
    if (file->show == show_events)
        return atomic_load(&cg->events_seq);
    if (file->show == show_mem_events)
        return atomic_load(&cg->mem_events_seq);
    if (file->show == show_mem_events_local)
        return atomic_load(&cg->mem_events_local_seq);
    return 1;
}

// ---------------------------------------------------------------- checkpoint

void cgroup_save(struct cgroup *cg, struct cgroup_saved *saved) {
    *saved = (struct cgroup_saved) {
        .subtree_control = cg->subtree_control, .freeze = cg->freeze,
        .threaded = cg->threaded,
        .oom_group = atomic_load(&cg->oom_group), .mem_max = atomic_load(&cg->mem_max),
        .swap_max = atomic_load(&cg->swap_max), .mem_peak = atomic_load(&cg->mem_peak),
        .mem_high = atomic_load(&cg->mem_high), .mem_low = atomic_load(&cg->mem_low),
        .mem_min = atomic_load(&cg->mem_min),
        .pids_max = atomic_load(&cg->pids_max), .pids_peak = atomic_load(&cg->pids_peak),
        .pids_events = atomic_load(&cg->pids_events),
        .pids_events_local = atomic_load(&cg->pids_events_local),
        .cpu_max_quota = atomic_load(&cg->cpu_max_quota),
        .cpu_max_period = atomic_load(&cg->cpu_max_period),
        .cpu_weight = atomic_load(&cg->cpu_weight),
        .io_weight = atomic_load(&cg->io_weight),
        .psi_some_total_ns = atomic_load(&cg->psi_some_total_ns),
    };
    lock(&cg->io_max_lock, 0);
    snprintf(saved->io_max_text, sizeof(saved->io_max_text), "%s", cg->io_max_text);
    unlock(&cg->io_max_lock);
    _Static_assert(array_size(saved->events) == EV_COUNT, "the image holds every event");
    for (unsigned i = 0; i < EV_COUNT; i++) {
        saved->events[i] = atomic_load(&cg->events[i]);
        saved->events_local[i] = atomic_load(&cg->events_local[i]);
    }
}

unsigned cgroup_members(struct cgroup *cg, pid_t_ **pids) {
    struct task_list list = {};
    complex_lockt(&pids_lock, 0);
    tasks_below_locked(cg, true, &list);
    unsigned count = 0;
    *pids = calloc(list.count + 1, sizeof(**pids));
    for (unsigned i = 0; *pids != NULL && i < list.count; i++)
        if (group_cgroup(list.tasks[i]->group) == cg)
            (*pids)[count++] = list.tasks[i]->pid;
    unlock(&pids_lock);
    task_list_release(&list);
    return count;
}

void cgroup_restore(struct cgroup *cg, const struct cgroup_saved *saved) {
    complex_lockt(&pids_lock, 0);
    uint8_t subtree = saved->subtree_control & CTL_ALL;
    if ((subtree & CTL_MEMORY) && !(cg->subtree_control & CTL_MEMORY))
        atomic_fetch_add(&mem_users, 1);
    cg->subtree_control |= subtree;
    if (cg->parent != NULL) {
        if (saved->freeze && !cg->freeze) {
            cg->freeze = true;
            atomic_fetch_add(&cgroup_freezes, 1);
        }
        cg->threaded = saved->threaded != 0;
        mem_max_set(cg, saved->mem_max);
        swap_max_set(cg, saved->swap_max);
        mem_high_set(cg, saved->mem_high);
        atomic_store(&cg->mem_low, saved->mem_low);
        atomic_store(&cg->mem_min, saved->mem_min);
        pids_max_set(cg, saved->pids_max);
        atomic_store(&cg->pids_peak, saved->pids_peak);
        atomic_store(&cg->pids_events, saved->pids_events);
        atomic_store(&cg->pids_events_local, saved->pids_events_local);
        atomic_store(&cg->cpu_max_quota, saved->cpu_max_quota);
        atomic_store(&cg->cpu_max_period, saved->cpu_max_period);
        atomic_store(&cg->cpu_weight, saved->cpu_weight);
        atomic_store(&cg->io_weight, saved->io_weight);
        atomic_store(&cg->psi_some_total_ns, saved->psi_some_total_ns);
        lock(&cg->io_max_lock, 0);
        snprintf(cg->io_max_text, sizeof(cg->io_max_text), "%s", saved->io_max_text);
        unlock(&cg->io_max_lock);
        atomic_store(&cg->oom_group, saved->oom_group != 0);
        atomic_store(&cg->mem_peak, saved->mem_peak);
        for (unsigned i = 0; i < EV_COUNT; i++) {
            atomic_store(&cg->events[i], saved->events[i]);
            atomic_store(&cg->events_local[i], saved->events_local[i]);
        }
    }
    unlock(&pids_lock);
}

void cgroup_restore_member(struct tgroup *group, struct cgroup *cg) {
    complex_lockt(&pids_lock, 0);
    cgroup_release(group->cgroup);
    group->cgroup = cgroup_retain(cg);
    struct task *thread;
    list_for_each_entry(&group->threads, thread, group_links) {
        cgroup_release(thread->cgroup);
        thread->cgroup = cgroup_retain(cg);
        task_follow_cgroup_locked(thread, cg);
    }
    // As it was before the save, so no news to anyone.
    for (; cg != NULL; cg = cg->parent)
        cgroup_state_locked(cg, &cg->populated_shown, &cg->frozen_shown);
    unlock(&pids_lock);
}

uint64_t cgroup_psi_total_ns(void) { return 0; }
