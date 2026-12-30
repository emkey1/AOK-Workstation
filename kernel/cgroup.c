// The cgroup v2 hierarchy: see kernel/cgroup.h. The files' names, contents,
// accepted values and errors are Linux's, measured (tests/manual/
// cgroup_freeze_kill.c, cgroup_memory.c, cgroup_pids.c and cgroup_cpu.c hold the
// results).
#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "debug.h"
#include "emu/memory.h"
#include "kernel/bpf.h"
#include "kernel/calls.h"
#include "kernel/cgroup.h"
#include "kernel/checkpoint.h"
#include "kernel/errno.h"
#include "kernel/ipc_ns.h" // ns_alloc_inum
#include "kernel/mm.h"
#include "kernel/pid_ns.h"
#include "kernel/signal.h"
#include "kernel/swap.h"
#include "kernel/task.h"
#include "kernel/user_ns.h"
#include "util/list.h"

enum { CTL_CPU = 1, CTL_IO = 2, CTL_MEMORY = 4, CTL_PIDS = 8 };
#define CTL_ALL (CTL_CPU | CTL_IO | CTL_MEMORY | CTL_PIDS)
// The ones Linux calls domain controllers: a cgroup that hands these to its
// children may have no processes of its own. cpu and pids also work by thread.
#define CTL_DOMAIN (CTL_IO | CTL_MEMORY)
static const struct { const char *name; uint8_t bit; } controllers[] = {
    {"cpu", CTL_CPU}, {"io", CTL_IO}, {"memory", CTL_MEMORY}, {"pids", CTL_PIDS},
};

enum mem_event { EV_MAX, EV_OOM, EV_OOM_KILL, EV_OOM_GROUP_KILL, EV_HIGH, EV_COUNT };
#define MEM_NO_LIMIT UINT64_MAX
// What pids.max reads "max" for, and the first number it does not take: one more
// than the highest a pid can be.
#define PIDS_NO_LIMIT (4 * 1024 * 1024 + 1)

// CPU time, in microseconds: kernel/cgroup/cpu.inc. pids_lock.
struct cgroup_cpu {
    uint64_t user, system;              // used here and below, ever
    uint64_t quota, period, burst;      // cpu.max; UINT64_MAX for no quota
    uint32_t shares;                    // cpu.weight, 1024 to 100 of it; kept only
    int64_t left;                       // of the quota; below 0 when overdrawn
    uint64_t seen, used;                // user + system at the last look; used this period
    uint64_t period_end, held_since;    // CLOCK_MONOTONIC, ns
    bool held;                          // its tasks wait for the next period
    uint64_t nr_periods, nr_held, held_usec, nr_bursts, burst_usec;
};

struct cgroup {
    atomic_uint refs;
    struct cgroup *parent;              // a reference
    struct list children, siblings;     // no references: gone from here at rmdir
    unsigned joining;                   // children on their way in (cgroup_fork_begin)
    char *path;
    bool dead;
    bool freeze;                        // cgroup.freeze, this cgroup's own
    bool threaded;                      // cgroup.type: see domain_of
    uint8_t subtree_control;
    uint64_t kill_gen;                  // kill_seq at the last cgroup.kill
    int max_descendants, max_depth;     // INT_MAX for no limit
    struct cgroup_cpu cpu;
    // What cgroup.events said when it was last announced.
    bool populated_shown, frozen_shown;
    atomic_uint events_seq, mem_events_seq, mem_events_local_seq, pids_events_seq, pids_events_local_seq;

    _Atomic uint64_t mem_max;           // pages
    _Atomic uint64_t mem_high;          // pages
    _Atomic uint64_t swap_max;          // pages
    _Atomic uint64_t mem_peak;          // pages
    _Atomic bool oom_group;
    _Atomic uint64_t events[EV_COUNT], events_local[EV_COUNT];
    // Pages counted more than once when the processes' own counts are added up,
    // as of the last full look, and when that was.
    _Atomic uint64_t mem_shared;
    _Atomic uint64_t mem_shared_at_ns;

    // pids_lock. The tasks counted here or below, which is not always who is in
    // it: see pids_charge.
    int64_t pids, pids_max, pids_peak, pids_events, pids_events_local;
    bool pids_refused;                  // and dmesg has said so

    struct cgroup_devices *devices;     // kernel/bpf.c's, and its lock
};

static struct cgroup root_cgroup = {
    .refs = 1,
    .children = {&root_cgroup.children, &root_cgroup.children},
    .path = "/",
    .populated_shown = true,
    .events_seq = 1, .mem_events_seq = 1, .mem_events_local_seq = 1,
    .pids_events_seq = 1, .pids_events_local_seq = 1,
    .mem_max = MEM_NO_LIMIT, .mem_high = MEM_NO_LIMIT, .swap_max = MEM_NO_LIMIT, .pids_max = PIDS_NO_LIMIT,
    .max_descendants = INT_MAX, .max_depth = INT_MAX,
    .cpu = {.quota = UINT64_MAX, .period = 100000},
};
struct cgroup *const cgroup_root = &root_cgroup;

_Atomic int cgroup_freezes;
_Atomic bool cgroup_making_again;
static uint64_t kill_seq;               // pids_lock
static _Atomic int mem_limits;          // cgroups with a memory.max, and with a memory.high
static _Atomic int swap_limits;         // and with a memory.swap.max
static _Atomic int mem_users;           // cgroups whose children have memory.*

struct cgroup *cgroup_retain(struct cgroup *cg) {
    atomic_fetch_add_explicit(&cg->refs, 1, memory_order_relaxed);
    return cg;
}

struct cgroup_devices **cgroup_devices_slot(struct cgroup *cg) {
    return &cg->devices;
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

bool cgroup_within(const struct cgroup *cg, const struct cgroup *top) {
    while (cg != NULL && cg != top)
        cg = cg->parent;
    return cg == top;
}

struct cgroup *cgroup_common_ancestor(struct cgroup *a, struct cgroup *b) {
    while (!cgroup_within(b, a))
        a = a->parent;
    return a;
}

bool cgroup_is_dead(struct cgroup *cg) {
    // Asked with a mount's or a directory's lock held, which pids_lock goes
    // before. It is set once, and may be the moment after this looks.
    return __atomic_load_n(&cg->dead, __ATOMIC_ACQUIRE);
}

// ---------------------------------------------------------------- namespaces

_Atomic unsigned cgroup_options;

struct cgroup_namespace *cgroup_ns_retain(struct cgroup_namespace *ns) {
    if (ns != NULL)
        atomic_fetch_add(&ns->refcount, 1);
    return ns;
}

void cgroup_ns_release(struct cgroup_namespace *ns) {
    if (ns != NULL && atomic_fetch_sub(&ns->refcount, 1) == 1) {
        user_ns_release(ns->user_ns);
        cgroup_release(ns->root);
        free(ns);
    }
}

struct cgroup_namespace *cgroup_ns_new(struct user_namespace *owner, struct cgroup *root) {
    struct cgroup_namespace *ns = malloc(sizeof(*ns));
    if (ns == NULL)
        return NULL;
    if (root != NULL) {
        cgroup_retain(root);
    } else {
        complex_lockt(&pids_lock, 0);
        root = cgroup_of_task(current);
        unlock(&pids_lock);
    }
    *ns = (struct cgroup_namespace) {
        .inode = ns_alloc_inum(), .user_ns = user_ns_retain(owner), .root = root,
    };
    atomic_init(&ns->refcount, 1);
    return ns;
}

struct cgroup *cgroup_ns_root(const struct cgroup_namespace *ns) {
    return ns != NULL ? ns->root : cgroup_root;
}

struct cgroup_namespace *current_cgroup_ns(void) {
    return current != NULL ? current->cgroup_ns : NULL;
}

void cgroup_path_from(struct cgroup *cg, struct cgroup *top, char *buf, size_t size) {
    struct cgroup *common = cgroup_common_ancestor(top, cg);
    size_t len = 0;
    if (size != 0)
        buf[0] = '\0';
    for (struct cgroup *up = top; up != common && len < size; up = up->parent)
        len += (size_t) snprintf(buf + len, size - len, "/..");
    if (cg != common && len < size)
        len += (size_t) snprintf(buf + len, size - len, "%s",
                cg->path + (common->parent != NULL ? strlen(common->path) : 0));
    if (len == 0)
        snprintf(buf, size, "/");
}

// A process with no cgroup of its own recorded is in the root.
static struct cgroup *group_cgroup(struct tgroup *group) {
    return group->cgroup != NULL ? group->cgroup : cgroup_root;
}

struct cgroup *cgroup_of_group(struct tgroup *group) {
    return cgroup_retain(group_cgroup(group));
}

// Where this thread is: a threaded cgroup, or its process's.
static struct cgroup *task_cgroup(struct task *task) {
    if (task->cgroup != NULL)
        return task->cgroup;
    return task->group != NULL ? group_cgroup(task->group) : cgroup_root;
}

struct cgroup *cgroup_of_task(struct task *task) {
    return cgroup_retain(task_cgroup(task));
}

// The threads of a process may be in different cgroups if those are threaded.
// Such cgroups divide what the domain above them has: memory and the processes
// themselves are the domain's, and only CPU time, pids and freezing go by where
// each thread is. A process is in its domain (tgroup.cgroup), and a thread of it
// that is in a threaded cgroup below that has it in task.cgroup.
static struct cgroup *domain_of(struct cgroup *cg) {
    while (cg->threaded)
        cg = cg->parent;
    return cg;
}

// Held, with pids_lock, by whoever moves a task that may be running, for the two
// stores alone: a leaf, so that the task can read them where pids_lock is too late.
static lock_t moved_lock = LOCK_INITIALIZER;

static void task_cgroup_set_locked(struct task *task, struct cgroup *cg) {
    lock(&moved_lock, 0);
    struct cgroup *was = task->cgroup;
    task->cgroup = cg->threaded ? cgroup_retain(cg) : NULL;
    unlock(&moved_lock);
    cgroup_release(was);
}

struct cgroup *cgroup_of_current(void) {
    lock(&moved_lock, 0);
    struct cgroup *cg = cgroup_of_task(current);
    unlock(&moved_lock);
    return cg;
}

void cgroup_path_of_task(struct task *task, char *buf, size_t size) {
    complex_lockt(&pids_lock, 0);
    struct cgroup *cg = task_cgroup(task);
    cgroup_path_from(cg, cgroup_ns_root(current_cgroup_ns()), buf, size);
    size_t len = strlen(buf);
    if (cg->dead)
        snprintf(buf + len, size - len, " (deleted)");
    unlock(&pids_lock);
}

static uint8_t controllers_offered(const struct cgroup *cg) {
    if (cg->parent == NULL)
        return CTL_ALL;
    return cg->parent->subtree_control & (uint8_t) ~(cg->threaded ? CTL_DOMAIN : 0);
}

static bool has_memory(const struct cgroup *cg) {
    return cg->parent != NULL && !cg->threaded && (cg->parent->subtree_control & CTL_MEMORY);
}

static bool has_cpu(const struct cgroup *cg) {
    return cg->parent != NULL && (cg->parent->subtree_control & CTL_CPU);
}

static bool has_pids(const struct cgroup *cg) {
    return cg->parent != NULL && (cg->parent->subtree_control & CTL_PIDS);
}

// Frozen by its own cgroup.freeze or by one above it.
static bool asked_to_freeze(const struct cgroup *cg) {
    for (; cg != NULL; cg = cg->parent)
        if (cg->freeze)
            return true;
    return false;
}

static bool mem_limited(const struct cgroup *cg) {
    for (; cg != NULL; cg = cg->parent)
        if (atomic_load_explicit(&cg->mem_max, memory_order_relaxed) != MEM_NO_LIMIT ||
                atomic_load_explicit(&cg->mem_high, memory_order_relaxed) != MEM_NO_LIMIT)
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

// Whether a process can have threads in `cg` or below it. All of them are, if
// `cg` is a domain; if not, each is to be asked.
static bool process_reaches(struct tgroup *group, struct cgroup *cg) {
    return cg->threaded ? group_cgroup(group) == domain_of(cg) : cgroup_within(group_cgroup(group), cg);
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
        if (group == NULL || !process_reaches(group, cg))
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

static void cgroup_list_add(struct cgroup_list *list, struct cgroup *cg) {
    if (list->count == list->cap) {
        unsigned cap = list->cap != 0 ? list->cap * 2 : 8;
        struct cgroup **cgs = realloc(list->cgs, cap * sizeof(*cgs));
        if (cgs == NULL)
            return;
        list->cgs = cgs;
        list->cap = cap;
    }
    list->cgs[list->count++] = cgroup_retain(cg);
}

static void events_look_locked(struct cgroup *cg, struct cgroup_list *changed) {
    bool populated, frozen;
    cgroup_state_locked(cg, &populated, &frozen);
    if (populated == cg->populated_shown && frozen == cg->frozen_shown)
        return;
    cg->populated_shown = populated;
    cg->frozen_shown = frozen;
    atomic_fetch_add_explicit(&cg->events_seq, 1, memory_order_release);
    cgroup_list_add(changed, cg);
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

static bool cpu_held(const struct cgroup *cg);
static void cpu_charge_locked(struct task *task);
static void cpu_reset_locked(struct cgroup *cg);
static int takes_tasks_locked(struct cgroup *to);
static bool killed(void);
static uint64_t now_ns(void);

// What its cgroup asks of a task, wherever that changes: pids_lock held.
static void task_follow_cgroup_locked(struct task *task, struct cgroup *cg) {
    atomic_store_explicit(&task->cgroup_freeze, asked_to_freeze(cg), memory_order_release);
    atomic_store_explicit(&task->cgroup_charge_left, 0, memory_order_relaxed);
    atomic_store_explicit(&task->cgroup_charged, mem_limited(cg), memory_order_release);
    atomic_store_explicit(&task->cgroup_held, cpu_held(cg), memory_order_release);
}

void cgroup_task_born(struct task *task) {
    atomic_store_explicit(&task->cgroup_quiet, false, memory_order_relaxed);
    atomic_store_explicit(&task->cgroup_parked, false, memory_order_relaxed);
    task->cgroup_mem_look = false;
    task->cgroup_charge_given = 0;
    task->cgroup_cpu_user = task->cgroup_cpu_system = 0;
    task->cgroup_pids = NULL;
    task->cgroup_into = NULL;
    task->cgroup = NULL;    // (the copied one is its parent's reference)
    task_follow_cgroup_locked(task, task_cgroup(task));
}

// ---------------------------------------------------------------- pids

// Where a task of `cg` is counted: in the nearest cgroup that has pids.*, and so
// in all those above it, which have it too. NULL if there is none.
static struct cgroup *pids_home(struct cgroup *cg) {
    while (cg != NULL && !has_pids(cg))
        cg = cg->parent;
    return cg;
}

// A task is counted from the fork until it is reaped, as on Linux: a zombie is in
// no cgroup, and yet goes on counting in the one it died in, even a removed one.
static void pids_charge(struct cgroup *home) {
    for (struct cgroup *cg = home; cg != NULL && cg->parent != NULL; cg = cg->parent)
        if (++cg->pids > cg->pids_peak)
            cg->pids_peak = cg->pids;
}

static void pids_uncharge(struct cgroup *home, const struct cgroup *end) {
    for (struct cgroup *cg = home; cg != end && cg->parent != NULL; cg = cg->parent)
        cg->pids--;
}

// Count it in `home` from now on, over the limit or not: Linux refuses forks and
// nothing else. In the new before out of the old, so what is above both counts it
// twice for a moment, and its pids.peak shows that.
static void pids_count_in_locked(struct task *task, struct cgroup *home) {
    struct cgroup *was = task->cgroup_pids;
    if (home == was)
        return;
    pids_charge(home);
    task->cgroup_pids = home != NULL ? cgroup_retain(home) : NULL;
    if (was != NULL) {
        pids_uncharge(was, NULL);
        cgroup_release(was);
    }
}

// It is in, or never will be.
static void joined_locked(struct task *task) {
    if (task->cgroup_into == NULL)
        return;
    task->cgroup_into->joining--;
    cgroup_release(task->cgroup_into);
    task->cgroup_into = NULL;
}

void cgroup_task_gone_locked(struct task *task) {
    joined_locked(task);
    cpu_charge_locked(task);
    pids_count_in_locked(task, NULL);
    cgroup_release(task->cgroup);
    task->cgroup = NULL;
}

// The controller has come or gone somewhere: each task to where it counts now. A
// dead one stays where it is, unless that no longer counts.
static void pids_recount_locked(void) {
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct task *task = entry->task;
        if (task == NULL || task->group == NULL)
            continue;
        pids_count_in_locked(task, pids_home(task->exiting ? task->cgroup_pids : task_cgroup(task)));
    }
}

static void pids_reset_locked(struct cgroup *cg) {
    cg->pids_max = PIDS_NO_LIMIT;
    cg->pids_peak = cg->pids;
    cg->pids_events = cg->pids_events_local = 0;
    cg->pids_refused = false;
}

int cgroup_fork_begin(struct task *task, struct cgroup *into, uint64_t *kills) {
    struct cgroup *home, *full = NULL;
    bool first = false;
    complex_lockt(&pids_lock, 0);
    *kills = kill_seq;
    if (into != NULL) {
        int err = takes_tasks_locked(into);
        if (err < 0) {
            unlock(&pids_lock);
            return err;
        }
        task->cgroup_into = cgroup_retain(into);
        into->joining++;
    }
    home = pids_home(into != NULL ? into : task_cgroup(current));
    if (home == NULL || home == task->cgroup_pids) {
        unlock(&pids_lock);
        return 0;
    }
    // As Linux does it: the ones below the one that refuses have counted it by
    // then, for their pids.peak.
    for (struct cgroup *cg = home; cg->parent != NULL && full == NULL; cg = cg->parent) {
        if (++cg->pids > cg->pids_max)
            full = cg;
        else if (cg->pids > cg->pids_peak)
            cg->pids_peak = cg->pids;
    }
    if (full == NULL) {
        task->cgroup_pids = cgroup_retain(home);
        unlock(&pids_lock);
        return 0;
    }
    pids_uncharge(home, full->parent);
    full->pids_events_local++;
    for (struct cgroup *cg = full; cg->parent != NULL; cg = cg->parent)
        cg->pids_events++;
    first = !home->pids_refused;
    home->pids_refused = true;
    cgroup_retain(home);    // and so everything above it
    unlock(&pids_lock);

    if (first)
        printk("cgroup: fork rejected by pids controller in %s\n", home->path);
    atomic_fetch_add(&full->pids_events_local_seq, 1);
    cgroup2_file_changed(full, "pids.events.local");
    for (struct cgroup *cg = full; cg->parent != NULL; cg = cg->parent) {
        atomic_fetch_add(&cg->pids_events_seq, 1);
        cgroup2_file_changed(cg, "pids.events");
    }
    cgroup_release(home);
    return _EAGAIN;
}

bool cgroup_fork_locked(struct tgroup *child, struct task *task, uint64_t began) {
    struct cgroup *cg = task->cgroup_into != NULL ? task->cgroup_into : task_cgroup(current);
    if (child == NULL && domain_of(cg) != group_cgroup(task->group))
        cg = task_cgroup(current);  // the process has been moved since: with it
    cgroup_retain(cg);
    if (child != NULL)
        child->cgroup = cgroup_retain(domain_of(cg));
    task_cgroup_set_locked(task, cg);
    joined_locked(task);
    cgroup_release(cg);     // (the child has it now, or its process has)
    task_follow_cgroup_locked(task, cg);
    pids_count_in_locked(task, pids_home(cg));  // moved since it was counted
    for (; cg != NULL; cg = cg->parent)
        if (cg->kill_gen > began)
            return true;
    return false;
}

void cgroup_note_joined(struct cgroup *cg) {
    events_update(cg, false);
}

// The tree's threads, or its processes' leaders, each with a reference.
static void tasks_below_locked(struct cgroup *cg, bool leaders, struct task_list *list) {
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct tgroup *group = process_of(entry);
        if (group == NULL || !process_reaches(group, cg))
            continue;
        if (leaders) {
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
        struct task *task = entry->task;
        if (task != NULL && task->group != NULL && cgroup_within(task_cgroup(task), cg))
            task_follow_cgroup_locked(task, task_cgroup(task));
    }
    checkpoint_lot_unlock();
}

// ---------------------------------------------------------------- the tree

static unsigned descendants_locked(struct cgroup *cg) {
    unsigned n = 0;
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings)
        n += 1 + descendants_locked(child);
    return n;
}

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
    atomic_init(&cg->pids_events_seq, 1);
    atomic_init(&cg->pids_events_local_seq, 1);
    atomic_init(&cg->mem_max, MEM_NO_LIMIT);
    atomic_init(&cg->mem_high, MEM_NO_LIMIT);
    cg->max_descendants = cg->max_depth = INT_MAX;
    cg->cpu.quota = UINT64_MAX;
    cg->cpu.period = 100000;
    cg->cpu.shares = 1024;
    atomic_init(&cg->swap_max, MEM_NO_LIMIT);
    cg->pids_max = PIDS_NO_LIMIT;
    list_init(&cg->children);
    cg->parent = cgroup_retain(parent);
    complex_lockt(&pids_lock, 0);
    bool dead = parent->dead, full = false;
    int level = 1;
    for (struct cgroup *up = parent; up != NULL; up = up->parent, level++)
        full |= level > up->max_depth ||
            (up->max_descendants != INT_MAX && descendants_locked(up) >= (unsigned) up->max_descendants);
    if (atomic_load(&cgroup_making_again))
        full = false;
    if (!dead && !full) {
        list_add_tail(&parent->children, &cg->siblings);
        cg->frozen_shown = asked_to_freeze(parent);
    }
    unlock(&pids_lock);
    if (dead || full) {
        cgroup_release(cg);
        return ERR_PTR(dead ? _ENOENT : _EAGAIN);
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

static void mem_high_set(struct cgroup *cg, uint64_t pages) {
    limit_set(&cg->mem_high, &mem_limits, pages);
}

static void swap_max_set(struct cgroup *cg, uint64_t pages) {
    limit_set(&cg->swap_max, &swap_limits, pages);
}

int cgroup_remove(struct cgroup *cg) {
    int err = 0;
    complex_lockt(&pids_lock, 0);
    bool populated, frozen;
    cgroup_state_locked(cg, &populated, &frozen);
    if (cg->parent == NULL || populated || cg->joining != 0 || !list_empty(&cg->children)) {
        err = _EBUSY;
    } else if (!cg->dead) {
        __atomic_store_n(&cg->dead, true, __ATOMIC_RELEASE);
        list_remove(&cg->siblings);
        if (cg->freeze)
            atomic_fetch_sub(&cgroup_freezes, 1);
        cg->freeze = false;
        if (cg->subtree_control & CTL_MEMORY)
            atomic_fetch_sub(&mem_users, 1);
        cg->subtree_control = 0;
        cpu_reset_locked(cg);
        mem_max_set(cg, MEM_NO_LIMIT);
        mem_high_set(cg, MEM_NO_LIMIT);
        swap_max_set(cg, MEM_NO_LIMIT);
    }
    unlock(&pids_lock);
    // It is dead by now, so nothing is attached to it after this.
    if (err == 0)
        cgroup_devices_drop(cg);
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

int cgroup_move_parse(char *text, bool thread, pid_t_ *pid, struct cgroup **from) {
    int value;
    if (parse_int(text, &value) < 0 || value < 0)
        return _EINVAL;
    int err = _ESRCH;
    complex_lockt(&pids_lock, 0);
    struct task *task = value == 0 ? current : pid_get_task_zombie((pid_t_) value);
    if (task != NULL && task->group != NULL) {
        *from = cgroup_of_task(thread ? task : task->group->leader);
        *pid = (pid_t_) value;
        err = 0;
    }
    unlock(&pids_lock);
    return err;
}

// ---- what may be where: Linux's rules, by its names for them. pids_lock held.

// Threads in `cg` itself, or a child being made to go there.
static bool has_tasks(struct cgroup *cg) {
    if (cg->joining != 0)
        return true;
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct tgroup *group = process_of(entry);
        if (group == NULL || !process_reaches(group, cg))
            continue;
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links)
            if (task_cgroup(thread) == cg)
                return true;
    }
    return false;
}

// The same for all of it from `cg` down.
static bool is_populated(struct cgroup *cg) {
    bool populated, frozen;
    cgroup_state_locked(cg, &populated, &frozen);
    if (populated || cg->joining != 0)
        return true;
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings)
        if (is_populated(child))
            return true;
    return false;
}

// A domain whose processes' threads are, or could be, divided among the cgroups
// below it.
static bool is_thread_root(struct cgroup *cg) {
    if (cg->threaded)
        return false;
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings)
        if (child->threaded)
            return true;
    return (cg->subtree_control & ~CTL_DOMAIN) != 0 && has_tasks(cg);
}

static bool can_be_thread_root(struct cgroup *cg) {
    if (cg->parent == NULL)
        return true;
    if (cg->threaded || (cg->subtree_control & CTL_DOMAIN))
        return false;
    struct cgroup *child;
    list_for_each_entry(&cg->children, child, siblings)
        if (!child->threaded && is_populated(child))
            return false;
    return true;
}

// A domain below or beside threaded cgroups can hold nothing until it is made
// threaded too: "domain invalid".
static bool valid_domain(struct cgroup *cg) {
    if (cg->threaded)
        return false;
    for (cg = cg->parent; cg != NULL; cg = cg->parent)
        if (cg->threaded || (cg->parent != NULL && is_thread_root(cg)))
            return false;
    return true;
}

static int takes_tasks_locked(struct cgroup *to) {
    if (to->dead)
        return _ENODEV;
    if (!valid_domain(domain_of(to)))
        return _EOPNOTSUPP;
    if (to->threaded || can_be_thread_root(to))
        return 0;
    return to->subtree_control != 0 ? _EBUSY : 0;
}

int cgroup_takes_thread(struct cgroup *from, struct cgroup *to) {
    complex_lockt(&pids_lock, 0);
    int err = takes_tasks_locked(to);
    if (err == 0 && domain_of(from) != domain_of(to))
        err = _EOPNOTSUPP;
    unlock(&pids_lock);
    return err;
}

int cgroup_move(pid_t_ pid, bool only_thread, struct cgroup *to) {
    int err = 0;
    struct cgroup_list left = {};
    struct task_list wake = {};
    complex_lockt(&pids_lock, 0);
    struct task *task = pid == 0 ? current : pid_get_task_zombie(pid);
    struct tgroup *group = task != NULL ? task->group : NULL;
    if (group == NULL)
        err = _ESRCH;
    else if (to->dead)
        err = _ENODEV;
    else if (list_empty(&group->threads))
        ;   // a zombie, which is nowhere
    else if ((err = takes_tasks_locked(to)) == 0 && only_thread && domain_of(task_cgroup(task)) != domain_of(to))
        err = _EOPNOTSUPP;
    else if (err == 0) {
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links) {
            struct cgroup *from = task_cgroup(thread);
            if ((only_thread && thread != task) || from == to)
                continue;
            cpu_charge_locked(thread);
            if (left.count == 0 || left.cgs[left.count - 1] != from)
                cgroup_list_add(&left, from);
        }
        checkpoint_lot_lock();
        list_for_each_entry(&group->threads, thread, group_links) {
            if ((only_thread && thread != task) || task_cgroup(thread) == to)
                continue;
            task_cgroup_set_locked(thread, to);
            task_follow_cgroup_locked(thread, to);
            if (!thread->exiting)
                pids_count_in_locked(thread, pids_home(to));
            if (atomic_load_explicit(&thread->cgroup_freeze, memory_order_relaxed))
                task_list_add_locked(&wake, thread);
        }
        checkpoint_lot_unlock();
        if (domain_of(to) != group_cgroup(group)) {
            lock(&moved_lock, 0);
            struct cgroup *was = group->cgroup;
            group->cgroup = cgroup_retain(domain_of(to));
            unlock(&moved_lock);
            cgroup_release(was);
        }
    }
    unlock(&pids_lock);
    for (unsigned i = 0; i < wake.count; i++)
        task_wake_for_freeze(wake.tasks[i]);
    task_list_release(&wake);
    for (unsigned i = 0; i < left.count; i++) {
        events_update(left.cgs[i], false);
        cgroup_release(left.cgs[i]);
    }
    if (left.count != 0)
        events_update(to, false);
    free(left.cgs);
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
    } else if (cg->threaded) {
        err = _EOPNOTSUPP;  // it takes whole processes, and they are the domain's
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
        u->users[i].cg = cgroup_of_group(u->users[i].task->group);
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

// Kill what Linux's oom_badness would: the largest, oom_score_adj counting as
// thousandths of the limit. False when there is nothing it may kill.
static bool mem_oom(struct cgroup *cg, struct mem_users *u, uint64_t max) {
    struct mem_user *victim = NULL;
    int64_t worst = 0;
    for (unsigned i = 0; i < u->count; i++) {
        struct mem_user *user = &u->users[i];
        if (oom_exempt(user))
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
    struct cgroup *c = victim->cg;
    do {
        if (atomic_load(&c->oom_group))
            together = c;
    } while (c != cg && (c = c->parent) != NULL);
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
    struct cgroup *own = cgroup_of_group(task->group);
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
                    nanosleep(&(struct timespec) {.tv_nsec = 2000000}, NULL);
                    waited += 2;
                }
                pthread_mutex_unlock(&oom_lock);
            } else {
                nanosleep(&(struct timespec) {.tv_nsec = 2000000}, NULL);
                waited += 2;
            }
        }
        mem_users_release(&u);
        if (!victim || waited >= OOM_WAIT_MS || checkpoint_freeze_pending())
            return 0;
    }
}

// Over memory.high: page out what swap will take, then wait, the longer the
// further over it is and the more the task was just given. Linux's
// calculate_high_delay, whose units are its own: at twice the limit, more than
// the 2 s it stops at.
#define HIGH_WAIT_MAX_MS 2000
#define HIGH_WAIT_MIN_MS 10
#define HIGH_BATCH 64

static uint64_t mem_high_wait_ms(uint64_t usage, uint64_t high, unsigned given) {
    uint64_t over = ((usage - high) << 20) / (high != 0 ? high : 1);
    if (over > UINT64_C(1) << 24)
        return HIGH_WAIT_MAX_MS;
    uint64_t ms = (over * over * 1000 >> 34) * given / HIGH_BATCH;
    return ms < HIGH_WAIT_MAX_MS ? ms : HIGH_WAIT_MAX_MS;
}

// How many pages are left under it.
static uint64_t mem_slow_down(struct cgroup *cg, unsigned given, unsigned *threads, uint64_t *wait_ms) {
    uint64_t high = atomic_load(&cg->mem_high);
    struct mem_users u;
    mem_users_collect(cg, &u);
    *threads = u.threads;
    uint64_t usage = mem_usage_against(cg, &u, high);
    if (usage > high) {
        mem_event(cg, EV_HIGH);
        for (unsigned i = 0; i < u.count && !killed(); i++)
            if (u.users[i].mem == current->mem)
                swap_direct_reclaim(u.users[i].task, u.users[i].mem, (usage - high) << PAGE_BITS);
        usage = mem_usage_now(cg);
        if (usage > high) {
            uint64_t ms = mem_high_wait_ms(usage, high, given);
            if (ms > *wait_ms)
                *wait_ms = ms;
        }
    }
    mem_users_release(&u);
    return usage < high ? high - usage : 0;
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
    if (current->mem == NULL || atomic_load(&mem_limits) == 0)
        return;
    complex_lockt(&pids_lock, 0);
    struct cgroup *own = cgroup_of_group(current->group);
    unlock(&pids_lock);
    uint64_t left = CHARGE_LOOK_MAX, wait_ms = 0;
    int given = current->cgroup_charge_given - atomic_load_explicit(&current->cgroup_charge_left, memory_order_relaxed);
    for (struct cgroup *cg = own; cg != NULL && !killed(); cg = cg->parent) {
        if (atomic_load(&cg->mem_high) == MEM_NO_LIMIT)
            continue;
        unsigned n = 1;
        uint64_t under = mem_slow_down(cg, given > 0 ? (unsigned) given : 1, &n, &wait_ms) / (2 * (uint64_t) (n + 1));
        if (under < left)
            left = under;
    }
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
    cgroup_release(own);
    if (left < CHARGE_LOOK_MIN)
        left = CHARGE_LOOK_MIN;
    atomic_store_explicit(&current->cgroup_charge_left, (int) left, memory_order_relaxed);
    current->cgroup_charge_given = (int) left;
    if (wait_ms <= HIGH_WAIT_MIN_MS)
        return;
    task_may_block_start();
    for (uint64_t end = now_ns() + wait_ms * 1000000; now_ns() < end && !killed() && !checkpoint_freeze_pending();)
        nanosleep(&(struct timespec) {.tv_nsec = 5000000}, NULL);
    task_may_block_end();
}

void cgroup_mem_exit(struct task *task) {
    if (atomic_load_explicit(&mem_users, memory_order_relaxed) == 0 || task->mem == NULL)
        return;
    uint64_t pages = mem_anon_pages_peak(task->mem);
    complex_lockt(&pids_lock, 0);
    for (struct cgroup *cg = group_cgroup(task->group); cg->parent != NULL; cg = cg->parent) {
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

static int write_mem_high(struct cgroup *cg, char *text) {
    uint64_t pages;
    int err = parse_limit(text, &pages);
    if (err < 0)
        return err;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_memory(cg)) {
        err = _ENODEV;
    } else {
        mem_high_set(cg, pages);
        follow_below_locked(cg);
    }
    unlock(&pids_lock);
    // What is over it already goes now, as far as swap will take it. Nobody is
    // killed for it, and the writer does not wait.
    uint64_t usage = err == 0 && pages != MEM_NO_LIMIT ? mem_usage_now(cg) : 0;
    if (usage > pages) {
        struct mem_users u;
        mem_users_collect(cg, &u);
        for (unsigned i = 0; i < u.count && usage > pages && !killed(); i++) {
            swap_direct_reclaim(u.users[i].task, u.users[i].mem, (usage - pages) << PAGE_BITS);
            usage = mem_usage_now(cg);
        }
        mem_users_release(&u);
    }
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

// Linux's kstrtoll with base 0 on stripped text, or "max".
static int parse_count(char *text, long long none, long long *out) {
    char *s = strip(text), *digits = s + (*s == '-' || *s == '+'), *end;
    *out = none;
    if (strcmp(s, "max") == 0)
        return 0;
    if (!isdigit((unsigned char) *digits))
        return _EINVAL;
    errno = 0;
    *out = strtoll(s, &end, 0);
    if (*end != '\0')
        return _EINVAL;
    return errno == ERANGE ? _ERANGE : 0;
}

static int write_pids_max(struct cgroup *cg, char *text) {
    long long max;
    int err = parse_count(text, PIDS_NO_LIMIT, &max);
    if (err < 0)
        return err;
    if (max < 0 || (max >= PIDS_NO_LIMIT && strcmp(strip(text), "max") != 0))
        return _EINVAL;
    complex_lockt(&pids_lock, 0);
    if (cg->dead || !has_pids(cg))
        err = _ENODEV;
    else
        cg->pids_max = max;
    unlock(&pids_lock);
    return err;
}

// cgroup.max.descendants and cgroup.max.depth: ints, INT_MAX for none.
static int write_tree_max(struct cgroup *cg, char *text, int *max) {
    long long value;
    int err = parse_count(text, INT_MAX, &value);
    if (err < 0)
        return err;
    if (value < 0 || value > INT_MAX)
        return _ERANGE;
    complex_lockt(&pids_lock, 0);
    if (cg->dead)
        err = _ENODEV;
    else
        *max = (int) value;
    unlock(&pids_lock);
    return err;
}

static int write_max_descendants(struct cgroup *cg, char *text) {
    return write_tree_max(cg, text, &cg->max_descendants);
}

static int write_max_depth(struct cgroup *cg, char *text) {
    return write_tree_max(cg, text, &cg->max_depth);
}

// ---------------------------------------------------------------- the files

struct text {
    char *buf;
    size_t len, cap;
};

static void __attribute__((format(printf, 2, 3))) text_add(struct text *t, const char *fmt, ...) {
    char item[128];
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(item, sizeof(item), fmt, args);
    va_end(args);
    if (n <= 0 || (size_t) n >= sizeof(item))
        return;
    if (t->len + (size_t) n > t->cap) {
        size_t cap = t->cap != 0 ? t->cap * 2 : 256;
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
        if (group == NULL || (threads ? !process_reaches(group, cg) : group_cgroup(group) != cg))
            continue;
        // By the reader's pid namespace's numbers, and only what it has a
        // number for (Linux lists the rest as 0).
        if (!threads) {
            if (current_pid_shown(group->leader->pid) != 0)
                text_add(t, "%d\n", current_pid_shown(group->leader->pid));
            continue;
        }
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links)
            if (task_cgroup(thread) == cg && current_pid_shown(thread->pid) != 0)
                text_add(t, "%d\n", current_pid_shown(thread->pid));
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

static void show_stat(struct cgroup *cg, struct text *t) {
    complex_lockt(&pids_lock, 0);
    unsigned n = descendants_locked(cg);
    unlock(&pids_lock);
    text_add(t, "nr_descendants %u\nnr_dying_descendants 0\n", n);
}

static void show_tree_max(struct text *t, int max) {
    if (max == INT_MAX)
        text_add(t, "max\n");
    else
        text_add(t, "%d\n", max);
}

static void show_max_descendants(struct cgroup *cg, struct text *t) {
    show_tree_max(t, cg->max_descendants);
}

static void show_max_depth(struct cgroup *cg, struct text *t) {
    show_tree_max(t, cg->max_depth);
}

static void show_type(struct cgroup *cg, struct text *t) {
    complex_lockt(&pids_lock, 0);
    const char *type = cg->threaded ? "threaded" : !valid_domain(cg) ? "domain invalid" :
        is_thread_root(cg) ? "domain threaded" : "domain";
    unlock(&pids_lock);
    text_add(t, "%s\n", type);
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

static void show_mem_high(struct cgroup *cg, struct text *t) {
    show_limit(t, atomic_load(&cg->mem_high));
}

static void show_swap_max(struct cgroup *cg, struct text *t) {
    show_limit(t, atomic_load(&cg->swap_max));
}

static void show_swap_current(struct cgroup *cg, struct text *t) {
    show_pages(t, swap_usage_now(cg));
}

static void show_event_counts(struct text *t, _Atomic uint64_t *events) {
    text_add(t, "low 0\nhigh %llu\n", (unsigned long long) events[EV_HIGH]);
    text_add(t, "max %llu\noom %llu\noom_kill %llu\noom_group_kill %llu\n",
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
    text_add(t, "anon %llu\nfile 0\nkernel 0\n", bytes);
    text_add(t, "inactive_anon 0\nactive_anon %llu\ninactive_file 0\nactive_file 0\n", bytes);
}

static int64_t pids_figure(const int64_t *figure) {
    complex_lockt(&pids_lock, 0);
    int64_t value = *figure;
    unlock(&pids_lock);
    return value;
}

static void show_pids_current(struct cgroup *cg, struct text *t) {
    text_add(t, "%lld\n", (long long) pids_figure(&cg->pids));
}

static void show_pids_peak(struct cgroup *cg, struct text *t) {
    text_add(t, "%lld\n", (long long) pids_figure(&cg->pids_peak));
}

static void show_pids_max(struct cgroup *cg, struct text *t) {
    int64_t max = pids_figure(&cg->pids_max);
    if (max == PIDS_NO_LIMIT)
        text_add(t, "max\n");
    else
        text_add(t, "%lld\n", (long long) max);
}

static void show_pids_events(struct cgroup *cg, struct text *t) {
    text_add(t, "max %lld\n", (long long) pids_figure(&cg->pids_events));
}

static void show_pids_events_local(struct cgroup *cg, struct text *t) {
    text_add(t, "max %lld\n", (long long) pids_figure(&cg->pids_events_local));
}

#include "kernel/cgroup/cpu.inc"

// The memory.* files go, and what was set with them. True if a limit did.
static bool mem_reset_locked(struct cgroup *cg) {
    bool limited = atomic_load(&cg->mem_max) != MEM_NO_LIMIT || atomic_load(&cg->mem_high) != MEM_NO_LIMIT;
    mem_max_set(cg, MEM_NO_LIMIT);
    mem_high_set(cg, MEM_NO_LIMIT);
    swap_max_set(cg, MEM_NO_LIMIT);
    atomic_store(&cg->mem_peak, 0);
    atomic_store(&cg->oom_group, false);
    for (unsigned i = 0; i < EV_COUNT; i++) {
        atomic_store(&cg->events[i], 0);
        atomic_store(&cg->events_local[i], 0);
    }
    return limited;
}

// "threaded", and there is no way back.
static int write_type(struct cgroup *cg, char *text) {
    if (strcmp(strip(text), "threaded") != 0)
        return _EINVAL;
    int err = 0;
    complex_lockt(&pids_lock, 0);
    if (cg->dead) {
        err = _ENODEV;
    } else if (!cg->threaded) {
        // It joins the domain its parent is or is in.
        struct cgroup *domain = domain_of(cg->parent);
        if (is_populated(cg) || (cg->subtree_control & CTL_DOMAIN) || !valid_domain(domain) ||
                !can_be_thread_root(domain)) {
            err = _EOPNOTSUPP;
        } else {
            cg->threaded = true;
            mem_reset_locked(cg);
        }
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
    else if (on & ~controllers_offered(cg))
        err = _ENOENT;
    list_for_each_entry(&cg->children, child, siblings)
        if (err == 0 && (child->subtree_control & off))
            err = _EBUSY;
    // No process beside the cgroups it would compete with, but threads may
    // share cpu and pids. The root is excused, as on Linux.
    if (err == 0 && on != 0) {
        if (!valid_domain(domain_of(cg)))
            err = _EOPNOTSUPP;
        else if (cg->parent != NULL && (on & CTL_DOMAIN) && (cg->threaded || is_thread_root(cg)))
            err = _EOPNOTSUPP;
        else if (cg->parent != NULL && ((on & CTL_DOMAIN) || !(cg->threaded || can_be_thread_root(cg))) &&
                has_tasks(cg))
            err = _EBUSY;
    }
    if (err == 0) {
        cg->subtree_control = (uint8_t) ((cg->subtree_control | on) & ~off);
        if (on & CTL_MEMORY)
            atomic_fetch_add(&mem_users, 1);
        if (off & CTL_MEMORY) {
            // The children's limits go with their files.
            atomic_fetch_sub(&mem_users, 1);
            list_for_each_entry(&cg->children, child, siblings)
                unlimited |= mem_reset_locked(child);
        }
        if (unlimited)
            follow_below_locked(cg);
        if (off & CTL_CPU)
            list_for_each_entry(&cg->children, child, siblings)
                cpu_reset_locked(child);
        if ((on | off) & CTL_PIDS) {
            if (on & CTL_PIDS)
                list_for_each_entry(&cg->children, child, siblings)
                    pids_reset_locked(child);
            pids_recount_locked();
        }
    }
    unlock(&pids_lock);
    return err;
}

struct cgroup_file {
    const char *name;
    mode_t_ mode;
    enum { ANYWHERE, NOT_ROOT, CPU, MEMORY, MEMORY_OR_ROOT, PIDS } where;
    void (*show)(struct cgroup *cg, struct text *t);
    int (*write)(struct cgroup *cg, char *text);
};

static const struct cgroup_file files[] = {
    {"cgroup.procs", 0644, ANYWHERE, show_procs, NULL},
    {"cgroup.threads", 0644, ANYWHERE, show_threads, NULL},
    {"cgroup.controllers", 0444, ANYWHERE, show_offered, NULL},
    {"cgroup.subtree_control", 0644, ANYWHERE, show_subtree_control, write_subtree_control},
    {"cgroup.events", 0444, ANYWHERE, show_events, NULL},
    {"cgroup.stat", 0444, ANYWHERE, show_stat, NULL},
    {"cgroup.max.descendants", 0644, ANYWHERE, show_max_descendants, write_max_descendants},
    {"cgroup.max.depth", 0644, ANYWHERE, show_max_depth, write_max_depth},
    {"cgroup.type", 0644, NOT_ROOT, show_type, write_type},
    {"cgroup.freeze", 0644, NOT_ROOT, show_freeze, write_freeze},
    {"cgroup.kill", 0200, NOT_ROOT, NULL, write_kill},
    {"cpu.stat", 0444, ANYWHERE, show_cpu_stat, NULL},
    {"cpu.max", 0644, CPU, show_cpu_max, write_cpu_max},
    {"cpu.max.burst", 0644, CPU, show_cpu_burst, write_cpu_burst},
    {"cpu.weight", 0644, CPU, show_cpu_weight, write_cpu_weight},
    {"cpu.weight.nice", 0644, CPU, show_cpu_weight_nice, write_cpu_weight_nice},
    {"memory.current", 0444, MEMORY, show_mem_current, NULL},
    {"memory.high", 0644, MEMORY, show_mem_high, write_mem_high},
    {"memory.max", 0644, MEMORY, show_mem_max, write_mem_max},
    {"memory.peak", 0444, MEMORY, show_mem_peak, NULL},
    {"memory.events", 0444, MEMORY, show_mem_events, NULL},
    {"memory.events.local", 0444, MEMORY, show_mem_events_local, NULL},
    {"memory.oom.group", 0644, MEMORY, show_oom_group, write_oom_group},
    {"memory.swap.current", 0444, MEMORY, show_swap_current, NULL},
    {"memory.swap.max", 0644, MEMORY, show_swap_max, write_swap_max},
    {"memory.stat", 0444, MEMORY_OR_ROOT, show_mem_stat, NULL},
    {"pids.current", 0444, PIDS, show_pids_current, NULL},
    {"pids.max", 0644, PIDS, show_pids_max, write_pids_max},
    {"pids.peak", 0444, PIDS, show_pids_peak, NULL},
    {"pids.events", 0444, PIDS, show_pids_events, NULL},
    {"pids.events.local", 0444, PIDS, show_pids_events_local, NULL},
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
    return file->where == ANYWHERE || (file->where == NOT_ROOT && cg->parent != NULL) ||
        (file->where == CPU && has_cpu(cg)) || (file->where == MEMORY && has_memory(cg)) ||
        // (The one memory file the root has: the machine's.)
        (file->where == MEMORY_OR_ROOT && (cg->parent == NULL || has_memory(cg))) || (file->where == PIDS && has_pids(cg));
}

ssize_t cgroup_file_read(const struct cgroup_file *file, struct cgroup *cg, char **text) {
    if (!cgroup_file_present(file, cg))
        return _ENODEV;
    if (file->show == NULL)
        return _EINVAL;
    if (file->show == show_procs && cg->threaded)
        return _EOPNOTSUPP;     // they are its domain's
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

// The files that are a namespace's own to use at its top.
static bool file_delegated(const struct cgroup_file *file) {
    return file->show == show_procs || file->show == show_threads || file->show == show_subtree_control ||
        file->show == show_oom_group;
}

int cgroup_file_ns_check(const struct cgroup_file *file, struct cgroup *cg, const struct cgroup_namespace *ns) {
    if (ns == NULL || ns->root != cg || !(atomic_load(&cgroup_options) & CGROUP_NSDELEGATE))
        return 0;
    return file_delegated(file) ? 0 : _EPERM;
}

int cgroup_show_delegate(char *buf, size_t size) {
    size_t len = 0;
    for (unsigned i = 0; i < array_size(files); i++)
        if (file_delegated(&files[i]) && len < size)
            len += (size_t) snprintf(buf + len, size - len, "%s\n", files[i].name);
    return (int) len;
}

bool cgroup_file_is_procs(const struct cgroup_file *file) {
    return file->show == show_procs;
}

bool cgroup_file_is_threads(const struct cgroup_file *file) {
    return file->show == show_threads;
}

bool cgroup_file_is_type(const struct cgroup_file *file) {
    return file->show == show_type;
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
    if (file->show == show_pids_events)
        return atomic_load(&cg->pids_events_seq);
    if (file->show == show_pids_events_local)
        return atomic_load(&cg->pids_events_local_seq);
    return 1;
}

// ---------------------------------------------------------------- checkpoint

void cgroup_save(struct cgroup *cg, struct cgroup_saved *saved) {
    *saved = (struct cgroup_saved) {
        .subtree_control = cg->subtree_control, .freeze = cg->freeze, .threaded = cg->threaded,
        .oom_group = atomic_load(&cg->oom_group), .mem_max = atomic_load(&cg->mem_max),
        .swap_max = atomic_load(&cg->swap_max), .mem_peak = atomic_load(&cg->mem_peak),
        .pids_max = pids_figure(&cg->pids_max), .pids_peak = pids_figure(&cg->pids_peak),
        .pids_events = pids_figure(&cg->pids_events),
        .pids_events_local = pids_figure(&cg->pids_events_local),
        .mem_high = atomic_load(&cg->mem_high),
        .max_descendants = cg->max_descendants, .max_depth = cg->max_depth,
    };
    complex_lockt(&pids_lock, 0);
    cpu_charge_below_locked(cg);
    const struct cgroup_cpu *c = &cg->cpu;
    saved->cpu_user = c->user;
    saved->cpu_system = c->system;
    saved->cpu_quota = c->quota;
    saved->cpu_period = c->period;
    saved->cpu_burst = c->burst;
    saved->cpu_shares = c->shares;
    saved->cpu_nr_periods = c->nr_periods;
    saved->cpu_nr_held = c->nr_held;
    saved->cpu_held_usec = c->held_usec;
    saved->cpu_nr_bursts = c->nr_bursts;
    saved->cpu_burst_usec = c->burst_usec;
    unlock(&pids_lock);
    _Static_assert(array_size(saved->events) == EV_COUNT, "the image holds every event");
    for (unsigned i = 0; i < EV_COUNT; i++) {
        saved->events[i] = atomic_load(&cg->events[i]);
        saved->events_local[i] = atomic_load(&cg->events_local[i]);
    }
}

unsigned cgroup_members(struct cgroup *cg, pid_t_ **pids) {
    unsigned count = 0, cap = 0;
    *pids = NULL;
    complex_lockt(&pids_lock, 0);
    struct pid *entry;
    list_for_each_entry(&alive_pids_list, entry, alive) {
        struct task *task = entry->task;
        if (task == NULL || task->group == NULL)
            continue;
        if (cg->threaded ? task->cgroup != cg : task->group->leader != task || group_cgroup(task->group) != cg)
            continue;
        if (count == cap) {
            cap = cap != 0 ? cap * 2 : 32;
            pid_t_ *more = realloc(*pids, cap * sizeof(*more));
            if (more == NULL)
                break;
            *pids = more;
        }
        (*pids)[count++] = task->pid;
    }
    unlock(&pids_lock);
    return count;
}

void cgroup_restore(struct cgroup *cg, const struct cgroup_saved *saved) {
    complex_lockt(&pids_lock, 0);
    uint8_t subtree = saved->subtree_control & CTL_ALL;
    if ((subtree & CTL_MEMORY) && !(cg->subtree_control & CTL_MEMORY))
        atomic_fetch_add(&mem_users, 1);
    cg->subtree_control |= subtree;
    if (cg->parent != NULL) {
        cg->threaded = saved->threaded != 0;
        if (saved->freeze && !cg->freeze) {
            cg->freeze = true;
            atomic_fetch_add(&cgroup_freezes, 1);
        }
        mem_max_set(cg, saved->mem_max);
        mem_high_set(cg, saved->mem_high);
        swap_max_set(cg, saved->swap_max);
        atomic_store(&cg->oom_group, saved->oom_group != 0);
        atomic_store(&cg->mem_peak, saved->mem_peak);
        for (unsigned i = 0; i < EV_COUNT; i++) {
            atomic_store(&cg->events[i], saved->events[i]);
            atomic_store(&cg->events_local[i], saved->events_local[i]);
        }
        cg->pids_max = saved->pids_max;
        cg->pids_peak = saved->pids_peak;
        cg->pids_events = saved->pids_events;
        cg->pids_events_local = saved->pids_events_local;
        cg->pids_refused = saved->pids_events != 0;
    }
    if (subtree & CTL_PIDS)
        pids_recount_locked();
    cg->max_descendants = saved->max_descendants;
    cg->max_depth = saved->max_depth;
    struct cgroup_cpu *c = &cg->cpu;
    cpu_max_set_locked(cg, saved->cpu_quota, saved->cpu_period, saved->cpu_burst);
    c->shares = saved->cpu_shares;
    c->user += saved->cpu_user;
    c->system += saved->cpu_system;
    c->seen = c->user + c->system;
    c->nr_periods = saved->cpu_nr_periods;
    c->nr_held = saved->cpu_nr_held;
    c->held_usec = saved->cpu_held_usec;
    c->nr_bursts = saved->cpu_nr_bursts;
    c->burst_usec = saved->cpu_burst_usec;
    unlock(&pids_lock);
}

void cgroup_restore_member(struct task *task, struct cgroup *cg) {
    complex_lockt(&pids_lock, 0);
    struct tgroup *group = task->group;
    if (cg->threaded) {
        // One thread; its process has been put in the domain, which is above.
        task_cgroup_set_locked(task, cg);
        pids_count_in_locked(task, pids_home(cg));
        task_follow_cgroup_locked(task, cg);
    } else {
        cgroup_release(group->cgroup);
        group->cgroup = cgroup_retain(cg);
        struct task *thread;
        list_for_each_entry(&group->threads, thread, group_links) {
            task_cgroup_set_locked(thread, cg);
            pids_count_in_locked(thread, pids_home(cg));
        }
        // One that has ended and is still to be reaped is not among the threads.
        task_cgroup_set_locked(group->leader, cg);
        pids_count_in_locked(group->leader, pids_home(cg));
        list_for_each_entry(&group->threads, thread, group_links)
            task_follow_cgroup_locked(thread, cg);
    }
    // As it was before the save, so no news to anyone.
    for (; cg != NULL; cg = cg->parent)
        cgroup_state_locked(cg, &cg->populated_shown, &cg->frozen_shown);
    unlock(&pids_lock);
}
