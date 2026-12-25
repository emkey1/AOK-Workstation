#ifndef KERNEL_CGROUP_H
#define KERNEL_CGROUP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "misc.h"

struct task;
struct tgroup;
struct fd;

// The cgroup v2 hierarchy: which cgroup each process is in, and what a cgroup
// does to its processes -- cgroup.freeze, cgroup.kill, memory.max. There is one
// hierarchy for the machine, as on Linux: every cgroup2 mount shows the same
// one, and it outlives them all. fs/tmp.c gives it directories and files and
// asks here what is in them.
//
// The tree, membership (struct tgroup's cgroup) and the freezer's state are
// guarded by pids_lock. The memory figures are atomic.

struct cgroup;
extern struct cgroup *const cgroup_root;
struct cgroup *cgroup_retain(struct cgroup *cg);
void cgroup_release(struct cgroup *cg);     // NULL is fine

// mkdir and rmdir. cgroup_create's result is the caller's reference, or an
// ERR_PTR. cgroup_remove is EBUSY while it has processes or children.
struct cgroup *cgroup_create(struct cgroup *parent, const char *name);
int cgroup_remove(struct cgroup *cg);
// "/a/b", fixed for the cgroup's life; "/" for the root.
const char *cgroup_path(const struct cgroup *cg);
struct cgroup *cgroup_parent(const struct cgroup *cg);
bool cgroup_is_dead(const struct cgroup *cg);
bool cgroup_is_threaded(const struct cgroup *cg);
// Per-thread cgroup, falling back to the process's domain cgroup.
struct cgroup *cgroup_of_task(struct task *task);

// ---- interface files ----
struct cgroup_file;
// The table, by index; NULL past its end.
const struct cgroup_file *cgroup_file_at(unsigned i);
const char *cgroup_file_name(const struct cgroup_file *file);
mode_t_ cgroup_file_mode(const struct cgroup_file *file);
// Does this cgroup have the file? memory.* come and go with the parent's
// cgroup.subtree_control. False once the cgroup is removed.
bool cgroup_file_present(const struct cgroup_file *file, struct cgroup *cg);
// The file's contents, malloc'ed into *text; the length, or an error.
ssize_t cgroup_file_read(const struct cgroup_file *file, struct cgroup *cg, char **text);
// Every write but cgroup.procs's, which needs the directory tree for its
// permission check. 0 or an error. Call with nothing held.
int cgroup_file_write(const struct cgroup_file *file, struct cgroup *cg, char *text);
bool cgroup_file_is_procs(const struct cgroup_file *file);
bool cgroup_file_is_subtree_control(const struct cgroup_file *file);
// Changes each time poll(2) has something to say (cgroup.events,
// memory.events and memory.events.local). Never 0, so a file nobody has read
// says it has, as Linux's do.
unsigned cgroup_file_event_seq(const struct cgroup_file *file, struct cgroup *cg);

// cgroup.procs. The process `text` names, and the cgroup it is in now
// (a reference), then the move.
int cgroup_move_parse(char *text, pid_t_ *pid, struct cgroup **from);
int cgroup_threads_parse(char *text, pid_t_ *pid, struct cgroup **from);
int cgroup_move(pid_t_ pid, struct cgroup *to);
int cgroup_threads_move(pid_t_ pid, struct cgroup *to);
// The nearest cgroup both are in or below.
struct cgroup *cgroup_common_ancestor(struct cgroup *a, struct cgroup *b);

// fs/tmp.c: tell inotify and poll that `file` of `cg` changed. Nothing held.
void cgroup2_file_changed(struct cgroup *cg, const char *file);

// ---- processes ----
// fork, all under pids_lock but the first: where the kills had got to when it
// began, and the child joining its parent's cgroup. True if that cgroup was
// killed meanwhile, so the child is to be too.
uint64_t cgroup_fork_begin(void);
bool cgroup_fork_locked(struct tgroup *parent, struct tgroup *child, struct task *task,
        uint64_t began, struct cgroup *into);
// A new task, as it is listed.
void cgroup_task_born(struct task *task);
// The last thread of a process has gone, or (process false) one of several.
// `cg` is the process's (cgroup_of_group, retained under pids_lock).
void cgroup_note_exit(struct cgroup *cg);
struct cgroup *cgroup_of_group(struct tgroup *group);
// /proc/<pid>/cgroup's path, with Linux's " (deleted)".
void cgroup_path_of_task(struct task *task, char *buf, size_t size);

// ---- cgroup.freeze ----
// How many cgroups have it set: 0 is the whole cost of the freezer when it is
// not used.
extern _Atomic int cgroup_freezes;
// This task is asked to stop where a frozen one does.
bool cgroup_freeze_wanted(void);
// This task runs no guest code from here on (it is parked, stopped, or waiting
// for a vfork child), and it may again. Call with nothing held.
void cgroup_task_quiet(void);
void cgroup_task_active(void);

// ---- memory.max ----
// A page came into this address space's charge: emu/memory.c, on the faulting
// thread. Counts down to the next look at the limit.
void cgroup_mem_charged(void);
// The look, where the task holds nothing (kernel/calls.c). May kill.
void cgroup_mem_check(void);
// How many more bytes of this process the pager may take, by memory.swap.max.
// Call with nothing held.
uint64_t cgroup_swap_room(struct task *task);
// This process is about to let go of its address space.
void cgroup_mem_exit(struct task *task);

// ---- pressure (PSI) ----
// Root cgroup's accumulated "some" stall time in ns, for /proc/pressure/*.
uint64_t cgroup_psi_total_ns(void);

// ---- pids controller ----
// Called early in the fork path before any task is created. Returns -EAGAIN
// when a pids.max on this cgroup or an ancestor is reached, incrementing that
// cgroup's pids.events (and the hierarchical copies). Call with nothing held.
int cgroup_pids_can_fork(void);
// Same check for clone3(CLONE_INTO_CGROUP), where the child goes into `target`
// rather than the caller's cgroup.
int cgroup_pids_can_fork_into(struct cgroup *target);
// fs/tmp/cgroup2.inc: the cgroup a cgroup2 directory fd names, retained (NULL
// when `fd` is not a cgroup2 directory).
struct cgroup *cgroup2_fd_cgroup(struct fd *fd);
// Does the caller have write access to `cgroup.procs` at the common ancestor
// of `from` and `to`? Linux's delegation rule for cgroup.procs writes and
// clone3's CLONE_INTO_CGROUP.
int cgroup2_procs_write_permission(struct cgroup *from, struct cgroup *to);

// ---- checkpoint ----
// A cgroup's settings and counts, as the image holds them. Which processes are
// in it is saved with it (fs/tmp/cgroup2.inc, which walks the directories).
#define CGROUP_EVENT_COUNT 6
struct cgroup_saved {
    uint8_t subtree_control;
    uint8_t freeze;
    uint8_t threaded;
    uint8_t oom_group;
    uint64_t mem_max, swap_max; // pages, UINT64_MAX for none
    uint64_t mem_peak;
    uint64_t mem_high, mem_low, mem_min; // pages, UINT64_MAX for none / 0 for low/min
    uint64_t pids_max, pids_peak;        // tasks, UINT64_MAX for none
    uint64_t pids_events, pids_events_local;
    uint64_t cpu_max_quota, cpu_max_period, cpu_weight;
    uint32_t io_weight;
    char io_max_text[256];
    uint64_t psi_some_total_ns;
    uint64_t events[CGROUP_EVENT_COUNT], events_local[CGROUP_EVENT_COUNT];
};
struct cgroup_member {
    pid_t_ pid;             // the process's, on the whole machine
    struct cgroup *cgroup;  // a reference
};
// Every process in `cg` itself, malloc'ed.
unsigned cgroup_members(struct cgroup *cg, pid_t_ **pids);
void cgroup_save(struct cgroup *cg, struct cgroup_saved *saved);
void cgroup_restore(struct cgroup *cg, const struct cgroup_saved *saved);
// Put a restored process where it was; unlike cgroup_move, no rule is asked.
void cgroup_restore_member(struct tgroup *group, struct cgroup *cg);

// fs/tmp.c: the whole hierarchy as one block of bytes, malloc'ed, and back. The
// restore makes the directories and says who was in them, for the caller to put
// there once they exist; a restore that fails after that takes it all down.
int cgroup2_ckpt_save(char **data, size_t *size);
int cgroup2_ckpt_restore(const char *data, size_t size, struct cgroup_member **members, unsigned *count);
void cgroup2_ckpt_forget(void);

#endif
