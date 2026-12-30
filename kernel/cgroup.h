#ifndef KERNEL_CGROUP_H
#define KERNEL_CGROUP_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "misc.h"

struct fd;
struct task;
struct tgroup;
struct user_namespace;

// The cgroup v2 hierarchy: which cgroup each process is in, and what a cgroup
// does to its processes -- cgroup.freeze, cgroup.kill, cpu.max, memory.high,
// memory.max, pids.max.
// There is one hierarchy for the machine, as on Linux: every cgroup2 mount shows
// the same one, and it outlives them all. fs/tmp.c gives it directories and files
// and asks here what is in them.
//
// The tree, membership (struct tgroup's cgroup) and the freezer's state are
// guarded by pids_lock. The memory figures are atomic.

struct cgroup;
struct cgroup_file;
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
bool cgroup_within(const struct cgroup *cg, const struct cgroup *top);
bool cgroup_is_dead(struct cgroup *cg);

// ---- namespaces ----
// A cgroup namespace (CLONE_NEWCGROUP): a place in the one hierarchy that is
// shown as "/" to who is in it. It hides nothing by itself. A mount made there
// shows the hierarchy from there down, and a hierarchy mounted nsdelegate also
// keeps what is in the namespace from changing that top cgroup's own limits, or
// moving anything across its edge.
//
// NULL is the initial one throughout, as for the other kinds.
struct cgroup_namespace {
    atomic_uint refcount;
    unsigned long inode;            // its identity in /proc/<pid>/ns/cgroup
    struct user_namespace *user_ns; // the user namespace it was made in, a reference
    struct cgroup *root;            // a reference
};
struct cgroup_namespace *cgroup_ns_retain(struct cgroup_namespace *ns);
void cgroup_ns_release(struct cgroup_namespace *ns);
// A new one, at the cgroup `root`, or with NULL the caller's. NULL when out of
// memory.
struct cgroup_namespace *cgroup_ns_new(struct user_namespace *owner, struct cgroup *root);
struct cgroup *cgroup_ns_root(const struct cgroup_namespace *ns);
// The calling task's; NULL for the initial one, and off a task.
struct cgroup_namespace *current_cgroup_ns(void);
// Where `cg` is, seen from `top`: "/", "/a/b", "/../c".
void cgroup_path_from(struct cgroup *cg, struct cgroup *top, char *buf, size_t size);
// The hierarchy's mount options, a bit each (fs/tmp/cgroup2.inc has the names).
// Only the initial namespace can change them.
#define CGROUP_NSDELEGATE 1u
extern _Atomic unsigned cgroup_options;
// May what is in `ns` write `file` of `cg`? EPERM if not.
int cgroup_file_ns_check(const struct cgroup_file *file, struct cgroup *cg, const struct cgroup_namespace *ns);
// /sys/kernel/cgroup's files: those it may, and the mount options there are.
int cgroup_show_delegate(char *buf, size_t size);
int cgroup2_show_features(char *buf, size_t size); // fs/tmp.c

// ---- interface files ----
// The table, by index; NULL past its end.
const struct cgroup_file *cgroup_file_at(unsigned i);
const char *cgroup_file_name(const struct cgroup_file *file);
mode_t_ cgroup_file_mode(const struct cgroup_file *file);
// Does this cgroup have the file? cpu.*, memory.* and pids.* come and go with the parent's
// cgroup.subtree_control. False once the cgroup is removed.
bool cgroup_file_present(const struct cgroup_file *file, struct cgroup *cg);
// The file's contents, malloc'ed into *text; the length, or an error.
ssize_t cgroup_file_read(const struct cgroup_file *file, struct cgroup *cg, char **text);
// Every write but cgroup.procs's and cgroup.threads', which need the tree for their
// permission check. 0 or an error. Call with nothing held.
int cgroup_file_write(const struct cgroup_file *file, struct cgroup *cg, char *text);
bool cgroup_file_is_procs(const struct cgroup_file *file);
bool cgroup_file_is_threads(const struct cgroup_file *file);
bool cgroup_file_is_type(const struct cgroup_file *file);
bool cgroup_file_is_subtree_control(const struct cgroup_file *file);
// Changes each time poll(2) has something to say (cgroup.events, and the .events
// and .events.local of memory and pids). Never 0, so a file nobody has read says
// it has, as Linux's do.
unsigned cgroup_file_event_seq(const struct cgroup_file *file, struct cgroup *cg);

// cgroup.procs, and with `thread` cgroup.threads. The process or thread `text`
// names, and the cgroup it is in now (a reference), then the move.
int cgroup_move_parse(char *text, bool thread, pid_t_ *pid, struct cgroup **from);
int cgroup_move(pid_t_ pid, bool only_thread, struct cgroup *to);
// Whether a thread of a process in `from` may be in `to`, leaving out who asks.
int cgroup_takes_thread(struct cgroup *from, struct cgroup *to);
// The nearest cgroup both are in or below.
struct cgroup *cgroup_common_ancestor(struct cgroup *a, struct cgroup *b);

// fs/tmp.c: tell inotify and poll that `file` of `cg` changed. Nothing held.
void cgroup2_file_changed(struct cgroup *cg, const char *file);
// fs/tmp.c, for a saved session: which cgroup a cgroup2 mount shows as its root,
// by its path (NULL for another filesystem's mount), whether that one is there
// again, and to show it.
struct mount;
const char *cgroup2_mount_saved_root(struct mount *mount);
// The cgroup of that name, with a reference; NULL for none.
struct cgroup *cgroup2_saved_cgroup(const char *path);
bool cgroup2_saved_root_there(const char *path);
void cgroup2_mount_put_back_root(struct mount *mount, const char *path);
// fs/tmp.c, clone3's CLONE_INTO_CGROUP: the cgroup whose directory `fd` is, a
// reference in *into, if the caller may start a process (or thread) in it. NULL
// for the one the caller is in already.
int cgroup2_fork_into(struct fd *fd, bool thread, struct cgroup **into);

// fs/tmp.c, bpf(2)'s: the cgroup whose directory `fd` is, a reference. NULL if it is
// something else.
struct cgroup *cgroup2_fd_cgroup(struct fd *fd);

// ---- processes ----
// The calling thread's cgroup, a reference. Unlike the rest here this needs no
// pids_lock and takes none, for who has a lock that goes after it.
struct cgroup *cgroup_of_current(void);
// fork. First, with nothing held: `task` is counted against pids.max, or refused
// with EAGAIN, and *kills is where the kills had got to. Then, under pids_lock,
// the child joins its parent's cgroup (the parent being the thread that forks): true if that was killed meanwhile, so the
// child is to be too. With `into`, the child joins that one instead, which stays
// until it has or the task is gone.
int cgroup_fork_begin(struct task *task, struct cgroup *into, uint64_t *kills);
bool cgroup_fork_locked(struct tgroup *child, struct task *task, uint64_t began);
// After a fork into another cgroup: it may be populated now. Nothing held.
void cgroup_note_joined(struct cgroup *cg);
// A new task, as it is listed.
void cgroup_task_born(struct task *task);
// And as its pid is given up, however it ended: pids_lock held.
void cgroup_task_gone_locked(struct task *task);
// The last thread of a process has gone, or (process false) one of several.
// `cg` is the thread's (cgroup_of_task, retained under pids_lock).
void cgroup_note_exit(struct cgroup *cg);
// The process's, and the thread's own, which is that one or a threaded cgroup
// below it. A reference; pids_lock held.
struct cgroup *cgroup_of_group(struct tgroup *group);
struct cgroup *cgroup_of_task(struct task *task);
// /proc/<pid>/cgroup's path as the reader's namespace has it, with Linux's
// " (deleted)".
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
// Where a task stops while its cgroup has used up its cpu.max: at the top of its
// loop, and a native program where it takes its signals. One load otherwise.
void cgroup_cpu_hold(void);
// How many more bytes of this process the pager may take, by memory.swap.max.
// Call with nothing held.
uint64_t cgroup_swap_room(struct task *task);
// This process is about to let go of its address space.
void cgroup_mem_exit(struct task *task);

// ---- checkpoint ----
// A cgroup's settings and counts, as the image holds them. Which processes are
// in it is saved with it (fs/tmp/cgroup2.inc, which walks the directories).
struct cgroup_saved {
    uint8_t subtree_control;
    uint8_t freeze;
    uint8_t oom_group;
    uint8_t threaded;
    uint64_t mem_max, swap_max; // pages, UINT64_MAX for none
    uint64_t mem_peak;
    uint64_t events[5], events_local[5];
    int64_t pids_max, pids_peak, pids_events, pids_events_local;
    uint64_t mem_high;
    int32_t max_descendants, max_depth;
    uint64_t cpu_user, cpu_system;
    uint64_t cpu_quota, cpu_period, cpu_burst; // microseconds, UINT64_MAX for no quota
    uint64_t cpu_shares; // 1024 to a cpu.weight of 100
    uint64_t cpu_nr_periods, cpu_nr_held, cpu_held_usec, cpu_nr_bursts, cpu_burst_usec;
};
struct cgroup_member {
    pid_t_ pid;             // the process's, or in a threaded cgroup the thread's
    struct cgroup *cgroup;  // a reference
};
// Every process in `cg` itself, the unreaped too, malloc'ed; every thread, if it
// is a threaded one.
unsigned cgroup_members(struct cgroup *cg, pid_t_ **pids);
void cgroup_save(struct cgroup *cg, struct cgroup_saved *saved);
// While a saved hierarchy is made again, cgroup.max.* do not count: a limit may be
// lower than what was there when it was set.
extern _Atomic bool cgroup_making_again;
void cgroup_restore(struct cgroup *cg, const struct cgroup_saved *saved);
// Put a restored process where it was, or, after that, one thread of it in a
// threaded cgroup; unlike cgroup_move, no rule is asked.
void cgroup_restore_member(struct task *task, struct cgroup *cg);

// fs/tmp.c: the whole hierarchy as one block of bytes, malloc'ed, and back. The
// restore makes the directories and says who was in them, for the caller to put
// there once they exist; a restore that fails after that takes it all down.
int cgroup2_ckpt_save(char **data, size_t *size);
int cgroup2_ckpt_restore(const char *data, size_t size, struct cgroup_member **members, unsigned *count);
void cgroup2_ckpt_forget(void);

#endif
