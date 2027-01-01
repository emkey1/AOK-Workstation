#ifndef KERNEL_IPC_NS_H
#define KERNEL_IPC_NS_H

#include <stdatomic.h>
#include "misc.h"
#include "util/list.h"
#include "util/sync.h"

// An IPC namespace (CLONE_NEWIPC): its own POSIX message queues
// (kernel/mqueue.c) and System V objects (kernel/ipc.c, sysvsem.c, sysvmsg.c),
// and the limits /proc/sys/fs/mqueue sets for them. A task created with
// CLONE_NEWIPC, or one that unshares it, starts with an empty one; everything
// else shares its parent's.
//
// Two counts. `refcount` is what keeps the namespace ALIVE -- the tasks in it
// and the mqueue filesystems mounted from it -- and when it reaches zero the
// namespace's objects are destroyed: its
// queues lose their names and its System V objects are removed. `holds` only
// keeps the struct itself allocated for what still points at it afterwards: a
// queue that is open outlives its name, and the namespace it was counted in.
struct user_namespace;
// The System V limits, which are sysctls of the namespace (/proc/sys/kernel/shmmax,
// sem, msgmax and the rest), at Linux's defaults. Read without a lock.
struct sysvipc_limits {
    _Atomic uint64_t shmmax, shmall;    // bytes of a segment, and pages of them all
    _Atomic int shmmni;
    // A segment goes when nothing has it attached and who made it has ended, as if
    // each had been marked with IPC_RMID.
    _Atomic int shm_rmid_forced;
    _Atomic int msgmax, msgmnb, msgmni;
    _Atomic int sem[4];     // in a set, in all, in one call, sets
};
#define SYSVIPC_LIMITS_DEFAULT { \
    .shmmax = UINT64_MAX - (1 << 24), .shmall = UINT64_MAX - (1 << 24), .shmmni = 4096, \
    .msgmax = 8192, .msgmnb = 16384, .msgmni = 32000, .sem = {32000, 1024000000, 500, 32000}}
enum { SEM_LIMIT_MSL, SEM_LIMIT_MNS, SEM_LIMIT_OPM, SEM_LIMIT_MNI };

struct ipc_namespace {
    atomic_uint refcount;
    atomic_uint holds;
    // Its identity in /proc/<pid>/ns/ipc, which is how a program tells two
    // namespaces apart.
    unsigned long inode;
    // The user namespace it was made in (kernel/user_ns.h), NULL for the
    // initial one: CAP_SYS_ADMIN there is what joining this one takes. Owns
    // a reference. Immutable.
    struct user_namespace *user_ns;

    // POSIX message queues by name, and how many; the rest of mqueue's state
    // lives on the queues. The limits are the namespace's own sysctls.
    lock_t mq_lock;
    struct list mq_queues;
    unsigned mq_queues_count;
    unsigned mq_queues_max;
    unsigned mq_msg_max;
    unsigned mq_msgsize_max;
    unsigned mq_msg_default;
    unsigned mq_msgsize_default;

    // System V IPC: each kind's objects and the next id to hand out, under
    // its own lock (kernel/ipc.c, kernel/sysvsem.c, kernel/sysvmsg.c).
    lock_t shm_lock;
    struct list shm_segments;
    int shm_next_id;
    lock_t sem_lock;
    struct list sem_sets;
    int sem_next_id;
    lock_t msg_lock;
    struct list msg_queues;
    int msg_next_id;
    struct sysvipc_limits limits;
};

// The namespace every task starts in. Static, and never destroyed.
extern struct ipc_namespace init_ipc_ns;

// A namespace whose shm_rmid_forced was just set: what nobody has any more goes.
void shm_destroy_orphaned(struct ipc_namespace *ns);
// shmmax or shmall as the caller's long holds it.
uint64_t ipc_limit_shown(uint64_t limit);

// The calling task's namespace, or the initial one off a task thread.
struct ipc_namespace *ipc_ns_current(void);
struct ipc_namespace *ipc_ns_retain(struct ipc_namespace *ns);
void ipc_ns_release(struct ipc_namespace *ns);
// A new, empty namespace with Linux's default limits, one reference held,
// owned by the user namespace `owner`.
struct ipc_namespace *ipc_ns_new(struct user_namespace *owner);
// Keep the struct (not the namespace) allocated; see `holds` above.
void ipc_ns_hold(struct ipc_namespace *ns);
void ipc_ns_unhold(struct ipc_namespace *ns);

// Destroying a namespace's objects, one kind each (kernel/mqueue.c and the
// System V files), when its last reference goes.
void mqueue_ns_teardown(struct ipc_namespace *ns);
void shm_ns_teardown(struct ipc_namespace *ns);
void sem_ns_teardown(struct ipc_namespace *ns);
void msg_ns_teardown(struct ipc_namespace *ns);

// A namespace inode number, for a namespace just created: one no other
// namespace has had, from the range Linux's nsfs hands out after the initial
// namespaces' (kernel/ipc_ns.c).
unsigned long ns_alloc_inum(void);
#define NS_INUM_FIRST_PRIVATE 4026532200ul

#endif
