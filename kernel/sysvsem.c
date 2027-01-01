// SysV semaphores (semget/semop/semtimedop/semctl).
//
// Companion to kernel/sysvmsg.c and kernel/ipc.c's shm: same in-emulator
// scope. The concrete customer is again fakeroot -- faked creates two
// message queues AND a semaphore set at startup and dies without all
// three, which blocks makepkg/dpkg-buildpackage package() stages.
//
// SEM_UNDO is tracked per thread group (pthreads pass CLONE_SYSVSEM, so a
// process's threads share one undo list; fork starts a fresh one) and
// applied when the group's last thread exits via sysv_sem_exit().

#include <stdlib.h>
#include <string.h>

#include "kernel/user_ns.h"
#include "kernel/pid_ns.h"
#include "kernel/calls.h"
#include "util/timer.h"
#include "kernel/errno.h"
#include "kernel/sysvipc.h"
#include "kernel/ipc_ns.h"
#include "fs/proc.h"
#include "kernel/task.h"
#include "kernel/anonfd_ckpt.h"
#include "util/list.h"
#include "util/sync.h"

#define IPC_PRIVATE_ 0
#define IPC_CREAT_   01000
#define IPC_EXCL_    02000
#define IPC_NOWAIT_  04000

#define IPC_RMID_    0
#define IPC_SET_     1
#define IPC_STAT_    2
#define IPC_INFO_    3
#define SEM_STAT_    18
#define SEM_INFO_    19
#define SEM_STAT_ANY_ 20
#define IPC_64_      0x100

#define GETPID_  11
#define GETVAL_  12
#define GETALL_  13
#define GETNCNT_ 14
#define GETZCNT_ 15
#define SETVAL_  16
#define SETALL_  17

#define SEM_UNDO_ 0x1000

#define SEM_SET_MAX (1 << 24) // semaphores in a set of a saved session's: a check of the file
#define SEMVMX_ 32767   // max semaphore value

struct sem_entry {
    word_t val;
    pid_t_ last_pid;   // GETPID: the process that last changed it
    unsigned ncnt;     // tasks waiting for the value to increase
    unsigned zcnt;     // tasks waiting for the value to hit zero
};

struct sem_undo {
    struct list ulist;         // node in sem_set.undos
    struct tgroup *group;      // owning thread group (CLONE_SYSVSEM scope)
    int16_t *adj;              // per-semaphore adjustment, nsems entries
};

struct sem_set {
    struct list slist;
    int id;
    dword_t key;
    uid_t_ uid, gid, cuid, cgid;
    mode_t_ mode;
    unsigned nsems;
    time_t_ otime, ctime;
    bool removed;
    unsigned waiters;
    struct sem_entry *sems;
    struct list undos;
    cond_t cond;   // any semaphore in the set changed
};

// The semaphore sets, their lock and the next id are the calling task's IPC
// namespace's (kernel/ipc_ns.h).

static time_t_ sem_now(void) {
    return (time_t_) time(NULL);
}

static struct sem_set *sem_find_by_key(struct ipc_namespace *ns, dword_t key) {
    struct sem_set *set;
    list_for_each_entry(&ns->sem_sets, set, slist) {
        if (!set->removed && set->key == key)
            return set;
    }
    return NULL;
}

static struct sem_set *sem_find_by_id(struct ipc_namespace *ns, int id) {
    struct sem_set *set;
    list_for_each_entry(&ns->sem_sets, set, slist) {
        if (!set->removed && set->id == id)
            return set;
    }
    return NULL;
}

// Called with sem_lock held once removed is set or a waiter drops out; the
// set stays allocated until the last blocked task has seen `removed`.
static void sem_set_maybe_free(struct sem_set *set) {
    if (!set->removed || set->waiters != 0)
        return;
    struct sem_undo *undo, *tmp;
    list_for_each_entry_safe(&set->undos, undo, tmp, ulist) {
        list_remove(&undo->ulist);
        free(undo->adj);
        free(undo);
    }
    list_remove(&set->slist);
    cond_destroy(&set->cond);
    free(set->sems);
    free(set);
}

int_t sys_semget_guest(dword_t key, int_t nsems, int_t semflg) {
    struct ipc_namespace *ns = ipc_ns_current();
    if (nsems < 0 || nsems > atomic_load(&ns->limits.sem[SEM_LIMIT_MSL]))
        return _EINVAL;
    lock(&ns->sem_lock, 0);
    struct sem_set *set = key == IPC_PRIVATE_ ? NULL : sem_find_by_key(ns, key);
    if (set != NULL) {
        if ((semflg & IPC_CREAT_) && (semflg & IPC_EXCL_)) {
            unlock(&ns->sem_lock);
            return _EEXIST;
        }
        if (nsems != 0 && (unsigned) nsems > set->nsems) {
            unlock(&ns->sem_lock);
            return _EINVAL;
        }
        int id = ipc_access_ok(set->uid, set->gid, set->cuid, set->cgid, set->mode,
                ipc_get_wants(semflg)) ? set->id : _EACCES;
        unlock(&ns->sem_lock);
        return id;
    }
    if (!(semflg & IPC_CREAT_) && key != IPC_PRIVATE_) {
        unlock(&ns->sem_lock);
        return _ENOENT;
    }
    if (nsems == 0) {
        unlock(&ns->sem_lock);
        return _EINVAL;
    }

    int have = 0;
    int64_t all = nsems;
    list_for_each_entry(&ns->sem_sets, set, slist) {
        have += !set->removed;
        all += set->removed ? 0 : set->nsems;
    }
    if (have >= atomic_load(&ns->limits.sem[SEM_LIMIT_MNI]) || all > atomic_load(&ns->limits.sem[SEM_LIMIT_MNS])) {
        unlock(&ns->sem_lock);
        return _ENOSPC;
    }

    set = calloc(1, sizeof(*set));
    struct sem_entry *sems = set == NULL ? NULL : calloc(nsems, sizeof(*sems));
    if (sems == NULL) {
        free(set);
        unlock(&ns->sem_lock);
        return _ENOMEM;
    }
    set->id = ns->sem_next_id++;
    set->key = key;
    set->uid = set->cuid = current->euid;
    set->gid = set->cgid = current->egid;
    set->mode = semflg & 0777;
    set->nsems = (unsigned) nsems;
    set->ctime = sem_now();
    set->sems = sems;
    list_init(&set->undos);
    cond_init(&set->cond);
    list_add_tail(&ns->sem_sets, &set->slist);
    int id = set->id;
    unlock(&ns->sem_lock);
    return id;
}

// Finds (or creates) this thread group's undo record for the set. Called
// with sem_lock held.
static struct sem_undo *sem_undo_get(struct sem_set *set) {
    struct sem_undo *undo;
    list_for_each_entry(&set->undos, undo, ulist) {
        if (undo->group == current->group)
            return undo;
    }
    undo = malloc(sizeof(*undo));
    int16_t *adj = undo == NULL ? NULL : calloc(set->nsems, sizeof(*adj));
    if (adj == NULL) {
        free(undo);
        return NULL;
    }
    undo->group = current->group;
    undo->adj = adj;
    list_add_tail(&set->undos, &undo->ulist);
    return undo;
}

struct sembuf_ {
    word_t sem_num;
    int16_t sem_op;
    int16_t sem_flg;
};
static_assert(sizeof(struct sembuf_) == 6, "sembuf size");


// semop_common takes an optional deadline: NULL waits forever, otherwise the
// wait ends at that CLOCK_MONOTONIC instant with EAGAIN. The deadline is
// absolute rather than a duration because the loop below can wake several
// times before the operation succeeds -- handing wait_for the original
// duration each time would restart the clock on every wakeup and make the
// timeout unbounded in exactly the contended case it exists for.
static int_t semop_ops(struct ipc_namespace *ns, int_t semid, const struct sembuf_ *sops, uint_t nsops,
                       const struct timespec *deadline) {
    lock(&ns->sem_lock, 0);
    struct sem_set *set = sem_find_by_id(ns, semid);
    if (set == NULL) {
        unlock(&ns->sem_lock);
        return _EINVAL;
    }

    // semop alters the set, so it needs write permission. Without this any uid
    // could operate on another user's private semaphores.
    if (!ipc_access_ok(set->uid, set->gid, set->cuid, set->cgid, set->mode, 2)) {
        unlock(&ns->sem_lock);
        return _EACCES;
    }
    for (unsigned i = 0; i < nsops; i++) {
        if (sops[i].sem_num >= set->nsems) {
            unlock(&ns->sem_lock);
            return _EFBIG;
        }
    }

    for (;;) {
        // Try to apply the whole array atomically; on the first op that
        // must wait, roll back what was applied and sleep (or EAGAIN).
        int blocked = -1;
        for (unsigned i = 0; i < nsops; i++) {
            struct sem_entry *sem = &set->sems[sops[i].sem_num];
            int16_t op = sops[i].sem_op;
            if (op > 0) {
                if (sem->val + op > SEMVMX_) {
                    blocked = (int) i; // ERANGE, but treat as hard error
                    for (unsigned j = 0; j < i; j++)
                        set->sems[sops[j].sem_num].val -= sops[j].sem_op;
                    unlock(&ns->sem_lock);
                    return _ERANGE;
                }
                sem->val += op;
            } else if (op == 0) {
                if (sem->val != 0) {
                    blocked = (int) i;
                    break;
                }
            } else {
                if (sem->val < -op) {
                    blocked = (int) i;
                    break;
                }
                sem->val += op;
            }
        }
        if (blocked < 0) {
            // Success: record pids, undo adjustments, wake anyone waiting.
            for (unsigned i = 0; i < nsops; i++) {
                struct sem_entry *sem = &set->sems[sops[i].sem_num];
                sem->last_pid = current->tgid;
                if ((sops[i].sem_flg & SEM_UNDO_) && sops[i].sem_op != 0) {
                    struct sem_undo *undo = sem_undo_get(set);
                    if (undo != NULL)
                        undo->adj[sops[i].sem_num] -= sops[i].sem_op;
                }
            }
            set->otime = sem_now();
            notify(&set->cond);
            unlock(&ns->sem_lock);
            return 0;
        }

        // Roll back the ops applied before the blocking one.
        for (int j = 0; j < blocked; j++)
            set->sems[sops[j].sem_num].val -= sops[j].sem_op;
        if (sops[blocked].sem_flg & IPC_NOWAIT_) {
            unlock(&ns->sem_lock);
            return _EAGAIN;
        }
        struct sem_entry *bsem = &set->sems[sops[blocked].sem_num];
        bool for_zero = sops[blocked].sem_op == 0;
        if (for_zero)
            bsem->zcnt++;
        else
            bsem->ncnt++;
        set->waiters++;
        int err;
        if (deadline != NULL) {
            struct timespec remaining = timespec_subtract(*deadline, timespec_now(CLOCK_MONOTONIC));
            if (!timespec_positive(remaining)) {
                err = _ETIMEDOUT;
            } else {
                err = wait_for_blocked(&set->cond, &ns->sem_lock, &remaining);
                // Out of time -- but the semaphores may have changed just
                // before it ran out, with this waiter getting the lock back
                // after. Linux's semop completes a sleeper's operation for it
                // as it changes the values, so that is a success there. Go
                // round and look once more: the check above says EAGAIN if
                // it still cannot proceed.
                if (err == _ETIMEDOUT)
                    err = 0;
            }
        } else {
            err = wait_for_blocked(&set->cond, &ns->sem_lock, NULL);
        }
        set->waiters--;
        if (for_zero)
            bsem->zcnt--;
        else
            bsem->ncnt--;
        if (set->removed) {
            sem_set_maybe_free(set);
            unlock(&ns->sem_lock);
            return _EIDRM;
        }
        if (err == _ETIMEDOUT) {
            // The operation never became possible in the time allowed. Linux
            // answers EAGAIN, the same as IPC_NOWAIT would have.
            sem_set_maybe_free(set);
            unlock(&ns->sem_lock);
            return _EAGAIN;
        }
        if (err < 0) {
            unlock(&ns->sem_lock);
            if (deadline != NULL)
                timed_wait_interrupted(*deadline);
            return _EINTR;
        }
    }
}

static int_t semop_common(int_t semid, guest_addr_t sops_addr, uint_t nsops,
                          const struct timespec *deadline) {
    struct ipc_namespace *ns = ipc_ns_current();
    if (nsops == 0)
        return _EINVAL;
    if (nsops > (unsigned) atomic_load(&ns->limits.sem[SEM_LIMIT_OPM]))
        return _E2BIG;
    struct sembuf_ few[64], *sops = few;
    if (nsops > sizeof(few) / sizeof(few[0]) && (sops = calloc(nsops, sizeof(*sops))) == NULL)
        return _ENOMEM;
    int_t err = user_read(sops_addr, sops, nsops * sizeof(*sops)) ? _EFAULT :
        semop_ops(ns, semid, sops, nsops, deadline);
    if (sops != few)
        free(sops);
    return err;
}

int_t sys_semop_guest(int_t semid, guest_addr_t sops_addr, uint_t nsops) {
    return semop_common(semid, sops_addr, nsops, NULL);
}

// The timeout used to be dropped on the floor, so semtimedop was semop: a
// caller that asked to wait 200ms for a semaphore waited for as long as it
// took, or forever. That is the one thing the call exists to avoid -- every
// user of it is a program that has decided it would rather give up than hang,
// and it was given the hang anyway, with no way to tell.
static int_t semtimedop(enum guest_abi abi, int_t semid, guest_addr_t sops_addr, uint_t nsops,
                        guest_addr_t timeout_addr) {
    if (timeout_addr == 0)
        return semop_common(semid, sops_addr, nsops, NULL);

    struct timespec timeout;
    if (read_guest_timespec_abi(abi, timeout_addr, &timeout))
        return _EFAULT;
    if (timeout.tv_sec < 0 || timeout.tv_nsec < 0 || timeout.tv_nsec >= 1000000000)
        return _EINVAL;
    struct timespec deadline = timed_wait_deadline(timeout);
    return semop_common(semid, sops_addr, nsops, &deadline);
}

int_t sys_semtimedop_guest(int_t semid, guest_addr_t sops_addr, uint_t nsops,
                           guest_addr_t timeout_addr) {
    return semtimedop(current->abi, semid, sops_addr, nsops, timeout_addr);
}

int_t sys_semtimedop_time64(int_t semid, addr_t sops_addr, dword_t nsops, addr_t timeout_addr) {
    return semtimedop(GUEST_ABI_AMD64, semid, sops_addr, nsops, timeout_addr);
}

struct semid64_ds_i386_ {
    struct ipc_perm_i386_ sem_perm;
    dword_t sem_otime;
    dword_t sem_otime_high;
    dword_t sem_ctime;
    dword_t sem_ctime_high;
    dword_t sem_nsems;
    dword_t __unused3;
    dword_t __unused4;
};
static_assert(sizeof(struct semid64_ds_i386_) == 64, "i386 semid64_ds size");

// asm-generic 64-bit layout (arm64/riscv64).
struct semid64_ds_generic_ {
    struct ipc_perm_amd64_ sem_perm;
    sqword_t sem_otime;
    sqword_t sem_ctime;
    qword_t sem_nsems;
    qword_t __unused3;
    qword_t __unused4;
};
static_assert(sizeof(struct semid64_ds_generic_) == 88, "generic semid64_ds size");

// x86_64 pads each time with an unused long (32-bit-era layout kept).
struct semid64_ds_amd64_ {
    struct ipc_perm_amd64_ sem_perm;
    sqword_t sem_otime;
    qword_t __unused1;
    sqword_t sem_ctime;
    qword_t __unused2;
    qword_t sem_nsems;
    qword_t __unused3;
    qword_t __unused4;
};
static_assert(sizeof(struct semid64_ds_amd64_) == 104, "amd64 semid64_ds size");

int_t sys_semctl_guest(int_t semid, int_t semnum, int_t cmd, guest_addr_t arg) {
    struct ipc_namespace *ns = ipc_ns_current();
    int cmd_base = cmd & ~IPC_64_;

    // Guest memory is never touched with sem_lock held: fork has the address
    // space when it wants that, to copy what is attached to it.
    uid_t_ new_uid = 0; uid_t_ new_gid = 0; mode_t_ new_mode = 0;
    if (cmd_base == IPC_SET_) {
        // Only the permission fields matter; all three ABI layouts start
        // with the perm struct, so read just that. (Before the set is looked
        // for, as Linux does.)
        if (task_is_64bit(current)) {
            struct ipc_perm_amd64_ perm;
            if (user_read(arg, &perm, sizeof(perm)))
                return _EFAULT;
            new_uid = perm.uid; new_gid = perm.gid; new_mode = (mode_t_) perm.mode;
        } else {
            struct ipc_perm_i386_ perm;
            if (user_read(arg, &perm, sizeof(perm)))
                return _EFAULT;
            new_uid = perm.uid; new_gid = perm.gid; new_mode = (mode_t_) perm.mode;
        }
    }

    struct sem_set *set;
    lock(&ns->sem_lock, 0);
    if (cmd_base == IPC_INFO_ || cmd_base == SEM_INFO_) {
        int_t sets = 0, sems = 0;
        list_for_each_entry(&ns->sem_sets, set, slist) {
            sets++;
            sems += (int_t) set->nsems;
        }
        unlock(&ns->sem_lock);
        // struct seminfo: its last two are the sizes of an undo and its largest
        // value, or how many sets and semaphores there are.
        bool use = cmd_base == SEM_INFO_;
        const int_t msl = atomic_load(&ns->limits.sem[SEM_LIMIT_MSL]), mns = atomic_load(&ns->limits.sem[SEM_LIMIT_MNS]);
        const int_t opm = atomic_load(&ns->limits.sem[SEM_LIMIT_OPM]), mni = atomic_load(&ns->limits.sem[SEM_LIMIT_MNI]);
        const int_t info[10] = {mns, mni, mns, mns, msl, opm, opm, use ? sets : 20, SEMVMX_, use ? sems : SEMVMX_};
        return user_write(arg, info, sizeof(info)) ? _EFAULT : sets > 0 ? sets - 1 : 0;
    }
    // SEM_STAT and SEM_STAT_ANY are asked by place, not by id, for a program that
    // goes through every set, and say which id is there.
    const bool by_place = cmd_base == SEM_STAT_ || cmd_base == SEM_STAT_ANY_;
    if (by_place) {
        int at = semid;
        struct sem_set *each;
        set = NULL;
        list_for_each_entry(&ns->sem_sets, each, slist)
            if (at-- == 0)
                set = each;
    } else {
        set = sem_find_by_id(ns, semid);
    }
    if (set == NULL) {
        unlock(&ns->sem_lock);
        return _EINVAL;
    }

    // What each command asks of the set's mode, as Linux's semctl does:
    // reading a value or the status needs read permission, setting values
    // needs write (EACCES), and IPC_SET, like IPC_RMID, is the owner's or
    // creator's (EPERM). SEM_STAT_ANY asks nothing. Only IPC_RMID was
    // checked: any user could read, set and take over another user's set.
    int want = 0;
    switch (cmd_base) {
    case GETVAL_: case GETPID_: case GETNCNT_: case GETZCNT_: case GETALL_:
    case IPC_STAT_: case SEM_STAT_:
        want = 4;
        break;
    case SETVAL_: case SETALL_:
        want = 2;
        break;
    }
    if (want != 0 && !ipc_access_ok(set->uid, set->gid, set->cuid, set->cgid, set->mode, want)) {
        unlock(&ns->sem_lock);
        return _EACCES;
    }
    if (cmd_base == IPC_SET_ && !ipc_owner_ok(set->uid, set->cuid)) {
        unlock(&ns->sem_lock);
        return _EPERM;
    }

    switch (cmd_base) {
    case IPC_RMID_:
        // Owner or creator only, like Linux.
        if (!ipc_owner_ok(set->uid, set->cuid)) {
            unlock(&ns->sem_lock);
            return _EPERM;
        }
        set->removed = true;
        notify(&set->cond);
        sem_set_maybe_free(set);
        unlock(&ns->sem_lock);
        return 0;

    case GETVAL_: case GETPID_: case GETNCNT_: case GETZCNT_: {
        if (semnum < 0 || (unsigned) semnum >= set->nsems) {
            unlock(&ns->sem_lock);
            return _EINVAL;
        }
        struct sem_entry *sem = &set->sems[semnum];
        int_t result = cmd_base == GETVAL_ ? sem->val :
                       cmd_base == GETPID_ ? current_pid_shown(sem->last_pid) :
                       cmd_base == GETNCNT_ ? (int_t) sem->ncnt : (int_t) sem->zcnt;
        unlock(&ns->sem_lock);
        return result;
    }

    case SETVAL_: {
        if (semnum < 0 || (unsigned) semnum >= set->nsems) {
            unlock(&ns->sem_lock);
            return _EINVAL;
        }
        // arg is union semun's int val: the register/low word itself.
        sdword_t val = (sdword_t) arg;
        if (val < 0 || val > SEMVMX_) {
            unlock(&ns->sem_lock);
            return _ERANGE;
        }
        set->sems[semnum].val = (word_t) val;
        set->sems[semnum].last_pid = current->tgid;
        // Linux clears this semaphore's undo adjustments on SETVAL.
        struct sem_undo *undo;
        list_for_each_entry(&set->undos, undo, ulist)
            undo->adj[semnum] = 0;
        set->ctime = sem_now();
        notify(&set->cond);
        unlock(&ns->sem_lock);
        return 0;
    }

    case GETALL_: case SETALL_: {
        unsigned nsems = set->nsems;
        word_t few[256], *vals = few, *many = NULL;
        if (nsems > sizeof(few) / sizeof(few[0]) && (vals = many = malloc(nsems * sizeof(*vals))) == NULL) {
            unlock(&ns->sem_lock);
            return _ENOMEM;
        }
        int_t err = 0;
        if (cmd_base == GETALL_) {
            for (unsigned i = 0; i < nsems; i++)
                vals[i] = set->sems[i].val;
            unlock(&ns->sem_lock);
            err = user_write(arg, vals, nsems * sizeof(word_t)) ? _EFAULT : 0;
            free(many);
            return err;
        }
        unlock(&ns->sem_lock);
        if (user_read(arg, vals, nsems * sizeof(word_t))) {
            free(many);
            return _EFAULT;
        }
        // It may have been removed meanwhile (an id is not used again soon).
        lock(&ns->sem_lock, 0);
        set = sem_find_by_id(ns, semid);
        if (set == NULL || set->nsems != nsems) {
            unlock(&ns->sem_lock);
            free(many);
            return _EIDRM;
        }
        for (unsigned i = 0; i < nsems; i++) {
            if (vals[i] > SEMVMX_) {
                unlock(&ns->sem_lock);
                free(many);
                return _ERANGE;
            }
        }
        for (unsigned i = 0; i < nsems; i++) {
            set->sems[i].val = vals[i];
            set->sems[i].last_pid = current->tgid;
        }
        struct sem_undo *undo;
        list_for_each_entry(&set->undos, undo, ulist)
            memset(undo->adj, 0, nsems * sizeof(*undo->adj));
        set->ctime = sem_now();
        notify(&set->cond);
        unlock(&ns->sem_lock);
        free(many);
        return 0;
    }

    case IPC_SET_: {
        // The caller's user namespace's ids; one with no mapping is EINVAL.
        uid_t_ uid = current_make_kuid(new_uid);
        uid_t_ gid = current_make_kgid(new_gid);
        if (uid == USER_NS_INVALID_ID || gid == USER_NS_INVALID_ID) {
            unlock(&ns->sem_lock);
            return _EINVAL;
        }
        set->uid = uid;
        set->gid = gid;
        set->mode = new_mode & 0777;
        set->ctime = sem_now();
        unlock(&ns->sem_lock);
        return 0;
    }

    case IPC_STAT_: case SEM_STAT_: case SEM_STAT_ANY_: {
        const int id = by_place ? set->id : 0;
        int err;
        if (current->abi == GUEST_ABI_AMD64) {
            struct semid64_ds_amd64_ info = {
                .sem_perm = {
                    .key = set->key,
                    .uid = current_uid_shown(set->uid), .gid = current_gid_shown(set->gid),
                    .cuid = current_uid_shown(set->cuid), .cgid = current_gid_shown(set->cgid),
                    .mode = (word_t) set->mode,
                },
                .sem_otime = set->otime,
                .sem_ctime = set->ctime,
                .sem_nsems = set->nsems,
            };
            unlock(&ns->sem_lock);
            err = user_write(arg, &info, sizeof(info));
        } else if (task_is_64bit(current)) {
            struct semid64_ds_generic_ info = {
                .sem_perm = {
                    .key = set->key,
                    .uid = current_uid_shown(set->uid), .gid = current_gid_shown(set->gid),
                    .cuid = current_uid_shown(set->cuid), .cgid = current_gid_shown(set->cgid),
                    .mode = (word_t) set->mode,
                },
                .sem_otime = set->otime,
                .sem_ctime = set->ctime,
                .sem_nsems = set->nsems,
            };
            unlock(&ns->sem_lock);
            err = user_write(arg, &info, sizeof(info));
        } else {
            struct semid64_ds_i386_ info = {
                .sem_perm = {
                    .key = set->key,
                    .uid = current_uid_shown(set->uid), .gid = current_gid_shown(set->gid),
                    .cuid = current_uid_shown(set->cuid), .cgid = current_gid_shown(set->cgid),
                    .mode = set->mode,
                },
                .sem_otime = (dword_t) set->otime,
                .sem_ctime = (dword_t) set->ctime,
                .sem_nsems = set->nsems,
            };
            unlock(&ns->sem_lock);
            err = user_write(arg, &info, sizeof(info));
        }
        return err ? _EFAULT : id;
    }
    }

    unlock(&ns->sem_lock);
    return _EINVAL;
}

// Whether it changed any.
static bool sem_undo_apply(struct sem_set *set, const struct sem_undo *undo) {
    bool changed = false;
    for (unsigned i = 0; i < set->nsems; i++) {
        if (undo->adj[i] == 0)
            continue;
        sdword_t val = (sdword_t) set->sems[i].val + undo->adj[i];
        if (val < 0)
            val = 0; // Linux clamps
        if (val > SEMVMX_)
            val = SEMVMX_;
        set->sems[i].val = (word_t) val;
        changed = true;
    }
    return changed;
}

// Applies and drops a thread group's SEM_UNDO adjustments to the semaphores of
// `ns`. Called from exit_tgroup() when the last thread of the group exits, and
// from unshare(CLONE_SYSVSEM or CLONE_NEWIPC).
void sysv_sem_exit(struct ipc_namespace *ns, struct tgroup *group) {
    lock(&ns->sem_lock, 0);
    struct sem_set *set, *stmp;
    list_for_each_entry_safe(&ns->sem_sets, set, stmp, slist) {
        struct sem_undo *undo, *utmp;
        bool changed = false;
        list_for_each_entry_safe(&set->undos, undo, utmp, ulist) {
            if (undo->group != group)
                continue;
            changed |= sem_undo_apply(set, undo);
            list_remove(&undo->ulist);
            free(undo->adj);
            free(undo);
        }
        if (changed)
            notify(&set->cond);
    }
    unlock(&ns->sem_lock);
}

// i386 direct-syscall entry points (semget=393, semtimedop=394; semop has
// no direct i386 number). The ipc(2) multiplexer path is in kernel/ipc.c.
int_t sys_semget(dword_t key, int_t nsems, int_t semflg) {
    return sys_semget_guest(key, nsems, semflg);
}
int_t sys_semtimedop(int_t semid, addr_t sops, dword_t nsops, addr_t timeout) {
    return sys_semtimedop_guest(semid, sops, nsops, timeout);
}
int_t sys_semctl(int_t semid, int_t semnum, int_t cmd, addr_t arg) {
    return sys_semctl_guest(semid, semnum, cmd, arg);
}

// /proc/sysvipc/sem. Written here, where the list and its lock are, rather
// than reaching into them from procfs. ipcs(1) reads this file and nothing
// else -- with it absent, `ipcs -s` reported an empty system no matter how
// many semaphore sets existed, which is the one answer that makes the tool
// useless for finding a leak.
void proc_sysvipc_show_sem(struct proc_data *buf) {
    struct ipc_namespace *ns = ipc_ns_current();
    proc_printf(buf, "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n");
    lock(&ns->sem_lock, 0);
    struct sem_set *set;
    list_for_each_entry(&ns->sem_sets, set, slist) {
        if (set->removed)
            continue;
        proc_printf(buf, "%10d %10d  %4o %10u %5u %5u %5u %5u %10lld %10lld\n",
                    (int) set->key, set->id, set->mode & 0777, set->nsems,
                    current_uid_shown(set->uid), current_gid_shown(set->gid),
                    current_uid_shown(set->cuid), current_gid_shown(set->cgid),
                    (long long) set->otime, (long long) set->ctime);
    }
    unlock(&ns->sem_lock);
}

// The namespace is going (kernel/ipc_ns.c): every set in it is removed, as
// IPC_RMID would remove it. Nothing can be blocked on one -- a task in the
// namespace keeps it alive -- so each is freed here.
void sem_ns_teardown(struct ipc_namespace *ns) {
    lock(&ns->sem_lock, 0);
    struct sem_set *set, *tmp;
    list_for_each_entry_safe(&ns->sem_sets, set, tmp, slist) {
        set->removed = true;
        notify(&set->cond);
        sem_set_maybe_free(set);
    }
    unlock(&ns->sem_lock);
}

// ---- checkpoint (kernel/sysvipc.h) -----------------------------------------
//
//   int32 next_id, uint32 n_sets
//   n_sets x { struct sem_ckpt, nsems x { uint32 val, int32 last_pid },
//              n_undos x { uint32 tgid, nsems x int16 adj } }

struct sem_ckpt {
    int32_t id;
    uint32_t key, uid, gid, cuid, cgid, mode, nsems, n_undos, reserved;
    int64_t otime, ctime;
};

void sem_ckpt_save(struct ipc_namespace *ns, struct ckpt_blob *b) {
    lock(&ns->sem_lock, 0);
    int32_t next_id = ns->sem_next_id;
    uint32_t n_sets = 0;
    struct sem_set *set;
    list_for_each_entry(&ns->sem_sets, set, slist)
        n_sets += !set->removed;
    ckpt_blob_put(b, &next_id, sizeof(next_id));
    ckpt_blob_put(b, &n_sets, sizeof(n_sets));
    list_for_each_entry(&ns->sem_sets, set, slist) {
        if (set->removed)
            continue;
        struct sem_ckpt rec = {
            .id = set->id, .key = set->key, .uid = set->uid, .gid = set->gid, .cuid = set->cuid,
            .cgid = set->cgid, .mode = set->mode, .nsems = set->nsems, .otime = set->otime, .ctime = set->ctime,
        };
        struct sem_undo *undo;
        list_for_each_entry(&set->undos, undo, ulist)
            rec.n_undos++;
        ckpt_blob_put(b, &rec, sizeof(rec));
        for (unsigned i = 0; i < set->nsems; i++) {
            uint32_t val = set->sems[i].val;
            int32_t last_pid = set->sems[i].last_pid;
            ckpt_blob_put(b, &val, sizeof(val));
            ckpt_blob_put(b, &last_pid, sizeof(last_pid));
        }
        list_for_each_entry(&set->undos, undo, ulist) {
            uint32_t tgid = (uint32_t) undo->group->leader->pid;
            ckpt_blob_put(b, &tgid, sizeof(tgid));
            ckpt_blob_put(b, undo->adj, set->nsems * sizeof(*undo->adj));
        }
    }
    unlock(&ns->sem_lock);
}

static int sem_ckpt_restore_set(struct ckpt_blob_rd *r, struct ipc_namespace *ns,
        struct tgroup *(*group_of)(void *, uint32_t), void *ctx) {
    struct sem_ckpt rec;
    ckpt_blob_get(r, &rec, sizeof(rec));
    if (r->bad || rec.nsems == 0 || rec.nsems > SEM_SET_MAX)
        return _EINVAL;
    struct sem_set *set = calloc(1, sizeof(*set));
    struct sem_entry *sems = set == NULL ? NULL : calloc(rec.nsems, sizeof(*sems));
    if (sems == NULL) {
        free(set);
        return _ENOMEM;
    }
    *set = (struct sem_set) {
        .id = rec.id, .key = rec.key, .uid = rec.uid, .gid = rec.gid, .cuid = rec.cuid, .cgid = rec.cgid,
        .mode = (mode_t_) rec.mode, .nsems = rec.nsems, .otime = (time_t_) rec.otime,
        .ctime = (time_t_) rec.ctime, .sems = sems,
    };
    list_init(&set->undos);
    cond_init(&set->cond);
    list_add_tail(&ns->sem_sets, &set->slist);  // a failure from here on is sysv_ckpt_discard's
    for (unsigned i = 0; i < rec.nsems; i++) {
        uint32_t val;
        int32_t last_pid;
        ckpt_blob_get(r, &val, sizeof(val));
        ckpt_blob_get(r, &last_pid, sizeof(last_pid));
        sems[i].val = (word_t) (val > SEMVMX_ ? SEMVMX_ : val);
        sems[i].last_pid = last_pid;
    }
    for (uint32_t n = 0; n < rec.n_undos && !r->bad; n++) {
        uint32_t tgid;
        ckpt_blob_get(r, &tgid, sizeof(tgid));
        struct sem_undo *undo = malloc(sizeof(*undo));
        int16_t *adj = undo == NULL ? NULL : calloc(rec.nsems, sizeof(*adj));
        if (adj == NULL) {
            free(undo);
            return _ENOMEM;
        }
        ckpt_blob_get(r, adj, rec.nsems * sizeof(*adj));
        *undo = (struct sem_undo) {.group = group_of(ctx, tgid), .adj = adj};
        if (undo->group != NULL) {
            list_add_tail(&set->undos, &undo->ulist);
        } else {
            sem_undo_apply(set, undo);
            free(adj);
            free(undo);
        }
    }
    return r->bad ? _EINVAL : 0;
}

int sem_ckpt_restore(struct ipc_namespace *ns, struct ckpt_blob_rd *r, struct tgroup *(*group_of)(void *, uint32_t), void *ctx) {
    int32_t next_id;
    uint32_t n_sets;
    ckpt_blob_get(r, &next_id, sizeof(next_id));
    ckpt_blob_get(r, &n_sets, sizeof(n_sets));
    int err = r->bad ? _EINVAL : 0;
    lock(&ns->sem_lock, 0);
    for (uint32_t i = 0; i < n_sets && err == 0; i++)
        err = sem_ckpt_restore_set(r, ns, group_of, ctx);
    if (err == 0 && next_id > ns->sem_next_id)
        ns->sem_next_id = next_id;
    unlock(&ns->sem_lock);
    return err;
}
