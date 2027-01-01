// SysV message queues (msgget/msgsnd/msgrcv/msgctl).
//
// In-memory, process-shared within one emulator instance -- the same scope
// as kernel/ipc.c's SysV shm. The concrete customer is fakeroot: makepkg
// (and dpkg-buildpackage) run every package() stage under fakeroot, whose
// faked daemon talks to libfakeroot over a SysV message queue; with these
// syscalls stubbed to ENOSYS no AUR/apt package can be built in the guest.
//
// mtype is the guest's `long`: 4 bytes on i386, 8 bytes on the 64-bit ABIs.

#include <stdlib.h>
#include <string.h>

#include "kernel/user_ns.h"
#include "kernel/pid_ns.h"
#include "kernel/calls.h"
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
#define MSG_STAT_    11
#define MSG_INFO_    12
#define MSG_STAT_ANY_ 13
#define IPC_64_      0x100

#define MSG_NOERROR_ 010000
#define MSG_EXCEPT_  020000
#define MSG_COPY_    040000

// Linux defaults (msgmax/msgmnb); large enough for fakeroot's small requests
// and anything else reasonable.

struct msg_msg {
    struct list mlist;
    sqword_t type;
    size_t size;
    uint8_t data[];
};

struct msg_queue {
    struct list qlist;
    int id;
    dword_t key;
    uid_t_ uid, gid, cuid, cgid;
    mode_t_ mode;
    size_t cbytes;   // bytes currently queued
    size_t qnum;     // messages currently queued
    size_t qbytes;   // capacity (msg_qbytes)
    pid_t_ lspid, lrpid;
    time_t_ stime, rtime, ctime;
    bool removed;
    unsigned waiters;      // tasks blocked in snd/rcv referencing this queue
    struct list messages;
    cond_t snd_cond;       // senders waiting for space
    cond_t rcv_cond;       // receivers waiting for a message
};

// The message queues, their lock and the next id are the calling task's IPC
// namespace's (kernel/ipc_ns.h).

static time_t_ msg_now(void) {
    return (time_t_) time(NULL);
}

static struct msg_queue *msg_find_by_key(struct ipc_namespace *ns, dword_t key) {
    struct msg_queue *q;
    list_for_each_entry(&ns->msg_queues, q, qlist) {
        if (!q->removed && q->key == key)
            return q;
    }
    return NULL;
}

static struct msg_queue *msg_find_by_id(struct ipc_namespace *ns, int id) {
    struct msg_queue *q;
    list_for_each_entry(&ns->msg_queues, q, qlist) {
        if (!q->removed && q->id == id)
            return q;
    }
    return NULL;
}

// Called with msg_lock held, after marking removed or dropping a waiter.
// The queue node stays allocated until the last blocked task has woken up
// and seen `removed`; only then is it freed.
static void msg_queue_maybe_free(struct msg_queue *queue) {
    if (!queue->removed || queue->waiters != 0)
        return;
    struct msg_msg *msg, *tmp;
    list_for_each_entry_safe(&queue->messages, msg, tmp, mlist) {
        list_remove(&msg->mlist);
        free(msg);
    }
    list_remove(&queue->qlist);
    cond_destroy(&queue->snd_cond);
    cond_destroy(&queue->rcv_cond);
    free(queue);
}

int_t sys_msgget_guest(dword_t key, int_t msgflg) {
    struct ipc_namespace *ns = ipc_ns_current();
    lock(&ns->msg_lock, 0);
    struct msg_queue *queue = key == IPC_PRIVATE_ ? NULL : msg_find_by_key(ns, key);
    if (queue != NULL) {
        if ((msgflg & IPC_CREAT_) && (msgflg & IPC_EXCL_)) {
            unlock(&ns->msg_lock);
            return _EEXIST;
        }
        int id = ipc_access_ok(queue->uid, queue->gid, queue->cuid, queue->cgid, queue->mode,
                ipc_get_wants(msgflg)) ? queue->id : _EACCES;
        unlock(&ns->msg_lock);
        return id;
    }
    if (!(msgflg & IPC_CREAT_) && key != IPC_PRIVATE_) {
        unlock(&ns->msg_lock);
        return _ENOENT;
    }

    // Past msgmni queues, ENOSPC.
    int have = 0;
    struct msg_queue *each;
    list_for_each_entry(&ns->msg_queues, each, qlist)
        have++;
    if (have >= atomic_load(&ns->limits.msgmni)) {
        unlock(&ns->msg_lock);
        return _ENOSPC;
    }
    queue = calloc(1, sizeof(*queue));
    if (queue == NULL) {
        unlock(&ns->msg_lock);
        return _ENOMEM;
    }
    queue->id = ns->msg_next_id++;
    queue->key = key;
    queue->uid = queue->cuid = current->euid;
    queue->gid = queue->cgid = current->egid;
    queue->mode = msgflg & 0777;
    queue->qbytes = (unsigned) atomic_load(&ns->limits.msgmnb);
    queue->ctime = msg_now();
    list_init(&queue->messages);
    cond_init(&queue->snd_cond);
    cond_init(&queue->rcv_cond);
    list_add_tail(&ns->msg_queues, &queue->qlist);
    int id = queue->id;
    unlock(&ns->msg_lock);
    return id;
}

// Reads the guest msgbuf: mtype (guest long) followed by the payload.
static int msg_read_from_guest(guest_addr_t msgp, size_t msgsz,
                               sqword_t *type_out, struct msg_msg **msg_out) {
    sqword_t type;
    size_t long_size;
    if (task_is_64bit(current)) {
        sqword_t t;
        if (user_get(msgp, t))
            return _EFAULT;
        type = t;
        long_size = 8;
    } else {
        sdword_t t;
        if (user_get(msgp, t))
            return _EFAULT;
        type = t;
        long_size = 4;
    }
    struct msg_msg *msg = malloc(sizeof(*msg) + msgsz);
    if (msg == NULL)
        return _ENOMEM;
    msg->type = type;
    msg->size = msgsz;
    if (msgsz > 0 && user_read(msgp + long_size, msg->data, msgsz)) {
        free(msg);
        return _EFAULT;
    }
    *type_out = type;
    *msg_out = msg;
    return 0;
}

int_t sys_msgsnd_guest(int_t msqid, guest_addr_t msgp, qword_t msgsz, int_t msgflg) {
    struct ipc_namespace *ns = ipc_ns_current();
    if (msgsz > (unsigned) atomic_load(&ns->limits.msgmax))
        return _EINVAL;

    sqword_t type;
    struct msg_msg *msg;
    int err = msg_read_from_guest(msgp, (size_t) msgsz, &type, &msg);
    if (err < 0)
        return err;
    if (type < 1) {
        free(msg);
        return _EINVAL;
    }

    lock(&ns->msg_lock, 0);
    struct msg_queue *queue = msg_find_by_id(ns, msqid);
    if (queue == NULL) {
        unlock(&ns->msg_lock);
        free(msg);
        return _EINVAL;
    }
    // Sending needs write permission on the queue.
    if (!ipc_access_ok(queue->uid, queue->gid, queue->cuid, queue->cgid, queue->mode, 2)) {
        unlock(&ns->msg_lock);
        free(msg);
        return _EACCES;
    }
    // msg_qbytes bounds the messages as well as their bytes (Linux's
    // msg_fits_inqueue): an empty message is a header and no bytes, and with
    // the byte count alone a queue took as many of them as memory held.
    while (queue->cbytes + msgsz > queue->qbytes || queue->qnum + 1 > queue->qbytes) {
        if (msgflg & IPC_NOWAIT_) {
            unlock(&ns->msg_lock);
            free(msg);
            return _EAGAIN;
        }
        queue->waiters++;
        err = wait_for_blocked(&queue->snd_cond, &ns->msg_lock, NULL);
        queue->waiters--;
        if (queue->removed) {
            msg_queue_maybe_free(queue);
            unlock(&ns->msg_lock);
            free(msg);
            return _EIDRM;
        }
        if (err < 0) {
            unlock(&ns->msg_lock);
            free(msg);
            // ERESTARTNOHAND, as on Linux: a handler running ends the wait with
            // EINTR, but a job-control stop does not -- once continued, the
            // call goes back to waiting. The plain _EINTR here failed it the
            // moment the process was continued.
            return signal_restart_or_eintr_nohand(_EINTR);
        }
    }
    list_add_tail(&queue->messages, &msg->mlist);
    queue->cbytes += msgsz;
    queue->qnum++;
    queue->lspid = current->tgid;
    queue->stime = msg_now();
    notify(&queue->rcv_cond);
    unlock(&ns->msg_lock);
    return 0;
}

// msgtyp selection per msgrcv(2): 0 = first message; >0 = first of that type
// (or first NOT of that type with MSG_EXCEPT); <0 = lowest type <= |msgtyp|.
static struct msg_msg *msg_pick(struct msg_queue *queue, sqword_t msgtyp, int_t msgflg) {
    struct msg_msg *msg, *best = NULL;
    list_for_each_entry(&queue->messages, msg, mlist) {
        if (msgtyp == 0)
            return msg;
        if (msgtyp > 0) {
            if (msgflg & MSG_EXCEPT_) {
                if (msg->type != msgtyp)
                    return msg;
            } else if (msg->type == msgtyp) {
                return msg;
            }
        } else {
            if (msg->type <= -msgtyp && (best == NULL || msg->type < best->type))
                best = msg;
        }
    }
    return best;
}

static struct msg_msg *msg_at(struct msg_queue *queue, sqword_t place) {
    struct msg_msg *msg;
    list_for_each_entry(&queue->messages, msg, mlist) {
        if (place-- == 0)
            return msg;
    }
    return NULL;
}

int_t sys_msgrcv_guest(int_t msqid, guest_addr_t msgp, qword_t msgsz,
                       sqword_t msgtyp, int_t msgflg) {
    struct ipc_namespace *ns = ipc_ns_current();
    if ((sqword_t) msgsz < 0)
        return _EINVAL;
    // MSG_COPY: the message at place msgtyp in the queue, which stays there. It
    // never waits, and has no type to leave out.
    const bool copy = msgflg & MSG_COPY_;
    if (copy && ((msgflg & MSG_EXCEPT_) || !(msgflg & IPC_NOWAIT_)))
        return _EINVAL;

    lock(&ns->msg_lock, 0);
    struct msg_queue *queue = msg_find_by_id(ns, msqid);
    if (queue == NULL) {
        unlock(&ns->msg_lock);
        return _EINVAL;
    }
    // Receiving needs read permission on the queue.
    if (!ipc_access_ok(queue->uid, queue->gid, queue->cuid, queue->cgid, queue->mode, 4)) {
        unlock(&ns->msg_lock);
        return _EACCES;
    }
    struct msg_msg *msg;
    for (;;) {
        msg = copy ? msg_at(queue, msgtyp) : msg_pick(queue, msgtyp, msgflg);
        if (msg != NULL)
            break;
        if (msgflg & IPC_NOWAIT_) {
            unlock(&ns->msg_lock);
            return _ENOMSG;
        }
        queue->waiters++;
        int err = wait_for_blocked(&queue->rcv_cond, &ns->msg_lock, NULL);
        queue->waiters--;
        if (queue->removed) {
            msg_queue_maybe_free(queue);
            unlock(&ns->msg_lock);
            return _EIDRM;
        }
        if (err < 0) {
            unlock(&ns->msg_lock);
            // ERESTARTNOHAND, as msgsnd above.
            return signal_restart_or_eintr_nohand(_EINTR);
        }
    }

    if (msg->size > msgsz && !(msgflg & MSG_NOERROR_)) {
        unlock(&ns->msg_lock);
        return _E2BIG;
    }
    if (copy) {
        // Linux copies all of it or, with MSG_NOERROR and too little room, says
        // EINVAL: a copy is never cut short.
        struct msg_msg *dup = msg->size > msgsz ? NULL : malloc(sizeof(*dup) + msg->size);
        int err = msg->size > msgsz ? _EINVAL : _ENOMEM;
        if (dup != NULL)
            memcpy(dup, msg, sizeof(*dup) + msg->size);
        unlock(&ns->msg_lock);
        if (dup == NULL)
            return err;
        msg = dup;
    } else {
        list_remove(&msg->mlist);
        queue->cbytes -= msg->size;
        queue->qnum--;
        queue->lrpid = current->tgid;
        queue->rtime = msg_now();
        notify(&queue->snd_cond);
        unlock(&ns->msg_lock);
    }

    size_t copy_size = msg->size > msgsz ? (size_t) msgsz : msg->size;
    int err = 0;
    if (task_is_64bit(current)) {
        sqword_t type = msg->type;
        if (user_put(msgp, type))
            err = _EFAULT;
        else if (copy_size > 0 && user_write(msgp + 8, msg->data, copy_size))
            err = _EFAULT;
    } else {
        sdword_t type = (sdword_t) msg->type;
        if (user_put(msgp, type))
            err = _EFAULT;
        else if (copy_size > 0 && user_write(msgp + 4, msg->data, copy_size))
            err = _EFAULT;
    }
    free(msg);
    if (err < 0)
        return err;
    return (int_t) copy_size;
}

struct msqid64_ds_i386_ {
    struct ipc_perm_i386_ msg_perm;
    dword_t msg_stime;
    dword_t msg_stime_high;
    dword_t msg_rtime;
    dword_t msg_rtime_high;
    dword_t msg_ctime;
    dword_t msg_ctime_high;
    dword_t msg_cbytes;
    dword_t msg_qnum;
    dword_t msg_qbytes;
    pid_t_ msg_lspid;
    pid_t_ msg_lrpid;
    dword_t __unused4;
    dword_t __unused5;
};
static_assert(sizeof(struct msqid64_ds_i386_) == 88, "i386 msqid64_ds size");

struct msqid64_ds_64_ {
    struct ipc_perm_amd64_ msg_perm;
    sqword_t msg_stime;
    sqword_t msg_rtime;
    sqword_t msg_ctime;
    qword_t msg_cbytes;
    qword_t msg_qnum;
    qword_t msg_qbytes;
    pid_t_ msg_lspid;
    pid_t_ msg_lrpid;
    qword_t __unused4;
    qword_t __unused5;
};
static_assert(sizeof(struct msqid64_ds_64_) == 120, "64-bit msqid64_ds size");

int_t sys_msgctl_guest(int_t msqid, int_t cmd, guest_addr_t buf) {
    struct ipc_namespace *ns = ipc_ns_current();
    int cmd_base = cmd & ~IPC_64_;

    // Guest memory is never touched with msg_lock held (as in semctl).
    uid_t_ new_uid = 0; uid_t_ new_gid = 0; mode_t_ new_mode = 0; qword_t new_qbytes = 0;
    if (cmd_base == IPC_SET_) {
        // Only perms and qbytes are settable; read the ABI-appropriate
        // layout and apply the fields we track.
        if (task_is_64bit(current)) {
            struct msqid64_ds_64_ info;
            if (user_read(buf, &info, sizeof(info)))
                return _EFAULT;
            new_uid = info.msg_perm.uid;
            new_gid = info.msg_perm.gid;
            new_mode = (mode_t_) info.msg_perm.mode;
            new_qbytes = info.msg_qbytes;
        } else {
            struct msqid64_ds_i386_ info;
            if (user_read(buf, &info, sizeof(info)))
                return _EFAULT;
            new_uid = info.msg_perm.uid;
            new_gid = info.msg_perm.gid;
            new_mode = (mode_t_) info.msg_perm.mode;
            new_qbytes = info.msg_qbytes;
        }
    }

    struct msg_queue *queue;
    lock(&ns->msg_lock, 0);
    if (cmd_base == IPC_INFO_ || cmd_base == MSG_INFO_) {
        int_t queues = 0, messages = 0, bytes = 0;
        list_for_each_entry(&ns->msg_queues, queue, qlist) {
            queues++;
            messages += (int_t) queue->qnum;
            bytes += (int_t) queue->cbytes;
        }
        unlock(&ns->msg_lock);
        // struct msginfo: how many queues, messages and bytes there are take three
        // of the limits' places. (Its last, segments, is a short.)
        bool use = cmd_base == MSG_INFO_;
        const int_t max = atomic_load(&ns->limits.msgmax), mnb = atomic_load(&ns->limits.msgmnb);
        const int_t mni = atomic_load(&ns->limits.msgmni);
        const int_t info[8] = {use ? queues : (int_t) ((int64_t) mni * mnb / 1024), use ? messages : mnb, max,
            mnb, mni, 16, use ? bytes : mnb, 0xffff};
        return user_write(buf, info, sizeof(info)) ? _EFAULT : queues > 0 ? queues - 1 : 0;
    }
    // By place, not by id, as semctl's SEM_STAT.
    const bool by_place = cmd_base == MSG_STAT_ || cmd_base == MSG_STAT_ANY_;
    if (by_place) {
        int at = msqid;
        struct msg_queue *each;
        queue = NULL;
        list_for_each_entry(&ns->msg_queues, each, qlist)
            if (at-- == 0)
                queue = each;
    } else {
        queue = msg_find_by_id(ns, msqid);
    }
    if (queue == NULL) {
        unlock(&ns->msg_lock);
        return _EINVAL;
    }

    if (cmd_base == IPC_RMID_) {
        if (!ipc_owner_ok(queue->uid, queue->cuid)) {
            unlock(&ns->msg_lock);
            return _EPERM;
        }
        queue->removed = true;
        notify(&queue->snd_cond);
        notify(&queue->rcv_cond);
        msg_queue_maybe_free(queue);
        unlock(&ns->msg_lock);
        return 0;
    }

    if (cmd_base == IPC_SET_) {
        if (!ipc_owner_ok(queue->uid, queue->cuid)) {
            unlock(&ns->msg_lock);
            return _EPERM;
        }
        // The caller's user namespace's ids; one with no mapping is EINVAL.
        uid_t_ uid = current_make_kuid(new_uid);
        uid_t_ gid = current_make_kgid(new_gid);
        if (uid == USER_NS_INVALID_ID || gid == USER_NS_INVALID_ID) {
            unlock(&ns->msg_lock);
            return _EINVAL;
        }
        // Past the system's default takes CAP_SYS_RESOURCE (msgctl_down);
        // nothing is changed by a call that is refused.
        if (new_qbytes > (unsigned) atomic_load(&ns->limits.msgmnb) && !current_capable(CAP_SYS_RESOURCE_)) {
            unlock(&ns->msg_lock);
            return _EPERM;
        }
        queue->uid = uid;
        queue->gid = gid;
        queue->mode = new_mode & 0777;
        queue->qbytes = (size_t) new_qbytes;
        queue->ctime = msg_now();
        notify(&queue->snd_cond); // capacity may have grown
        unlock(&ns->msg_lock);
        return 0;
    }

    if (cmd_base == IPC_STAT_ || cmd_base == MSG_STAT_ || cmd_base == MSG_STAT_ANY_) {
        // Read permission, except for MSG_STAT_ANY (Linux's msgctl_stat).
        if (cmd_base != MSG_STAT_ANY_ &&
                !ipc_access_ok(queue->uid, queue->gid, queue->cuid, queue->cgid, queue->mode, 4)) {
            unlock(&ns->msg_lock);
            return _EACCES;
        }
        const int id = by_place ? queue->id : 0;
        int err;
        if (task_is_64bit(current)) {
            struct msqid64_ds_64_ info = {
                .msg_perm = {
                    .key = queue->key,
                    .uid = current_uid_shown(queue->uid),
                    .gid = current_gid_shown(queue->gid),
                    .cuid = current_uid_shown(queue->cuid),
                    .cgid = current_gid_shown(queue->cgid),
                    .mode = (word_t) queue->mode,
                },
                .msg_stime = queue->stime,
                .msg_rtime = queue->rtime,
                .msg_ctime = queue->ctime,
                .msg_cbytes = queue->cbytes,
                .msg_qnum = queue->qnum,
                .msg_qbytes = queue->qbytes,
                .msg_lspid = current_pid_shown(queue->lspid),
                .msg_lrpid = current_pid_shown(queue->lrpid),
            };
            unlock(&ns->msg_lock);
            err = user_write(buf, &info, sizeof(info));
        } else {
            struct msqid64_ds_i386_ info = {
                .msg_perm = {
                    .key = queue->key,
                    .uid = current_uid_shown(queue->uid),
                    .gid = current_gid_shown(queue->gid),
                    .cuid = current_uid_shown(queue->cuid),
                    .cgid = current_gid_shown(queue->cgid),
                    .mode = queue->mode,
                },
                .msg_stime = (dword_t) queue->stime,
                .msg_rtime = (dword_t) queue->rtime,
                .msg_ctime = (dword_t) queue->ctime,
                .msg_cbytes = (dword_t) queue->cbytes,
                .msg_qnum = (dword_t) queue->qnum,
                .msg_qbytes = (dword_t) queue->qbytes,
                .msg_lspid = current_pid_shown(queue->lspid),
                .msg_lrpid = current_pid_shown(queue->lrpid),
            };
            unlock(&ns->msg_lock);
            err = user_write(buf, &info, sizeof(info));
        }
        return err ? _EFAULT : id;
    }

    unlock(&ns->msg_lock);
    return _EINVAL;
}

// i386 direct-syscall entry points (numbers 399-402, kernel >= 5.1 ABI);
// the ipc(2) multiplexer path lives in kernel/ipc.c.
int_t sys_msgget(dword_t key, int_t msgflg) {
    return sys_msgget_guest(key, msgflg);
}
int_t sys_msgsnd(int_t msqid, addr_t msgp, dword_t msgsz, int_t msgflg) {
    return sys_msgsnd_guest(msqid, msgp, msgsz, msgflg);
}
int_t sys_msgrcv(int_t msqid, addr_t msgp, dword_t msgsz, int_t msgtyp, int_t msgflg) {
    return sys_msgrcv_guest(msqid, msgp, (qword_t) (sqword_t) (int_t) msgsz, (sqword_t) msgtyp, msgflg);
}
int_t sys_msgctl(int_t msqid, int_t cmd, addr_t buf) {
    return sys_msgctl_guest(msqid, cmd, buf);
}

// /proc/sysvipc/msg -- see the note on proc_sysvipc_show_sem.
void proc_sysvipc_show_msg(struct proc_data *buf) {
    struct ipc_namespace *ns = ipc_ns_current();
    proc_printf(buf, "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid"
                "      stime      rtime      ctime\n");
    lock(&ns->msg_lock, 0);
    struct msg_queue *q;
    list_for_each_entry(&ns->msg_queues, q, qlist) {
        if (q->removed)
            continue;
        proc_printf(buf, "%10d %10d  %4o  %10zu %10zu %5d %5d %5u %5u %5u %5u %10lld %10lld %10lld\n",
                    (int) q->key, q->id, q->mode & 0777, q->cbytes, q->qnum,
                    (int) current_pid_shown(q->lspid), (int) current_pid_shown(q->lrpid),
                    current_uid_shown(q->uid), current_gid_shown(q->gid),
                    current_uid_shown(q->cuid), current_gid_shown(q->cgid),
                    (long long) q->stime, (long long) q->rtime, (long long) q->ctime);
    }
    unlock(&ns->msg_lock);
}

// The namespace is going (kernel/ipc_ns.c): every queue in it is removed, as
// IPC_RMID would remove it. Nothing can be blocked on one -- a task in the
// namespace keeps it alive -- so each is freed here.
void msg_ns_teardown(struct ipc_namespace *ns) {
    lock(&ns->msg_lock, 0);
    struct msg_queue *queue, *tmp;
    list_for_each_entry_safe(&ns->msg_queues, queue, tmp, qlist) {
        queue->removed = true;
        notify(&queue->snd_cond);
        notify(&queue->rcv_cond);
        msg_queue_maybe_free(queue);
    }
    unlock(&ns->msg_lock);
}

// ---- checkpoint (kernel/sysvipc.h) -----------------------------------------
//
//   int32 next_id, uint32 n_queues
//   n_queues x { struct msg_ckpt, qnum x { int64 type, uint32 size, data } }

struct msg_ckpt {
    int32_t id;
    uint32_t key, uid, gid, cuid, cgid, mode, qnum;
    uint64_t qbytes;
    int32_t lspid, lrpid;
    int64_t stime, rtime, ctime;
};

void msg_ckpt_save(struct ipc_namespace *ns, struct ckpt_blob *b) {
    lock(&ns->msg_lock, 0);
    int32_t next_id = ns->msg_next_id;
    uint32_t n_queues = 0;
    struct msg_queue *q;
    list_for_each_entry(&ns->msg_queues, q, qlist)
        n_queues += !q->removed;
    ckpt_blob_put(b, &next_id, sizeof(next_id));
    ckpt_blob_put(b, &n_queues, sizeof(n_queues));
    list_for_each_entry(&ns->msg_queues, q, qlist) {
        if (q->removed)
            continue;
        struct msg_ckpt rec = {
            .id = q->id, .key = q->key, .uid = q->uid, .gid = q->gid, .cuid = q->cuid, .cgid = q->cgid,
            .mode = q->mode, .qnum = (uint32_t) q->qnum, .qbytes = q->qbytes, .lspid = q->lspid,
            .lrpid = q->lrpid, .stime = q->stime, .rtime = q->rtime, .ctime = q->ctime,
        };
        ckpt_blob_put(b, &rec, sizeof(rec));
        struct msg_msg *msg;
        list_for_each_entry(&q->messages, msg, mlist) {
            int64_t type = msg->type;
            uint32_t size = (uint32_t) msg->size;
            ckpt_blob_put(b, &type, sizeof(type));
            ckpt_blob_put(b, &size, sizeof(size));
            ckpt_blob_put(b, msg->data, msg->size);
        }
    }
    unlock(&ns->msg_lock);
}

static int msg_ckpt_restore_queue(struct ckpt_blob_rd *r, struct ipc_namespace *ns) {
    struct msg_ckpt rec;
    ckpt_blob_get(r, &rec, sizeof(rec));
    if (r->bad)
        return _EINVAL;
    struct msg_queue *q = calloc(1, sizeof(*q));
    if (q == NULL)
        return _ENOMEM;
    *q = (struct msg_queue) {
        .id = rec.id, .key = rec.key, .uid = rec.uid, .gid = rec.gid, .cuid = rec.cuid, .cgid = rec.cgid,
        .mode = (mode_t_) rec.mode, .qbytes = (size_t) rec.qbytes, .lspid = rec.lspid, .lrpid = rec.lrpid,
        .stime = (time_t_) rec.stime, .rtime = (time_t_) rec.rtime, .ctime = (time_t_) rec.ctime,
    };
    list_init(&q->messages);
    cond_init(&q->snd_cond);
    cond_init(&q->rcv_cond);
    list_add_tail(&ns->msg_queues, &q->qlist);  // a failure from here on is sysv_ckpt_discard's
    for (uint32_t i = 0; i < rec.qnum; i++) {
        int64_t type;
        uint32_t size;
        ckpt_blob_get(r, &type, sizeof(type));
        ckpt_blob_get(r, &size, sizeof(size));
        if (r->bad || size > INT32_MAX / 2)
            return _EINVAL;
        struct msg_msg *msg = malloc(sizeof(*msg) + size);
        if (msg == NULL)
            return _ENOMEM;
        msg->type = type;
        msg->size = size;
        ckpt_blob_get(r, msg->data, size);
        list_add_tail(&q->messages, &msg->mlist);
        q->cbytes += size;
        q->qnum++;
    }
    return r->bad ? _EINVAL : 0;
}

int msg_ckpt_restore(struct ipc_namespace *ns, struct ckpt_blob_rd *r) {
    int32_t next_id;
    uint32_t n_queues;
    ckpt_blob_get(r, &next_id, sizeof(next_id));
    ckpt_blob_get(r, &n_queues, sizeof(n_queues));
    int err = r->bad ? _EINVAL : 0;
    lock(&ns->msg_lock, 0);
    for (uint32_t i = 0; i < n_queues && err == 0; i++)
        err = msg_ckpt_restore_queue(r, ns);
    if (err == 0 && next_id > ns->msg_next_id)
        ns->msg_next_id = next_id;
    unlock(&ns->msg_lock);
    return err;
}
