// userfaultfd(2): which pages has the program written since it last asked?
//
// Linux's userfaultfd hands a program its own page faults, in several ways. This
// is the one where nobody waits: UFFD_FEATURE_WP_ASYNC. A range is registered for
// write protection, its pages are protected, and the first write to one takes its
// protection away and goes on. What is still protected was not written; the
// PAGEMAP_SCAN control of /proc/<pid>/pagemap (fs/proc/pid_extra.inc) lists the
// rest and protects them again in one step. Darling asks this way which parts of a
// picture to draw again, and Wine for a program that watches its own writes.
//
// The pages carry the marks themselves, P_WATCHED and P_UNWRITTEN (emu/memory.h),
// so that whatever unmaps, splits or replaces them does to the watching what it
// should. What is kept here is whose each range is. A range can have become less
// than it says, where something was unmapped since: the marks are what counts.
//
// Left out: every mode in which a fault waits for the program to settle it (missing
// pages, minor faults, write protection that is not WP_ASYNC), the events, and
// /dev/userfaultfd. UFFDIO_API does not offer them, and UFFDIO_REGISTER refuses
// them with EINVAL, as a Linux built without them does.

#include <string.h>
#include "debug.h"
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/mm.h"
#include "kernel/sysctl.h"
#include "kernel/task.h"
#include "kernel/userfaultfd.h"
#include "kernel/anonfd_ckpt.h"
#include "emu/memory.h"
#include "fs/fd.h"
#include "fs/poll.h"
#include "fs/proc.h"

#define UFFD_USER_MODE_ONLY_ 1

#define UFFD_API_ 0xaa
#define UFFD_FEATURE_WP_UNPOPULATED_ (UINT64_C(1) << 13)
#define UFFD_FEATURE_WP_ASYNC_ (UINT64_C(1) << 15)
#define UFFD_FEATURES (UFFD_FEATURE_WP_UNPOPULATED_ | UFFD_FEATURE_WP_ASYNC_)
// Linux's mark, in fdinfo too, that UFFDIO_API has been answered.
#define UFFD_READY (UINT64_C(1) << 31)

#define UFFDIO_REGISTER_ 0xc020aa00
#define UFFDIO_UNREGISTER_ 0x8010aa01
#define UFFDIO_WAKE_ 0x8010aa02
#define UFFDIO_WRITEPROTECT_ 0xc018aa06
#define UFFDIO_API_ 0xc018aa3f
// What UFFDIO_API says can be asked of the descriptor, and UFFDIO_REGISTER of a
// range: each control by its number.
#define UFFD_API_IOCTLS (UINT64_C(1) << 0x3f | UINT64_C(1) << 0x01 | UINT64_C(1) << 0x00)
#define UFFD_RANGE_IOCTLS (UINT64_C(1) << 0x06 | UINT64_C(1) << 0x02)

#define UFFDIO_REGISTER_MODE_WP_ 2
#define UFFDIO_WRITEPROTECT_MODE_WP_ 1
#define UFFDIO_WRITEPROTECT_MODE_DONTWAKE_ 2

struct uffdio_api_ { uint64_t api, features, ioctls; };
struct uffdio_range_ { uint64_t start, len; };
struct uffdio_register_ { struct uffdio_range_ range; uint64_t mode, ioctls; };
struct uffdio_writeprotect_ { struct uffdio_range_ range; uint64_t mode; };

struct uffd_range { page_t start, end; };

struct uffd {
    struct list all;                // uffds, under uffds_lock
    // The address space of whoever made it, which a fork's child that has the
    // descriptor too asks about as well. Not a reference: NULL once it is gone.
    // Under uffds_lock.
    struct mm *mm;
    _Atomic uint64_t features;      // UFFD_READY once it has been asked for
    // In no order, and none over another. Under the memory write lock of `mm`, and
    // uffds_lock as well for the other descriptors of the same address space.
    struct uffd_range *ranges;
    size_t count, room;
    // From a saved session, until its process is there (userfaultfd_ckpt_bind).
    struct uffd_ckpt *saved;
};

// Taken inside an address space's lock (userfaultfd_grew), so never held on the
// way to one.
static lock_t uffds_lock = LOCK_INITIALIZER;
static struct list uffds = LIST_INITIALIZER(uffds);
static _Atomic unsigned uffds_count;

sysctl_t sysctl_unprivileged_userfaultfd;

static const struct fd_ops uffd_ops;

// Its address space, referenced, or NULL if that has gone.
static struct mm *uffd_mm(struct uffd *u) {
    lock(&uffds_lock, 0);
    struct mm *mm = u->mm;
    if (mm != NULL) {
        unsigned refs = atomic_load(&mm->refcount);
        while (refs != 0 && !atomic_compare_exchange_weak(&mm->refcount, &refs, refs + 1))
            ;
        if (refs == 0)
            mm = NULL;      // mm_release is on its way to userfaultfd_mm_gone
    }
    unlock(&uffds_lock);
    return mm;
}

// ---- whose each range is ------------------------------------------------------

static bool uffd_room(struct uffd *u, size_t more) {
    if (u->count + more <= u->room)
        return true;
    const size_t room = (u->count + more) * 2;
    struct uffd_range *ranges = realloc(u->ranges, room * sizeof(*ranges));
    if (ranges == NULL)
        return false;
    u->ranges = ranges;
    u->room = room;
    return true;
}

static void uffd_forget(struct uffd *u, page_t start, page_t end) {
    const bool room = uffd_room(u, 1);
    for (size_t i = 0; i < u->count; ) {
        struct uffd_range *r = &u->ranges[i];
        if (r->start >= end || r->end <= start) {
            i++;
        } else if (r->start < start && r->end > end) {
            if (room)
                u->ranges[u->count++] = (struct uffd_range) {end, r->end};
            u->ranges[i].end = start;
            return;         // none is over another, so it was the only one
        } else if (r->start < start) {
            r->end = start;
            i++;
        } else if (r->end > end) {
            r->start = end;
            i++;
        } else {
            *r = u->ranges[--u->count];
        }
    }
}

static bool uffd_has(const struct uffd *u, page_t page) {
    for (size_t i = 0; i < u->count; i++)
        if (page >= u->ranges[i].start && page < u->ranges[i].end)
            return true;
    return false;
}

// [start, end) is `u`'s now, and nobody else's in its address space.
static bool uffd_remember(struct uffd *u, struct mm *mm, page_t start, page_t end) {
    if (!uffd_room(u, 2))
        return false;
    lock(&uffds_lock, 0);
    struct uffd *other;
    list_for_each_entry(&uffds, other, all)
        if (other->mm == mm)
            uffd_forget(other, start, end);
    for (size_t i = 0; i < u->count; i++) {
        if (u->ranges[i].end == start) {
            u->ranges[i].end = end;
            goto out;
        }
    }
    u->ranges[u->count++] = (struct uffd_range) {start, end};
out:
    unlock(&uffds_lock);
    return true;
}

void userfaultfd_grew(struct mm *mm, page_t start, pages_t pages) {
    lock(&uffds_lock, 0);
    struct uffd *u, *whose = NULL;
    list_for_each_entry(&uffds, u, all)
        if (u->mm == mm && start > 0 && uffd_has(u, start - 1))
            whose = u;
    unlock(&uffds_lock);
    if (whose != NULL && uffd_remember(whose, mm, start, start + pages))
        return;
    mem_watch_change(&mm->mem, start, start + pages, P_WATCH_MARKS, 0);
}

void userfaultfd_mm_gone(struct mm *mm) {
    if (atomic_load(&uffds_count) == 0)
        return;
    lock(&uffds_lock, 0);
    struct uffd *u;
    list_for_each_entry(&uffds, u, all) {
        if (u->mm == mm) {
            u->mm = NULL;
            u->count = 0;
        }
    }
    unlock(&uffds_lock);
}

// ---- the controls -------------------------------------------------------------

static int uffd_check_range(struct mm *mm, const struct uffdio_range_ *range, page_t *start, page_t *end) {
    const uint64_t limit = (uint64_t) mm->mem.page_limit << PAGE_BITS;
    if (range->start % PAGE_SIZE != 0 || range->len % PAGE_SIZE != 0 || range->len == 0 ||
            range->start >= limit || range->len > limit - range->start)
        return _EINVAL;
    *start = (page_t) (range->start >> PAGE_BITS);
    *end = *start + (page_t) (range->len >> PAGE_BITS);
    return 0;
}

static int uffd_register(struct uffd *u, struct mm *mm, struct uffdio_register_ *arg) {
    page_t start, end;
    int err = uffd_check_range(mm, &arg->range, &start, &end);
    if (err < 0)
        return err;
    if (arg->mode != UFFDIO_REGISTER_MODE_WP_ || !(atomic_load(&u->features) & UFFD_FEATURE_WP_ASYNC_))
        return _EINVAL;
    struct mem *mem = &mm->mem;
    struct mem_lazy_map *lazy;
    bool any = false;
    for (page_t page = start; (page = mem_next_occupied(mem, page, &lazy)) < end; ) {
        any = true;
        const struct pt_entry *pt = lazy == NULL ? mem_pt(mem, page) : NULL;
        // Not one that may never be written, a shared one of a file that was
        // opened to read. (A private one is written in a copy.)
        if (pt != NULL && (pt->flags & P_SHARED) && !shared_mapping_may_write(pt))
            return _EPERM;
        if (((pt != NULL ? pt->flags : lazy->flags) & P_WATCHED) && !uffd_has(u, page))
            return _EBUSY;
        page = pt != NULL ? page + 1 : lazy->end;
    }
    if (!any)
        return _EINVAL;
    if (!uffd_remember(u, mm, start, end))
        return _ENOMEM;
    mem_watch_start(mem, start, end);
    arg->ioctls = UFFD_RANGE_IOCTLS;
    return 0;
}

static int uffd_unregister(struct uffd *u, struct mm *mm, const struct uffdio_range_ *range) {
    page_t start, end;
    int err = uffd_check_range(mm, range, &start, &end);
    if (err < 0)
        return err;
    struct mem *mem = &mm->mem;
    struct mem_lazy_map *lazy;
    bool any = false;
    for (page_t page = start; (page = mem_next_occupied(mem, page, &lazy)) < end; ) {
        any = true;
        const unsigned flags = lazy == NULL ? mem_pt(mem, page)->flags : lazy->flags;
        if ((flags & P_WATCHED) && !uffd_has(u, page))
            return _EINVAL;
        page = lazy == NULL ? page + 1 : lazy->end;
    }
    if (!any)
        return _EINVAL;
    mem_watch_change(mem, start, end, P_WATCH_MARKS, 0);
    lock(&uffds_lock, 0);
    uffd_forget(u, start, end);
    unlock(&uffds_lock);
    return 0;
}

static int uffd_writeprotect(struct mm *mm, const struct uffdio_writeprotect_ *arg) {
    page_t start, end;
    int err = uffd_check_range(mm, &arg->range, &start, &end);
    if (err < 0)
        return err;
    const bool protect = arg->mode & UFFDIO_WRITEPROTECT_MODE_WP_;
    if ((arg->mode & ~(uint64_t) (UFFDIO_WRITEPROTECT_MODE_WP_ | UFFDIO_WRITEPROTECT_MODE_DONTWAKE_)) ||
            (protect && (arg->mode & UFFDIO_WRITEPROTECT_MODE_DONTWAKE_)))
        return _EINVAL;
    // Up to the first page that nobody watches, as Linux does them mapping by mapping.
    struct mem *mem = &mm->mem;
    struct mem_lazy_map *lazy;
    bool any = false;
    page_t page = start;
    err = 0;
    while ((page = mem_next_occupied(mem, page, &lazy)) < end) {
        if (!((lazy == NULL ? mem_pt(mem, page)->flags : lazy->flags) & P_WATCHED)) {
            err = _ENOENT;
            break;
        }
        any = true;
        page = lazy == NULL ? page + 1 : lazy->end;
    }
    if (page > end)
        page = end;
    if (any)
        mem_watch_change(mem, start, page, protect ? 0 : P_UNWRITTEN, protect ? P_UNWRITTEN : 0);
    return any ? err : _ENOENT;
}

static int uffd_api(struct uffd *u, guest_addr_t addr) {
    struct uffdio_api_ api;
    if (user_get(addr, api))
        return _EFAULT;
    const uint64_t asked = api.features;
    int err = 0;
    uint64_t fresh = 0, ready = UFFD_READY | asked;
    if (asked & UFFD_FEATURE_WP_ASYNC_)
        ready |= UFFD_FEATURE_WP_UNPOPULATED_;
    if (api.api != UFFD_API_ || (asked & ~UFFD_FEATURES) ||
            !atomic_compare_exchange_strong(&u->features, &fresh, ready)) {
        err = _EINVAL;
        memset(&api, 0, sizeof(api));
    } else {
        api.features = UFFD_FEATURES;
        api.ioctls = UFFD_API_IOCTLS;
    }
    return user_put(addr, api) ? _EFAULT : err;
}

// Linux has EINVAL for a control it does not know, and answers UFFDIO_API in the
// caller's memory when it refuses it: so every one reads its own argument.
static ssize_t uffd_ioctl_size(int UNUSED(cmd)) {
    return 0;
}

static int uffd_ioctl(struct fd *fd, int cmd, void *arg) {
    struct uffd *u = fd->data;
    const guest_addr_t addr = (guest_addr_t) (unsigned long) arg;
    if ((dword_t) cmd == UFFDIO_API_)
        return uffd_api(u, addr);
    if (!(atomic_load(&u->features) & UFFD_READY))
        return _EINVAL;

    union {
        struct uffdio_range_ range;
        struct uffdio_register_ reg;
        struct uffdio_writeprotect_ wp;
    } in = {};
    size_t size;
    switch ((dword_t) cmd) {
        case UFFDIO_REGISTER_: size = offsetof(struct uffdio_register_, ioctls); break;
        case UFFDIO_WRITEPROTECT_: size = sizeof(in.wp); break;
        case UFFDIO_UNREGISTER_:
        case UFFDIO_WAKE_: size = sizeof(in.range); break;
        default: return _EINVAL;
    }
    if (user_read(addr, &in, size))
        return _EFAULT;
    struct mm *mm = uffd_mm(u);
    if (mm == NULL)
        return cmd == (int) UFFDIO_WAKE_ ? 0 : cmd == (int) UFFDIO_WRITEPROTECT_ ? _ESRCH : _ENOMEM;
    int err;
    if ((dword_t) cmd == UFFDIO_WAKE_) {
        page_t start, end;
        err = uffd_check_range(mm, &in.range, &start, &end);    // nobody waits
    } else {
        mem_write_lock_pokes_external(&mm->mem);
        if ((dword_t) cmd == UFFDIO_REGISTER_)
            err = uffd_register(u, mm, &in.reg);
        else if ((dword_t) cmd == UFFDIO_UNREGISTER_)
            err = uffd_unregister(u, mm, &in.range);
        else
            err = uffd_writeprotect(mm, &in.wp);
        mem_write_unlock_pokes_external(&mm->mem);
    }
    mm_release(mm);
    if (err == 0 && (dword_t) cmd == UFFDIO_REGISTER_ &&
            user_put(addr + offsetof(struct uffdio_register_, ioctls), in.reg.ioctls))
        return _EFAULT;
    return err;
}

// ---- the rest of the descriptor -------------------------------------------------

// What is read from one is faults and events, and there are none.
static ssize_t uffd_read(struct fd *fd, void *UNUSED(buf), size_t bufsize) {
    struct uffd *u = fd->data;
    if (!(atomic_load(&u->features) & UFFD_READY))
        return _EINVAL;
    if (bufsize < 32)       // a struct uffd_msg
        return _EINVAL;
    if (fd->flags & O_NONBLOCK_)
        return _EAGAIN;
    lock(&fd->lock, 0);
    while (!wait_for_blocked(&fd->cond, &fd->lock, NULL))
        ;
    unlock(&fd->lock);
    return _EINTR;
}

static off_t_ uffd_lseek(struct fd *fd, off_t_ UNUSED(off), int UNUSED(whence)) {
    return fd->offset;
}

static int uffd_poll(struct fd *fd) {
    struct uffd *u = fd->data;
    if (!(atomic_load(&u->features) & UFFD_READY) || !(fd->flags & O_NONBLOCK_))
        return POLL_ERR;
    return 0;
}

static void uffd_show_fdinfo(struct fd *fd, struct proc_data *buf) {
    struct uffd *u = fd->data;
    proc_printf(buf, "pending:\t0\ntotal:\t0\nAPI:\t%x:%llx:%llx\n", UFFD_API_,
            (unsigned long long) atomic_load(&u->features),
            (unsigned long long) (UFFD_API_IOCTLS | UFFD_RANGE_IOCTLS));
}

static int uffd_close(struct fd *fd) {
    struct uffd *u = fd->data;
    struct mm *mm = uffd_mm(u);
    if (mm != NULL) {
        mem_write_lock_pokes_external(&mm->mem);
        for (size_t i = 0; i < u->count; i++)
            mem_watch_change(&mm->mem, u->ranges[i].start, u->ranges[i].end, P_WATCH_MARKS, 0);
        lock(&uffds_lock, 0);
        u->mm = NULL;
        unlock(&uffds_lock);
        mem_write_unlock_pokes_external(&mm->mem);
    }
    lock(&uffds_lock, 0);
    list_remove(&u->all);
    unlock(&uffds_lock);
    atomic_fetch_sub(&uffds_count, 1);
    if (mm != NULL)
        mm_release(mm);
    free(u->ranges);
    free(u->saved);
    free(u);
    return 0;
}

static const struct fd_ops uffd_ops = {
    .name = "userfaultfd",
    .anon_inode_class = "[userfaultfd]",
    .read = uffd_read,
    .lseek = uffd_lseek,
    .poll = uffd_poll,
    .ioctl_size = uffd_ioctl_size,
    .ioctl = uffd_ioctl,
    .close = uffd_close,
    .show_fdinfo = uffd_show_fdinfo,
};

static struct fd *uffd_new(struct mm *mm) {
    struct uffd *u = calloc(1, sizeof(*u));
    if (u == NULL)
        return NULL;
    struct fd *fd = adhoc_fd_create(&uffd_ops);
    if (fd == NULL) {
        free(u);
        return NULL;
    }
    fd->flags = O_RDONLY_;
    fd->data = u;
    atomic_fetch_add(&uffds_count, 1);
    lock(&uffds_lock, 0);
    u->mm = mm;
    list_add(&uffds, &u->all);
    unlock(&uffds_lock);
    return fd;
}

int_t sys_userfaultfd(dword_t flags) {
    STRACE("userfaultfd(%#x)", flags);
    // One that would stop the kernel's own accesses too is not for everybody. (No
    // fault stops anyone here, but the answer is what a program goes by.)
    if (!(flags & UFFD_USER_MODE_ONLY_) && sysctl_get(&sysctl_unprivileged_userfaultfd) == 0 &&
            !current_capable(CAP_SYS_PTRACE_))
        return _EPERM;
    if (flags & ~(dword_t) (UFFD_USER_MODE_ONLY_ | O_CLOEXEC_ | O_NONBLOCK_))
        return _EINVAL;
    struct fd *fd = uffd_new(current->mm);
    if (fd == NULL)
        return _ENOMEM;
    return f_install(fd, (int) (flags & ~(dword_t) UFFD_USER_MODE_ONLY_));
}

// ---- checkpoint (kernel/anonfd_ckpt.h) ------------------------------------------
//
// The marks do not travel with the pages (ckpt_for_each_map): what the restore
// writes to put them back would take them away. They are here, as stretches of
// pages with the same ones, and are given back once every process is there.

struct uffd_ckpt {
    uint64_t features;
    int32_t pid;            // a process with the address space, or 0: it is gone
    uint32_t count;
    struct { uint64_t start, end; uint64_t unwritten; } runs[];
};

bool userfaultfd_fd_is(struct fd *fd) {
    return fd != NULL && fd->ops == &uffd_ops;
}

static int32_t uffd_owner(struct mm *mm) {
    struct task_snapshot all = {0};
    if (mm == NULL || task_snapshot_collect_all(&all) < 0)
        return 0;
    int32_t pid = 0;
    for (unsigned i = 0; i < all.count && pid == 0; i++)
        if (all.tasks[i]->mm == mm)
            pid = (int32_t) all.tasks[i]->pid;
    task_snapshot_release(&all);
    return pid;
}

char *userfaultfd_ckpt_describe(struct fd *fd, size_t *len) {
    struct uffd *u = fd->data;
    struct mm *mm = uffd_mm(u);
    struct uffd_ckpt head = {.features = atomic_load(&u->features), .pid = uffd_owner(mm)};
    struct ckpt_blob b = {};
    ckpt_blob_put(&b, &head, sizeof(head));
    if (mm != NULL) {
        struct mem *mem = &mm->mem;
        mem_read_lock_quiesce_aware(mem);
        for (size_t i = 0; i < u->count; i++) {
            typeof(head.runs[0]) run = {};
            struct mem_lazy_map *lazy;
            for (page_t page = u->ranges[i].start;
                    (page = mem_next_occupied(mem, page, &lazy)) < u->ranges[i].end; ) {
                const unsigned flags = lazy == NULL ? mem_pt(mem, page)->flags : lazy->flags;
                page_t next = lazy == NULL ? page + 1 : lazy->end;
                if (next > u->ranges[i].end)
                    next = u->ranges[i].end;
                const bool unwritten = (flags & P_UNWRITTEN) != 0;
                if ((flags & P_WATCHED) && run.end == page && run.unwritten == unwritten) {
                    run.end = next;
                } else if (flags & P_WATCHED) {
                    if (run.end != 0) {
                        ckpt_blob_put(&b, &run, sizeof(run));
                        head.count++;
                    }
                    run = (typeof(run)) {page, next, unwritten};
                }
                page = next;
            }
            if (run.end != 0) {
                ckpt_blob_put(&b, &run, sizeof(run));
                head.count++;
            }
        }
        mem_read_unlock_quiesce_aware(mem);
        mm_release(mm);
    }
    if (b.failed) {
        free(b.buf);
        return NULL;
    }
    memcpy(b.buf, &head, sizeof(head));
    *len = b.len;
    return b.buf;
}

struct fd *userfaultfd_ckpt_new(const char *blob, size_t len) {
    struct uffd_ckpt head;
    if (len < sizeof(head))
        return ERR_PTR(_EINVAL);
    memcpy(&head, blob, sizeof(head));
    if ((len - sizeof(head)) / sizeof(head.runs[0]) != head.count ||
            (len - sizeof(head)) % sizeof(head.runs[0]) != 0 ||
            (head.features & ~(UFFD_FEATURES | UFFD_READY)))
        return ERR_PTR(_EINVAL);
    struct uffd_ckpt *saved = malloc(len);
    struct fd *fd = saved == NULL ? NULL : uffd_new(NULL);
    if (fd == NULL) {
        free(saved);
        return ERR_PTR(_ENOMEM);
    }
    memcpy(saved, blob, len);
    struct uffd *u = fd->data;
    atomic_store(&u->features, head.features);
    u->saved = saved;
    return fd;
}

// Nothing runs yet, so nobody closes one meanwhile.
void userfaultfd_ckpt_bind(void) {
    struct uffd *u;
    list_for_each_entry(&uffds, u, all) {
        struct uffd_ckpt *saved = u->saved;
        if (saved == NULL)
            continue;
        u->saved = NULL;
        struct task *task = saved->pid > 0 ? pid_get_task_global_ref((dword_t) saved->pid) : NULL;
        struct mm *mm = task != NULL ? task->mm : NULL;
        if (mm != NULL) {
            lock(&uffds_lock, 0);
            u->mm = mm;
            unlock(&uffds_lock);
            write_lock(&mm->mem.lock);
            for (uint32_t i = 0; i < saved->count; i++) {
                const page_t start = (page_t) saved->runs[i].start, end = (page_t) saved->runs[i].end;
                if (start >= end || end > mm->mem.page_limit || !uffd_remember(u, mm, start, end))
                    continue;
                mem_watch_change(&mm->mem, start, end, P_WATCH_MARKS,
                        P_WATCHED | (saved->runs[i].unwritten ? P_UNWRITTEN : 0));
            }
            write_unlock(&mm->mem.lock);
        }
        if (task != NULL)
            task_ref_cnt_mod(task, -1);
        free(saved);
    }
}
