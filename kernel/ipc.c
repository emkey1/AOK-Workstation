#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "kernel/user_ns.h"
#include "kernel/pid_ns.h"
#include "kernel/calls.h"
#include "kernel/resource.h"
#include "kernel/personality.h"
#include "kernel/errno.h"
#include "kernel/mm.h"
#include "kernel/task.h"
#include "emu/memory.h"
#include "util/list.h"
#include "util/sync.h"

#define IPCOP_SEMOP_   1
#define IPCOP_SEMGET_  2
#define IPCOP_SEMCTL_  3
#define IPCOP_SEMTIMEDOP_ 4
#define IPCOP_MSGSND_  11
#define IPCOP_MSGRCV_  12
#define IPCOP_MSGGET_  13
#define IPCOP_MSGCTL_  14
#define IPCOP_SHMAT_   21
#define IPCOP_SHMDT_   22
#define IPCOP_SHMGET_  23
#define IPCOP_SHMCTL_  24

#define IPC_PRIVATE_ 0
#define IPC_CREAT_   01000
#define IPC_EXCL_    02000

#define IPC_RMID_    0
#define IPC_SET_     1
#define IPC_STAT_    2
#define IPC_64_      0x100

#define SHM_RDONLY_  010000
#define SHM_EXEC_ 0100000
#define SHM_RND_     020000
#define SHM_DEST_    01000
#define SHM_LOCKED_  02000

#define IPC_INFO_    3
#define SHM_LOCK_    11
#define SHM_UNLOCK_  12
#define SHM_STAT_    13
#define SHM_INFO_    14
#define SHM_STAT_ANY_ 15

#include "kernel/sysvipc.h"
#include "kernel/anonfd_ckpt.h"
#include "kernel/ipc_ns.h"

bool ipc_access_ok(uid_t_ uid, uid_t_ gid, uid_t_ cuid, uid_t_ cgid,
                   mode_t_ mode, int want) {
    if (current == NULL)
        return false;
    // CAP_IPC_OWNER, over the user namespace the caller's IPC namespace was
    // made in: root of a sandbox has it for the sandbox's own objects, and for
    // no others.
    if (ns_capable(ipc_ns_current()->user_ns, CAP_IPC_OWNER_))
        return true;
    // Owner bits if we own it, else group bits if we are in its group, else
    // other bits -- and the chosen class is final, exactly as on Linux. A
    // 0600 object owned by someone else is refused even though the "other"
    // bits would be consulted for a stranger, because the group class already
    // matched and lost.
    mode_t_ granted;
    if (current->euid == uid || current->euid == cuid)
        granted = (mode >> 6) & 7;
    else if (current->egid == gid || current->egid == cgid)
        granted = (mode >> 3) & 7;
    else
        granted = mode & 7;
    return (granted & (mode_t_) want) == (mode_t_) want;
}

bool ipc_owner_ok(uid_t_ uid, uid_t_ cuid) {
    if (current == NULL)
        return false;
    return ns_capable(ipc_ns_current()->user_ns, CAP_SYS_ADMIN_) ||
           current->euid == uid || current->euid == cuid;
}

struct kernel_shmid64_ds_i386_ {
    struct ipc_perm_i386_ shm_perm;
    dword_t shm_segsz;
    dword_t shm_atime;
    dword_t shm_atime_high;
    dword_t shm_dtime;
    dword_t shm_dtime_high;
    dword_t shm_ctime;
    dword_t shm_ctime_high;
    pid_t_ shm_cpid;
    pid_t_ shm_lpid;
    dword_t shm_nattch;
    dword_t __unused4;
    dword_t __unused5;
};
static_assert(sizeof(struct kernel_shmid64_ds_i386_) == 84, "i386 kernel shmid64_ds size");

struct shmid_ds_amd64_ {
    struct ipc_perm_amd64_ shm_perm;
    qword_t shm_segsz;
    sqword_t shm_atime;
    sqword_t shm_dtime;
    sqword_t shm_ctime;
    pid_t_ shm_cpid;
    pid_t_ shm_lpid;
    qword_t shm_nattch;
    qword_t __unused4;
    qword_t __unused5;
};
static_assert(sizeof(struct shmid_ds_amd64_) == 112, "amd64 shmid_ds size");

// powerpc64 puts the size after the times; the rest is amd64's.
struct shmid_ds_ppc64_ {
    struct ipc_perm_amd64_ shm_perm;
    sqword_t shm_atime;
    sqword_t shm_dtime;
    sqword_t shm_ctime;
    qword_t shm_segsz;
    pid_t_ shm_cpid;
    pid_t_ shm_lpid;
    qword_t shm_nattch;
    qword_t __unused4;
    qword_t __unused5;
};
static_assert(sizeof(struct shmid_ds_ppc64_) == 112, "ppc64 shmid_ds size");

struct shm_segment {
    struct list shm_segments;
    // The IPC namespace it belongs to, held (kernel/ipc_ns.h): a detach, or
    // a fork copying an attachment, finds the segment's lock through it.
    struct ipc_namespace *ns;
    dword_t key;
    int id;
    size_t size;
    size_t alloc_size;
    pages_t pages;
    int fd;
    mode_t_ mode;
    uid_t_ uid;
    uid_t_ gid;
    uid_t_ cuid;
    uid_t_ cgid;
    pid_t_ cpid;
    pid_t_ lpid;
    time_t_ atime;
    time_t_ dtime;
    time_t_ ctime;
    unsigned nattch;
    bool removed;
    bool locked; // SHM_LOCK: said back, and all there is to it here
    bool orphan; // the process that made it has ended
};

struct shm_region {
    struct list mm_regions;
    struct shm_segment *segment;
    guest_addr_t addr;
    pages_t pages;
};

// The segments, their lock and the next id are the IPC namespace's
// (ipc_ns->shm_*): every task sees the segments of its own namespace.


static time_t_ ipc_now(void) {
    return (time_t_) sys_time(0);
}

// Caller holds segment->ns->shm_lock.
static void shm_segment_maybe_destroy(struct shm_segment *segment) {
    if (segment == NULL || segment->nattch != 0 ||
            (!segment->removed && !atomic_load(&segment->ns->limits.shm_rmid_forced)))
        return;
    list_remove(&segment->shm_segments);
    close(segment->fd);
    ipc_ns_unhold(segment->ns);
    free(segment);
}

void shm_destroy_orphaned(struct ipc_namespace *ns) {
    struct shm_segment *segment, *tmp;
    lock(&ns->shm_lock, 0);
    list_for_each_entry_safe(&ns->shm_segments, segment, tmp, shm_segments)
        if (segment->orphan)
            shm_segment_maybe_destroy(segment);
    unlock(&ns->shm_lock);
}

void sysv_shm_exit(struct ipc_namespace *ns, pid_t_ tgid) {
    if (ns == NULL)
        ns = &init_ipc_ns;
    struct shm_segment *segment, *tmp;
    lock(&ns->shm_lock, 0);
    list_for_each_entry_safe(&ns->shm_segments, segment, tmp, shm_segments) {
        if (segment->cpid != tgid || segment->orphan)
            continue;
        segment->orphan = true;
        shm_segment_maybe_destroy(segment);
    }
    unlock(&ns->shm_lock);
}

static struct shm_segment *shm_segment_find_by_key(struct ipc_namespace *ns, dword_t key) {
    struct shm_segment *segment;
    list_for_each_entry(&ns->shm_segments, segment, shm_segments) {
        if (!segment->removed && segment->key == key)
            return segment;
    }
    return NULL;
}

static struct shm_segment *shm_segment_find_by_id(struct ipc_namespace *ns, int id) {
    struct shm_segment *segment;
    list_for_each_entry(&ns->shm_segments, segment, shm_segments) {
        if (segment->id == id)
            return segment;
    }
    return NULL;
}

static int shm_backing_create(size_t size) {
    const char *tmpdir = getenv("TMPDIR");
    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";
    bool has_trailing_slash = tmpdir[strlen(tmpdir) - 1] == '/';
    size_t path_len = strlen(tmpdir) + sizeof("ish-shm.XXXXXX") + (has_trailing_slash ? 0 : 1);
    char *path = malloc(path_len);
    if (path == NULL)
        return -1;
    snprintf(path, path_len, has_trailing_slash ? "%sish-shm.XXXXXX" : "%s/ish-shm.XXXXXX", tmpdir);
    int fd = mkstemp(path);
    if (fd < 0)
        goto out;
    unlink(path);
    if (ftruncate(fd, (off_t) size) < 0) {
        close(fd);
        fd = -1;
    }
out:
    free(path);
    if (fd < 0)
        return -1;
    return fd;
}

static int shmget_internal(dword_t key, size_t size, int flags) {
    struct ipc_namespace *ns = ipc_ns_current();
    lock(&ns->shm_lock, 0);
    struct shm_segment *segment = key == IPC_PRIVATE_ ? NULL : shm_segment_find_by_key(ns, key);
    if (segment != NULL) {
        if ((flags & IPC_CREAT_) && (flags & IPC_EXCL_)) {
            unlock(&ns->shm_lock);
            return _EEXIST;
        }
        if (size != 0 && size > segment->size) {
            unlock(&ns->shm_lock);
            return _EINVAL;
        }
        int id = ipc_access_ok(segment->uid, segment->gid, segment->cuid, segment->cgid, segment->mode,
                ipc_get_wants(flags)) ? segment->id : _EACCES;
        unlock(&ns->shm_lock);
        return id;
    }
    if (!(flags & IPC_CREAT_) && key != IPC_PRIVATE_) {
        unlock(&ns->shm_lock);
        return _ENOENT;
    }
    if (size == 0 || size > atomic_load(&ns->limits.shmmax)) {
        unlock(&ns->shm_lock);
        return _EINVAL;
    }

    int have = 0;
    uint64_t all = 0;
    list_for_each_entry(&ns->shm_segments, segment, shm_segments) {
        have++;
        all += segment->pages;
    }
    pages_t pages = PAGE_ROUND_UP(size);
    if (have >= atomic_load(&ns->limits.shmmni) || all + pages > atomic_load(&ns->limits.shmall)) {
        unlock(&ns->shm_lock);
        return _ENOSPC;
    }

    size_t rounded = pages * PAGE_SIZE;
    int fd = shm_backing_create(rounded);
    if (fd < 0) {
        int err = errno_map();
        unlock(&ns->shm_lock);
        return err;
    }

    segment = calloc(1, sizeof(*segment));
    if (segment == NULL) {
        close(fd);
        unlock(&ns->shm_lock);
        return _ENOMEM;
    }
    *segment = (struct shm_segment) {
        .key = key,
        .ns = ns,
        .id = ns->shm_next_id++,
        .size = size,
        .alloc_size = rounded,
        .pages = pages,
        .fd = fd,
        .mode = flags & 0777,
        .uid = current->euid,
        .gid = current->egid,
        .cuid = current->euid,
        .cgid = current->egid,
        .cpid = current->tgid,
        .ctime = ipc_now(),
    };
    list_init(&segment->shm_segments);
    list_add_tail(&ns->shm_segments, &segment->shm_segments);
    ipc_ns_hold(ns);
    int id = segment->id;
    unlock(&ns->shm_lock);
    return id;
}

// This memory is that segment's.
static void shm_mark_data(struct data *data, const struct shm_segment *segment) {
    data->shared_key = (uintptr_t) segment;
    data->shm_key = segment->key;
    data->shm_id = segment->id;
}

static guest_addr_t shm_region_attach(struct mm *mm, struct shm_segment *segment, guest_addr_t attach_addr, int shmflg) {
    int prot = PROT_READ;
    unsigned mem_flags = P_READ | P_SHARED;
    if (!(shmflg & SHM_RDONLY_)) {
        prot |= PROT_WRITE;
        mem_flags |= P_WRITE;
    }
    // Executable only when asked for (SHM_EXEC) or under READ_IMPLIES_EXEC,
    // as Linux's do_shmat decides.
    if ((shmflg & SHM_EXEC_) || (current->group->personality & READ_IMPLIES_EXEC_))
        mem_flags |= P_EXEC;
    if ((mem_flags & P_EXEC) && (mem_flags & P_WRITE) && atomic_load(&current->mm->mdwe) != 0)
        return (guest_addr_t) _EACCES;

    void *mapping = mmap(NULL, segment->alloc_size, prot, MAP_SHARED, segment->fd, 0);
    if (mapping == MAP_FAILED)
        return (guest_addr_t) errno_map();

    page_t page = 0;
    if (attach_addr != 0) {
        if (shmflg & SHM_RND_)
            attach_addr = BYTES_ROUND_DOWN(attach_addr);
        else if (PGOFFSET(attach_addr) != 0) {
            munmap(mapping, segment->alloc_size);
            return (guest_addr_t) _EINVAL;
        }
        page = PAGE(attach_addr);
    }

    // RLIMIT_AS, read before the address-space lock (group->lock nests
    // outside it), as Linux's do_shmat checks may_expand_vm. A shared segment
    // is never data, so RLIMIT_DATA does not apply.
    rlim_t_ as_limit = rlimit(RLIMIT_AS_);
    // Under mlockall(MCL_FUTURE) an attach is locked and populated like any
    // other new mapping, and has to fit RLIMIT_MEMLOCK (Linux's do_shmat goes
    // through do_mmap and so def_flags; MEASURED on 6.12: VmLck and VmRSS rise
    // by the segment, and shmdt takes it back out) -- under MCL_ONFAULT too,
    // "lo lf" and not populated.
    uint8_t lock;
    int lock_err = mm_future_lock_check(mm, segment->pages, &lock);
    if (lock_err < 0) {
        munmap(mapping, segment->alloc_size);
        return (guest_addr_t) lock_err;
    }
    write_lock(&mm->mem.lock);
    if (as_limit != RLIM_INFINITY_) {
        // A running count (VmSize's), not a walk of every mapped page.
        size_t total = mem_vm_pages_now(&mm->mem);
        if (total + segment->pages > (as_limit >> PAGE_BITS)) {
            write_unlock(&mm->mem.lock);
            munmap(mapping, segment->alloc_size);
            return (guest_addr_t) _ENOMEM;
        }
    }
    if (attach_addr != 0) {
        page = PAGE(attach_addr);
        if (!pt_is_unmapped(&mm->mem, page, segment->pages)) {
            write_unlock(&mm->mem.lock);
            munmap(mapping, segment->alloc_size);
            return (guest_addr_t) _EINVAL;
        }
    } else {
        page = pt_find_hole(&mm->mem, segment->pages);
        if (page == BAD_PAGE) {
            write_unlock(&mm->mem.lock);
            munmap(mapping, segment->alloc_size);
            return (guest_addr_t) _ENOMEM;
        }
        attach_addr = (guest_addr_t) page << PAGE_BITS;
    }

    int err = pt_map(&mm->mem, page, segment->pages, mapping, 0, mem_flags);
    if (err < 0) {
        write_unlock(&mm->mem.lock);
        munmap(mapping, segment->alloc_size);
        return (guest_addr_t) err;
    }
    struct pt_entry *entry = mem_pt(&mm->mem, page);
    if (entry != NULL && entry->data != NULL)
        shm_mark_data(entry->data, segment);
    if (lock != 0)
        mem_lock_new_range(&mm->mem, page, segment->pages, lock, true);

    struct shm_region *region = malloc(sizeof(*region));
    if (region == NULL) {
        pt_unmap_always(&mm->mem, page, segment->pages);
        write_unlock(&mm->mem.lock);
        return (guest_addr_t) _ENOMEM;
    }
    *region = (struct shm_region) {
        .segment = segment,
        .addr = attach_addr,
        .pages = segment->pages,
    };
    list_init(&region->mm_regions);
    list_add_tail(&mm->shm_regions, &region->mm_regions);
    write_unlock(&mm->mem.lock);

    lock(&segment->ns->shm_lock, 0);
    segment->nattch++;
    segment->lpid = current->tgid;
    segment->atime = ipc_now();
    unlock(&segment->ns->shm_lock);

    return attach_addr;
}

static guest_addr_t shmat_internal(int id, guest_addr_t shmaddr, int shmflg) {
    struct ipc_namespace *ns = ipc_ns_current();
    lock(&ns->shm_lock, 0);
    // A segment marked IPC_RMID can still be attached for as long as it
    // exists, i.e. until its last detach destroys it and takes it off the
    // list. That is Linux's rule -- shmctl(2) documents it as Linux-specific --
    // and MIT-SHM clients rely on it: Qt, for one, creates a segment, attaches
    // it, marks it IPC_RMID so that a crash cannot leak it, and only then asks
    // the X server to attach it by id. Refusing it here failed the server's
    // shmat, which the X server reports as BadAccess on X_ShmAttach.
    struct shm_segment *segment = shm_segment_find_by_id(ns, id);
    if (segment == NULL) {
        unlock(&ns->shm_lock);
        return (guest_addr_t) _EINVAL;
    }
    // Attaching needs read, and write too unless SHM_RDONLY was asked for.
    // Without this any uid attached to and wrote a root-owned 0600 segment.
    int want = 4;
    if (!(shmflg & SHM_RDONLY_))
        want |= 2;
    if (!ipc_access_ok(segment->uid, segment->gid, segment->cuid, segment->cgid,
                       segment->mode, want)) {
        unlock(&ns->shm_lock);
        return (guest_addr_t) _EACCES;
    }
    // Count the attach before dropping the lock, as Linux's do_shmat does.
    // Otherwise a concurrent IPC_RMID -- or, now that a removed segment can be
    // attached, the last shmdt of one -- could destroy the segment, closing its
    // fd and freeing it, between here and the mapping.
    segment->nattch++;
    unlock(&ns->shm_lock);

    guest_addr_t addr = shm_region_attach(current->mm, segment, shmaddr, shmflg);

    // A successful attach has counted itself; drop the placeholder. On failure
    // this may be what destroys a segment removed in the meantime.
    lock(&ns->shm_lock, 0);
    segment->nattch--;
    shm_segment_maybe_destroy(segment);
    unlock(&ns->shm_lock);
    return addr;
}

static int shmdt_internal(struct mm *mm, guest_addr_t addr, pid_t_ lpid, bool from_release) {
    write_lock(&mm->mem.lock);
    struct shm_region *region, *tmp;
    list_for_each_entry_safe(&mm->shm_regions, region, tmp, mm_regions) {
        if (region->addr != addr)
            continue;
        // Sealed (mseal), it stays attached while the address space lives, and
        // Linux's shmdt does not say so.
        if (!from_release && mem_range_sealed(&mm->mem, PAGE(region->addr), region->pages)) {
            write_unlock(&mm->mem.lock);
            return 0;
        }
        pt_unmap_always(&mm->mem, PAGE(region->addr), region->pages);
        list_remove(&region->mm_regions);
        struct shm_segment *segment = region->segment;
        free(region);
        write_unlock(&mm->mem.lock);

        // The last detach of a removed segment frees it, so its namespace is
        // unlocked through a pointer of our own -- and held, because the
        // segment's hold may have been all that kept a namespace that has
        // already gone allocated.
        struct ipc_namespace *ns = segment->ns;
        ipc_ns_hold(ns);
        lock(&ns->shm_lock, 0);
        if (segment->nattch != 0)
            segment->nattch--;
        segment->lpid = lpid;
        segment->dtime = ipc_now();
        shm_segment_maybe_destroy(segment);
        unlock(&ns->shm_lock);
        ipc_ns_unhold(ns);
        return 0;
    }
    write_unlock(&mm->mem.lock);
    return from_release ? 0 : _EINVAL;
}

static int shmctl_ipc_set(struct shm_segment *segment, uid_t_ uid, uid_t_ gid, mode_t_ mode) {
    // The ids are the caller's user namespace's (kernel/user_ns.h), and one
    // it has no mapping for is EINVAL.
    uid = current_make_kuid(uid);
    gid = current_make_kgid(gid);
    if (uid == USER_NS_INVALID_ID || gid == USER_NS_INVALID_ID)
        return _EINVAL;
    segment->uid = uid;
    segment->gid = gid;
    segment->mode = mode & 0777;
    segment->ctime = ipc_now();
    return 0;
}

static mode_t_ shm_mode_shown(const struct shm_segment *segment) {
    return segment->mode | (segment->removed ? SHM_DEST_ : 0) | (segment->locked ? SHM_LOCKED_ : 0);
}

// How much of a segment is in memory: which of its backing file's pages the host
// has. Only for those who ask how much, since it looks at each.
static uint64_t shm_resident(const struct shm_segment *segment) {
    const size_t host_page = (size_t) sysconf(_SC_PAGESIZE);
    size_t n = (segment->alloc_size + host_page - 1) / host_page;
    void *map = mmap(NULL, segment->alloc_size, PROT_READ, MAP_SHARED, segment->fd, 0);
    char *in = map == MAP_FAILED ? NULL : calloc(n, 1);
    uint64_t bytes = 0;
    if (in != NULL && mincore(map, segment->alloc_size, (void *) in) == 0)
        for (size_t i = 0; i < n; i++)
            bytes += (in[i] & 1) ? host_page : 0;
    free(in);
    if (map != MAP_FAILED)
        munmap(map, segment->alloc_size);
    return bytes < segment->alloc_size ? bytes : segment->alloc_size;
}

// SHM_STAT and SHM_STAT_ANY are asked by place and not by id, for a program that
// goes through every segment: from 0 to what SHM_INFO returned.
static struct shm_segment *shm_segment_at(struct ipc_namespace *ns, int at) {
    struct shm_segment *segment;
    list_for_each_entry(&ns->shm_segments, segment, shm_segments)
        if (at-- == 0)
            return segment;
    return NULL;
}

uint64_t ipc_limit_shown(uint64_t limit) {
    const uint64_t most = UINT32_MAX - (1 << 24);
    return task_is_64bit(current) || limit < most ? limit : most;
}

// The commands that are about no one segment, and the two about its locking.
// _ENOSYS: not one of those. ns->shm_lock held.
static int shmctl_common(struct ipc_namespace *ns, int id, int cmd, qword_t out[9], unsigned *n) {
    struct shm_segment *segment;
    *n = 0;
    if (cmd == IPC_INFO_ || cmd == SHM_INFO_) {
        unsigned used = 0;
        qword_t pages = 0, resident = 0;
        list_for_each_entry(&ns->shm_segments, segment, shm_segments) {
            used++;
            pages += segment->pages;
            resident += cmd == SHM_INFO_ ? shm_resident(segment) >> PAGE_BITS : 0;
        }
        const qword_t most = ipc_limit_shown(atomic_load(&ns->limits.shmmax));
        const qword_t all = ipc_limit_shown(atomic_load(&ns->limits.shmall));
        const qword_t mni = (qword_t) atomic_load(&ns->limits.shmmni);
        qword_t info[9] = {most, 1, mni, mni, all}, use[6] = {used, pages, resident};
        *n = cmd == IPC_INFO_ ? 9 : 6;
        memcpy(out, cmd == IPC_INFO_ ? info : use, *n * sizeof(out[0]));
        return used > 0 ? (int) used - 1 : 0;
    }
    if (cmd != SHM_LOCK_ && cmd != SHM_UNLOCK_)
        return _ENOSYS;
    segment = shm_segment_find_by_id(ns, id);
    if (segment == NULL)
        return _EINVAL;
    if (!ns_capable(ns->user_ns, CAP_IPC_LOCK_)) {
        if (current->euid != segment->uid && current->euid != segment->cuid)
            return _EPERM;
        if (cmd == SHM_LOCK_ && rlimit(RLIMIT_MEMLOCK_) == 0)
            return _EPERM;
    }
    segment->locked = cmd == SHM_LOCK_;
    return 0;
}

// A segment marked IPC_RMID but still attached reads back as Linux reports
// it: its key is IPC_PRIVATE, since no shmget can find it by key any more, and
// its mode carries SHM_DEST -- the bit ipcs shows as status "dest".
static void shmctl_fill_ipc_perm_i386(struct ipc_perm_i386_ *perm, struct shm_segment *segment) {
    *perm = (struct ipc_perm_i386_) {
        .key = segment->removed ? IPC_PRIVATE_ : segment->key,
        .uid = current_uid_shown(segment->uid),
        .gid = current_gid_shown(segment->gid),
        .cuid = current_uid_shown(segment->cuid),
        .cgid = current_gid_shown(segment->cgid),
        .mode = shm_mode_shown(segment),
        .seq = 0,
    };
}

static void shmctl_fill_ipc_perm_amd64(struct ipc_perm_amd64_ *perm, struct shm_segment *segment) {
    *perm = (struct ipc_perm_amd64_) {
        .key = segment->removed ? IPC_PRIVATE_ : segment->key,
        .uid = current_uid_shown(segment->uid),
        .gid = current_gid_shown(segment->gid),
        .cuid = current_uid_shown(segment->cuid),
        .cgid = current_gid_shown(segment->cgid),
        .mode = shm_mode_shown(segment),
        .seq = 0,
    };
}

static int shmctl_internal_i386(int id, int cmd, addr_t ptr) {
    struct ipc_namespace *ns = ipc_ns_current();
    int cmd_base = cmd & ~IPC_64_;
    lock(&ns->shm_lock, 0);
    qword_t info_words[9];
    unsigned n_words;
    int info_err = shmctl_common(ns, id, cmd_base, info_words, &n_words);
    if (info_err != _ENOSYS) {
        unlock(&ns->shm_lock);
        dword_t words[9];
        for (unsigned i = 0; i < n_words; i++)
            words[i] = (dword_t) info_words[i];
        return n_words > 0 && user_write(ptr, words, n_words * sizeof(words[0])) ? _EFAULT : info_err;
    }
    bool by_place = cmd_base == SHM_STAT_ || cmd_base == SHM_STAT_ANY_;
    struct shm_segment *segment = by_place ? shm_segment_at(ns, id) : shm_segment_find_by_id(ns, id);
    if (segment == NULL) {
        unlock(&ns->shm_lock);
        return _EINVAL;
    }

    if (cmd_base == IPC_RMID_) {
        // Destroying is the owner's or creator's privilege, not everyone's.
        if (!ipc_owner_ok(segment->uid, segment->cuid)) {
            unlock(&ns->shm_lock);
            return _EPERM;
        }
        segment->removed = true;
        shm_segment_maybe_destroy(segment);
        unlock(&ns->shm_lock);
        return 0;
    }

    if (cmd_base == IPC_SET_) {
        // Changing ownership or mode: owner or creator only.
        if (!ipc_owner_ok(segment->uid, segment->cuid)) {
            unlock(&ns->shm_lock);
            return _EPERM;
        }
        struct kernel_shmid64_ds_i386_ info;
        unlock(&ns->shm_lock);
        if (ptr == 0)
            return _EFAULT;
        if (user_read(ptr, &info, sizeof(info)))
            return _EFAULT;
        lock(&ns->shm_lock, 0);
        segment = shm_segment_find_by_id(ns, id);
        if (segment == NULL) {
            unlock(&ns->shm_lock);
            return _EINVAL;
        }
        int set_err = shmctl_ipc_set(segment, info.shm_perm.uid, info.shm_perm.gid, (mode_t_) info.shm_perm.mode);
        unlock(&ns->shm_lock);
        return set_err;
    }

    if (cmd_base == IPC_STAT_ || by_place) {
        // Read permission (Linux's shmctl_stat), but for SHM_STAT_ANY.
        if (cmd_base != SHM_STAT_ANY_ && !ipc_access_ok(segment->uid, segment->gid, segment->cuid, segment->cgid,
                           segment->mode, 4)) {
            unlock(&ns->shm_lock);
            return _EACCES;
        }
        struct kernel_shmid64_ds_i386_ info = {
            .shm_segsz = segment->size,
            .shm_atime = segment->atime,
            .shm_dtime = segment->dtime,
            .shm_ctime = segment->ctime,
            .shm_cpid = current_pid_shown(segment->cpid),
            .shm_lpid = current_pid_shown(segment->lpid),
            .shm_nattch = segment->nattch,
        };
        shmctl_fill_ipc_perm_i386(&info.shm_perm, segment);
        int found = by_place ? segment->id : 0;
        unlock(&ns->shm_lock);
        if (ptr == 0)
            return _EFAULT;
        if (user_write(ptr, &info, sizeof(info)))
            return _EFAULT;
        return found;
    }

    unlock(&ns->shm_lock);
    return _EINVAL;
}

static int shmctl_internal_amd64(int id, int cmd, guest_addr_t ptr) {
    struct ipc_namespace *ns = ipc_ns_current();
    int cmd_base = cmd & ~IPC_64_;
    lock(&ns->shm_lock, 0);
    qword_t info_words[9];
    unsigned n_words;
    int info_err = shmctl_common(ns, id, cmd_base, info_words, &n_words);
    if (info_err != _ENOSYS) {
        unlock(&ns->shm_lock);
        qword_t words[9];
        for (unsigned i = 0; i < n_words; i++)
            words[i] = (qword_t) info_words[i];
        return n_words > 0 && user_write(ptr, words, n_words * sizeof(words[0])) ? _EFAULT : info_err;
    }
    bool by_place = cmd_base == SHM_STAT_ || cmd_base == SHM_STAT_ANY_;
    struct shm_segment *segment = by_place ? shm_segment_at(ns, id) : shm_segment_find_by_id(ns, id);
    if (segment == NULL) {
        unlock(&ns->shm_lock);
        return _EINVAL;
    }

    if (cmd_base == IPC_RMID_) {
        // Destroying is the owner's or creator's privilege, not everyone's.
        if (!ipc_owner_ok(segment->uid, segment->cuid)) {
            unlock(&ns->shm_lock);
            return _EPERM;
        }
        segment->removed = true;
        shm_segment_maybe_destroy(segment);
        unlock(&ns->shm_lock);
        return 0;
    }

    if (cmd_base == IPC_SET_) {
        // Changing ownership or mode: owner or creator only.
        if (!ipc_owner_ok(segment->uid, segment->cuid)) {
            unlock(&ns->shm_lock);
            return _EPERM;
        }
        struct shmid_ds_amd64_ info;
        unlock(&ns->shm_lock);
        if (ptr == 0)
            return _EFAULT;
        if (user_read(ptr, &info, sizeof(info)))
            return _EFAULT;
        lock(&ns->shm_lock, 0);
        segment = shm_segment_find_by_id(ns, id);
        if (segment == NULL) {
            unlock(&ns->shm_lock);
            return _EINVAL;
        }
        int set_err = shmctl_ipc_set(segment, info.shm_perm.uid, info.shm_perm.gid, info.shm_perm.mode);
        unlock(&ns->shm_lock);
        return set_err;
    }

    if (cmd_base == IPC_STAT_ || by_place) {
        // Read permission (Linux's shmctl_stat), but for SHM_STAT_ANY.
        if (cmd_base != SHM_STAT_ANY_ && !ipc_access_ok(segment->uid, segment->gid, segment->cuid, segment->cgid,
                           segment->mode, 4)) {
            unlock(&ns->shm_lock);
            return _EACCES;
        }
        struct shmid_ds_amd64_ info = {
            .shm_segsz = segment->size,
            .shm_atime = segment->atime,
            .shm_dtime = segment->dtime,
            .shm_ctime = segment->ctime,
            .shm_cpid = current_pid_shown(segment->cpid),
            .shm_lpid = current_pid_shown(segment->lpid),
            .shm_nattch = segment->nattch,
        };
        shmctl_fill_ipc_perm_amd64(&info.shm_perm, segment);
        int found = by_place ? segment->id : 0;
        unlock(&ns->shm_lock);
        if (ptr == 0)
            return _EFAULT;
        if (current->abi == GUEST_ABI_PPC64) {
            struct shmid_ds_ppc64_ ppc = {
                .shm_perm = info.shm_perm,
                .shm_atime = info.shm_atime,
                .shm_dtime = info.shm_dtime,
                .shm_ctime = info.shm_ctime,
                .shm_segsz = info.shm_segsz,
                .shm_cpid = info.shm_cpid,
                .shm_lpid = info.shm_lpid,
                .shm_nattch = info.shm_nattch,
            };
            return user_write(ptr, &ppc, sizeof(ppc)) ? _EFAULT : found;
        }
        if (user_write(ptr, &info, sizeof(info)))
            return _EFAULT;
        return found;
    }

    unlock(&ns->shm_lock);
    return _EINVAL;
}

// The namespace is going: every segment in it is removed, as IPC_RMID would
// remove it -- destroyed now if nothing has it attached, and on its last
// detach otherwise (Linux's shm_exit_ns).
void shm_ns_teardown(struct ipc_namespace *ns) {
    lock(&ns->shm_lock, 0);
    struct shm_segment *segment, *tmp;
    list_for_each_entry_safe(&ns->shm_segments, segment, tmp, shm_segments) {
        segment->removed = true;
        shm_segment_maybe_destroy(segment);
    }
    unlock(&ns->shm_lock);
}

void proc_sysvipc_show_shm(struct proc_data *buf) {
    struct ipc_namespace *ns = ipc_ns_current();
    // (a size is wider where a long is)
    const int w = task_is_64bit(current) ? 21 : 10;
    proc_printf(buf, "       key      shmid perms %*s  cpid  lpid nattch   uid   gid  cuid  cgid"
                "      atime      dtime      ctime %*s %*s\n", w, "size", w, "rss", w, "swap");
    lock(&ns->shm_lock, 0);
    struct shm_segment *s;
    list_for_each_entry(&ns->shm_segments, s, shm_segments) {
        proc_printf(buf, "%10d %10d  %4o %*llu %5u %5u  %5u %5u %5u %5u %5u %10llu %10llu %10llu %*llu %*llu\n",
                    s->removed ? IPC_PRIVATE_ : (int) s->key, s->id, shm_mode_shown(s), w, (unsigned long long) s->size,
                    (unsigned) current_pid_shown(s->cpid), (unsigned) current_pid_shown(s->lpid), s->nattch,
                    current_uid_shown(s->uid), current_gid_shown(s->gid),
                    current_uid_shown(s->cuid), current_gid_shown(s->cgid),
                    (unsigned long long) s->atime, (unsigned long long) s->dtime, (unsigned long long) s->ctime,
                    w, (unsigned long long) shm_resident(s), w, 0ULL);
    }
    unlock(&ns->shm_lock);
}

// ---- checkpoint (kernel/sysvipc.h) -----------------------------------------
//
// Everything else is stopped while these run, so an id found stays found.

bool shm_ckpt_nth(struct ipc_namespace *ns, unsigned n, struct shm_ckpt *out, uintptr_t *shared_key) {
    bool found = false;
    lock(&ns->shm_lock, 0);
    struct shm_segment *s;
    list_for_each_entry(&ns->shm_segments, s, shm_segments) {
        if (n-- != 0)
            continue;
        *out = (struct shm_ckpt) {
            .ns = ns->inode, .id = s->id, .key = s->key, .size = s->size, .mode = s->mode,
            .uid = s->uid, .gid = s->gid, .cuid = s->cuid, .cgid = s->cgid,
            .cpid = s->cpid, .lpid = s->lpid,
            .atime = s->atime, .dtime = s->dtime, .ctime = s->ctime,
            .removed = s->removed, .locked = s->locked, .orphan = s->orphan,
        };
        *shared_key = (uintptr_t) s;
        found = true;
        break;
    }
    unlock(&ns->shm_lock);
    return found;
}

uint64_t shm_ckpt_length(const struct shm_ckpt *s) {
    return (uint64_t) PAGE_ROUND_UP(s->size) * PAGE_SIZE;
}

static struct shm_segment *shm_ckpt_find(struct ipc_namespace *ns, int id) {
    if (ns == NULL)
        return NULL;
    lock(&ns->shm_lock, 0);
    struct shm_segment *s = shm_segment_find_by_id(ns, id);
    unlock(&ns->shm_lock);
    return s;
}

ssize_t shm_ckpt_io(struct ipc_namespace *ns, int id, void *buf, size_t len, uint64_t off, bool write) {
    struct shm_segment *s = shm_ckpt_find(ns, id);
    if (s == NULL)
        return _EINVAL;
    ssize_t n = write ? pwrite(s->fd, buf, len, (off_t) off)
                      : pread(s->fd, buf, len, (off_t) off);
    return n < 0 ? errno_map() : n;
}

int shm_ckpt_new(const struct shm_ckpt *c) {
    if (c->size == 0 || c->size > SIZE_MAX / 2)
        return _EINVAL;
    struct ipc_namespace *ns = ckpt_ns_ipc(c->ns);
    if (ns == NULL)
        return _EINVAL;
    struct shm_segment *segment = calloc(1, sizeof(*segment));
    if (segment == NULL)
        return _ENOMEM;
    size_t length = (size_t) shm_ckpt_length(c);
    int fd = shm_backing_create(length);
    if (fd < 0) {
        int err = errno_map();
        free(segment);
        return err;
    }
    *segment = (struct shm_segment) {
        .key = c->key, .ns = ns, .id = c->id,
        .size = (size_t) c->size, .alloc_size = length,
        .pages = PAGE_ROUND_UP(c->size), .fd = fd,
        .mode = (mode_t_) c->mode, .uid = c->uid, .gid = c->gid,
        .cuid = c->cuid, .cgid = c->cgid, .cpid = c->cpid, .lpid = c->lpid,
        .atime = (time_t_) c->atime, .dtime = (time_t_) c->dtime,
        .ctime = (time_t_) c->ctime, .removed = c->removed != 0, .locked = c->locked != 0,
        .orphan = c->orphan != 0,
    };
    list_init(&segment->shm_segments);
    lock(&ns->shm_lock, 0);
    list_add_tail(&ns->shm_segments, &segment->shm_segments);
    if (ns->shm_next_id <= c->id)
        ns->shm_next_id = c->id + 1;
    ipc_ns_hold(ns);
    unlock(&ns->shm_lock);
    return 0;
}

int shm_ckpt_map(struct ipc_namespace *ns, int id, struct mem *mem, page_t start, pages_t pages,
        uint64_t offset, unsigned flags) {
    struct shm_segment *s = shm_ckpt_find(ns, id);
    if (s == NULL || offset > s->alloc_size ||
            (uint64_t) pages * PAGE_SIZE > s->alloc_size - offset)
        return _EINVAL;
    // From the segment's start, as shmat maps it, so that a page's offset is
    // its place in the segment (mem_shared_page_id).
    size_t length = (size_t) offset + (size_t) pages * PAGE_SIZE;
    void *mapping = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, s->fd, 0);
    int err = pt_map(mem, start, pages, mapping, (size_t) offset, flags);
    if (err < 0) {
        if (mapping != MAP_FAILED)
            munmap(mapping, length);
        return err;
    }
    shm_mark_data(mem_pt(mem, start)->data, s);
    return 0;
}

unsigned shm_ckpt_regions(struct mm *mm, struct shm_ckpt_region *out, unsigned max) {
    unsigned n = 0;
    struct shm_region *region;
    list_for_each_entry(&mm->shm_regions, region, mm_regions) {
        if (n < max)
            out[n] = (struct shm_ckpt_region) {
                .addr = region->addr, .pages = region->pages,
                .ns = region->segment->ns->inode, .id = region->segment->id,
            };
        n++;
    }
    return n;
}

int shm_ckpt_region_new(struct mm *mm, const struct shm_ckpt_region *r) {
    struct shm_segment *s = shm_ckpt_find(ckpt_ns_ipc(r->ns), r->id);
    if (s == NULL)
        return _EINVAL;
    struct shm_region *region = malloc(sizeof(*region));
    if (region == NULL)
        return _ENOMEM;
    *region = (struct shm_region) {
        .segment = s, .addr = (guest_addr_t) r->addr, .pages = (pages_t) r->pages,
    };
    list_init(&region->mm_regions);
    list_add_tail(&mm->shm_regions, &region->mm_regions);
    lock(&s->ns->shm_lock, 0);
    s->nattch++;
    unlock(&s->ns->shm_lock);
    return 0;
}

void shm_ckpt_discard(void) {
    shm_ns_teardown(&init_ipc_ns);
}

int sysv_ckpt_save(struct ipc_namespace *const *nss, unsigned n, char **data, size_t *size) {
    struct ckpt_blob b = {0};
    for (unsigned i = 0; i < n; i++) {
        const uint64_t inode = nss[i]->inode;
        ckpt_blob_put(&b, &inode, sizeof(inode));
        sem_ckpt_save(nss[i], &b);
        msg_ckpt_save(nss[i], &b);
    }
    if (b.failed) {
        free(b.buf);
        return _ENOMEM;
    }
    *data = b.buf;
    *size = b.len;
    return 0;
}

int sysv_ckpt_restore(const char *data, size_t size, struct tgroup *(*group_of)(void *, uint32_t), void *ctx) {
    struct ckpt_blob_rd r = {.p = data, .left = size};
    int err = 0;
    while (err == 0 && !r.bad && r.left != 0) {
        uint64_t inode = 0;
        ckpt_blob_get(&r, &inode, sizeof(inode));
        struct ipc_namespace *ns = ckpt_ns_ipc(inode);
        if (r.bad || ns == NULL)
            return _EINVAL;
        err = sem_ckpt_restore(ns, &r, group_of, ctx);
        if (err == 0)
            err = msg_ckpt_restore(ns, &r);
    }
    return err;
}

void sysv_ckpt_discard(void) {
    sem_ns_teardown(&init_ipc_ns);
    msg_ns_teardown(&init_ipc_ns);
}

void ipc_mm_init(struct mm *mm) {
    list_init(&mm->shm_regions);
}

void ipc_mm_copy(struct mm *dst, struct mm *src) {
    struct shm_region *region;
    list_for_each_entry(&src->shm_regions, region, mm_regions) {
        // Not attached in the child (MADV_DONTFORK).
        page_t start = PAGE(region->addr), end = start + region->pages;
        if (mem_next_mapped_or_reserved(&dst->mem, start, end) >= end)
            continue;
        struct shm_region *copy = malloc(sizeof(*copy));
        if (copy == NULL)
            continue;
        *copy = (struct shm_region) {
            .segment = region->segment,
            .addr = region->addr,
            .pages = region->pages,
        };
        list_init(&copy->mm_regions);
        list_add_tail(&dst->shm_regions, &copy->mm_regions);

        lock(&copy->segment->ns->shm_lock, 0);
        copy->segment->nattch++;
        unlock(&copy->segment->ns->shm_lock);
    }
}

void ipc_mm_release(struct mm *mm) {
    struct shm_region *region, *tmp;
    list_for_each_entry_safe(&mm->shm_regions, region, tmp, mm_regions) {
        guest_addr_t addr = region->addr;
        shmdt_internal(mm, addr, current ? current->tgid : 0, true);
    }
}

static int_t sys_ipc_common(uint_t call, int_t first, int_t second, guest_addr_t third,
        guest_addr_t ptr, int_t fifth) {
    STRACE("ipc(%u, %d, %d, %#llx, %#llx, %d)", call, first, second,
            (unsigned long long) third, (unsigned long long) ptr, fifth);
    use(fifth);

    uint_t version = call >> 16;
    uint_t op = call & 0xffff;
    use(version);

    switch (op) {
        case IPCOP_SEMGET_:
            return sys_semget_guest((dword_t) first, second, (int_t) third);
        case IPCOP_SEMOP_:
            return sys_semop_guest(first, ptr, (uint_t) second);
        case IPCOP_SEMTIMEDOP_:
            // Through uint_t first: `fifth` is int_t (signed 32-bit) but for
            // SEMTIMEDOP it carries the TIMESPEC POINTER, and a 32-bit guest
            // address with bit 31 set sign-extended into 0xffffffff_xxxxxxxx,
            // which user_get then refused. semtimedop returned EFAULT for any
            // timeout living in the upper 2 GiB of an i386 address space.
            return sys_semtimedop_guest(first, ptr, (uint_t) second,
                                        (guest_addr_t) (uint_t) fifth);
        case IPCOP_SEMCTL_: {
            // The semun union is passed indirectly: ptr points at it.
            addr_t arg;
            if (user_read(ptr, &arg, sizeof(arg)))
                return _EFAULT;
            return sys_semctl_guest(first, second, (int_t) third, arg);
        }
        case IPCOP_MSGGET_:
            return sys_msgget_guest((dword_t) first, second);
        case IPCOP_MSGSND_:
            return sys_msgsnd_guest(first, ptr, (qword_t) (dword_t) second, (int_t) third);
        case IPCOP_MSGRCV_: {
            if (version == 1)
                return sys_msgrcv_guest(first, ptr, (qword_t) (sqword_t) (int_t) second,
                                        (sqword_t) fifth, (int_t) third);
            // Old-style: ptr points at struct ipc_kludge { msgp; msgtyp; }.
            struct { addr_t msgp; sdword_t msgtyp; } kludge;
            if (user_read(ptr, &kludge, sizeof(kludge)))
                return _EFAULT;
            return sys_msgrcv_guest(first, kludge.msgp, (qword_t) (sqword_t) (int_t) second,
                                    (sqword_t) kludge.msgtyp, (int_t) third);
        }
        case IPCOP_MSGCTL_:
            return sys_msgctl_guest(first, second, ptr);
        case IPCOP_SHMGET_:
            return shmget_internal((dword_t) first, (size_t) second, (int_t) third);
        case IPCOP_SHMAT_: {
            guest_addr_t out_addr = shmat_internal(first, ptr, second);
            if (IS_ERR((void *) (uintptr_t) out_addr))
                return (int_t) PTR_ERR((void *) (uintptr_t) out_addr);
            if (current->abi == GUEST_ABI_AMD64) {
                if (user_put((guest_addr_t) third, out_addr))
                    return _EFAULT;
            } else {
                addr_t out_addr_i386 = (addr_t) out_addr;
                if (user_put((guest_addr_t) third, out_addr_i386))
                    return _EFAULT;
            }
            return 0;
        }
        case IPCOP_SHMDT_:
            return shmdt_internal(current->mm, ptr, current->tgid, false);
        case IPCOP_SHMCTL_:
            if (current->abi == GUEST_ABI_AMD64)
                return shmctl_internal_amd64(first, second, ptr);
            return shmctl_internal_i386(first, second, (addr_t) ptr);
        default:
            return _ENOSYS;
    }
}

int_t sys_ipc(uint_t call, int_t first, int_t second, addr_t third, addr_t ptr, int_t fifth) {
    return sys_ipc_common(call, first, second, third, ptr, fifth);
}

int_t sys_shmget(dword_t key, dword_t size, dword_t shmflg) {
    return shmget_internal(key, size, shmflg);
}

int_t sys_shmget_guest(dword_t key, qword_t size, dword_t shmflg) {
    return shmget_internal(key, (size_t) size, shmflg);
}

addr_t sys_shmat(int_t shmid, addr_t shmaddr, int_t shmflg) {
    guest_addr_t result = shmat_internal(shmid, shmaddr, shmflg);
    return (addr_t) result;
}

guest_addr_t sys_shmat_guest(int_t shmid, guest_addr_t shmaddr, int_t shmflg) {
    return shmat_internal(shmid, shmaddr, shmflg);
}

int_t sys_shmdt(addr_t shmaddr) {
    return shmdt_internal(current->mm, shmaddr, current->tgid, false);
}

int_t sys_shmdt_guest(guest_addr_t shmaddr) {
    return shmdt_internal(current->mm, shmaddr, current->tgid, false);
}

int_t sys_shmctl(int_t shmid, int_t cmd, addr_t buf) {
    return shmctl_internal_i386(shmid, cmd, buf);
}

int_t sys_shmctl_guest(int_t shmid, int_t cmd, guest_addr_t buf) {
    return shmctl_internal_amd64(shmid, cmd, buf);
}
