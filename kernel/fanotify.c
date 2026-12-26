// fanotify: marks on files, mounts and filesystems, the events they ask for,
// and the questions a listener answers before a file is opened or read.
//
// A mark is on a number, not a name: a file's inode number and the mount its
// storage is on, the ID of the mount a file is reached through, or that of the
// filesystem's own mount. An event finds the marks that ask for it by those,
// and each group that has one gets it, first the ones that may refuse.
//
// What Linux 6.18 does was measured, not read: tests/manual/fanotify_events.c
// has it. Where a listener gets a descriptor, Linux keeps the file with the
// event. Here an event keeps the file's number and the name it had, and opens
// it when the event is read, or just before its last name goes
// (fanotify_going): a queue holds 16384 events, and an app far fewer files.
#include <string.h>
#include "kernel/calls.h"
#include "kernel/fs.h"
#include "kernel/anonfd_ckpt.h"
#include "kernel/checkpoint.h"
#include "kernel/fanotify.h"
#include "kernel/notify.h"
#include "kernel/pid_ns.h"
#include "kernel/signal.h"
#include "fs/dev.h"
#include "fs/fd.h"
#include "fs/file_handle.h"
#include "fs/inode.h"
#include "fs/path.h"
#include "fs/poll.h"
#include "fs/proc.h"

// fanotify_init
#define FAN_CLOEXEC_ 0x1
#define FAN_NONBLOCK_ 0x2
#define FAN_CLASS_CONTENT_ 0x4
#define FAN_CLASS_PRE_CONTENT_ 0x8
#define FAN_CLASS_ 0xc
#define FAN_UNLIMITED_QUEUE_ 0x10
#define FAN_UNLIMITED_MARKS_ 0x20
#define FAN_ENABLE_AUDIT_ 0x40
#define FAN_REPORT_PIDFD_ 0x80
#define FAN_REPORT_TID_ 0x100
#define FAN_REPORT_FID_ 0x200
#define FAN_REPORT_DIR_FID_ 0x400
#define FAN_REPORT_NAME_ 0x800
#define FAN_REPORT_TARGET_FID_ 0x1000
#define FAN_REPORT_FD_ERROR_ 0x2000
#define FAN_FID_BITS_ 0x1e00
#define FAN_INIT_FLAGS_ 0x3fff
// What a caller without CAP_SYS_ADMIN may not have.
#define FAN_ADMIN_FLAGS_ (FAN_CLASS_ | FAN_REPORT_TID_ | FAN_REPORT_PIDFD_ | FAN_REPORT_FD_ERROR_ | \
        FAN_UNLIMITED_QUEUE_ | FAN_UNLIMITED_MARKS_)
#define O_DSYNC_ 0x1000
#define O_NOATIME_ 0x40000
#define O_SYNC_ 0x101000
#define FAN_EVENT_OPEN_FLAGS_ (O_ACCMODE_ | O_APPEND_ | O_NONBLOCK_ | O_SYNC_ | O_CLOEXEC_ | \
        O_LARGEFILE_ | O_NOATIME_)

// fanotify_mark
#define FAN_MARK_ADD_ 0x1
#define FAN_MARK_REMOVE_ 0x2
#define FAN_MARK_DONT_FOLLOW_ 0x4
#define FAN_MARK_ONLYDIR_ 0x8
#define FAN_MARK_MOUNT_ 0x10
#define FAN_MARK_IGNORED_MASK_ 0x20
#define FAN_MARK_IGNORED_SURV_MODIFY_ 0x40
#define FAN_MARK_FLUSH_ 0x80
#define FAN_MARK_FILESYSTEM_ 0x100
#define FAN_MARK_EVICTABLE_ 0x200
#define FAN_MARK_IGNORE_ 0x400
#define FAN_MARK_FLAGS_ 0x7ff

#define FAN_PERM_ (FAN_OPEN_PERM_ | FAN_ACCESS_PERM_ | FAN_OPEN_EXEC_PERM_)
// Events a descriptor of the file can go with.
#define FAN_FD_EVENTS_ (FAN_ACCESS_ | FAN_MODIFY_ | FAN_CLOSE_WRITE_ | FAN_CLOSE_NOWRITE_ | \
        FAN_OPEN_ | FAN_OPEN_EXEC_ | FAN_PERM_)
// Events of a directory: a name in it came, went or changed.
#define FAN_DIRENT_ (FAN_CREATE_ | FAN_DELETE_ | FAN_MOVED_FROM_ | FAN_MOVED_TO_ | FAN_RENAME_)
#define FAN_EVENT_FLAGS_ (FAN_ONDIR_ | FAN_EVENT_ON_CHILD_)
#define FAN_ALL_EVENTS_ (FAN_FD_EVENTS_ | FAN_DIRENT_ | FAN_ATTRIB_ | FAN_DELETE_SELF_ | \
        FAN_MOVE_SELF_ | FAN_FS_ERROR_)

// A listener's answer
#define FAN_ALLOW_ 1
#define FAN_DENY_ 2
#define FAN_AUDIT_ 0x10
#define FAN_INFO_ 0x20

// What goes with an event
#define FAN_INFO_FID_ 1
#define FAN_INFO_DFID_NAME_ 2
#define FAN_INFO_DFID_ 3
#define FAN_INFO_PIDFD_ 4
#define FAN_INFO_OLD_DFID_NAME_ 10
#define FAN_INFO_NEW_DFID_NAME_ 12

struct fan_metadata {
    uint32_t event_len;
    uint8_t vers;
    uint8_t reserved;
    uint16_t metadata_len;
    uint64_t mask;
    int32_t fd;
    int32_t pid;
};
struct fan_info_head {
    uint8_t type;
    uint8_t pad;
    uint16_t len;
};

enum fan_mark_type { FAN_ON_INODE, FAN_ON_MOUNT, FAN_ON_FS };

struct fan_mark {
    struct fan_group *group;
    enum fan_mark_type type;
    int mnt;                // the filesystem's own mount; for FAN_ON_MOUNT, that mount
    uint64_t ino;           // FAN_ON_INODE
    uint32_t mask;
    uint32_t ignored;
    bool survives_modify;   // `ignored` does
    bool evictable;         // kept for fdinfo: nothing here evicts one
    bool ignore_flags;      // `ignored` has flags of its own (FAN_MARK_IGNORE)
    dev_t_ dev;
    struct file_handle_ handle;
    struct list on_group;
    struct list hashed;
};

struct fan_record {
    uint8_t type;
    struct file_handle_ handle;
    char *name;             // or NULL
};

struct fan_event {
    struct list list;
    struct list like;       // with others of its bucket, while it is queued
    struct fan_group *group;
    uint64_t id;
    uint32_t mask;
    pid_t_ pid;
    // With FID groups: the records, all of one filesystem.
    uint64_t fsid;
    unsigned nrecords;
    struct fan_record records[3];
    // With the others: the file.
    bool wants_fd;
    int mnt, seen;
    uint64_t ino;
    bool is_dir;
    char *path;
    struct fd *held;        // open already
    bool hold_failed;
    // A question. Its asker owns it and waits for `answered`.
    bool asks;
    bool read;              // so on its group's `asked`
    bool answered;
    bool abandoned;         // its asker is gone, and it is freed when answered
    int32_t fd;             // the number it was read with, or -1
    uint32_t answer;
};

// An event is one with the last like it, if that is among the last so many of
// its bucket: Linux's numbers.
#define FAN_MERGE_BUCKETS 128
#define FAN_MERGE_WITHIN 128

struct fan_group {
    struct fd *fd;
    uint64_t id;
    uint32_t flags;
    uint32_t event_flags;
    bool unprivileged;
    uid_t_ uid;
    unsigned nmarks;
    struct list marks;
    struct list events;
    struct list like[FAN_MERGE_BUCKETS];    // the same, by what they are of
    struct list asked;      // questions read and not answered
    unsigned queued;
    bool overflowed;
    cond_t readable;
    struct list all;
};

// One lock for all of it. A leaf: nothing is opened, looked up or closed under
// it, for that can take mounts_lock, which fanotify_mount_gone has when it asks
// for this one.
static lock_t fan_lock = LOCK_INITIALIZER_NAMED("fanotify");
static cond_t fan_answered = COND_INITIALIZER;
// Those that may refuse first, and the oldest first among equals.
static struct list fan_groups = LIST_INITIALIZER(fan_groups);
static uint64_t fan_next_id = 1;
#define FAN_HASH_SIZE 256
static struct list fan_hash[FAN_HASH_SIZE];

// The mounts and filesystems marks are on, so that what happens anywhere else
// costs a look at a short list. `named`: how many of the marks may need to know
// a file's directory.
struct fan_place {
    int mnt;
    unsigned marks, named;
    struct list list;
};
static struct list fan_places = LIST_INITIALIZER(fan_places);
// Events in queues that are to open a file by its name.
static _Atomic unsigned fan_unopened;

_Atomic unsigned fanotify_marks, fanotify_asking;
// The same, and what those two say but while a restore is on.
static unsigned fan_marks, fan_asking;
static bool fan_paused;

static void fan_publish(void) {
    atomic_store_explicit(&fanotify_marks, fan_paused ? 0 : fan_marks, memory_order_relaxed);
    atomic_store_explicit(&fanotify_asking, fan_paused ? 0 : fan_asking, memory_order_relaxed);
}

void fanotify_pause(bool pause) {
    lock(&fan_lock, 0);
    fan_paused = pause;
    fan_publish();
    unlock(&fan_lock);
}

static struct fd_ops fanotify_ops;

static unsigned fan_class(const struct fan_group *g) {
    return g->flags & FAN_CLASS_;
}

// ---- marks -----------------------------------------------------------------

static struct list *fan_bucket(enum fan_mark_type type, int mnt, uint64_t ino) {
    struct list *bucket = &fan_hash[(ino * 31 + (unsigned) mnt * 7 + type) % FAN_HASH_SIZE];
    if (list_null(bucket))
        list_init(bucket);
    return bucket;
}

static struct fan_mark *fan_mark_find(struct fan_group *g, enum fan_mark_type type, int mnt, uint64_t ino) {
    struct fan_mark *m;
    list_for_each_entry(fan_bucket(type, mnt, ino), m, hashed) {
        if (m->group == g && m->type == type && m->mnt == mnt && m->ino == ino)
            return m;
    }
    return NULL;
}

static struct fan_place *fan_place_find(int mnt) {
    struct fan_place *p;
    list_for_each_entry(&fan_places, p, list) {
        if (p->mnt == mnt)
            return p;
    }
    return NULL;
}

static bool fan_mark_named(const struct fan_mark *m) {
    return ((m->mask | m->ignored) & FAN_EVENT_ON_CHILD_) || (m->group->flags & FAN_REPORT_DIR_FID_);
}

// Into the counts, or (before it changes, or goes) out of them.
static void fan_mark_count(struct fan_mark *m, bool in) {
    unsigned n = in ? 1 : -1u;
    struct fan_place *p = fan_place_find(m->mnt);
    p->marks += n;
    if (fan_mark_named(m))
        p->named += n;
    if (m->mask & FAN_PERM_)
        fan_asking += n;
    fan_marks += n;
    fan_publish();
    if (p->marks == 0) {
        list_remove(&p->list);
        free(p);
    }
}

static void fan_mark_change(struct fan_mark *m, uint32_t mask, uint32_t ignored) {
    // Its place stays while it is out of the counts.
    struct fan_place *p = fan_place_find(m->mnt);
    p->marks++;
    fan_mark_count(m, false);
    m->mask = mask;
    m->ignored = ignored;
    fan_mark_count(m, true);
    p->marks--;
}

// One that asks for nothing yet: fan_mark_change is to follow. NULL when out of
// memory.
static struct fan_mark *fan_mark_new(struct fan_group *g, enum fan_mark_type type, int mnt, uint64_t ino) {
    struct fan_mark *m = calloc(1, sizeof(*m));
    struct fan_place *p = fan_place_find(mnt);
    if (m != NULL && p == NULL && (p = calloc(1, sizeof(*p))) != NULL) {
        p->mnt = mnt;
        list_add(&fan_places, &p->list);
    }
    if (m == NULL || p == NULL) {
        free(m);
        return NULL;
    }
    m->group = g;
    m->type = type;
    m->mnt = mnt;
    m->ino = ino;
    list_add(&g->marks, &m->on_group);
    list_add_tail(fan_bucket(type, mnt, ino), &m->hashed);
    g->nmarks++;
    fan_mark_count(m, true);
    return m;
}

static void fan_mark_free(struct fan_mark *m) {
    fan_mark_count(m, false);
    list_remove(&m->on_group);
    list_remove(&m->hashed);
    m->group->nmarks--;
    free(m);
}

// ---- events ----------------------------------------------------------------

static void fan_event_free(struct fan_event *e) {
    for (unsigned i = 0; i < e->nrecords; i++)
        free(e->records[i].name);
    free(e->path);
    free(e);
}

static size_t fan_record_len(const struct fan_record *r) {
    size_t len = sizeof(struct fan_info_head) + sizeof(uint64_t) + offsetof(struct file_handle_, id) + r->handle.bytes;
    if (r->name != NULL)
        len += strlen(r->name) + 1;
    return (len + 3) & ~(size_t) 3;
}

static size_t fan_event_len(const struct fan_group *g, const struct fan_event *e) {
    size_t len = sizeof(struct fan_metadata);
    for (unsigned i = 0; i < e->nrecords; i++)
        len += fan_record_len(&e->records[i]);
    if (g->flags & FAN_REPORT_PIDFD_)
        len += sizeof(struct fan_info_head) + sizeof(int32_t);
    return len;
}

static bool fan_same_name(const char *a, const char *b) {
    return a == b || (a != NULL && b != NULL && strcmp(a, b) == 0);
}

// One event of the two, on Linux: the same file, or names, and the same doer.
static bool fan_event_same(const struct fan_event *a, const struct fan_event *b) {
    if (a->asks || b->asks || a->pid != b->pid || a->nrecords != b->nrecords || a->wants_fd != b->wants_fd ||
            ((a->mask ^ b->mask) & FAN_ONDIR_) || (a->mask & FAN_Q_OVERFLOW_))
        return false;
    if (a->wants_fd)
        return a->mnt == b->mnt && a->seen == b->seen && a->ino == b->ino;
    if (a->fsid != b->fsid)
        return false;
    for (unsigned i = 0; i < a->nrecords; i++) {
        const struct fan_record *x = &a->records[i], *y = &b->records[i];
        if (x->type != y->type || memcmp(&x->handle, &y->handle, sizeof(x->handle)) != 0 ||
                !fan_same_name(x->name, y->name))
            return false;
    }
    return true;
}

static bool fan_event_unopened(const struct fan_event *e) {
    return e->wants_fd && e->held == NULL;
}

static void fan_dequeue(struct fan_group *g, struct fan_event *e) {
    list_remove(&e->list);
    list_remove(&e->like);
    g->queued--;
    if (fan_event_unopened(e))
        fan_unopened--;
    // The overflow has been told, and the next is another.
    if (e->mask & FAN_Q_OVERFLOW_)
        g->overflowed = false;
}

static struct list *fan_like(struct fan_group *g, const struct fan_event *e) {
    uint64_t hash = e->ino;
    for (unsigned i = 0; i < e->nrecords; i++) {
        const struct fan_record *r = &e->records[i];
        for (unsigned b = 0; b < r->handle.bytes; b++)
            hash = hash * 31 + r->handle.id[b];
        for (const char *c = r->name; c != NULL && *c != '\0'; c++)
            hash = hash * 31 + (unsigned char) *c;
    }
    return &g->like[(hash * 0x9e3779b97f4a7c15u) >> 57];
}

// Takes `e`, which is freed when it is not queued: merged into one that waits,
// or, for want of room, lost. A question there is no room for is not asked.
static bool fan_enqueue(struct fan_group *g, struct fan_event *e) {
    if (!e->asks) {
        unsigned looked = 0;
        struct list *like = fan_like(g, e);
        for (struct list *l = like->prev; l != like && looked < FAN_MERGE_WITHIN; l = l->prev, looked++) {
            struct fan_event *old = list_entry(l, struct fan_event, like);
            if (fan_event_same(old, e)) {
                old->mask |= e->mask;
                fan_event_free(e);
                return false;
            }
        }
    }
    bool kept = true;
    if (g->queued >= FANOTIFY_MAX_QUEUED_EVENTS && !(g->flags & FAN_UNLIMITED_QUEUE_)) {
        bool asks = e->asks;
        fan_event_free(e);
        if (asks || g->overflowed)
            return false;
        e = calloc(1, sizeof(*e));
        if (e == NULL)
            return false;
        kept = false;
        e->mask = FAN_Q_OVERFLOW_;
        g->overflowed = true;
    }
    e->group = g;
    e->id = fan_next_id++;
    list_add_tail(&g->events, &e->list);
    list_add_tail(fan_like(g, e), &e->like);
    g->queued++;
    if (fan_event_unopened(e))
        fan_unopened++;
    notify(&g->readable);
    return kept;
}

// ---- telling ---------------------------------------------------------------

// Something that happened.
struct fan_note {
    uint32_t mask;          // with FAN_ONDIR_
    struct mount *mount;    // the filesystem's own; the caller holds it
    int seen;               // the mount it was reached through, for that one's
                            // marks, or 0 when it was not by an open file
    struct fd *fd;          // that file, or NULL: no descriptor can go with it
    uint64_t ino;           // what it happened to
    uint64_t self;          // whose marks are asked: that, or the directory
    bool renames;
    uint64_t new_dir;       // with `renames`, whose marks are asked too
    const char *new_name;
    bool named;             // it happened to a name in a directory
    // `dir` and `name`, and `path` for an open file, are looked up when first
    // wanted.
    bool looked_up;
    bool has_dir;
    uint64_t dir;
    const char *name;
    uint64_t fsid;
    bool unlinked;          // `path` is not its any more
    char path[MAX_PATH];    // from the real root
    char on_mount[MAX_PATH];
};

static bool fan_dirent(const struct fan_note *n) {
    return (n->mask & FAN_DIRENT_) != 0;
}

// The directory n->on_mount is in, and its name there. A filesystem's root is
// in none.
static void fan_find_dir(struct fan_note *n) {
    char *slash = strrchr(n->on_mount, '/');
    if (slash == NULL)
        return;
    struct statbuf stat;
    *slash = '\0';
    n->has_dir = mount_stat_known(n->mount, n->on_mount, &stat) >= 0;
    n->dir = stat.inode;
    *slash = '/';
    n->name = slash + 1;
}

static void fan_look_up(struct fan_note *n) {
    n->looked_up = true;
    n->fsid = mount_dev(n->mount);
    if (n->fd == NULL)
        return;
    n->unlinked = true;
    if (generic_getpath(n->fd, n->path) < 0)
        n->path[0] = '\0';
    struct mount *mount = notify_resolve(n->path, n->on_mount);
    if (mount == NULL)
        return;
    if (mount == n->mount) {
        struct statbuf stat;
        n->unlinked = mount_stat_known(mount, n->on_mount, &stat) < 0 || stat.inode != n->ino;
        fan_find_dir(n);
    }
    mount_release(mount);
}

static bool fan_applies(uint32_t mask, bool ondir, bool to_child) {
    return (!ondir || (mask & FAN_ONDIR_)) && (!to_child || (mask & FAN_EVENT_ON_CHILD_));
}

// The events of `n` this group is told, 0 for none. *old_side and *new_side: a
// rename's directories that it watches.
static uint32_t fan_wanted(struct fan_group *g, struct fan_note *n, bool *old_side, bool *new_side) {
    bool fids = (g->flags & FAN_FID_BITS_) != 0;
    bool ondir = (n->mask & FAN_ONDIR_) != 0;
    if (!fids && n->fd == NULL)
        return 0;
    // Only directories are told of, and this happened to none.
    if (fids && !(g->flags & FAN_REPORT_FID_) && !ondir && !n->named)
        return 0;

    struct fan_mark *marks[4] = {
        fan_mark_find(g, FAN_ON_INODE, n->mount->id, n->self),
        n->renames ? fan_mark_find(g, FAN_ON_INODE, n->mount->id, n->new_dir) :
            n->has_dir && !fan_dirent(n) ? fan_mark_find(g, FAN_ON_INODE, n->mount->id, n->dir) : NULL,
        n->seen != 0 ? fan_mark_find(g, FAN_ON_MOUNT, n->seen, 0) : NULL,
        fan_mark_find(g, FAN_ON_FS, n->mount->id, 0),
    };
    uint32_t asked = 0, ignored = 0;
    *old_side = *new_side = false;
    for (unsigned i = 0; i < array_size(marks); i++) {
        struct fan_mark *m = marks[i];
        if (m == NULL)
            continue;
        bool to_child = i == 1 && !n->renames;
        if ((n->mask & FAN_MODIFY_) && !m->survives_modify && m->ignored != 0)
            fan_mark_change(m, m->mask, 0);
        // The older way to ignore has no flags: directories' events always, and
        // children's when the mark is for them.
        uint32_t ignore = m->ignored;
        if (!m->ignore_flags)
            ignore |= FAN_ONDIR_ | (m->mask & FAN_EVENT_ON_CHILD_);
        if (fan_applies(ignore, ondir, to_child))
            ignored |= ignore & FAN_ALL_EVENTS_;
        if (!fan_applies(m->mask, ondir, to_child))
            continue;
        asked |= m->mask;
        if (i == 0 || i == 3)
            *old_side = true;
        if (i == 1 || i == 3)
            *new_side = true;
    }
    uint32_t wanted = n->mask & asked & ~ignored & FAN_ALL_EVENTS_;
    if (wanted != 0 && fids)
        wanted |= n->mask & FAN_ONDIR_;
    return wanted;
}

static bool fan_record(struct fan_event *e, struct fan_note *n, uint8_t type, uint64_t ino, const char *name) {
    struct fan_record *r = &e->records[e->nrecords];
    struct statbuf stat = {.inode = ino};
    r->type = type;
    file_handle_make(n->mount, &stat, true, &r->handle);
    r->name = name != NULL ? strdup(name) : NULL;
    e->nrecords++;
    return name == NULL || r->name != NULL;
}

// What goes with the event, which depends on what the group asked for. Linux's
// fanotify_alloc_event and copy_info_records_to_user.
static bool fan_describe(struct fan_group *g, struct fan_note *n, struct fan_event *e, bool old_side, bool new_side) {
    bool dirent = fan_dirent(n), ondir = (n->mask & FAN_ONDIR_) != 0;
    bool names = (g->flags & FAN_REPORT_NAME_) != 0;
    e->fsid = n->fsid;
    if (!(g->flags & FAN_REPORT_DIR_FID_) || (!dirent && !ondir && !n->has_dir)) {
        // The file's, or the directory's for what happened to a name in it.
        uint64_t ino = dirent && !(g->flags & FAN_REPORT_TARGET_FID_) ? n->dir : n->ino;
        return fan_record(e, n, FAN_INFO_FID_, ino, NULL);
    }
    bool file_too = dirent ? (g->flags & FAN_REPORT_TARGET_FID_) != 0 :
        (g->flags & FAN_REPORT_FID_) != 0 && !ondir;
    bool ok;
    if (n->renames) {
        ok = !old_side || fan_record(e, n, FAN_INFO_OLD_DFID_NAME_, n->dir, n->name);
        ok = (!new_side || fan_record(e, n, FAN_INFO_NEW_DFID_NAME_, n->new_dir, n->new_name)) && ok;
    } else if (!dirent && ondir) {
        // A directory itself, which is in itself by the name ".".
        ok = fan_record(e, n, names ? FAN_INFO_DFID_NAME_ : FAN_INFO_DFID_, n->ino, names ? "." : NULL);
    } else if (names) {
        ok = fan_record(e, n, FAN_INFO_DFID_NAME_, n->dir, n->name);
    } else {
        ok = fan_record(e, n, FAN_INFO_DFID_, n->dir, NULL);
    }
    return (!file_too || fan_record(e, n, FAN_INFO_FID_, n->ino, NULL)) && ok;
}

static struct fan_event *fan_event_new(struct fan_group *g, struct fan_note *n, uint32_t mask, bool old_side, bool new_side) {
    struct fan_event *e = calloc(1, sizeof(*e));
    if (e == NULL)
        return NULL;
    e->mask = mask;
    e->fd = -1;
    e->pid = current == NULL ? 0 : g->flags & FAN_REPORT_TID_ ? current->pid : current->tgid;
    bool ok;
    if (g->flags & FAN_FID_BITS_) {
        ok = fan_describe(g, n, e, old_side, new_side);
    } else {
        e->wants_fd = true;
        e->mnt = n->mount->id;
        e->seen = n->seen;
        e->ino = n->ino;
        e->is_dir = (n->mask & FAN_ONDIR_) != 0;
        e->path = strdup(n->path);
        ok = e->path != NULL;
    }
    if (!ok) {
        fan_event_free(e);
        return NULL;
    }
    return e;
}

// How the group has its descriptors opened.
static int fan_open_flags(const struct fan_group *g, bool is_dir) {
    int flags = (int) (g->event_flags & ~(O_CLOEXEC_ | O_LARGEFILE_));
    return is_dir ? flags & ~O_ACCMODE_ : flags;
}

static void fan_opened(struct fan_group *g, struct fd *fd) {
    fd->flags = (g->event_flags & ~O_CLOEXEC_);
    fd->internal = true;
}

// Wait for the asker's answer. Linux waits for it however many signals come,
// but one that kills.
static int fan_wait(struct fan_event *e) {
    bool was_blocked = current->io_block;
    current->io_block = true;
    int err = 0;
    while (!e->answered) {
        if (checkpoint_freeze_pending())
            err = _ERESTART_NOINTR;
        else if (signal_fatal_pending())
            err = _EINTR;
        if (err < 0)
            break;
        struct timespec slice = {.tv_sec = 1};
        wait_for_ignore_signals(&fan_answered, &fan_lock, &slice);
    }
    current->io_block = was_blocked;
    return err;
}

static struct fan_group *fan_group_after(unsigned class, uint64_t id) {
    struct fan_group *g;
    list_for_each_entry(&fan_groups, g, all) {
        if (fan_class(g) < class || (fan_class(g) == class && g->id > id))
            return g;
    }
    return NULL;
}

// Tell every group that wants to know, and wait for the answer of each that is
// to be asked. 0, or what the first that refuses said.
static int fan_tell(struct fan_note *n) {
    unsigned class = FAN_CLASS_;
    uint64_t id = 0;
    struct fd *spare = NULL;    // the unlinked file again, for an event to hold
    bool reopened = false;
    int err = 0;

    lock(&fan_lock, 0);
    struct fan_place *here = fan_place_find(n->mount->id);
    if (here == NULL && (n->seen == 0 || fan_place_find(n->seen) == NULL)) {
        unlock(&fan_lock);
        return 0;
    }
    bool look_up = n->fd != NULL && here != NULL && here->named != 0;
    struct fan_group *g;
    while (look_up || (g = fan_group_after(class, id)) != NULL) {
        bool old_side, new_side;
        uint32_t wanted = look_up ? 0 : fan_wanted(g, n, &old_side, &new_side);
        if (look_up || (wanted != 0 && !n->looked_up)) {
            unlock(&fan_lock);
            fan_look_up(n);
            look_up = false;
            lock(&fan_lock, 0);
            continue;
        }
        if (wanted == 0) {
            class = fan_class(g);
            id = g->id;
            continue;
        }
        // A file with no name left is opened again from the one at hand.
        struct fd *held = NULL;
        if (!(g->flags & FAN_FID_BITS_) && n->unlinked) {
            if (!reopened) {
                int flags = fan_open_flags(g, false);
                unlock(&fan_lock);
                spare = generic_reopen_pathless(n->fd, flags, false);
                lock(&fan_lock, 0);
                reopened = true;
                continue;
            }
            held = spare != NULL && !IS_ERR(spare) ? spare : NULL;
            spare = NULL;
            reopened = false;
        }
        class = fan_class(g);
        id = g->id;
        struct fan_event *e = NULL;
        if (held != NULL || (g->flags & FAN_FID_BITS_) || !n->unlinked)
            e = fan_event_new(g, n, wanted, old_side, new_side);
        bool asks = (wanted & FAN_PERM_) != 0;
        struct fd *reader = NULL;
        if (e != NULL) {
            if (held != NULL)
                fan_opened(g, held);
            e->held = held;
            e->asks = asks;
            if (fan_enqueue(g, e))
                held = NULL;
            else
                e = NULL;
            reader = fd_retain_if_live(g->fd);
        }
        if (reader != NULL || held != NULL) {
            unlock(&fan_lock);
            if (reader != NULL) {
                poll_wakeup(reader, POLL_READ);
                fd_close(reader);
            }
            if (held != NULL)
                fd_close(held);
            lock(&fan_lock, 0);
        }
        if (!asks || e == NULL)
            continue;

        // Its group may be gone by now, and has answered then.
        err = fan_wait(e);
        if (e->answered) {
            err = (e->answer & 3) != FAN_DENY_ ? 0 : e->answer >> 24 != 0 ? -(int) (e->answer >> 24) : _EPERM;
        } else if (e->read) {
            // Whoever read it may answer yet, to no one.
            e->abandoned = true;
            break;
        } else {
            fan_dequeue(e->group, e);
        }
        held = e->held;
        fan_event_free(e);
        if (held != NULL) {
            unlock(&fan_lock);
            fd_close(held);
            lock(&fan_lock, 0);
        }
        if (err < 0)
            break;
    }
    unlock(&fan_lock);
    if (spare != NULL && !IS_ERR(spare))
        fd_close(spare);
    return err;
}

// ---- what the rest of the kernel says ---------------------------------------

static bool fan_note_file(struct fan_note *n, struct fd *fd, uint32_t mask) {
    // An anonymous file -- a pipe, a socket, a group itself -- is on no
    // filesystem a mark can be on, and has no inode here.
    if (!fanotify_watching() || fd->inode == NULL || fd->mount == NULL || fd->internal ||
            (fd->flags & O_PATH_))
        return false;
    *n = (struct fan_note) {
        .mask = mask | (S_ISDIR(fd->type) ? FAN_ONDIR_ : 0),
        .mount = fd->mount,
        .seen = fd->mnt_id != 0 ? fd->mnt_id : fd->mount->id,
        // Only these are handed out: opening a FIFO or a device does something.
        .fd = S_ISREG(fd->type) || S_ISDIR(fd->type) ? fd : NULL,
        .ino = fd->inode->number,
        .self = fd->inode->number,
        .named = true,
    };
    return true;
}

void fanotify_file(struct fd *fd, uint32_t mask) {
    struct fan_note n;
    if (!fan_note_file(&n, fd, mask))
        return;
    if (n.fd == NULL) {
        // Told by its name, then, and with nothing to open.
        char path[MAX_PATH];
        if (generic_getpath(fd, path) == 0) {
            struct mount *mount = notify_resolve(path, n.on_mount);
            if (mount == n.mount)
                fan_find_dir(&n);
            if (mount != NULL)
                mount_release(mount);
        }
    }
    fan_tell(&n);
}

int fanotify_ask(struct fd *fd, uint32_t mask) {
    struct fan_note n;
    if (atomic_load_explicit(&fanotify_asking, memory_order_relaxed) == 0 || current == NULL ||
            !fan_note_file(&n, fd, mask) || n.fd == NULL)
        return 0;
    return fan_tell(&n);
}

// Something about the file at n->on_mount of n->mount, which `stat` is of.
static void fan_tell_named(struct fan_note *n, const struct statbuf *stat, uint32_t mask) {
    n->mask = mask | (S_ISDIR(stat->mode) ? FAN_ONDIR_ : 0);
    n->ino = stat->inode;
    n->named = true;
    // Asked of the directory's own marks when it is the directory it happened to.
    n->self = fan_dirent(n) ? n->dir : n->ino;
    if (!fan_dirent(n) || n->has_dir)
        fan_tell(n);
}

// Something about the file, whatever it is called.
static void fan_tell_unnamed(struct mount *mount, const struct statbuf *stat, uint32_t mask) {
    struct fan_note n = {
        .mount = mount,
        .mask = mask | (S_ISDIR(stat->mode) ? FAN_ONDIR_ : 0),
        .ino = stat->inode,
        .self = stat->inode,
    };
    fan_tell(&n);
}

void fanotify_path(const char *path, uint32_t mask) {
    if (!fanotify_watching())
        return;
    struct fan_note n = {0};
    struct statbuf stat;
    if ((n.mount = notify_resolve(path, n.on_mount)) == NULL)
        return;
    if (mount_stat_known(n.mount, n.on_mount, &stat) >= 0) {
        fan_find_dir(&n);
        fan_tell_named(&n, &stat, mask);
    }
    mount_release(n.mount);
}

void fanotify_created(const char *path, bool linked) {
    if (!fanotify_watching())
        return;
    struct fan_note n = {0};
    struct statbuf stat;
    if ((n.mount = notify_resolve(path, n.on_mount)) == NULL)
        return;
    if (mount_stat_known(n.mount, n.on_mount, &stat) >= 0) {
        if (linked)
            fan_tell_unnamed(n.mount, &stat, FAN_ATTRIB_);
        fan_find_dir(&n);
        fan_tell_named(&n, &stat, FAN_CREATE_);
    }
    mount_release(n.mount);
}

// A file is no more: its marks go with it.
static void fan_forget(int mnt, uint64_t ino) {
    lock(&fan_lock, 0);
    struct list *bucket = fan_bucket(FAN_ON_INODE, mnt, ino);
    struct fan_mark *m, *tmp;
    list_for_each_entry_safe(bucket, m, tmp, hashed) {
        if (m->type == FAN_ON_INODE && m->mnt == mnt && m->ino == ino)
            fan_mark_free(m);
    }
    unlock(&fan_lock);
}

void fanotify_inode_gone(struct mount *mount, uint64_t ino, bool is_dir) {
    if (!fanotify_watching())
        return;
    struct statbuf stat = {.inode = ino, .mode = is_dir ? S_IFDIR : S_IFREG};
    fan_tell_unnamed(mount, &stat, FAN_DELETE_SELF_);
    fan_forget(mount->id, ino);
}

void fanotify_mount_gone(int id) {
    if (!fanotify_watching())
        return;
    lock(&fan_lock, 0);
    struct fan_group *g;
    list_for_each_entry(&fan_groups, g, all) {
        struct fan_mark *m, *tmp;
        list_for_each_entry_safe(&g->marks, m, tmp, on_group) {
            if (m->mnt == id)
                fan_mark_free(m);
        }
    }
    unlock(&fan_lock);
}

// The file has one name fewer.
static void fan_tell_unlinked(struct mount *mount, const struct statbuf *stat, bool lives) {
    bool is_dir = S_ISDIR(stat->mode);
    if (!is_dir)
        fan_tell_unnamed(mount, stat, FAN_ATTRIB_);
    if (!lives)
        fanotify_inode_gone(mount, stat->inode, is_dir);
}

void fanotify_deleted(const char *path, const struct statbuf *stat, bool lives) {
    if (!fanotify_watching())
        return;
    struct fan_note n = {0};
    if ((n.mount = notify_resolve(path, n.on_mount)) == NULL)
        return;
    fan_tell_unlinked(n.mount, stat, lives);
    fan_find_dir(&n);
    fan_tell_named(&n, stat, FAN_DELETE_);
    mount_release(n.mount);
}

void fanotify_moved(const char *old_path, const char *new_path, const struct statbuf *lost, bool lost_lives) {
    if (!fanotify_watching())
        return;
    struct fan_note from = {0}, to = {0};
    from.mount = notify_resolve(old_path, from.on_mount);
    to.mount = notify_resolve(new_path, to.on_mount);
    struct statbuf stat;
    if (from.mount != NULL && from.mount == to.mount && mount_stat_known(to.mount, to.on_mount, &stat) >= 0) {
        fan_find_dir(&from);
        fan_find_dir(&to);
        if (from.has_dir && to.has_dir) {
            struct fan_note both = from;
            both.name = both.on_mount + (from.name - from.on_mount);
            both.renames = true;
            both.new_dir = to.dir;
            both.new_name = to.name;
            fan_tell_named(&both, &stat, FAN_RENAME_);
            fan_tell_named(&from, &stat, FAN_MOVED_FROM_);
            fan_tell_named(&to, &stat, FAN_MOVED_TO_);
        }
        if (lost != NULL)
            fan_tell_unlinked(to.mount, lost, lost_lives);
        fan_tell_unnamed(to.mount, &stat, FAN_MOVE_SELF_);
    }
    if (from.mount != NULL)
        mount_release(from.mount);
    if (to.mount != NULL)
        mount_release(to.mount);
}

// ---- the file an event is of -------------------------------------------------

struct fan_file {
    int mnt, seen;
    uint64_t ino;
    char path[MAX_PATH];
};

static struct fd *fan_open_at(const struct fan_file *file, const char *path, int flags) {
    if (path[0] == '\0')
        return NULL;
    // By no one's permissions: whoever has the group was let have it.
    struct cred_override saved = cred_override_root();
    struct fd *fd = generic_open_realroot(path, flags | O_NOFOLLOW_ | O_NOACCESS_CHECK_ | O_NONOTIFY_, 0);
    cred_override_end(&saved);
    if (IS_ERR(fd))
        return PTR_ERR(fd) == _ENOENT || PTR_ERR(fd) == _ENOTDIR || PTR_ERR(fd) == _ELOOP ? NULL : fd;
    if (fd->inode == NULL || fd->inode->number != file->ino || fd->mount->id != file->mnt) {
        fd_close(fd);
        return NULL;
    }
    return fd;
}

// By the name it had, and if that is another's now or no one's, by its number.
static struct fd *fan_open(const struct fan_file *file, int flags) {
    struct fd *fd = fan_open_at(file, file->path, flags);
    if (fd != NULL)
        return fd;
    struct mount *mount = mount_by_id(file->mnt);
    if (mount == NULL)
        return ERR_PTR(_ESTALE);
    char path[MAX_PATH];
    if (mount_path_of_inode(mount, file->ino, path) >= 0) {
        struct mount *seen = file->seen != file->mnt ? mount_by_id(file->seen) : NULL;
        if ((seen != NULL && mount_path_through_bind(seen, mount, path, NULL)) ||
                mount_path_by_id(file->mnt, path))
            fd = fan_open_at(file, path[0] != '\0' ? path : "/", flags);
        if (seen != NULL)
            mount_release(seen);
    }
    mount_release(mount);
    return fd != NULL ? fd : ERR_PTR(_ESTALE);
}

static void fan_file_of(const struct fan_event *e, struct fan_file *file) {
    file->mnt = e->mnt;
    file->seen = e->seen;
    file->ino = e->ino;
    strcpy(file->path, e->path);
}

void fanotify_going(const char *path) {
    if (atomic_load_explicit(&fan_unopened, memory_order_relaxed) == 0 || current == NULL)
        return;
    struct fan_file file;
    struct statbuf stat;
    struct mount *mount = notify_resolve(path, file.path);
    if (mount == NULL)
        return;
    int mnt = mount->id;
    int err = mount_stat_known(mount, file.path, &stat);
    mount_release(mount);
    if (err < 0 || (stat.nlink > 1 && !S_ISDIR(stat.mode)))
        return;
    for (;;) {
        // One event at a time, for each is opened as its group wants.
        uint64_t id = 0;
        int flags = 0;
        lock(&fan_lock, 0);
        struct fan_group *g;
        struct fan_event *e;
        list_for_each_entry(&fan_groups, g, all) {
            list_for_each_entry(&g->events, e, list) {
                if (fan_event_unopened(e) && !e->hold_failed && e->mnt == mnt && e->ino == stat.inode) {
                    id = e->id;
                    flags = fan_open_flags(g, e->is_dir);
                    fan_file_of(e, &file);
                    break;
                }
            }
            if (id != 0)
                break;
        }
        unlock(&fan_lock);
        if (id == 0)
            return;
        struct fd *fd = fan_open(&file, flags);
        lock(&fan_lock, 0);
        list_for_each_entry(&fan_groups, g, all) {
            list_for_each_entry(&g->events, e, list) {
                if (e->id != id)
                    continue;
                if (IS_ERR(fd)) {
                    e->hold_failed = true;
                } else if (e->held == NULL) {
                    fan_opened(g, fd);
                    e->held = fd;
                    fan_unopened--;
                    fd = ERR_PTR(_ESTALE);
                }
                break;
            }
        }
        unlock(&fan_lock);
        if (!IS_ERR(fd))
            fd_close(fd);
    }
}

// ---- the descriptor -----------------------------------------------------------

static char *fan_put(char *out, const void *data, size_t size) {
    memcpy(out, data, size);
    return out + size;
}

static char *fan_put_record(char *out, const struct fan_event *e, const struct fan_record *r) {
    char *end = out + fan_record_len(r);
    // A directory alone is said to be one only with what is done to a name in
    // it, or to a directory; by what all merged into this event was.
    bool plain = e->nrecords == 1 && r->type == FAN_INFO_DFID_ && !(e->mask & (FAN_DIRENT_ | FAN_ONDIR_));
    struct fan_info_head head = {.type = plain ? FAN_INFO_FID_ : r->type, .len = (uint16_t) (end - out)};
    out = fan_put(out, &head, sizeof(head));
    out = fan_put(out, &e->fsid, sizeof(e->fsid));
    out = fan_put(out, &r->handle, offsetof(struct file_handle_, id) + r->handle.bytes);
    if (r->name != NULL)
        out = fan_put(out, r->name, strlen(r->name) + 1);
    memset(out, 0, (size_t) (end - out));
    return end;
}

static int fan_pidfd(pid_t_ pid) {
    struct task *task = pid != 0 ? pid_get_task_zombie_ref(pid) : NULL;
    if (task == NULL)
        return -1; // FAN_NOPIDFD
    struct fd *fd = pidfd_create(task);
    task_ref_cnt_mod(task, -1);
    int f = IS_ERR(fd) ? (int) PTR_ERR(fd) : f_install(fd, O_CLOEXEC_);
    return f < 0 ? -2 : f; // FAN_EPIDFD
}

// What an event says, in `buf`, which has room. `e` is the reader's own; the
// descriptor it goes with is made here. _ESTALE for one whose file is gone.
static int fan_read_event(struct fan_group *g, struct fan_event *e, char *buf) {
    struct fan_metadata meta = {
        .event_len = (uint32_t) fan_event_len(g, e),
        .vers = 3,
        .metadata_len = sizeof(meta),
        .mask = e->mask & ~(e->nrecords == 0 ? FAN_EVENT_FLAGS_ : FAN_EVENT_ON_CHILD_),
        .fd = -1,
        .pid = !g->unprivileged || e->pid == current->tgid ? current_pid_shown_or_zero(e->pid) : 0,
    };
    if (e->wants_fd) {
        struct fd *fd = e->held;
        e->held = NULL;
        if (fd == NULL) {
            struct fan_file file;
            fan_file_of(e, &file);
            fd = fan_open(&file, fan_open_flags(g, e->is_dir));
            if (!IS_ERR(fd))
                fan_opened(g, fd);
        }
        int f = IS_ERR(fd) ? (int) PTR_ERR(fd) : f_install(fd, (int) (g->event_flags & O_CLOEXEC_));
        if (f == _ESTALE || (f < 0 && !(g->flags & FAN_REPORT_FD_ERROR_)))
            return f;
        meta.fd = f;
    }
    char *out = fan_put(buf, &meta, sizeof(meta));
    for (unsigned i = 0; i < e->nrecords; i++)
        out = fan_put_record(out, e, &e->records[i]);
    if (g->flags & FAN_REPORT_PIDFD_) {
        int32_t pidfd = fan_pidfd(e->pid);
        struct fan_info_head head = {.type = FAN_INFO_PIDFD_, .len = sizeof(head) + sizeof(pidfd)};
        out = fan_put(out, &head, sizeof(head));
        fan_put(out, &pidfd, sizeof(pidfd));
    }
    return meta.fd;
}

// To a question that is on no list now.
static void fan_answer(struct fan_event *e, uint32_t answer) {
    if (e->abandoned) {
        fan_event_free(e);
        return;
    }
    e->answer = answer;
    e->answered = true;
    notify(&fan_answered);
}

// A number that is given out again was closed, so a question no one waits for that
// went by it will have no answer.
static void fan_forget_asked(struct fan_group *g, int32_t fd) {
    struct fan_event *e, *next;
    list_for_each_entry_safe(&g->asked, e, next, list) {
        if (e->abandoned && e->fd == fd) {
            list_remove(&e->list);
            fan_event_free(e);
        }
    }
}

static struct fan_event *fan_asked(struct fan_group *g, uint64_t id) {
    struct fan_event *e;
    list_for_each_entry(&g->asked, e, list) {
        if (e->id == id)
            return e;
    }
    return NULL;
}

static ssize_t fanotify_read(struct fd *fd, void *buf, size_t size) {
    struct fan_group *g = fd->data;
    size_t done = 0;
    int err = 0;
    fd_retain(fd);
    lock(&fan_lock, 0);
    for (;;) {
        if (list_empty(&g->events)) {
            if (done != 0)
                break;
            if (fd->flags & O_NONBLOCK_) {
                err = _EAGAIN;
                break;
            }
            if (wait_for_blocked(&g->readable, &fan_lock, NULL)) {
                err = _EINTR;
                break;
            }
            continue;
        }
        struct fan_event *e = list_first_entry(&g->events, struct fan_event, list), own;
        size_t len = fan_event_len(g, e);
        if (size - done < len) {
            if (done == 0)
                err = _EINVAL;
            break;
        }
        fan_dequeue(g, e);
        uint64_t id = e->id;
        bool asks = e->asks;
        if (asks) {
            // Its asker's, who may stop waiting: what is read is a copy.
            e->read = true;
            list_add_tail(&g->asked, &e->list);
            own = *e;
            own.path = strdup(e->path);
            e->held = NULL;
            e = &own;
        }
        unlock(&fan_lock);
        int f = asks && own.path == NULL ? _ENOMEM : fan_read_event(g, e, (char *) buf + done);
        lock(&fan_lock, 0);
        bool read = f >= 0 || !e->wants_fd || (g->flags & FAN_REPORT_FD_ERROR_ && f != _ESTALE);
        if (asks) {
            free(own.path);
            fan_forget_asked(g, f);
            if ((e = fan_asked(g, id)) != NULL) {
                e->fd = f;
                if (f < 0) {
                    list_remove(&e->list);
                    fan_answer(e, FAN_DENY_);
                }
            }
        } else {
            fan_event_free(e);
        }
        if (read) {
            done += len;
        } else if (f != _ESTALE) {
            if (done == 0)
                err = f;
            break;
        }
    }
    unlock(&fan_lock);
    fd_close(fd);
    return err < 0 ? err : (ssize_t) done;
}

// The errors FAN_DENY_ERRNO can name.
static bool fan_errno_allowed(unsigned err) {
    return err == 0 || err == (unsigned) -_EPERM || err == (unsigned) -_EIO || err == (unsigned) -_EBUSY ||
        err == (unsigned) -_ETXTBSY || err == (unsigned) -_EAGAIN || err == (unsigned) -_ENOSPC ||
        err == (unsigned) -_EDQUOT;
}

static ssize_t fanotify_write(struct fd *fd, const void *buf, size_t size) {
    struct fan_group *g = fd->data;
    struct { int32_t fd; uint32_t answer; } response;
    // What an audit rule decided, which there is no audit log for.
    struct { struct fan_info_head head; uint32_t rule, subject, object; } info;
    if (size < sizeof(response))
        return _EINVAL;
    memcpy(&response, buf, sizeof(response));
    uint32_t verdict = response.answer & ~(FAN_AUDIT_ | FAN_INFO_) & 0xffffff;
    unsigned why = response.answer >> 24;
    if ((verdict != FAN_ALLOW_ && verdict != FAN_DENY_) ||
            (why != 0 && (verdict != FAN_DENY_ || fan_class(g) != FAN_CLASS_PRE_CONTENT_)) ||
            !fan_errno_allowed(why))
        return _EINVAL;
    if ((response.answer & FAN_AUDIT_) && !(g->flags & FAN_ENABLE_AUDIT_))
        return _EINVAL;
    if (response.answer & FAN_INFO_) {
        if (size - sizeof(response) != sizeof(info))
            return _EINVAL;
        memcpy(&info, (const char *) buf + sizeof(response), sizeof(info));
        if (info.head.type != 1 || info.head.pad != 0 || info.head.len != sizeof(info))
            return _EINVAL;
        if (response.fd == -1)
            return (ssize_t) size;
    }
    if (response.fd < 0)
        return _EINVAL;
    int err = _ENOENT;
    lock(&fan_lock, 0);
    struct fan_event *e;
    list_for_each_entry(&g->asked, e, list) {
        if (e->fd == response.fd) {
            list_remove(&e->list);
            fan_answer(e, response.answer);
            err = 0;
            break;
        }
    }
    unlock(&fan_lock);
    return err < 0 ? err : (ssize_t) size;
}

static int fanotify_poll(struct fd *fd) {
    struct fan_group *g = fd->data;
    lock(&fan_lock, 0);
    int types = list_empty(&g->events) ? 0 : POLL_READ;
    unlock(&fan_lock);
    return types;
}

static ssize_t fanotify_ioctl_size(int cmd) {
    return cmd == FIONREAD_ ? (ssize_t) sizeof(int_t) : -1;
}

// Linux counts the events, not what goes with them.
static int fanotify_ioctl(struct fd *fd, int cmd, void *arg) {
    if (cmd != FIONREAD_)
        return _ENOTTY;
    struct fan_group *g = fd->data;
    lock(&fan_lock, 0);
    *(int_t *) arg = (int_t) (g->queued * sizeof(struct fan_metadata));
    unlock(&fan_lock);
    return 0;
}

static ssize_t fanotify_pread(struct fd *UNUSED(fd), void *UNUSED(buf), size_t UNUSED(size), off_t UNUSED(off)) {
    return _ESPIPE;
}

// Nothing to it, on Linux too.
static off_t_ fanotify_lseek(struct fd *fd, off_t_ UNUSED(off), int UNUSED(whence)) {
    return (off_t_) fd->offset;
}

static int fanotify_close(struct fd *fd) {
    struct fan_group *g = fd->data;
    struct list held = LIST_INITIALIZER(held);
    lock(&fan_lock, 0);
    list_remove(&g->all);
    struct fan_mark *m, *next_mark;
    list_for_each_entry_safe(&g->marks, m, next_mark, on_group)
        fan_mark_free(m);
    // Whoever waits for an answer may go on.
    struct fan_event *e, *next;
    list_for_each_entry_safe(&g->asked, e, next, list) {
        list_remove(&e->list);
        fan_answer(e, FAN_ALLOW_);
    }
    list_for_each_entry_safe(&g->events, e, next, list) {
        fan_dequeue(g, e);
        if (e->asks)
            fan_answer(e, FAN_ALLOW_);
        else
            list_add_tail(&held, &e->list);
    }
    unlock(&fan_lock);
    list_for_each_entry_safe(&held, e, next, list) {
        list_remove(&e->list);
        if (e->held != NULL)
            fd_close(e->held);
        fan_event_free(e);
    }
    cond_destroy(&g->readable);
    free(g);
    return 0;
}

static struct fd_ops fanotify_ops = {
    .name = "fanotify",
    .anon_inode_class = "[fanotify]",
    .read = fanotify_read,
    .pread = fanotify_pread,
    .write = fanotify_write,
    .lseek = fanotify_lseek,
    .poll = fanotify_poll,
    .ioctl_size = fanotify_ioctl_size,
    .ioctl = fanotify_ioctl,
    .close = fanotify_close,
};

bool fanotify_fd_is(struct fd *fd) {
    return fd != NULL && fd->ops == &fanotify_ops;
}

void fanotify_show_fdinfo(struct fd *fd, struct proc_data *buf) {
    struct fan_group *g = fd->data;
    proc_printf(buf, "fanotify flags:%x event-flags:%x\n", g->flags, open_flags_shown(g->event_flags));
    lock(&fan_lock, 0);
    struct fan_mark *m;
    list_for_each_entry(&g->marks, m, on_group) {
        unsigned flags = (m->survives_modify ? FAN_MARK_IGNORED_SURV_MODIFY_ : 0) |
            (m->evictable ? FAN_MARK_EVICTABLE_ : 0) | (m->ignore_flags ? FAN_MARK_IGNORE_ : 0);
        unsigned dev = (unsigned) dev_major(m->dev) << 20 | (unsigned) dev_minor(m->dev);
        if (m->type == FAN_ON_INODE)
            proc_printf(buf, "fanotify ino:%llx sdev:%x", (unsigned long long) m->ino, dev);
        else if (m->type == FAN_ON_MOUNT)
            proc_printf(buf, "fanotify mnt_id:%x", m->mnt);
        else
            proc_printf(buf, "fanotify sdev:%x", dev);
        proc_printf(buf, " mflags:%x mask:%x ignored_mask:%x", flags, m->mask, m->ignored);
        if (m->type == FAN_ON_INODE) {
            proc_printf(buf, " fhandle-bytes:%x fhandle-type:%x f_handle:", m->handle.bytes, m->handle.type);
            for (unsigned i = 0; i < m->handle.bytes; i++)
                proc_printf(buf, "%02x", m->handle.id[i]);
        }
        proc_printf(buf, "\n");
    }
    unlock(&fan_lock);
}

// ---- the calls ------------------------------------------------------------------

static struct fd *fan_group_create(uint32_t flags, uint32_t event_flags, bool unprivileged, uid_t_ uid, bool limited) {
    struct fan_group *g = calloc(1, sizeof(*g));
    if (g == NULL)
        return ERR_PTR(_ENOMEM);
    g->flags = flags;
    g->event_flags = event_flags;
    g->unprivileged = unprivileged;
    g->uid = uid;
    list_init(&g->marks);
    list_init(&g->events);
    for (unsigned i = 0; i < FAN_MERGE_BUCKETS; i++)
        list_init(&g->like[i]);
    list_init(&g->asked);
    cond_init(&g->readable);
    struct fd *fd = adhoc_fd_create(&fanotify_ops);
    if (fd == NULL) {
        free(g);
        return ERR_PTR(_ENOMEM);
    }
    fd->data = g;
    fd->flags = O_RDWR_;
    g->fd = fd;

    lock(&fan_lock, 0);
    unsigned groups = 0;
    struct fan_group *other;
    list_for_each_entry(&fan_groups, other, all)
        groups += other->uid == uid;
    g->id = fan_next_id++;
    // After its equals, and before those that may not refuse as much.
    struct list *before = &fan_groups;
    list_for_each_entry(&fan_groups, other, all) {
        if (fan_class(other) < fan_class(g)) {
            before = &other->all;
            break;
        }
    }
    list_add_before(before, &g->all);
    unlock(&fan_lock);
    if (limited && groups >= FANOTIFY_MAX_USER_GROUPS) {
        fd_close(fd);
        return ERR_PTR(_EMFILE);
    }
    return fd;
}

int_t sys_fanotify_init(dword_t flags, dword_t event_flags) {
    STRACE("fanotify_init(%#x, %#x)", flags, event_flags);
    bool unprivileged = !current_capable(CAP_SYS_ADMIN_);
    dword_t fids = flags & FAN_FID_BITS_;
    if (unprivileged && ((flags & FAN_ADMIN_FLAGS_) || fids == 0))
        return _EPERM;
    if (flags & ~FAN_INIT_FLAGS_)
        return _EINVAL;
    if ((flags & FAN_REPORT_PIDFD_) && (flags & FAN_REPORT_TID_))
        return _EINVAL;
    if ((event_flags & ~FAN_EVENT_OPEN_FLAGS_) || (event_flags & O_ACCMODE_) == O_ACCMODE_)
        return _EINVAL;
    if ((flags & FAN_CLASS_) == FAN_CLASS_ || (fids != 0 && (flags & FAN_CLASS_)))
        return _EINVAL;
    if ((fids & FAN_REPORT_NAME_) && !(fids & FAN_REPORT_DIR_FID_))
        return _EINVAL;
    if ((fids & FAN_REPORT_TARGET_FID_) && (!(fids & FAN_REPORT_NAME_) || !(fids & FAN_REPORT_FID_)))
        return _EINVAL;
    if ((flags & FAN_ENABLE_AUDIT_) && !current_capable(CAP_AUDIT_WRITE_))
        return _EPERM;
    if (task_is_64bit(current))
        event_flags |= O_LARGEFILE_;
    struct fd *fd = fan_group_create(flags, event_flags, unprivileged, current->euid, true);
    if (IS_ERR(fd))
        return PTR_ERR(fd);
    return f_install(fd, ((flags & FAN_CLOEXEC_) ? O_CLOEXEC_ : 0) | ((flags & FAN_NONBLOCK_) ? O_NONBLOCK_ : 0));
}

static int fan_mark_add(struct fan_group *g, enum fan_mark_type type, int mnt, uint64_t ino, uint32_t flags,
        uint32_t mask, dev_t_ dev, const struct file_handle_ *handle) {
    int err = 0;
    lock(&fan_lock, 0);
    struct fan_mark *m = fan_mark_find(g, type, mnt, ino);
    if (m == NULL) {
        unsigned marks = 0;
        struct fan_group *other;
        list_for_each_entry(&fan_groups, other, all) {
            if (other->uid == g->uid && !(other->flags & FAN_UNLIMITED_MARKS_))
                marks += other->nmarks;
        }
        if (!(g->flags & FAN_UNLIMITED_MARKS_) && marks >= FANOTIFY_MAX_USER_MARKS) {
            err = _ENOSPC;
            goto out;
        }
        m = fan_mark_new(g, type, mnt, ino);
        if (m == NULL) {
            err = _ENOMEM;
            goto out;
        }
        m->evictable = (flags & FAN_MARK_EVICTABLE_) != 0;
        m->dev = dev;
        m->handle = *handle;
    } else {
        // A mark is not made to hold less than it does.
        if (((flags & FAN_MARK_EVICTABLE_) && !m->evictable) ||
                ((flags & FAN_MARK_IGNORED_MASK_) && m->ignore_flags) ||
                ((flags & FAN_MARK_IGNORE_) && !(flags & FAN_MARK_IGNORED_SURV_MODIFY_) && m->survives_modify)) {
            err = _EEXIST;
            goto out;
        }
        if (!(flags & FAN_MARK_EVICTABLE_))
            m->evictable = false;
    }
    if (flags & (FAN_MARK_IGNORED_MASK_ | FAN_MARK_IGNORE_)) {
        fan_mark_change(m, m->mask, m->ignored | mask);
        if (flags & FAN_MARK_IGNORED_SURV_MODIFY_)
            m->survives_modify = true;
        if (flags & FAN_MARK_IGNORE_)
            m->ignore_flags = true;
    } else {
        fan_mark_change(m, m->mask | mask, m->ignored);
    }
out:
    unlock(&fan_lock);
    return err;
}

// `beside`: what may be left of a mark that is none any more.
static int fan_mark_remove(struct fan_group *g, enum fan_mark_type type, int mnt, uint64_t ino, uint32_t flags,
        uint32_t mask, uint32_t beside) {
    lock(&fan_lock, 0);
    struct fan_mark *m = fan_mark_find(g, type, mnt, ino);
    if (m == NULL) {
        unlock(&fan_lock);
        return _ENOENT;
    }
    uint32_t left = m->mask, ignored = m->ignored;
    if (flags & (FAN_MARK_IGNORED_MASK_ | FAN_MARK_IGNORE_))
        ignored &= ~mask;
    else
        left &= ~mask;
    if (((left | ignored) & ~beside) == 0)
        fan_mark_free(m);
    else
        fan_mark_change(m, left, ignored);
    unlock(&fan_lock);
    return 0;
}

int_t sys_fanotify_mark_guest(fd_t f, dword_t flags, qword_t mask64, fd_t dir, guest_addr_t path_addr) {
    STRACE("fanotify_mark(%d, %#x, %#llx, %d, %#llx)", f, flags, (unsigned long long) mask64, dir,
            (unsigned long long) path_addr);
    uint32_t mask = (uint32_t) mask64;
    if (mask != mask64 || (flags & ~FAN_MARK_FLAGS_))
        return _EINVAL;
    enum fan_mark_type type;
    switch (flags & (FAN_MARK_MOUNT_ | FAN_MARK_FILESYSTEM_)) {
        case 0: type = FAN_ON_INODE; break;
        case FAN_MARK_MOUNT_: type = FAN_ON_MOUNT; break;
        case FAN_MARK_FILESYSTEM_: type = FAN_ON_FS; break;
        default: return _EINVAL;
    }
    dword_t cmd = flags & (FAN_MARK_ADD_ | FAN_MARK_REMOVE_ | FAN_MARK_FLUSH_);
    if (cmd == FAN_MARK_FLUSH_) {
        if (flags & ~(FAN_MARK_FLUSH_ | FAN_MARK_MOUNT_ | FAN_MARK_FILESYSTEM_))
            return _EINVAL;
    } else if ((cmd != FAN_MARK_ADD_ && cmd != FAN_MARK_REMOVE_) || mask == 0) {
        return _EINVAL;
    }
    if (mask & ~(FAN_ALL_EVENTS_ | FAN_EVENT_FLAGS_))
        return _EINVAL;
    dword_t ignore = flags & (FAN_MARK_IGNORED_MASK_ | FAN_MARK_IGNORE_);
    if (ignore == (FAN_MARK_IGNORED_MASK_ | FAN_MARK_IGNORE_))
        return _EINVAL;
    if (ignore == FAN_MARK_IGNORED_MASK_)
        mask &= ~FAN_EVENT_FLAGS_;

    struct fd *fd = f_get(f);
    if (fd == NULL)
        return _EBADF;
    if (fd->ops != &fanotify_ops)
        return _EINVAL;
    struct fan_group *g = fd->data;
    dword_t fids = g->flags & FAN_FID_BITS_;
    if (g->unprivileged && type != FAN_ON_INODE)
        return _EPERM;
    if ((mask & FAN_PERM_) && fan_class(g) == 0)
        return _EINVAL;
    if ((mask & FAN_FS_ERROR_) && type != FAN_ON_FS)
        return _EINVAL;
    if ((flags & FAN_MARK_EVICTABLE_) && type != FAN_ON_INODE)
        return _EINVAL;
    // What no descriptor can go with, and no mount is told of.
    if ((mask & ~(FAN_FD_EVENTS_ | FAN_EVENT_FLAGS_)) && (fids == 0 || type == FAN_ON_MOUNT))
        return _EINVAL;
    if ((mask & FAN_RENAME_) && !(fids & FAN_REPORT_NAME_))
        return _EINVAL;

    if (cmd == FAN_MARK_FLUSH_) {
        lock(&fan_lock, 0);
        struct fan_mark *m, *tmp;
        list_for_each_entry_safe(&g->marks, m, tmp, on_group) {
            if (m->type == type)
                fan_mark_free(m);
        }
        unlock(&fan_lock);
        return 0;
    }

    char path[MAX_PATH] = "";
    struct fd *at;
    if (path_addr != 0) {
        int err = user_read_path(path_addr, path, sizeof(path));
        if (err < 0)
            return err;
        if (path[0] == '\0')
            return _ENOENT;
        at = at_fd_for_path(dir, path);
    } else {
        at = f_get(dir);
    }
    if (at == NULL)
        return _EBADF;
    struct mount *mount;
    struct statbuf stat;
    int seen;
    bool follow = !(flags & FAN_MARK_DONT_FOLLOW_);
    int err;
    if (flags & FAN_MARK_ONLYDIR_) {
        if ((err = file_lookup(at, path, follow, 0, &mount, &seen, &stat)) < 0)
            return err;
        mount_release(mount);
        if (!S_ISDIR(stat.mode))
            return _ENOTDIR;
    }
    // Whoever may not read a file may not learn what is done with it.
    if ((err = file_lookup(at, path, follow, AC_R, &mount, &seen, &stat)) < 0)
        return err;
    bool is_dir = S_ISDIR(stat.mode);
    if (cmd == FAN_MARK_ADD_) {
        // /proc opens files with locks a listener's answer can wait behind.
        err = _EINVAL;
        if ((mask & FAN_PERM_) && mount->fs == &procfs)
            goto out;
        err = _ENOTDIR;
        if (!is_dir && type == FAN_ON_INODE && (mask & (FAN_DIRENT_ | FAN_EVENT_FLAGS_)) &&
                ((fids & FAN_REPORT_TARGET_FID_) || (mask & FAN_RENAME_) || (flags & FAN_MARK_IGNORE_)))
            goto out;
        err = is_dir && type == FAN_ON_INODE ? _EISDIR : _EINVAL;
        if ((flags & FAN_MARK_IGNORE_) && !(flags & FAN_MARK_IGNORED_SURV_MODIFY_) &&
                (is_dir || type != FAN_ON_INODE))
            goto out;
    }
    err = _EOPNOTSUPP;
    if (fids != 0 && type != FAN_ON_INODE && !mount_opens_handles(mount))
        goto out;

    uint32_t beside = 0;
    if (type != FAN_ON_INODE || !is_dir) {
        mask &= ~FAN_EVENT_ON_CHILD_;
        beside = FAN_EVENT_ON_CHILD_;
        // Its events come with its directory's name for it.
        if ((fids & FAN_REPORT_DIR_FID_) && cmd == FAN_MARK_ADD_ && ignore == 0)
            mask |= FAN_EVENT_ON_CHILD_;
    }
    int mnt = type == FAN_ON_MOUNT ? seen : mount->id;
    uint64_t ino = type == FAN_ON_INODE ? stat.inode : 0;
    if (cmd == FAN_MARK_REMOVE_) {
        err = fan_mark_remove(g, type, mnt, ino, flags, mask, beside);
    } else {
        struct file_handle_ handle;
        file_handle_make(mount, &stat, true, &handle);
        err = fan_mark_add(g, type, mnt, ino, flags, mask, mount_dev(mount), &handle);
    }
out:
    mount_release(mount);
    return err;
}

int_t sys_fanotify_mark(fd_t fd, dword_t flags, dword_t mask_low, dword_t mask_high, fd_t dir, addr_t path_addr) {
    return sys_fanotify_mark_guest(fd, flags, (qword_t) mask_high << 32 | mask_low, dir, path_addr);
}

// ---- checkpoint (kernel/anonfd_ckpt.h) ------------------------------------------
//
//   uint32 flags, event_flags, unprivileged, uid, overflowed, n_marks, n_events
//   n_marks  x { uint32 type, mask, ignored, bits (1 survives, 2 evictable, 4 flags),
//                path_len, path }
//   n_events x { uint32 mask, pid, has_path; the path as above, or
//                uint64 fsid, uint32 n, n x { uint32 type, handle, has_name, name } }
//
// Mount IDs and tmpfs's inode numbers are this boot's, so a mark is saved by the
// name of what it is on. A question is not saved, nor an event that holds a file
// with no name: whoever asked asks again (fan_wait), as the call it is in starts
// over.

static void fan_put_string(struct ckpt_blob *b, const char *string) {
    uint32_t len = (uint32_t) strlen(string);
    ckpt_blob_put(b, &len, sizeof(len));
    ckpt_blob_put(b, string, len);
}

static bool fan_get_string(struct ckpt_blob_rd *r, char *string) {
    uint32_t len = 0;
    ckpt_blob_get(r, &len, sizeof(len));
    if (r->bad || len >= MAX_PATH || len > r->left) {
        r->bad = true;
        return false;
    }
    ckpt_blob_get(r, string, len);
    string[len] = '\0';
    return true;
}

// The name, from the real root, of what a mark is on.
static bool fan_mark_path(const struct fan_mark *m, char *path) {
    path[0] = '\0';
    if (m->type == FAN_ON_INODE) {
        struct mount *mount = mount_by_id(m->mnt);
        if (mount == NULL)
            return false;
        int err = mount_path_of_inode(mount, m->ino, path);
        mount_release(mount);
        if (err < 0)
            return false;
    }
    if (!mount_path_by_id(m->mnt, path))
        return false;
    if (path[0] == '\0')
        strcpy(path, "/");
    return true;
}

char *fanotify_ckpt_describe(struct fd *fd, size_t *len) {
    struct fan_group *g = fd->data;
    struct ckpt_blob b = {0}, marks = {0}, events = {0};
    uint32_t nmarks = 0, nevents = 0;

    // Names are looked up without the lock, and nothing changes the marks: all
    // who could are stopped.
    for (unsigned i = 0; ; i++) {
        struct fan_mark *m, copy;
        unsigned at = 0;
        bool found = false;
        lock(&fan_lock, 0);
        // The oldest first, which is the order they are made again in.
        for (struct list *l = g->marks.prev; l != &g->marks; l = l->prev) {
            m = list_entry(l, struct fan_mark, on_group);
            if (at++ == i) {
                copy = *m;
                found = true;
                break;
            }
        }
        unlock(&fan_lock);
        if (!found)
            break;
        char path[MAX_PATH];
        if (!fan_mark_path(&copy, path))
            continue;
        uint32_t head[4] = {copy.type, copy.mask, copy.ignored, (copy.survives_modify ? 1 : 0) |
            (copy.evictable ? 2 : 0) | (copy.ignore_flags ? 4 : 0)};
        ckpt_blob_put(&marks, head, sizeof(head));
        fan_put_string(&marks, path);
        nmarks++;
    }

    lock(&fan_lock, 0);
    struct fan_event *e;
    list_for_each_entry(&g->events, e, list) {
        if (e->asks || e->held != NULL)
            continue;
        uint32_t head[3] = {e->mask, (uint32_t) e->pid, e->wants_fd};
        ckpt_blob_put(&events, head, sizeof(head));
        if (e->wants_fd) {
            fan_put_string(&events, e->path);
        } else {
            ckpt_blob_put(&events, &e->fsid, sizeof(e->fsid));
            ckpt_blob_put(&events, &e->nrecords, sizeof(e->nrecords));
            for (unsigned i = 0; i < e->nrecords; i++) {
                struct fan_record *r = &e->records[i];
                uint32_t type = r->type, named = r->name != NULL;
                ckpt_blob_put(&events, &type, sizeof(type));
                ckpt_blob_put(&events, &r->handle, sizeof(r->handle));
                ckpt_blob_put(&events, &named, sizeof(named));
                if (named)
                    fan_put_string(&events, r->name);
            }
        }
        nevents++;
    }
    uint32_t head[7] = {g->flags, g->event_flags, g->unprivileged, g->uid, g->overflowed, nmarks, nevents};
    unlock(&fan_lock);

    ckpt_blob_put(&b, head, sizeof(head));
    ckpt_blob_put(&b, marks.buf, marks.len);
    ckpt_blob_put(&b, events.buf, events.len);
    bool failed = b.failed || marks.failed || events.failed;
    free(marks.buf);
    free(events.buf);
    if (failed) {
        free(b.buf);
        return NULL;
    }
    *len = b.len;
    return b.buf;
}

// Which file a saved name is of now. False when of none.
static bool fan_find(const char *path, struct mount **mount, int *seen, struct statbuf *stat) {
    char on_mount[MAX_PATH];
    strcpy(on_mount, strcmp(path, "/") == 0 ? "" : path);
    *mount = find_mount_and_trim_path_seen(on_mount, NULL, seen, NULL, NULL);
    if (*mount == NULL)
        return false;
    if (mount_stat_known(*mount, on_mount, stat) >= 0)
        return true;
    mount_release(*mount);
    return false;
}

static void fan_mark_restore(struct fan_group *g, struct ckpt_blob_rd *r) {
    uint32_t head[4];
    char path[MAX_PATH];
    ckpt_blob_get(r, head, sizeof(head));
    struct mount *mount;
    struct statbuf stat;
    int seen;
    if (!fan_get_string(r, path) || head[0] > FAN_ON_FS || !fan_find(path, &mount, &seen, &stat))
        return;
    struct file_handle_ handle;
    file_handle_make(mount, &stat, true, &handle);
    dev_t_ dev = mount_dev(mount);
    int mnt = head[0] == FAN_ON_MOUNT ? seen : mount->id;
    mount_release(mount);
    lock(&fan_lock, 0);
    struct fan_mark *m = fan_mark_new(g, head[0], mnt, head[0] == FAN_ON_INODE ? stat.inode : 0);
    if (m != NULL) {
        m->survives_modify = (head[3] & 1) != 0;
        m->evictable = (head[3] & 2) != 0;
        m->ignore_flags = (head[3] & 4) != 0;
        m->dev = dev;
        m->handle = handle;
        fan_mark_change(m, head[1], head[2]);
    }
    unlock(&fan_lock);
}

static void fan_event_restore(struct fan_group *g, struct ckpt_blob_rd *r) {
    uint32_t head[3];
    char string[MAX_PATH];
    struct fan_event *e = calloc(1, sizeof(*e));
    ckpt_blob_get(r, head, sizeof(head));
    if (e == NULL || r->bad)
        goto bad;
    e->mask = head[0];
    e->pid = (pid_t_) head[1];
    e->fd = -1;
    if (head[2]) {
        struct mount *mount;
        struct statbuf stat;
        if (!fan_get_string(r, string))
            goto bad;
        if (!fan_find(string, &mount, &e->seen, &stat)) {
            fan_event_free(e);
            return;
        }
        e->wants_fd = true;
        e->mnt = mount->id;
        mount_release(mount);
        e->ino = stat.inode;
        e->is_dir = S_ISDIR(stat.mode);
        if ((e->path = strdup(string)) == NULL)
            goto bad;
    } else {
        uint32_t n = 0;
        ckpt_blob_get(r, &e->fsid, sizeof(e->fsid));
        ckpt_blob_get(r, &n, sizeof(n));
        if (n > array_size(e->records))
            goto bad;
        for (; e->nrecords < n; e->nrecords++) {
            struct fan_record *record = &e->records[e->nrecords];
            uint32_t type = 0, named = 0;
            ckpt_blob_get(r, &type, sizeof(type));
            ckpt_blob_get(r, &record->handle, sizeof(record->handle));
            ckpt_blob_get(r, &named, sizeof(named));
            record->type = (uint8_t) type;
            if (r->bad || record->handle.bytes > FILE_HANDLE_BYTES)
                goto bad;
            if (named && (!fan_get_string(r, string) || (record->name = strdup(string)) == NULL))
                goto bad;
        }
    }
    lock(&fan_lock, 0);
    fan_enqueue(g, e);
    unlock(&fan_lock);
    return;
bad:
    r->bad = true;
    if (e != NULL)
        fan_event_free(e);
}

struct fd *fanotify_ckpt_new(const char *blob, size_t len) {
    struct ckpt_blob_rd r = {.p = blob, .left = len};
    uint32_t head[7];
    ckpt_blob_get(&r, head, sizeof(head));
    if (r.bad)
        return ERR_PTR(_EINVAL);
    struct fd *fd = fan_group_create(head[0], head[1], head[2] != 0, head[3], false);
    if (IS_ERR(fd))
        return fd;
    struct fan_group *g = fd->data;
    for (uint32_t i = 0; i < head[5] && !r.bad; i++)
        fan_mark_restore(g, &r);
    for (uint32_t i = 0; i < head[6] && !r.bad; i++)
        fan_event_restore(g, &r);
    if (r.bad) {
        fd_close(fd);
        return ERR_PTR(_EINVAL);
    }
    g->overflowed = head[4] != 0;
    return fd;
}
