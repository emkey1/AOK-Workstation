#include <string.h>
#include <sys/stat.h>
#include <pthread.h>
#include "kernel/net_ns.h"
#include "kernel/pid_ns.h"
#include "kernel/anonfd_ckpt.h"
#include "kernel/calls.h"
#include "kernel/fanotify.h"
#include "kernel/inotify.h"
#include "kernel/sysctl.h"
#include "kernel/fs.h"
#include "fs/proc.h"
#include "fs/path.h"
#include "fs/poll.h"

static pthread_once_t proc_tree_once = PTHREAD_ONCE_INIT;

static void proc_init_tree_once(void) {
    proc_root_init();
}

// Whose processes a /proc shows, and by which numbers: those of the pid namespace it was
// mounted in, whoever reads it and from wherever. The machine's own has NULL.
//
// It went by the reader's namespace, which is the same thing for all who read their own.
// Not for one that comes in from outside: `podman top` enters a container's mounts and not
// its processes, reads /proc there, and listed the whole machine. Nor for a program in a
// new pid namespace with the old /proc, which on Linux sees the outside until it mounts one.
//
// Every call in here looks from there (current_pid_ns).
static int proc_mount(struct mount *mount) {
    pthread_once(&proc_tree_once, proc_init_tree_once);
    mount->data = pid_ns_retain(current != NULL ? current->pid_ns : NULL);
    return 0;
}

static void *proc_release_pid_ns(void *ns) {
    pid_ns_release(ns);
    return NULL;
}

static int proc_umount(struct mount *mount) {
    struct pid_namespace *ns = mount->data;
    mount->data = NULL;
    // The last to let go of a namespace closes its acct(2) file, and that asks for
    // mounts_lock, which whoever unmounts holds.
    pthread_t thread;
    if (ns == NULL || ns->acct_file == NULL)
        pid_ns_release(ns);
    else if (pthread_create(&thread, NULL, proc_release_pid_ns, ns) == 0)
        pthread_detach(thread);
    return 0;
}

struct pid_namespace *proc_mount_pid_ns(const struct mount *mount) {
    // (A bind has no data of its own.)
    while (mount != NULL && mount->bind_origin != NULL)
        mount = mount->bind_origin;
    return mount != NULL && mount->fs == &procfs ? mount->data : NULL;
}

void proc_mount_set_pid_ns(struct mount *mount, struct pid_namespace *ns) {
    struct pid_namespace *was = mount->data;
    mount->data = pid_ns_retain(ns);
    pid_ns_release(was);
}

static struct pid_ns_view proc_look(const struct mount *mount) {
    return pid_ns_look_from(proc_mount_pid_ns(mount));
}

// `call`, as seen from the /proc that `mount` is.
#define PROC_SEEN_FROM(mount, type, call) ({ \
    const struct pid_ns_view was_ = proc_look(mount); \
    const type result_ = (call); \
    pid_ns_look_back(was_); \
    result_; })

static void proc_prepare_child_entry(struct proc_entry *parent, unsigned long index, struct proc_entry *child) {
    child->index = index;
    child->parent = parent->meta;
    // Still the same task's: what the walk found at /proc/<pid> holds for
    // everything under it (struct proc_entry's `bound`). task/<tid> names
    // another task, and is bound when it is opened (proc_open).
    if (parent->bound && !child->bound && child->pid == parent->pid) {
        child->bound = true;
        child->task_start = parent->task_start;
        child->mm_gen = parent->mm_gen;
    }
}

// Bind an entry to the task its pid names now, if it is not bound yet.
static void proc_entry_bind(struct proc_entry *entry) {
    if (entry->bound || entry->pid <= 0)
        return;
    struct task *task = pid_get_task_zombie_global_ref(entry->pid);
    if (task == NULL)
        return;
    entry->bound = true;
    entry->task_start = task->start_time_ticks;
    entry->mm_gen = task->mm_gen;
    task_ref_cnt_mod(task, -1);
}

// /proc/<n> for any live task, thread or process, as Linux's proc_pid_lookup
// resolves it. The /proc listing names processes only (fs/proc/root.c), so a
// thread's directory can't be found by walking it. Zombies resolve too, as
// they are listed. Kernel threads have no task, and are left to the walk.
static bool proc_lookup_task_dir(const char *component, struct proc_entry *next_entry) {
    if (component[0] < '1' || component[0] > '9')
        return false;
    unsigned long id = 0;
    for (const char *c = component; *c != '\0'; c++) {
        if (*c < '0' || *c > '9' || id > MAX_PID)
            return false;
        id = id * 10 + (unsigned long) (*c - '0');
    }
    if (id > MAX_PID)
        return false;
    // The number is this /proc's pid namespace's (proc_mount); what the
    // entry keeps is the machine's, which is what everything under it looks
    // the task up by again, whoever is reading by then.
    complex_lockt(&pids_lock, 0);
    struct task *named = pid_get_task_zombie((dword_t) id);
    pid_t_ machine_pid = named != NULL ? named->pid : 0;
    uint64_t task_start = named != NULL ? named->start_time_ticks : 0;
    unsigned mm_gen = named != NULL ? named->mm_gen : 0;
    unlock(&pids_lock);
    if (named == NULL)
        return false;
    *next_entry = (struct proc_entry) {&proc_pid, .pid = machine_pid,
        .bound = true, .task_start = task_start, .mm_gen = mm_gen};
    return true;
}

bool proc_entry_may_read(struct proc_entry *entry) {
    struct task *task = pid_get_task_global_ref(entry->pid);
    if (task == NULL)
        return true;
    // Another task with the number now: gone, as far as this entry goes.
    if (entry->bound && task->start_time_ticks != entry->task_start) {
        task_ref_cnt_mod(task, -1);
        return true;
    }
    bool ok = task_ptrace_may_access(task, PTRACE_MODE_READ_ | PTRACE_MODE_FSCREDS_);
    task_ref_cnt_mod(task, -1);
    return ok;
}

static int proc_lookup(const char *path, struct proc_entry *entry);
static int proc_getpath(struct fd *fd, char *buf);
static bool proc_sysctl_refuses(struct proc_entry *entry, int flags);
static bool proc_in_sys(struct proc_entry *entry);

bool proc_permits_own(struct mount *mount, const char *path, struct fd *fd) {
    if (fd != NULL)
        mount = fd->mount;
    if (mount == NULL || mount->fs != &procfs)
        return false;
    struct proc_entry entry = {0};
    if (fd != NULL)
        entry = fd->proc.entry;
    else if (path == NULL || PROC_SEEN_FROM(mount, int, proc_lookup(path, &entry)) < 0)
        return false;
    bool own = false;
    if (proc_pid_permits_own(entry.meta, entry.parent)) {
        struct task *task = pid_get_task_global_ref(entry.pid);
        if (task != NULL) {
            own = task->group == current->group;
            task_ref_cnt_mod(task, -1);
        }
    }
    if (fd == NULL)
        proc_entry_cleanup(&entry);
    return own;
}

static int proc_lookup(const char *path, struct proc_entry *entry) {
    entry->meta = &proc_root;
    char component[MAX_NAME + 1];
    int err = 0;
    while (path_next_component(&path, component, &err)) {
        if (!S_ISDIR(proc_entry_mode(entry))) {
            err = _ENOTDIR;
            break;
        }
        // Nothing inside /proc/<pid>/fd or fdinfo is anyone else's to look
        // up: Linux's proc_fd_permission refuses the directory itself, so
        // stat, readlink and open of /proc/<pid>/fd/N all fail EACCES.
        if (entry->meta->ptrace_read && !proc_entry_may_read(entry)) {
            err = _EACCES;
            break;
        }

        unsigned long index = 0;
        struct proc_entry next_entry = {0};
        char entry_name[MAX_NAME];
        if (entry->meta == &proc_root && proc_lookup_task_dir(component, &next_entry)) {
            proc_prepare_child_entry(entry, 0, &next_entry);
            goto found;
        }
        while (proc_dir_read(entry, &index, &next_entry)) {
            proc_prepare_child_entry(entry, index, &next_entry);

            proc_entry_getname(&next_entry, entry_name);
            if (strcmp(entry_name, component) == 0)
                goto found;
            proc_entry_cleanup(&next_entry);
        }
        err = _ENOENT;
        break;
found:
        proc_entry_cleanup(entry);
        *entry = next_entry;
    }
    if (err < 0)
        proc_entry_cleanup(entry);
    // No name here is that long, and Linux says no more than that it is not there.
    return err == _ENAMETOOLONG ? _ENOENT : err;
}

extern const struct fd_ops procfs_fdops;

// Open mountinfo fds, so mount-table changes can wake their pollers.
// libmount's kernel mount monitor (what systemd uses to notice every
// mount/umount) registers /proc/self/mountinfo in epoll with
// EPOLLIN|EPOLLET and expects the kernel to generate a fresh edge each
// time the mount table changes -- it never reads the fd, so without a
// poll_wakeup per change, systemd's drain_libmount() sees no events and
// skips its mountinfo rescan entirely ("Mount process finished, but
// there is no mount", failing every mount unit).
static struct list mountinfo_fds = LIST_INITIALIZER(mountinfo_fds);
static lock_t mountinfo_fds_lock = LOCK_INITIALIZER;

// The /proc/sys files that have been written, for a saved session: what each
// says when it is saved is written to it again when it is restored. The names
// a UTS namespace has and the binfmt_misc handlers are saved as what they are.
#define SYSCTL_WRITTEN_MAX 256
static char *sysctl_written[SYSCTL_WRITTEN_MAX];
static unsigned sysctl_written_count;
static lock_t sysctl_written_lock = LOCK_INITIALIZER;

static void sysctl_note_written(const char *path) {
    if (strncmp(path, "/sys/fs/binfmt_misc/", 20) == 0 || strcmp(path, "/sys/kernel/hostname") == 0 ||
            strcmp(path, "/sys/kernel/domainname") == 0)
        return;
    // (A private network namespace's settings are its own.)
    if (strncmp(path, "/sys/net/", 9) == 0 && current_net_ns() != NULL)
        return;
    lock(&sysctl_written_lock, 0);
    unsigned i = 0;
    while (i < sysctl_written_count && strcmp(sysctl_written[i], path) != 0)
        i++;
    if (i == sysctl_written_count && i < SYSCTL_WRITTEN_MAX) {
        sysctl_written[i] = strdup(path);
        if (sysctl_written[i] != NULL)
            sysctl_written_count++;
    }
    unlock(&sysctl_written_lock);
}

int sysctl_ckpt_save(char **data, size_t *size) {
    struct ckpt_blob blob = {0};
    int err = 0;
    lock(&sysctl_written_lock, 0);
    for (unsigned i = 0; err == 0 && i < sysctl_written_count; i++) {
        struct proc_entry entry = {0};
        if (proc_lookup(sysctl_written[i], &entry) < 0)
            continue;
        proc_entry_bind(&entry);
        struct proc_data text = {.data = malloc(4096), .capacity = 4096};
        // (One that is only written, like drop_caches, is not a setting.)
        if (text.data == NULL)
            err = _ENOMEM;
        else if (!proc_sysctl_refuses(&entry, O_RDONLY_) && entry.meta->show != NULL &&
                entry.meta->show(&entry, &text) == 0) {
            uint32_t len = (uint32_t) text.size;
            ckpt_blob_put(&blob, sysctl_written[i], strlen(sysctl_written[i]) + 1);
            ckpt_blob_put(&blob, &len, sizeof(len));
            ckpt_blob_put(&blob, text.data, len);
        }
        free(text.data);
        proc_entry_cleanup(&entry);
    }
    unlock(&sysctl_written_lock);
    if (err == 0 && blob.failed)
        err = _ENOMEM;
    if (err < 0) {
        free(blob.buf);
        return err;
    }
    *data = blob.buf;
    *size = blob.len;
    return 0;
}

int sysctl_ckpt_restore(char *data, size_t size) {
    while (size > 0) {
        size_t n = strnlen(data, size) + 1;
        uint32_t len;
        if (n + sizeof(len) > size)
            return _EINVAL;
        memcpy(&len, data + n, sizeof(len));
        if (len > size - n - sizeof(len))
            return _EINVAL;
        struct proc_entry entry = {0};
        if (proc_lookup(data, &entry) == 0) {
            proc_entry_bind(&entry);
            struct proc_data text = {.data = data + n + sizeof(len), .size = len, .capacity = len};
            if (proc_in_sys(&entry) && entry.meta->update != NULL && entry.meta->update(&entry, &text) >= 0)
                sysctl_note_written(data);
            proc_entry_cleanup(&entry);
        }
        data += n + sizeof(len) + len;
        size -= n + sizeof(len) + len;
    }
    return 0;
}

// Linux's sysctl_perm: what a key's mode leaves out is refused to root as well,
// so a write to /proc/sys/kernel/ostype is EACCES and not a write that is lost.
static bool proc_in_sys(struct proc_entry *entry) {
    const struct proc_dir_entry *top = entry->meta;
    while (top->parent != NULL && top->parent != &proc_root)
        top = top->parent;
    return top->name != NULL && strcmp(top->name, "sys") == 0;
}
static bool proc_sysctl_refuses(struct proc_entry *entry, int flags) {
    if (flags & O_PATH_ || S_ISDIR(proc_entry_mode(entry)) || !proc_in_sys(entry))
        return false;
    mode_t_ mode = proc_entry_mode(entry);
    if (entry->meta->getmode != NULL)
        mode = entry->meta->getmode(entry);
    unsigned accmode = flags & O_ACCMODE_;
    return (accmode != O_WRONLY_ && !(mode & 0400)) || (accmode != O_RDONLY_ && !(mode & 0200));
}

static struct fd *proc_open_seen(const char *path, int flags) {
    struct proc_entry entry = {0};
    int err = proc_lookup(path, &entry);
    if (err < 0)
        return ERR_PTR(err);
    proc_entry_bind(&entry);
    if ((entry.meta->ptrace_read && !proc_entry_may_read(&entry)) || proc_sysctl_refuses(&entry, flags)) {
        proc_entry_cleanup(&entry);
        return ERR_PTR(_EACCES);
    }
    struct fd *fd = fd_create(&procfs_fdops);
    fd->proc.entry = entry;
    lock_init(&fd->proc.data_lock, "proc_data\0");
    fd->proc.data.data = NULL;
    // Covers both /proc/mountinfo (fs/proc/root.c) and
    // /proc/<pid>/mountinfo (fs/proc/pid.c): distinct proc_dir_entry
    // structs sharing the same show callback.
    proc_net_hold(&fd->proc.entry);
    if (entry.meta->show == proc_show_mountinfo) {
        lock(&mountinfo_fds_lock, 0);
        list_add(&mountinfo_fds, &fd->proc.mountinfo_link);
        unlock(&mountinfo_fds_lock);
    }
    return fd;
}

static struct fd *proc_open(struct mount *mount, const char *path, int flags, int UNUSED(mode)) {
    const struct pid_ns_view was = proc_look(mount);
    struct fd *fd = proc_open_seen(path, flags);
    pid_ns_look_back(was);
    return fd;
}

void proc_mountinfo_notify_changed(void) {
    mounts_changed();
    lock(&mountinfo_fds_lock, 0);
    struct fd *fd;
    list_for_each_entry(&mountinfo_fds, fd, proc.mountinfo_link)
        // Re-arms the edge for EPOLLET registrations (fs/poll.c clears the
        // fd's triggered_types) and wakes any blocked poll/epoll_wait.
        // proc_poll takes no locks, satisfying poll_wakeup's contract.
        poll_wakeup(fd, POLL_READ);
    unlock(&mountinfo_fds_lock);
    inotify_mounts_changed();
    fanotify_mounts_changed();
}

static int proc_getpath_seen(struct fd *fd, char *buf) {
    char *p = buf + MAX_PATH - 1;
    size_t n = 0;
    p[0] = '\0';
    struct proc_entry entry = fd->proc.entry;
    while (entry.meta != &proc_root) {
        if (entry.meta == NULL)
            return _ENOENT;
        char component[MAX_NAME];
        proc_entry_getname(&entry, component);
        size_t component_len = strlen(component) + 1; // plus one for the slash
        if ((size_t) (p - buf) < component_len)
            return _ENAMETOOLONG;
        p -= component_len;
        n += component_len;
        *p = '/';
        memcpy(p + 1, component, component_len - 1);
        entry.meta = entry.parent;
        entry.parent = entry.meta != NULL ? entry.meta->parent : NULL;
    }
    memmove(buf, p, n + 1); // plus one for the null
    return 0;
}

static int proc_getpath(struct fd *fd, char *buf) {
    return PROC_SEEN_FROM(fd->mount, int, proc_getpath_seen(fd, buf));
}

static int proc_stat_seen(const char *path, struct statbuf *stat) {
    struct proc_entry entry = {0};
    extern time_t boot_time;
    int err = proc_lookup(path, &entry);
    if (err < 0)
        return err;
    int ret = proc_entry_stat(&entry, stat);
    stat->atime = (dword_t)time(NULL);
    stat->mtime = (dword_t)boot_time;
    stat->ctime = (dword_t)boot_time;
    proc_entry_cleanup(&entry);
    return ret;
}

static int proc_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    return PROC_SEEN_FROM(mount, int, proc_stat_seen(path, stat));
}

static int proc_fstat(struct fd *fd, struct statbuf *stat) {
    return PROC_SEEN_FROM(fd->mount, int, proc_entry_stat(&fd->proc.entry, stat));
}

static int proc_check_regular(struct fd *fd) {
    mode_t_ mode = proc_entry_mode(&fd->proc.entry);
    if (S_ISDIR(mode))
        return _EISDIR;
    assert(S_ISREG(mode));
    return 0;
}

static int proc_refresh_data(struct fd *fd) {
    int err = proc_check_regular(fd);
    if (err < 0)
        return err;

    struct proc_entry *entry = &fd->proc.entry;
    // pread/pwrite-backed entries (e.g. /proc/<pid>/mem) have no buffered
    // show() model: reads go straight through ->pread and there is nothing to
    // refresh. Calling through the NULL ->show pointer here crashed the
    // emulator -- a read() with no ->read op falls back to ->pread and then
    // advances the offset via ->lseek (proc_seek -> proc_refresh_data), which
    // stress-ng --procfs triggers by reading /proc/<pid>/mem.
    if (entry->meta->show == NULL)
        return 0;

    if (fd->proc.data.data == NULL) {
        fd->proc.data.capacity = 4096;
        fd->proc.data.data = malloc(fd->proc.data.capacity); // default size
    }
    fd->proc.data.size = 0;
    fd->proc.data_valid = false;
    // Asked again of whoever reads, each time the file is rendered: the open
    // was some time ago, and the process may have become one this reader
    // could not have opened -- a set-id program -- or the descriptor may have
    // been handed to someone who could not. Linux asks at the read for io and
    // pins the old image for the files about memory; the entry's handlers do
    // the second (proc_entry_mm_retain), and this covers everything gated.
    if (entry->meta->ptrace_read && !proc_entry_may_read(entry))
        return _EACCES;
    err = entry->meta->show(entry, &fd->proc.data);
    if (err < 0)
        return err;
    fd->proc.data_valid = true;
    return 0;
}

// Linux renders a procfs file ONCE per read pass and serves the rest of the
// pass out of that one buffer: single_open's seq_file fills seq_file::buf at
// the read that starts at offset 0, and every later read of the pass copies
// from it (fs/seq_file.c, seq_read_iter). AOK used to re-run show() on every
// read(2) AND every lseek(2), so a reader taking a /proc file in small pieces
// spliced together as many different renderings as it made calls. That is
// invisible while the renderings have the same shape, and corrupts the file
// the moment a field earlier in it changes WIDTH: the tail shifts under the
// reader, and the byte at the offset it asks for next is the one it already
// has (a duplicate) or the one after (a loss). Observed in a Devuan guest,
// where dash's `read` builtin reads one byte at a time:
//
//     while read -r k v; do [ "$k" = btime ] && echo "BTIME=$v"; done </proc/stat
//
// printed BTIME=17990071649 for a btime of 1790071649 -- one duplicated
// digit, because a counter printed above btime grew a digit between two of
// those reads.
//
// So hold the rendering for the pass that is reading it, and re-render
// exactly where Linux re-renders, which is what keeps a poller that re-reads
// the same fd seeing new data:
//
//   * a read that starts at offset 0. seq_read_iter resets index and count
//     whenever ki_pos == 0, so the usual lseek(0)+read refresh loop -- and a
//     pread at 0 -- always gets a fresh rendering.
//   * a read that does not continue where the previous one stopped: after an
//     lseek, or a pread at an unrelated offset. seq_read_iter calls
//     traverse() for any position other than the one it left off at, and
//     traverse() re-runs show() from the start of the file.
//
// Anything else is the same pass still reading the same file, and gets the
// bytes that belong to the snapshot it started.
static int proc_data_for_read(struct fd *fd, off_t off) {
    int err = proc_check_regular(fd);
    if (err < 0)
        return err;
    if (fd->proc.data_valid && off != 0 && off == fd->proc.data_pos)
        return 0;
    return proc_refresh_data(fd);
}

static off_t_ proc_seek_seen(struct fd *fd, off_t_ off, int whence) {
    int err = proc_check_regular(fd);
    if (err < 0)
        return err;

    // Only LSEEK_END needs the file's length, and a procfs file has none
    // until it has been rendered. Linux answers EINVAL for it outright
    // (seq_lseek handles SEEK_SET and SEEK_CUR only); AOK has always answered
    // it from the rendered size, and guests size buffers with it, so keep
    // answering -- just don't drag a render into the seeks that need no
    // length. The LSEEK_CUR that sys_read_buf issues after every read(2) is
    // one of those, and re-rendering there was half of the splicing above.
    lock(&fd->proc.data_lock, 0);
    if (whence == LSEEK_END && !fd->proc.data_valid)
        err = proc_refresh_data(fd);
    if (err >= 0)
        err = generic_seek(fd, off, whence, fd->proc.data.size);
    unlock(&fd->proc.data_lock);
    if (err < 0)
        return err;

    return fd->offset;
}

static off_t_ proc_seek(struct fd *fd, off_t_ off, int whence) {
    return PROC_SEEN_FROM(fd->mount, off_t_, proc_seek_seen(fd, off, whence));
}

static ssize_t proc_pread_seen(struct fd *fd, void *buf, size_t bufsize, off_t off) {
    if (fd->proc.entry.meta->pread) {
        struct proc_data data = {buf, bufsize, bufsize, NULL};
        return fd->proc.entry.meta->pread(&fd->proc.entry, &data, off, fd->flags);
    }

    // A file there is nothing to read from: binfmt_misc's `register`, which
    // only takes writes. Linux gives it a write op and no read op, so open
    // succeeds -- for root, whatever its 0200 says -- and read(2) is EINVAL,
    // even for zero bytes, because vfs_read refuses a file it cannot read
    // before it looks at the count. Here it rendered nothing, left the buffer
    // unallocated, and an assert below aborted the app -- the one regular
    // entry with neither show nor pread, so the only way the assert could
    // fire, and what build 557's Organizer crash on iPhone14,5 (an arm64
    // guest's read of a /proc file) points at.
    if (fd->proc.entry.meta->show == NULL && S_ISREG(proc_entry_mode(&fd->proc.entry)))
        return _EINVAL;

    // seq_read_iter returns before it even takes the seq_file's lock when
    // there is nothing to copy into, so an empty read renders nothing and
    // moves nothing. Rendering here would throw away the pass's snapshot for
    // a call that cannot consume a byte of it.
    if (bufsize == 0)
        return 0;

    lock(&fd->proc.data_lock, 0);
    int err = proc_data_for_read(fd, off);
    if (err < 0) {
        unlock(&fd->proc.data_lock);
        return err;
    }

    // No buffer is a rendering with nothing in it: an empty read, not a
    // reason to take the app down.
    const char *data = fd->proc.data.data;

    size_t remaining = 0;
    if (data != NULL && off >= 0 && (size_t) off <= fd->proc.data.size)
        remaining = fd->proc.data.size - (size_t) off;
    size_t n = bufsize;
    if (n > remaining)
        n = remaining;

    if (n > 0)
        memcpy(buf, data + off, n);
    // Where the next read has to start to be served from this same rendering.
    fd->proc.data_pos = off + (off_t) n;
    unlock(&fd->proc.data_lock);
    return n;
}

static ssize_t proc_pread(struct fd *fd, void *buf, size_t bufsize, off_t off) {
    return PROC_SEEN_FROM(fd->mount, ssize_t, proc_pread_seen(fd, buf, bufsize, off));
}

static void proc_buf_write(struct proc_data *buf, const void *data, size_t size, size_t off) {
    assert(off <= buf->size);
    size_t tidemark = off + size;
    if (tidemark > buf->capacity) {
        size_t new_capacity = buf->capacity + 1;
        while (tidemark > new_capacity)
            new_capacity *= 2;
        char *new_data = realloc(buf->data, new_capacity);
        if (new_data == NULL) {
            // just give up, error reporting is a pain
            return;
        }
        buf->data = new_data;
        buf->capacity = new_capacity;
    }
    assert(tidemark <= buf->capacity);
    memcpy(buf->data + off, data, size);
    if (tidemark > buf->size) {
        buf->size = tidemark;
    }
}

static ssize_t proc_pwrite_seen(struct fd *fd, const void *buf, size_t bufsize, off_t off) {
    mode_t_ mode = proc_entry_mode(&fd->proc.entry);
    if (S_ISDIR(mode))
        return _EISDIR;
    assert(S_ISREG(mode));
    
    if (fd->proc.entry.meta->pwrite) {
        struct proc_data data = {(char *) buf, bufsize, bufsize, fd};
        return fd->proc.entry.meta->pwrite(&fd->proc.entry, &data, off);
    }
    
    if (!fd->proc.entry.meta->update) {
        return _EPERM;
    }

    // A zero-length write is write(2)'s business, not the file's: it writes
    // nothing and returns 0, and Linux's proc_sys_call_handler short-circuits
    // before the handler is ever asked. Passing it through made every sysctl
    // answer EINVAL for `write(fd, buf, 0)`, which is not an error anywhere.
    if (bufsize == 0)
        return 0;

    struct proc_data data = {(char *)buf, bufsize, bufsize, fd};
    int err = fd->proc.entry.meta->update(&fd->proc.entry, &data);
    if (err < 0)
        return err;
    char path[MAX_PATH];
    if (proc_in_sys(&fd->proc.entry) && proc_getpath(fd, path) == 0)
        sysctl_note_written(path);

    // The write changed what this file says, so whatever rendering a read
    // pass on this same fd was holding is now history. Drop it rather than
    // let the next read continue out of it: an O_RDWR sysctl fd that writes
    // and reads back is the whole reason both ops exist on one description.
    fd->proc.data_valid = false;
    return bufsize;
}

static ssize_t proc_pwrite(struct fd *fd, const void *buf, size_t bufsize, off_t off) {
    return PROC_SEEN_FROM(fd->mount, ssize_t, proc_pwrite_seen(fd, buf, bufsize, off));
}

static int proc_readdir_seen(struct fd *fd, struct dir_entry *entry) {
    struct proc_entry proc_entry = {0};
    bool any_left = proc_dir_read(&fd->proc.entry, &fd->offset, &proc_entry);
    if (!any_left)
        return 0;
    proc_prepare_child_entry(&fd->proc.entry, fd->offset, &proc_entry);
    proc_entry_getname(&proc_entry, entry->name);
    entry->inode = proc_entry_inode(&proc_entry);
    entry->type = dir_entry_type_for_mode(proc_entry_mode(&proc_entry));
    proc_entry_cleanup(&proc_entry);
    return 1;
}

static int proc_readdir(struct fd *fd, struct dir_entry *entry) {
    return PROC_SEEN_FROM(fd->mount, int, proc_readdir_seen(fd, entry));
}

static int proc_close(struct fd *fd) {
    if (!list_null(&fd->proc.mountinfo_link)) {
        lock(&mountinfo_fds_lock, 0);
        list_remove(&fd->proc.mountinfo_link);
        unlock(&mountinfo_fds_lock);
    }
    if (fd->proc.data.data != NULL)
        free(fd->proc.data.data);
    proc_entry_cleanup(&fd->proc.entry);
    return 0;
}

// Regular proc files are always readable, matching Linux (poll on a proc
// file reports POLLIN immediately). This level state is also what makes
// the mountinfo EPOLLIN|EPOLLET edge machinery work: the edge-triggered
// mask (fs/poll.c triggered_types) suppresses re-delivery after the first
// event, and proc_mountinfo_notify_changed's poll_wakeup re-arms it per
// mount-table change.
static int proc_poll(struct fd *fd) {
    if (fd->proc.entry.meta->poll != NULL)
        return fd->proc.entry.meta->poll(&fd->proc.entry, (off_t) fd->offset);
    return POLL_READ;
}

// Whether Linux would let epoll have this file. Those outside a process's
// directory all have a poll there (proc_reg_poll and proc_sys_poll, ready if
// nothing better is known), and in one only mounts and mountinfo, and what is
// under net, which is a link out of it.
bool proc_fd_can_epoll(struct fd *fd) {
    if (fd->ops != &procfs_fdops)
        return true;
    const struct proc_entry *entry = &fd->proc.entry;
    if (entry->pid == 0 || entry->meta->poll != NULL ||
            entry->meta->show == proc_show_mountinfo || entry->meta->show == proc_show_mounts)
        return true;
    for (const struct proc_dir_entry *up = entry->parent; up != NULL; up = up->parent)
        if (up->name != NULL && strcmp(up->name, "net") == 0)
            return true;
    return false;
}

// Which file it is decides, and that is not known here.
static ssize_t proc_ioctl_size(int UNUSED(cmd)) {
    return 0;
}

static int proc_ioctl_seen(struct fd *fd, int cmd, void *arg) {
    const struct proc_dir_entry *meta = fd->proc.entry.meta;
    return meta->ioctl == NULL ? _ENOTTY :
            meta->ioctl(&fd->proc.entry, (dword_t) cmd, (guest_addr_t) (unsigned long) arg);
}

static int proc_ioctl(struct fd *fd, int cmd, void *arg) {
    return PROC_SEEN_FROM(fd->mount, int, proc_ioctl_seen(fd, cmd, arg));
}

const struct fd_ops procfs_fdops = {
    .name = "procfs",
    .pread = proc_pread,
    .pwrite = proc_pwrite,
    .lseek = proc_seek,
    .readdir = proc_readdir,
    .poll = proc_poll,
    .ioctl_size = proc_ioctl_size,
    .ioctl = proc_ioctl,
    .close = proc_close,
};

static ssize_t proc_readlink_common(const char *path, char *buf, size_t bufsize, bool shown) {
    struct proc_entry entry = {0};
    int err = proc_lookup(path, &entry);
    if (err < 0)
        return err;
    entry.shown = shown;
    if (!S_ISLNK(proc_entry_mode(&entry))) {
        proc_entry_cleanup(&entry);
        return _EINVAL;
    }
    // cwd, root, exe and the ns links: Linux's proc_fd_access_allowed.
    if (entry.meta->ptrace_read && !proc_entry_may_read(&entry)) {
        proc_entry_cleanup(&entry);
        return _EACCES;
    }

    char target[MAX_PATH + 1];
    err = entry.meta->readlink(&entry, target);
    proc_entry_cleanup(&entry);
    if (err < 0)
        return err;

    size_t target_len = strlen(target);
    if (bufsize > target_len)
        bufsize = target_len;
    memcpy(buf, target, bufsize);
    return bufsize;
}

// The fs op, which fs/path.c calls to follow a link during a walk.
static ssize_t proc_readlink(struct mount *mount, const char *path, char *buf, size_t bufsize) {
    return PROC_SEEN_FROM(mount, ssize_t, proc_readlink_common(path, buf, bufsize, false));
}

ssize_t proc_readlink_shown(struct mount *mount, const char *path, char *buf, size_t bufsize) {
    return PROC_SEEN_FROM(mount, ssize_t, proc_readlink_common(path, buf, bufsize, true));
}

static int proc_unlink_seen(const char *path) {
    struct proc_entry entry = {0};
    int err = proc_lookup(path, &entry);
    if (err < 0)
        return err;
    err = _EPERM;
    if (entry.meta->unlink)
        err = entry.meta->unlink(&entry);
    proc_entry_cleanup(&entry);
    return err;
}

static int proc_unlink(struct mount *mount, const char *path) {
    return PROC_SEEN_FROM(mount, int, proc_unlink_seen(path));
}

void proc_buf_append(struct proc_data *buf, const void *data, size_t size) {
    proc_buf_write(buf, data, size, buf->size);
}

void proc_printf(struct proc_data *buf, const char *format, ...) {
    char data[4096];
    va_list args;
    va_start(args, format);
    int printed = vsnprintf(data, sizeof(data), format, args);
    va_end(args);
    // vsnprintf reports what it WOULD have written, not what it did, and the
    // result went straight to proc_buf_append as a length. Two ways that reads
    // off the end of this stack buffer and copies the result into a file the
    // guest then reads: output longer than the buffer (printed > sizeof data),
    // and an encoding error (printed < 0, which as a size_t is SIZE_MAX).
    // Clamp to what is actually in the buffer.
    if (printed < 0)
        return;
    size_t size = (size_t) printed;
    if (size >= sizeof(data))
        size = sizeof(data) - 1;
    proc_buf_append(buf, data, size);
}

// may_block: generic.c and stat.c do not hold names_lock across a call in
// here (kernel/fs.h). There is nothing of procfs's for that lock to guard --
// no file on a host, no metadata beside it -- and what a handler waits for
// is a task's lock, pids_lock or a memory lock, each of which someone can be
// holding while they wait for names_lock. One such ring stopped a guest for
// good: an open of /proc/<pid>/fdinfo held names_lock and waited for the
// task's lock; the task held it in a copy-on-write fault and waited for its
// memory lock; and two readers of its smaps_rollup held that, waiting for
// names_lock to ask whether a mapped file still had its name
// (tests/manual/proc_pid_exit_race.c, on the i386 leg of a suite run).
const struct fs_ops procfs = {
    .name = "proc", .magic = 0x9fa0,
    .may_block = true,
    .mount = proc_mount,
    .umount = proc_umount,
    .open = proc_open,
    .getpath = proc_getpath,
    .stat = proc_stat,
    .fstat = proc_fstat,
    .readlink = proc_readlink,
    .unlink = proc_unlink,
};
