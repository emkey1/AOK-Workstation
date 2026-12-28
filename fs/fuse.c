// FUSE for AOK-Workstation: the /dev/fuse character device and the "fuse" filesystem
// type, speaking FUSE protocol 7.33 to an ordinary guest daemon (libfuse2/3,
// sshfs, rclone, ...). The daemon opens /dev/fuse -- each open is one
// connection -- and calls mount(2) with fd=<n> in the data string; every path
// operation on the mount then becomes a request the daemon reads from that fd
// and answers with a write.
//
// AOK's VFS is path-based while the FUSE protocol is nodeid-based, so each
// operation walks its path from the root node, one name at a time. What the
// daemon has said of a name is kept for as long as it said to, and the file it
// stands for is held until the name is dropped, as Linux does: see
// fs/fuse/names.inc. Whoever uses a node holds it, and lets go AFTER the
// request that names it, never before; no node is ever forgotten more times
// than it was handed out.
//
// Every request wait is interruptible; an interrupted (or fire-and-forget)
// request is marked abandoned and freed by whichever side touches it last.
// The daemon dying with requests in flight fails them all with ENOTCONN, and
// the mount then answers every operation with ENOTCONN until it is unmounted
// -- the same "Transport endpoint is not connected" behavior as real Linux.
//
// fusefs is a may_block filesystem (kernel/fs.h): generic.c and stat.c drop
// names_lock across its calls, because a request blocks on a userspace
// daemon whose own filesystem work may need that lock -- holding it here is
// the classic FUSE deadlock.
//
// mmap is backed by a per-(connection, nodeid) unlinked host temp file
// standing in for the page cache, with a second copy of what the daemon last
// saw so writeback can send only the pages that changed. Private, shared
// read-only and shared writable mappings all work, which is what makes it
// possible to execute a program stored on a mount. Its sync points are
// msync(), fsync() and the last close; read()/write() go straight to the
// daemon rather than through the cache, so the two agree at those points
// rather than continuously.
//
// FUSE_INTERRUPT is sent for a request the daemon has already read -- one
// still queued is simply dropped -- and FUSE_LSEEK is asked before falling
// back to "the whole file is data" for SEEK_DATA/SEEK_HOLE.
//
// Not modeled: readdirplus and splice. The fsopen()-based mount API works:
// fsmount() hands back a handle on the mount without asking the daemon
// (fs/mount.c), since a daemon mounts first and serves after
// (tests/manual/fuse_fsopen.c). See docs/book/ch20-fuse.md.
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "kernel/calls.h"
// host_unlinked_tmpfd / host_fd_mmap: an mmap of a FUSE file is backed by a
// host temp file, the same way tmpfs backs one (see fuse_file_snapshot).
#include "fs/real.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/posix_acl.h"
#include "kernel/task.h"
#include "kernel/pid_ns.h"
#include "kernel/user_ns.h"
#include "kernel/xattr.h"
#include "fs/fd.h"
#include "fs/dev.h"
#include "fs/devices.h"
#include "fs/fuse.h"
#include "fs/poll.h"
#include "fs/stat.h"
#include "util/list.h"
#include "util/sync.h"

// -- wire protocol (linux/fuse.h ABI, fixed layout on every guest arch) --

#define FUSE_KERNEL_VERSION 7
#define FUSE_KERNEL_MINOR_VERSION 33
#define FUSE_ROOT_ID 1
#define FUSE_SUPER_MAGIC 0x65735546

#define FUSE_LOOKUP 1
#define FUSE_FORGET 2
#define FUSE_GETATTR 3
#define FUSE_SETATTR 4
#define FUSE_READLINK 5
#define FUSE_SYMLINK 6
#define FUSE_MKNOD 8
#define FUSE_MKDIR 9
#define FUSE_UNLINK 10
#define FUSE_RMDIR 11
#define FUSE_RENAME 12
#define FUSE_LINK 13
#define FUSE_OPEN 14
#define FUSE_READ 15
#define FUSE_WRITE 16
#define FUSE_STATFS 17
#define FUSE_RELEASE 18
#define FUSE_FSYNC 20
#define FUSE_SETXATTR 21
#define FUSE_GETXATTR 22
#define FUSE_LISTXATTR 23
#define FUSE_REMOVEXATTR 24
#define FUSE_FLUSH 25
#define FUSE_INIT 26
#define FUSE_OPENDIR 27
#define FUSE_READDIR 28
#define FUSE_RELEASEDIR 29
#define FUSE_FSYNCDIR 30
#define FUSE_ACCESS 34
#define FUSE_CREATE 35
#define FUSE_INTERRUPT 36
#define FUSE_READDIRPLUS 44
#define FUSE_RENAME2 45
#define FUSE_LSEEK 46
#define FUSE_DESTROY 38

#define FATTR_MODE (1 << 0)
#define FATTR_UID (1 << 1)
#define FATTR_GID (1 << 2)
#define FATTR_SIZE (1 << 3)
#define FATTR_ATIME (1 << 4)
#define FATTR_MTIME (1 << 5)
#define FATTR_FH (1 << 6)

#define FUSE_GETATTR_FH (1 << 0)

// FUSE_INIT flags. What is not offered here a daemon may not ask for: libfuse
// ends the session of one that does.
#define FUSE_DONT_MASK (1 << 6)
// It has READDIRPLUS, whose entries come with their attributes, and is to be asked
// for it only where they are wanted (fuse_wants_plus).
#define FUSE_DO_READDIRPLUS (1 << 13)
#define FUSE_READDIRPLUS_AUTO (1 << 14)
// The daemon wants ACLs enforced, and a SETXATTR with its second half.
#define FUSE_POSIX_ACL (1 << 20)
#define FUSE_SETXATTR_EXT (1 << 29)

#define FUSE_SETXATTR_ACL_KILL_SGID (1 << 0)

// The least a daemon may read into, whatever it has said it takes.
#define FUSE_MIN_READ_BUFFER 8192

// What a daemon can say unasked (fuse_dev_notify).
#define FUSE_NOTIFY_POLL 1
#define FUSE_NOTIFY_INVAL_INODE 2
#define FUSE_NOTIFY_INVAL_ENTRY 3
#define FUSE_NOTIFY_STORE 4
#define FUSE_NOTIFY_RETRIEVE 5
#define FUSE_NOTIFY_DELETE 6

struct fuse_in_header {
    uint32_t len;
    uint32_t opcode;
    uint64_t unique;
    uint64_t nodeid;
    uint32_t uid;
    uint32_t gid;
    uint32_t pid;
    uint32_t padding;
};

struct fuse_out_header {
    uint32_t len;
    int32_t error;
    uint64_t unique;
};

struct fuse_wire_attr {
    uint64_t ino;
    uint64_t size;
    uint64_t blocks;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t rdev;
    uint32_t blksize;
    uint32_t padding;
};

struct fuse_entry_out {
    uint64_t nodeid;
    uint64_t generation;
    uint64_t entry_valid;
    uint64_t attr_valid;
    uint32_t entry_valid_nsec;
    uint32_t attr_valid_nsec;
    struct fuse_wire_attr attr;
};

struct fuse_init_in {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
};

struct fuse_init_out {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
    uint16_t max_background;
    uint16_t congestion_threshold;
    uint32_t max_write;
    uint32_t time_gran;
    uint16_t max_pages;
    uint16_t map_alignment;
    uint32_t unused[8];
};

// FUSE_LSEEK asks the daemon where the next data or hole is. Optional: a
// daemon that does not implement it answers ENOSYS, once, and is not asked
// again.
struct fuse_lseek_in {
    uint64_t fh;
    uint64_t offset;
    uint32_t whence;
    uint32_t padding;
};
struct fuse_lseek_out {
    uint64_t offset;
};

// FUSE_INTERRUPT names, in its body, the unique of the request being
// abandoned. It carries no reply.
struct fuse_interrupt_in {
    uint64_t unique;
};

// FUSE_FORGET carries no reply. nlookup is how many of the daemon's lookup
// references to drop.
struct fuse_forget_in {
    uint64_t nlookup;
};

struct fuse_getattr_in {
    uint32_t getattr_flags;
    uint32_t dummy;
    uint64_t fh;
};

struct fuse_attr_out {
    uint64_t attr_valid;
    uint32_t attr_valid_nsec;
    uint32_t dummy;
    struct fuse_wire_attr attr;
};

struct fuse_setattr_in {
    uint32_t valid;
    uint32_t padding;
    uint64_t fh;
    uint64_t size;
    uint64_t lock_owner;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t unused4;
    uint32_t uid;
    uint32_t gid;
    uint32_t unused5;
};

struct fuse_notify_poll {
    uint64_t kh;
};

struct fuse_notify_inode {
    uint64_t nodeid;
    int64_t off;
    int64_t len;
};

struct fuse_notify_entry {
    uint64_t parent;
    uint32_t namelen;
    uint32_t flags;
};

struct fuse_notify_delete {
    uint64_t parent;
    uint64_t child;
    uint32_t namelen;
    uint32_t padding;
};

struct fuse_notify_store {
    uint64_t nodeid;
    uint64_t offset;
    uint32_t size;
    uint32_t padding;
};

struct fuse_open_in {
    uint32_t flags;
    uint32_t open_flags;
};

struct fuse_open_out {
    uint64_t fh;
    uint32_t open_flags;
    uint32_t padding;
};

struct fuse_create_in {
    uint32_t flags;
    uint32_t mode;
    uint32_t umask;
    uint32_t padding;
};

struct fuse_read_in {
    uint64_t fh;
    uint64_t offset;
    uint32_t size;
    uint32_t read_flags;
    uint64_t lock_owner;
    uint32_t flags;
    uint32_t padding;
};

struct fuse_write_in {
    uint64_t fh;
    uint64_t offset;
    uint32_t size;
    uint32_t write_flags;
    uint64_t lock_owner;
    uint32_t flags;
    uint32_t padding;
};

struct fuse_write_out {
    uint32_t size;
    uint32_t padding;
};

struct fuse_release_in {
    uint64_t fh;
    uint32_t flags;
    uint32_t release_flags;
    uint64_t lock_owner;
};

struct fuse_flush_in {
    uint64_t fh;
    uint32_t unused;
    uint32_t padding;
    uint64_t lock_owner;
};

struct fuse_fsync_in {
    uint64_t fh;
    uint32_t fsync_flags;
    uint32_t padding;
};

#define FUSE_COMPAT_SETXATTR_IN_SIZE 8
struct fuse_setxattr_in {
    uint32_t size;
    uint32_t flags;
    uint32_t setxattr_flags; // from here on with FUSE_SETXATTR_EXT
    uint32_t padding;
};
// (A GETXATTR's and a LISTXATTR's have a size and four bytes of nothing, as the
// first half of that, and so has the answer to one that asks for the size.)
struct fuse_getxattr_out {
    uint32_t size;
    uint32_t padding;
};
struct fuse_mkdir_in {
    uint32_t mode;
    uint32_t umask;
};

struct fuse_mknod_in {
    uint32_t mode;
    uint32_t rdev;
    uint32_t umask;
    uint32_t padding;
};

struct fuse_rename_in {
    uint64_t newdir;
};

struct fuse_rename2_in {
    uint64_t newdir;
    uint32_t flags;
    uint32_t padding;
};

struct fuse_link_in {
    uint64_t oldnodeid;
};

struct fuse_kstatfs {
    uint64_t blocks;
    uint64_t bfree;
    uint64_t bavail;
    uint64_t files;
    uint64_t ffree;
    uint32_t bsize;
    uint32_t namelen;
    uint32_t frsize;
    uint32_t padding;
    uint32_t spare[6];
};

struct fuse_dirent {
    uint64_t ino;
    uint64_t off;
    uint32_t namelen;
    uint32_t type;
    // char name[]; padded so the next fuse_dirent is 8-byte aligned
};
#define FUSE_DIRENT_ALIGN(x) (((x) + 7) & ~7ul)

// Without FUSE_MAX_PAGES negotiation the protocol caps a request's payload at
// 32 pages; stay at that for reads, and at min(this, daemon max_write) for
// writes.
#define FUSE_MAX_TRANSFER (128 * 1024)
#define FUSE_READDIR_CHUNK 8192

// -- connection --

// -- the page cache stand-in behind mmap ---------------------------------
//
// Linux backs a FUSE mapping with the page cache: every process that maps a
// node maps the SAME pages, so a store through one mapping is visible through
// another, and dirty pages go back to the daemon as FUSE_WRITEs. Measured
// against Devuan (Linux 6.12): MAP_PRIVATE, read-only MAP_SHARED and writable
// MAP_SHARED all succeed on a FUSE file, and a store through a writable
// shared mapping does reach the daemon.
//
// AOK has no page cache, so one stands in: an unlinked host temp file per
// (connection, nodeid), created on the first mmap of that node and shared by
// every mapping of it afterwards. Mapping that host file gives the guest the
// same sharing the page cache would, for nothing -- two processes mapping one
// node land on the same host pages.
//
// Writeback has to know WHICH bytes the guest changed, and there is no dirty
// bit to consult. So a second, identical temp file keeps a copy of what the
// daemon last saw; writeback diffs the two a page at a time and sends only
// the pages that differ. An untouched mapping therefore costs no FUSE_WRITEs
// at all, and a one-page store in a large file sends exactly one page --
// which is the granularity Linux writes back at too.
//
// Where this still differs from Linux, and the docs say so: read() and
// write() go straight to the daemon rather than through the cache, so a
// mapping and a read() of the same node are coherent only at the sync
// points -- msync(), fsync(), and the last close of the file.
struct fuse_cache {
    struct list node;   // conn->caches
    lock_t lock;        // the two host files' contents; never held over ->lock
    uint64_t nodeid;
    unsigned refcount;  // open files holding it; guarded by conn->lock
    int host_fd;        // what the guest maps
    int pristine_fd;    // what the daemon last saw
    uint64_t size;      // the node's size when the cache was filled
    // A writable shared mapping was created on it. Atomic and not under
    // ->lock because it is set from fusefs_fd_mmap, which may take no lock a
    // daemon round trip could be holding -- see the note there.
    atomic_bool writable;
};

// What is known of the files and names of a mount (fs/fuse/names.inc).
#define FUSE_NAME_BUCKETS 4096
#define FUSE_NAMES_MAX 16384

struct fuse_node {
    struct fuse_node *hash_next;
    uint64_t nodeid;
    uint64_t nlookup;       // times the daemon has handed it out
    unsigned refs;          // names it has, names in it, and uses
    struct list children;   // names in it
    struct fuse_node *work; // on a list of nodes to prune or to forget
    bool pruning;
    struct fuse_wire_attr attr;
    uint64_t attr_until, attr_epoch;
    uint64_t attr_version;  // counts the times `attr` was learnt
    // Its access ACL (fs/fuse/xattr.inc), of no size if it has none, learnt
    // with `attr` at acl_version.
    bool acl_known;
    uint32_t acl_size;
    uint64_t acl_version;
    void *acl;
    bool plus_wanted;       // a directory whose names were being looked up
};

struct fuse_name {
    struct fuse_name *hash_next;
    struct list siblings;   // parent->children
    struct list lru;        // least recently used first
    struct fuse_node *parent;
    struct fuse_node *node; // NULL: the daemon said there is no such file
    uint64_t until, epoch;
    uint64_t call;          // the system call that asked (fuse_this_call), or 0
    uint32_t hash;
    bool listed;            // came with a READDIRPLUS and has not been used
    char name[];
};

struct fuse_names {
    lock_t lock;            // everything here, and in its nodes and names
    struct fuse_node *nodes[FUSE_NAME_BUCKETS];
    struct fuse_name *names[FUSE_NAME_BUCKETS];
    struct fuse_node root;
    struct list lru;
    unsigned count;
    uint64_t epoch;         // what was learnt in an earlier one is asked again
    uint64_t names_seq, attrs_seq;
};

struct fuse_conn {
    atomic_uint refcount;
    lock_t lock;        // protects everything below
    cond_t cond;        // wakes the daemon's read and every reply waiter
    struct list pending;     // queued for the daemon to read
    struct list processing;  // read by the daemon, awaiting its reply
    struct list caches;      // struct fuse_cache, one per mmap'd nodeid
    uint64_t next_unique;
    bool initialized;   // the FUSE_INIT reply has arrived
    bool dead;          // daemon fd closed, INIT refused, or unmounted
    uint32_t max_write; // from the daemon's init reply
    bool dont_mask;     // the daemon applies the umask itself (FUSE_DONT_MASK)
    // The daemon answered ENOSYS to FUSE_LSEEK, so do not ask again. Linux
    // keeps the same latch (fc->no_lseek) for the same reason: one refusal
    // is a property of the daemon, not of the call.
    bool no_lseek;
    bool no_flush;      // likewise FUSE_FLUSH (fc->no_flush)
    atomic_bool no_xattr[4]; // likewise FUSE_SETXATTR and the three after it
    bool posix_acl;     // the daemon has ACLs enforced (FUSE_POSIX_ACL)
    bool setxattr_ext;  // and takes all of a fuse_setxattr_in
    bool readdirplus, readdirplus_auto;
    // A dying task's bounded wait expired on this connection, so the daemon
    // is not answering. Exit closes every descriptor a process holds, and
    // paying the bound again for each of them would make a wedged mount cost
    // seconds per open file. Cleared by the next reply that does arrive, so a
    // daemon that was merely slow is not written off permanently.
    bool exit_gave_up;

    // The /dev/fuse fd for poll wakeups. Its own lock so a wakeup (which
    // takes poll locks) never runs under ->lock; never held nested with it.
    lock_t dev_fd_lock;
    struct fd *dev_fd;

    // The namespaces the connection speaks in (Linux's fc->user_ns and
    // fc->pid_ns): a request carries its sender's ids as `user_ns` has them
    // and its thread's number as `pid_ns` has it, and the ids a reply gives
    // are read back through `user_ns`. Those of whoever opened /dev/fuse
    // (user_ns) and of the mounter (pid_ns), which mount() holds to be the
    // same user namespace. References, set once.
    struct user_namespace *user_ns;
    struct pid_namespace *pid_ns;
    bool mounted;
    // Who may use the mount (fuse_allows_current): the mount's user_id and
    // group_id, kernel ids, unless allow_other.
    uid_t_ user_id;
    uid_t_ group_id;
    bool allow_other;
    bool default_permissions;   // the kernel checks modes, not the daemon
    atomic_bool no_access;      // the daemon has no FUSE_ACCESS

    struct fuse_names names;
};

struct fuse_req {
    struct list queue;  // on pending or processing, or detached (list_null)
    uint64_t unique;
    uint32_t opcode;
    char *in;           // fuse_in_header + args, contiguous
    size_t in_len;
    char *out;          // reply body copy, owned by the waiter once answered
    size_t out_len;
    int err;            // the reply header's (negative) error
    bool answered;
    bool abandoned;     // nobody will collect the reply; free on completion
    bool is_init;
    // The daemon has read this request off /dev/fuse. Only then is there any
    // point interrupting it: one still on `pending` has never been seen, and
    // telling a daemon to interrupt a request it has not read is a request
    // for a unique it cannot match. Set under conn->lock in fuse_dev_read.
    bool sent;
};

// Refcount is atomic: retain/release need no lock, and release must be called
// WITHOUT conn->lock held -- dropping the last reference frees the lock too.
static void fuse_conn_retain(struct fuse_conn *conn) {
    conn->refcount++;
}

static void fuse_req_free(struct fuse_req *req) {
#ifndef __clang_analyzer__  // which does not see that it has left its list
    free(req->in);
    free(req->out);
    free(req);
#else
    (void) req;
#endif
}

static void fuse_cache_free(struct fuse_cache *cache) {
    if (cache->host_fd >= 0)
        close(cache->host_fd);
    if (cache->pristine_fd >= 0)
        close(cache->pristine_fd);
    free(cache);
}

static void fuse_names_free(struct fuse_names *names);

static void fuse_conn_release(struct fuse_conn *conn) {
    if (--conn->refcount > 0)
        return;
    // Both holders (device fd and mount) are gone, so nothing can be waiting
    // on any request: every remaining one is abandoned or never-collected.
    struct fuse_req *req, *tmp;
    list_for_each_entry_safe(&conn->pending, req, tmp, queue) {
        list_remove(&req->queue);
        fuse_req_free(req);
    }
    list_for_each_entry_safe(&conn->processing, req, tmp, queue) {
        list_remove(&req->queue);
        fuse_req_free(req);
    }
    // Any cache still here outlived every fd that could write it back -- the
    // mapping holds a reference to the fd, so a live mapping keeps its fd,
    // and its fd keeps this connection. Nothing to flush, just host fds to
    // return.
    struct fuse_cache *cache, *cache_tmp;
    list_for_each_entry_safe(&conn->caches, cache, cache_tmp, node) {
        list_remove(&cache->node);
        fuse_cache_free(cache);
    }
    fuse_names_free(&conn->names);
    cond_destroy(&conn->cond);
    user_ns_release(conn->user_ns);
    pid_ns_release(conn->pid_ns);
    free(conn);
}

// Wake a daemon blocked in poll/select on /dev/fuse. Called without ->lock.
// Tell the daemon a request it is working on has been abandoned.
//
// Advisory by protocol: the daemon may act on it and answer the original with
// EINTR, may ignore it and answer normally, or may not implement it at all.
// AOK handles every one of those already -- the abandoned request is freed by
// whichever side touches it last, exactly as before. What changes is that a
// daemon doing something expensive now has the chance to stop, instead of
// finishing work for a caller that walked away. sshfs over a dead link is the
// case that matters.
//
// Must be called WITHOUT conn->lock: fuse_conn_call takes it.
static void fuse_interrupt(struct fuse_conn *conn, uint64_t unique);

static void fuse_conn_wake_daemon(struct fuse_conn *conn, int events) {
    lock(&conn->dev_fd_lock, 0);
    if (conn->dev_fd != NULL)
        poll_wakeup(conn->dev_fd, events);
    unlock(&conn->dev_fd_lock);
}

// End the connection: fail present and future requests, wake everyone.
// Called without ->lock.
static void fuse_conn_kill(struct fuse_conn *conn) {
    lock(&conn->lock, 0);
    conn->dead = true;
    // Reply waiters see ->dead and clean up their own requests; abandoned
    // ones have no owner left, so sweep them here.
    struct fuse_req *req, *tmp;
    list_for_each_entry_safe(&conn->pending, req, tmp, queue) {
        if (req->abandoned || req->is_init) {
            list_remove(&req->queue);
            fuse_req_free(req);
        }
    }
    list_for_each_entry_safe(&conn->processing, req, tmp, queue) {
        if (req->abandoned || req->is_init) {
            list_remove(&req->queue);
            fuse_req_free(req);
        }
    }
    notify(&conn->cond);
    unlock(&conn->lock);
    fuse_conn_wake_daemon(conn, POLL_READ | POLL_HUP);
}

// Requests the daemon must not answer; freed as soon as it has read them.
// Opcodes the protocol says get no reply. A request for one of these is freed
// the moment the daemon reads it, rather than being parked on `processing`
// waiting for an answer that is never coming.
static bool fuse_opcode_no_reply(uint32_t opcode) {
    return opcode == FUSE_FORGET || opcode == FUSE_DESTROY ||
           opcode == FUSE_INTERRUPT;
}

// Build and enqueue one request. With `wait`, blocks (interruptibly) for the
// reply: on success the reply body is left in *out/*out_len (caller frees;
// pass NULL to discard) and the daemon's error comes back as the negative
// return. Without `wait`, the request is fire-and-forget.
// The umask of a request that creates something. The daemon is always told it,
// and one that said it applies it (a default ACL can stand in for it) gets the
// mode as the program gave it, with what the umask took put back. Called once
// the handshake has said which.
static void fuse_put_umask(struct fuse_conn *conn, uint32_t opcode, char *arg) {
    uint32_t *mode, *umask;
    if (opcode == FUSE_CREATE) {
        struct fuse_create_in *in = (struct fuse_create_in *) arg;
        mode = &in->mode;
        umask = &in->umask;
    } else if (opcode == FUSE_MKDIR) {
        struct fuse_mkdir_in *in = (struct fuse_mkdir_in *) arg;
        mode = &in->mode;
        umask = &in->umask;
    } else if (opcode == FUSE_MKNOD) {
        struct fuse_mknod_in *in = (struct fuse_mknod_in *) arg;
        mode = &in->mode;
        umask = &in->umask;
    } else {
        return;
    }
    if (current == NULL || current->fs == NULL)
        return;
    *umask = current->fs->umask;
    if (conn->dont_mask)
        *mode |= posix_acl_umasked;
}

static int fuse_conn_call(struct fuse_conn *conn, uint32_t opcode, uint64_t nodeid,
        const void *arg1, size_t len1, const void *arg2, size_t len2,
        void **out, size_t *out_len, bool wait) {
    size_t in_len = sizeof(struct fuse_in_header) + len1 + len2;
    struct fuse_req *req = calloc(1, sizeof(*req));
    if (req == NULL)
        return _ENOMEM;
    req->in = malloc(in_len);
    if (req->in == NULL) {
        free(req);
        return _ENOMEM;
    }
    struct fuse_in_header *hdr = (struct fuse_in_header *) req->in;
    *hdr = (struct fuse_in_header) {
        .len = (uint32_t) in_len,
        .opcode = opcode,
        .nodeid = nodeid,
    };
    // Who asks, as the connection's namespaces have it (fuse_fill_in_header):
    // fsuid and fsgid through its user namespace, the thread's id through
    // its pid namespace (0 for one it cannot see). An id that namespace has
    // no number for cannot be told to the daemon at all, and the request is
    // EOVERFLOW, as fuse_simple_request answers. INIT, DESTROY, FORGET and
    // INTERRUPT carry no sender (args->nocreds).
    if (current != NULL && opcode != FUSE_INIT && !fuse_opcode_no_reply(opcode)) {
        uid_t_ uid = user_ns_from_kuid(conn->user_ns, current->fsuid);
        uid_t_ gid = user_ns_from_kgid(conn->user_ns, current->fsgid);
        if (uid == USER_NS_INVALID_ID || gid == USER_NS_INVALID_ID) {
            free(req->in);
            free(req);
            return _EOVERFLOW;
        }
        hdr->uid = uid;
        hdr->gid = gid;
        hdr->pid = (uint32_t) pid_ns_shown(conn->pid_ns, current->pid);
    }
    if (len1 > 0)
        memcpy(req->in + sizeof(*hdr), arg1, len1);
    if (len2 > 0)
        memcpy(req->in + sizeof(*hdr) + len1, arg2, len2);
    req->in_len = in_len;
    req->opcode = opcode;
    req->is_init = opcode == FUSE_INIT;
    req->abandoned = !wait && !req->is_init;
    list_init(&req->queue);

    // A task on its way out cannot wait indefinitely for anything. Its
    // address space is torn down before its fd table (kernel/exit.c), so a
    // mapping's writeback runs while it is dying -- and if the daemon was one
    // of this process's own threads, that thread is already gone and no
    // answer is ever coming. Linux reaches the same place from the other
    // side: its FUSE waits are killable, and a dying task's return at once.
    //
    // A bound rather than a refusal to wait, because refusing loses data.
    // Measured on Devuan: a process that stores through a shared mapping and
    // exits without unmapping or syncing still has those stores reach the
    // daemon, which is only possible if the exit path waits for it. Two
    // seconds is far longer than a daemon in another process -- the normal
    // case, and the recoverable one -- needs, and finite for the one that
    // cannot answer at all.
    static const struct timespec exit_bound = {.tv_sec = 2, .tv_nsec = 0};
    static const struct timespec gave_up_bound = {.tv_sec = 0, .tv_nsec = 0};
    bool dying = current != NULL && (current->exiting || current->mm_teardown);
    struct timespec deadline = conn->exit_gave_up ? gave_up_bound : exit_bound;
    struct timespec *wait_bound = dying ? &deadline : NULL;

    lock(&conn->lock, 0);
    // Both waits below are wait_for_blocked: they are reached from stat,
    // getdents, mkdir, unlink and the rest, none of which marks the task
    // io_block the way read and write do. With plain wait_for a process
    // waiting on its daemon read 'R' and counted toward the load average, and
    // a sibling thread's mmap poked the wait into a spurious EINTR -- which
    // also sent the daemon a FUSE_INTERRUPT for a request nobody interrupted.
    //
    // Everything except INIT itself queues behind a completed handshake, so
    // the daemon never sees a request it hasn't negotiated struct sizes for.
    if (wait && opcode != FUSE_INIT) {
        while (!conn->initialized && !conn->dead) {
            if (wait_for_blocked(&conn->cond, &conn->lock, wait_bound)) {
                unlock(&conn->lock);
                fuse_req_free(req);
                return _EINTR;
            }
        }
    }
    if (conn->dead) {
        unlock(&conn->lock);
        fuse_req_free(req);
        return _ENOTCONN;
    }
    fuse_put_umask(conn, opcode, req->in + sizeof(*hdr));
    req->unique = ++conn->next_unique;
    hdr->unique = req->unique;
    list_add_tail(&conn->pending, &req->queue);
    notify(&conn->cond);
    unlock(&conn->lock);
    fuse_conn_wake_daemon(conn, POLL_READ);
    if (!wait)
        return 0;

    lock(&conn->lock, 0);
    while (!req->answered && !conn->dead) {
        if (wait_for_blocked(&conn->cond, &conn->lock, wait_bound)) {
            if (dying)
                conn->exit_gave_up = true;
            // Interrupted. If the daemon hasn't read it yet it can be pulled
            // back; once read, the eventual reply (or conn death) frees it.
            if (!list_null(&req->queue) && !req->answered) {
                // Only a request the daemon has actually READ is worth
                // interrupting; one still queued has never been seen.
                bool tell_daemon = req->sent;
                uint64_t abandoned_unique = req->unique;
                req->abandoned = true;
                unlock(&conn->lock);
                if (tell_daemon)
                    fuse_interrupt(conn, abandoned_unique);
                return _EINTR;
            }
            // Answered in the race window: fall through and use the reply.
            break;
        }
    }
    if (!req->answered) {
        // Connection died. The request may still be on a list; detach it.
        list_remove_safe(&req->queue);
        unlock(&conn->lock);
        fuse_req_free(req);
        return _ENOTCONN;
    }
    int err = req->err;
    if (err == 0 && out != NULL) {
        *out = req->out;
        if (out_len != NULL)
            *out_len = req->out_len;
        req->out = NULL;
    }
    unlock(&conn->lock);
    fuse_req_free(req);
    return err;
}

// -- names and nodes --

#include "fs/fuse/names.inc"

// -- /dev/fuse --

static void fuse_interrupt(struct fuse_conn *conn, uint64_t unique) {
    struct fuse_interrupt_in in = {.unique = unique};
    fuse_conn_call(conn, FUSE_INTERRUPT, 0, &in, sizeof(in), NULL, 0,
            NULL, NULL, false);
}

static ssize_t fuse_dev_read(struct fd *fd, void *buf, size_t bufsize) {
    struct fuse_conn *conn = fd->data;
    lock(&conn->lock, 0);
    size_t least = sizeof(struct fuse_in_header) + sizeof(struct fuse_write_in) + (conn->initialized ? conn->max_write : 0);
    if (bufsize < least || bufsize < FUSE_MIN_READ_BUFFER) {
        unlock(&conn->lock);
        return _EINVAL;
    }
    struct fuse_req *req;
    for (;;) {
        if (!list_empty(&conn->pending)) {
            req = list_first_entry(&conn->pending, struct fuse_req, queue);
            if (req->in_len <= bufsize)
                break;
            // Longer than any WRITE it takes, which only an attribute is: the
            // daemon never sees it.
            list_remove(&req->queue);
            list_init(&req->queue);
            if (req->abandoned) {
                fuse_req_free(req);
                continue;
            }
            req->err = req->opcode == FUSE_SETXATTR ? _E2BIG : _EIO;
            req->answered = true;
            notify(&conn->cond);
            continue;
        }
        if (conn->dead) {
            unlock(&conn->lock);
            return _ENODEV; // aborted/unmounted: tells libfuse's loop to exit
        }
        if (fd->flags & O_NONBLOCK_) {
            unlock(&conn->lock);
            return _EAGAIN;
        }
        if (wait_for_blocked(&conn->cond, &conn->lock, NULL)) {
            unlock(&conn->lock);
            return _EINTR;
        }
    }
    size_t len = req->in_len;
    memcpy(buf, req->in, len);
    list_remove(&req->queue);
    if (fuse_opcode_no_reply(req->opcode)) {
        fuse_req_free(req);
    } else {
        req->sent = true;
        list_init(&req->queue);
        list_add_tail(&conn->processing, &req->queue);
    }
    unlock(&conn->lock);
    return (ssize_t) len;
}

// Parse the daemon's FUSE_INIT reply. Called with conn->lock held.
static void fuse_conn_handle_init(struct fuse_conn *conn, struct fuse_req *req) {
    if (req->err < 0 || req->out_len < 8) {
        conn->dead = true;
        return;
    }
    struct fuse_init_out init;
    memset(&init, 0, sizeof(init));
    memcpy(&init, req->out, req->out_len < sizeof(init) ? req->out_len : sizeof(init));
    if (init.major != FUSE_KERNEL_VERSION) {
        conn->dead = true;
        return;
    }
    conn->max_write = init.max_write >= 4096 ? init.max_write : 4096;
    if (conn->max_write > FUSE_MAX_TRANSFER)
        conn->max_write = FUSE_MAX_TRANSFER;
    conn->dont_mask = (init.flags & FUSE_DONT_MASK) != 0;
    conn->posix_acl = (init.flags & FUSE_POSIX_ACL) != 0;
    conn->setxattr_ext = (init.flags & FUSE_SETXATTR_EXT) != 0;
    conn->readdirplus = (init.flags & FUSE_DO_READDIRPLUS) != 0;
    conn->readdirplus_auto = (init.flags & FUSE_READDIRPLUS_AUTO) != 0;
    conn->initialized = true;
}

// The daemon says a name is no longer what it was, or is gone.
static int fuse_notify_gone(struct fuse_conn *conn, uint64_t parent, uint64_t child,
        const char *name, uint32_t namelen, size_t len) {
    char copy[NAME_MAX + 1];
    if (namelen > NAME_MAX)
        return _ENAMETOOLONG;
    if (len != (size_t) namelen + 1)
        return _EINVAL;
    memcpy(copy, name, namelen);
    copy[namelen] = '\0';
    lock(&conn->names.lock, 0);
    struct fuse_node *dir = fuse_node_find(&conn->names, parent);
    if (dir != NULL)
        dir->refs++;
    unlock(&conn->names.lock);
    if (dir == NULL)
        return _ENOENT;
    bool known = fuse_name_gone(conn, dir, copy, child, false);
    fuse_node_put(conn, dir);
    return known ? 0 : _ENOENT;
}

// A message the daemon sends unasked: `unique` is 0 and the error field has the
// code. They are about what the kernel has cached: names, attributes and, here,
// the contents of mapped files. ENOENT says there was nothing of the kind.
static int fuse_dev_notify(struct fuse_conn *conn, int code, const char *body, size_t len) {
    switch (code) {
        case FUSE_NOTIFY_POLL:
            return len == sizeof(struct fuse_notify_poll) ? 0 : _EINVAL;
        case FUSE_NOTIFY_INVAL_INODE: {
            struct fuse_notify_inode inode;
            if (len != sizeof(inode))
                return _EINVAL;
            memcpy(&inode, body, sizeof(inode));
            lock(&conn->names.lock, 0);
            struct fuse_node *node = fuse_node_find(&conn->names, inode.nodeid);
            conn->names.attrs_seq++;
            if (node != NULL)
                node->attr_until = 0;
            unlock(&conn->names.lock);
            if (node == NULL)
                return _ENOENT;
            // A negative offset is about the attributes alone.
            if (inode.off < 0)
                return 0;
            // A file mapped from now on is read anew. One that is mapped
            // already keeps what it has, and so does one mapped for writing,
            // whose stores the daemon has not seen.
            struct fuse_cache *cache;
            lock(&conn->lock, 0);
            list_for_each_entry(&conn->caches, cache, node) {
                if (cache->nodeid == inode.nodeid && !atomic_load(&cache->writable)) {
                    list_remove(&cache->node);
                    list_init(&cache->node);
                    break;
                }
            }
            unlock(&conn->lock);
            return 0;
        }
        case FUSE_NOTIFY_INVAL_ENTRY: {
            struct fuse_notify_entry entry;
            if (len < sizeof(entry))
                return _EINVAL;
            memcpy(&entry, body, sizeof(entry));
            return fuse_notify_gone(conn, entry.parent, 0, body + sizeof(entry), entry.namelen, len - sizeof(entry));
        }
        case FUSE_NOTIFY_DELETE: {
            struct fuse_notify_delete del;
            if (len < sizeof(del))
                return _EINVAL;
            memcpy(&del, body, sizeof(del));
            return fuse_notify_gone(conn, del.parent, del.child, body + sizeof(del), del.namelen, len - sizeof(del));
        }
        case FUSE_NOTIFY_STORE: {
            struct fuse_notify_store store;
            if (len < sizeof(store))
                return _EINVAL;
            memcpy(&store, body, sizeof(store));
            if (len != sizeof(store) + (size_t) store.size)
                return _EINVAL;
            // The contents are not kept, but it may have grown the file.
            fuse_names_expire(conn);
            return 0;
        }
        case FUSE_NOTIFY_RETRIEVE:
            // Asks for cached contents. Linux's answer for a file it has none of.
            return _ENOENT;
        default:
            return _EINVAL;
    }
}

// A whole reply on its way from a pipe to /dev/fuse. libfuse puts the header in
// the pipe with vmsplice before it knows how much it will read from the file,
// and corrects the length afterwards in its own memory, which on Linux is what
// the pipe holds. Here the pipe has the bytes as they were (do_vmsplice), so
// the length is taken from what the daemon asks to have moved.
bool fuse_dev_is(struct fd *fd) {
    return fd->ops == &fuse_dev.fd;
}

void fuse_dev_spliced(struct fd *fd, void *buf, size_t size) {
    struct fuse_out_header hdr;
    if (!fuse_dev_is(fd) || size < sizeof(hdr))
        return;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.len > size) {
        hdr.len = (uint32_t) size;
        memcpy(buf, &hdr, sizeof(hdr));
    }
}

// The most a request's answer may carry, where it is less than anything.
static size_t fuse_answer_max(const struct fuse_req *req) {
    uint32_t size;
    switch (req->opcode) {
        case FUSE_GETXATTR: case FUSE_LISTXATTR:
            memcpy(&size, req->in + sizeof(struct fuse_in_header), sizeof(size));
            return size != 0 ? size : sizeof(struct fuse_getxattr_out);
        case FUSE_SETXATTR: case FUSE_REMOVEXATTR:
            return 0;
        default:
            return SIZE_MAX;
    }
}

static ssize_t fuse_dev_write(struct fd *fd, const void *buf, size_t bufsize) {
    struct fuse_conn *conn = fd->data;
    struct fuse_out_header hdr;
    if (bufsize < sizeof(hdr))
        return _EINVAL;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.len != bufsize)
        return _EINVAL;
    if (hdr.unique == 0) {
        int err = fuse_dev_notify(conn, hdr.error, (const char *) buf + sizeof(hdr), bufsize - sizeof(hdr));
        return err < 0 ? err : (ssize_t) bufsize;
    }
    if (hdr.error > 0 || hdr.error < -4095)
        return _EINVAL;
    if (hdr.error != 0 && bufsize != sizeof(hdr))
        return _EINVAL; // an error reply carries no body

    lock(&conn->lock, 0);
    struct fuse_req *req = NULL, *cur;
    list_for_each_entry(&conn->processing, cur, queue) {
        if (cur->unique == hdr.unique) {
            req = cur;
            break;
        }
    }
    if (req == NULL) {
        // Unknown unique: the waiter was interrupted and its request swept,
        // or the daemon replied twice. Linux answers ENOENT; so do we.
        unlock(&conn->lock);
        return _ENOENT;
    }
    // The daemon is answering after all.
    conn->exit_gave_up = false;
    list_remove(&req->queue);
    list_init(&req->queue);
    req->err = hdr.error;
    req->out_len = bufsize - sizeof(hdr);
    ssize_t written = (ssize_t) bufsize;
    if (req->out_len > fuse_answer_max(req)) {
        req->err = _EIO;
        req->out_len = 0;
        written = _EINVAL;
    }
    if (req->out_len > 0) {
        req->out = malloc(req->out_len);
        if (req->out == NULL) {
            req->err = _ENOMEM;
            req->out_len = 0;
        } else {
            memcpy(req->out, (const char *) buf + sizeof(hdr), req->out_len);
        }
    }
    if (req->is_init) {
        fuse_conn_handle_init(conn, req);
        fuse_req_free(req);
        notify(&conn->cond);
        unlock(&conn->lock);
        return (ssize_t) bufsize;
    }
    if (req->abandoned) {
        unlock(&conn->lock);
        fuse_answered_late(conn, req);
        fuse_req_free(req);
        return written;
    }
    req->answered = true;
    notify(&conn->cond);
    unlock(&conn->lock);
    return written;
}

static int fuse_dev_poll(struct fd *fd) {
    struct fuse_conn *conn = fd->data;
    int events = POLL_WRITE;
    lock(&conn->lock, 0);
    if (!list_empty(&conn->pending) || conn->dead)
        events |= POLL_READ;
    if (conn->dead)
        events |= POLL_HUP;
    unlock(&conn->lock);
    return events;
}

static int fuse_dev_close(struct fd *fd) {
    struct fuse_conn *conn = fd->data;
    if (conn == NULL)
        return 0;
    lock(&conn->dev_fd_lock, 0);
    conn->dev_fd = NULL;
    unlock(&conn->dev_fd_lock);
    fuse_conn_kill(conn);
    fuse_conn_release(conn);
    return 0;
}

static int fuse_dev_open_fd(int major, int minor, struct fd *fd) {
    (void) major;
    if (minor != DEV_FUSE_MINOR)
        return _ENXIO;
    struct fuse_conn *conn = calloc(1, sizeof(*conn));
    if (conn == NULL)
        return _ENOMEM;
    conn->refcount = 1; // the device fd's reference
    lock_init(&conn->lock, "fuse_conn\0");
    lock_init(&conn->dev_fd_lock, "fuse_dev_fd\0");
    cond_init(&conn->cond);
    list_init(&conn->pending);
    list_init(&conn->processing);
    list_init(&conn->caches);
    fuse_names_init(&conn->names);
    conn->max_write = FUSE_MAX_TRANSFER;
    conn->dev_fd = fd;
    // Whoever opens the device names the user namespace the connection
    // speaks in (the opener's f_cred->user_ns, which fuse_fill_super holds
    // the mount's to).
    conn->user_ns = user_ns_retain(current_user_ns());
    fd->data = conn;
    return 0;
}

struct dev_ops fuse_dev = {
    .open = fuse_dev_open_fd,
    .fd = {
        .read = fuse_dev_read,
        .write = fuse_dev_write,
        .poll = fuse_dev_poll,
        .close = fuse_dev_close,
        .anon_inode_class = "[fuse]",
    },
};

// -- the fuse filesystem --

static struct fuse_conn *fuse_mount_conn(struct mount *mount) {
    return mount->data;
}

// fuse_allow_current_process: with allow_other, anyone in the connection's
// user namespace or one below it; otherwise only a task whose uid, euid and
// suid are all the mount's user_id and whose gid, egid and sgid are all its
// group_id. Everyone else is refused the mount (EACCES), root included --
// a daemon is its user's, and one that hangs or lies hangs or lies to nobody
// else. (Linux's allow_sys_admin_access, off by default, is not here.)
static bool fuse_allows_current(struct fuse_conn *conn) {
    if (current == NULL)
        return true;
    if (conn->allow_other)
        return user_ns_in(current_user_ns(), conn->user_ns);
    return current->uid == conn->user_id && current->euid == conn->user_id &&
        current->suid == conn->user_id && current->gid == conn->group_id &&
        current->egid == conn->group_id && current->sgid == conn->group_id;
}

// The mount's connection, for one of the operations that reach the daemon on
// the caller's behalf: NULL with *err ENOTCONN or EACCES.
static struct fuse_conn *fuse_mount_conn_for_current(struct mount *mount, int *err) {
    struct fuse_conn *conn = fuse_mount_conn(mount);
    if (conn == NULL) {
        *err = _ENOTCONN;
        return NULL;
    }
    if (!fuse_allows_current(conn)) {
        *err = _EACCES;
        return NULL;
    }
    return conn;
}

// One mount option's number, or false when it is not there.
static bool fuse_mount_option(const char *info, const char *name, unsigned long *out) {
    size_t len = strlen(name);
    for (const char *at = info; at != NULL && *at != '\0'; ) {
        if (strncmp(at, name, len) == 0 && at[len] == '=') {
            char *end;
            *out = strtoul(at + len + 1, &end, 10);
            return end != at + len + 1;
        }
        at = strchr(at, ',');
        if (at != NULL)
            at++;
    }
    return false;
}

static bool fuse_mount_flag(const char *info, const char *name) {
    size_t len = strlen(name);
    for (const char *at = info; at != NULL && *at != '\0'; ) {
        if (strncmp(at, name, len) == 0 && (at[len] == ',' || at[len] == '\0'))
            return true;
        at = strchr(at, ',');
        if (at != NULL)
            at++;
    }
    return false;
}

static atomic_uint fuse_mounts;

bool fusefs_in_use(void) {
    return atomic_load_explicit(&fuse_mounts, memory_order_relaxed) != 0;
}

// Mount data is libfuse's "fd=7,rootmode=40000,user_id=0,group_id=0[,...]".
static int fusefs_mount(struct mount *mount) {
    const char *info = mount->info != NULL ? mount->info : "";
    const char *fdstr = NULL;
    if (strncmp(info, "fd=", 3) == 0)
        fdstr = info + 3;
    else if ((fdstr = strstr(info, ",fd=")) != NULL)
        fdstr += 4;
    if (fdstr == NULL)
        return _EINVAL;
    fd_t f = (fd_t) atoi(fdstr);
    if (current == NULL)
        return _EINVAL; // fd= only means something on a guest task's table
    struct fd *dev = f_get(f);
    if (dev == NULL)
        return _EBADF;
    if (dev->ops != &fuse_dev.fd)
        return _EINVAL;
    struct fuse_conn *conn = dev->data;
    // The device's opener and the mounter speak for one user namespace
    // (fuse_fill_super: EINVAL otherwise), and one connection serves one
    // mount.
    if (conn->user_ns != current_user_ns())
        return _EINVAL;
    // user_id= and group_id= are the mounter's namespace's ids; libfuse and
    // fusermount always give them. Without them, the mounter's own.
    unsigned long id;
    uid_t_ user_id = current->fsuid, group_id = current->fsgid;
    if (fuse_mount_option(info, "user_id", &id) &&
            (user_id = user_ns_make_kuid(conn->user_ns, (uid_t_) id)) == USER_NS_INVALID_ID)
        return _EINVAL;
    if (fuse_mount_option(info, "group_id", &id) &&
            (group_id = user_ns_make_kgid(conn->user_ns, (uid_t_) id)) == USER_NS_INVALID_ID)
        return _EINVAL;

    lock(&conn->lock, 0);
    if (conn->dead) {
        unlock(&conn->lock);
        return _ENOTCONN;
    }
    if (conn->mounted) {
        unlock(&conn->lock);
        return _EINVAL;
    }
    conn->mounted = true;
    conn->user_id = user_id;
    conn->group_id = group_id;
    conn->allow_other = fuse_mount_flag(info, "allow_other");
    conn->default_permissions = fuse_mount_flag(info, "default_permissions");
    conn->pid_ns = pid_ns_retain(current->pid_ns);
    fuse_conn_retain(conn); // the mount's reference
    unlock(&conn->lock);
    mount->data = conn;

    struct fuse_init_in init = {
        .major = FUSE_KERNEL_VERSION,
        .minor = FUSE_KERNEL_MINOR_VERSION,
        .max_readahead = FUSE_MAX_TRANSFER,
        .flags = FUSE_DONT_MASK | FUSE_POSIX_ACL | FUSE_SETXATTR_EXT |
            FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO,
    };
    // Fire-and-collect: the daemon can only read this after mount(2) returns,
    // so the reply is parsed by the device write path and the first real
    // operation waits on conn->initialized.
    int err = fuse_conn_call(conn, FUSE_INIT, 0, &init, sizeof(init), NULL, 0,
            NULL, NULL, false);
    if (err < 0) {
        fuse_conn_release(conn);
        mount->data = NULL;
        return err;
    }
    atomic_fetch_add(&fuse_mounts, 1);
    return 0;
}

// Runs under mounts_lock (mount_remove), so nothing here may wait on the
// daemon: tell it the session is over and cut every request loose.
static int fusefs_umount(struct mount *mount) {
    struct fuse_conn *conn = fuse_mount_conn(mount);
    if (conn == NULL)
        return 0;
    fuse_conn_call(conn, FUSE_DESTROY, 0, NULL, 0, NULL, 0, NULL, NULL, false);
    fuse_conn_kill(conn);
    fuse_conn_release(conn);
    mount->data = NULL;
    atomic_fetch_sub(&fuse_mounts, 1);
    return 0;
}

// (The daemon's ids are its namespace's: read through it, and one that names
// nobody there is nobody here -- the overflow id a stat shows, as Linux's
// make_kuid gives INVALID_UID.)
static void fuse_attr_to_statbuf(struct fuse_conn *conn, const struct fuse_wire_attr *attr, struct statbuf *stat) {
    memset(stat, 0, sizeof(*stat));
    stat->inode = attr->ino;
    stat->mode = attr->mode;
    stat->nlink = attr->nlink;
    stat->uid = user_ns_make_kuid(conn->user_ns, attr->uid);
    stat->gid = user_ns_make_kgid(conn->user_ns, attr->gid);
    stat->rdev = attr->rdev;
    stat->size = attr->size;
    stat->blksize = attr->blksize != 0 ? attr->blksize : 4096;
    stat->blocks = attr->blocks;
    stat->atime = (int64_t) attr->atime;     // (FUSE carries the sign in a u64)
    stat->atime_nsec = attr->atimensec;
    stat->mtime = (int64_t) attr->mtime;
    stat->mtime_nsec = attr->mtimensec;
    stat->ctime = (int64_t) attr->ctime;
    stat->ctime_nsec = attr->ctimensec;
}

// Resolve a mount-relative path ("" or "/a/b") to its node, the caller's to put
// after the operation that names it, by walking it from the root. attr_out
// (optional) receives the node's attributes.
static int fuse_resolve(struct fuse_conn *conn, const char *path,
        struct fuse_node **node_out, struct fuse_wire_attr *attr_out) {
    // What is remembered does not outlive the daemon.
    lock(&conn->lock, 0);
    bool dead = conn->dead;
    unlock(&conn->lock);
    if (dead)
        return _ENOTCONN;
    lock(&conn->names.lock, 0);
    struct fuse_node *node = &conn->names.root;
    node->refs++;
    unlock(&conn->names.lock);
    char name[NAME_MAX + 1];
    const char *p = path + strspn(path, "/");
    if (*p == '\0' && attr_out != NULL) {
        int err = fuse_node_attr(conn, node, false, 0, attr_out);
        if (err < 0) {
            fuse_node_put(conn, node);
            return err;
        }
    }
    while (*p != '\0') {
        size_t n = strcspn(p, "/");
        if (n > NAME_MAX) {
            fuse_node_put(conn, node);
            return _ENAMETOOLONG;
        }
        memcpy(name, p, n);
        name[n] = '\0';
        p += n;
        p += strspn(p, "/");
        struct fuse_node *child;
        int err = fuse_step(conn, node, name, &child, *p == '\0' ? attr_out : NULL);
        fuse_node_put(conn, node);
        if (err < 0)
            return err;
        node = child;
    }
    *node_out = node;
    return 0;
}

// Resolve a path's parent directory and point name_out at the final
// component (inside `path`, which must outlive the use).
static int fuse_resolve_parent(struct fuse_conn *conn, const char *path,
        struct fuse_node **dir_out, const char **name_out) {
    const char *last = strrchr(path, '/');
    if (last == NULL) {
        // "" or a bare name: the parent is the root
        if (path[0] == '\0')
            return _EINVAL; // the root has no parent to mutate
        *name_out = path;
        return fuse_resolve(conn, "", dir_out, NULL);
    }
    const char *name = last + 1;
    if (name[0] == '\0')
        return _EINVAL;
    char dir[MAX_PATH];
    size_t dir_len = (size_t) (last - path);
    if (dir_len >= sizeof(dir))
        return _ENAMETOOLONG;
    memcpy(dir, path, dir_len);
    dir[dir_len] = '\0';
    int err = fuse_resolve(conn, dir, dir_out, NULL);
    if (err < 0)
        return err;
    *name_out = name;
    return 0;
}

// ESTALE says that what was remembered of the path led somewhere that is gone.
// Linux walks it once more then, asking about every name (LOOKUP_REVAL).
static bool fuse_is_stale(struct mount *mount, intptr_t err) {
    struct fuse_conn *conn = fuse_mount_conn(mount);
    if (err != _ESTALE || conn == NULL)
        return false;
    fuse_names_expire(conn);
    return true;
}
#define FUSE_STALE_RETRY(mount, call) ({ \
    __typeof__(call) _res = (call); \
    if (fuse_is_stale(mount, (intptr_t) _res)) \
        _res = (call); \
    _res; \
})

static int fuse_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    int conn_err;
    struct fuse_conn *conn = fuse_mount_conn_for_current(mount, &conn_err);
    if (conn == NULL)
        return conn_err;
    struct fuse_node *node;
    struct fuse_wire_attr attr;
    int err = fuse_resolve(conn, path, &node, &attr);
    if (err < 0)
        return err;
    fuse_node_put(conn, node);
    fuse_attr_to_statbuf(conn, &attr, stat);
    return 0;
}

static int fusefs_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    return FUSE_STALE_RETRY(mount, fuse_stat(mount, path, stat));
}

// What Linux has in the inode. Names and attributes are kept past the time the
// daemon gave them, only not believed.
static int fusefs_stat_known(struct mount *mount, const char *path, struct statbuf *stat) {
    struct fuse_conn *conn = fuse_mount_conn(mount);
    if (conn == NULL)
        return _ENOTCONN;
    int err = 0;
    char name[NAME_MAX + 1];
    struct fuse_wire_attr attr;
    lock(&conn->names.lock, 0);
    struct fuse_node *node = &conn->names.root;
    for (const char *p = path + strspn(path, "/"); *p != '\0'; p += strspn(p, "/")) {
        size_t n = strcspn(p, "/");
        struct fuse_name *found = NULL;
        if (n <= NAME_MAX) {
            memcpy(name, p, n);
            name[n] = '\0';
            found = fuse_name_find(&conn->names, node, name);
        }
        if (found == NULL || found->node == NULL) {
            err = _ENOENT;
            break;
        }
        node = found->node;
        p += n;
    }
    attr = node->attr;
    unlock(&conn->names.lock);
    if (err == 0)
        fuse_attr_to_statbuf(conn, &attr, stat);
    return err;
}

// -- fuse file fds --

struct fuse_file {
    struct fuse_node *node; // held
    uint64_t nodeid;
    uint64_t fh;
    bool fh_valid;
    bool is_dir;
    char *path; // mount-relative, for getpath
    // readdir stream state, guarded by fd->lock
    char *dirbuf;
    size_t dirbuf_len, dirbuf_pos;
    uint64_t dir_off; // FUSE offset for the next READDIR request
    bool dir_eof;
    // mmap's backing, shared with every other open file on the same node.
    // NULL until the first mmap. Set under fd->lock; the reference is dropped
    // in fusefs_close. See struct fuse_cache.
    struct fuse_cache *cache;
};

// The open flags forwarded to the daemon. AOK's internal flag encoding uses
// the x86 Linux values while the daemon may be an arm64/riscv64 binary whose
// libc disagrees on the rare bits (O_DIRECTORY and friends), so only the
// universally-identical bits that daemons actually act on are forwarded.
static uint32_t fuse_open_flags(int flags) {
    return (uint32_t) (flags & (O_ACCMODE_ | O_APPEND_ | O_NONBLOCK_));
}

static ssize_t fuse_fd_read_once(struct fd *fd, void *buf, size_t bufsize, uint64_t off) {
    struct fuse_file *file = fd->data;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL)
        return _ENOTCONN;
    struct fuse_read_in in = {
        .fh = file->fh,
        .offset = off,
        .size = (uint32_t) bufsize,
    };
    void *out = NULL;
    size_t out_len = 0;
    int err = fuse_conn_call(conn, FUSE_READ, file->nodeid, &in, sizeof(in),
            NULL, 0, &out, &out_len, true);
    if (err < 0)
        return err;
    if (out_len > bufsize)
        out_len = bufsize;
    if (out_len > 0)
        memcpy(buf, out, out_len);
    free(out);
    fuse_attrs_read(conn, file->node);
    return (ssize_t) out_len;
}

// A read or write larger than one request takes several. A file's is not short
// for that: programs do not expect it of a regular file. One that fails after
// some were answered reports those.
static ssize_t fuse_fd_do_read(struct fd *fd, void *buf, size_t bufsize, uint64_t off) {
    size_t done = 0;
    for (;;) {
        size_t want = bufsize - done;
        if (want > FUSE_MAX_TRANSFER)
            want = FUSE_MAX_TRANSFER;
        ssize_t n = fuse_fd_read_once(fd, (char *) buf + done, want, off + done);
        if (n < 0)
            return done > 0 ? (ssize_t) done : n;
        done += (size_t) n;
        if ((size_t) n < want || done == bufsize)
            return (ssize_t) done;
    }
}

static ssize_t fuse_fd_write_once(struct fd *fd, const void *buf, size_t bufsize, uint64_t off) {
    struct fuse_file *file = fd->data;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL)
        return _ENOTCONN;
    struct fuse_write_in in = {
        .fh = file->fh,
        .offset = off,
        .size = (uint32_t) bufsize,
    };
    void *out = NULL;
    size_t out_len = 0;
    int err = fuse_conn_call(conn, FUSE_WRITE, file->nodeid, &in, sizeof(in),
            buf, bufsize, &out, &out_len, true);
    fuse_attrs_changed(conn, file->node);
    if (err < 0)
        return err;
    if (out_len < sizeof(struct fuse_write_out)) {
        free(out);
        return _EIO;
    }
    ssize_t written = (ssize_t) ((struct fuse_write_out *) out)->size;
    free(out);
    if (written < 0 || (size_t) written > bufsize)
        return _EIO;
    return written;
}

static ssize_t fuse_fd_do_write(struct fd *fd, const void *buf, size_t bufsize, uint64_t off) {
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL)
        return _ENOTCONN;
    size_t done = 0;
    for (;;) {
        // Settled: the file was opened by a request that waited for the
        // handshake.
        size_t want = bufsize - done;
        if (want > conn->max_write)
            want = conn->max_write;
        ssize_t n = fuse_fd_write_once(fd, (const char *) buf + done, want, off + done);
        if (n < 0)
            return done > 0 ? (ssize_t) done : n;
        done += (size_t) n;
        if ((size_t) n < want || done == bufsize)
            return (ssize_t) done;
    }
}

// The end of the file as the daemon reports it, or `fallback` when it cannot.
static uint64_t fuse_fd_end_offset(struct fd *fd, uint64_t fallback) {
    struct fuse_file *file = fd->data;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    struct fuse_wire_attr attr;
    if (conn != NULL &&
            fuse_getattr(conn, file->node, file->fh_valid, file->fh, &attr) == 0)
        return attr.size;
    return fallback;
}

// O_APPEND is honored here rather than trusting the daemon's backing fd:
// find the current size and write there.
static uint64_t fuse_fd_write_offset(struct fd *fd) {
    if (fd->flags & O_APPEND_)
        return fuse_fd_end_offset(fd, fd->offset);
    return fd->offset;
}

static ssize_t fusefs_fd_read(struct fd *fd, void *buf, size_t bufsize) {
    ssize_t n = fuse_fd_do_read(fd, buf, bufsize, fd->offset);
    if (n > 0)
        fd->offset += (unsigned long) n;
    return n;
}

static ssize_t fusefs_fd_write(struct fd *fd, const void *buf, size_t bufsize) {
    uint64_t off = fuse_fd_write_offset(fd);
    ssize_t n = fuse_fd_do_write(fd, buf, bufsize, off);
    if (n > 0)
        fd->offset = (unsigned long) (off + (uint64_t) n);
    return n;
}

static ssize_t fusefs_fd_pread(struct fd *fd, void *buf, size_t bufsize, off_t off) {
    return fuse_fd_do_read(fd, buf, bufsize, (uint64_t) off);
}

static ssize_t fusefs_fd_pwrite(struct fd *fd, const void *buf, size_t bufsize, off_t off) {
    // At end of file on an O_APPEND description, as Linux's fuse_file_write_iter
    // does through generic_write_checks; at the offset under RWF_NOAPPEND.
    if (fd_pwrite_appends(fd))
        return fuse_fd_do_write(fd, buf, bufsize, fuse_fd_end_offset(fd, (uint64_t) off));
    return fuse_fd_do_write(fd, buf, bufsize, (uint64_t) off);
}

static off_t_ fusefs_fd_lseek(struct fd *fd, off_t_ off, int whence) {
    struct fuse_file *file = fd->data;
    off_t_ base;
    switch (whence) {
        case LSEEK_SET:
            base = 0;
            break;
        case LSEEK_CUR:
            base = (off_t_) fd->offset;
            break;
        case LSEEK_END: {
            struct fuse_conn *conn = fuse_mount_conn(fd->mount);
            if (conn == NULL)
                return _ENOTCONN;
            struct fuse_wire_attr attr;
            int err = fuse_getattr(conn, file->node, file->fh_valid, file->fh, &attr);
            if (err < 0)
                return err;
            base = (off_t_) attr.size;
            break;
        }
        case LSEEK_DATA:
        case LSEEK_HOLE: {
            struct fuse_conn *conn = fuse_mount_conn(fd->mount);
            if (conn == NULL)
                return _ENOTCONN;
            // Measured on Devuan: a negative offset is ENXIO here, not the
            // EINVAL every other whence gives -- the fallback treats the
            // offset as unsigned, so "before the start" lands past the end.
            if (off < 0)
                return _ENXIO;

            // Ask the daemon first -- a filesystem over an archive or a
            // sparse remote file knows where its holes are, and FUSE_LSEEK is
            // how it says so. Measured on Devuan: Linux sends opcode 46 here
            // and falls back on ENOSYS, which is what this does.
            if (file->fh_valid && !conn->no_lseek) {
                struct fuse_lseek_in in = {
                    .fh = file->fh,
                    .offset = (uint64_t) off,
                    .whence = (uint32_t) whence,
                };
                void *out = NULL;
                size_t out_len = 0;
                int err = fuse_conn_call(conn, FUSE_LSEEK, file->nodeid, &in,
                        sizeof(in), NULL, 0, &out, &out_len, true);
                if (err == 0 && out_len >= sizeof(struct fuse_lseek_out)) {
                    off_t_ answer = (off_t_) ((struct fuse_lseek_out *) out)->offset;
                    free(out);
                    // SEEK_DATA and SEEK_HOLE reposition the file offset like
                    // any other whence -- measured on Devuan, where a
                    // SEEK_HOLE to EOF leaves the next read at EOF. Returning
                    // the answer without moving the offset makes the common
                    // sparse-copy loop (seek to data, read, seek again) read
                    // from the wrong place.
                    fd->offset = (unsigned long) answer;
                    return answer;
                }
                free(out);
                if (err == _ENOSYS)
                    conn->no_lseek = true;
                else if (err < 0)
                    return err;     // the daemon's own answer, ENXIO included
            }

            // No daemon support: a filesystem is always allowed to report
            // that a file has no holes, and that is the honest fallback --
            // DATA is wherever you already are and the only HOLE is the one
            // at EOF, with past-EOF being ENXIO for both. EINVAL, which this
            // used to give, tells a caller the interface does not exist at
            // all, and the sparse-copy paths in cp, tar and rsync act on that
            // difference.
            struct fuse_wire_attr attr;
            int err = fuse_getattr(conn, file->node, file->fh_valid, file->fh, &attr);
            if (err < 0)
                return err;
            if ((uint64_t) off >= attr.size)
                return _ENXIO;
            off_t_ answer = whence == LSEEK_DATA ? off : (off_t_) attr.size;
            fd->offset = (unsigned long) answer;
            return answer;
        }
        default:
            return _EINVAL;
    }
    off_t_ pos = base + off;
    if (pos < 0)
        return _EINVAL;
    fd->offset = (unsigned long) pos;
    return pos;
}

// Linux has no ->poll for a regular file or a directory, FUSE included: both
// are polled through DEFAULT_POLLMASK -- always readable, always writable,
// whatever the open access mode. fusefs_fd_ops had no .poll at all, so the
// poll layer read back 0 and a FUSE file was NEVER ready for anything. A
// program that polls before reading -- which is the ordinary shape for
// anything driving several inputs at once, and what select() loops do to
// files as a matter of course -- waited for a readiness that could not
// arrive. The daemon was never asked, so nothing in the log said why.
//
// (A daemon CAN make a file genuinely pollable with FUSE_POLL, which is a
// different feature and is not implemented; a daemon that wants it gets the
// same answer Linux gives a filesystem that does not implement ->poll.)
// mmap of a FUSE file.
//
// There is no host descriptor behind a FUSE file -- its contents live in the
// daemon, reachable only by asking. So the mapping is backed the way tmpfs
// backs one for a file that started life in a malloc'd buffer (fs/tmp.c):
// take an unlinked host temp file, fill it, and let the host map THAT. The
// fill is a FUSE_READ loop over the whole file, done once and kept on the
// open file for as long as it lives, so a second mmap of the same fd costs
// nothing.
//
// This is a SNAPSHOT, and that is the honest limit of the approach. Two
// consequences, both stated in the documentation rather than hidden:
//
//   MAP_SHARED with PROT_WRITE is REFUSED. Stores into a shared mapping would
//   land in the temp file and never reach the daemon -- the file would appear
//   to change to this process and to nobody else, including its own later
//   read()s. Linux implements that case with a writeback path AOK has no hook
//   for. ENODEV is what Linux gives for a filesystem whose mmap cannot do what
//   was asked, and it is a refusal a caller can act on; silently dropping the
//   writes is not.
//
//   A change made through the daemon after the mapping exists is not seen
//   through it. Linux would show it (until the first COW break, for a private
//   mapping). Nothing here can, without a page-fault hook into the daemon.
//
// What it buys is the thing the chapter called out: MAP_PRIVATE is what the
// ELF loader uses (kernel/exec.c), so a program stored on a FUSE mount can
// now be executed instead of having to be copied off first.
// Write `len` bytes at `off` to a host fd, looping over short writes.
static int host_pwrite_all(int host_fd, const char *buf, size_t len, uint64_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(host_fd, buf + done, len - done, (off_t) (off + done));
        if (n <= 0)
            return n < 0 ? errno_map() : _EIO;
        done += (size_t) n;
    }
    return 0;
}

// Fill a fresh cache from the daemon: the node's contents into the file the
// guest will map, and the same bytes into the pristine copy writeback diffs
// against. Blocks on the daemon, so no connection lock may be held.
static int fuse_cache_fill(struct fd *fd, struct fuse_cache *cache, uint64_t size) {
    // A node the daemon reports as empty still needs something to map: mmap
    // of a zero-length host file fails. Give it a page, and leave ->size at
    // zero so writeback never extends the file behind the guest's back --
    // stores past the end of a mapping do not reach the file on Linux either.
    if (size == 0) {
        if (ftruncate(cache->host_fd, PAGE_SIZE) < 0 ||
                ftruncate(cache->pristine_fd, PAGE_SIZE) < 0)
            return errno_map();
        return 0;
    }

    char *buf = malloc(FUSE_MAX_TRANSFER);
    if (buf == NULL)
        return _ENOMEM;
    uint64_t off = 0;
    int err = 0;
    while (off < size) {
        size_t want = size - off;
        if (want > FUSE_MAX_TRANSFER)
            want = FUSE_MAX_TRANSFER;
        ssize_t got = fuse_fd_do_read(fd, buf, want, off);
        if (got < 0) {
            err = (int) got;
            break;
        }
        if (got == 0) {
            // Short file: the daemon knows its own contents better than the
            // size it reported. Believe the reads.
            size = off;
            break;
        }
        if ((err = host_pwrite_all(cache->host_fd, buf, (size_t) got, off)) < 0)
            break;
        if ((err = host_pwrite_all(cache->pristine_fd, buf, (size_t) got, off)) < 0)
            break;
        off += (uint64_t) got;
    }
    free(buf);
    if (err < 0)
        return err;
    cache->size = size;
    return 0;
}

// The cache for this file's node, creating it on first use. Every open file
// on one node shares one cache, so two processes mapping the same node map
// the same host pages -- which is the sharing Linux's page cache provides.
// Called with fd->lock held.
static struct fuse_cache *fuse_cache_get(struct fd *fd, int *err_out) {
    struct fuse_file *file = fd->data;
    if (file->cache != NULL)
        return file->cache;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL) {
        *err_out = _ENOTCONN;
        return NULL;
    }

    struct fuse_cache *existing;
    lock(&conn->lock, 0);
    list_for_each_entry(&conn->caches, existing, node) {
        if (existing->nodeid == file->nodeid) {
            existing->refcount++;
            unlock(&conn->lock);
            file->cache = existing;
            return existing;
        }
    }
    unlock(&conn->lock);

    // Building one blocks on the daemon, so it happens with no lock held and
    // the list is rechecked afterwards: two openers racing on one node both
    // build a cache, and the loser throws its own away rather than leaving
    // two views of the same file in existence.
    struct fuse_wire_attr attr;
    int err = fuse_getattr(conn, file->node, file->fh_valid, file->fh, &attr);
    if (err < 0) {
        *err_out = err;
        return NULL;
    }
    struct fuse_cache *cache = calloc(1, sizeof(*cache));
    if (cache == NULL) {
        *err_out = _ENOMEM;
        return NULL;
    }
    lock_init(&cache->lock, "fuse_cache\0");
    cache->nodeid = file->nodeid;
    cache->host_fd = host_unlinked_tmpfd();
    cache->pristine_fd = cache->host_fd < 0 ? -1 : host_unlinked_tmpfd();
    if (cache->host_fd < 0 || cache->pristine_fd < 0) {
        *err_out = cache->host_fd < 0 ? cache->host_fd : cache->pristine_fd;
        fuse_cache_free(cache);
        return NULL;
    }
    if ((err = fuse_cache_fill(fd, cache, attr.size)) < 0) {
        *err_out = err;
        fuse_cache_free(cache);
        return NULL;
    }

    lock(&conn->lock, 0);
    list_for_each_entry(&conn->caches, existing, node) {
        if (existing->nodeid == file->nodeid) {
            existing->refcount++;
            unlock(&conn->lock);
            fuse_cache_free(cache);
            file->cache = existing;
            return existing;
        }
    }
    cache->refcount = 1;
    list_add(&conn->caches, &cache->node);
    unlock(&conn->lock);
    file->cache = cache;
    return cache;
}

static void fuse_cache_put(struct fuse_conn *conn, struct fuse_cache *cache) {
    if (cache == NULL || conn == NULL)
        return;     // no connection left to unlink from; conn teardown frees it
    bool last = false;
    lock(&conn->lock, 0);
    if (--cache->refcount == 0) {
        list_remove(&cache->node);
        last = true;
    }
    unlock(&conn->lock);
    // Closing the host fds does not disturb a mapping still standing on them:
    // the file is unlinked but held alive by the mapping itself.
    if (last)
        fuse_cache_free(cache);
}

// Send one dirty run back to the daemon, and bring the pristine copy up to
// what was sent so a second writeback does not resend it.
static int fuse_cache_flush_run(struct fd *fd, struct fuse_cache *cache,
        uint64_t start, uint64_t end, char *buf, size_t bufcap) {
    uint64_t off = start;
    while (off < end) {
        size_t want = end - off;
        if (want > bufcap)
            want = bufcap;
        ssize_t got = pread(cache->host_fd, buf, want, (off_t) off);
        if (got <= 0)
            return got < 0 ? errno_map() : _EIO;
        ssize_t done = 0;
        while (done < got) {
            ssize_t written = fuse_fd_do_write(fd, buf + done,
                    (size_t) (got - done), off + (uint64_t) done);
            if (written < 0)
                return (int) written;
            if (written == 0)
                return _EIO;
            int err = host_pwrite_all(cache->pristine_fd, buf + done,
                    (size_t) written, off + (uint64_t) done);
            if (err < 0)
                return err;
            done += written;
        }
        off += (uint64_t) got;
    }
    return 0;
}

// Write a mapping's changed pages back to the daemon. Linux does this from
// msync(), from fsync(), and when the page cache writes back a dirty page;
// AOK does it from msync(), fsync() and the last close of the file.
//
// Only pages that actually differ from what the daemon last gave us are sent,
// so a read-only mapping -- by far the common case, and the one that makes
// execution from a FUSE mount work -- costs nothing here.
static int fuse_cache_writeback(struct fd *fd) {
    struct fuse_file *file = fd->data;
    if (file == NULL || file->cache == NULL || !file->fh_valid)
        return 0;
    struct fuse_cache *cache = file->cache;
    if (!atomic_load_explicit(&cache->writable, memory_order_relaxed) || cache->size == 0)
        return 0;
    // The write goes out over this file's handle, so it has to be one the
    // daemon will accept a write on. Several files can share one cache, and
    // the read-only ones among them have nothing to flush: a writable shared
    // mapping requires an O_RDWR file, and that file's own close writes the
    // cache back.
    if ((fd->flags & O_ACCMODE_) == O_RDONLY_)
        return 0;

    char *mapped = malloc(PAGE_SIZE);
    char *clean = malloc(PAGE_SIZE);
    char *run = malloc(FUSE_MAX_TRANSFER);
    if (mapped == NULL || clean == NULL || run == NULL) {
        free(mapped); free(clean); free(run);
        return _ENOMEM;
    }

    lock(&cache->lock, 0);
    int err = 0;
    uint64_t off = 0, run_start = 0;
    bool in_run = false;
    while (off < cache->size) {
        size_t want = cache->size - off;
        if (want > PAGE_SIZE)
            want = PAGE_SIZE;
        ssize_t a = pread(cache->host_fd, mapped, want, (off_t) off);
        ssize_t b = pread(cache->pristine_fd, clean, want, (off_t) off);
        if (a < 0 || b < 0) {
            err = errno_map();
            break;
        }
        // A short read on either side means the two no longer line up. Treat
        // that as dirty rather than silently dropping the guest's stores.
        bool dirty = a != b || memcmp(mapped, clean, (size_t) a) != 0;
        if (dirty && !in_run) {
            run_start = off;
            in_run = true;
        } else if (!dirty && in_run) {
            if ((err = fuse_cache_flush_run(fd, cache, run_start, off, run,
                            FUSE_MAX_TRANSFER)) < 0)
                break;
            in_run = false;
        }
        off += want;
    }
    if (err == 0 && in_run)
        err = fuse_cache_flush_run(fd, cache, run_start, cache->size, run,
                FUSE_MAX_TRANSFER);
    unlock(&cache->lock);

    free(mapped); free(clean); free(run);
    return err;
}

// Fetch the file before the address space is locked. See fd_ops.mmap_prepare:
// by the time fusefs_fd_mmap runs, every other thread of this process is
// quiesced, and a FUSE round trip made there would wait on a daemon that may
// itself be one of them.
//
// The access checks are deliberately NOT repeated here -- this only fetches;
// fusefs_fd_mmap decides. A failed fetch is reported, so a caller that would
// have been refused anyway gets the refusal from ->mmap either way.
static int fusefs_fd_mmap_prepare(struct fd *fd, off_t offset, size_t UNUSED(len)) {
    struct fuse_file *file = fd->data;
    // Fetch nothing for a request fusefs_fd_mmap is going to refuse, and
    // report no error for it either: the refusal is ->mmap's to make, and it
    // has to be the errno the caller sees. Fetching first would turn an
    // O_WRONLY mapping's EACCES into whatever the daemon says about reading
    // through a write-only handle.
    if (file == NULL || file->is_dir)
        return 0;
    if ((fd->flags & O_ACCMODE_) == O_WRONLY_)
        return 0;
    if (offset % PAGE_SIZE != 0)
        return 0;
    lock(&fd->lock, 0);
    int err = 0;
    (void) fuse_cache_get(fd, &err);
    unlock(&fd->lock);
    return err < 0 ? err : 0;
}

static int fusefs_fd_mmap(struct fd *fd, struct mem *mem, page_t start, pages_t pages,
        off_t offset, int prot, int flags) {
    struct fuse_file *file = fd->data;
    if (file == NULL)
        return _ENODEV;
    // Linux (verified for tmpfs, and the same rule): mmap of a directory or a
    // non-regular file is ENODEV.
    if (file->is_dir)
        return _ENODEV;
    // The same access checks tmpfs makes explicitly, for the same reason: the
    // backing host fd is always O_RDWR, so the guest fd's mode has to be
    // checked here rather than inherited from the host mmap.
    int accmode = fd->flags & O_ACCMODE_;
    if (accmode == O_WRONLY_)
        return _EACCES;
    if (offset % PAGE_SIZE != 0)
        return _EINVAL;
    // A writable shared mapping writes through to the file, so the fd has to
    // be open for writing.
    bool shared_write = (flags & MMAP_SHARED) && (prot & P_WRITE);
    if (shared_write && accmode != O_RDWR_)
        return _EACCES;

    // NO LOCK IS TAKEN HERE, deliberately, and that is the whole reason
    // fusefs_fd_mmap_prepare exists.
    //
    // This runs under the address-space write lock with every sibling thread
    // of this process quiesced. Both locks a FUSE file has can be held across
    // a wait on the daemon -- fd->lock by the read, pread and readdir paths
    // (kernel/fs.c holds it across fd->ops->pread), and cache->lock by
    // writeback -- so blocking on either one here means waiting, with the
    // address space frozen, for a thread that may itself be frozen, or for
    // the daemon, which cannot answer if it is one of them.
    //
    // The two things read below are set once and never change afterwards:
    // the cache pointer, by mmap_prepare on this same thread a moment ago,
    // and host_fd when the cache was built.
    struct fuse_cache *cache = file->cache;
    if (cache == NULL)
        // mmap_prepare did not run or could not build a cache. Reached only
        // through mremap's grow path, where the mapping being grown always
        // has one already, or MADV_DONTNEED, likewise. An honest refusal beats fetching from under the
        // barrier: see the note above.
        return _ENODEV;
    // Marked for writeback on the strength of MAP_SHARED alone, not of the
    // protection asked for here: mprotect can add PROT_WRITE afterwards, and
    // nothing tells this filesystem when it does. Deciding from the map-time
    // protection meant a guest that mapped PROT_READ and then mprotected
    // PROT_WRITE had its stores silently discarded at every sync point.
    //
    // Costing a read-only shared mapping nothing is what makes this safe to
    // do unconditionally: writeback compares against the pristine copy and
    // sends only pages that differ, so a mapping that was never written to
    // still produces no FUSE_WRITEs. A private mapping is excluded because
    // its stores are not meant to reach the file at all, whatever it is later
    // mprotected to.
    if (flags & MMAP_SHARED)
        atomic_store_explicit(&cache->writable, true, memory_order_relaxed);
    return host_fd_mmap(cache->host_fd, mem, start, pages, offset, prot, flags);
}

static int fusefs_fd_poll(struct fd *UNUSED(fd)) {
    return POLL_READ | POLL_WRITE;
}

// A READDIRPLUS reply made into a READDIR one, in place, once what it says of
// each file is taken in. One that is malformed is where it was, for the reader
// to stop at; nothing after it is taken.
static size_t fuse_plus_taken(struct fuse_conn *conn, struct fuse_node *dir, char *buf, size_t len,
        struct fuse_seq seq) {
    size_t in = 0, out = 0;
    while (in + sizeof(struct fuse_entry_out) + sizeof(struct fuse_dirent) <= len) {
        struct fuse_entry_out entry;
        struct fuse_dirent de;
        memcpy(&entry, buf + in, sizeof(entry));
        memcpy(&de, buf + in + sizeof(entry), sizeof(de));
        size_t head = sizeof(entry) + sizeof(de), left = len - in - head;
        const char *at = buf + in + head;
        bool whole = de.namelen > 0 && de.namelen <= left;
        bool good = whole && (de.namelen > NAME_MAX || memchr(at, '/', de.namelen) == NULL);
        char name[NAME_MAX + 1] = "";
        if (good && de.namelen <= NAME_MAX)
            memcpy(name, at, de.namelen);
        in += FUSE_DIRENT_ALIGN(head + (whole ? de.namelen : 0));
        memcpy(buf + out, &de, sizeof(de));
        if (whole)
            memmove(buf + out + sizeof(de), at, de.namelen);
        out += FUSE_DIRENT_ALIGN(sizeof(de) + (whole ? de.namelen : 0));
        if (!good)
            return out;
        // "." and ".." are not handed out, and a file with no node is only a name.
        if (entry.nodeid == 0 || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;
        struct fuse_node *node = NULL;
        if (name[0] == '\0' || fuse_name_enter(conn, dir, name, &entry, seq, true, &node) < 0)
            fuse_forget(conn, entry.nodeid, 1);
        else
            fuse_node_put(conn, node);
    }
    return out;
}

// Linux's fuse_use_readdirplus: always, or, for a daemon that asked for the
// adaptive mode, at the start of a directory and after names in it were used.
static bool fuse_wants_plus(struct fuse_conn *conn, struct fuse_node *dir, uint64_t offset) {
    if (!conn->readdirplus || !conn->readdirplus_auto)
        return conn->readdirplus;
    lock(&conn->names.lock, 0);
    bool wanted = dir->plus_wanted;
    dir->plus_wanted = false;
    unlock(&conn->names.lock);
    return wanted || offset == 0;
}

static int fusefs_fd_readdir(struct fd *fd, struct dir_entry *entry) {
    struct fuse_file *file = fd->data;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL)
        return _ENOTCONN;
    if (!file->is_dir)
        return _ENOTDIR;

    lock(&fd->lock, 0);
    int res;
    for (;;) {
        // Serve from the buffered chunk first.
        while (file->dirbuf != NULL &&
                file->dirbuf_pos + sizeof(struct fuse_dirent) <= file->dirbuf_len) {
            struct fuse_dirent de;
            memcpy(&de, file->dirbuf + file->dirbuf_pos, sizeof(de));
            size_t rec = sizeof(de) + de.namelen;
            if (de.namelen == 0 || file->dirbuf_pos + rec > file->dirbuf_len) {
                res = _EIO; // truncated or corrupt stream from the daemon
                goto out;
            }
            const char *name = file->dirbuf + file->dirbuf_pos + sizeof(de);
            // A name is one component. Linux's parse_dirfile fails the read
            // with EIO for a '/' in one; handed on, "../../x" from a daemon
            // was a directory entry whatever listed the directory went on to
            // open. Before the position moves, so the listing stays stopped
            // there, as it does on Linux, which asks the daemon again from
            // the last good entry.
            if (de.namelen <= NAME_MAX && memchr(name, '/', de.namelen) != NULL) {
                res = _EIO;
                goto out;
            }
            file->dirbuf_pos += FUSE_DIRENT_ALIGN(rec);
            file->dir_off = de.off;
            if (de.namelen > NAME_MAX)
                continue; // unrepresentable; skip rather than truncate
            entry->inode = de.ino;
            entry->type = (byte_t) de.type;
            memcpy(entry->name, name, de.namelen);
            entry->name[de.namelen] = '\0';
            res = 1;
            goto out;
        }
        if (file->dir_eof) {
            res = 0;
            goto out;
        }
        // Fetch the next chunk.
        struct fuse_read_in in = {
            .fh = file->fh,
            .offset = file->dir_off,
            .size = FUSE_READDIR_CHUNK,
        };
        void *out = NULL;
        size_t out_len = 0;
        bool plus = fuse_wants_plus(conn, file->node, file->dir_off);
        struct fuse_seq seq = fuse_seq_now(conn);
        int err = fuse_conn_call(conn, plus ? FUSE_READDIRPLUS : FUSE_READDIR, file->nodeid, &in, sizeof(in),
                NULL, 0, &out, &out_len, true);
        if (err < 0) {
            res = err;
            goto out;
        }
        fuse_attrs_read(conn, file->node);
        if (plus)
            out_len = fuse_plus_taken(conn, file->node, out, out_len, seq);
        free(file->dirbuf);
        file->dirbuf = out;
        file->dirbuf_len = out_len;
        file->dirbuf_pos = 0;
        if (out_len == 0)
            file->dir_eof = true;
    }
out:
    unlock(&fd->lock);
    return res;
}

static unsigned long fusefs_fd_telldir(struct fd *fd) {
    struct fuse_file *file = fd->data;
    return (unsigned long) file->dir_off;
}

static void fusefs_fd_seekdir(struct fd *fd, unsigned long ptr) {
    struct fuse_file *file = fd->data;
    lock(&fd->lock, 0);
    // Only a rewind (or a seek back to an offset the daemon handed out) is
    // representable: drop the buffered chunk and restart the stream there.
    free(file->dirbuf);
    file->dirbuf = NULL;
    file->dirbuf_len = file->dirbuf_pos = 0;
    file->dir_off = ptr;
    file->dir_eof = false;
    unlock(&fd->lock);
}

static int fusefs_fd_fsync(struct fd *fd) {
    struct fuse_file *file = fd->data;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL)
        return _ENOTCONN;
    if (!file->fh_valid)
        return 0;
    // Linux's fsync writes the mapping's dirty pages back before asking the
    // daemon to sync, and a caller that msync'd nothing still expects an
    // fsync to persist what it stored through the mapping.
    int wb = fuse_cache_writeback(fd);
    if (wb < 0)
        return wb;
    struct fuse_fsync_in in = {.fh = file->fh};
    int err = fuse_conn_call(conn, file->is_dir ? FUSE_FSYNCDIR : FUSE_FSYNC,
            file->nodeid, &in, sizeof(in), NULL, 0, NULL, NULL, true);
    // Daemons commonly leave fsync unimplemented; that is not a data error.
    if (err == _ENOSYS)
        err = 0;
    return err;
}

static int fusefs_close(struct fd *fd) {
    struct fuse_file *file = fd->data;
    if (file == NULL)
        return 0;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    int err = 0;
    // Before anything else: a mapping's stores have to reach the daemon while
    // the file handle they belong to is still open. By the time this runs the
    // mapping itself is already gone -- a mapping holds a reference to its
    // fd, so this close is the one after the last munmap -- but the bytes are
    // still in the cache, which is exactly what is being flushed.
    // Done even when this task is exiting: measured on Devuan, a process that
    // stores through a shared mapping and exits without unmapping still has
    // those stores reach the daemon, so skipping it here would lose data that
    // Linux keeps. fuse_conn_call bounds the wait for a dying task instead.
    if (conn != NULL && file->fh_valid && !file->is_dir) {
        // Reported, not discarded: close(2) is where a filesystem gets to say
        // the data never landed, and it is the last chance anyone has to hear
        // it.
        int wb = fuse_cache_writeback(fd);
        if (wb < 0)
            err = wb;
    }
    if (conn != NULL && file->fh_valid) {
        if (!file->is_dir && !conn->no_flush) {
            // FLUSH is how a daemon reports close-time write errors (sshfs);
            // wait for it, interruptibly. RELEASE is fire-and-forget so a
            // wedged daemon can never make close hang. A daemon with nothing to
            // do at a close has no FLUSH at all, and libfuse answers ENOSYS for
            // it: not an error of this close, and not worth asking again.
            struct fuse_flush_in flush = {.fh = file->fh};
            int ferr = fuse_conn_call(conn, FUSE_FLUSH, file->nodeid, &flush,
                    sizeof(flush), NULL, 0, NULL, NULL, true);
            if (ferr == _ENOSYS) {
                conn->no_flush = true;
                ferr = 0;
            }
            if (ferr < 0 && err == 0)
                err = ferr;
        }
        struct fuse_release_in release = {
            .fh = file->fh,
            .flags = fuse_open_flags(fd->flags),
        };
        fuse_conn_call(conn, file->is_dir ? FUSE_RELEASEDIR : FUSE_RELEASE,
                file->nodeid, &release, sizeof(release), NULL, 0, NULL, NULL, false);
    }
    // Last: the RELEASE queued above still names this node, and a FORGET goes
    // behind it on the same queue.
    if (conn != NULL)
        fuse_node_put(conn, file->node);
    fuse_cache_put(conn, file->cache);
    free(file->path);
    free(file->dirbuf);
    free(file);
    fd->data = NULL;
    return err;
}

static int fusefs_fstat(struct fd *fd, struct statbuf *stat) {
    struct fuse_file *file = fd->data;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL)
        return _ENOTCONN;
    struct fuse_wire_attr attr;
    int err = fuse_node_attr(conn, file->node, file->fh_valid, file->fh, &attr);
    if (err < 0)
        return err;
    fuse_attr_to_statbuf(conn, &attr, stat);
    return 0;
}

static int fuse_setattr_common(struct fuse_conn *conn, struct fuse_node *node,
        const struct fuse_setattr_in *in) {
    struct fuse_seq seq = fuse_seq_now(conn);
    void *out = NULL;
    size_t out_len = 0;
    int err = fuse_conn_call(conn, FUSE_SETATTR, node->nodeid, in, sizeof(*in),
            NULL, 0, &out, &out_len, true);
    struct fuse_attr_out got = {0};
    if (err >= 0 && out_len >= sizeof(got))
        got = *(struct fuse_attr_out *) out;
    free(out);
    // The answer has the attributes as they are now.
    uint64_t until = fuse_until(got.attr_valid, got.attr_valid_nsec);
    lock(&conn->names.lock, 0);
    if (seq.attrs != conn->names.attrs_seq)
        until = 0;
    conn->names.attrs_seq++;
    if (until != 0) {
        node->attr = got.attr;
        node->attr_version++;
    }
    node->attr_until = until;
    node->attr_epoch = conn->names.epoch;
    unlock(&conn->names.lock);
    return err;
}

static int fuse_setattr_from_attr(struct fuse_conn *conn, struct fuse_node *node,
        bool fh_valid, uint64_t fh, struct attr attr) {
    struct fuse_setattr_in in = {0};
    if (fh_valid) {
        in.valid |= FATTR_FH;
        in.fh = fh;
    }
    switch (attr.type) {
        case attr_uid:
            in.valid |= FATTR_UID;
            in.uid = user_ns_from_kuid(conn->user_ns, attr.uid);
            if (in.uid == USER_NS_INVALID_ID)
                return _EOVERFLOW;
            break;
        case attr_gid:
            in.valid |= FATTR_GID;
            in.gid = user_ns_from_kgid(conn->user_ns, attr.gid);
            if (in.gid == USER_NS_INVALID_ID)
                return _EOVERFLOW;
            break;
        case attr_mode:
            in.valid |= FATTR_MODE;
            in.mode = attr.mode;
            break;
        case attr_size:
            in.valid |= FATTR_SIZE;
            in.size = (uint64_t) attr.size;
            break;
        default:
            return _EINVAL;
    }
    return fuse_setattr_common(conn, node, &in);
}

static int fuse_setattr(struct mount *mount, const char *path, struct attr attr) {
    int conn_err;
    struct fuse_conn *conn = fuse_mount_conn_for_current(mount, &conn_err);
    if (conn == NULL)
        return conn_err;
    struct fuse_node *node;
    int err = fuse_resolve(conn, path, &node, NULL);
    if (err < 0)
        return err;
    err = fuse_setattr_from_attr(conn, node, false, 0, attr);
    fuse_node_put(conn, node);
    return err;
}

static int fusefs_setattr(struct mount *mount, const char *path, struct attr attr) {
    return FUSE_STALE_RETRY(mount, fuse_setattr(mount, path, attr));
}

static int fusefs_fsetattr(struct fd *fd, struct attr attr) {
    struct fuse_file *file = fd->data;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL)
        return _ENOTCONN;
    return fuse_setattr_from_attr(conn, file->node, file->fh_valid, file->fh, attr);
}

static struct fuse_setattr_in fuse_setattr_times(struct timespec atime, struct timespec mtime) {
    return (struct fuse_setattr_in) {
        .valid = FATTR_ATIME | FATTR_MTIME,
        .atime = (uint64_t) atime.tv_sec,
        .atimensec = (uint32_t) atime.tv_nsec,
        .mtime = (uint64_t) mtime.tv_sec,
        .mtimensec = (uint32_t) mtime.tv_nsec,
    };
}

static int fuse_utime(struct mount *mount, const char *path,
        struct timespec atime, struct timespec mtime) {
    int conn_err;
    struct fuse_conn *conn = fuse_mount_conn_for_current(mount, &conn_err);
    if (conn == NULL)
        return conn_err;
    struct fuse_node *node;
    int err = fuse_resolve(conn, path, &node, NULL);
    if (err < 0)
        return err;
    struct fuse_setattr_in in = fuse_setattr_times(atime, mtime);
    err = fuse_setattr_common(conn, node, &in);
    fuse_node_put(conn, node);
    return err;
}

static int fusefs_utime(struct mount *mount, const char *path,
        struct timespec atime, struct timespec mtime, bool follow_links) {
    (void) follow_links; // path resolution already followed what it should
    return FUSE_STALE_RETRY(mount, fuse_utime(mount, path, atime, mtime));
}

// Without this, futimens() of a file falls back to resolving "." against it,
// which is ENOTDIR. GNU touch sets its times that way, on the fd it opened.
static int fusefs_futime(struct fd *fd, struct timespec atime, struct timespec mtime) {
    struct fuse_file *file = fd->data;
    struct fuse_conn *conn = fuse_mount_conn(fd->mount);
    if (conn == NULL)
        return _ENOTCONN;
    struct fuse_setattr_in in = fuse_setattr_times(atime, mtime);
    if (file->fh_valid) {
        in.valid |= FATTR_FH;
        in.fh = file->fh;
    }
    return fuse_setattr_common(conn, file->node, &in);
}

static int fusefs_getpath(struct fd *fd, char *buf) {
    struct fuse_file *file = fd->data;
    if (file == NULL || file->path == NULL)
        return _EIO;
    if (strlen(file->path) >= MAX_PATH)
        return _ENAMETOOLONG;
    strcpy(buf, file->path);
    return 0;
}

// Write a FUSE mapping's dirty pages back to the daemon, for msync().
//
// Linux writes a shared mapping's dirty pages back to the filesystem there,
// and msync(MS_SYNC) is the sync point a program that stores through a
// mapping is entitled to rely on. kernel/mmap.c calls this for every
// file-backed shared run it flushes; anything that is not a FUSE file has
// nothing to do here and says so.
int fuse_fd_msync_writeback(struct fd *fd);

static const struct fd_ops fusefs_fd_ops = {
    .name = "fuse",
    .read = fusefs_fd_read,
    .write = fusefs_fd_write,
    .pread = fusefs_fd_pread,
    .pwrite = fusefs_fd_pwrite,
    .lseek = fusefs_fd_lseek,
    .mmap = fusefs_fd_mmap,
    .mmap_prepare = fusefs_fd_mmap_prepare,
    .poll = fusefs_fd_poll,
    .readdir = fusefs_fd_readdir,
    .telldir = fusefs_fd_telldir,
    .seekdir = fusefs_fd_seekdir,
    .fsync = fusefs_fd_fsync,
    .close = fusefs_close,
};

int fuse_fd_msync_writeback(struct fd *fd) {
    if (fd == NULL || fd->ops != &fusefs_fd_ops)
        return 0;
    return fuse_cache_writeback(fd);
}

// Creates `name` in `dir` and opens it: *node is the caller's to put.
static int fuse_create(struct fuse_conn *conn, struct fuse_node *dir, const char *name,
        int flags, int mode, struct fuse_node **node, uint64_t *fh, bool *fh_valid) {
    struct fuse_seq seq = fuse_seq_now(conn);
    struct fuse_create_in in = {
        .flags = fuse_open_flags(flags),
        .mode = (uint32_t) ((mode & 07777) | S_IFREG),
    };
    void *out = NULL;
    size_t out_len = 0;
    size_t want = sizeof(struct fuse_entry_out) + sizeof(struct fuse_open_out);
    int err = fuse_conn_call(conn, FUSE_CREATE, dir->nodeid, &in, sizeof(in),
            name, strlen(name) + 1, &out, &out_len, true);
    bool opened = err != _ENOSYS;
    if (!opened) {
        // Old daemons without CREATE: MKNOD, and the caller sends an OPEN.
        struct fuse_mknod_in mk = {.mode = in.mode};
        want = sizeof(struct fuse_entry_out);
        err = fuse_conn_call(conn, FUSE_MKNOD, dir->nodeid, &mk, sizeof(mk),
                name, strlen(name) + 1, &out, &out_len, true);
    }
    if (err < 0) {
        fuse_name_gone(conn, dir, name, 0, true);
        return err;
    }
    if (out_len < want) {
        free(out);
        return _EIO;
    }
    struct fuse_entry_out *entry = out;
    err = entry->nodeid == 0 ? _EIO : fuse_name_enter(conn, dir, name, entry, seq, false, node);
    if (opened) {
        *fh = ((struct fuse_open_out *) (entry + 1))->fh;
        *fh_valid = err >= 0;
        if (err < 0) {
            struct fuse_release_in release = {.fh = *fh};
            fuse_conn_call(conn, FUSE_RELEASE, entry->nodeid, &release, sizeof(release),
                    NULL, 0, NULL, NULL, false);
        }
    }
    if (err < 0)
        fuse_forget(conn, entry->nodeid, 1);
    free(out);
    fuse_attrs_changed(conn, dir);
    return err;
}

static struct fd *fuse_open(struct mount *mount, const char *path, int flags, int mode) {
    int conn_err;
    struct fuse_conn *conn = fuse_mount_conn_for_current(mount, &conn_err);
    if (conn == NULL)
        return ERR_PTR(conn_err);

    struct fuse_node *node = NULL;
    uint64_t fh = 0;
    bool fh_valid = false;

    int err;
    if ((flags & O_CREAT_) && path[strspn(path, "/")] != '\0') {
        struct fuse_node *dir;
        const char *name;
        err = fuse_resolve_parent(conn, path, &dir, &name);
        if (err < 0)
            return ERR_PTR(err);
        err = fuse_step(conn, dir, name, &node, NULL);
        if (err == _ENOENT) {
            err = fuse_create(conn, dir, name, flags, mode, &node, &fh, &fh_valid);
        } else if (err == 0 && (flags & O_EXCL_)) {
            fuse_node_put(conn, node);
            err = _EEXIST;
        }
        fuse_node_put(conn, dir);
    } else if ((flags & O_CREAT_) && (flags & O_EXCL_)) {
        err = _EEXIST; // the root
    } else {
        err = fuse_resolve(conn, path, &node, NULL);
    }
    if (err < 0)
        return ERR_PTR(err);

    uint32_t type = fuse_node_type(conn, node);
    bool is_dir = S_ISDIR(type);
    if (!fh_valid && (is_dir || S_ISREG(type) || S_ISLNK(type))) {
        // Devices and FIFOs get their real ops from dev_open/fifo machinery in
        // generic_openat; asking the daemon to open them would be wrong.
        if (S_ISREG(type) && (flags & O_TRUNC_) &&
                (flags & O_ACCMODE_) != O_RDONLY_) {
            // No FUSE_ATOMIC_O_TRUNC was negotiated, so truncate up front and
            // strip the flag, like Linux does in that mode.
            struct fuse_setattr_in trunc = {.valid = FATTR_SIZE, .size = 0};
            err = fuse_setattr_common(conn, node, &trunc);
            if (err < 0) {
                fuse_node_put(conn, node);
                return ERR_PTR(err);
            }
        }
        struct fuse_open_in in = {
            .flags = is_dir ? O_RDONLY_ : fuse_open_flags(flags),
        };
        void *out = NULL;
        size_t out_len = 0;
        err = fuse_conn_call(conn, is_dir ? FUSE_OPENDIR : FUSE_OPEN, node->nodeid,
                &in, sizeof(in), NULL, 0, &out, &out_len, true);
        if (err == 0) {
            if (out_len < sizeof(struct fuse_open_out)) {
                free(out);
                fuse_node_put(conn, node);
                return ERR_PTR(_EIO);
            }
            fh = ((struct fuse_open_out *) out)->fh;
            fh_valid = true;
            free(out);
        } else if (err == _ENOSYS) {
            // open not implemented: stateless daemon, reads/writes still work
            fh = 0;
            fh_valid = true;
        } else {
            fuse_node_put(conn, node);
            return ERR_PTR(err);
        }
    }

    struct fuse_file *file = calloc(1, sizeof(*file));
    if (file == NULL)
        goto err_release;
    file->path = strdup(path);
    if (file->path == NULL) {
        free(file);
        goto err_release;
    }
    file->node = node;
    file->nodeid = node->nodeid;
    file->fh = fh;
    file->fh_valid = fh_valid;
    file->is_dir = is_dir;

    struct fd *fd = fd_create(&fusefs_fd_ops);
    if (fd == NULL) {
        free(file->path);
        free(file);
        goto err_release;
    }
    fd->data = file;
    return fd;

err_release:
    if (fh_valid) {
        struct fuse_release_in release = {.fh = fh};
        fuse_conn_call(conn, is_dir ? FUSE_RELEASEDIR : FUSE_RELEASE, node->nodeid,
                &release, sizeof(release), NULL, 0, NULL, NULL, false);
    }
    // Queued behind the RELEASE above, which still names the node.
    fuse_node_put(conn, node);
    return ERR_PTR(_ENOMEM);
}

static struct fd *fusefs_open(struct mount *mount, const char *path, int flags, int mode) {
    return FUSE_STALE_RETRY(mount, fuse_open(mount, path, flags, mode));
}

static ssize_t fuse_readlink(struct mount *mount, const char *path, char *buf, size_t bufsize) {
    int conn_err;
    struct fuse_conn *conn = fuse_mount_conn_for_current(mount, &conn_err);
    if (conn == NULL)
        return conn_err;
    struct fuse_node *node;
    int err = fuse_resolve(conn, path, &node, NULL);
    if (err < 0)
        return err;
    // Every walk asks this of every name it meets, and only a symlink has a
    // text to ask the daemon for.
    if (!S_ISLNK(fuse_node_type(conn, node))) {
        fuse_node_put(conn, node);
        return _EINVAL;
    }
    void *out = NULL;
    size_t out_len = 0;
    err = fuse_conn_call(conn, FUSE_READLINK, node->nodeid, NULL, 0, NULL, 0,
            &out, &out_len, true);
    fuse_attrs_read(conn, node);
    fuse_node_put(conn, node);
    if (err < 0)
        return err;
    if (out_len > bufsize)
        out_len = bufsize;
    memcpy(buf, out, out_len);
    free(out);
    return (ssize_t) out_len;
}

static ssize_t fusefs_readlink(struct mount *mount, const char *path, char *buf, size_t bufsize) {
    return FUSE_STALE_RETRY(mount, fuse_readlink(mount, path, buf, bufsize));
}

// The shared shape of every parent-directory + name operation.
static int fuse_dirop_once(struct mount *mount, uint32_t opcode, const char *path,
        const void *arg, size_t arg_len, const char *target) {
    int conn_err;
    struct fuse_conn *conn = fuse_mount_conn_for_current(mount, &conn_err);
    if (conn == NULL)
        return conn_err;
    struct fuse_node *dir;
    const char *name;
    int err = fuse_resolve_parent(conn, path, &dir, &name);
    if (err < 0)
        return err;
    // The file is held while its name is taken away: Linux has always looked it
    // up first. fuse-overlayfs frees what it keeps of a file with no lookups
    // left as soon as the name goes, and then goes on using it.
    bool removes = opcode == FUSE_UNLINK || opcode == FUSE_RMDIR;
    struct fuse_node *victim = NULL;
    if (removes) {
        err = fuse_step(conn, dir, name, &victim, NULL);
        if (err < 0) {
            fuse_node_put(conn, dir);
            return err;
        }
    }
    struct fuse_seq seq = fuse_seq_now(conn);
    void *out = NULL;
    size_t out_len = 0;
    // A symlink's body is its name and then what it says; the rest have their
    // argument and then the name.
    if (target != NULL)
        err = fuse_conn_call(conn, opcode, dir->nodeid, name, strlen(name) + 1,
                target, strlen(target) + 1, &out, &out_len, true);
    else
        err = fuse_conn_call(conn, opcode, dir->nodeid, arg, arg_len,
                name, strlen(name) + 1, &out, &out_len, true);
    if (err < 0 || removes) {
        fuse_name_gone(conn, dir, name, 0, err < 0);
        if (victim != NULL)
            fuse_attrs_changed(conn, victim); // it may have other names
    } else {
        // What was made comes back as a LOOKUP would have it.
        struct fuse_entry_out *entry = out;
        struct fuse_node *made = NULL;
        if (out_len < sizeof(*entry) || entry->nodeid == 0) {
            err = _EIO;
        } else {
            err = fuse_name_enter(conn, dir, name, entry, seq, false, &made);
            if (err < 0)
                fuse_forget(conn, entry->nodeid, 1);
        }
        fuse_node_put(conn, made);
        fuse_attrs_changed(conn, dir);
    }
    free(out);
    fuse_node_put(conn, victim);
    fuse_node_put(conn, dir);
    return err;
}

static int fuse_dirop(struct mount *mount, uint32_t opcode, const char *path,
        const void *arg, size_t arg_len) {
    return FUSE_STALE_RETRY(mount, fuse_dirop_once(mount, opcode, path, arg, arg_len, NULL));
}

static int fusefs_unlink(struct mount *mount, const char *path) {
    return fuse_dirop(mount, FUSE_UNLINK, path, NULL, 0);
}

static int fusefs_rmdir(struct mount *mount, const char *path) {
    return fuse_dirop(mount, FUSE_RMDIR, path, NULL, 0);
}

static int fusefs_mkdir(struct mount *mount, const char *path, mode_t_ mode) {
    struct fuse_mkdir_in in = {.mode = mode};
    return fuse_dirop(mount, FUSE_MKDIR, path, &in, sizeof(in));
}

static int fusefs_mknod(struct mount *mount, const char *path, mode_t_ mode, dev_t_ dev) {
    struct fuse_mknod_in in = {.mode = mode, .rdev = (uint32_t) dev};
    return fuse_dirop(mount, FUSE_MKNOD, path, &in, sizeof(in));
}

static int fuse_rename_once(struct mount *mount, const char *src, const char *dst, uint32_t flags) {
    int conn_err;
    struct fuse_conn *conn = fuse_mount_conn_for_current(mount, &conn_err);
    if (conn == NULL)
        return conn_err;
    struct fuse_node *src_dir, *dst_dir;
    const char *src_name, *dst_name;
    int err = fuse_resolve_parent(conn, src, &src_dir, &src_name);
    if (err < 0)
        return err;
    err = fuse_resolve_parent(conn, dst, &dst_dir, &dst_name);
    if (err < 0) {
        fuse_node_put(conn, src_dir);
        return err;
    }
    // Body: fuse_rename_in or, for one with flags, fuse_rename2_in; then oldname
    // NUL newname NUL.
    size_t src_len = strlen(src_name) + 1;
    size_t dst_len = strlen(dst_name) + 1;
    char names[2 * (NAME_MAX + 1)];
    struct fuse_node *moved = NULL, *replaced = NULL;
    if (src_len > NAME_MAX + 1 || dst_len > NAME_MAX + 1) {
        err = _ENAMETOOLONG;
        goto out;
    }
    memcpy(names, src_name, src_len);
    memcpy(names + src_len, dst_name, dst_len);
    // Both files are held across it, as for an unlink.
    err = fuse_step(conn, src_dir, src_name, &moved, NULL);
    if (err < 0)
        goto out;
    err = fuse_step(conn, dst_dir, dst_name, &replaced, NULL);
    if (err < 0 && err != _ENOENT)
        goto out;
    err = 0;
    if (moved == replaced)
        goto out; // two names of one file: nothing to do (vfs_rename)
    struct fuse_rename_in in = {.newdir = dst_dir->nodeid};
    struct fuse_rename2_in in2 = {.newdir = dst_dir->nodeid, .flags = flags};
    if (flags != 0)
        err = fuse_conn_call(conn, FUSE_RENAME2, src_dir->nodeid, &in2, sizeof(in2),
                names, src_len + dst_len, NULL, NULL, true);
    else
        err = fuse_conn_call(conn, FUSE_RENAME, src_dir->nodeid, &in, sizeof(in),
                names, src_len + dst_len, NULL, NULL, true);
    if (err < 0) {
        fuse_name_gone(conn, src_dir, src_name, 0, true);
        fuse_name_gone(conn, dst_dir, dst_name, 0, true);
    } else {
        fuse_name_moved(conn, src_dir, src_name, dst_dir, dst_name, flags & RENAME_EXCHANGE_);
        fuse_attrs_changed(conn, moved);
        if (replaced != NULL)
            fuse_attrs_changed(conn, replaced); // it may have other names
    }
out:
    fuse_node_put(conn, moved);
    fuse_node_put(conn, replaced);
    fuse_node_put(conn, src_dir);
    fuse_node_put(conn, dst_dir);
    return err;
}

static int fuse_rename(struct mount *mount, const char *src, const char *dst, uint32_t flags) {
    return FUSE_STALE_RETRY(mount, fuse_rename_once(mount, src, dst, flags));
}

static int fusefs_rename(struct mount *mount, const char *src, const char *dst) {
    return fuse_rename(mount, src, dst, 0);
}

static int fusefs_exchange(struct mount *mount, const char *a, const char *b) {
    int err = fuse_rename(mount, a, b, RENAME_EXCHANGE_);
    return err == _ENOSYS ? _EINVAL : err;
}

static int fusefs_symlink(struct mount *mount, const char *target, const char *link) {
    return FUSE_STALE_RETRY(mount, fuse_dirop_once(mount, FUSE_SYMLINK, link, NULL, 0, target));
}

static int fuse_link(struct mount *mount, const char *src, const char *dst) {
    int conn_err;
    struct fuse_conn *conn = fuse_mount_conn_for_current(mount, &conn_err);
    if (conn == NULL)
        return conn_err;
    struct fuse_node *file;
    int err = fuse_resolve(conn, src, &file, NULL);
    if (err < 0)
        return err;
    struct fuse_link_in in = {.oldnodeid = file->nodeid};
    err = fuse_dirop_once(mount, FUSE_LINK, dst, &in, sizeof(in), NULL);
    fuse_node_put(conn, file);
    return err;
}

static int fusefs_link(struct mount *mount, const char *src, const char *dst) {
    return FUSE_STALE_RETRY(mount, fuse_link(mount, src, dst));
}

static int fusefs_statfs(struct mount *mount, struct statfsbuf *stat) {
    struct fuse_conn *conn = fuse_mount_conn(mount);
    if (conn == NULL)
        return _ENOTCONN;
    // Someone the mount is not for learns what it is and nothing more
    // (fuse_statfs), so that df over every mount does not fail on it.
    if (!fuse_allows_current(conn)) {
        memset(stat, 0, sizeof(*stat));
        stat->type = FUSE_SUPER_MAGIC;
        return 0;
    }
    void *out = NULL;
    size_t out_len = 0;
    int err = fuse_conn_call(conn, FUSE_STATFS, FUSE_ROOT_ID, NULL, 0, NULL, 0,
            &out, &out_len, true);
    if (err < 0)
        return err;
    if (out_len < sizeof(struct fuse_kstatfs)) {
        free(out);
        return _EIO;
    }
    struct fuse_kstatfs *k = out;
    memset(stat, 0, sizeof(*stat));
    stat->type = FUSE_SUPER_MAGIC;
    stat->bsize = k->bsize != 0 ? (long) k->bsize : 4096;
    stat->blocks = k->blocks;
    stat->bfree = k->bfree;
    stat->bavail = k->bavail;
    stat->files = k->files;
    stat->ffree = k->ffree;
    stat->namelen = k->namelen != 0 ? (long) k->namelen : NAME_MAX;
    stat->frsize = k->frsize != 0 ? (long) k->frsize : stat->bsize;
    free(out);
    return 0;
}

#include "fs/fuse/xattr.inc"

const struct fs_ops fusefs = {
    .name = "fuse",
    .magic = FUSE_SUPER_MAGIC,
    .may_block = true,

    .mount = fusefs_mount,
    .umount = fusefs_umount,
    .statfs = fusefs_statfs,

    .open = fusefs_open,
    .readlink = fusefs_readlink,

    .link = fusefs_link,
    .unlink = fusefs_unlink,
    .rmdir = fusefs_rmdir,
    .rename = fusefs_rename,
    .exchange = fusefs_exchange,
    .symlink = fusefs_symlink,
    .mknod = fusefs_mknod,
    .mkdir = fusefs_mkdir,

    .close = fusefs_close,

    .stat = fusefs_stat,
    .stat_known = fusefs_stat_known,
    .fstat = fusefs_fstat,
    .setattr = fusefs_setattr,
    .fsetattr = fusefs_fsetattr,
    .futime = fusefs_futime,
    .utime = fusefs_utime,
    .getpath = fusefs_getpath,
};
