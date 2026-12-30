#ifndef KERNEL_MNT_NS_H
#define KERNEL_MNT_NS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct fs_info;
struct user_namespace;

// A mount namespace: a mount table of a process's own (CLONE_NEWNS).
//
// AOK keeps every mount in one table keyed by its point, a path string, and a
// descriptor's path is its mount's point plus the path inside it (kernel/fs.h).
// A namespace is a region of that one table: its tree hangs under a root of its
// own, a staging point ("/.ish-fsmount/<n>", the same kind of place a lazily
// unmounted tree is parked at), and the tasks in it have their root there.
// Everything a staging point already means then holds for it -- no walk from
// outside can spell its way in, `..` at it stays at it, and a path is shown
// from it -- which is what a process sees of the root of its mount namespace.
//
// A new namespace starts as a copy of its parent's tree: each mount in the
// parent appears in it as a bind of the same filesystem, at the same place,
// with the same flags. Mounting, unmounting and re-pointing in one namespace
// then touch only that namespace's region. The initial namespace is the table
// as it has always been (root ""), and nothing about it changes.
//
// A copy is what Linux's is: each mount of the parent's that was private is
// private in the copy, and nothing mounted on either side afterwards reaches
// the other. One that was shared has a peer in the copy -- or, when the new
// namespace belongs to another user namespace, a slave -- and what is
// mounted under either then appears under the other (fs/mount.c,
// "Propagation").
struct mnt_namespace {
    unsigned refcount;   // guarded by mounts_lock; tasks, and /proc ns descriptors
    unsigned long inode; // its identity in /proc/<pid>/ns/mnt. Immutable.
    char root[48];       // "" for the initial namespace. Immutable.
    size_t root_len;
    // Where a process that joins it finds its root, below `root`: "" but in a
    // namespace made in another installed root (foreign_exec_is_root), and there
    // that root, or whose root was pivoted from inside a chroot, and there the
    // new root. NULL is "". Guarded by mounts_lock.
    //
    // Linux has no such thing, and puts whoever joins at the tree's root: outside
    // the container, in what the runtime was chrooted out of. Its answer is not to
    // run Podman in a chroot. Ours has to run there -- a native root's companion
    // is one (kernel/foreign_exec.c) -- and `podman exec` ran its command in the
    // native root.
    char *home;
    // The user namespace it was made in (kernel/user_ns.h), NULL for the
    // initial one: CAP_SYS_ADMIN there is what mounting here takes. Owns a
    // reference. Immutable.
    struct user_namespace *user_ns;
    // Every namespace but the initial one, for finding whose tree a point is
    // in. Guarded by mounts_lock.
    struct mnt_namespace *next_ns;
};

// The namespace every task starts in. A task's mnt_ns is NULL for it.
extern struct mnt_namespace init_mnt_ns;

// Never NULL: the initial namespace for NULL.
static inline struct mnt_namespace *mnt_ns_or_init(struct mnt_namespace *ns) {
    return ns != NULL ? ns : &init_mnt_ns;
}
// The calling task's, or the initial one off a task thread.
struct mnt_namespace *mnt_ns_current(void);

// Both take NULL and the initial namespace, which is never freed, as no-ops.
struct mnt_namespace *mnt_ns_retain(struct mnt_namespace *ns);
void mnt_ns_release(struct mnt_namespace *ns);

// A new namespace holding a copy of `from`'s tree, with one reference; NULL
// when out of memory. `owner` is the user namespace it is made in. When that
// is not the one `from` belongs to -- a less privileged one -- every mount
// in the copy is LOCKED: it cannot be unmounted on its own to show what it
// covers, and the read-only, nosuid, nodev and noexec it came with cannot be
// taken off (Linux's MNT_LOCKED and MNT_LOCK_*).
struct mnt_namespace *mnt_ns_copy(struct mnt_namespace *from, struct user_namespace *owner);

// One of a session that is restored, with nothing in it yet: its number, root and
// home are what they were.
struct mnt_namespace *mnt_ns_ckpt_new(unsigned long inode, const char *root, const char *home,
        struct user_namespace *owner);
// Move `fs`'s root and working directory from where they are in `from` to
// the same directories in `to` (for a copy), or to `to`'s root (setns, where
// the two trees need have nothing in common: `same_place` false). A working
// directory with no counterpart is left where it is, as a descriptor would be.
int mnt_ns_move_fs(struct fs_info *fs, struct mnt_namespace *from, struct mnt_namespace *to, bool same_place);

// pivot_root(2) for the calling task: `new_root` and `put_old` are normalized
// real-root paths (path_normalize's output).
int mnt_ns_pivot_root(const char *new_root, const char *put_old);

// What is mounted in `ns`, covered mounts included, in order of ID. `place` is
// another number when a mount is somewhere else in its tree: on another mount, or
// at another place on the same one. What is mounted on a mount that is moved goes
// with it and is where it was. The caller holds mounts_lock and frees the array;
// NULL when out of memory.
struct mount_placed {
    int id;
    uint64_t place;
};
struct mount_placed *mnt_ns_placed_locked(const struct mnt_namespace *ns, size_t *count);

// Is `point` (a normalized real-root path) inside `ns`'s tree?
bool mnt_ns_has_point(const struct mnt_namespace *ns, const char *point);

// The real-root path of `ns`'s root as a process that joins it sees it
// (`home`), "" for the initial one's. `out` has room for MAX_PATH.
void mnt_ns_home_path(const struct mnt_namespace *ns, char *out);

#endif
