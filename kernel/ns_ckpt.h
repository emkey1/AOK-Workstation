#ifndef KERNEL_NS_CKPT_H
#define KERNEL_NS_CKPT_H

// Private namespaces across a checkpoint (kernel/checkpoint/namespaces.inc), for
// the files that save and restore what is in one.
//
// A namespace comes back with the number it had (its inode, what /proc/<pid>/ns/
// says), and that is what names it in an image: 0, or the initial one's own
// number, is the initial namespace.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Linux's names of the kinds.
#define CLONE_NEWTIME_ 0x00000080
#define CLONE_NEWNS_ 0x00020000
#define CLONE_NEWCGROUP_ 0x02000000
#define CLONE_NEWUTS_ 0x04000000
#define CLONE_NEWIPC_ 0x08000000
#define CLONE_NEWUSER_ 0x10000000
#define CLONE_NEWPID_ 0x20000000
#define CLONE_NEWNET_ 0x40000000

struct net_namespace;
struct pid_namespace;
struct user_namespace;
struct ckpt_blob;
struct ckpt_blob_rd;

// While a session is saved: is this one of those that go with it?
bool ckpt_ns_net_saved(const struct net_namespace *ns);
struct mnt_namespace;
bool ckpt_ns_mnt_saved(const struct mnt_namespace *ns);
// `ns` may be no namespace any more, only the address of one: it is not read. *inode is
// its number, 0 the initial one.
bool ckpt_ns_user_saved(const struct user_namespace *ns, uint64_t *inode);
// While one is restored: the namespace with this number. False when the session has
// none; *ns is NULL for the initial one.
bool ckpt_ns_net(uint64_t inode, struct net_namespace **ns);
bool ckpt_ns_find(unsigned nstype, uint64_t inode, void **ns);

// Its numbers under /proc/sys/net (fs/proc/sys.c).
void net_sysctls_ckpt_save(const struct net_namespace *ns, struct ckpt_blob *blob);
int net_sysctls_ckpt_restore(struct net_namespace *ns, struct ckpt_blob_rd *in);

struct ipc_namespace;
struct ipc_namespace *ckpt_ns_ipc(uint64_t inode);

// POSIX message queues (kernel/mqueue.c): all of them, those of the namespaces given
// with their names. Restored before any descriptor; done once the tasks are there.
void mq_ckpt_save(struct ipc_namespace *const *nss, unsigned n, struct ckpt_blob *blob);
int mq_ckpt_restore(struct ckpt_blob_rd *in);
void mq_ckpt_restore_done(bool failed);
struct fd;
struct mq_fd_ckpt { uint64_t inode, offset; };
bool mq_fd_ckpt_is(struct fd *fd);
void mq_fd_ckpt_describe(struct fd *fd, struct mq_fd_ckpt *out);
struct fd *mq_fd_ckpt_rebuild(const struct mq_fd_ckpt *in);

// No namespace made from here on has this number (kernel/ipc_ns.c).
void ns_inum_taken(unsigned long inode);

// A descriptor of the namespace of the kind `nstype` (CLONE_NEW*) with this number.
// Takes the reference `ns` over (fs/proc/pid.c).
struct fd *proc_ns_ckpt_fd(unsigned nstype, uint64_t inode, void *ns);
// And what such a descriptor, or a mount of one, is of.
bool nsfs_mount_info(const void *mount_data, unsigned *nstype, void **ns);
uint64_t nsfs_mount_inode(const void *mount_data);
// Mounted at `point` again, with a reference of its own. mounts_lock is not held.
int nsfs_ckpt_mount(unsigned nstype, uint64_t inode, void *ns, const char *point, int flags);

#endif
