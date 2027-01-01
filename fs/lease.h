#ifndef FS_LEASE_H
#define FS_LEASE_H
#include <stdbool.h>
#include "misc.h"
#include "util/list.h"

struct fd;
struct inode_data;

// fcntl's F_SETLEASE and F_GETLEASE (fs/lease.c). `f` is the descriptor asked through.
int lease_set(struct fd *fd, fd_t f, int type);
int lease_get(struct fd *fd);
// The last of an open file is being closed.
void lease_closed(struct fd *fd);

// The file is about to be opened, to write or to read, or truncated by its path: the leases in
// the way are broken, and waited for. EAGAIN if `wait` is false and there are any,
// EINTR. The caller is counted among the inode's writers or readers by now, and holds
// neither names_lock nor an inode's lock.
int lease_break(struct inode_data *inode, bool write, bool wait);
// How many there are in the machine, for who would do work to ask.
extern _Atomic unsigned leases_held;

// Asleep in lease_break, on its stack and on inode->lease_waiters.
struct lease_waiter {
    pid_t_ pid;
    bool write;
    struct list list;
};

// For /proc/locks and fdinfo (fs/lock.c), with the inode's lock held: those of `only`,
// or all and who waits for them.
enum lease_state { LEASE_ACTIVE, LEASE_BREAKING, LEASE_BREAKER };
typedef void (*lease_shower)(void *arg, struct inode_data *inode, pid_t_ pid, int type, enum lease_state state);
void leases_show_locked(struct inode_data *inode, struct fd *only, lease_shower show, void *arg);
#endif
