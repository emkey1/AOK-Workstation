#ifndef FS_FASYNC_H
#define FS_FASYNC_H
#include "kernel/errno.h"
#include "fs/fd.h"

// Signal-driven I/O (fs/fasync.c): O_ASYNC, F_SETOWN, F_SETSIG, and the SIGURG
// of out-of-band data.

// Whether Linux sends signals about such a file at all.
bool fasync_supported(struct fd *fd);
// O_ASYNC on or off. `f` is the descriptor asked through: the one a signal names.
int fasync_set(struct fd *fd, fd_t f, bool on);
// The file has another owner.
void fasync_owner_changed(struct fd *fd);
// A write or a connect through `f` returned `res` of `size` bytes. One that has
// been put off, or cut short, is one the owner is told it can go on with.
void fasync_put_off(fd_t f);
// One thing to tell a file's owner, as it was when it happened.
struct fasync_event {
    pid_t_ owner;
    bool owner_tid;
    uid_t_ uid, euid;
    int sig;
    fd_t fd;
    mode_t_ type;
    bool on;
    int what, ready;
};
// The file's lease is being broken: note whom to tell, and tell them, which is done
// with no lock held.
void fasync_lease_event(struct fd *fd, fd_t f, struct fasync_event *event);
void fasync_tell_lease(const struct fasync_event *event);
static inline int_t fasync_wrote(fd_t f, int_t res, size_t size) {
    if (res == _EAGAIN || res == _EINPROGRESS || (res >= 0 && (size_t) res < size))
        fasync_put_off(f);
    return res;
}
#endif
