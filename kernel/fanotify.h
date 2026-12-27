#ifndef KERNEL_FANOTIFY_H
#define KERNEL_FANOTIFY_H

// fanotify: a program told what happens to a file, to all there is on a mount,
// or to a whole filesystem, and asked before a file is opened or read if it
// wants to be. fanotify.c has the rules; what is here is where the rest of the
// kernel says that something has happened.
//
// Every call is a load and a branch while nobody listens, and none may be made
// with names_lock or an fd's lock held.

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "misc.h"

struct fd;
struct mount;
struct statbuf;
struct proc_data;
struct mnt_namespace;

#define FAN_ACCESS_ 0x1u
#define FAN_MODIFY_ 0x2u
#define FAN_ATTRIB_ 0x4u
#define FAN_CLOSE_WRITE_ 0x8u
#define FAN_CLOSE_NOWRITE_ 0x10u
#define FAN_OPEN_ 0x20u
#define FAN_MOVED_FROM_ 0x40u
#define FAN_MOVED_TO_ 0x80u
#define FAN_CREATE_ 0x100u
#define FAN_DELETE_ 0x200u
#define FAN_DELETE_SELF_ 0x400u
#define FAN_MOVE_SELF_ 0x800u
#define FAN_OPEN_EXEC_ 0x1000u
#define FAN_Q_OVERFLOW_ 0x4000u
#define FAN_FS_ERROR_ 0x8000u
#define FAN_OPEN_PERM_ 0x10000u
#define FAN_ACCESS_PERM_ 0x20000u
#define FAN_OPEN_EXEC_PERM_ 0x40000u
#define FAN_MNT_ATTACH_ 0x01000000u
#define FAN_MNT_DETACH_ 0x02000000u
#define FAN_EVENT_ON_CHILD_ 0x08000000u
#define FAN_RENAME_ 0x10000000u
#define FAN_ONDIR_ 0x40000000u

#define FANOTIFY_MAX_QUEUED_EVENTS 16384
#define FANOTIFY_MAX_USER_GROUPS 128
#define FANOTIFY_MAX_USER_MARKS 65536

// How many marks there are, and how many of them want to be asked.
extern _Atomic unsigned fanotify_marks, fanotify_asking;
static inline bool fanotify_watching(void) {
    return atomic_load_explicit(&fanotify_marks, memory_order_relaxed) != 0;
}

// Something was done with an open file. `mask` is what, without FAN_ONDIR_.
void fanotify_file(struct fd *fd, uint32_t mask);
// May the open file be read (FAN_ACCESS_PERM_), or what was just opened be
// opened? 0, or what the call is to answer: _EPERM or another error a listener
// chose, or _EINTR or _ERESTART_NOINTR when it cannot wait to be told.
int fanotify_ask(struct fd *fd, uint32_t mask);
// The file at this normalized guest path was changed, by its name.
void fanotify_path(const char *path, uint32_t mask);
// A name was made, for a new file or (`linked`) for one that had another.
void fanotify_created(const char *path, bool linked);
// This name is about to be taken off its file: an event still waiting to be
// read may need the file, which it reaches by a name.
void fanotify_going(const char *path);
// A name was removed. `stat` is from before.
void fanotify_deleted(const char *path, const struct statbuf *stat, bool lives);
// `lost` is what `new_path` named before, or NULL.
void fanotify_moved(const char *old_path, const char *new_path, const struct statbuf *lost, bool lost_lives);
// Nothing has a deleted file open any more; a mount is no more.
void fanotify_inode_gone(struct mount *mount, uint64_t ino, bool is_dir);
void fanotify_mount_gone(int id);
// The mounts of some namespace may be others now, or elsewhere. Under no lock.
void fanotify_mounts_changed(void);
// A mount namespace is about to go, with all that is mounted in it. The caller
// holds mounts_lock, and calls fanotify_mounts_changed when it no longer does.
void fanotify_mntns_gone_locked(const struct mnt_namespace *ns);

// Nothing is told while it is paused. For a restore: the files it opens are no
// news, and no one is there yet to answer for them.
void fanotify_pause(bool pause);

bool fanotify_fd_is(struct fd *fd);
char *fanotify_ckpt_describe(struct fd *fd, size_t *len); // malloc'd
struct fd *fanotify_ckpt_new(const char *blob, size_t len);

int_t sys_fanotify_init(dword_t flags, dword_t event_flags);
int_t sys_fanotify_mark_guest(fd_t fd, dword_t flags, qword_t mask, fd_t dir, guest_addr_t path_addr);
int_t sys_fanotify_mark(fd_t fd, dword_t flags, dword_t mask_low, dword_t mask_high, fd_t dir, addr_t path_addr);

#endif
