#ifndef KERNEL_INOTIFY_H
#define KERNEL_INOTIFY_H

// fs.inotify.max_queued_events. Enforced in kernel/inotify.c -- at the cap an
// event is dropped and a single IN_Q_OVERFLOW is appended -- and reported by
// /proc/sys/fs/inotify/max_queued_events, which has to be the same number.
#define INOTIFY_MAX_QUEUED_EVENTS 16384

#include <stdbool.h>
#include <stdint.h>
#include "misc.h"

struct fd;
struct statbuf;

// True when at least one inotify instance exists. Callers on hot paths use
// this to skip computing the event path (which can be expensive -- on fakefs
// it's a SQLite lookup) when there is no one to deliver an event to.
bool inotify_has_instances(void);
void inotify_pause(bool pause);

// `mask`: IN_ACCESS and the like, whose values are fanotify's too. IN_ISDIR is
// found out here.
void inotify_fd(struct fd *fd, dword_t mask);
void inotify_mounts_changed(void); // with mounts_lock let go of, or held
void inotify_path(const char *path, dword_t mask);
void inotify_created(const char *path, bool is_dir);
void inotify_linked(const char *old_path, const char *new_path);
// `lives`: the file has another name or is open. inotify_gone follows when it
// has neither any more.
void inotify_deleted(const char *path, bool is_dir, uint64_t ino, bool lives);
void inotify_gone(int mnt, uint64_t ino);
// An exchange is two moves. `lost` is the file the new name was of, or NULL.
enum inotify_exchange { INOTIFY_NO_EXCHANGE, INOTIFY_EXCHANGE_FIRST, INOTIFY_EXCHANGE_SECOND };
void inotify_moved(const char *old_path, const char *new_path, bool is_dir, enum inotify_exchange exchange,
        const struct statbuf *lost, bool lost_lives);

#endif
