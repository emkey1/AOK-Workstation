#ifndef KERNEL_LANDLOCK_H
#define KERNEL_LANDLOCK_H

#include <stdbool.h>
#include <stdint.h>
#include "fs/fd.h"

// Landlock: a program giving up rights to files, TCP ports, abstract sockets
// and signals, for itself and for what it starts, without any privilege. It
// describes what it keeps in a ruleset, a descriptor, and landlock_restrict_self
// puts that in force on the calling thread as one more layer. Nothing takes a
// layer off, and a request passes only if every layer allows it.
//
// pacman runs its downloader in one, and xz its decoder.

struct task;
struct mount;
struct statbuf;

// One layer, with a reference on the one under it. A thread holds one reference
// on its newest, and a fork or clone hands that on. NULL is no Landlock.
struct landlock_domain;
struct landlock_domain *landlock_retain(struct landlock_domain *domain);
void landlock_release(struct landlock_domain *domain);
// The calling thread's own.
struct landlock_domain *landlock_current(void);

// ---- files ------------------------------------------------------------------

#define LANDLOCK_FS_EXECUTE_     (1u << 0)
#define LANDLOCK_FS_WRITE_FILE_  (1u << 1)
#define LANDLOCK_FS_READ_FILE_   (1u << 2)
#define LANDLOCK_FS_READ_DIR_    (1u << 3)
#define LANDLOCK_FS_REMOVE_DIR_  (1u << 4)
#define LANDLOCK_FS_REMOVE_FILE_ (1u << 5)
#define LANDLOCK_FS_MAKE_CHAR_   (1u << 6)
#define LANDLOCK_FS_MAKE_DIR_    (1u << 7)
#define LANDLOCK_FS_MAKE_REG_    (1u << 8)
#define LANDLOCK_FS_MAKE_SOCK_   (1u << 9)
#define LANDLOCK_FS_MAKE_FIFO_   (1u << 10)
#define LANDLOCK_FS_MAKE_BLOCK_  (1u << 11)
#define LANDLOCK_FS_MAKE_SYM_    (1u << 12)
#define LANDLOCK_FS_REFER_       (1u << 13)
#define LANDLOCK_FS_TRUNCATE_    (1u << 14)
#define LANDLOCK_FS_IOCTL_DEV_   (1u << 15)
#define LANDLOCK_FS_ALL_         0xffffu

// Does any of the caller's layers say something about files? False for nearly
// every program, and then nothing below costs anything.
bool landlock_limits_files(void);
// What the caller may do with the file at `path`, a path as path_normalize
// leaves it: LANDLOCK_FS_* bits. A name with nothing there has its directory's.
// Asks the filesystem about each directory on the way up, so not to be called
// with inodes_lock held.
uint32_t landlock_rights_at(const char *path);
// The same for the directory `path` is in.
uint32_t landlock_rights_in_parent(const char *path);
// 0 or _EACCES: `right` in the directory `path` is in.
int landlock_check_parent(const char *path, uint32_t right);
// Making a file of `mode`'s type there.
int landlock_check_make(const char *path, mode_t_ mode);
// 0 or _EACCES: opening a file of `mode` where the caller has `rights`.
int landlock_check_open(uint32_t rights, mode_t_ mode, int flags);
// The same for the file a descriptor holds, being opened again; *rights is what
// the caller has there, for landlock_opened.
int landlock_check_reopen(struct fd *fd, int flags, uint32_t *rights);
// What the open settles for the life of the description.
void landlock_opened(struct fd *fd, uint32_t rights);
// rename (`removable`) and link: `dst_there` is NULL when nothing is at `dst`.
// _EACCES, or _EXDEV where the file would come under rules that allow more or
// REFER was not given: the caller then copies.
int landlock_check_refer(const char *src, const struct statbuf *src_stat, const char *dst,
        const struct statbuf *dst_there, bool removable, bool exchange);
// 0 or _EPERM: a caller with a say about files may not change what is mounted.
int landlock_check_mounting(void);
// 0 or _EACCES: an ioctl on a device opened without IOCTL_DEV.
int landlock_check_ioctl(struct fd *fd, dword_t cmd);

// ---- the rest -----------------------------------------------------------------

// May the caller look into `target`, as a tracer would?
bool landlock_may_trace(struct task *target);
// The same for a parent that `child` asks to trace it.
bool landlock_may_be_traced(struct task *tracer, struct task *child);
bool landlock_may_signal(struct task *target);
// connect or send to an abstract socket made under `owner`.
bool landlock_may_reach_abstract(struct landlock_domain *owner);
// bind (or connect) of a TCP socket of `family` to the address the guest passed.
int landlock_check_tcp(int family, bool is_bind, const void *addr, size_t len);

// ---- system calls ---------------------------------------------------------------

int_t sys_landlock_create_ruleset(guest_addr_t attr_addr, qword_t size, dword_t flags);
int_t sys_landlock_add_rule(fd_t ruleset_fd, dword_t type, guest_addr_t attr_addr, dword_t flags);
int_t sys_landlock_restrict_self(fd_t ruleset_fd, dword_t flags);
// i386's, whose arguments are words.
int_t sys_landlock_create_ruleset32(addr_t attr_addr, dword_t size, dword_t flags);
int_t sys_landlock_add_rule32(fd_t ruleset_fd, dword_t type, addr_t attr_addr, dword_t flags);

// ---- checkpoint -----------------------------------------------------------------

// A task's layers as one block, malloc'd (NULL and 0 for none), and back. A
// layer two tasks share is one layer again after the restore, which is what
// signals and tracing ask about; landlock_ckpt_done() ends the restore.
void *landlock_ckpt_export(struct landlock_domain *domain, size_t *len);
int landlock_ckpt_import(const void *block, size_t len, struct landlock_domain **out);
void landlock_ckpt_done(void);      // and from here the rules hold
// A ruleset not in force, the same way.
bool landlock_ruleset_fd_is(struct fd *fd);
void *landlock_ruleset_ckpt_describe(struct fd *fd, size_t *len);
struct fd *landlock_ruleset_ckpt_new(const void *block, size_t len);

#endif
