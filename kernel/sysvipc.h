#ifndef KERNEL_SYSVIPC_H
#define KERNEL_SYSVIPC_H

#include "misc.h"
#include "emu/mmu.h"

// Linux's ipcperms(): shm, sem and msg all store uid/gid/cuid/cgid/mode and
// all three ignored them entirely, so any uid could read, write and destroy
// another user's private objects. `want` is 4 (read) or 2 (write), matching
// the mode bits. Implemented in kernel/ipc.c.
bool ipc_access_ok(uid_t_ uid, uid_t_ gid, uid_t_ cuid, uid_t_ cgid,
                   mode_t_ mode, int want);
// IPC_RMID / IPC_SET: only the owner, the creator, or CAP_SYS_ADMIN.
bool ipc_owner_ok(uid_t_ uid, uid_t_ cuid);

// Shared memory segments across a checkpoint (kernel/checkpoint/backing.inc):
// the initial namespace's. Another namespace's do not travel, and what is
// attached of them comes back as memory of its own. The
// contents are read and written through shm_ckpt_io; an attachment is a mapping
// in the image and a region, which is what shmdt and nattch go by.
struct mm;
struct mem;
struct shm_ckpt {
    int32_t id;
    uint32_t key;
    uint64_t size;
    uint32_t mode, uid, gid, cuid, cgid;
    int32_t cpid, lpid;
    int64_t atime, dtime, ctime;
    uint32_t removed;
    uint32_t reserved;
};
struct shm_ckpt_region {
    uint64_t addr, pages;
    int32_t id;
    uint32_t reserved;
};
// The nth segment, oldest first, and what struct data's shared_key says for a
// mapping of it. False past the last.
bool shm_ckpt_nth(unsigned n, struct shm_ckpt *out, uintptr_t *shared_key);
// Its page-rounded length.
uint64_t shm_ckpt_length(const struct shm_ckpt *s);
ssize_t shm_ckpt_io(int id, void *buf, size_t len, uint64_t off, bool write);
int shm_ckpt_new(const struct shm_ckpt *s);
// Pages of the segment from `offset`, mapped with these P_* flags. mem locked
// for writing.
int shm_ckpt_map(int id, struct mem *mem, page_t start, pages_t pages,
        uint64_t offset, unsigned flags);
// Fills at most `max` and returns how many there are.
unsigned shm_ckpt_regions(struct mm *mm, struct shm_ckpt_region *out, unsigned max);
int shm_ckpt_region_new(struct mm *mm, const struct shm_ckpt_region *r);
// Every segment in the initial namespace removed, for a restore that failed.
void shm_ckpt_discard(void);

// Guest-ABI SysV ipc64_perm layouts, shared by shm (kernel/ipc.c) and
// message queues (kernel/sysvmsg.c). The "amd64" layout is the common
// 64-bit shape (amd64/arm64/riscv64 all match).

struct ipc_perm_i386_ {
    dword_t key;
    uid_t_ uid;
    uid_t_ gid;
    uid_t_ cuid;
    uid_t_ cgid;
    dword_t mode;
    word_t seq;
    word_t __pad2;
    dword_t __unused1;
    dword_t __unused2;
};
static_assert(sizeof(struct ipc_perm_i386_) == 36, "i386 ipc_perm size");

struct ipc_perm_amd64_ {
    dword_t key;
    uid_t_ uid;
    uid_t_ gid;
    uid_t_ cuid;
    uid_t_ cgid;
    word_t mode;
    word_t __pad1;
    word_t seq;
    word_t __pad2;
    qword_t __unused1;
    qword_t __unused2;
};
static_assert(sizeof(struct ipc_perm_amd64_) == 48, "amd64 ipc_perm size");

#endif

// /proc/sysvipc/{sem,msg}: written by the modules that own the lists, so the
// content and the lock that guards it stay together. See kernel/sysvsem.c.
struct proc_data;
void proc_sysvipc_show_sem(struct proc_data *buf);
void proc_sysvipc_show_msg(struct proc_data *buf);
