// memfd_secret(2): a descriptor whose memory only the processes that map it
// can read. A key held in it is out of reach of a debugger, of
// process_vm_readv and /proc/<pid>/mem (root's included), and of read(2) on
// the descriptor itself; it is locked from the start and never written out.
//
// Linux does this by taking the pages out of the kernel's own map. AOK's kernel
// and its guests are one host process, so what is promised here is what AOK
// itself does with the memory:
//
//   - It is anonymous host memory, never a file's. A memfd's bytes live in an
//     unlinked host file (kernel/memfd.c), which would put a secret on disk.
//   - AOK's pager leaves it alone: every page of it is locked.
//   - A saved session does not carry it. Linux refuses to hibernate while any
//     exists; here a save refuses, or leaves out the processes that map it
//     (kernel/checkpoint/save_task.inc).
//   - The ways into another process's memory refuse it: mem_entry_is_secret.
//
// The end of it is where the host's pages end: on a 16 KB host, the guest pages
// that share a host page with the last bytes read as zeroes where Linux has
// SIGBUS, as with every file.
//
// It is not a host pin: the host may page its own memory, as with mlock
// (kernel/mmap.c, mlock_apply).
//
// How a mapping of it is made. Every mapping starts as one of an empty host
// file, so a page past the end of the secret memory is what a page past the end
// of any file is -- SIGBUS, through the machinery every file mapping uses
// (emu/host_fault.h) -- and the part that has memory is then mapped over with
// it. ftruncate gives the memory its one size, which can be after it is mapped,
// so the live mappings are listed and it maps the memory into them.
//
// Measured on Linux 6.12 (x86_64, i386), 6.14 (x86_64) and 6.18 (arm64) by
// tests/manual/memfd_secret.c. 6.18 does not count this memory against
// RLIMIT_MEMLOCK or show it locked, which memfd_secret(2) says it does and the
// older two do; those are followed.
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#if __APPLE__
#include <mach/mach.h>
#include <mach/vm_map.h>
#else
#include <sys/syscall.h>
#endif
#include "kernel/calls.h"
#include "kernel/fs.h"
#include "kernel/memfd_secret.h"
#include "fs/dev.h"
#include "fs/poll.h"
#include "fs/real.h"

#define SECRETMEM_MAGIC_ 0x5345434d

// The host's memory behind one secretmem file, which windows are mapped from.
// The same memory at several host addresses, because every guest mapping owns
// the host range it was given and unmaps it by itself (emu/memory.c,
// data_destroy).
struct secret_memory {
    size_t size; // whole host pages; 0 before there is any
#if __APPLE__
    char *base;
#else
    int fd;
#endif
};

struct secret_file {
    atomic_uint refcount; // the description's, and each mapping's
    int empty_fd;         // the empty host file every mapping starts as
    lock_t lock;          // everything below
    struct statbuf stat;
    struct secret_memory memory;
    struct list maps;
};

// One guest mapping's host range: [host, host + len) is the file from `offset`.
struct secret_map {
    struct secret_file *file;
    struct list maps;
    char *host;
    size_t len;
    uint64_t offset;
};

// How many there are, so that asking whether a process has any costs nothing
// on a machine that never uses this.
static atomic_uint secret_files;

static void secret_file_release(struct secret_file *file) {
    if (atomic_fetch_sub(&file->refcount, 1) != 1)
        return;
    if (file->memory.size != 0) {
#if __APPLE__
        munmap(file->memory.base, file->memory.size);
#else
        close(file->memory.fd);
#endif
    }
    close(file->empty_fd);
    free(file);
    atomic_fetch_sub(&secret_files, 1);
}

// ---- the host's side -------------------------------------------------------

// `size` bytes of zeroed host memory that can be mapped more than once.
static int secret_memory_make(struct secret_memory *memory, size_t size) {
#if __APPLE__
    void *base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    if (base == MAP_FAILED)
        return _ENOMEM;
    memory->base = base;
#else
    int fd = (int) syscall(SYS_memfd_create, "secretmem", 1u /* MFD_CLOEXEC */);
    if (fd < 0)
        return _ENOMEM;
    if (ftruncate(fd, (off_t) size) < 0) {
        close(fd);
        return _ENOMEM;
    }
    memory->fd = fd;
#endif
    memory->size = size;
    return 0;
}

// Map [offset, offset + len) of it at `host`, over what is there.
static int secret_memory_map(const struct secret_memory *memory, char *host, size_t offset, size_t len) {
#if __APPLE__
    vm_address_t at = (vm_address_t) host;
    vm_prot_t now, most;
    kern_return_t kr = vm_remap(mach_task_self(), &at, len, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            mach_task_self(), (vm_address_t) memory->base + offset, FALSE, &now, &most,
            VM_INHERIT_SHARE);
    return kr == KERN_SUCCESS ? 0 : _ENOMEM;
#else
    void *at = mmap(host, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, memory->fd,
            (off_t) offset);
    return at == MAP_FAILED ? _ENOMEM : 0;
#endif
}

// ---- the file ----------------------------------------------------------------

// The memory for a file that has a size and none yet. Made when something first
// maps it rather than by ftruncate, which takes any size at all and commits to
// nothing. Caller holds file->lock.
static int secret_file_back(struct secret_file *file) {
    if (file->stat.size == 0 || file->memory.size != 0)
        return 0;
    if (file->stat.size > SIZE_MAX / 2)
        return _ENOMEM;
    size_t size = (size_t) file->stat.size;
    return secret_memory_make(&file->memory, (size + real_page_size - 1) & ~(real_page_size - 1));
}

// Put the file's memory into a mapping, as far as the file reaches. Caller
// holds file->lock.
static int secret_map_fill(struct secret_map *map) {
    const struct secret_memory *memory = &map->file->memory;
    if (map->offset >= memory->size)
        return 0;
    size_t len = memory->size - (size_t) map->offset;
    if (len > map->len)
        len = map->len;
    return secret_memory_map(memory, map->host, (size_t) map->offset, len);
}

static int memfd_secret_mmap(struct fd *fd, struct mem *mem, page_t start, pages_t pages,
        off_t offset, int prot, int flags) {
    struct secret_file *file = fd->fs_data;
    // (do_mmap has refused a private mapping and an executable one.)
    struct secret_map *map = malloc(sizeof(*map));
    if (map == NULL)
        return _ENOMEM;
    // Not under the lock from here to the end: mapping over an older mapping
    // of the same file unmaps it, which takes the lock (memfd_secret_unmapped).
    // The likely failure, no memory, is had out before anything is replaced.
    lock(&file->lock, 0);
    int err = secret_file_back(file);
    unlock(&file->lock);
    if (err == 0)
        err = host_fd_mmap(file->empty_fd, mem, start, pages, offset, prot, flags);
    if (err < 0) {
        free(map);
        return err;
    }
    struct data *data = mem_pt(mem, start)->data;
    *map = (struct secret_map) {
        .file = file,
        .host = data->data,
        .len = data->size,
        .offset = (uint64_t) offset - data->map_offset,
    };
    atomic_fetch_add(&file->refcount, 1);
    lock(&file->lock, 0);
    list_add(&file->maps, &map->maps);
    data->secret = map;
    err = secret_file_back(file); // a size it was given since
    if (err == 0)
        err = secret_map_fill(map);
    unlock(&file->lock);
    if (err < 0)
        pt_unmap_always(mem, start, pages);
    return err;
}

void memfd_secret_unmapped(struct secret_map *map) {
    struct secret_file *file = map->file;
    lock(&file->lock, 0);
    list_remove(&map->maps);
    unlock(&file->lock);
    free(map);
    secret_file_release(file);
}

static int memfd_secret_close(struct fd *fd) {
    secret_file_release(fd->fs_data);
    fd->fs_data = NULL;
    return 0;
}

// The memory is reached by mapping it and in no other way.
static ssize_t memfd_secret_read(struct fd *UNUSED(fd), void *UNUSED(buf), size_t UNUSED(size)) {
    return _EINVAL;
}
static ssize_t memfd_secret_write(struct fd *UNUSED(fd), const void *UNUSED(buf), size_t UNUSED(size)) {
    return _EINVAL;
}
static ssize_t memfd_secret_pread(struct fd *UNUSED(fd), void *UNUSED(buf), size_t UNUSED(size),
        off_t UNUSED(off)) {
    return _ESPIPE;
}
static ssize_t memfd_secret_pwrite(struct fd *UNUSED(fd), const void *UNUSED(buf), size_t UNUSED(size),
        off_t UNUSED(off)) {
    return _ESPIPE;
}
static int memfd_secret_fsync(struct fd *UNUSED(fd)) {
    return _EINVAL;
}

// There is one description of it, whoever holds it: opening /proc/<pid>/fd/N of
// one is ENXIO, but for an O_PATH handle on it.
static struct fd *memfd_secret_reopen(struct fd *fd, int flags) {
    if (!(flags & O_PATH_))
        return ERR_PTR(_ENXIO);
    struct fd *handle = fd_create(&memfd_secret_ops);
    if (handle == NULL)
        return ERR_PTR(_ENOMEM);
    struct secret_file *file = fd->fs_data;
    atomic_fetch_add(&file->refcount, 1);
    handle->fs_data = file;
    return handle;
}

const struct fd_ops memfd_secret_ops = {
    .name = "secretmem",
    .read = memfd_secret_read,
    .write = memfd_secret_write,
    .pread = memfd_secret_pread,
    .pwrite = memfd_secret_pwrite,
    .mmap = memfd_secret_mmap,
    .poll = poll_default_mask,
    .epoll_refuses = true,
    .fsync = memfd_secret_fsync,
    .close = memfd_secret_close,
    .reopen = memfd_secret_reopen,
};

static int memfd_secret_fstat(struct fd *fd, struct statbuf *stat) {
    struct secret_file *file = fd->fs_data;
    lock(&file->lock, 0);
    *stat = file->stat;
    unlock(&file->lock);
    return 0;
}

static int memfd_secret_fsetattr(struct fd *fd, struct attr attr) {
    struct secret_file *file = fd->fs_data;
    int err = 0;
    lock(&file->lock, 0);
    switch (attr.type) {
        case attr_uid:
            file->stat.uid = attr.uid;
            break;
        case attr_gid:
            file->stat.gid = attr.gid;
            break;
        case attr_mode:
            file->stat.mode = (file->stat.mode & S_IFMT) | (attr.mode & ~S_IFMT);
            break;
        case attr_size:
            // Its size is given once. Asking for the size it has is refused too.
            if (attr.size < 0 || file->stat.size != 0) {
                err = _EINVAL;
                break;
            }
            file->stat.size = (qword_t) attr.size;
            if (list_empty(&file->maps))
                break;
            if ((err = secret_file_back(file)) < 0) {
                file->stat.size = 0;
                break;
            }
            struct secret_map *map;
            list_for_each_entry(&file->maps, map, maps) {
                int fill_err = secret_map_fill(map);
                if (fill_err < 0)
                    err = fill_err;
            }
            break;
    }
    unlock(&file->lock);
    return err;
}

static int memfd_secret_futime(struct fd *fd, struct timespec atime, struct timespec mtime) {
    struct secret_file *file = fd->fs_data;
    lock(&file->lock, 0);
    statbuf_set_times(&file->stat, atime, mtime);
    unlock(&file->lock);
    return 0;
}

static int memfd_secret_getpath(struct fd *UNUSED(fd), char *buf) {
    strcpy(buf, "/secretmem (deleted)");
    return 0;
}

static const struct fs_ops secretmem_fs = {
    .name = "secretmem",
    .magic = SECRETMEM_MAGIC_,
    .fstat = memfd_secret_fstat,
    .fsetattr = memfd_secret_fsetattr,
    .futime = memfd_secret_futime,
    .getpath = memfd_secret_getpath,
};

static struct mount secretmem_mount = {
    .point = "",
    .fs = &secretmem_fs,
    .fake_dev = FAKE_DEV_MINOR_SECRETMEM,
    .flags = MS_NOEXEC_,
};

int_t sys_memfd_secret(dword_t flags) {
    STRACE("memfd_secret(%#x)", flags);
    // O_CLOEXEC itself, not an MFD_ flag of memfd_create's.
    if (flags & ~(dword_t) O_CLOEXEC_)
        return _EINVAL;

    struct secret_file *file = calloc(1, sizeof(*file));
    if (file == NULL)
        return _ENOMEM;
    file->empty_fd = host_unlinked_tmpfd();
    if (file->empty_fd < 0) {
        int err = file->empty_fd;
        free(file);
        return err;
    }
    static _Atomic ino_t next_inode = 1;
    atomic_init(&file->refcount, 1);
    lock_init(&file->lock, "memfd_secret\0\0\0");
    list_init(&file->maps);
    file->stat.inode = next_inode++;
    file->stat.mode = S_IFREG | 0600;
    file->stat.nlink = 1;
    file->stat.blksize = PAGE_SIZE;
    file->stat.uid = current->euid;
    file->stat.gid = current->egid;
    struct timespec now = timespec_now(CLOCK_REALTIME);
    statbuf_set_times(&file->stat, now, now);
    atomic_fetch_add(&secret_files, 1);

    struct fd *fd = fd_create(&memfd_secret_ops);
    if (fd == NULL) {
        secret_file_release(file);
        return _ENOMEM;
    }
    mount_retain(&secretmem_mount);
    fd->mount = &secretmem_mount;
    fd->type = S_IFREG;
    fd->flags = O_RDWR_ | O_LARGEFILE_;
    fd->fs_data = file;
    return f_install(fd, (int) flags);
}

bool memfd_secret_fd_is(struct fd *fd) {
    return fd != NULL && fd->ops == &memfd_secret_ops;
}

// ---- who may not look ----------------------------------------------------------

bool memfd_secret_in_use(void) {
    return atomic_load(&secret_files) != 0;
}

bool mem_entry_is_secret(const struct pt_entry *entry) {
    return entry != NULL && entry->data != NULL && entry->data->secret != NULL;
}

// Caller holds the address space's lock.
static bool mem_pages_are_secret(struct mem *mem, page_t page, page_t end) {
    for (page = mem_next_mapped(mem, page, end); page < end;
            page = mem_next_mapped(mem, page + 1, end))
        if (mem_entry_is_secret(mem_pt(mem, page)))
            return true;
    return false;
}

bool mem_range_is_secret(struct mem *mem, guest_addr_t addr, size_t size) {
    if (!memfd_secret_in_use() || mem == NULL || size == 0)
        return false;
    page_t end = PAGE(addr + size - 1) + 1;
    if (end > mem->page_limit)
        end = mem->page_limit;
    mem_read_lock_quiesce_aware(mem);
    bool secret = mem_pages_are_secret(mem, PAGE(addr), end);
    mem_read_unlock_quiesce_aware(mem);
    return secret;
}

bool mem_maps_secret(struct mem *mem) {
    return mem_range_is_secret(mem, 0, mem == NULL ? 0 : (size_t) mem->page_limit << PAGE_BITS);
}
