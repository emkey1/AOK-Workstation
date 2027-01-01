#include <stdlib.h>
#include <string.h>
#include "util/list.h"
#include "kernel/fs.h"
#include "kernel/notify.h"
#include "fs/inode.h"
#include "debug.h"

wrlock_t names_lock;
static void __attribute__((constructor)) init_names_lock(void) {
    wrlock_init(&names_lock);
    names_lock.fair = true; // tests/manual/fakefs_type_race.c, and names_fair.c
    strcpy(names_lock.lname, "names");
}

lock_t inodes_lock = LOCK_INITIALIZER_NAMED("inodes");
#define INODES_HASH_SIZE (1 << 10)
static struct list inodes_hash[INODES_HASH_SIZE];


static struct inode_data *inode_get_data(struct mount *mount, ino_t ino) {
    int index = ino % INODES_HASH_SIZE;
    if (list_null(&inodes_hash[index]))
        list_init(&inodes_hash[index]);
    struct inode_data *inode;
    list_for_each_entry(&inodes_hash[index], inode, chain) {
        if (inode->mount == mount && inode->number == ino)
            return inode;
    }
    return NULL;
}

void inode_for_each(void (*each)(struct inode_data *inode, void *arg), void *arg) {
    for (int i = 0; i < INODES_HASH_SIZE; i++) {
        if (list_null(&inodes_hash[i]))
            continue;
        struct inode_data *inode;
        list_for_each_entry(&inodes_hash[i], inode, chain)
            each(inode, arg);
    }
}

static struct inode_data *inode_get_unlocked(struct mount *mount, ino_t ino) {
    struct inode_data *inode = inode_get_data(mount, ino);
    if (inode == NULL) {
        // Zeroed, for what is not set below: a write hint once read as whatever
        // the memory had held.
        inode = calloc(1, sizeof(struct inode_data));
        inode->refcount = 0;
        inode->number = ino;
        mount_retain(mount);
        inode->mount = mount;
        inode->socket_id = 0;
        inode->socket_type = 0;
        inode->rules = 0;
        inode->deleted = inode->is_dir = inode->maybe_nameless = false;
        cond_init(&inode->posix_unlock);
        cond_init(&inode->flock_unlock);
        list_init(&inode->posix_locks);
        list_init(&inode->flock_locks);
        list_init(&inode->lock_blocked);
        list_init(&inode->leases);
        list_init(&inode->lease_waiters);
        cond_init(&inode->lease_changed);
        list_init(&inode->chain);
        lock_init(&inode->lock, "inode_data\0");
        list_add(&inodes_hash[ino % INODES_HASH_SIZE], &inode->chain);
    }

    lock(&inode->lock, 0);
    inode->refcount++;
    unlock(&inode->lock);
    return inode;
}

struct inode_data *inode_get(struct mount *mount, ino_t ino) {
    lock(&inodes_lock, 0);
    struct inode_data *data = inode_get_unlocked(mount, ino);
    unlock(&inodes_lock);
    return data;
}

struct inode_data *inode_get_nameless(struct mount *mount, ino_t ino) {
    lock(&inodes_lock, 0);
    struct inode_data *inode = inode_get_unlocked(mount, ino);
    inode->maybe_nameless = true;
    unlock(&inodes_lock);
    return inode;
}

// The first rule makes the inode_data's one reference on the mount a rule's, the
// last gives it back: mount->ruled is how many of the mount's references are.
struct inode_data *inode_get_ruled(struct mount *mount, ino_t ino) {
    lock(&inodes_lock, 0);
    struct inode_data *inode = inode_get_unlocked(mount, ino);
    if (inode->rules++ == 0) {
        lock(&mounts_lock, 0);
        mount->ruled++;
        unlock(&mounts_lock);
    }
    unlock(&inodes_lock);
    return inode;
}

void inode_release_ruled(struct inode_data *inode) {
    lock(&inodes_lock, 0);
    if (--inode->rules == 0) {
        lock(&mounts_lock, 0);
        inode->mount->ruled--;
        unlock(&mounts_lock);
    }
    unlock(&inodes_lock);
    inode_release(inode);
}

bool inode_deleted_open(struct mount *mount, ino_t ino, bool is_dir) {
    lock(&inodes_lock, 0);
    struct inode_data *inode = inode_get_data(mount, ino);
    if (inode != NULL) {
        inode->deleted = true;
        inode->is_dir = is_dir;
    }
    unlock(&inodes_lock);
    return inode != NULL;
}

void inode_check_orphaned(struct mount *mount, ino_t ino) {
    if (mount->fs->inode_orphaned == NULL)
        return;
    lock(&inodes_lock, 0);
    struct inode_data *inode = inode_get_data(mount, ino);
    if (inode != NULL)
        inode->maybe_nameless = true;
    unlock(&inodes_lock);
    // Nothing had it open, and with names_lock held for writing nothing can.
    if (inode == NULL)
        mount->fs->inode_orphaned(mount, ino);
}

void inode_retain(struct inode_data *inode) {
    lock(&inode->lock, 0);
    inode->refcount++;
    unlock(&inode->lock);
}

static int inode_count_writers(struct inode_data *inode, int by) {
    int writers = atomic_load_explicit(&inode->writers, memory_order_relaxed);
    do {
        if (by > 0 ? writers < 0 : writers > 0)
            return _ETXTBSY;
    } while (!atomic_compare_exchange_weak(&inode->writers, &writers, writers + by));
    return 0;
}

int inode_want_write(struct inode_data *inode) {
    return inode_count_writers(inode, 1);
}

void inode_done_writing(struct inode_data *inode) {
    atomic_fetch_sub(&inode->writers, 1);
}

int inode_deny_write(struct inode_data *inode) {
    return inode_count_writers(inode, -1);
}

void inode_allow_write(struct inode_data *inode) {
    atomic_fetch_add(&inode->writers, 1);
}

void inode_release(struct inode_data *inode) {
    lock(&inodes_lock, 0);
    lock(&inode->lock, 0);
    if (--inode->refcount == 0) {
        unlock(&inode->lock);
        list_remove(&inode->chain);
        unlock(&inodes_lock);
        // Only a file without a name comes to nothing here, and nothing opens
        // one of those but through a descriptor, which there is none of. Asking
        // for every file was a write to a fakefs's database at each last close.
        if (inode->maybe_nameless && inode->mount->fs->inode_orphaned != NULL)
            inode->mount->fs->inode_orphaned(inode->mount, inode->number);
        if (inode->deleted)
            notify_gone(inode->mount, inode->number, inode->is_dir);
        mount_release(inode->mount);
        free(inode);
    } else {
        unlock(&inode->lock);
        unlock(&inodes_lock);
    }
}
