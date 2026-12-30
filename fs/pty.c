#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <ctype.h>
#include "kernel/task.h"
#include "kernel/errno.h"
#include "fs/tty.h"
#include "fs/devices.h"
#include "fs/poll.h"

extern struct tty_driver pty_slave;

// See fs/tty.h. Installed by main.c under ISH_CLI_PTY; NULL everywhere else.
struct tty *(*cli_session_tty_open)(void);

// the master holds a reference to the slave, so the slave will always be cleaned up second
// when the master cleans up it hangs up the slave, making any operation that references the master unreachable

static void pty_slave_init_inode(struct tty *tty) {
    // `current` is not guaranteed here. A pty is usually opened by a guest
    // process through /dev/ptmx, and then the node belongs to whoever opened
    // it -- but the APP also makes them, on its UI thread, which is not a task:
    // the appearance preview, the Wayland display session, and the terminal a
    // restored session is re-attached to. Owned by root in that case, which is
    // what a device node the system created IS.
    //
    // This read used to be unconditional and survived only because the UI
    // thread happened to be carrying a stale task pointer from the last
    // session start. Clearing that pointer -- correctly, see
    // TerminalViewController's startSession -- turned it into an immediate
    // EXC_BAD_ACCESS on opening Settings -> Appearance.
    tty->pty.uid = current != NULL ? current->euid : 0;
    // TODO make these mount options
    tty->pty.gid = current != NULL ? current->egid : 0;
    tty->pty.perms = 0620;
}

static int pty_master_init(struct tty *tty) {
    tty->termios.iflags = 0;
    tty->termios.oflags = 0;
    tty->termios.lflags = 0;
    tty->pty.packet_mode = false;

    struct tty *slave = tty_alloc(&pty_slave, TTY_PSEUDO_SLAVE_MAJOR, tty->num);
    slave->refcount = 1;
    pty_slave.ttys[tty->num] = slave;
    tty->pty.other = slave;
    slave->pty.other = tty;
    slave->pty.locked = true;
    pty_slave_init_inode(slave);
    return 0;
}

static void pty_master_cleanup(struct tty *tty, struct tty_hangup_targets *hup) {
    struct tty *slave = tty->pty.other;
    lock(&slave->lock, 0);
    slave->pty.other = NULL;
    // The ssh-disconnect / terminal-window-closed path: the shell on the
    // slave needs SIGHUP, from tty_release's caller.
    *hup = tty_hangup(slave);
    unlock(&slave->lock);
    tty_release(slave);
}

static int pty_slave_open(struct tty *tty) {
    if (tty->pty.other == NULL)
        return _EIO;
    if (tty->pty.locked)
        return _EIO;
    // Clear a stale hung_up from a previous session: the master is still alive,
    // so the PTY is functionally usable by the new opener.
    lock(&tty->lock, 0);
    tty->hung_up = false;
    unlock(&tty->lock);
    return 0;
}

static int pty_master_ioctl(struct tty *tty, int cmd, void *arg) {
    struct tty *slave = tty->pty.other;
    int err = 0;
    switch (cmd) {
        case TIOCSPTLCK_:
            slave->pty.locked = !!*(dword_t *) arg;
            break;
        case TIOCGPTN_:
            *(dword_t *) arg = slave->num;
            break;
        case TIOCPKT_:
            tty->pty.packet_mode = !!*(dword_t *) arg;
            break;
        case TIOCGPKT_:
            *(dword_t *) arg = tty->pty.packet_mode;
            break;
        default:
            err = _ENOTTY;
            break;
    }
    return err;
}

// The other end is there for the whole call: tty_write pins a master, a master
// has a reference to its slave, and echo is the work of a write to the master.
static int pty_write(struct tty *tty, const void *buf, size_t len, bool blocking) {
    struct tty *other = tty->pty.other;
    return other != NULL ? tty_input(other, buf, len, blocking) : _EIO;
}

static int pty_master_open(struct tty *tty) {
    if (tty->pty.other == NULL)
        return _EIO;
    return 0;
}

static int pty_return_eio(struct tty *UNUSED(tty)) {
    return _EIO;
}


const struct tty_driver_ops pty_master_ops = {
    .init = pty_master_init,
    .open = pty_master_open,
    .write = pty_write,
    .ioctl = pty_master_ioctl,
    .cleanup = pty_master_cleanup,
};
DEFINE_TTY_DRIVER(pty_master, &pty_master_ops, TTY_PSEUDO_MASTER_MAJOR, MAX_PTYS);

const struct tty_driver_ops pty_slave_ops = {
    .init = pty_return_eio,
    .open = pty_slave_open,
    .write = pty_write,
};
DEFINE_TTY_DRIVER(pty_slave, &pty_slave_ops, TTY_PSEUDO_SLAVE_MAJOR, MAX_PTYS);

static int pty_wanted; // ttys_lock

void pty_want(int num) {
    lock(&ttys_lock, 0);
    pty_wanted = num;
    unlock(&ttys_lock);
}

static int pty_reserve_next() {
    int pty_num;
    lock(&ttys_lock, 0);
    const int wanted = pty_wanted;
    pty_wanted = 0;
    pty_num = wanted > 0 && wanted < MAX_PTYS && pty_slave.ttys[wanted] == NULL ? wanted : 1;
    for (; pty_num < MAX_PTYS; pty_num++) {
        if (pty_slave.ttys[pty_num] == NULL)
            break;
    }
    if (pty_num < MAX_PTYS)
        pty_slave.ttys[pty_num] = (void *) 1; // anything non-null to reserve it
    unlock(&ttys_lock);
    return pty_num;
}

int ptmx_open(struct fd *fd) {
    int pty_num = pty_reserve_next();
    if (pty_num == MAX_PTYS)
        return _ENOSPC;
    struct tty *master = tty_get(&pty_master, TTY_PSEUDO_MASTER_MAJOR, pty_num);
    if (IS_ERR(master))
        return PTR_ERR(master);
    return tty_open(master, fd);
}

// Unlock the slave of a freshly re-opened master.
//
// A pty starts LOCKED -- Linux's rule, and pty_slave_open refuses a locked
// slave with EIO -- and it is the guest's unlockpt() that clears it. A master
// restored from a checkpoint never gets that call again: the guest issued it
// before the image was taken. So a restored pane could not open its own
// terminal, which came back as "could not attach restored pid 7 to
// /dev/pts/1: -5". Unlocking here is what the guest's earlier unlockpt() meant,
// replayed; a guest that had NOT unlocked yet simply does it again, which
// costs nothing.
void pty_unlock_slave_of(struct tty *master) {
    if (master == NULL || master->pty.other == NULL)
        return;
    master->pty.other->pty.locked = false;
}

// Who owns a pty's slave node, and its mode -- what login and sshd set with
// fchown/fchmod once they know which user the terminal is for. A checkpoint
// has to carry it: the pair is rebuilt by opening /dev/ptmx again, which makes
// a slave owned by whoever did the opening, and a user's shell could then no
// longer open its own terminal.
bool pty_slave_owner_of(struct tty *master, uid_t_ *uid, uid_t_ *gid,
                        mode_t_ *perms) {
    if (master == NULL || master->pty.other == NULL)
        return false;
    struct tty *slave = master->pty.other;
    *uid = slave->pty.uid;
    *gid = slave->pty.gid;
    *perms = slave->pty.perms;
    return true;
}

void pty_set_slave_owner_of(struct tty *master, uid_t_ uid, uid_t_ gid,
                            mode_t_ perms) {
    if (master == NULL || master->pty.other == NULL)
        return;
    struct tty *slave = master->pty.other;
    slave->pty.uid = uid;
    slave->pty.gid = gid;
    slave->pty.perms = perms & 07777;
}

// Is a guest process holding the MASTER of this pty?
//
// The checkpoint asks so it can tell a terminal the image owns from one the UI
// owns. A session pty made by pty_open_fake has a slave and no master -- the
// app or the CLI holds the other side -- so it answers false, which is what
// makes it a window to be re-created rather than a pair to be rebuilt.
bool pty_master_is_open(int num) {
    if (num < 0 || num >= MAX_PTYS)
        return false;
    lock(&ttys_lock, 0);
    bool open = pty_master.ttys[num] != NULL;
    unlock(&ttys_lock);
    return open;
}

unsigned pty_count(void) {
    unsigned count = 0;
    lock(&ttys_lock, 0);
    for (int i = 0; i < MAX_PTYS; i++)
        if (pty_slave.ttys[i] != NULL)
            count++;
    unlock(&ttys_lock);
    return count;
}

struct tty *pty_open_fake(struct tty_driver *driver) {
    int pty_num = pty_reserve_next();
    if (pty_num == MAX_PTYS)
        return ERR_PTR(_ENOSPC);
    // TODO this is a bit of a hack
    driver->ttys = pty_slave.ttys;
    driver->limit = pty_slave.limit;
    driver->major = TTY_PSEUDO_SLAVE_MAJOR;
    struct tty *tty = tty_get(driver, TTY_PSEUDO_SLAVE_MAJOR, pty_num);
    if (IS_ERR(tty))
        return tty;
    pty_slave_init_inode(tty);
    return tty;
}

static bool isdigits(const char *str) {
    for (int i = 0; str[i] != '\0'; i++)
        if (!isdigit(str[i]))
            return false;
    return true;
}

static const struct fd_ops devpts_fdops;

// The terminal of a number, or NULL: none, one only being made (its number is
// taken with a 1), or one whose master has closed, which has no name from then
// on, whoever still has the slave. With ttys_lock.
static struct tty *devpts_tty(int pty_num) {
    if (pty_num < 0 || pty_num >= MAX_PTYS)
        return NULL;
    struct tty *tty = pty_slave.ttys[pty_num];
    if (tty == (void *) 1)
        return NULL;
    // (A session's own terminal, pty_open_fake's, never had a master.)
    if (tty != NULL && tty->driver == &pty_slave && tty->pty.other == NULL)
        return NULL;
    return tty;
}

static bool devpts_pty_exists(int pty_num) {
    lock(&ttys_lock, 0);
    bool exists = devpts_tty(pty_num) != NULL;
    unlock(&ttys_lock);
    return exists;
}

// The file that makes a terminal, which every devpts has on Linux: a container's
// /dev/ptmx is a link to it. ptmxmode= is who may open it, and with none only root.
#define DEVPTS_PTMX (-3)
struct devpts_mount {
    mode_t_ mode;
    uid_t_ uid, gid;
};

static int devpts_mount(struct mount *mount) {
    struct devpts_mount *own = calloc(1, sizeof(*own));
    if (own == NULL)
        return _ENOMEM;
    if (current != NULL) {
        own->uid = current->fsuid;
        own->gid = current->fsgid;
    }
    const char *option = mount->info != NULL ? strstr(mount->info, "ptmxmode=") : NULL;
    if (option != NULL)
        own->mode = (mode_t_) strtoul(option + strlen("ptmxmode="), NULL, 8) & 07777;
    mount->data = own;
    return 0;
}

static int devpts_umount(struct mount *mount) {
    free(mount->data);
    mount->data = NULL;
    return 0;
}

static void devpts_stat_ptmx(struct mount *mount, struct statbuf *stat) {
    const struct devpts_mount *own = mount->data;
    stat->mode = S_IFCHR | own->mode;
    stat->uid = own->uid;
    stat->gid = own->gid;
    stat->inode = 2;
    stat->nlink = 1;
    stat->rdev = dev_make(TTY_ALTERNATE_MAJOR, DEV_PTMX_MINOR);
}

static int devpts_setattr_ptmx(struct mount *mount, struct attr attr) {
    struct devpts_mount *own = mount->data;
    if (attr.type == attr_size)
        return _EINVAL;
    lock(&ttys_lock, 0);
    if (attr.type == attr_uid)
        own->uid = attr.uid;
    else if (attr.type == attr_gid)
        own->gid = attr.gid;
    else if (attr.type == attr_mode)
        own->mode = attr.mode & 07777;
    unlock(&ttys_lock);
    return 0;
}

// this has a slightly weird error returning convention
// I'm lucky that ENOENT is -2 and not -1, nor DEVPTS_PTMX
static int devpts_get_pty_num(const char *path) {
    if (path[0] == '\0')
        return -1; // root
    if (path[0] != '/' || path[1] == '\0' || strchr(path + 1, '/') != NULL)
        return _ENOENT;

    // there's one path component here, which had better be a pty number
    const char *name = path + 1; // skip the initial /
    if (strcmp(name, "ptmx") == 0)
        return DEVPTS_PTMX;
    if (!isdigits(name))
        return _ENOENT;
    // it's not possible to correctly use atoi
    long pty_long = atol(name);
    if (pty_long > INT_MAX)
        return _ENOENT;
    int pty_num = (int) pty_long;
    if (!devpts_pty_exists(pty_num))
        return _ENOENT;
    return pty_num;
}

static struct fd *devpts_open(struct mount *UNUSED(mount), const char *path, int UNUSED(flags), int UNUSED(mode)) {
    int pty_num = devpts_get_pty_num(path);
    if (pty_num == _ENOENT)
        return ERR_PTR(_ENOENT);
    struct fd *fd = fd_create(&devpts_fdops);
    if (fd == NULL)
        return ERR_PTR(_ENOMEM);
    fd->devpts.num = pty_num;
    if (pty_num >= 0) {
        lock(&ttys_lock, 0);
        struct tty *tty = devpts_tty(pty_num);
        if (tty != NULL) {
            fd->devpts.tty = tty;
            fd->devpts.perms = tty->pty.perms;
            fd->devpts.uid = tty->pty.uid;
            fd->devpts.gid = tty->pty.gid;
        }
        unlock(&ttys_lock);
        // It was closed since the path was looked up.
        if (tty == NULL) {
            fd->internal = true;
            fd_close(fd);
            return ERR_PTR(_ENOENT);
        }
    }
    return fd;
}

static int devpts_getpath(struct fd *fd, char *buf) {
    if (fd->devpts.num == -1)
        memcpy(buf, "", 1);
    else if (fd->devpts.num == DEVPTS_PTMX)
        strcpy(buf, "/ptmx");
    else
        snprintf(buf, MAX_PATH, "/%d", fd->devpts.num);
    return 0;
}

// `opened` is the handle asked about, or NULL for a name. The terminal can go at
// any moment, and until December 2026 one that went between a lookup and this
// took the whole app with it.
static int devpts_stat_num(int pty_num, const struct fd *opened, struct statbuf *stat) {
    if (pty_num == -1) {
        // root
        stat->mode = S_IFDIR | 0755;
        stat->inode = 1;
        return 0;
    }
    stat->inode = pty_num + 3;
    stat->nlink = 1;
    stat->rdev = dev_make(TTY_PSEUDO_SLAVE_MAJOR, pty_num);
    int err = 0;
    lock(&ttys_lock, 0);
    struct tty *tty = devpts_tty(pty_num);
    if (tty != NULL && (opened == NULL || opened->devpts.tty == tty)) {
        lock(&tty->lock, 0);
        stat->mode = S_IFCHR | tty->pty.perms;
        stat->uid = tty->pty.uid;
        stat->gid = tty->pty.gid;
        stat->atime = tty->atime;
        stat->mtime = tty->mtime;
        stat->ctime = tty->ctime;
        unlock(&tty->lock);
    } else if (opened != NULL) {
        stat->mode = S_IFCHR | opened->devpts.perms;
        stat->uid = opened->devpts.uid;
        stat->gid = opened->devpts.gid;
        stat->nlink = 0;
    } else {
        err = _ENOENT;
    }
    unlock(&ttys_lock);
    return err;
}

static int devpts_setattr_num(int pty_num, struct fd *opened, struct attr attr) {
    if (pty_num == -1)
        return _EROFS;
    if (attr.type == attr_size)
        return _EINVAL;

    int err = 0;
    lock(&ttys_lock, 0);
    struct tty *tty = devpts_tty(pty_num);
    if (tty == NULL || (opened != NULL && opened->devpts.tty != tty)) {
        // A handle's node is still there to change, for the handle.
        if (opened == NULL)
            err = _ENOENT;
        else if (attr.type == attr_uid)
            opened->devpts.uid = attr.uid;
        else if (attr.type == attr_gid)
            opened->devpts.gid = attr.gid;
        else if (attr.type == attr_mode)
            opened->devpts.perms = attr.mode;
        unlock(&ttys_lock);
        return err;
    }
    lock(&tty->lock, 0);

    switch (attr.type) {
        case attr_uid:
            tty->pty.uid = attr.uid;
            break;
        case attr_gid:
            tty->pty.gid = attr.gid;
            break;
        case attr_mode:
            tty->pty.perms = attr.mode;
            break;
    }

    unlock(&tty->lock);
    unlock(&ttys_lock);
    return 0;
}

static int devpts_fstat(struct fd *fd, struct statbuf *stat) {
    if (fd->devpts.num == DEVPTS_PTMX) {
        devpts_stat_ptmx(fd->mount, stat);
        return 0;
    }
    return devpts_stat_num(fd->devpts.num, fd, stat);
}

static int devpts_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    int pty_num = devpts_get_pty_num(path);
    if (pty_num == DEVPTS_PTMX) {
        devpts_stat_ptmx(mount, stat);
        return 0;
    }
    if (pty_num == _ENOENT)
        return _ENOENT;
    return devpts_stat_num(pty_num, NULL, stat);
}

static int devpts_setattr(struct mount *mount, const char *path, struct attr attr) {
    int pty_num = devpts_get_pty_num(path);
    if (pty_num == DEVPTS_PTMX)
        return devpts_setattr_ptmx(mount, attr);
    if (pty_num == _ENOENT)
        return _ENOENT;
    return devpts_setattr_num(pty_num, NULL, attr);
}

static int devpts_fsetattr(struct fd *fd, struct attr attr) {
    if (fd->devpts.num == DEVPTS_PTMX)
        return devpts_setattr_ptmx(fd->mount, attr);
    return devpts_setattr_num(fd->devpts.num, fd, attr);
}

static int devpts_readdir(struct fd *fd, struct dir_entry *entry) {
    if (fd->devpts.num != -1)
        return _ENOTDIR;

    // ptmx, and then the terminals, each a place after its number.
    if (fd->offset == 0) {
        fd->offset = 1;
        strcpy(entry->name, "ptmx");
        entry->inode = 2;
        entry->type = DT_CHR;
        return 1;
    }
    int pty_num = fd->offset - 1;
    while (pty_num < MAX_PTYS && !devpts_pty_exists(pty_num))
        pty_num++;
    if (pty_num >= MAX_PTYS)
        return 0;
    fd->offset = pty_num + 2;
    snprintf(entry->name, sizeof(entry->name), "%d", pty_num);
    entry->inode = pty_num + 3;
    entry->type = DT_CHR;
    return 1;
}

const struct fs_ops devptsfs = {
    .name = "devpts", .magic = 0x1cd1,
    .mount = devpts_mount,
    .umount = devpts_umount,
    .open = devpts_open,
    .getpath = devpts_getpath,
    .stat = devpts_stat,
    .fstat = devpts_fstat,
    .setattr = devpts_setattr,
    .fsetattr = devpts_fsetattr,
};

static const struct fd_ops devpts_fdops = {
    .name = "devpts",
    .readdir = devpts_readdir,
    .poll = poll_default_mask,  // Linux's DEFAULT_POLLMASK (fs/poll.h)
};
