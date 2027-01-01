#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <ctype.h>
#include "kernel/task.h"
#include "kernel/errno.h"
#include "kernel/user_ns.h"
#include "fs/path.h"
#include "fs/tty.h"
#include "fs/devices.h"
#include "fs/poll.h"

extern struct tty_driver pty_slave;

// See fs/tty.h. Installed by main.c under ISH_CLI_PTY; NULL everywhere else.
struct tty *(*cli_session_tty_open)(void);

// the master holds a reference to the slave, so the slave will always be cleaned up second
// when the master cleans up it hangs up the slave, making any operation that references the master unreachable

// A devpts of its own, as a container mounts (newinstance, or any mounted in a
// mount namespace of its own): its terminals are numbered from 0, and no other
// devpts shows them. On Linux every mount of one is. Here one mounted in the
// machine's tree without newinstance shows the machine's terminals, as Linux's did
// until 4.7: the app opens its windows' by name in whatever a boot put at /dev/pts.
struct devpts_instance {
    struct list instances;
    unsigned refs;      // its mount, and each of its terminals
    uint32_t id;        // for a saved session
    uint32_t saved_id;  // the one it had in the session that is being restored, or 0
    unsigned max;
    // What a new terminal's node is.
    bool has_uid, has_gid;
    uid_t_ uid, gid;
    mode_t_ mode;
};

// All with ttys_lock.
static struct list devpts_instances = LIST_INITIALIZER(devpts_instances);
static atomic_uint devpts_instance_count;
static uint32_t devpts_next_id;
// A terminal's, by struct tty's number: NULL for the machine's, whose index is that
// number. The others are taken from the top, out of the machine's way.
static struct devpts_instance *pty_instance[MAX_PTYS];
static int pty_index[MAX_PTYS];

static struct devpts_instance *devpts_instance_new(uint32_t saved_id) {
    struct devpts_instance *in = calloc(1, sizeof(*in));
    if (in == NULL)
        return NULL;
    in->id = ++devpts_next_id;
    in->saved_id = saved_id;
    in->max = MAX_PTYS;
    in->mode = 0600;
    list_add(&devpts_instances, &in->instances);
    atomic_fetch_add(&devpts_instance_count, 1);
    return in;
}

static struct devpts_instance *devpts_instance_saved(uint32_t saved_id) {
    struct devpts_instance *in;
    list_for_each_entry(&devpts_instances, in, instances)
        if (in->saved_id == saved_id)
            return in;
    return devpts_instance_new(saved_id);
}

static void devpts_instance_put(struct devpts_instance *in) {
    if (in == NULL || --in->refs != 0)
        return;
    list_remove(&in->instances);
    atomic_fetch_sub(&devpts_instance_count, 1);
    free(in);
}

void pty_num_released(int num) {
    devpts_instance_put(pty_instance[num]);
    pty_instance[num] = NULL;
}

int tty_shown_num(const struct tty *tty) {
    return tty->type == TTY_PSEUDO_MASTER_MAJOR || tty->type == TTY_PSEUDO_SLAVE_MAJOR ? tty->pty.index : tty->num;
}

uint32_t pty_instance_id(int num) {
    lock(&ttys_lock, 0);
    uint32_t id = num >= 0 && num < MAX_PTYS && pty_instance[num] != NULL ? pty_instance[num]->id : 0;
    unlock(&ttys_lock);
    return id;
}

void devpts_restored(void) {
    lock(&ttys_lock, 0);
    struct devpts_instance *in;
    list_for_each_entry(&devpts_instances, in, instances)
        in->saved_id = 0;
    unlock(&ttys_lock);
}

// With ttys_lock, which whoever makes a terminal has (tty_get), but for
// pty_open_fake, whose are the machine's.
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
    // (A container's own devpts says: below.)
    tty->pty.gid = current != NULL ? current->egid : 0;
    tty->pty.perms = 0620;
    tty->pty.index = pty_index[tty->num];
    const struct devpts_instance *in = pty_instance[tty->num];
    if (in != NULL) {
        tty->pty.uid = in->has_uid || current == NULL ? in->uid : current->fsuid;
        tty->pty.gid = in->has_gid || current == NULL ? in->gid : current->fsgid;
        tty->pty.perms = in->mode;
    }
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
    tty->pty.index = slave->pty.index;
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
            *(dword_t *) arg = tty_shown_num(slave);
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

static struct {
    int num, index;
    uint32_t instance;
} pty_wanted; // ttys_lock

void pty_want(int num, uint32_t instance, int index) {
    lock(&ttys_lock, 0);
    pty_wanted.num = num;
    pty_wanted.instance = instance;
    pty_wanted.index = index;
    unlock(&ttys_lock);
}

// The lowest number a devpts of its own has free, or `wanted` if that is; -1
// when it has as many as it may (max=).
static int devpts_free_index(const struct devpts_instance *in, int wanted) {
    bool taken[MAX_PTYS] = {false};
    unsigned count = 0;
    for (int i = 0; i < MAX_PTYS; i++) {
        if (pty_slave.ttys[i] != NULL && pty_instance[i] == in) {
            taken[pty_index[i]] = true;
            count++;
        }
    }
    if (count >= in->max)
        return -1;
    if (wanted >= 0 && wanted < MAX_PTYS && !taken[wanted])
        return wanted;
    int index = 0;
    while (index < MAX_PTYS - 1 && taken[index])
        index++;
    return index;
}

// A number for a new terminal of `in`, or MAX_PTYS. With ttys_lock.
static int pty_reserve_locked(struct devpts_instance *in, int wanted, int wanted_index) {
    int pty_num = 0;
    int index = 0;
    if (in == NULL) {
        pty_num = wanted > 0 && wanted < MAX_PTYS && pty_slave.ttys[wanted] == NULL ? wanted : 1;
        while (pty_num < MAX_PTYS && pty_slave.ttys[pty_num] != NULL)
            pty_num++;
        index = pty_num;
    } else {
        index = devpts_free_index(in, wanted_index);
        pty_num = index < 0 ? 0 : MAX_PTYS - 1;
        while (pty_num > 0 && pty_slave.ttys[pty_num] != NULL)
            pty_num--;
        if (pty_num == 0)
            pty_num = MAX_PTYS;
    }
    if (pty_num < MAX_PTYS) {
        pty_slave.ttys[pty_num] = (void *) 1; // anything non-null to reserve it
        pty_index[pty_num] = index;
        pty_instance[pty_num] = in;
        if (in != NULL)
            in->refs++;
    }
    return pty_num;
}

static struct devpts_instance *devpts_of(const struct mount *mount);

// Is the mount at `path` a devpts, whole? Its instance, with a reference.
static bool devpts_at(char *path, struct devpts_instance **in) {
    struct mount *mount = mount_find(path);
    if (mount == NULL)
        return false;
    const struct mount *shown = mount->bind_origin != NULL ? mount->bind_origin : mount;
    bool is = shown->fs == &devptsfs && strcmp(mount->point, path) == 0 &&
        (mount->bind_origin == NULL || mount->bind_prefix == NULL || mount->bind_prefix[0] == '\0');
    if (is) {
        lock(&ttys_lock, 0);
        *in = devpts_of(shown);
        if (*in != NULL)
            (*in)->refs++;
        unlock(&ttys_lock);
    }
    mount_release(mount);
    return is;
}

// The directory an open ptmx is in, as "/dev". False when its path cannot be told.
static bool ptmx_dir(struct fd *fd, char *path) {
    char *slash;
    if (generic_getpath(fd, path) < 0 || (slash = strrchr(path, '/')) == NULL)
        return false;
    *slash = '\0';
    return strlen(path) + sizeof("/pts/") + 12 < MAX_PATH;
}

int ptmx_open(struct fd *fd) {
    struct devpts_instance *in = NULL;
    char path[MAX_PATH];
    bool held = false;
    const bool own = fd->mount != NULL && fd->mount->fs == &devptsfs;
    if (!own && atomic_load(&devpts_instance_count) != 0 && ptmx_dir(fd, path)) {
        // As on Linux, a ptmx outside any is for the devpts at "pts" beside it.
        strcat(path, "/pts");
        held = devpts_at(path, &in);
    }

    lock(&ttys_lock, 0);
    if (own)
        in = devpts_of(fd->mount);
    struct devpts_instance *held_in = held ? in : NULL;
    const int wanted = pty_wanted.num, wanted_index = pty_wanted.index;
    if (pty_wanted.num != 0) {
        in = pty_wanted.instance != 0 ? devpts_instance_saved(pty_wanted.instance) : NULL;
        memset(&pty_wanted, 0, sizeof(pty_wanted));
    }
    int pty_num = pty_reserve_locked(in, wanted, wanted != 0 ? wanted_index : -1);
    devpts_instance_put(held_in);
    unlock(&ttys_lock);
    if (pty_num == MAX_PTYS)
        return _ENOSPC;
    struct tty *master = tty_get(&pty_master, TTY_PSEUDO_MASTER_MAJOR, pty_num);
    if (IS_ERR(master)) {
        lock(&ttys_lock, 0);
        pty_slave.ttys[pty_num] = NULL;
        pty_num_released(pty_num);
        unlock(&ttys_lock);
        return PTR_ERR(master);
    }
    return tty_open(master, fd);
}

// Linux opens it in the devpts the master came from, whatever its name is there now
// and whoever may open it: what has the master was given it.
struct fd *pty_open_peer(struct fd *master, struct tty *slave, int flags) {
    char path[MAX_PATH];
    // In the "pts" beside the ptmx (where one bound to /dev/ptmx came from, too), or
    // beside it when it is the devpts's own.
    for (int beside = 0; beside < 2 && ptmx_dir(master, path); beside++) {
        snprintf(path + strlen(path), 20, beside ? "/%d" : "/pts/%d", tty_shown_num(slave));
        struct cred_override saved = cred_override_root();
        struct fd *fd = generic_open_realroot(path, flags, 0);
        cred_override_end(&saved);
        if (!IS_ERR(fd) && fd_tty(fd) == slave) {
            fd_open_creds_stamp(fd);
            return fd;
        }
        if (!IS_ERR(fd))
            fd_close(fd);
    }
    return pty_open_num(slave->num, flags);
}

// A terminal with no name to open it by (its devpts was unmounted): by its number.
struct fd *pty_open_num(int num, int flags) {
    struct fd *fd = adhoc_fd_create(NULL);
    if (fd == NULL)
        return ERR_PTR(_ENOMEM);
    fd->stat.mode = S_IFCHR | S_IRUSR | S_IWUSR;
    fd->type = S_IFCHR;
    fd->flags = flags;
    int err = dev_open(TTY_PSEUDO_SLAVE_MAJOR, num, DEV_CHAR, fd);
    if (err < 0) {
        fd->internal = true;
        fd_close(fd);
        return ERR_PTR(err);
    }
    fd->stat.rdev = dev_make(TTY_PSEUDO_SLAVE_MAJOR, tty_shown_num(fd_tty(fd)));
    return fd;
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
    lock(&ttys_lock, 0);
    int pty_num = pty_reserve_locked(NULL, 0, 0);
    unlock(&ttys_lock);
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

// The terminal of struct tty's number, or NULL: none, one only being made (its
// number is taken with a 1), or one whose master has closed, which has no name
// from then on, whoever still has the slave. With ttys_lock.
static struct tty *pty_named(int num) {
    struct tty *tty = pty_slave.ttys[num];
    if (tty == (void *) 1)
        return NULL;
    // (A session's own terminal, pty_open_fake's, never had a master.)
    if (tty != NULL && tty->driver == &pty_slave && tty->pty.other == NULL)
        return NULL;
    return tty;
}

// And of a name on a devpts.
static struct tty *devpts_tty(const struct mount *mount, int index) {
    const struct devpts_instance *in = devpts_of(mount);
    if (index < 0 || index >= MAX_PTYS)
        return NULL;
    if (in == NULL)
        return pty_instance[index] == NULL ? pty_named(index) : NULL;
    for (int i = MAX_PTYS - 1; i >= 0; i--)
        if (pty_instance[i] == in && pty_index[i] == index && pty_slave.ttys[i] != NULL)
            return pty_named(i);
    return NULL;
}

int devpts_tty_num(const struct mount *mount, int index) {
    lock(&ttys_lock, 0);
    const struct tty *tty = devpts_tty(mount, index);
    int num = tty != NULL ? tty->num : -1;
    unlock(&ttys_lock);
    return num;
}

// The first name a devpts has from `index` on, or -1.
static int devpts_next_index(const struct mount *mount, int index) {
    lock(&ttys_lock, 0);
    const struct devpts_instance *in = devpts_of(mount);
    int next = -1;
    for (int i = 0; i < MAX_PTYS; i++)
        if (pty_instance[i] == in && pty_index[i] >= index && (next < 0 || pty_index[i] < next) &&
                pty_named(i) != NULL)
            next = pty_index[i];
    unlock(&ttys_lock);
    return next;
}

// The file that makes a terminal, which every devpts has on Linux: a container's
// /dev/ptmx is a link to it. ptmxmode= is who may open it, and with none only root.
#define DEVPTS_PTMX (-3)
struct devpts_mount {
    struct devpts_instance *instance; // NULL: the machine's
    mode_t_ mode;
    uid_t_ uid, gid;
};

static struct devpts_instance *devpts_of(const struct mount *mount) {
    return ((const struct devpts_mount *) mount->data)->instance;
}

uint32_t devpts_mount_instance(const struct mount *mount) {
    lock(&ttys_lock, 0);
    const struct devpts_instance *in = devpts_of(mount);
    uint32_t id = in != NULL ? in->id : 0;
    unlock(&ttys_lock);
    return id;
}

static const struct devpts_was *devpts_mounting_as; // ttys_lock

void devpts_mount_as(const struct devpts_was *was) {
    lock(&ttys_lock, 0);
    devpts_mounting_as = was;
    unlock(&ttys_lock);
}

// What an option of a mount is set to, or NULL: "" for one that is only named.
static const char *devpts_option(const struct mount *mount, const char *name) {
    const size_t len = strlen(name);
    const char *at = mount->info;
    while (at != NULL && *at != '\0') {
        if (strncmp(at, name, len) == 0 && (at[len] == '=' || at[len] == ',' || at[len] == '\0'))
            return at[len] == '=' ? at + len + 1 : "";
        at = strchr(at, ',');
        if (at != NULL)
            at++;
    }
    return NULL;
}

static int devpts_mount(struct mount *mount) {
    struct devpts_mount *own = calloc(1, sizeof(*own));
    if (own == NULL)
        return _ENOMEM;
    if (current != NULL) {
        own->uid = current->fsuid;
        own->gid = current->fsgid;
    }
    const char *option = devpts_option(mount, "ptmxmode");
    if (option != NULL)
        own->mode = (mode_t_) strtoul(option, NULL, 8) & 07777;

    lock(&ttys_lock, 0);
    const struct devpts_was *was = devpts_mounting_as;
    unlock(&ttys_lock);
    struct user_namespace *ids = was != NULL ? was->ids : current_user_ns();
    const char *uid = devpts_option(mount, "uid"), *gid = devpts_option(mount, "gid");
    const uid_t_ for_uid = uid != NULL ? user_ns_make_kuid(ids, (uid_t_) strtoul(uid, NULL, 10)) : 0;
    const uid_t_ for_gid = gid != NULL ? user_ns_make_kgid(ids, (uid_t_) strtoul(gid, NULL, 10)) : 0;
    if (for_uid == USER_NS_INVALID_ID || for_gid == USER_NS_INVALID_ID) {
        free(own);
        return _EINVAL;
    }
    lock(&ttys_lock, 0);
    bool instance = devpts_option(mount, "newinstance") != NULL || (current != NULL && current->mnt_ns != NULL);
    uint32_t saved = 0;
    if (was != NULL) {
        saved = was->instance;
        instance = saved != 0;
    }
    if (instance) {
        struct devpts_instance *in = saved != 0 ? devpts_instance_saved(saved) : devpts_instance_new(0);
        if (in == NULL) {
            unlock(&ttys_lock);
            free(own);
            return _ENOMEM;
        }
        in->refs++;
        if ((option = devpts_option(mount, "mode")) != NULL)
            in->mode = (mode_t_) strtoul(option, NULL, 8) & 07777;
        if ((option = devpts_option(mount, "max")) != NULL)
            in->max = (unsigned) strtoul(option, NULL, 10);
        in->has_uid = uid != NULL;
        in->has_gid = gid != NULL;
        in->uid = for_uid;
        in->gid = for_gid;
        own->instance = in;
    }
    unlock(&ttys_lock);
    mount->data = own;
    return 0;
}

static int devpts_umount(struct mount *mount) {
    struct devpts_mount *own = mount->data;
    lock(&ttys_lock, 0);
    devpts_instance_put(own->instance);
    unlock(&ttys_lock);
    free(own);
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
static int devpts_get_pty_num(const struct mount *mount, const char *path) {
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
    if (devpts_tty_num(mount, pty_num) < 0)
        return _ENOENT;
    return pty_num;
}

static struct fd *devpts_open(struct mount *mount, const char *path, int UNUSED(flags), int UNUSED(mode)) {
    int pty_num = devpts_get_pty_num(mount, path);
    if (pty_num == _ENOENT)
        return ERR_PTR(_ENOENT);
    struct fd *fd = fd_create(&devpts_fdops);
    if (fd == NULL)
        return ERR_PTR(_ENOMEM);
    fd->devpts.num = pty_num;
    if (pty_num >= 0) {
        lock(&ttys_lock, 0);
        struct tty *tty = devpts_tty(mount, pty_num);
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
static int devpts_stat_num(const struct mount *mount, int pty_num, const struct fd *opened, struct statbuf *stat) {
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
    struct tty *tty = devpts_tty(mount, pty_num);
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

static int devpts_setattr_num(const struct mount *mount, int pty_num, struct fd *opened, struct attr attr) {
    if (pty_num == -1)
        return _EROFS;
    if (attr.type == attr_size)
        return _EINVAL;

    int err = 0;
    lock(&ttys_lock, 0);
    struct tty *tty = devpts_tty(mount, pty_num);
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
    return devpts_stat_num(fd->mount, fd->devpts.num, fd, stat);
}

static int devpts_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    int pty_num = devpts_get_pty_num(mount, path);
    if (pty_num == DEVPTS_PTMX) {
        devpts_stat_ptmx(mount, stat);
        return 0;
    }
    if (pty_num == _ENOENT)
        return _ENOENT;
    return devpts_stat_num(mount, pty_num, NULL, stat);
}

static int devpts_setattr(struct mount *mount, const char *path, struct attr attr) {
    int pty_num = devpts_get_pty_num(mount, path);
    if (pty_num == DEVPTS_PTMX)
        return devpts_setattr_ptmx(mount, attr);
    if (pty_num == _ENOENT)
        return _ENOENT;
    return devpts_setattr_num(mount, pty_num, NULL, attr);
}

static int devpts_fsetattr(struct fd *fd, struct attr attr) {
    if (fd->devpts.num == DEVPTS_PTMX)
        return devpts_setattr_ptmx(fd->mount, attr);
    return devpts_setattr_num(fd->mount, fd->devpts.num, fd, attr);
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
    int pty_num = devpts_next_index(fd->mount, (int) fd->offset - 1);
    if (pty_num < 0)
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
