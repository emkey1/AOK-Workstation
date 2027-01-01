// Containers after a checkpoint and a restore: processes in namespaces of their own,
// with everything that is in one. Run by checkpoint_namespaces.sh, which saves the
// machine once `ready` exists and makes `go` before it restores it. As root. With no
// /realmnt nothing is saved, and what it says of the kernel it runs on is all it says.
//
// The first container is as Docker makes one: every namespace but a user one, a root of
// its own made with pivot_root from which the old one was let go, a veth to the machine,
// a program that listens and one that is a zombie. The second is as rootless Podman
// makes one: the same in a user namespace, whose root is nobody outside. Every check is
// made by a process inside, before the save and after the restore; the last ones, which
// take things apart, after it.
//
//   pids       the first process is 1, its children 2 and 3; so /proc has them, a signal
//              goes to the one that has the number, and the next gets the next number
//   names      the links in /proc/self/ns are what they were
//   uts ipc    the host name; a semaphore, a queue, a shared memory segment and a message
//              queue of POSIX's; which the machine does not have
//   mounts     mountinfo says the same; the files of a tmpfs on a tmpfs are there, those
//              under a mount that covers them once it is gone, and one that is only
//              held by a descriptor, unmounted lazily before the save; an overlay of
//              directories in there
//   open       descriptors: a file with its offset, a directory, a device, a FIFO with a byte
//              in it, a file with no name; a FIFO, a link and a file opened with O_PATH; a
//              shared mapping of the first and of the last; an inotify watch
//   terminal   one of its own devpts, which is also its /console by a bind mount
//   ends       poll says of a pipe and a FIFO whose writers have gone that they have, and of
//              a FIFO that had none nothing
//   keys       a session keyring with a key
//   net        its link, address and routes; its listener is reached over the loopback
//              and from the machine by the veth; its own numbers under /proc/sys/net
//   unix       a socket named in its own file system, one named in none, and a pair with
//              one end inside; an accepted connection whose client is gone
//   time       CLOCK_MONOTONIC with its offset
//   cgroup     its own cgroup is the root it sees
//   users      0 inside is 100000 outside; root there may name its host, and not touch the machine's
//   handles    a descriptor of a namespace, and one kept by a mount alone, can be entered
//   kept       the machine has the same boot ID; a process collects orphans, may use
//              membarrier, has its rseq area and its oom_score_adj
//   end        killing the first process ends them all, and its links go with it
#define main net_bridge_nat_main
#include "net_bridge_nat.c"
#undef main
#include <dirent.h>
#include <mqueue.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#undef NAME
#define NAME "checkpoint_namespaces"

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif

#define BASE "/tmp/ckns"
#define KEY 0x636b6e73
#define TIME_OFFSET 10000000
static const char *when = "before";
static const char *who = "machine";
static int good;

static void ok(const char *what, bool right, const char *more) {
    printf("%s %s %s %s%s%s\n", right ? "OK" : "BAD", who, what, when, right ? "" : ": ", right ? "" : more);
    fflush(stdout);
    if (right)
        good++;
    else
        failures++;
}
#define OK(what, cond) do { errno = 0; bool right_ = (cond); char more_[200]; \
    snprintf(more_, sizeof(more_), "%s (%s)", #cond, strerror(errno)); ok(what, right_, more_); } while (0)

static bool text_is(const char *path, const char *want) {
    char buf[256];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
    if (fd >= 0)
        close(fd);
    if (n < 0)
        return false;
    buf[n] = '\0';
    return strcmp(buf, want) == 0;
}
static void put_text(const char *path, const char *text) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    MUST(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t) strlen(text), "write %s", path);
    close(fd);
}

// What mountinfo says without the numbers, which a restore gives out anew, but for which
// mount is on which.
static size_t mounts_said(char *out, size_t size) {
    struct { int id; char at[128]; } seen[128];
    int n = 0;
    size_t len = 0;
    char line[1024];
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL && n < 128) {
        int id, parent, major, minor, used = 0;
        char root[256], at[128], opts[128];
        if (sscanf(line, "%d %d %d:%d %255s %127s %127s%n", &id, &parent, &major, &minor, root, at, opts, &used) != 7)
            continue;
        seen[n].id = id;
        strcpy(seen[n++].at, at);
        const char *on = "-";
        for (int i = 0; i < n - 1; i++)
            if (seen[i].id == parent)
                on = seen[i].at;
        // (A propagation tag holds a group's number.)
        char *rest = strstr(line + used, " - ");
        bool shared = strstr(line + used, "shared:") != NULL;
        len += (size_t) snprintf(out + len, size - len, "%s on %s %s %s%s%s", at, on, root, opts, shared ? " shared" : "", rest ? rest : "\n");
        if (len >= size)
            len = size - 1;
    }
    if (f != NULL)
        fclose(f);
    return len;
}

struct inside {
    char links[8][64], mounts[8192];
    size_t mounts_len;
    pid_t worker, zombie;
    int sem, msg, shm, held, listener, pair;
    long key;
    int master, console, left, ended, fifo_ended, fifo_new;
    int path[3], file, dir, null, fifo, gone, watch;
    char *shared, *mapped, *mapped_gone;
    mqd_t mq;
    bool cgroup;
};
static const char *const kinds[8] = {"user", "pid", "net", "mnt", "uts", "ipc", "cgroup", "time"};

static int numbers_in_proc(void) {
    int n = 0;
    DIR *d = opendir("/proc");
    struct dirent *e;
    while (d != NULL && (e = readdir(d)) != NULL)
        n += e->d_name[0] >= '0' && e->d_name[0] <= '9';
    if (d != NULL)
        closedir(d);
    return n;
}

static int unix_dial(const char *name, bool abstract) {
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    strcpy(un.sun_path + abstract, name);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (connect(fd, (struct sockaddr *) &un, (socklen_t) (offsetof(struct sockaddr_un, sun_path) + abstract + strlen(name) + !abstract)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
static int unix_serve(const char *name, bool abstract) {
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    strcpy(un.sun_path + abstract, name);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    MUST(bind(fd, (struct sockaddr *) &un, (socklen_t) (offsetof(struct sockaddr_un, sun_path) + abstract + strlen(name) + !abstract)) == 0 &&
            listen(fd, 5) == 0, "a unix listener at %s", name);
    return fd;
}

// Whoever connects is told who it reached.
static bool says_who(int fd, const char *want) {
    char buf[64] = "";
    struct timeval tv = {.tv_sec = 5};
    if (fd < 0)
        return false;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
    close(fd);
    return n > 0 && strcmp(buf, want) == 0;
}
static int inet_dial(const char *ip, uint16_t port) {
    struct sockaddr_in to = at(ip, port);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && connect(fd, (struct sockaddr *) &to, sizeof(to)) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static void worker(int listener, int named, int unnamed, int by_fd) {
    signal(SIGCHLD, SIG_IGN);
    int epoll = epoll_create1(EPOLL_CLOEXEC);
    int fds[] = {listener, named, unnamed, by_fd};
    const char *const says[] = {"inet", "named", "unnamed", "by-fd"};
    for (int i = 0; i < 4; i++) {
        struct epoll_event e = {.events = EPOLLIN, .data.u32 = (uint32_t) i};
        if (fds[i] >= 0)
            epoll_ctl(epoll, EPOLL_CTL_ADD, fds[i], &e);
    }
    for (;;) {
        struct epoll_event e;
        if (epoll_wait(epoll, &e, 1, -1) < 1)
            continue;
        int fd = accept(fds[e.data.u32], NULL, NULL);
        if (fd < 0)
            continue;
        send(fd, says[e.data.u32], strlen(says[e.data.u32]), MSG_NOSIGNAL);
        close(fd);
    }
}

// (Linux hands a line over in pieces.)
static bool reads(int fd, const char *want) {
    char buf[16];
    size_t len = strlen(want), n = 0;
    while (n < len) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        ssize_t got = poll(&p, 1, 5000) == 1 ? read(fd, buf + n, len - n) : 0;
        if (got <= 0)
            return false;
        n += (size_t) got;
    }
    return memcmp(buf, want, len) == 0;
}

static void check_inside(struct inside *in, const char *ip, bool rootless) {
    char want[256], buf[8192], line[300];
    OK("first", getpid() == 1 && in->worker == 2 && in->zombie == 3);
    OK("signal", kill(2, 0) == 0 && kill(7, 0) < 0 && errno == ESRCH);
    // (1, 2, 3 and, for as long as it lives, nobody else.)
    OK("proc", numbers_in_proc() == 3);
    snprintf(line, sizeof(line), "/proc/%d/stat", in->zombie);
    FILE *f = fopen(line, "r");
    OK("zombie", f != NULL && fgets(line, sizeof(line), f) != NULL && strstr(line, ") Z 1 ") != NULL);
    if (f != NULL)
        fclose(f);
    bool same = true;
    for (int i = 0; i < 8; i++) {
        snprintf(line, sizeof(line), "/proc/self/ns/%s", kinds[i]);
        ssize_t n = readlink(line, buf, 63);
        buf[n > 0 ? n : 0] = '\0';
        same &= n > 0 && strcmp(buf, in->links[i]) == 0;
    }
    OK("links", same);
    snprintf(want, sizeof(want), "%s", rootless ? "ckns-less" : "ckns-root");
    OK("host-name", gethostname(buf, 64) == 0 && strcmp(buf, want) == 0);
    OK("semaphore", semget(KEY, 0, 0) == in->sem && semctl(in->sem, 1, GETVAL) == 7);
    struct msqid_ds q;
    OK("queue", msgget(KEY, 0) == in->msg && msgctl(in->msg, IPC_STAT, &q) == 0 && q.msg_qnum == 1);
    OK("shared-memory", shmget(KEY, 0, 0) == in->shm && strcmp(in->shared, "shared inside") == 0);
    struct mq_attr attr;
    mqd_t again = mq_open("/ckns", O_RDONLY | O_CLOEXEC);
    OK("message-queue", again >= 0 && mq_getattr(again, &attr) == 0 && attr.mq_maxmsg == 4);
    if (again >= 0)
        mq_close(again);
    size_t len = mounts_said(buf, sizeof(buf));
    OK("mountinfo", len == in->mounts_len && memcmp(buf, in->mounts, len) == 0);
    if (len != in->mounts_len || memcmp(buf, in->mounts, len) != 0)
        printf("BAD was:\n%.*sis:\n%.*s", (int) in->mounts_len, in->mounts, (int) len, buf), fflush(stdout);
    OK("files", text_is("/file", "in the root\n") && text_is("/deep/er/file", "on a tmpfs on it\n") &&
            text_is("/bound/file", "from the machine\n") && text_is("/covered/file", "over\n"));
    OK("overlay", text_is("/both/low", "low\n") && text_is("/both/up", "up\n") && text_is("/upper/up", "up\n"));
    char held[32] = "";
    OK("held", pread(in->held, held, sizeof(held), 0) == 5 && strcmp(held, "held\n") == 0);
    snprintf(want, sizeof(want), "/proc/self/fd/%d", in->gone);
    char at_name[128] = "", part[8] = "";
    OK("open-file", pread(in->file, part, 7, 0) == 7 && strcmp(part, "on a tm") == 0 && lseek(in->file, 0, SEEK_CUR) == 5 &&
            strcmp(in->mapped, "on a tmpfs on it\n") == 0);
    OK("open-dir", faccessat(in->dir, "file", F_OK, 0) == 0);
    OK("open-device", read(in->null, part, 4) == 4 && memcmp(part, "\0\0\0\0", 4) == 0);
    int queued = 0;
    OK("open-fifo", ioctl(in->fifo, FIONREAD, &queued) == 0 && queued == 4);
    OK("open-gone", pread(in->gone, part, 4, 0) == 4 && memcmp(part, "gone", 4) == 0 && readlink(want, at_name, 127) > 0 &&
            strcmp(at_name, "/deep/er/gone (deleted)") == 0 && access("/deep/er/gone", F_OK) < 0 &&
            memcmp(in->mapped_gone, "gone", 4) == 0);
    struct pollfd ends[3] = {{in->ended, POLLIN, 0}, {in->fifo_ended, POLLIN, 0}, {in->fifo_new, POLLIN, 0}};
    OK("hung-up", poll(ends, 3, 0) == 2 && ends[0].revents == POLLHUP && ends[1].revents == POLLHUP && ends[2].revents == 0);
    struct stat link, there;
    OK("open-path", fstat(in->path[0], &link) == 0 && S_ISFIFO(link.st_mode) && fstat(in->path[1], &link) == 0 && S_ISLNK(link.st_mode) &&
            fstat(in->path[2], &link) == 0 && stat("/deep/er/file", &there) == 0 && link.st_ino == there.st_ino);
    int console = open("/console", O_WRONLY | O_NOCTTY | O_CLOEXEC), number = -1;
    struct stat by_name;
    OK("terminal", console >= 0 && write(console, "one\n", 4) == 4 && reads(in->master, "one\r\n") &&
            write(in->console, "2\n", 2) == 2 && reads(in->master, "2\r\n"));
    snprintf(line, sizeof(line), "/pts/%d", ioctl(in->master, TIOCGPTN, &number) == 0 ? number : -1);
    OK("terminal-name", number >= 0 && stat(line, &there) == 0 && stat("/console", &by_name) == 0 &&
            there.st_rdev == by_name.st_rdev && there.st_ino == by_name.st_ino && ttyname(in->console) != NULL);
    close(console);
    char secret[16] = "";
    OK("key", syscall(SYS_keyctl, 10, -3L, "user", "ckns", 0L) == in->key &&
            syscall(SYS_keyctl, 11, in->key, secret, sizeof(secret)) == 6 && strcmp(secret, "secret") == 0);
    struct { struct inotify_event e; char name[32]; } told;
    int told_file = open("/deep/told", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    OK("watch", told_file >= 0 && read(in->watch, &told, sizeof(told)) > 0 && told.e.mask == IN_CREATE && strcmp(told.e.name, "told") == 0);
    close(told_file);
    unlink("/deep/told");
    if (ip != NULL) {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct ifreq req = {0};
        strcpy(req.ifr_name, "eth0");
        OK("address", ioctl(fd, SIOCGIFADDR, &req) == 0 &&
                ((struct sockaddr_in *) &req.ifr_addr)->sin_addr.s_addr == inet_addr(ip));
        struct sockaddr_in to = at("10.96.0.9", 9), from;
        socklen_t from_len = sizeof(from);
        OK("route", connect(fd, (struct sockaddr *) &to, sizeof(to)) == 0 &&
                getsockname(fd, (struct sockaddr *) &from, &from_len) == 0 && from.sin_addr.s_addr == inet_addr(ip));
        close(fd);
    }
    OK("listener", says_who(inet_dial("127.0.0.1", 80), "inet"));
    OK("no-listener", inet_dial("127.0.0.1", 81) < 0 && errno == ECONNREFUSED);
    OK("port-taken", server(R, SOCK_STREAM, 0) >= 0);
    OK("sysctl", text_is("/proc/sys/net/ipv4/ip_local_port_range", "20000\t30000\n"));
    OK("named", says_who(unix_dial("/deep/er/sock", false), "named"));
    char none;
    OK("left", recv(in->left, &none, 1, 0) == 0);
    OK("by-descriptor", says_who(unix_dial("/deep/er/by-fd", false), "by-fd") && access("/deep/er/by-fd", F_OK) == 0);
    OK("unnamed", says_who(unix_dial("ckns", true), "unnamed"));
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    OK("clock", now.tv_sec >= TIME_OFFSET);
    if (in->cgroup)
        OK("cgroup", text_is("/proc/self/cgroup", "0::/\n"));
    if (rootless) {
        struct stat st;
        OK("user", getuid() == 0 && geteuid() == 0 && text_is("/proc/self/uid_map", "         0      10000       1000\n"));
        OK("owner", stat("/file", &st) == 0 && st.st_uid == 0 && stat("/bound/file", &st) == 0 && st.st_uid == 65534);
        OK("denied", open("/bound/file", O_RDWR) < 0 && errno == EACCES);
        OK("root-there", sethostname("ckns-less", 9) == 0 && mount("none", "/empty", "tmpfs", 0, NULL) == 0 && umount("/empty") == 0);
    }
}

static void take_apart(struct inside *in) {
    char buf[64] = "";
    OK("covered", umount("/covered") == 0 && text_is("/covered/file", "under\n"));
    int status;
    OK("reaped", waitpid(3, &status, 0) == 3 && WIFEXITED(status) && WEXITSTATUS(status) == 33);
    pid_t next = fork();
    if (next == 0)
        _exit(getpid() == 1 ? 1 : 0);
    // (The numbers go on from the last given out.)
    OK("next", next > 3 && next < 20 && waitpid(next, &status, 0) == next && status == 0);
    struct { long type; char text[32]; } m;
    OK("message", msgrcv(in->msg, &m, sizeof(m.text), 0, IPC_NOWAIT) == 7 && strcmp(m.text, "queued") == 0);
    struct mq_attr attr = {0};
    char big[8192];
    OK("mq-message", mq_getattr(in->mq, &attr) == 0 && attr.mq_curmsgs <= 1 &&
            (attr.mq_curmsgs == 0 || mq_receive(in->mq, big, sizeof(big), NULL) == 5));
    OK("pair", write(in->pair, "ping", 4) == 4 && read(in->pair, buf, sizeof(buf)) == 4 && memcmp(buf, "pong", 4) == 0);
    put_text("/deep/er/new", "x");
    OK("write", text_is("/deep/er/new", "x"));
    OK("fifo", read(in->fifo, buf, 60) == 4 && memcmp(buf, "fifo", 4) == 0);
    in->mapped[0] = 'O';
    in->mapped_gone[0] = 'G';
    OK("mapping", text_is("/deep/er/file", "On a tmpfs on it\n") && pread(in->gone, buf, 4, 0) == 4 && memcmp(buf, "Gone", 4) == 0);
    in->mapped[0] = 'o';
    OK("offset", write(in->file, "!", 1) == 1 && text_is("/deep/er/file", "on a !mpfs on it\n"));
    OK("mount", mount("none", "/empty", "tmpfs", 0, NULL) == 0 && access("/empty/x", F_OK) < 0);
}

// The first process of a container.
static void container(bool rootless, const char *ip, int cmd, int done, int pair) {
    static struct inside in;
    who = rootless ? "rootless" : "docker";
    in.pair = pair;
    char root[64], path[160];
    char go;
    // Its network is made for it.
    MUST(read(cmd, &go, 1) == 1, "told to go on");
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (rootless)
        MUST(setresgid(0, 0, 0) == 0 && setresuid(0, 0, 0) == 0, "root of its own");
    MUST(sethostname(rootless ? "ckns-less" : "ckns-root", 9) == 0, "sethostname");
    MUST(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0, "private mounts");
    snprintf(root, sizeof(root), BASE "/%s", rootless ? "less" : "root");
    MUST(mount("ckns-root", root, "tmpfs", 0, "size=16m,mode=755") == 0, "a root of its own");
    static const char *const dirs[] = {"proc", "deep", "bound", "covered", "old", "empty", "mq", "tmp"};
    for (int i = 0; i < 8; i++) {
        snprintf(path, sizeof(path), "%s/%s", root, dirs[i]);
        MUST(mkdir(path, 0755) == 0, "mkdir %s", path);
    }
    snprintf(path, sizeof(path), "%s/file", root);
    put_text(path, "in the root\n");
    snprintf(path, sizeof(path), "%s/bound", root);
    MUST(mount(BASE "/shown", path, NULL, MS_BIND, NULL) == 0, "bind");
    snprintf(path, sizeof(path), "%s/zero", root);
    MUST(close(open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600)) == 0 && mount("/dev/zero", path, NULL, MS_BIND, NULL) == 0, "a device");
    snprintf(path, sizeof(path), "%s/old", root);
    MUST(syscall(SYS_pivot_root, root, path) == 0 && chdir("/") == 0, "pivot_root");
    MUST(mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0, "proc");
    MUST(umount2("/old", MNT_DETACH) == 0, "the old root");
    MUST(mount("deep", "/deep", "tmpfs", MS_NOSUID, "mode=755") == 0 && mkdir("/deep/er", 0755) == 0 &&
            mount("deeper", "/deep/er", "tmpfs", MS_NODEV, "mode=700") == 0, "a tmpfs on a tmpfs");
    put_text("/deep/er/file", "on a tmpfs on it\n");
    MUST(mount("under", "/covered", "tmpfs", 0, NULL) == 0, "the lower one");
    put_text("/covered/file", "under\n");
    MUST(mount("over", "/covered", "tmpfs", 0, NULL) == 0, "the one over it");
    put_text("/covered/file", "over\n");
    MUST(mount("held", "/tmp", "tmpfs", 0, NULL) == 0, "one to be let go");
    put_text("/tmp/held", "held\n");
    MUST((in.held = open("/tmp/held", O_RDONLY | O_CLOEXEC)) >= 0 && umount2("/tmp", MNT_DETACH) == 0, "letting it go");
    MUST(mount("mqueue", "/mq", "mqueue", 0, NULL) == 0, "mqueue");
    MUST(mkdir("/lower", 0755) == 0 && mkdir("/upper", 0755) == 0 && mkdir("/work", 0755) == 0 && mkdir("/both", 0755) == 0, "mkdir");
    put_text("/lower/low", "low\n");
    MUST(mount("overlay", "/both", "overlay", 0, "lowerdir=/lower,upperdir=/upper,workdir=/work,userxattr") == 0, "an overlay");
    put_text("/both/up", "up\n");

    int number = -1, unlocked = 0;
    MUST(mkdir("/pts", 0755) == 0 && mount("devpts", "/pts", "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620") == 0 &&
            (in.master = open("/pts/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC)) >= 0 && ioctl(in.master, TIOCSPTLCK, &unlocked) == 0 &&
            ioctl(in.master, TIOCGPTN, &number) == 0, "a terminal");
    snprintf(path, sizeof(path), "/pts/%d", number);
    MUST(close(open("/console", O_CREAT | O_WRONLY | O_CLOEXEC, 0600)) == 0 && mount(path, "/console", NULL, MS_BIND, NULL) == 0 &&
            (in.console = open("/console", O_RDWR | O_NOCTTY | O_CLOEXEC)) >= 0, "a console");

    MUST((in.sem = semget(KEY, 2, IPC_CREAT | 0600)) >= 0 && semctl(in.sem, 1, SETVAL, 7) == 0, "semget");
    struct { long type; char text[32]; } m = {1, "queued"};
    MUST((in.msg = msgget(KEY, IPC_CREAT | 0600)) >= 0 && msgsnd(in.msg, &m, 7, 0) == 0, "msgget");
    MUST((in.shm = shmget(KEY, 8192, IPC_CREAT | 0600)) >= 0 && (in.shared = shmat(in.shm, NULL, 0)) != (void *) -1, "shmget");
    strcpy(in.shared, "shared inside");
    struct mq_attr attr = {.mq_maxmsg = 4, .mq_msgsize = 64};
    MUST((in.mq = mq_open("/ckns", O_CREAT | O_RDWR | O_NONBLOCK | O_CLOEXEC, 0600, &attr)) >= 0 &&
            mq_send(in.mq, "inmq", 5, 0) == 0, "mq_open");

    MUST(syscall(SYS_keyctl, 1, "ckns") > 0 && (in.key = syscall(SYS_add_key, "user", "ckns", "secret", 6, -3L)) > 0, "a key");
    MUST(link_up("lo") == 0, "lo");
    if (ip != NULL)
        MUST(addr_add("eth0", ip, 24) == 0 && link_up("eth0") == 0 && default_route("10.96.1.1") == 0, "eth0");
    MUST(write_file("/proc/sys/net/ipv4/ip_local_port_range", "20000 30000") == 0, "a sysctl");
    int one = 1, listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in any = at("0.0.0.0", 80);
    MUST(setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0 &&
            bind(listener, (struct sockaddr *) &any, sizeof(any)) == 0 && listen(listener, 5) == 0, "a listener");
    MUST((in.file = open("/deep/er/file", O_RDWR | O_CLOEXEC)) >= 0 && lseek(in.file, 5, SEEK_SET) == 5 &&
            (in.dir = open("/deep/er", O_RDONLY | O_DIRECTORY | O_CLOEXEC)) >= 0 &&
            (in.null = open("/zero", O_RDONLY | O_CLOEXEC)) >= 0, "a file, a directory and a device");
    MUST(mkfifo("/deep/er/fifo", 0600) == 0 && (in.fifo = open("/deep/er/fifo", O_RDWR | O_CLOEXEC)) >= 0 &&
            write(in.fifo, "fifo", 4) == 4, "a FIFO");
    int pipe_ends[2], writer;
    MUST(pipe2(pipe_ends, O_CLOEXEC) == 0 && close(pipe_ends[1]) == 0, "a pipe nobody writes to");
    in.ended = pipe_ends[0];
    MUST(mkfifo("/deep/er/f1", 0600) == 0 && (in.fifo_ended = open("/deep/er/f1", O_RDONLY | O_NONBLOCK | O_CLOEXEC)) >= 0 &&
            (writer = open("/deep/er/f1", O_WRONLY | O_CLOEXEC)) >= 0 && close(writer) == 0 && mkfifo("/deep/er/f2", 0600) == 0 &&
            (in.fifo_new = open("/deep/er/f2", O_RDONLY | O_NONBLOCK | O_CLOEXEC)) >= 0, "a FIFO nobody writes to, and one nobody has");
    MUST(symlink("file", "/deep/er/link") == 0 && (in.path[0] = open("/deep/er/fifo", O_PATH | O_CLOEXEC)) >= 0 &&
            (in.path[1] = open("/deep/er/link", O_PATH | O_NOFOLLOW | O_CLOEXEC)) >= 0 &&
            (in.path[2] = open("/deep/er/file", O_PATH | O_CLOEXEC)) >= 0, "O_PATH");
    MUST((in.gone = open("/deep/er/gone", O_CREAT | O_RDWR | O_CLOEXEC, 0600)) >= 0 && write(in.gone, "gone", 4) == 4 &&
            unlink("/deep/er/gone") == 0, "a file with no name");
    MUST((in.mapped = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, in.file, 0)) != MAP_FAILED &&
            (in.mapped_gone = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, in.gone, 0)) != MAP_FAILED, "mappings");
    MUST((in.watch = inotify_init1(IN_CLOEXEC | IN_NONBLOCK)) >= 0 && inotify_add_watch(in.watch, "/deep", IN_CREATE) > 0, "a watch");
    int named = unix_serve("/deep/er/sock", false), unnamed = unix_serve("ckns", true);
    int client = unix_dial("/deep/er/sock", false);
    MUST(client >= 0 && (in.left = accept4(named, NULL, NULL, SOCK_CLOEXEC)) >= 0 && close(client) == 0, "a client that leaves");
    // (As conmon names its own.)
    snprintf(path, sizeof(path), "/proc/self/fd/%d/by-fd", in.dir);
    int by_fd = unix_serve(path, false);
    if ((in.worker = fork()) == 0)
        worker(listener, named, unnamed, by_fd);
    close(listener);
    close(named);
    close(unnamed);
    close(by_fd);
    if ((in.zombie = fork()) == 0)
        _exit(33);
    siginfo_t info;
    MUST(waitid(P_PID, (id_t) in.zombie, &info, WEXITED | WNOWAIT) == 0, "a zombie");
    for (int i = 0; i < 8; i++) {
        snprintf(path, sizeof(path), "/proc/self/ns/%s", kinds[i]);
        MUST(readlink(path, in.links[i], 63) > 0, "%s", path);
    }
    in.mounts_len = mounts_said(in.mounts, sizeof(in.mounts));
    in.cgroup = text_is("/proc/self/cgroup", "0::/\n");
    ns_fd[R] = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    char c = 'c';
    do {
        if (c == 'a')
            when = "after";
        if (c == 't')
            take_apart(&in);
        else
            check_inside(&in, ip, rootless);
        int said[2] = {good, failures};
        good = failures = 0;
        MUST(write(done, said, sizeof(said)) == sizeof(said), "say so");
    } while (read(cmd, &c, 1) == 1);
    pause();
}

struct outside {
    pid_t pid;
    int cmd, done, pair, net, mnt;
    char ip[16];
};

static void start(struct outside *c, bool rootless, const char *ip) {
    int cmd[2], done[2], pair[2], up[2], mapped[2];
    MUST(pipe2(cmd, O_CLOEXEC) == 0 && pipe2(done, O_CLOEXEC) == 0 && pipe2(up, O_CLOEXEC) == 0 && pipe2(mapped, O_CLOEXEC) == 0 &&
            socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "pipes");
    pid_t mid = fork();
    if (mid == 0) {
        char x;
        if (rootless) {
            MUST(unshare(CLONE_NEWUSER) == 0 && write(up[1], "u", 1) == 1 && read(mapped[0], &x, 1) == 1, "a user namespace");
            MUST(setresgid(0, 0, 0) == 0 && setresuid(0, 0, 0) == 0, "its root");
            // (Changing who it is made its /proc files root's.)
            prctl(PR_SET_DUMPABLE, 1);
        }
        MUST(unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP) == 0, "unshare");
        MUST(unshare(CLONE_NEWTIME) == 0 && write_file("/proc/self/timens_offsets", "monotonic 10000000 0") == 0, "a time namespace");
        pid_t first = fork();
        if (first == 0) {
            close(cmd[1]);
            close(done[0]);
            close(pair[0]);
            container(rootless, ip, cmd[0], done[1], pair[1]);
        }
        MUST(write(up[1], &first, sizeof(first)) == sizeof(first), "its pid");
        _exit(0);
    }
    if (rootless) {
        char x, path[64];
        MUST(read(up[0], &x, 1) == 1, "the user namespace");
        snprintf(path, sizeof(path), "/proc/%d/uid_map", mid);
        MUST(write_file(path, "0 10000 1000") == 0, "uid_map");
        snprintf(path, sizeof(path), "/proc/%d/gid_map", mid);
        MUST(write_file(path, "0 10000 1000") == 0, "gid_map");
        MUST(write(mapped[1], "m", 1) == 1, "say so");
    }
    // (A child of nobody's inside sees its own numbers: the machine's is this one.)
    MUST(read(up[0], &c->pid, sizeof(c->pid)) == sizeof(c->pid), "the container's pid");
    waitpid(mid, NULL, 0);
    close(cmd[0]);
    close(done[1]);
    close(pair[1]);
    c->cmd = cmd[1];
    c->done = done[0];
    c->pair = pair[0];
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/ns/net", c->pid);
    c->net = open(path, O_RDONLY | O_CLOEXEC);
    snprintf(path, sizeof(path), "/proc/%d/ns/mnt", c->pid);
    c->mnt = open(path, O_RDONLY | O_CLOEXEC);
    MUST(c->net >= 0 && c->mnt >= 0, "its namespaces");
    if (ip != NULL) {
        strcpy(c->ip, ip);
        MUST(veth_add("ckns0", "eth0", c->pid) == 0 && addr_add("ckns0", "10.96.1.1", 24) == 0 && link_up("ckns0") == 0, "a veth");
    }
    MUST(write(c->cmd, "g", 1) == 1, "start it");
}

static int checked;
static void heard(struct outside *c) {
    int said[2] = {0, 1};
    struct timespec tv = {.tv_sec = 40};
    fd_set set;
    FD_ZERO(&set);
    FD_SET(c->done, &set);
    MUST(pselect(c->done + 1, &set, NULL, NULL, &tv, NULL) == 1 && read(c->done, said, sizeof(said)) == sizeof(said),
            "a container said nothing");
    checked += said[0];
    failures += said[1];
}

// Does what enters it see the container's link?
static bool enters(int fd, int kind, const char *what) {
    pid_t pid = fork();
    if (pid == 0)
        _exit(fd >= 0 && setns(fd, kind) == 0 &&
                (kind == CLONE_NEWNET ? if_nametoindex(what) != 0 : access(what, F_OK) == 0) ? 0 : 1);
    int status = 1;
    waitpid(pid, &status, 0);
    return status == 0;
}

// What the kernel keeps of a process and shows nowhere: the last one a container's
// supervisor needs, to hear what became of a program that something else started.
static char boot_id[64];
static char rseq_area[32] __attribute__((aligned(32)));
static void keep(void) {
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    MUST(fd >= 0 && read(fd, boot_id, sizeof(boot_id) - 1) == 37 && close(fd) == 0, "boot_id");
    MUST(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0 && syscall(SYS_membarrier, 16, 0) == 0 &&
            write_file("/proc/self/oom_score_adj", "17") == 0, "settings of a process");
    // (glibc has registered its own.)
    MUST(syscall(SYS_rseq, rseq_area, 32, 0, 0x53053053) == 0 || errno == EINVAL, "rseq");
}
static void check_kept(void) {
    OK("boot-id", text_is("/proc/sys/kernel/random/boot_id", boot_id));
    OK("oom-score", text_is("/proc/self/oom_score_adj", "17\n"));
    OK("membarrier", syscall(SYS_membarrier, 8, 0) == 0);
    OK("rseq", syscall(SYS_rseq, rseq_area, 32, 0, 0x53053053) < 0 && (errno == EBUSY || errno == EINVAL));
    int up[2], status = 0;
    pid_t orphan = -1;
    MUST(pipe(up) == 0, "pipe");
    pid_t mid = fork();
    if (mid == 0) {
        pid_t child = fork();
        if (child == 0) {
            usleep(100000);
            _exit(21);
        }
        _exit(write(up[1], &child, sizeof(child)) != sizeof(child));
    }
    OK("orphan", read(up[0], &orphan, sizeof(orphan)) == sizeof(orphan) && waitpid(mid, NULL, 0) == mid &&
            waitpid(orphan, &status, 0) == orphan && WEXITSTATUS(status) == 21);
    close(up[0]);
    close(up[1]);
}

// A container's /proc, looked at from the machine: its processes and nobody else's.
static bool shows_its_own(int mnt) {
    pid_t pid = fork();
    if (pid == 0) {
        char line[64];
        const bool in = setns(mnt, CLONE_NEWNS) == 0;
        _exit(in && numbers_in_proc() == 3 && access("/proc/1/stat", R_OK) == 0 &&
                readlink("/proc/self", line, sizeof(line)) < 0 && errno == ENOENT ? 0 : 1);
    }
    int status = 1;
    waitpid(pid, &status, 0);
    return status == 0;
}

static void check_machine(struct outside *c) {
    char name[64];
    good = 0;
    OK("host-name", gethostname(name, sizeof(name)) == 0 && strncmp(name, "ckns", 4) != 0);
    OK("no-ipc", semget(KEY, 0, 0) < 0 && errno == ENOENT && msgget(KEY, 0) < 0 && errno == ENOENT);
    OK("pids", kill(c[0].pid, 0) == 0 && kill(c[1].pid, 0) == 0);
    int kept = open(BASE "/kept", O_RDONLY | O_CLOEXEC);
    OK("handle", enters(c[0].net, CLONE_NEWNET, "eth0") && enters(c[0].mnt, CLONE_NEWNS, "/deep/er/file"));
    OK("its-proc", shows_its_own(c[0].mnt));
    OK("kept", enters(kept, CLONE_NEWNET, "ckns-kept") && if_nametoindex("ckns-kept") == 0);
    close(kept);
    OK("by-the-veth", says_who(inet_dial(c[0].ip, 80), "inet"));
    struct stat st;
    snprintf(name, sizeof(name), "/proc/%d", c[1].pid);
    OK("whose", stat(name, &st) == 0 && st.st_uid == 10000);
    // (Its tmpfs has no number for this user.)
    snprintf(name, sizeof(name), "/proc/%d/root/deep/er/ours", c[1].pid);
    OK("not-ours", open(name, O_CREAT | O_RDWR | O_CLOEXEC, 0600) < 0 && errno == EOVERFLOW);
    OK("no-files", access(BASE "/root/file", F_OK) < 0 && access(BASE "/less/file", F_OK) < 0);
    checked += good;
}

int main(void) {
    static struct outside c[2];
    const bool saved = access("/realmnt", F_OK) == 0;
    alarm(saved ? 150 : 60);
    setvbuf(stdout, NULL, _IOLBF, 0);
    MUST(mkdir(BASE, 0755) == 0 && mkdir(BASE "/root", 0755) == 0 && mkdir(BASE "/less", 0755) == 0 &&
            mkdir(BASE "/shown", 0755) == 0 && mkdir(BASE "/cg", 0755) == 0, "directories");
    put_text(BASE "/shown/file", "from the machine\n");
    put_text(BASE "/kept", "");
    ns_fd[R] = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    // A namespace nobody is in, kept by a file.
    pid_t pid = fork();
    if (pid == 0)
        _exit(unshare(CLONE_NEWNET) == 0 && link_add_kind("ckns-kept", "dummy") == 0 &&
                mount("/proc/self/ns/net", BASE "/kept", NULL, MS_BIND, NULL) == 0 ? 0 : 1);
    int status;
    MUST(waitpid(pid, &status, 0) == pid && status == 0, "a namespace kept by a file");
    // (Both start in a cgroup that is there when one can be made.)
    if (mount("cgroup2", BASE "/cg", "cgroup2", 0, NULL) == 0 && mkdir(BASE "/cg/ckns", 0755) == 0)
        write_file(BASE "/cg/ckns/cgroup.procs", "0");
    start(&c[0], false, "10.96.1.2");
    start(&c[1], true, NULL);
    heard(&c[0]);
    heard(&c[1]);
    keep();
    check_kept();
    check_machine(c);
    printf("%s before %d\n", failures == 0 ? "DONE" : "BAD", checked);
    if (saved) {
        close(open("/realmnt/ready", O_CREAT | O_WRONLY, 0666));
        while (access("/realmnt/go", F_OK) != 0)
            usleep(100000);
        when = "after";
    }
    failures = checked = 0;
    check_kept();
    check_machine(c);
    for (int i = 0; i < 2; i++) {
        MUST(write(c[i].cmd, "a", 1) == 1, "ask again");
        heard(&c[i]);
    }
    for (int i = 0; i < 2; i++) {
        char buf[8];
        MUST(write(c[i].cmd, "t", 1) == 1, "ask for the rest");
        MUST(read(c[i].pair, buf, sizeof(buf)) == 4 && write(c[i].pair, "pong", 4) == 4, "the pair");
        heard(&c[i]);
    }
    good = 0;
    close(c[0].net);
    close(c[0].mnt);
    for (int i = 0; i < 2; i++)
        kill(c[i].pid, SIGKILL);
    // (Not its parent: they are gone when nobody has the pipe.)
    char x;
    OK("ended", read(c[0].done, &x, 1) == 0 && read(c[1].done, &x, 1) == 0 && inet_dial(c[0].ip, 80) < 0);
    int left = 50;
    while (if_nametoindex("ckns0") != 0 && left-- > 0)
        usleep(100000);
    OK("link-gone", if_nametoindex("ckns0") == 0);
    OK("let-go", umount(BASE "/kept") == 0);
    checked += good;
    write_file(BASE "/cg/cgroup.procs", "0");
    rmdir(BASE "/cg/ckns");
    umount(BASE "/cg");
    unlink(BASE "/kept"), unlink(BASE "/shown/file");
    rmdir(BASE "/shown"), rmdir(BASE "/root"), rmdir(BASE "/less"), rmdir(BASE "/cg"), rmdir(BASE);
    printf("%s after %d\n", failures == 0 ? "DONE" : "BAD", checked);
    return failures != 0;
}
