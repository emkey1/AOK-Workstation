// checkpoint_anonfd.c -- descriptors with no file behind them, across a
// checkpoint. Driven by checkpoint_anonfd.sh.
//
// Every one of these used to come back as a copy of the standard input: struct
// fd is zero-initialised, so each had real_fd 0 and the checkpoint took it for
// a standard stream. A restored dbus-daemon got /dev/null where its epoll set
// had been, spun at a full core, and never served the bus again -- and every
// login on the device waits on the bus.
//
// Each check exercises the descriptor, not just its presence: the epoll set
// has to report the pipe that became readable, with the data it was given; the
// inotify watch has to report under the number it was added with.
//
// memfd-exe: a process exec'd from a memfd -- runc and crun run themselves
// that way, and re-execute through /proc/self/exe -- keeps its executable.
// The image recorded it by path ("/memfd:name (deleted)"), which restore
// cannot open, so the link came back empty. Both shapes: the memfd closed at
// the exec, so the executable is its only holder (runc's), and the memfd also
// kept open as fd 50, which must come back as the same file.
//
// ntsync: /dev/ntsync and its objects (kernel/ntsync.c), each with its state,
// still one instance: they are waited for together, through a descriptor of
// the device opened before the checkpoint. A child is asleep in a wait across
// it, on an event it shares, and is woken by its parent afterwards. And
// ntsync-orphan: an object whose device's descriptor was closed.
//
// memfd-shared: a second description of the same memfd, opened read-only
// through /proc/self/fd, comes back as a description of the SAME memfd -- a
// write through the first is read through the second -- each at its own
// position, the second still read-only, and the memfd's size its contents'.
// Each description used to come back as a memfd of its own, and every
// restored memfd said it was empty and was read from its start.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <poll.h>
#include <errno.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

struct nt_pair { uint32_t a, b; };
struct nt_wait {
    uint64_t timeout, objs;
    uint32_t count, index, flags, owner, alert, pad;
};
#define NT_CREATE_SEM   _IOW('N', 0x80, struct nt_pair)
#define NT_WAIT_ANY     _IOWR('N', 0x82, struct nt_wait)
#define NT_WAIT_ALL     _IOWR('N', 0x83, struct nt_wait)
#define NT_CREATE_MUTEX _IOW('N', 0x84, struct nt_pair)
#define NT_MUTEX_KILL   _IOW('N', 0x86, uint32_t)
#define NT_CREATE_EVENT _IOW('N', 0x87, struct nt_pair)
#define NT_EVENT_SET    _IOR('N', 0x88, uint32_t)
#define NT_SEM_READ     _IOR('N', 0x8b, struct nt_pair)
#define NT_MUTEX_READ   _IOR('N', 0x8c, struct nt_pair)
#define NT_EVENT_READ   _IOR('N', 0x8d, struct nt_pair)

static int nt_make(int dev, unsigned long cmd, uint32_t a, uint32_t b) {
    struct nt_pair p = {a, b};
    return ioctl(dev, cmd, &p);
}
static int nt_wait(int dev, unsigned long cmd, const int *objs, uint32_t n, uint64_t timeout,
        uint32_t *index) {
    struct nt_wait w = {.timeout = timeout, .objs = (uintptr_t) objs, .count = n, .owner = 7};
    int r = ioctl(dev, cmd, &w);
    *index = w.index;
    return r;
}

static void check(const char *what, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "OK" : "FAIL", what, detail[0] ? ": " : "", detail);
    fflush(stdout);
}

// A child that re-executes this program from a memfd copy of it and parks.
static pid_t memfd_exec_child(int keep) {
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    int mfd = memfd_create("ckanon-exe", keep ? 0 : MFD_CLOEXEC);
    int src = open("/proc/self/exe", O_RDONLY);
    char buf[65536];
    ssize_t n;
    while (src >= 0 && (n = read(src, buf, sizeof(buf))) > 0)
        if (write(mfd, buf, (size_t) n) != n)
            _exit(3);
    if (keep)
        dup2(mfd, 50);
    char *args[] = {"checkpoint_anonfd", "--parked", NULL};
    fexecve(mfd, args, environ);
    _exit(4);
}

// What /proc/<pid>/exe says and holds: the link text, whether it opens to an
// ELF image, and the inode it opens to.
static int exe_of(pid_t pid, char *link, size_t cap, ino_t *ino) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/exe", (int) pid);
    ssize_t n = readlink(path, link, cap - 1);
    link[n > 0 ? n : 0] = '\0';
    int fd = open(path, O_RDONLY);
    char magic[4] = {0};
    int elf = fd >= 0 && read(fd, magic, 4) == 4 && memcmp(magic, "\x7f" "ELF", 4) == 0;
    struct stat st;
    *ino = fd >= 0 && fstat(fd, &st) == 0 ? st.st_ino : 0;
    if (fd >= 0)
        close(fd);
    return elf;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--parked") == 0)
        for (;;)
            pause();
    int pipefd[2];
    if (pipe(pipefd) != 0) return 1;
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 0x1122334455667788ULL};
    epoll_ctl(ep, EPOLL_CTL_ADD, pipefd[0], &ev);

    int efd = eventfd(0, 0);
    uint64_t v = 41;
    write(efd, &v, sizeof(v));

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR2);
    sigprocmask(SIG_BLOCK, &mask, NULL);
    int sfd = signalfd(-1, &mask, 0);

    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec its = {.it_value = {0, 200000000}, .it_interval = {0, 200000000}};
    timerfd_settime(tfd, 0, &its, NULL);

    mkdir("/tmp/ckanon", 0755);
    int ifd = inotify_init1(0);
    inotify_add_watch(ifd, "/", IN_CREATE);              // wd 1, to leave a gap
    int wd = inotify_add_watch(ifd, "/tmp/ckanon", IN_CREATE);
    inotify_rm_watch(ifd, 1);

    int mfd = memfd_create("ckanon-memfd", 0);
    write(mfd, "memfd-payload", 13);
    char mpath[64];
    snprintf(mpath, sizeof(mpath), "/proc/self/fd/%d", mfd);
    int mro = open(mpath, O_RDONLY);
    char skip[5];
    read(mro, skip, 5);                                  // mro at 5, mfd at 13

    pid_t child = fork();
    if (child == 0) {
        for (int i = 0; i < 12; i++) sleep(1);
        _exit(7);
    }
    int pfd = (int) syscall(SYS_pidfd_open, child, 0);

    // A pidfd on a process already reaped when the checkpoint is taken: its
    // number may belong to someone else by then, so it must come back naming
    // no process at all -- readable, and ESRCH to signal -- as Linux has it.
    pid_t gone = fork();
    if (gone == 0)
        _exit(0);
    int gfd = (int) syscall(SYS_pidfd_open, gone, 0);
    waitpid(gone, NULL, 0);

    pid_t exe_only = memfd_exec_child(0);
    pid_t exe_shared = memfd_exec_child(1);
    // Both exec'd before the checkpoint may land: up to 20 s for each link to
    // name its memfd rather than this program.
    for (int i = 0; i < 400; i++) {
        char l1[256], l2[256];
        ino_t ignored;
        exe_of(exe_only, l1, sizeof(l1), &ignored);
        exe_of(exe_shared, l2, sizeof(l2), &ignored);
        if (strstr(l1, "memfd:") != NULL && strstr(l2, "memfd:") != NULL)
            break;
        usleep(50000);
    }

    // Namespace fds, as atop's logging daemon holds one (fd 5, from
    // /proc/1/ns/...): with no rule, every suspend on a root running it was
    // refused. The PID one is the plain kind; UTS carries a real namespace
    // reference that setns() installs.
    int nspid = open("/proc/self/ns/pid", O_RDONLY);
    int nsuts = open("/proc/self/ns/uts", O_RDONLY);

    // ntsync. The child sleeps with a deadline two minutes off, which the
    // restored clocks have to keep.
    int nt = open("/dev/ntsync", O_RDONLY);
    int nsem = nt_make(nt, NT_CREATE_SEM, 3, 9);
    int nmut = nt_make(nt, NT_CREATE_MUTEX, 55, 2);
    uint32_t dead = 55;
    ioctl(nmut, NT_MUTEX_KILL, &dead);
    int nev = nt_make(nt, NT_CREATE_EVENT, 1, 1);
    int nshared = nt_make(nt, NT_CREATE_EVENT, 0, 0);
    int nt2 = open("/dev/ntsync", O_RDONLY);
    int norphan = nt_make(nt2, NT_CREATE_SEM, 5, 6);
    close(nt2);
    pid_t nchild = fork();
    if (nchild == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint32_t index;
        int r = nt_wait(nt, NT_WAIT_ANY, &nshared, 1,
                        (uint64_t) (ts.tv_sec + 120) * 1000000000ull, &index);
        _exit(r == 0 && index == 0 ? 9 : 10);
    }
    usleep(200000);

    // Everything is set up: say so. The harness checkpoints the moment this
    // file exists (ISH_CHECKPOINT_AFTER=@...) rather than a fixed time after
    // the CLI started, which on a slow boot was before this ran at all. The
    // checkpoint lands in the sleep below, and the script kills this run once
    // the image exists, so everything after it runs only in the restored guest.
    close(open("/realmnt/ready", O_WRONLY | O_CREAT, 0644));
    for (int i = 0; i < 6; i++) sleep(1);

    char d[160];
    // epoll: the pipe becomes readable, and the event carries our data.
    write(pipefd[1], "x", 1);
    struct epoll_event out = {0};
    int n = epoll_wait(ep, &out, 1, 2000);
    snprintf(d, sizeof(d), "n=%d data=%#llx", n, (unsigned long long) out.data.u64);
    check("epoll", n == 1 && out.data.u64 == 0x1122334455667788ULL, d);

    // eventfd: the count written before the checkpoint.
    uint64_t got = 0;
    ssize_t r = read(efd, &got, sizeof(got));
    snprintf(d, sizeof(d), "read=%zd value=%llu", r, (unsigned long long) got);
    check("eventfd", r == 8 && got == 41, d);

    // ntsync: the state of each, then all of them at once through the device.
    struct nt_pair s = {0}, m = {1, 1}, e = {0};
    int r1 = ioctl(nsem, NT_SEM_READ, &s);
    int r2 = ioctl(nmut, NT_MUTEX_READ, &m), e2 = errno;
    int r3 = ioctl(nev, NT_EVENT_READ, &e);
    uint32_t index = 99;
    int all[3] = {nsem, nmut, nev};
    int r4 = nt_wait(nt, NT_WAIT_ALL, all, 3, 0, &index), e4 = errno;
    snprintf(d, sizeof(d), "sem %d %u/%u mutex %d(%d) %u/%u event %d %u/%u all %d(%d) index %u",
             r1, s.a, s.b, r2, e2, m.a, m.b, r3, e.a, e.b, r4, e4, index);
    check("ntsync", r1 == 0 && s.a == 3 && s.b == 9 && r2 < 0 && e2 == EOWNERDEAD &&
          m.a == 0 && m.b == 0 && r3 == 0 && e.a == 1 && e.b == 1 &&
          r4 < 0 && e4 == EOWNERDEAD && index == 0, d);
    int nst = 0;
    pid_t nearly = waitpid(nchild, &nst, WNOHANG);
    uint32_t prev = 99;
    ioctl(nshared, NT_EVENT_SET, &prev);
    pid_t late = waitpid(nchild, &nst, 0);
    snprintf(d, sizeof(d), "early=%d late=%d status=%#x prev=%u", (int) nearly, (int) late, nst, prev);
    check("ntsync-wait", nearly == 0 && late == nchild && WIFEXITED(nst) &&
          WEXITSTATUS(nst) == 9 && prev == 0, d);
    s = (struct nt_pair) {0};
    r1 = ioctl(norphan, NT_SEM_READ, &s);
    r2 = nt_wait(nt, NT_WAIT_ANY, &norphan, 1, 0, &index), e2 = errno;
    snprintf(d, sizeof(d), "read=%d %u/%u, through another instance %d(%d)", r1, s.a, s.b, r2, e2);
    check("ntsync-orphan", r1 == 0 && s.a == 5 && s.b == 6 && r2 < 0 && e2 == EINVAL, d);

    // signalfd: the mask, by receiving the signal it names.
    kill(getpid(), SIGUSR2);
    struct signalfd_siginfo si = {0};
    r = read(sfd, &si, sizeof(si));
    snprintf(d, sizeof(d), "read=%zd signo=%u", r, si.ssi_signo);
    check("signalfd", r == (ssize_t) sizeof(si) && si.ssi_signo == SIGUSR2, d);

    // timerfd: a periodic timer that is still running.
    uint64_t exp = 0;
    r = read(tfd, &exp, sizeof(exp));
    snprintf(d, sizeof(d), "read=%zd expirations=%llu", r, (unsigned long long) exp);
    check("timerfd", r == 8 && exp >= 1, d);

    // inotify: an event, under the watch number it was added with.
    char nb[32];
    snprintf(nb, sizeof(nb), "/tmp/ckanon/f%d", getpid());
    close(open(nb, O_CREAT | O_WRONLY, 0644));
    // Two events are owed: the IN_IGNORED for wd 1, queued by the rm_watch
    // BEFORE the checkpoint and carried across it, and the create, which has
    // to arrive under the number its watch was added with.
    char ibuf[1024];
    struct pollfd ip = {.fd = ifd, .events = POLLIN};
    int pr = poll(&ip, 1, 2000);
    r = pr > 0 ? read(ifd, ibuf, sizeof(ibuf)) : -1;
    int saw_ignored = 0, create_wd = -1;
    for (char *p = ibuf; r > 0 && p < ibuf + r; ) {
        struct inotify_event *ie = (struct inotify_event *) p;
        if (ie->wd == 1 && (ie->mask & IN_IGNORED))
            saw_ignored = 1;
        if (ie->mask & IN_CREATE)
            create_wd = ie->wd;
        p += sizeof(*ie) + ie->len;
    }
    snprintf(d, sizeof(d), "queued IN_IGNORED(wd 1)=%d create wd=%d want=%d",
             saw_ignored, create_wd, wd);
    check("inotify", saw_ignored && create_wd == wd, d);
    unlink(nb);

    // memfd: its contents and its name.
    char mb[32] = {0};
    r = pread(mfd, mb, 13, 0);
    char link[64], lp[64] = {0};
    snprintf(link, sizeof(link), "/proc/self/fd/%d", mfd);
    readlink(link, lp, sizeof(lp) - 1);
    snprintf(d, sizeof(d), "contents=%s link=%s", mb, lp);
    check("memfd", r == 13 && strcmp(mb, "memfd-payload") == 0 &&
                   strstr(lp, "ckanon-memfd") != NULL, d);

    // The read-only second description: the same memfd, its own position.
    struct stat mst = {0};
    fstat(mfd, &mst);
    off_t at_mfd = lseek(mfd, 0, SEEK_CUR), at_mro = lseek(mro, 0, SEEK_CUR);
    int ro_mode = fcntl(mro, F_GETFL) & O_ACCMODE;
    pwrite(mfd, "M", 1, 0);
    char seen = 0;
    ssize_t sr = pread(mro, &seen, 1, 0);
    errno = 0;
    int ro_write = (int) write(mro, "x", 1);
    int ro_errno = errno;
    snprintf(d, sizeof(d), "size=%lld offsets=%lld,%lld mode=%#x shared=%c/%zd write=%d/%d",
             (long long) mst.st_size, (long long) at_mfd, (long long) at_mro, ro_mode,
             seen ? seen : '?', sr, ro_write, ro_errno);
    check("memfd-shared", mro >= 0 && mst.st_size == 13 && at_mfd == 13 && at_mro == 5 &&
                          ro_mode == O_RDONLY && sr == 1 && seen == 'M' &&
                          ro_write < 0 && ro_errno == EBADF, d);

    // pidfd: it names the child, which still exists, and becomes readable
    // when the child exits.
    // Two things /dev/null would get wrong: a pidfd accepts
    // pidfd_send_signal, and it is NOT readable while the child still runs.
    int sig_ok = syscall(SYS_pidfd_send_signal, pfd, 0, NULL, 0) == 0;
    struct pollfd pp = {.fd = pfd, .events = POLLIN};
    int early = poll(&pp, 1, 0);
    pp.revents = 0;
    pr = poll(&pp, 1, 20000);
    int st = 0;
    waitpid(child, &st, 0);
    snprintf(d, sizeof(d), "send_signal=%d readable-while-alive=%d poll=%d exit=%d",
             sig_ok, early, pr, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    check("pidfd", sig_ok && early == 0 && pr == 1 && (pp.revents & POLLIN) &&
                   WIFEXITED(st) && WEXITSTATUS(st) == 7, d);

    struct pollfd gp = {.fd = gfd, .events = POLLIN};
    int gpr = poll(&gp, 1, 0);
    errno = 0;
    long gsig = syscall(SYS_pidfd_send_signal, gfd, 0, NULL, 0);
    int gerr = errno;
    snprintf(d, sizeof(d), "poll=%d revents=%#x send_signal=%ld errno=%d(ESRCH=%d)",
             gpr, gp.revents, gsig, gerr, ESRCH);
    check("pidfd-gone", gpr == 1 && (gp.revents & POLLIN) && gsig == -1 &&
                        gerr == ESRCH, d);

    // memfd-exe: the link names the memfd and opens to its ELF image.
    char exe_link[256];
    ino_t exe_ino = 0;
    int elf = exe_of(exe_only, exe_link, sizeof(exe_link), &exe_ino);
    snprintf(d, sizeof(d), "link=\"%s\" elf=%d", exe_link, elf);
    check("memfd-exe", strstr(exe_link, "memfd:ckanon-exe") != NULL && elf, d);

    // ...and one also held as fd 50 is the same file as that descriptor.
    elf = exe_of(exe_shared, exe_link, sizeof(exe_link), &exe_ino);
    char fdpath[64];
    snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd/50", (int) exe_shared);
    int held = open(fdpath, O_RDONLY);
    struct stat hst;
    ino_t held_ino = held >= 0 && fstat(held, &hst) == 0 ? hst.st_ino : 0;
    if (held >= 0)
        close(held);
    snprintf(d, sizeof(d), "link=\"%s\" elf=%d exe ino=%lu fd 50 ino=%lu", exe_link, elf,
             (unsigned long) exe_ino, (unsigned long) held_ino);
    check("memfd-exe-shared", strstr(exe_link, "memfd:ckanon-exe") != NULL && elf &&
                              exe_ino != 0 && exe_ino == held_ino, d);
    kill(exe_only, SIGKILL);
    kill(exe_shared, SIGKILL);

    // nsfs: each still names the namespace /proc/self/ns does, and the UTS
    // one can still be handed to setns().
    const char *kinds[] = {"pid", "uts"};
    int nsfds[] = {nspid, nsuts};
    for (int i = 0; i < 2; i++) {
        char held[128] = "", live[128] = "", link[64], self[64];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", nsfds[i]);
        snprintf(self, sizeof(self), "/proc/self/ns/%s", kinds[i]);
        ssize_t a = readlink(link, held, sizeof(held) - 1);
        ssize_t b = readlink(self, live, sizeof(live) - 1);
        if (a > 0) held[a] = '\0';
        if (b > 0) live[b] = '\0';
        int ok = a > 0 && b > 0 && strcmp(held, live) == 0;
        if (i == 1)
            ok = ok && setns(nsfds[i], CLONE_NEWUTS) == 0;
        snprintf(d, sizeof(d), "fd %d -> \"%s\", /proc/self/ns/%s -> \"%s\"%s",
                 nsfds[i], held, kinds[i], live, i == 1 ? " (and setns)" : "");
        char name[16];
        snprintf(name, sizeof(name), "nsfs-%s", kinds[i]);
        check(name, ok, d);
    }
    return 0;
}
