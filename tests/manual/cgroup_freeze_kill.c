// cgroup.freeze and cgroup.kill, and what cgroup2 allows and refuses.
//
// AOK's cgroup2 had neither file: `systemctl freeze`, container pause and
// `systemd-run`'s kill had nothing to write to. Every answer here is what Linux
// 6.12 gave (this passes there). Needs root to mount cgroup2; skips otherwise.
#define _GNU_SOURCE
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/ptrace.h>
#include "cgroup_common.h"

static int pipe_fds[2];

static void work_spin(void) {
    for (;;)
        shared[0]++;
}

static void *pause_thread(void *arg) {
    work_pause();
    return arg;
}

static void work_threads(void) {
    pthread_t thread;
    for (int i = 0; i < 3; i++)
        pthread_create(&thread, NULL, pause_thread, NULL);
    work_pause();
}

static void work_forks(void) {
    for (;;) {
        pid_t pid = fork();
        if (pid == 0)
            _exit(0);
        if (pid > 0)
            waitpid(pid, NULL, 0);
        shared[0]++;
    }
}

static void work_sleep(void) {
    struct timespec t = {0, 600000000};
    long began = now_ms();
    int r = nanosleep(&t, NULL);
    shared[1] = (unsigned long) (now_ms() - began);
    _exit(r == 0 ? 0 : 1);
}

static void work_read(void) {
    char c;
    _exit(read(pipe_fds[0], &c, 1) == 1 ? 7 : 8);
}

static void on_signal(int sig) {
    shared[2] = (unsigned long) sig;
}

static void work_handler(void) {
    signal(SIGUSR1, on_signal);
    shared[3] = 1;
    work_pause();
}

static void work_vfork(void) {
    pid_t pid = vfork();
    if (pid == 0) {
        // The parent waits for this exec; the child is in the cgroup too.
        execl("/bin/sleep", "sleep", "30", (char *) NULL);
        _exit(1);
    }
    work_pause();
}

static int moves(void) {
    unsigned long was = shared[0];
    sleep_ms(80);
    return shared[0] != was;
}

static void freeze(const char *cg, int on) {
    char file[64], events[64];
    snprintf(file, sizeof(file), "%s/cgroup.freeze", cg);
    snprintf(events, sizeof(events), "%s/cgroup.events", cg);
    check(put(file, on ? "1" : "0") == 0, "write %d to %s", on, file);
    check(wait_field(events, "frozen", on, 3000), "%s says frozen %d", events, on);
}

static void test_rules(void) {
    puts_to("a/cgroup.subtree_control", "+bogus", EINVAL);
    puts_to("a/cgroup.subtree_control", "memory", EINVAL);
    puts_to("a/cgroup.subtree_control", "+memory +bogus", EINVAL);
    reads("a/cgroup.subtree_control", "");
    puts_to("a/cgroup.procs", "x", EINVAL);
    puts_to("a/cgroup.procs", "-1", EINVAL);
    puts_to("a/cgroup.procs", "4000000", ESRCH);
    puts_to("a/cgroup.events", "1", EINVAL);
    puts_to("a/cgroup.controllers", "1", EINVAL);
    check(open(in_base("a/x"), O_CREAT | O_WRONLY, 0644) < 0 && errno == EACCES, "no other files: %s", strerror(errno));
    check(unlink(in_base("a/cgroup.procs")) < 0 && errno == EPERM, "unlink a file: %s", strerror(errno));
    check(rename(in_base("a/s"), in_base("a/t")) < 0 && errno == EPERM, "rename: %s", strerror(errno));
    check(rmdir(in_base("a")) < 0 && errno == EBUSY, "rmdir with a child: %s", strerror(errno));
    pid_t pid = child_in("a/s", work_pause);
    check(rmdir(in_base("a/s")) < 0 && errno == EBUSY, "rmdir with a process: %s", strerror(errno));
    kill(pid, SIGKILL);
    gone(pid, 3000);
    check(wait_field("a/s/cgroup.events", "populated", 0, 1000), "empty once it has died");
    int held = open(in_base("a/s/cgroup.events"), O_RDONLY);
    char c;
    check(rmdir(in_base("a/s")) == 0, "rmdir when empty: %s", strerror(errno));
    check(read(held, &c, 1) < 0 && errno == ENODEV, "a file held open across it: %s", strerror(errno));
    close(held);
    check(mkdir(in_base("a/s"), 0755) == 0, "make it again");

    // The hierarchy is the machine's, not the mount's.
    char other[PATH_MAX], file[PATH_MAX + 64];
    snprintf(other, sizeof(other), "%s.2", mnt);
    mkdir(other, 0755);
    check(mount("cgroup2", other, "cgroup2", 0, NULL) == 0, "mount it a second time");
    snprintf(file, sizeof(file), "%s%s/a/s/cgroup.procs", other, base + strlen(mnt));
    check(access(file, F_OK) == 0, "it is the same hierarchy");
    umount(other);
    rmdir(other);
}

// A user who was given a cgroup moves its own processes about in it, and not in
// or out of it.
static void test_delegation(void) {
    mkdir(in_base("a/s/u1"), 0755);
    mkdir(in_base("a/s/u2"), 0755);
    chown(in_base("a/s/cgroup.procs"), 1000, 1000);
    chown(in_base("a/s/u1/cgroup.procs"), 1000, 1000);
    chown(in_base("a/s/u2/cgroup.procs"), 1000, 1000);
    chown(in_base("k/cgroup.procs"), 1000, 1000);
    pid_t pid = fork();
    if (pid == 0) {
        put("a/s/u1/cgroup.procs", "0");
        if (setgid(1000) != 0 || setuid(1000) != 0)
            _exit(9);
        _exit(put("a/s/u2/cgroup.procs", "0") != 0 ? 1 : put("k/cgroup.procs", "0") != EACCES ? 2 :
              put("me/cgroup.procs", "0") != EACCES ? 3 : 0);
    }
    int status = gone(pid, 3000);
    check(status == 0, "a user moves within its own cgroup only (status %#x)", status);
    check(rmdir(in_base("a/s/u1")) == 0 && rmdir(in_base("a/s/u2")) == 0, "clear up");
}

static void test_kill(void) {
    puts_to("k/cgroup.kill", "0", ERANGE);
    puts_to("k/cgroup.kill", "2", ERANGE);
    puts_to("k/cgroup.kill", "x", EINVAL);
    puts_to("k/cgroup.kill", "1x", EINVAL);
    puts_to("k/cgroup.kill", " 1\n", 0);
    int fd = open(in_base("k/cgroup.kill"), O_RDONLY);
    char c;
    check(fd >= 0 && read(fd, &c, 1) < 0 && errno == EINVAL, "reading it: %s", strerror(errno));
    close(fd);

    pid_t outside = child_in("a", work_pause), one = child_in("k", work_pause),
        threads = child_in("k/s", work_threads), forks = child_in("k", work_forks),
        stopped = child_in("k/s", work_pause);
    kill(stopped, SIGSTOP);
    sleep_ms(50);
    puts_to("k/cgroup.kill", "1", 0);
    check(killed_by(one, SIGKILL, 3000), "it kills a process");
    check(killed_by(threads, SIGKILL, 3000), "one with threads, a level down");
    check(killed_by(forks, SIGKILL, 3000), "one that is forking");
    check(killed_by(stopped, SIGKILL, 3000), "a stopped one");
    check(wait_field("k/cgroup.events", "populated", 0, 3000), "and nobody is left");
    check(gone(outside, 50) == -1, "one outside lives");
    kill(outside, SIGKILL);
    gone(outside, 3000);

    pid_t pid = fork();
    if (pid == 0) {
        put("k/cgroup.procs", "0");
        put("k/cgroup.kill", "1");
        _exit(5);
    }
    check(killed_by(pid, SIGKILL, 3000), "the writer too, if it is inside");
}

static void test_freeze(void) {
    reads("f/cgroup.freeze", "0\n");
    puts_to("f/cgroup.freeze", "2", ERANGE);
    puts_to("f/cgroup.freeze", "x", EINVAL);
    puts_to("f/cgroup.freeze", " 1 ", 0);
    reads("f/cgroup.events", "populated 0\nfrozen 1\n");
    reads("f/s/cgroup.events", "populated 0\nfrozen 1\n");
    reads("f/s/cgroup.freeze", "0\n");
    freeze("f", 0);

    // A running one, a level down, and who is told.
    pid_t pid = child_in("f/s", work_spin);
    int events = open(in_base("f/cgroup.events"), O_RDONLY), ep = epoll_create1(0);
    char drop[64];
    read(events, drop, sizeof(drop));
    struct epoll_event want = {.events = EPOLLPRI}, ready;
    check(epoll_ctl(ep, EPOLL_CTL_ADD, events, &want) == 0, "epoll takes cgroup.events: %s", strerror(errno));
    check(epoll_wait(ep, &ready, 1, 0) == 0, "nothing to tell yet");
    int ino = watch("f/cgroup.events");
    freeze("f", 1);
    check(watched(ino, 3000), "inotify tells of the freeze");
    check(epoll_wait(ep, &ready, 1, 3000) == 1 && (ready.events & EPOLLPRI), "so does epoll");
    lseek(events, 0, SEEK_SET);
    read(events, drop, sizeof(drop));
    check(epoll_wait(ep, &ready, 1, 0) == 0, "until it is read");
    close(events);
    close(ep);
    check(!moves(), "it stands still");
    check(state_of(pid) == 'S', "it is in state S, not %c", state_of(pid));
    freeze("f", 0);
    check(watched(ino, 3000), "inotify tells of the thaw");
    close(ino);
    check(moves(), "it runs again");

    // Signals.
    freeze("f", 1);
    kill(pid, SIGKILL);
    check(killed_by(pid, SIGKILL, 3000), "SIGKILL ends a frozen process");
    freeze("f", 0);
    pid = child_in("f", work_pause);
    freeze("f", 1);
    kill(pid, SIGTERM);
    check(killed_by(pid, SIGTERM, 3000), "so does SIGTERM, not handled");
    freeze("f", 0);
    shared[2] = shared[3] = 0;
    pid = child_in("f", work_handler);
    wait_shared(3, 1, 3000);
    freeze("f", 1);
    kill(pid, SIGUSR1);
    sleep_ms(80);
    check(shared[2] == 0, "a handler waits");
    reads("f/cgroup.events", "populated 1\nfrozen 1\n");
    freeze("f", 0);
    check(wait_shared(2, SIGUSR1, 3000), "for the thaw");
    kill(pid, SIGSTOP);
    for (int i = 0; i < 500 && state_of(pid) != 'T'; i++)
        sleep_ms(2);
    freeze("f", 1);
    check(state_of(pid) == 'T', "a stopped process counts as frozen");
    kill(pid, SIGCONT);
    sleep_ms(50);
    check(state_of(pid) == 'S', "SIGCONT leaves it frozen: %c", state_of(pid));
    reads("f/cgroup.events", "populated 1\nfrozen 1\n");
    puts_to("f/cgroup.kill", "1", 0);
    check(killed_by(pid, SIGKILL, 3000), "cgroup.kill ends a frozen process");
    freeze("f", 0);

    // System calls go on where they were.
    pid = child_in("f", work_sleep);
    sleep_ms(100);
    freeze("f", 1);
    sleep_ms(150);
    freeze("f", 0);
    int status = gone(pid, 5000);
    check(status == 0 && shared[1] >= 595, "nanosleep is not cut short (%#x, %lu ms of 600)", status, shared[1]);
    pid = child_in("f", work_read);
    sleep_ms(50);
    freeze("f", 1);
    write(pipe_fds[1], "z", 1);
    check(gone(pid, 80) == -1, "a read does not return while frozen");
    freeze("f", 0);
    status = gone(pid, 3000);
    check(status == 7 << 8, "and gets its byte after (%#x)", status);

    // Processes come and go.
    pid = child_in("f", work_forks);
    int still = 0;
    for (int i = 0; i < 10; i++) {
        freeze("f", 1);
        unsigned long was = shared[0];
        sleep_ms(5);
        still += shared[0] == was;
        freeze("f", 0);
        sleep_ms(5);
    }
    check(still == 10, "a process that forks stands still %d times of 10", still);
    puts_to("f/cgroup.kill", "1", 0);
    check(killed_by(pid, SIGKILL, 3000), "and is killed");
    pid = child_in("f", work_threads);
    sleep_ms(30);
    freeze("f", 1);
    check(put_pid("a/cgroup.procs", pid) == 0, "move a frozen process out");
    reads("f/cgroup.events", "populated 0\nfrozen 1\n");
    kill(pid, SIGKILL);
    gone(pid, 3000);
    pid = child_in("a", work_spin);
    check(put_pid("f/cgroup.procs", pid) == 0, "move a running one in");
    check(wait_field("f/cgroup.events", "frozen", 1, 3000) && !moves(), "it freezes");
    check(put_pid("a/cgroup.procs", pid) == 0 && moves(), "and out again, it runs");
    check(put_pid("f/cgroup.procs", pid) == 0, "back");
    check(wait_field("f/cgroup.events", "frozen", 1, 3000), "frozen");

    // A tracer can look at it and it stays put.
    check(ptrace(PTRACE_SEIZE, pid, 0, 0) == 0, "PTRACE_SEIZE: %s", strerror(errno));
    check(ptrace(PTRACE_INTERRUPT, pid, 0, 0) == 0, "PTRACE_INTERRUPT: %s", strerror(errno));
    status = gone(pid, 3000);
    check(status != -1 && WIFSTOPPED(status) && status >> 16 == PTRACE_EVENT_STOP, "it stops for its tracer (%#x)", status);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    check(!moves(), "and is frozen after");
    reads("f/cgroup.events", "populated 1\nfrozen 1\n");
    puts_to("f/cgroup.kill", "1", 0);
    gone(pid, 3000);
    freeze("f", 0);

    pid = child_in("f", work_vfork);
    sleep_ms(80);
    freeze("f", 1);
    puts_to("f/cgroup.kill", "1", 0);
    check(killed_by(pid, SIGKILL, 3000), "one that has used vfork");
    freeze("f", 0);

    // A cgroup below is frozen by its own setting or by one above.
    freeze("f/s", 1);
    pid = child_in("f", work_pause);
    reads("f/cgroup.events", "populated 1\nfrozen 0\n");
    freeze("f", 1);
    check(mkdir(in_base("f/n"), 0755) == 0, "mkdir in a frozen cgroup");
    reads("f/n/cgroup.events", "populated 0\nfrozen 1\n");
    freeze("f", 0);
    reads("f/s/cgroup.events", "populated 0\nfrozen 1\n");
    reads("f/n/cgroup.events", "populated 0\nfrozen 0\n");
    freeze("f/s", 0);
    kill(pid, SIGKILL);
    gone(pid, 3000);
    rmdir(in_base("f/n"));
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(120));
    if (!cgroup_setup("cgroup_freeze_kill"))
        return 0;
    static const char *const dirs[] = {"a", "a/s", "k", "k/s", "f", "f/s"};
    for (unsigned i = 0; i < 6; i++)
        check(mkdir(in_base(dirs[i]), 0755) == 0, "mkdir %s", dirs[i]);
    check(pipe(pipe_fds) == 0, "pipe");
    test_rules();
    test_delegation();
    test_kill();
    test_freeze();
    for (unsigned i = 6; i-- > 0;) {
        char events[32];
        snprintf(events, sizeof(events), "%s/cgroup.events", dirs[i]);
        wait_field(events, "populated", 0, 3000);
        check(rmdir(in_base(dirs[i])) == 0, "rmdir %s: %s", dirs[i], strerror(errno));
    }
    cgroup_teardown();
    return finish_suite("cgroup_freeze_kill");
}
