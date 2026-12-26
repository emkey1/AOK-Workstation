// pids.max: how many tasks a cgroup may have, what counts as one, and who is
// told when a fork is refused.
//
// AOK's cgroup2 took "+pids" and then had no files for it, so systemd's TasksMax=
// and a container's --pids-limit limited nothing. Every answer here is what Linux
// 6.18 gave (this passes there). Needs root to mount cgroup2; skips otherwise.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <sys/syscall.h>
#include "cgroup_common.h"

#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x1000
#endif

// The parent says "go on" by raising shared[0] to the step.
static void await_step(unsigned long step) {
    while (shared[0] < step)
        sleep_ms(1);
}

static int wait_reads(const char *rel, const char *want, unsigned ms) {
    for (long end = now_ms() + ms; strcmp(get(rel), want) != 0; sleep_ms(2))
        if (now_ms() > end)
            return 0;
    return 1;
}

static void becomes(const char *rel, const char *want) {
    check(wait_reads(rel, want, 5000), "%s becomes \"%s\", and is \"%s\"", rel, want, get(rel));
}

static void test_files(void) {
    static const char *const names[] = {"pids.max", "pids.current", "pids.peak", "pids.events", "pids.events.local"};
    struct stat st;
    mkdir(in_base("t"), 0755);
    for (unsigned i = 0; i < 5; i++) {
        char rel[64];
        snprintf(rel, sizeof(rel), "t/%s", names[i]);
        check(stat(in_base(rel), &st) < 0 && errno == ENOENT, "no %s before +pids", rel);
        snprintf(rel, sizeof(rel), "../%s", names[i]);
        check(stat(in_base(rel), &st) < 0 && errno == ENOENT, "none in the root cgroup");
    }
    puts_to("cgroup.subtree_control", "+pids", 0);
    for (unsigned i = 0; i < 5; i++) {
        char rel[64];
        snprintf(rel, sizeof(rel), "t/%s", names[i]);
        int there = stat(in_base(rel), &st) == 0;
        check(there && (st.st_mode & 07777) == (i == 0 ? 0644 : 0444), "%s, mode %o", rel, st.st_mode);
        if (i != 0)
            puts_to(rel, "0", EINVAL);
    }
    reads("t/pids.max", "max\n");
    reads("t/pids.current", "0\n");
    reads("t/pids.peak", "0\n");
    reads("t/pids.events", "max 0\n");
    reads("t/pids.events.local", "max 0\n");
    // The test's own cgroup has the test in it already.
    reads("me/pids.current", "1\n");
    reads("me/pids.peak", "1\n");
    // Counted in its own before it is taken from the one above.
    reads("pids.current", "1\n");
    reads("pids.peak", "2\n");
}

static void test_values(void) {
    static const struct { const char *in; int err; const char *out; } w[] = {
        {"0", 0, "0\n"}, {"1\n", 0, "1\n"}, {"-1", EINVAL, "1\n"}, {"max\n", 0, "max\n"}, {" 7 \n", 0, "7\n"},
        {" max ", 0, "max\n"}, {"MAX", EINVAL, "max\n"}, {"4194304", 0, "4194304\n"},
        {"4194305", EINVAL, "4194304\n"}, {"0x10", 0, "16\n"}, {"010", 0, "8\n"}, {"+3", 0, "3\n"},
        {"5k", EINVAL, "3\n"}, {"\n", EINVAL, "3\n"}, {"5 6", EINVAL, "3\n"},
        {"9223372036854775807", EINVAL, "3\n"}, {"9223372036854775808", ERANGE, "3\n"},
        {"-99999999999999999999", ERANGE, "3\n"}, {"99999999999999999999", ERANGE, "3\n"}, {"max", 0, "max\n"},
    };
    for (unsigned i = 0; i < sizeof(w) / sizeof(w[0]); i++) {
        puts_to("t/pids.max", w[i].in, w[i].err);
        reads("t/pids.max", w[i].out);
    }
}

static void *thread_waits(void *arg) {
    await_step((unsigned long) arg);
    return NULL;
}

// Forks and threads against a limit of 3. The answers go to shared[], 10 up.
static void work_limit(void) {
    pthread_t threads[3];
    await_step(1);
    pid_t kids[3];
    for (int i = 0; i < 3; i++) {
        errno = 0;
        kids[i] = fork();
        if (kids[i] == 0) {
            await_step(2);
            _exit(0);
        }
        shared[10 + i] = kids[i] > 0 ? 0 : (unsigned long) errno;
    }
    shared[1] = 1;
    await_step(3);
    shared[13] = (unsigned long) pthread_create(&threads[0], NULL, thread_waits, (void *) 5);
    pid_t pid = vfork();
    if (pid == 0)
        _exit(0);
    shared[14] = pid > 0 ? 0 : (unsigned long) errno;
    shared[1] = 2;
    await_step(4);
    // The two that ended are not gone until they are waited for.
    waitpid(kids[0], NULL, 0);
    waitpid(kids[1], NULL, 0);
    for (int i = 0; i < 3; i++)
        shared[15 + i] = (unsigned long) pthread_create(&threads[i], NULL, thread_waits, (void *) 5);
    shared[1] = 3;
    await_step(5);
    pthread_join(threads[0], NULL);
    pthread_join(threads[1], NULL);
    shared[1] = 4;
    await_step(6);
}

static void test_limit(void) {
    memset((void *) shared, 0, 4096);
    puts_to("t/pids.max", "3", 0);
    int events = watch("t/pids.events"), local = watch("t/pids.events.local"), above = watch("me/pids.events");
    pid_t pid = child_in("t", work_limit);
    reads("t/pids.current", "1\n");
    shared[0] = 1;
    check(wait_shared(1, 1, 5000), "it forked");
    check(shared[10] == 0 && shared[11] == 0 && shared[12] == EAGAIN,
          "three forks under a limit of 3: %lu %lu %lu, want 0 0 EAGAIN", shared[10], shared[11], shared[12]);
    reads("t/pids.current", "3\n");
    reads("t/pids.events", "max 1\n");
    reads("t/pids.events.local", "max 1\n");
    check(watched(events, 2000), "inotify tells of pids.events");
    check(watched(local, 2000), "and of pids.events.local");
    shared[0] = 2;
    sleep_ms(100);
    reads("t/pids.current", "3\n");     // zombies
    shared[0] = 3;
    check(wait_shared(1, 2, 5000), "it tried a thread and a vfork");
    check(shared[13] == EAGAIN && shared[14] == EAGAIN,
          "with zombies up to the limit: thread %lu, vfork %lu, want EAGAIN", shared[13], shared[14]);
    reads("t/pids.events", "max 3\n");
    shared[0] = 4;
    check(wait_shared(1, 3, 5000), "it reaped them and made threads");
    check(shared[15] == 0 && shared[16] == 0 && shared[17] == EAGAIN,
          "three threads: %lu %lu %lu, want 0 0 EAGAIN", shared[15], shared[16], shared[17]);
    reads("t/pids.current", "3\n");
    reads("t/pids.peak", "3\n");
    shared[0] = 5;
    check(wait_shared(1, 4, 5000), "they ended");
    becomes("t/pids.current", "1\n");
    reads("t/pids.peak", "3\n");
    // Under what is there already: nothing is killed for it, but no more start.
    puts_to("t/pids.max", "0", 0);
    reads("t/pids.current", "1\n");
    check(gone(pid, 50) == -1, "a limit under what is running kills nothing");
    shared[0] = 6;
    check(gone(pid, 5000) == 0, "it ends");
    reads("t/pids.current", "0\n");
    check(!watched(above, 0), "and nothing was said to a cgroup beside it");
    close(events);
    close(local);
    close(above);
}

static void work_fork_once(void) {
    pid_t pid = fork();
    if (pid == 0)
        _exit(0);
    if (pid < 0)
        _exit(errno == EAGAIN ? 11 : 12);
    waitpid(pid, NULL, 0);
    _exit(0);
}

static int fork_once(const char *cg) {
    int status = gone(child_in(cg, work_fork_once), 5000);
    return status != -1 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// The limit of a cgroup is its descendants' too. The refusal is an event of the
// one whose limit it was, and of those above that one; not of the one that forked.
static void test_above(void) {
    puts_to("t/cgroup.subtree_control", "+pids", 0);
    puts_to("t/pids.max", "max", 0);
    mkdir(in_base("t/a"), 0755);
    mkdir(in_base("t/a/b"), 0755);
    puts_to("t/a/cgroup.subtree_control", "+pids", 0);
    long before = field("t/pids.events", "max");
    puts_to("t/a/pids.max", "1", 0);
    int below = watch("t/a/b/pids.events"), top = watch("t/pids.events"), top_local = watch("t/pids.events.local");
    check(fork_once("t/a/b") == 11, "a limit one up refuses the fork");
    reads("t/a/b/pids.events", "max 0\n");
    reads("t/a/b/pids.events.local", "max 0\n");
    reads("t/a/pids.events", "max 1\n");
    reads("t/a/pids.events.local", "max 1\n");
    check(field("t/pids.events", "max") == before + 1, "and it is an event above");
    check(watched(top, 2000), "which inotify tells of");
    check(!watched(top_local, 20) && !watched(below, 0), "but not of those it is not in");
    // Counted on the way up before the one above refused.
    reads("t/a/b/pids.peak", "2\n");
    reads("t/a/pids.peak", "1\n");
    reads("t/a/b/pids.current", "0\n");
    reads("t/a/pids.current", "0\n");
    puts_to("t/a/pids.max", "2", 0);
    check(fork_once("t/a/b") == 0, "room for one more is enough");

    // poll(2) says so as well, to a reader of the file.
    puts_to("t/a/pids.max", "1", 0);
    int fd = open(in_base("t/a/pids.events"), O_RDONLY);
    char text[64];
    struct pollfd p = {.fd = fd, .events = POLLPRI};
    read(fd, text, sizeof(text));
    check(poll(&p, 1, 0) == 0, "no news of a file just read");
    check(fork_once("t/a/b") == 11, "refused again");
    check(poll(&p, 1, 2000) == 1 && (p.revents & POLLPRI), "poll tells of it: %#x", p.revents);
    close(fd);
    close(below);
    close(top);
    close(top_local);
}

static void work_leader_leaves(void) {
    pthread_t thread;
    pthread_create(&thread, NULL, thread_waits, (void *) 1);
    pthread_exit(NULL);
}

// Moving is not refused, and takes the live threads and no others.
static void test_move(void) {
    memset((void *) shared, 0, 4096);
    puts_to("t/a/pids.max", "max", 0);
    puts_to("t/a/b/pids.max", "0", 0);
    mkdir(in_base("m"), 0755);
    puts_to("m/cgroup.subtree_control", "+pids", 0);
    mkdir(in_base("m/1"), 0755);
    mkdir(in_base("m/2"), 0755);
    pid_t pid = child_in("m/1", work_pause);
    reads("m/pids.peak", "1\n");
    put_pid("m/2/cgroup.procs", pid);
    reads("m/pids.current", "1\n");
    reads("m/pids.peak", "2\n");         // in both for a moment
    reads("m/1/pids.current", "0\n");
    reads("m/2/pids.current", "1\n");
    put_pid("me/cgroup.procs", pid);
    check(rmdir(in_base("m/1")) == 0 && rmdir(in_base("m/2")) == 0 && rmdir(in_base("m")) == 0, "rmdir m");
    reads("me/pids.current", "2\n");
    long before = field("t/a/b/pids.events", "max");
    check(put_pid("t/a/b/cgroup.procs", pid) == 0, "moving into a full cgroup is allowed");
    reads("t/a/b/pids.current", "1\n");
    reads("t/a/pids.current", "1\n");
    reads("t/pids.current", "1\n");
    reads("me/pids.current", "1\n");
    check(field("t/a/b/pids.events", "max") == before, "and is no event");
    kill(pid, SIGKILL);
    siginfo_t info;
    waitid(P_PID, (id_t) pid, &info, WEXITED | WNOWAIT);
    // Dead and not reaped: the cgroup is empty, and can go, but it counts.
    reads("t/a/b/cgroup.events", "populated 0\nfrozen 0\n");
    reads("t/a/b/cgroup.procs", "");
    reads("t/a/b/pids.current", "1\n");
    check(put_pid("me/cgroup.procs", pid) == 0, "moving a zombie: %s", strerror(errno));
    reads("t/a/b/pids.current", "1\n");
    reads("me/pids.current", "1\n");
    puts_to("t/a/cgroup.subtree_control", "-pids", 0);
    check(rmdir(in_base("t/a/b")) == 0, "rmdir of a cgroup with a zombie: %s", strerror(errno));
    reads("t/a/pids.current", "1\n");
    reads("t/pids.current", "1\n");
    waitpid(pid, NULL, 0);
    reads("t/a/pids.current", "0\n");
    reads("t/pids.current", "0\n");

    // A leader that has left its threads behind stays where it was.
    pid = child_in("t/a", work_leader_leaves);
    becomes("t/a/pids.current", "2\n");
    for (int i = 0; i < 1000 && state_of(pid) != 'Z'; i++)
        sleep_ms(1);
    check(put_pid("me/cgroup.procs", pid) == 0, "move what is left of a process");
    reads("t/a/pids.current", "1\n");
    reads("me/pids.current", "2\n");
    shared[0] = 1;
    check(gone(pid, 5000) == 0, "it ends");
    reads("t/a/pids.current", "0\n");
    reads("me/pids.current", "1\n");
}

static void *thread_execs(void *arg) {
    execl("/proc/self/exe", "cgroup_pids", "exec-child", (char *) NULL);
    return arg;
}

static void work_exec(void) {
    pthread_t thread;
    for (int i = 0; i < 3; i++)
        pthread_create(&thread, NULL, thread_waits, (void *) 9);
    pthread_create(&thread, NULL, thread_execs, NULL);
    work_pause();
}

static void work_bad_clone(void) {
    // Refused after it was counted: nowhere to put the pidfd.
    long got = syscall(SYS_clone, CLONE_PIDFD | SIGCHLD, 0, (void *) 8, 0, 0);
    if (got == 0)
        _exit(0);
    shared[20] = got < 0 ? (unsigned long) errno : 0;
    shared[1] = 1;
    await_step(1);
}

static void test_given_back(void) {
    memset((void *) shared, 0, 4096);
    int out[2];
    char c;
    pipe(out);
    dup2(out[1], 200);
    close(out[1]);
    pid_t pid = child_in("t/a", work_exec);
    close(200);
    // exec-child writes one byte once it is running.
    check(read(out[0], &c, 1) == 1, "a thread's exec works");
    becomes("t/a/pids.current", "1\n");
    kill(pid, SIGKILL);
    gone(pid, 5000);
    reads("t/a/pids.current", "0\n");
    close(out[0]);

    pid = child_in("t/a", work_bad_clone);
    check(wait_shared(1, 1, 5000) && shared[20] == EFAULT, "clone with a bad pidfd pointer: %lu", shared[20]);
    becomes("t/a/pids.current", "1\n");
    shared[0] = 1;
    check(gone(pid, 5000) == 0, "it ends");
    reads("t/a/pids.current", "0\n");
}

// Room for one more than the eight that fork, so two at once is one too many.
#define STORM_LIMIT 9
static void *storm_thread(void *arg) {
    return arg;
}

// Children there are now, shared[32], and the most there were, shared[33]. Each is
// counted from after it was made until before it is reaped, so never one too many.
static void one_more(void) {
    unsigned long n = __sync_add_and_fetch(&shared[32], 1), most;
    while ((most = shared[33]) < n && !__sync_bool_compare_and_swap(&shared[33], most, n))
        ;
}

static void one_fewer(void) {
    __sync_sub_and_fetch(&shared[32], 1);
}

static void work_storm(void) {
    unsigned long refused = 0, made = 0;
    while (shared[0] == 0) {
        pthread_t thread;
        pid_t pid = fork();
        if (pid == 0)
            _exit(0);
        if (pid > 0) {
            one_more();
            sleep_ms(1);
            one_fewer();
            waitpid(pid, NULL, 0);
        }
        if (pthread_create(&thread, NULL, storm_thread, NULL) == 0)
            pthread_join(thread, NULL);
        pid > 0 ? made++ : refused++;
    }
    __sync_fetch_and_add(&shared[30], made);
    __sync_fetch_and_add(&shared[31], refused);
}

// Many at once, moving about meanwhile: never over, and nothing left at the end.
static void test_storm(void) {
    memset((void *) shared, 0, 4096);
    mkdir(in_base("t/c"), 0755);
    puts_to("t/pids.max", "max", 0);
    pid_t pids[8];
    for (int i = 0; i < 8; i++)
        pids[i] = child_in("t/a", work_storm);
    char limit[16];
    snprintf(limit, sizeof(limit), "%d", STORM_LIMIT);
    puts_to("t/pids.max", limit, 0);
    sleep_ms(50);   // what was under way when it was set
    shared[33] = 0;
    // (pids.current itself reads one over now and then on Linux: the one being
    // moved is in both for a moment.)
    for (long end = now_ms() + 1500, i = 0; now_ms() < end; i++) {
        get("t/pids.current");
        put_pid(i & 8 ? "t/a/cgroup.procs" : "t/c/cgroup.procs", pids[i % 8]);
    }
    shared[0] = 1;
    int ended = 0;
    for (int i = 0; i < 8; i++)
        ended += gone(pids[i], 10000) == 0;
    check(ended == 8, "%d of 8 end", ended);
    check(shared[33] == 1, "never more than the one there is room for: %lu", shared[33]);
    check(shared[30] > 10 && shared[31] > 0, "%lu forks made, %lu refused", shared[30], shared[31]);
    becomes("t/pids.current", "0\n");
    reads("t/a/pids.current", "0\n");
    reads("t/c/pids.current", "0\n");
    check(rmdir(in_base("t/c")) == 0, "rmdir t/c: %s", strerror(errno));
}

// Its settings and counts go with the controller.
static void test_off_and_on(void) {
    puts_to("t/a/pids.max", "9", 0);
    pid_t pid = child_in("t/a", work_pause), dead = child_in("t/a", work_pause);
    kill(dead, SIGKILL);
    siginfo_t info;
    waitid(P_PID, (id_t) dead, &info, WEXITED | WNOWAIT);
    reads("t/a/pids.current", "2\n");
    puts_to("t/cgroup.subtree_control", "-pids", 0);
    check(access(in_base("t/a/pids.max"), F_OK) != 0, "no files without the controller");
    reads("t/pids.current", "2\n");
    puts_to("t/cgroup.subtree_control", "+pids", 0);
    reads("t/a/pids.max", "max\n");
    reads("t/a/pids.events", "max 0\n");
    reads("t/a/pids.events.local", "max 0\n");
    reads("t/a/pids.current", "1\n");       // a zombie is not counted afresh
    reads("t/a/pids.peak", "1\n");
    reads("t/pids.current", "2\n");
    waitpid(dead, NULL, 0);
    reads("t/a/pids.current", "1\n");
    reads("t/pids.current", "1\n");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    reads("t/a/pids.current", "0\n");
    reads("t/pids.current", "0\n");
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "exec-child") == 0) {
        write(200, "x", 1);
        close(200);
        work_pause();
    }
    test_init(argc, argv);
    alarm(test_watchdog_secs(120));
    if (!cgroup_setup("cgroup_pids"))
        return 0;
    int had = strstr(get("../cgroup.subtree_control"), "pids") != NULL;
    puts_to("../cgroup.subtree_control", "+pids", 0);
    test_files();
    test_values();
    test_limit();
    test_above();
    test_move();
    test_given_back();
    test_storm();
    test_off_and_on();
    check(rmdir(in_base("t/a")) == 0 && rmdir(in_base("t")) == 0, "rmdir: %s", strerror(errno));
    puts_to("cgroup.subtree_control", "-pids", 0);
    if (!had)
        puts_to("../cgroup.subtree_control", "-pids", 0);  // as it was found
    cgroup_teardown();
    return finish_suite("cgroup_pids");
}
