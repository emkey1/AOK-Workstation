// Threaded cgroups: the threads of one process in different cgroups, which share
// what the domain above them has. cgroup.type, what may be moved where, and that
// CPU time, pids and freezing go by where each thread is.
//
// Every answer here is what Linux 6.18 gave (this passes there). Needs root to
// mount cgroup2; skips otherwise.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <sys/syscall.h>
#include "cgroup_common.h"

// The second thread of this process, which does as it is asked.
enum { REST, SPIN, FORK, THREAD, LEAVE };
static volatile int asked, answer;
static volatile pid_t worker_tid;
static volatile unsigned long worker_turns;

static void *nothing(void *arg) {
    return arg;
}

static void *worker(void *arg) {
    (void) arg;
    worker_tid = (pid_t) syscall(SYS_gettid);
    for (;;) {
        int now = asked;
        if (now == SPIN) {
            worker_turns++;
            continue;
        }
        if (now == FORK) {
            answer = (int) fork();
            if (answer == 0)
                work_pause();
        } else if (now == THREAD) {
            pthread_t t;
            answer = pthread_create(&t, NULL, nothing, NULL);
            if (answer == 0)
                pthread_join(t, NULL);
        } else if (now == LEAVE) {
            return NULL;
        }
        if (now != REST)
            asked = REST;
        usleep(1000);
    }
}

static int ask(int what) {
    asked = what;
    while (asked == what)
        usleep(1000);
    return answer;
}

// Where /proc says a task is, below the test's own cgroup.
static const char *place(const char *proc) {
    static char path[PATH_MAX];
    char text[PATH_MAX];
    int fd = open(proc, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof(text) - 1);
    if (fd >= 0)
        close(fd);
    text[n > 0 ? n : 0] = '\0';
    char *at = strstr(text, "0::/cgroup_threaded.");
    at = at != NULL ? strchr(at + 4, '/') : NULL;
    snprintf(path, sizeof(path), "%s", at != NULL ? at : "nowhere");
    path[strcspn(path, "\n")] = '\0';
    return path;
}

static void is_in(const char *who, const char *proc, const char *want) {
    const char *got = place(proc);
    check(strcmp(got, want) == 0, "%s is in %s, want %s", who, got, want);
}

static const char *thread_file(pid_t tid) {
    static char path[64];
    snprintf(path, sizeof(path), "/proc/self/task/%d/cgroup", (int) tid);
    return path;
}

static void lists(const char *rel, pid_t a, pid_t b) {
    char want[64] = "", swapped[64] = "";
    if (a != 0)
        snprintf(want, sizeof(want), "%d\n", (int) a);
    if (b != 0) {
        snprintf(want, sizeof(want), "%d\n%d\n", (int) a, (int) b);
        snprintf(swapped, sizeof(swapped), "%d\n%d\n", (int) b, (int) a);
    }
    const char *got = get(rel);
    check(strcmp(got, want) == 0 || (b != 0 && strcmp(got, swapped) == 0),
          "%s lists \"%s\", want \"%s\"", rel, got, want);
}

static void refuses_read(const char *rel, int err) {
    char want[32];
    snprintf(want, sizeof(want), "errno %d", err);
    reads(rel, want);
}

static int has(const char *rel) {
    return access(in_base(rel), F_OK) == 0;
}

static void moves(const char *rel, pid_t pid, int want) {
    int got = put_pid(rel, pid);
    check(got == want, "move %s to %s: %s, want %s", pid == worker_tid ? "the thread" : "the process", rel,
          strerror(got), strerror(want));
}

static void test_types(void) {
    check(access(in_base("../cgroup.type"), F_OK) != 0, "the root has no type");
    reads("p/cgroup.type", "domain\n");
    puts_to("p/cgroup.type", "domain", EINVAL);
    puts_to("p/cgroup.type", "domain threaded", EINVAL);
    check(has("p/t/cgroup.freeze") && !has("p/t/pids.max"), "p offers nothing yet");
    // Not something p has to offer controllers for.
    puts_to("p/t/cgroup.type", "threaded\n", 0);
    reads("p/cgroup.type", "domain threaded\n");
    reads("p/t/cgroup.type", "threaded\n");
    reads("p/t/c/cgroup.type", "domain invalid\n");
    reads("p/u/cgroup.type", "domain invalid\n");
    puts_to("p/t/cgroup.type", "threaded", 0);
    puts_to("p/t/cgroup.type", "domain", EINVAL);
    puts_to("p/t/c/cgroup.type", "domain", EINVAL);

    puts_to("p/cgroup.subtree_control", "+cpu +pids", 0);
    puts_to("p/cgroup.subtree_control", "+memory", EOPNOTSUPP);
    reads("p/t/cgroup.controllers", "cpu pids\n");
    reads("p/t/pids.max", "max\n");
    check(has("p/t/cpu.max") && !has("p/t/memory.max"), "a threaded cgroup has cpu.max, and no memory.max");
    puts_to("p/t/cgroup.subtree_control", "+memory", ENOENT);
    puts_to("p/t/c/cgroup.subtree_control", "+cpu", ENOENT);
    puts_to("p/t/cgroup.subtree_control", "+pids", 0);
    puts_to("p/t/c/cgroup.subtree_control", "+pids", EOPNOTSUPP);
    puts_to("p/t/cgroup.kill", "1", EOPNOTSUPP);
    refuses_read("p/t/cgroup.procs", EOPNOTSUPP);
    // A cgroup whose own processes compete with its children's is one too.
    reads("q/a/cgroup.type", "domain\n");
    puts_to("q/cgroup.subtree_control", "+memory", 0);
    check(has("q/a/memory.max"), "q/a has memory.max");
    puts_to("q/a/cgroup.type", "threaded", EOPNOTSUPP);
    puts_to("q/cgroup.subtree_control", "-memory", 0);
    pid_t pid = child_in("q/a", work_pause);
    puts_to("q/a/cgroup.type", "threaded", EOPNOTSUPP);
    puts_to("q/b/cgroup.type", "threaded", EOPNOTSUPP);     // a domain is in use beside it
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    pid = child_in("q", work_pause);
    reads("q/cgroup.type", "domain\n");
    puts_to("q/cgroup.subtree_control", "+pids", 0);
    reads("q/cgroup.type", "domain threaded\n");
    reads("q/a/cgroup.type", "domain invalid\n");
    puts_to("q/cgroup.subtree_control", "+memory", EOPNOTSUPP);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    reads("q/cgroup.type", "domain\n");
    reads("q/a/cgroup.type", "domain\n");
    puts_to("q/cgroup.subtree_control", "-pids", 0);
}

// This process from base/me to p, and its worker to p/t.
static void test_moves(void) {
    pid_t me = getpid(), other = worker_tid;
    moves("p/t/cgroup.threads", other, EOPNOTSUPP);     // out of its process's domain
    moves("q/cgroup.threads", me, EOPNOTSUPP);
    moves("p/t/c/cgroup.procs", me, EOPNOTSUPP);
    moves("p/t/c/cgroup.threads", other, EOPNOTSUPP);
    moves("me/cgroup.threads", other, 0);               // where it is
    moves("p/cgroup.procs", other, 0);                  // by any of its threads
    lists("p/cgroup.procs", me, 0);
    lists("p/cgroup.threads", me, other);
    moves("p/t/cgroup.threads", other, 0);
    moves("p/t/c/cgroup.threads", other, EOPNOTSUPP);
    reads("p/t/c/cgroup.type", "domain invalid\n");
    lists("p/t/cgroup.threads", other, 0);
    lists("p/cgroup.threads", me, 0);
    lists("p/cgroup.procs", me, 0);
    refuses_read("p/t/cgroup.procs", EOPNOTSUPP);
    reads("p/t/pids.current", "1\n");
    reads("p/pids.current", "2\n");
    check(field("p/t/cgroup.events", "populated") == 1, "p/t is populated");
    check(rmdir(in_base("p/t")) < 0, "and stays");
    is_in("the thread", thread_file(other), "/p/t");
    is_in("the first thread", thread_file(me), "/p");
    is_in("the process", "/proc/self/cgroup", "/p");

    puts_to("p/t/c/cgroup.type", "threaded", 0);
    moves("p/t/c/cgroup.threads", other, 0);
    reads("p/t/pids.current", "1\n");
    reads("p/t/c/pids.current", "1\n");
    moves("p/t/cgroup.threads", other, 0);

    // The whole of it into a threaded cgroup.
    moves("p/t/c/cgroup.procs", me, 0);
    lists("p/t/c/cgroup.threads", me, other);
    lists("p/cgroup.procs", me, 0);
    lists("p/cgroup.threads", 0, 0);
    is_in("the process", "/proc/self/cgroup", "/p/t/c");
    moves("me/cgroup.procs", me, 0);
    lists("me/cgroup.threads", me, other);
    lists("p/t/c/cgroup.threads", 0, 0);
    lists("p/cgroup.procs", 0, 0);
    check(field("p/cgroup.events", "populated") == 0, "p is empty");
    moves("p/t/cgroup.procs", me, 0);                   // from outside too
    lists("p/t/cgroup.threads", me, other);
    lists("p/cgroup.procs", me, 0);
    moves("p/cgroup.threads", me, 0);
    lists("p/t/cgroup.threads", other, 0);
}

// What starts in a threaded cgroup.
static void test_children(void) {
    char path[64];
    pid_t pid = ask(FORK);
    snprintf(path, sizeof(path), "/proc/%d/cgroup", (int) pid);
    is_in("a child of the thread", path, "/p/t");
    lists("p/cgroup.procs", getpid(), pid);
    lists("p/t/cgroup.threads", worker_tid, pid);
    reads("p/t/pids.current", "2\n");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    reads("p/t/pids.current", "1\n");
    pid = fork();
    if (pid == 0)
        work_pause();
    snprintf(path, sizeof(path), "/proc/%d/cgroup", (int) pid);
    is_in("a child of the first thread", path, "/p");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);

    puts_to("p/t/pids.max", "1", 0);
    check(ask(THREAD) == EAGAIN, "a second thread in p/t is refused");
    pthread_t t;
    int err = pthread_create(&t, NULL, nothing, NULL);
    check(err == 0, "one in p is not: %s", strerror(err));
    if (err == 0)
        pthread_join(t, NULL);
    puts_to("p/t/pids.max", "max", 0);
    check(ask(THREAD) == 0, "nor in p/t without the limit");
}

struct clone3_args_ {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};

static long clone_into(const char *rel, uint64_t flags) {
    int dir = open(in_base(rel), O_RDONLY | O_DIRECTORY);
    struct clone3_args_ args = {
        .flags = 0x200000000ULL | flags, .exit_signal = flags != 0 ? 0 : SIGCHLD, .cgroup = (uint64_t) dir,
    };
    static char stack[16384] __attribute__((aligned(16)));
    if (flags != 0) {
        args.stack = (uint64_t) (uintptr_t) stack;
        args.stack_size = sizeof(stack);
    }
    long pid = syscall(SYS_clone3, &args, sizeof(args));
    if (pid == 0)
        work_pause();
    int err = errno;
    close(dir);
    return pid < 0 ? -err : pid;
}

static void test_clone_into(void) {
    char path[64];
    // (Threads only where they are refused: they have no stack to speak of.)
    uint64_t thread = CLONE_THREAD | CLONE_SIGHAND | CLONE_VM;
    check(clone_into("me", thread) == -EOPNOTSUPP, "no thread into another domain");
    check(clone_into("p/u", 0) == -EOPNOTSUPP, "no process into an invalid domain");
    long pid = clone_into("p/t/c", 0);
    check(pid > 0, "a process into a threaded cgroup: %s", strerror(pid < 0 ? (int) -pid : 0));
    if (pid <= 0)
        return;
    snprintf(path, sizeof(path), "/proc/%ld/cgroup", pid);
    is_in("it", path, "/p/t/c");
    lists("p/cgroup.procs", getpid(), (pid_t) pid);
    kill((pid_t) pid, SIGKILL);
    waitpid((pid_t) pid, NULL, 0);
}

static long usage(const char *rel) {
    return field(rel, "usage_usec");
}

static void test_cpu(void) {
    moves("p/t/c/cgroup.threads", worker_tid, 0);
    long t = usage("p/t/cpu.stat"), c = usage("p/t/c/cpu.stat"), p = usage("p/cpu.stat");
    asked = SPIN;
    sleep_ms(300);
    moves("p/t/cgroup.threads", worker_tid, 0);     // what it used stays behind
    long c_then = usage("p/t/c/cpu.stat");
    sleep_ms(300);
    long c_more = usage("p/t/c/cpu.stat") - c, t_more = usage("p/t/cpu.stat") - t, p_more = usage("p/cpu.stat") - p;
    check(c_more > 60000 && c_more - (c_then - c) < 30000, "c is charged while the thread is there: %ld us", c_more);
    check(t_more > c_more + 60000, "t is charged for both: %ld us", t_more);
    check(p_more >= t_more, "and p for it all: %ld us", p_more);

    // Held to a tenth of a CPU, with this thread beside it left alone.
    puts_to("p/t/cpu.max", "10000 100000", 0);
    sleep_ms(200);
    t = usage("p/t/cpu.stat");
    long start = now_ms(), turns = 0;
    struct timespec a, b;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &a);
    while (now_ms() < start + 1000)
        turns++;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &b);
    t_more = usage("p/t/cpu.stat") - t;
    long mine = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    check(t_more > 30000 && t_more < 250000, "the thread has %ld us in a second", t_more);
    // Against the other's, as a busy machine gives this one less than it asks for.
    check(mine > 2 * (t_more / 1000), "this one has %ld ms", mine);
    check(field("p/t/cpu.stat", "nr_throttled") > 0, "p/t was held");
    puts_to("p/t/cpu.max", "max", 0);
}

static void test_freeze(void) {
    check(asked == SPIN, "the thread is spinning");
    puts_to("p/t/cgroup.freeze", "1", 0);
    check(wait_field("p/t/cgroup.events", "frozen", 1, 5000), "p/t is frozen");
    check(field("p/cgroup.events", "frozen") == 0, "p is not");
    unsigned long was = worker_turns;
    sleep_ms(100);                                  // (which this thread can)
    check(worker_turns == was, "the thread stands still");
    moves("p/cgroup.threads", worker_tid, 0);       // moved out, it goes on
    sleep_ms(100);
    check(worker_turns != was, "and goes on where that is not set");
    moves("p/t/cgroup.threads", worker_tid, 0);
    check(wait_field("p/t/cgroup.events", "frozen", 1, 5000), "p/t is frozen again");
    puts_to("p/t/cgroup.freeze", "0", 0);
    was = worker_turns;
    sleep_ms(100);
    check(worker_turns != was, "the thread goes on");
    asked = REST;
}

static void *exec_there(void *arg) {
    if (put_pid("p/t/cgroup.threads", (pid_t) syscall(SYS_gettid)) == 0)
        execl("/proc/self/exe", "cgroup_threaded", "exec-child", (char *) NULL);
    return arg;
}

// The thread that calls execve becomes the process, and stays where it was.
static void test_exec(void) {
    int out[2];
    char c = 0, path[64];
    pipe(out);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(out[1], 200);
        pthread_t t;
        pthread_create(&t, NULL, exec_there, NULL);
        pthread_join(t, NULL);
        _exit(1);
    }
    close(out[1]);
    check(read(out[0], &c, 1) == 1 && c == 'x', "a thread in p/t calls execve");
    snprintf(path, sizeof(path), "/proc/%d/cgroup", (int) pid);
    is_in("the process then", path, "/p/t");
    lists("p/cgroup.procs", getpid(), pid);
    lists("p/t/cgroup.threads", worker_tid, pid);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    close(out[0]);
}

static void test_ends(pthread_t thread) {
    int seen = watch("p/t/cgroup.events");
    watched(seen, 0);
    asked = LEAVE;
    pthread_join(thread, NULL);
    check(wait_field("p/t/cgroup.events", "populated", 0, 5000), "p/t is empty once the thread has ended");
    check(watched(seen, 2000), "and says so");
    close(seen);
    check(field("p/cgroup.events", "populated") == 1, "p is not");
    lists("p/t/cgroup.threads", 0, 0);
    moves("me/cgroup.procs", getpid(), 0);

    // A process ended by the cgroup.kill of the domain, from a threaded one.
    pid_t pid = child_in("p/t", work_pause);
    puts_to("p/cgroup.kill", "1", 0);
    check(killed_by(pid, SIGKILL, 5000), "p's cgroup.kill reaches p/t");

    check(rmdir(in_base("p/t/c")) == 0 && rmdir(in_base("p/t")) == 0, "rmdir p/t: %s", strerror(errno));
    reads("p/cgroup.type", "domain\n");
    reads("p/u/cgroup.type", "domain\n");
    check(rmdir(in_base("p/u")) == 0 && rmdir(in_base("p")) == 0, "rmdir p: %s", strerror(errno));
    check(rmdir(in_base("q/a")) == 0 && rmdir(in_base("q/b")) == 0 && rmdir(in_base("q")) == 0, "rmdir q: %s",
          strerror(errno));
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "exec-child") == 0) {
        write(200, "x", 1);
        close(200);
        work_pause();
    }
    test_init(argc, argv);
    alarm(test_watchdog_secs(120));
    if (!cgroup_setup("cgroup_threaded"))
        return 0;
    static const char *const names[] = {"cpu", "memory", "pids"};
    int had[3];
    for (int i = 0; i < 3; i++) {
        char on[16];
        had[i] = strstr(get("../cgroup.subtree_control"), names[i]) != NULL;
        snprintf(on, sizeof(on), "+%s", names[i]);
        puts_to("../cgroup.subtree_control", on, 0);
    }
    puts_to("cgroup.subtree_control", "+cpu +memory +pids", 0);
    static const char *const dirs[] = {"p", "p/t", "p/t/c", "p/u", "q", "q/a", "q/b"};
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        check(mkdir(in_base(dirs[i]), 0755) == 0, "mkdir %s", dirs[i]);
    test_types();
    pthread_t thread;
    pthread_create(&thread, NULL, worker, NULL);
    while (worker_tid == 0)
        usleep(1000);
    test_moves();
    test_children();
    test_clone_into();
    test_cpu();
    test_freeze();
    test_exec();
    test_ends(thread);
    puts_to("cgroup.subtree_control", "-cpu -memory -pids", 0);
    for (int i = 0; i < 3; i++) {
        char off[16];
        snprintf(off, sizeof(off), "-%s", names[i]);
        if (!had[i])
            puts_to("../cgroup.subtree_control", off, 0);   // as it was found
    }
    cgroup_teardown();
    return finish_suite("cgroup_threaded");
}
