// cpu.max: a cgroup gets its quota of CPU time in every period and no more, what
// cpu.stat says about it, and cgroup.max.descendants and cgroup.max.depth.
//
// AOK's cgroup2 took "+cpu" and then had no files for it, so systemd's CPUQuota=
// and a container's --cpus limited nothing. Every answer here is what Linux 6.18
// gave (this passes there). Needs root to mount cgroup2; skips otherwise.
#define _GNU_SOURCE
#include <sched.h>
#include "cgroup_common.h"

// Counts what it does in shared[0]: a held task's stands still.
static void work_spin(void) {
    for (;;)
        shared[0]++;
}

static void work_two_spin(void) {
    if (fork() < 0)
        _exit(91);
    work_spin();
}

static int there(const char *rel) {
    struct stat st;
    return stat(in_base(rel), &st) == 0;
}

static void test_files(void) {
    check(!there("c/cpu.max") && !there("c/cpu.max.burst"), "no cpu.max before +cpu");
    check(there("c/cpu.stat") && field("c/cpu.stat", "usage_usec") == 0, "but cpu.stat, with nothing used");
    check(field("c/cpu.stat", "nr_periods") == -1, "and no periods in it");
    check(there("../cpu.stat") && field("../cpu.stat", "usage_usec") > 0, "the root cgroup has cpu.stat");
    check(!there("../cpu.max"), "and no cpu.max");
    puts_to("cgroup.subtree_control", "+cpu", 0);
    reads("c/cpu.max", "max 100000\n");
    reads("c/cpu.max.burst", "0\n");
    check(field("c/cpu.stat", "nr_periods") == 0 && field("c/cpu.stat", "nr_throttled") == 0 &&
          field("c/cpu.stat", "throttled_usec") == 0, "cpu.stat has periods now: %s", get("c/cpu.stat"));
}

static void test_values(void) {
    static const struct { const char *in; int err; const char *out; } w[] = {
        {"50000", 0, "50000 100000\n"}, {"20000 50000\n", 0, "20000 50000\n"}, {"30000", 0, "30000 50000\n"},
        {"max", 0, "max 50000\n"}, {"max 100000", 0, "max 100000\n"}, {"  40000\t100000 \n", 0, "40000 100000\n"},
        {"200000 100000", 0, "200000 100000\n"}, {"50000 abc", 0, "50000 100000\n"},
        {"20000 100000 5", 0, "20000 100000\n"}, {"999", EINVAL, "20000 100000\n"},
        {"1000 1000", 0, "1000 1000\n"}, {"5000 999", EINVAL, "1000 1000\n"}, {"5000 1000001", EINVAL, "1000 1000\n"},
        {"5000 1000000", 0, "5000 1000000\n"}, {"abc", EINVAL, "5000 1000000\n"}, {"-1", EINVAL, "5000 1000000\n"},
        {"0", EINVAL, "5000 1000000\n"}, {"max 100000", 0, "max 100000\n"},
    };
    static const struct { const char *in; int fails; const char *out; } b[] = {
        {"1000", 0, "1000\n"}, {"20000", 0, "20000\n"}, {"20001", 1, "20000\n"}, {"max", 1, "20000\n"},
        {"-1", 1, "20000\n"}, {"5 6", 1, "20000\n"}, {"abc", 1, "20000\n"},
    };
    for (unsigned i = 0; i < sizeof(w) / sizeof(w[0]); i++) {
        puts_to("c/cpu.max", w[i].in, w[i].err);
        reads("c/cpu.max", w[i].out);
    }
    puts_to("c/cpu.max", "20000 100000", 0);
    for (unsigned i = 0; i < sizeof(b) / sizeof(b[0]); i++) {
        int err = put("c/cpu.max.burst", b[i].in);
        check((err != 0) == b[i].fails, "write \"%s\" to cpu.max.burst: %s", b[i].in, strerror(err));
        reads("c/cpu.max.burst", b[i].out);
    }
    puts_to("c/cpu.max", "10000", EINVAL);  // less than the burst
    puts_to("c/cpu.max.burst", "0", 0);
    puts_to("c/cpu.max", "max 100000", 0);
}

// cpu.weight and cpu.weight.nice are one setting. (Whether it divides the time is
// not asked: on AOK the host does that, and this is kept only.)
static void test_weight(void) {
    static const struct { const char *file, *in; int err; const char *weight, *nice; } w[] = {
        {"cpu.weight", "200\n", 0, "200\n", "-3\n"}, {"cpu.weight", "79", 0, "79\n", "1\n"},
        {"cpu.weight", "0", ERANGE, "79\n", "1\n"}, {"cpu.weight", "10001", ERANGE, "79\n", "1\n"},
        {"cpu.weight", "abc", EINVAL, "79\n", "1\n"}, {"cpu.weight", "-1", EINVAL, "79\n", "1\n"},
        {"cpu.weight", "1", 0, "1\n", "19\n"}, {"cpu.weight", "10000", 0, "10000\n", "-20\n"},
        {"cpu.weight.nice", "5", 0, "33\n", "5\n"}, {"cpu.weight.nice", "-20", 0, "8668\n", "-20\n"},
        {"cpu.weight.nice", "19", 0, "1\n", "19\n"}, {"cpu.weight.nice", "20", ERANGE, "1\n", "19\n"},
        {"cpu.weight.nice", "-21", ERANGE, "1\n", "19\n"}, {"cpu.weight.nice", "x", EINVAL, "1\n", "19\n"},
        {"cpu.weight", "300", 0, "300\n", "-5\n"},
    };
    check(!there("../cpu.weight"), "the root cgroup has no cpu.weight");
    reads("c/cpu.weight", "100\n");
    reads("c/cpu.weight.nice", "0\n");
    for (unsigned i = 0; i < sizeof(w) / sizeof(w[0]); i++) {
        char path[64];
        snprintf(path, sizeof(path), "c/%s", w[i].file);
        puts_to(path, w[i].in, w[i].err);
        reads("c/cpu.weight", w[i].weight);
        reads("c/cpu.weight.nice", w[i].nice);
    }
    puts_to("cgroup.subtree_control", "-cpu", 0);
    check(!there("c/cpu.weight"), "no cpu.weight after -cpu");
    puts_to("cgroup.subtree_control", "+cpu", 0);
    reads("c/cpu.weight", "100\n");
}

// What `cg` uses in `ms` of a program that would use all it can get, in percent
// of one CPU.
static long share(const char *cg, unsigned ms) {
    char stat[64];
    snprintf(stat, sizeof(stat), "%s/cpu.stat", cg);
    long used = field(stat, "usage_usec"), began = now_ms();
    sleep_ms(ms);
    used = field(stat, "usage_usec") - used;
    long took = now_ms() - began;
    return used / 10 / (took > 0 ? took : 1);
}

static void test_quota(void) {
    pid_t pid = child_in("c/d", work_spin);
    long free_run = share("c", 500);
    check(free_run > 20, "no limit: %ld%% of a CPU", free_run);
    puts_to("c/cpu.max", "10000 100000", 0);
    sleep_ms(300);
    long held = share("c", 2000);
    check(held >= 4 && held <= 16, "a quota of 10%% above it: %ld%%", held);
    // A throttle counts at once, a period when it ends, and these are two reads.
    long periods = field("c/cpu.stat", "nr_periods"), throttled = field("c/cpu.stat", "nr_throttled");
    check(periods >= 10 && throttled >= 8 && throttled <= periods + 2, "%ld periods, throttled in %ld", periods, throttled);
    check(field("c/cpu.stat", "throttled_usec") > 500000, "throttled for %ld us", field("c/cpu.stat", "throttled_usec"));
    check(field("c/d/cpu.stat", "nr_periods") == -1, "the one below has no controller, and no periods");
    long below = field("c/d/cpu.stat", "usage_usec");
    check(field("c/cpu.stat", "usage_usec") >= below, "what is used below counts above");

    puts_to("c/cpu.max", "max", 0);
    long after = share("c", 500);
    check(after > 20, "the quota lifted: %ld%%", after);

    // Held for most of a second: SIGKILL does not wait for it.
    puts_to("c/cpu.max", "1000 1000000", 0);
    sleep_ms(300);
    unsigned long at = shared[0];
    sleep_ms(200);
    check(shared[0] == at, "held, it does nothing");
    kill(pid, SIGKILL);
    check(killed_by(pid, SIGKILL, 400), "and SIGKILL ends it at once");
    puts_to("c/cpu.max", "max 100000", 0);
}

// Two at it share one quota, and one that moves in is held to it.
static void test_shared(void) {
    puts_to("c/cpu.max", "20000 100000", 0);
    pid_t pid = child_in("c/d", work_two_spin);
    sleep_ms(300);
    long both = share("c", 2000);
    check(both >= 9 && both <= 30, "two under a quota of 20%%: %ld%%", both);
    pid_t late = child_in("me", work_spin);
    put_pid("c/cgroup.procs", late);
    sleep_ms(300);
    both = share("c", 1500);
    check(both >= 9 && both <= 32, "and a third that moved in: %ld%%", both);
    put_pid("me/cgroup.procs", late);
    long out = share("me", 500);
    check(out > 20, "moved out, it runs free: %ld%%", out);
    kill(late, SIGKILL);
    waitpid(late, NULL, 0);
    puts_to("c/cgroup.kill", "1", 0);
    waitpid(pid, NULL, 0);
    check(wait_field("c/cgroup.events", "populated", 0, 5000), "all gone");
}

// What a program that ended or left has used stays with the cgroup it used it in.
static void test_kept(void) {
    long before = field("c/cpu.stat", "usage_usec");
    pid_t pid = child_in("c", work_spin);
    sleep_ms(300);
    put_pid("me/cgroup.procs", pid);
    long left = field("c/cpu.stat", "usage_usec");
    check(left - before > 30000, "it left %ld us behind", left - before);
    sleep_ms(200);
    check(field("c/cpu.stat", "usage_usec") == left, "and no more once it was gone");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    puts_to("c/cpu.max", "20000 100000", 0);
    puts_to("cgroup.subtree_control", "-cpu", 0);
    puts_to("cgroup.subtree_control", "+cpu", 0);
    reads("c/cpu.max", "max 100000\n");
    check(field("c/cpu.stat", "nr_periods") == 0 && field("c/cpu.stat", "usage_usec") == left,
          "-cpu and +cpu forget the quota and the periods, not the time used");
}

static void makes(const char *rel, int want) {
    int err = mkdir(in_base(rel), 0755) == 0 ? 0 : errno;
    check(err == want, "mkdir %s: %s, want %s", rel, strerror(err), strerror(want));
}

static void test_tree(void) {
    static const struct { const char *in; int fails; const char *out; } w[] = {
        {"0", 0, "0\n"}, {" 5 \n", 0, "5\n"}, {"max", 0, "max\n"}, {"-1", 1, "max\n"}, {"abc", 1, "max\n"},
        {"1 2", 1, "max\n"}, {"2147483648", 1, "max\n"}, {"2147483647", 0, "max\n"},
    };
    static const char *const files[] = {"t/cgroup.max.descendants", "t/cgroup.max.depth"};
    makes("t", 0);
    for (unsigned f = 0; f < 2; f++) {
        reads(files[f], "max\n");
        for (unsigned i = 0; i < sizeof(w) / sizeof(w[0]); i++) {
            int err = put(files[f], w[i].in);
            check((err != 0) == w[i].fails, "write \"%s\" to %s: %s", w[i].in, files[f], strerror(err));
            reads(files[f], w[i].out);
        }
    }
    puts_to("t/cgroup.max.descendants", "2", 0);
    makes("t/a", 0);
    makes("t/a/b", 0);
    makes("t/c", EAGAIN);
    makes("t/a/b/c", EAGAIN);
    puts_to("t/cgroup.max.descendants", "1", 0);    // fewer than there are: no more, and none taken
    makes("t/c", EAGAIN);
    puts_to("t/cgroup.max.descendants", "max", 0);
    puts_to("t/cgroup.max.depth", "2", 0);
    makes("t/a/b/c", EAGAIN);
    makes("t/a/c", 0);
    puts_to("t/cgroup.max.depth", "0", 0);
    makes("t/c", EAGAIN);
    check(rmdir(in_base("t/a/c")) == 0 && rmdir(in_base("t/a/b")) == 0 && rmdir(in_base("t/a")) == 0 &&
          rmdir(in_base("t")) == 0, "rmdir: %s", strerror(errno));
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(180));
    if (!cgroup_setup("cgroup_cpu"))
        return 0;
    int had = strstr(get("../cgroup.subtree_control"), "cpu") != NULL;
    puts_to("../cgroup.subtree_control", "+cpu", 0);
    check(mkdir(in_base("c"), 0755) == 0 && mkdir(in_base("c/d"), 0755) == 0, "make c and c/d");
    test_files();
    test_values();
    test_weight();
    test_quota();
    test_shared();
    test_kept();
    test_tree();
    check(rmdir(in_base("c/d")) == 0 && rmdir(in_base("c")) == 0, "rmdir: %s", strerror(errno));
    puts_to("cgroup.subtree_control", "-cpu", 0);
    if (!had)
        puts_to("../cgroup.subtree_control", "-cpu", 0);    // as it was found
    cgroup_teardown();
    return finish_suite("cgroup_cpu");
}
