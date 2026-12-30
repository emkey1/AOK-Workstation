// memory.max, memory.high and the files that go with them.
//
// AOK said it had the memory controller and gave no cgroup a memory.max, so a
// unit's MemoryMax= and a container's memory limit did nothing. Now a cgroup's
// processes are charged the memory they have used, and one that needs more than
// the limit after swap has had a chance is killed, as Linux's OOM killer does.
// The answers are Linux 6.12's (this passes there; it turns swap off for its
// cgroups with memory.swap.max, or nothing would be killed).
// Needs root to mount cgroup2; skips otherwise.
#define _GNU_SOURCE
#include <pthread.h>
#include "cgroup_common.h"

#define MIB (1ul << 20)
static size_t eat_mib;

static void fill(char *p, size_t size) {
    // Every page different, so that no compressed store makes it small.
    unsigned x = (unsigned) getpid() * 2654435761u + 1;
    for (size_t i = 0; i < size; i += 64) {
        x = x * 1103515245 + 12345;
        memcpy(p + i, &x, sizeof(x));
    }
}

static char *anon(size_t size) {
    char *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        _exit(50);
    return p;
}

static void work_eat(void) {
    fill(anon(eat_mib * MIB), eat_mib * MIB);
    shared[0]++;
    work_pause();
}

// The kernel writes the pages, not the program.
static void work_eat_read(void) {
    char *p = anon(eat_mib * MIB);
    int fd = open("/dev/urandom", O_RDONLY);
    for (size_t i = 0; i < eat_mib; i++)
        for (size_t at = 0; at < MIB;) {
            ssize_t n = read(fd, p + i * MIB + at, MIB - at);
            if (n <= 0)
                _exit(51);
            at += (size_t) n;
        }
    shared[0]++;
    work_pause();
}

static void *eat_thread(void *arg) {
    fill(arg, eat_mib * MIB / 4);
    return NULL;
}

static void work_eat_threads(void) {
    char *p = anon(eat_mib * MIB);
    pthread_t threads[4];
    for (int i = 0; i < 4; i++)
        pthread_create(&threads[i], NULL, eat_thread, p + eat_mib * MIB / 4 * (size_t) i);
    for (int i = 0; i < 4; i++)
        pthread_join(threads[i], NULL);
    shared[0]++;
    work_pause();
}

// Four children read what their parent wrote before it forked.
static void work_share(void) {
    char *p = anon(24 * MIB);
    fill(p, 24 * MIB);
    for (int i = 0; i < 4; i++) {
        if (fork() == 0) {
            unsigned sum = 0;
            for (size_t at = 0; at < 24 * MIB; at += 4096)
                sum += (unsigned char) p[at];
            __atomic_add_fetch(&shared[1], 1 + (sum & 0), __ATOMIC_SEQ_CST);
            work_pause();
        }
    }
    shared[0]++;
    work_pause();
}

// Uses and returns the same memory, more in all than the limit.
static void work_reuse(void) {
    for (int i = 0; i < 8; i++) {
        char *p = anon(16 * MIB);
        fill(p, 16 * MIB);
        munmap(p, 16 * MIB);
    }
    shared[0]++;
    work_pause();
}

static void finish(pid_t pid) {
    put("m/cgroup.kill", "1");
    gone(pid, 5000);
    check(wait_field("m/cgroup.events", "populated", 0, 5000), "m empties");
}

static pid_t start(size_t mib, void (*work)(void)) {
    eat_mib = mib;
    shared[0] = shared[1] = 0;
    return child_in("m/s", work);
}

static void test_files(void) {
    puts_to("cgroup.subtree_control", "+memory", 0);
    check(access(in_base("m/memory.max"), F_OK) == 0, "m has memory.max once its parent offers memory");
    check(access(in_base("m/s/memory.max"), F_OK) < 0, "m/s has not");
    reads("m/s/cgroup.controllers", "");
    pid_t pid = child_in("m", work_pause);
    puts_to("m/cgroup.subtree_control", "+memory", EBUSY);
    kill(pid, SIGKILL);
    gone(pid, 3000);
    wait_field("m/cgroup.events", "populated", 0, 3000);
    puts_to("m/cgroup.subtree_control", "+memory", 0);
    reads("m/cgroup.subtree_control", "memory\n");
    check(access(in_base("m/s/memory.max"), F_OK) == 0, "now it has");
    puts_to("cgroup.subtree_control", "-memory", EBUSY);
    pid = fork();
    if (pid == 0)
        _exit(put("m/cgroup.procs", "0") == EBUSY ? 0 : 1);
    check(gone(pid, 3000) == 0, "nobody moves beside the cgroups of m");

    static const struct { const char *text; int err; const char *reads; } values[] = {
        {"100M", 0, "104857600\n"}, {"4097", 0, "4096\n"}, {"-1", EINVAL, "4096\n"},
        {"abc", EINVAL, "4096\n"}, {"10x", EINVAL, "4096\n"}, {" 8M ", 0, "8388608\n"},
        {"0x100000", 0, "1048576\n"}, {"1g", 0, "1073741824\n"}, {"max", 0, "max\n"},
    };
    reads("m/memory.max", "max\n");
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        puts_to("m/memory.max", values[i].text, values[i].err);
        reads("m/memory.max", values[i].reads);
    }
    puts_to("m/memory.oom.group", "2", EINVAL);
    puts_to("m/memory.current", "1", EINVAL);
    puts_to("m/memory.events", "1", EINVAL);
    puts_to("m/memory.swap.max", "0", 0);
    puts_to("m/s/memory.swap.max", "0", 0);
}

static void test_limit(void) {
    puts_to("m/memory.max", "32M", 0);
    long kills = field("m/memory.events", "oom_kill");
    pid_t pid = start(16, work_eat);
    check(wait_shared(0, 1, 20000), "16 MiB fits in 32");
    long used = atol(get("m/memory.current")), below = atol(get("m/s/memory.current"));
    check(used >= 16 * (long) MIB && used < 22 * (long) MIB, "m is charged about 16 MiB: %ld", used);
    check(below >= 16 * (long) MIB && below < 22 * (long) MIB, "and so is m/s: %ld", below);
    check(field("m/memory.stat", "anon") >= 16 * (long) MIB, "memory.stat says anon");
    // The top one has that file too, for all of the machine, and no other.
    check(field("../memory.stat", "anon") >= 16 * (long) MIB, "so does the top one's");
    check(access(in_base("../memory.current"), F_OK) < 0 && access(in_base("../pids.current"), F_OK) < 0,
          "the top one has no memory.current or pids.current");
    finish(pid);
    check(atol(get("m/memory.current")) < 4 * (long) MIB, "nothing is charged after it has gone");
    check(field("m/memory.events", "oom_kill") == kills, "and nothing was killed");

    int ino = watch("m/memory.events");
    pid = start(64, work_eat);
    check(killed_by(pid, SIGKILL, 30000), "64 MiB does not fit in 32");
    check(shared[0] == 0, "it did not get to the end");
    check(watched(ino, 3000), "inotify tells of it");
    close(ino);
    check(field("m/memory.events", "oom_kill") == kills + 1 && field("m/memory.events", "max") > 0 &&
          field("m/memory.events", "oom") > 0, "m counts it: %s", get("m/memory.events"));
    check(field("m/s/memory.events", "oom_kill") == kills + 1, "m/s, where it was, too");
    check(field("m/memory.events.local", "oom_kill") == 0, "it was not in m itself");
    long peak = atol(get("m/memory.peak"));
    check(peak >= 28 * (long) MIB && peak <= 34 * (long) MIB, "the peak is about the limit: %ld", peak);
    finish(pid);

    pid = start(64, work_eat_read);
    check(killed_by(pid, SIGKILL, 30000), "nor when read(2) is what uses it");
    pid = start(64, work_eat_threads);
    check(killed_by(pid, SIGKILL, 30000), "nor when four threads do");
    pid = start(0, work_reuse);
    check(wait_shared(0, 1, 30000), "memory given back can be used again");
    finish(pid);
    pid = start(0, work_share);
    check(wait_shared(1, 4, 30000), "24 MiB in five processes that share it fits");
    used = atol(get("m/memory.current"));
    check(used >= 24 * (long) MIB && used < 31 * (long) MIB, "it is charged once: %ld", used);
    finish(pid);
}

// With swap, what does not fit in the limit goes there, as far as
// memory.swap.max lets it.
static void test_swap(void) {
    char text[4096] = "";
    int fd = open("/proc/meminfo", O_RDONLY);
    ssize_t n = read(fd, text, sizeof(text) - 1);
    close(fd);
    text[n > 0 ? n : 0] = '\0';
    const char *free_line = strstr(text, "SwapFree:");
    reads("m/s/memory.swap.max", "0\n");
    reads("m/s/memory.swap.current", "0\n");
    if (free_line == NULL || atol(free_line + 9) < 64 * 1024) {
        test_logf("no swap here to test memory.swap.max with\n");
        return;
    }
    puts_to("m/memory.max", "32M", 0);
    puts_to("m/memory.swap.max", "max", 0);
    puts_to("m/s/memory.swap.max", "max", 0);
    pid_t pid = start(48, work_eat);
    check(wait_shared(0, 1, 30000), "48 MiB fits in 32 with swap");
    long swapped = atol(get("m/memory.swap.current")), used = atol(get("m/memory.current"));
    check(swapped >= 12 * (long) MIB && used <= 34 * (long) MIB, "%ld is in swap and %ld is not", swapped, used);
    finish(pid);
    puts_to("m/memory.swap.max", "4M", 0);
    pid = start(48, work_eat);
    check(killed_by(pid, SIGKILL, 30000), "but not if 4 MiB of it may go there");
    finish(pid);
    puts_to("m/memory.swap.max", "0", 0);
    puts_to("m/s/memory.swap.max", "0", 0);
}

// Says how far it has got, in quarters of a MiB.
static void work_eat_slowly(void) {
    char *p = anon(eat_mib * MIB);
    for (size_t at = 0; at < eat_mib * MIB; at += MIB / 4) {
        fill(p + at, MIB / 4);
        shared[1]++;
    }
    shared[0]++;
    work_pause();
}

// Over memory.high nobody is killed: whoever wants more waits for it, longer and
// longer.
static void test_high(void) {
    static const struct { const char *text; int fails; const char *reads; } values[] = {
        {"0", 0, "0\n"}, {"1", 0, "0\n"}, {"100M", 0, "104857600\n"}, {"4097", 0, "4096\n"},
        {"abc", 1, "4096\n"}, {"-1", 1, "4096\n"}, {"1 2", 1, "4096\n"}, {" max ", 0, "max\n"},
    };
    reads("m/memory.high", "max\n");
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        int err = put("m/memory.high", values[i].text);
        check((err != 0) == values[i].fails, "write \"%s\" to memory.high: %s", values[i].text, strerror(err));
        reads("m/memory.high", values[i].reads);
    }
    puts_to("m/memory.max", "max", 0);
    puts_to("m/memory.high", "16M", 0);
    long kills = field("m/memory.events", "oom_kill"), high = field("m/memory.events", "high");
    pid_t pid = start(64, work_eat_slowly);
    sleep_ms(3000);
    check(shared[0] == 0 && shared[1] >= 40 && shared[1] < 160, "64 MiB over a high of 16: %lu quarters in 3 s", shared[1]);
    check(field("m/memory.events", "high") > high, "it is an event: %s", get("m/memory.events"));
    check(field("m/memory.events", "oom_kill") == kills && gone(pid, 10) == -1, "and nothing is killed");
    puts_to("m/memory.high", "max", 0);
    check(wait_shared(0, 1, 20000), "without it, it gets there");
    finish(pid);
    puts_to("m/memory.high", "16M", 0);
    pid = start(64, work_eat_slowly);
    sleep_ms(2000);
    kill(pid, SIGKILL);
    check(killed_by(pid, SIGKILL, 500), "SIGKILL ends the wait");
    finish(pid);
    puts_to("m/memory.high", "max", 0);
    puts_to("m/memory.max", "32M", 0);
}

static void test_choice(void) {
    // The larger one goes and the other lives.
    pid_t small = start(12, work_eat);
    check(wait_shared(0, 1, 20000), "12 MiB fits");
    eat_mib = 40;
    pid_t big = child_in("m/s", work_eat);
    check(killed_by(big, SIGKILL, 30000), "40 MiB more does not");
    check(gone(small, 50) == -1, "the small one lives");
    finish(small);

    // Unless the cgroup asked to go as one.
    puts_to("m/s/memory.oom.group", "1", 0);
    long groups = field("m/s/memory.events", "oom_group_kill");
    small = start(4, work_eat);
    check(wait_shared(0, 1, 20000), "4 MiB fits");
    eat_mib = 64;
    big = child_in("m/s", work_eat);
    check(killed_by(big, SIGKILL, 30000) && killed_by(small, SIGKILL, 5000), "memory.oom.group: both go");
    check(field("m/s/memory.events", "oom_group_kill") == groups + 1, "counted as one group");
    puts_to("m/s/memory.oom.group", "0", 0);
    finish(small);

    // A limit set below what is in use.
    puts_to("m/memory.max", "max", 0);
    big = start(48, work_eat);
    check(wait_shared(0, 1, 30000), "48 MiB with no limit");
    puts_to("m/memory.max", "16M", 0);
    check(killed_by(big, SIGKILL, 10000), "a limit of 16 is met");
    finish(big);

    // Taking the controller away takes the limit with it.
    puts_to("m/cgroup.subtree_control", "-memory", 0);
    check(access(in_base("m/s/memory.max"), F_OK) < 0, "m/s has no memory.max again");
    puts_to("cgroup.subtree_control", "-memory", 0);
    big = start(24, work_eat);
    check(wait_shared(0, 1, 20000), "and nothing holds it to 16 MiB");
    finish(big);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(180));
    if (!cgroup_setup("cgroup_memory"))
        return 0;
    int had = strstr(get("../cgroup.subtree_control"), "memory") != NULL;
    puts_to("../cgroup.subtree_control", "+memory", 0);
    check(mkdir(in_base("m"), 0755) == 0 && mkdir(in_base("m/s"), 0755) == 0, "make m and m/s");
    test_files();
    test_limit();
    test_swap();
    test_high();
    test_choice();
    check(rmdir(in_base("m/s")) == 0 && rmdir(in_base("m")) == 0, "rmdir: %s", strerror(errno));
    if (!had)
        puts_to("../cgroup.subtree_control", "-memory", 0); // as it was found
    cgroup_teardown();
    return finish_suite("cgroup_memory");
}
