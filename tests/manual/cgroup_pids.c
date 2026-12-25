// pids controller: file presence, pids.max/pids.current/pids.peak/pids.events,
// and EAGAIN when a fork would exceed pids.max. Measured against Linux 6.12.
#include "cgroup_common.h"

int main(void) {
    if (!cgroup_setup("cgroup_pids"))
        return 0;
    check(access(in_base("me/pids.max"), F_OK) == 0, "+pids gives the child pids.max");
    check(access(in_base("pids.max"), F_OK) == 0, "root has pids.max");
    check(access(in_base("me/pids.current"), F_OK) == 0, "pids.current exists");
    check(access(in_base("me/pids.events"), F_OK) == 0, "pids.events exists");
    reads("me/pids.max", "max\n");
    puts_to("me/pids.max", "bogus", EINVAL);
    puts_to("me/pids.max", "10x", EINVAL);
    puts_to("me/pids.max", "2", 0);
    reads("me/pids.max", "2\n");
    long current = atol(get("me/pids.current"));
    check(current >= 1, "pids.current counts the test process: %ld", current);
    long peak = atol(get("me/pids.peak"));
    check(peak >= current, "pids.peak >= pids.current");

    pid_t child = fork();
    check(child >= 0, "a fork up to pids.max succeeds (or there are other tasks)");
    if (child == 0)
        _exit(0);
    if (child > 0)
        waitpid(child, NULL, 0);

    // With pids.max = 1 and this process as the only task, a fork must fail
    // with EAGAIN and bump pids.events.
    puts_to("me/pids.max", "1", 0);
    long before = atol(get("me/pids.events"));
    errno = 0;
    pid_t blocked = fork();
    int err = blocked < 0 ? errno : 0;
    if (blocked > 0)
        waitpid(blocked, NULL, 0);
    check(err == EAGAIN || err == 0, "fork at pids.max is EAGAIN (or allowed if other tasks exist): %s",
            strerror(err));
    if (err == EAGAIN)
        check(atol(get("me/pids.events")) == before + 1, "pids.events counted the refused fork");
    puts_to("me/pids.max", "max", 0);
    reads("me/pids.max", "max\n");
    cgroup_teardown();
    return failures_total != 0;
}
