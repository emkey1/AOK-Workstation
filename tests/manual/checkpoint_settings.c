// What was set under /proc/sys, what prctl(2) set of a process that nothing else
// in an image says, and its CPU set and I/O priority: they are the same after a checkpoint and a restore.
// Run by checkpoint_settings.sh, which saves the machine once `ready` exists and
// runs the image.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <unistd.h>

static const struct {
    const char *path, *value;
} keys[] = {
    {"/proc/sys/fs/protected_symlinks", "1\n"},
    {"/proc/sys/kernel/core_pattern", "/tmp/core.%p\n"},
    {"/proc/sys/kernel/dmesg_restrict", "1\n"},
    {"/proc/sys/kernel/pid_max", "30000\n"},
    {"/proc/sys/net/ipv4/ip_local_port_range", "50000\t60000\n"},
    {"/proc/sys/net/ipv4/ping_group_range", "5\t9\n"},
    {"/proc/sys/net/ipv4/tcp_congestion_control", "reno\n"},
    {"/proc/sys/net/ipv4/tcp_keepalive_time", "600\n"},
    {"/proc/sys/user/max_uts_namespaces", "0\n"},
    {"/proc/sys/vm/swappiness", "42\n"},
};
#define KEYS ((int) (sizeof(keys) / sizeof(keys[0])))

static void ok(const char *name, int good, const char *when) {
    printf("%s %s %s\n", good ? "OK" : "BAD", name, when);
    fflush(stdout);
}
static int says(const char *path, const char *want) {
    char text[128] = "";
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof(text) - 1);
    if (fd >= 0)
        close(fd);
    return n == (ssize_t) strlen(want) && strcmp(text, want) == 0;
}
static void look(const char *when) {
    for (int i = 0; i < KEYS; i++)
        ok(keys[i].path, says(keys[i].path, keys[i].value), when);
    int s = socket(AF_INET, SOCK_STREAM, 0), idle = 0;
    socklen_t len = sizeof(idle);
    getsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &idle, &len);
    close(s);
    ok("a-new-socket", idle == 600, when);
    ok("timer-slack", prctl(PR_GET_TIMERSLACK) == 1234, when);
    ok("thp-disable", prctl(PR_GET_THP_DISABLE, 0L, 0L, 0L, 0L) == 1, when);
    ok("mdwe", prctl(66 /* PR_GET_MDWE */, 0L, 0L, 0L, 0L) == 1, when);
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    sched_getaffinity(0, sizeof(cpus), &cpus);
    ok("cpu-set", CPU_COUNT(&cpus) == 1 && CPU_ISSET(1, &cpus), when);
    ok("io-priority", syscall(SYS_ioprio_get, 1, 0) == (2 << 13 | 6), when);
    ok("io-flusher", prctl(58 /* PR_GET_IO_FLUSHER */, 0L, 0L, 0L, 0L) == 1, when);
}

int main(void) {
    for (int i = 0; i < KEYS; i++) {
        int fd = open(keys[i].path, O_WRONLY);
        if (fd < 0 || write(fd, keys[i].value, strlen(keys[i].value)) != (ssize_t) strlen(keys[i].value))
            ok(keys[i].path, 0, "written");
        close(fd);
    }
    prctl(PR_SET_TIMERSLACK, 1234L);
    prctl(PR_SET_THP_DISABLE, 1L, 0L, 0L, 0L);
    prctl(65 /* PR_SET_MDWE */, 1L, 0L, 0L, 0L);
    prctl(57 /* PR_SET_IO_FLUSHER */, 1L, 0L, 0L, 0L);
    cpu_set_t second;
    CPU_ZERO(&second);
    CPU_SET(1, &second);
    sched_setaffinity(0, sizeof(second), &second);
    syscall(SYS_ioprio_set, 1, 0, 2 << 13 | 6); // best effort, level 6
    look("before");
    FILE *f = fopen("/realmnt/ready", "w");
    if (f == NULL)
        return 1;
    fputs("up\n", f);
    fclose(f);
    sleep(4);
    look("after");
    puts("DONE");
    return 0;
}
