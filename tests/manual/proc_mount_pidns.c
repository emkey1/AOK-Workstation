/*
 * proc_mount_pidns.c -- a /proc shows the pid namespace it was mounted in, to
 * whoever reads it and from wherever.
 *
 * It went by the reader's namespace. That is the same for one who reads their
 * own, and wrong for the rest: `podman top` enters a container's mounts but not
 * its processes, and listed the machine's.
 *
 *   old        in a new pid namespace, the /proc from before still shows the
 *              outside, and oneself by the number one has there
 *   inside     what comes in from outside sees in one mounted inside: only those
 *              in there, by their numbers, and nothing of itself; a descriptor of
 *              theirs can be opened through it, by the number it has in there
 *   bind       the same through a bind mount of it
 *   ended      an empty one once the namespace is gone
 *   refused    EPERM to mount one from a user namespace that does not own the pid
 *              namespace
 *   socket     SIOCGSKNS names the socket's network, not its caller's
 *
 * As root. Linux 6.12 passes it, also as `unshare -Ur`'s.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#define SIOCGSKNS_ 0x894c

static void is(const char *what, long got, long want) {
    test_logf("%s: %ld\n", what, got);
    if (got != want) {
        printf("FAIL %s: %ld, not %ld\n", what, got, want);
        failures_total++;
    }
}

static void must(int ok, const char *what) {
    if (!ok) {
        printf("FAIL %s: %s\n", what, strerror(errno));
        exit(1);
    }
}

// The number a line of a status file begins with, -1 for none; *n of them in it.
static long field(const char *path, const char *key, int *n) {
    FILE *f = fopen(path, "r");
    char line[256];
    long value = -1;
    while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
        if (strncmp(line, key, strlen(key)) != 0 || line[strlen(key)] != ':')
            continue;
        value = atol(line + strlen(key) + 1);
        int count = 0;
        for (char *p = strtok(line + strlen(key) + 1, " \t\n"); p != NULL; p = strtok(NULL, " \t\n"))
            count++;
        if (n != NULL)
            *n = count;
    }
    if (f != NULL)
        fclose(f);
    return value;
}

// How many processes `at` lists, and the sum of their numbers.
static int listed(const char *at, long *sum) {
    DIR *dir = opendir(at);
    int count = 0;
    *sum = 0;
    must(dir != NULL, at);
    for (struct dirent *e; (e = readdir(dir)) != NULL;)
        if (e->d_name[0] >= '0' && e->d_name[0] <= '9')
            count++, *sum += atol(e->d_name);
    closedir(dir);
    return count;
}

static int ended(pid_t pid) {
    int status = -1;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

// Runs `what` in the first process of a new pid namespace, which has `pipes`.
static int up[2], down[2], held[2];
static pid_t first_of_new(void (*what)(void)) {
    must(pipe(up) == 0 && pipe(down) == 0 && pipe(held) == 0, "pipe");
    must(unshare(CLONE_NEWPID) == 0, "unshare(CLONE_NEWPID)");
    fflush(stdout);
    pid_t pid = fork();
    must(pid >= 0, "fork");
    if (pid == 0) {
        what();
        fflush(stdout);
        _exit(failures_total != 0);
    }
    return pid;
}

static void old_proc(void) {
    pid_t outside;
    must(read(down[0], &outside, sizeof(outside)) == sizeof(outside), "read");
    char link[64] = "";
    is("old: self", readlink("/proc/self", link, sizeof(link) - 1) > 0 ? atol(link) : -errno, outside);
    int n = 0;
    is("old: my Pid", field("/proc/self/status", "Pid", NULL), outside);
    is("old: my first NSpid", field("/proc/self/status", "NSpid", &n), outside);
    is("old: my numbers", n >= 2, 1);
    char path[64], byte = 0;
    snprintf(path, sizeof(path), "/proc/self/fd/%d", held[1]);
    int fd = open(path, O_WRONLY);
    is("old: a descriptor of mine", fd >= 0 && write(fd, "h", 1) == 1 && read(held[0], &byte, 1) == 1 && byte == 'h', 1);
    struct stat exe, ns;
    is("old: my program", stat("/proc/self/exe", &exe), 0);
    fd = open("/proc/self/ns/pid", O_RDONLY);
    struct stat by_path;
    is("old: my namespace", fd >= 0 && fstat(fd, &ns) == 0 && stat("/proc/self/ns/pid", &by_path) == 0 &&
       ns.st_ino == by_path.st_ino, 1);
}

static void own_proc(void) {
    must(unshare(CLONE_NEWNS) == 0, "unshare(CLONE_NEWNS)");
    must(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0, "a private tree");
    must(mount("proc", "/proc", "proc", 0, NULL) == 0, "mount /proc");
    must(mount("none", "/mnt", "tmpfs", 0, NULL) == 0 && mkdir("/mnt/p", 0755) == 0 &&
         mount("/proc", "/mnt/p", NULL, MS_BIND, NULL) == 0, "bind /proc");
    pid_t child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    must(write(up[1], &child, sizeof(child)) == sizeof(child), "write");
    char byte;
    must(read(down[0], &byte, 1) == 1, "read");
    kill(child, SIGKILL);
    ended(child);
}

static void look(const char *at, const char *name, pid_t outside, pid_t child) {
    char what[100], path[100], link[64];
    long sum;
#define NAMED(text) (snprintf(what, sizeof(what), "%s: %s", name, text), what)
#define AT(...) (snprintf(path, sizeof(path), "%s/", at), \
                 snprintf(path + strlen(path), sizeof(path) - strlen(path), __VA_ARGS__), path)
    is(NAMED("processes"), listed(at, &sum), 2);
    is(NAMED("their numbers"), sum, 1 + child);
    errno = 0;
    is(NAMED("self"), readlink(AT("self"), link, sizeof(link)) < 0 ? errno : 0, ENOENT);
    is(NAMED("thread-self"), readlink(AT("thread-self"), link, sizeof(link)) < 0 ? errno : 0, ENOENT);
    is(NAMED("one from outside"), access(AT("%d", outside), F_OK) < 0 ? errno : 0, ENOENT);
    int n = 0;
    is(NAMED("Pid of 1"), field(AT("1/status"), "Pid", NULL), 1);
    is(NAMED("PPid of 1"), field(AT("1/status"), "PPid", NULL), 0);
    is(NAMED("NSpid of 1"), field(AT("1/status"), "NSpid", &n), 1);
    is(NAMED("its numbers"), n, 1);
    is(NAMED("PPid of its child"), field(AT("%d/status", child), "PPid", NULL), 1);
    FILE *f = fopen(AT("%d/stat", child), "r");
    int pid = -1, ppid = -1;
    is(NAMED("stat"), f != NULL && fscanf(f, "%d (%*[^)]) %*c %d", &pid, &ppid) == 2 && pid == child && ppid == 1, 1);
    if (f != NULL)
        fclose(f);
    // The machine's number 1 has no such descriptor.
    char byte = 0;
    int fd = open(AT("1/fd/%d", held[1]), O_WRONLY);
    is(NAMED("a descriptor of 1"), fd >= 0 && write(fd, "h", 1) == 1 && read(held[0], &byte, 1) == 1 && byte == 'h', 1);
    if (fd >= 0)
        close(fd);
    struct stat mine, its;
    is(NAMED("the namespace of 1"), stat("/proc", &mine) == 0 && (fd = open(AT("1/ns/pid"), O_RDONLY)) >= 0 &&
       fstat(fd, &its) == 0 && its.st_ino != mine.st_ino, 1);
    if (fd >= 0)
        close(fd);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    if (geteuid() != 0) {
        printf("proc_mount_pidns: SKIP (needs root)\n");
        return 0;
    }

    // Each in a child, as a process can make a pid namespace for its children once.
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        pid_t in = first_of_new(old_proc);
        must(write(down[1], &in, sizeof(in)) == sizeof(in), "write");
        _exit(ended(in));
    }
    is("old", ended(pid), 0);

    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        pid_t in = first_of_new(own_proc), child = 0;
        must(read(up[0], &child, sizeof(child)) == sizeof(child), "read");
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/ns/mnt", in);
        int mnt = open(path, O_RDONLY);
        must(mnt >= 0 && setns(mnt, CLONE_NEWNS) == 0, "setns");
        look("/proc", "inside", in, child);
        look("/mnt/p", "bind", in, child);
        must(write(down[1], "x", 1) == 1, "write");
        is("the first process", ended(in), 0);
        long sum;
        is("ended: processes", listed("/proc", &sum), 0);
        is("ended: 1", access("/proc/1/status", F_OK) < 0 ? errno : 0, ENOENT);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    is("own", ended(pid), 0);

    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        must(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0, "unshare(CLONE_NEWUSER)");
        errno = 0;
        is("refused", mount("proc", "/proc", "proc", 0, NULL) < 0 ? errno : 0, EPERM);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    is("refused", ended(pid), 0);

    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        // Over a network namespace of our own, so that also `unshare -Ur`'s root may ask.
        struct stat was, now, its;
        must(unshare(CLONE_NEWNET) == 0 && stat("/proc/self/ns/net", &was) == 0, "a network");
        int sock = socket(AF_INET, SOCK_DGRAM, 0);
        must(sock >= 0 && unshare(CLONE_NEWNET) == 0 && stat("/proc/self/ns/net", &now) == 0, "another");
        int ns = ioctl(sock, SIOCGSKNS_);
        is("socket: its network", ns >= 0 && fstat(ns, &its) == 0 && its.st_ino == was.st_ino && was.st_ino != now.st_ino, 1);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    is("socket", ended(pid), 0);
    return finish_suite("proc_mount_pidns");
}
