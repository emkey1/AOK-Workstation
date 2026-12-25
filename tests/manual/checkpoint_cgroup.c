// What checkpoint_cgroup.sh saves and restores: cgroups, who is in them, and
// what they are doing to them.
//
//     parent   in /ck/run
//     counter  in /ck/cold, frozen: counts in a file, must stand still until thawed
//     hog      in /ck/small, whose memory.max is 24M: told after the restore to
//              use 64M, and has to be killed for it
//
// "before" checks run, then the parent says it is ready (the file named by
// READY, on /realmnt) and waits for "go" there, which comes after the restore.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CG "/root/ckpt_cg"
static const char *when = "before";
static volatile int *shared;

static void check(const char *what, int ok, const char *got) {
    printf("%s %s %s%s%s\n", ok ? "OK" : "BAD", what, when, ok ? "" : ": ", ok ? "" : got);
    fflush(stdout);
}

static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -errno;
    ssize_t n = write(fd, text, strlen(text));
    int err = n < 0 ? -errno : 0;
    close(fd);
    return err;
}

static char *get(const char *path) {
    static char buf[4096];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(buf, sizeof(buf), "errno %d", errno);
        return buf;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    buf[n > 0 ? n : 0] = '\0';
    close(fd);
    return buf;
}

static void reads(const char *path, const char *want) {
    char *got = get(path);
    check(path + strlen(CG), strcmp(got, want) == 0, got);
}

static void checks(pid_t counter, pid_t hog, int held) {
    char want[64], path[128], attr[16] = "";
    reads(CG "/ck/cgroup.subtree_control", "memory\n");
    reads(CG "/ck/cold/cgroup.freeze", "1\n");
    reads(CG "/ck/cold/cgroup.events", "populated 1\nfrozen 1\n");
    reads(CG "/ck/run/cgroup.events", "populated 1\nfrozen 0\n");
    reads(CG "/ck/small/memory.max", "25165824\n");
    reads(CG "/ck/small/memory.oom.group", "1\n");
    snprintf(want, sizeof(want), "%d\n", (int) counter);
    reads(CG "/ck/cold/cgroup.procs", want);
    snprintf(want, sizeof(want), "%d\n", (int) hog);
    reads(CG "/ck/small/cgroup.procs", want);
    snprintf(path, sizeof(path), "/proc/%d/cgroup", (int) hog);
    char *got = get(path);
    check("proc-cgroup", strstr(got, "0::/ck/small\n") != NULL, got);
    reads(CG "/ck/run/empty/cgroup.events", "populated 0\nfrozen 0\n");
    struct stat st = {0};
    stat(CG "/ck/run/empty", &st);
    check("directory-owner", st.st_uid == 1234 && (st.st_mode & 07777) == 0750, "another");
    stat(CG "/ck/run/empty/cgroup.procs", &st);
    check("file-owner", st.st_uid == 1234 && (st.st_mode & 07777) == 0664, "another");
    getxattr(CG "/ck/run/empty", "trusted.delegate", attr, sizeof(attr) - 1);
    check("attribute", strcmp(attr, "1") == 0, attr);
    char text[64] = "";
    pread(held, text, sizeof(text) - 1, 0);
    check("held-file", strcmp(text, "populated 1\nfrozen 1\n") == 0, text);
    int was = shared[0];
    usleep(200000);
    check("stands-still", shared[0] == was, "it ran");
}

int main(void) {
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    mkdir(CG, 0755);
    if (mount("none", CG, "cgroup2", 0, NULL) < 0) {
        printf("BAD mount: %s\n", strerror(errno));
        return 1;
    }
    put(CG "/cgroup.subtree_control", "+memory");
    mkdir(CG "/ck", 0755);
    put(CG "/ck/cgroup.subtree_control", "+memory");
    mkdir(CG "/ck/run", 0755);
    mkdir(CG "/ck/cold", 0755);
    mkdir(CG "/ck/small", 0755);
    mkdir(CG "/ck/run/empty", 0755);
    chmod(CG "/ck/run/empty", 0750);
    chown(CG "/ck/run/empty", 1234, 1234);
    chown(CG "/ck/run/empty/cgroup.procs", 1234, 1234);
    chmod(CG "/ck/run/empty/cgroup.procs", 0664);
    setxattr(CG "/ck/run/empty", "trusted.delegate", "1", 1, 0);
    put(CG "/ck/small/memory.max", "24M");
    put(CG "/ck/small/memory.oom.group", "1");
    put(CG "/ck/run/cgroup.procs", "0");

    pid_t counter = fork();
    if (counter == 0)
        for (;;) {
            shared[0]++;
            usleep(1000);
        }
    pid_t hog = fork();
    if (hog == 0) {
        while (!shared[1])
            usleep(20000);
        char *p = mmap(NULL, 64 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        memset(p, 1, 64 << 20);
        _exit(0);
    }
    char pid[16];
    snprintf(pid, sizeof(pid), "%d", (int) counter);
    put(CG "/ck/cold/cgroup.procs", pid);
    snprintf(pid, sizeof(pid), "%d", (int) hog);
    put(CG "/ck/small/cgroup.procs", pid);
    usleep(50000);
    put(CG "/ck/cold/cgroup.freeze", "1");
    usleep(50000);
    int held = open(CG "/ck/cold/cgroup.events", O_RDONLY);
    checks(counter, hog, held);

    close(open("/realmnt/ready", O_WRONLY | O_CREAT, 0644));
    while (access("/realmnt/go", F_OK) < 0)
        usleep(100000);

    when = "after";
    checks(counter, hog, held);
    int was = shared[0];
    put(CG "/ck/cold/cgroup.freeze", "0");
    usleep(200000);
    check("runs-again", shared[0] != was, "still");
    reads(CG "/ck/cold/cgroup.events", "populated 1\nfrozen 0\n");
    int status = 0;
    shared[1] = 1;
    waitpid(hog, &status, 0);
    check("limit-kills", WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "it lived");
    put(CG "/ck/cgroup.kill", "0");
    put(CG "/ck/cold/cgroup.kill", "1");
    waitpid(counter, &status, 0);
    check("kill-kills", WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "it lived");
    printf("DONE\n");
    return 0;
}
