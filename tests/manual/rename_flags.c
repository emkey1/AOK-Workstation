// renameat2's RENAME_EXCHANGE, RENAME_WHITEOUT and RENAME_NOREPLACE, in /tmp
// and, as root, on a tmpfs.
//
// The first two were EINVAL in AOK. fuse-overlayfs deletes with
// RENAME_WHITEOUT, and crashed in what it does without. Every answer here is
// what Linux 6.12 gave.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include "test_common.h"

enum { NOREPLACE = 1, EXCHANGE = 2, WHITEOUT = 4 };

static int rename2(const char *from, const char *to, unsigned flags) {
    return (int) syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, flags);
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    test_check(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t) strlen(text), "writing %s", path);
    close(fd);
}

static void reads(const char *path, const char *want) {
    char got[64] = "";
    int fd = open(path, O_RDONLY);
    if (fd < 0 || read(fd, got, sizeof(got) - 1) < 0)
        snprintf(got, sizeof(got), "<%s>", strerror(errno));
    close(fd);
    test_check(strcmp(got, want) == 0, "%s has \"%s\", want \"%s\"", path, got, want);
}

static int is_whiteout(const char *path) {
    struct stat s;
    return lstat(path, &s) == 0 && s.st_mode == S_IFCHR && s.st_rdev == 0;
}

static void check_events(int in, const char *want) {
    char buf[2048], got[256] = "";
    ssize_t n = read(in, buf, sizeof(buf));
    for (ssize_t i = 0; i < n; ) {
        struct inotify_event *e = (void *) (buf + i);
        snprintf(got + strlen(got), sizeof(got) - strlen(got), "%s%s", e->mask & IN_MOVED_FROM ? "<" : e->mask & IN_MOVED_TO ? ">" : "?", e->name);
        i += (ssize_t) (sizeof(*e) + e->len);
    }
    test_check(strcmp(got, want) == 0, "inotify said \"%s\", want \"%s\"", got, want);
}

static void check_exchange(void) {
    put("a", "A"); put("b", "B");
    mkdir("d", 0755); put("d/in", "in");
    mkdir("p", 0755); mkdir("p/q", 0755); put("p/q/r", "r");
    struct stat a, b, s;
    stat("a", &a); stat("b", &b);
    int in = inotify_init1(IN_NONBLOCK), open_a = open("a", O_RDONLY);
    inotify_add_watch(in, ".", IN_MOVE | IN_CREATE | IN_DELETE);
    test_check_eq("two files", rename2("a", "b", EXCHANGE), 0);
    reads("a", "B"); reads("b", "A");
    test_check(stat("a", &s) == 0 && s.st_ino == b.st_ino && stat("b", &s) == 0 && s.st_ino == a.st_ino, "are the same files, moved");
    check_events(in, "<a>b<b>a");
    close(in);
    char c = 0;
    test_check(read(open_a, &c, 1) == 1 && c == 'A', "one that was open is still that file");
    close(open_a);
    test_check_eq("a file and a directory", rename2("a", "d", EXCHANGE), 0);
    reads("a/in", "in"); reads("d", "B");
    test_check_eq("and back", rename2("a", "d", EXCHANGE), 0);
    test_check_eq("directories at different depths", rename2("d", "p/q", EXCHANGE), 0);
    reads("d/r", "r"); reads("p/q/in", "in");
    symlink("a", "ln");
    test_check_eq("a symlink, not what it names", rename2("ln", "p/q", EXCHANGE), 0);
    reads("ln/in", "in");
    test_check(lstat("p/q", &s) == 0 && S_ISLNK(s.st_mode), "moved as one");
    test_check_errno("nothing there to exchange with", rename2("a", "none", EXCHANGE), ENOENT);
    test_check_errno("nothing to exchange", rename2("none", "a", EXCHANGE), ENOENT);
    test_check_errno("with what is inside", rename2("p", "p/q", EXCHANGE), EINVAL);
    test_check_errno("with what it is inside", rename2("p/q", "p", EXCHANGE), EINVAL);
    test_check_eq("with itself", rename2("a", "a", EXCHANGE), 0);
    test_check_errno("a slash after a file", rename2("d", "a/", EXCHANGE), ENOTDIR);
    test_check_errno("and NOREPLACE", rename2("a", "b", EXCHANGE | NOREPLACE), EINVAL);
    test_check_errno("and WHITEOUT", rename2("a", "b", EXCHANGE | WHITEOUT), EINVAL);
    test_check_errno("a flag there is not", rename2("a", "b", 8), EINVAL);
    reads("a", "B"); reads("b", "A");
}

// Neither name is ever missing to someone who looks.
static void check_atomic(void) {
    volatile int *stop = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t pid = fork();
    if (pid == 0) {
        struct stat s;
        int missing = 0;
        while (!*stop)
            missing += stat("a", &s) != 0 || stat("b", &s) != 0;
        _exit(missing != 0);
    }
    int bad = 0, status = -1;
    for (int i = 0; i < 400; i++)
        bad += rename2("a", "b", EXCHANGE) != 0;
    *stop = 1;
    waitpid(pid, &status, 0);
    test_check(bad == 0, "%d of 400 exchanges failed", bad);
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "a name was missing in between");
}

static void check_whiteout(void) {
    put("w1", "1"); put("w2", "2");
    int in = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(in, ".", IN_MOVE | IN_CREATE | IN_DELETE);
    test_check_eq("WHITEOUT", rename2("w1", "w3", WHITEOUT), 0);
    check_events(in, "<w1>w3");
    close(in);
    test_check(is_whiteout("w1"), "leaves a character device 0:0 with no permissions");
    reads("w3", "1");
    test_check_eq("and NOREPLACE", rename2("w2", "w4", WHITEOUT | NOREPLACE), 0);
    test_check(is_whiteout("w2"), "leaves one too");
    test_check_eq("over a whiteout", rename2("w3", "w1", WHITEOUT), 0);
    reads("w1", "1");
    mkdir("wd", 0755); put("wd/k", "k");
    test_check_eq("of a directory", rename2("wd", "wd2", WHITEOUT), 0);
    test_check(is_whiteout("wd"), "leaves one");
    reads("wd2/k", "k");
    test_check_errno("NOREPLACE over a file", rename2("w1", "w4", NOREPLACE), EEXIST);
    test_check_errno("with no source", rename2("none", "w4", NOREPLACE), ENOENT);
    test_check_eq("mknod of a whiteout", mknod("w5", S_IFCHR, 0), 0);
    if (geteuid() == 0) {
        // Neither takes a privilege; a device does.
        chmod(".", 0777);
        put("w6", "6");
        pid_t pid = fork();
        if (pid == 0) {
            int bad = setgid(1234) != 0 || setuid(1234) != 0 ? 8 : 0;
            bad |= mknod("mine", S_IFCHR, 0) != 0 ? 1 : 0;
            bad |= rename2("w6", "w7", WHITEOUT) != 0 ? 2 : 0;
            bad |= mknod("null", S_IFCHR, 0x103) == 0 || errno != EPERM ? 4 : 0;
            _exit(bad);
        }
        int status = -1;
        waitpid(pid, &status, 0);
        test_check_eq("as an ordinary user", status, 0);
    }
}

static void run_in(const char *dir) {
    if (chdir(dir) < 0) {
        test_check(0, "chdir %s", dir);
        return;
    }
    check_exchange();
    check_atomic();
    check_whiteout();
    test_check_eq("leaving", chdir("/"), 0);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    umask(022);
    char dir[] = "/tmp/renameflags.XXXXXX", mem[64], rm[96];
    if (mkdtemp(dir) == NULL)
        return 2;
    run_in(dir);
    snprintf(mem, sizeof(mem), "%s/tmpfs", dir);
    mkdir(mem, 0755);
    if (mount("t", mem, "tmpfs", 0, "") == 0) {
        run_in(mem);
        umount(mem);
    }
    snprintf(rm, sizeof(rm), "rm -rf %s", dir);
    if (system(rm) != 0)
        printf("could not remove %s\n", dir);
    return finish_suite("rename_flags");
}
