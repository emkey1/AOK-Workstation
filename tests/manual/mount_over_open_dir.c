// A directory that something is mounted over is still what a descriptor of it, and a
// working directory, lead into: crun copies what an image has in /run into the tmpfs
// it has just mounted there (podman run --tmpfs /run, --read-only).
//     gcc -O1 -o /tmp/t tests/manual/mount_over_open_dir.c && /tmp/t      (root)
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int bad;
#define OK(what, cond) do { \
    if (cond) printf("ok   %s\n", what); \
    else { printf("BAD  %s (%s)\n", what, strerror(errno)); bad++; } \
} while (0)

static int put(int at, const char *name, const char *text) {
    int fd = openat(at, name, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0)
        return -1;
    int ok = write(fd, text, strlen(text)) == (ssize_t) strlen(text);
    close(fd);
    return ok ? 0 : -1;
}
static int is(int at, const char *name, const char *text) {
    char buf[64] = "";
    int fd = openat(at, name, O_RDONLY);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    return n == (ssize_t) strlen(text) && memcmp(buf, text, (size_t) n) == 0;
}
static int lists(int at, const char *name) {
    int fd = openat(at, ".", O_RDONLY | O_DIRECTORY), found = 0;
    DIR *dir = fd < 0 ? NULL : fdopendir(fd);
    for (struct dirent *e; dir != NULL && (e = readdir(dir)) != NULL;)
        found |= strcmp(e->d_name, name) == 0;
    if (dir != NULL)
        closedir(dir);
    return found;
}
static const char *named(int fd) {
    static char buf[256];
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, buf, sizeof(buf) - 1);
    buf[n < 0 ? 0 : n] = '\0';
    return buf;
}

int main(void) {
    char base[] = "/tmp/overdirXXXXXX", d[64], sub[80];
    if (mkdtemp(base) == NULL || unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        printf("skip: %s\n", strerror(errno));
        return 77;
    }
    snprintf(d, sizeof(d), "%s/d", base);
    snprintf(sub, sizeof(sub), "%s/lock", d);
    mkdir(d, 0755);
    mkdir(sub, 0755);
    int old = open(d, O_RDONLY | O_DIRECTORY), path = open(d, O_PATH);
    put(old, "low", "old");
    OK("chdir", chdir(d) == 0);
    OK("before", is(old, "low", "old") && is(AT_FDCWD, "low", "old"));

    OK("mount", mount("over", d, "tmpfs", 0, NULL) == 0);
    int top = open(d, O_RDONLY | O_DIRECTORY);
    OK("the mount", !is(top, "low", "old") && put(top, "new", "new") == 0);
    struct stat st;
    OK("stat below it", fstatat(old, "lock", &st, 0) == 0 && S_ISDIR(st.st_mode));
    OK("read below it", is(old, "low", "old") && is(path, "low", "old") && is(AT_FDCWD, "low", "old"));
    OK("not what is over it", !is(old, "new", "new") && !is(AT_FDCWD, "new", "new"));
    OK("listed", lists(old, "low") && !lists(old, "new") && lists(AT_FDCWD, "low"));
    OK("made below it", put(old, "made", "x") == 0 && is(old, "made", "x") && !is(top, "made", "x"));
    int inner = openat(old, "lock", O_RDONLY | O_DIRECTORY);
    OK("name", strcmp(named(inner), sub) == 0);
    OK("name of the directory", strcmp(named(old), d) == 0);
    OK("a directory of it", put(inner, "deep", "deep") == 0 && is(old, "lock/deep", "deep") && !is(top, "lock/deep", "deep"));
    OK("its parent", fstatat(old, "../d/new", &st, 0) == 0);
    OK("and back is over it", !is(inner, "../low", "old") && is(inner, "../new", "new"));
    int self = openat(old, ".", O_RDONLY | O_DIRECTORY);
    OK("and out of it", is(self, "low", "old") && is(self, "../d/new", "new"));
    close(self);
    // RESOLVE_IN_ROOT (as runc opens what it has mounted), RESOLVE_BENEATH
    struct { unsigned long long flags, mode, resolve; } in_root = {O_PATH | O_DIRECTORY, 0, 0x10}, beneath = {O_RDONLY, 0, 0x08};
    int over = (int) syscall(SYS_openat2, old, "..", &in_root, sizeof(in_root));
    OK("the mount from the root of a walk", over >= 0 && is(over, "new", "new") && !is(over, "low", "old"));
    close(over);
    over = (int) syscall(SYS_openat2, old, ".", &in_root, sizeof(in_root));
    OK("and the root itself", over >= 0 && is(over, "low", "old") && !is(over, "new", "new"));
    close(over);
    over = (int) syscall(SYS_openat2, old, "/low", &(struct { unsigned long long a, b, c; }) {O_RDONLY, 0, 0x10}, sizeof(in_root));
    OK("in it", over >= 0);
    close(over);
    over = (int) syscall(SYS_openat2, old, "low", &beneath, sizeof(beneath));
    OK("beneath it", over >= 0);
    close(over);

    // Copied up, as crun does it.
    OK("copied", mkdirat(top, "lock", 0700) == 0 && put(top, "low", "old") == 0 && is(top, "low", "old"));

    OK("another", mount("over2", d, "tmpfs", 0, NULL) == 0);
    OK("below both", is(old, "low", "old") && is(top, "new", "new") && access(sub, F_OK) != 0);
    OK("taken off", umount(d) == 0 && is(top, "new", "new"));

    close(old);
    OK("still held", is(inner, "deep", "deep") && is(inner, "../low", "old"));
    old = open(d, O_RDONLY | O_DIRECTORY);
    OK("a new one is the mount", is(old, "new", "new"));
    close(old);
    close(top);
    OK("unmounted", umount(d) == 0);
    OK("as it was", is(path, "low", "old") && is(AT_FDCWD, "low", "old") && is(inner, "deep", "deep") &&
            access(sub, F_OK) == 0);
    close(inner);
    close(path);

    char cmd[128];
    OK("chdir away", chdir("/") == 0);
    snprintf(cmd, sizeof(cmd), "rm -r '%s'", base);
    OK("removed", system(cmd) == 0);
    printf("mount_over_open_dir: %s\n", bad ? "FAIL" : "PASS");
    return bad != 0;
}
