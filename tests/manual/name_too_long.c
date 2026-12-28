// A name of more than 255 bytes is ENAMETOOLONG, wherever a path is taken.
//
// AOK said ENOENT, as for any name that is not there, and creating one failed
// with whatever the host made of it.
//
// Build: gcc -O2 -o name_too_long name_too_long.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

static int failures;

static void expect(const char *where, const char *what, long r, int err, int want) {
    int got = r < 0 ? err : 0;
    if (got == want)
        return;
    printf("  FAIL: %s: %s: %s, not %s\n", where, what, strerror(got), strerror(want));
    failures++;
}
#define E(what, call, want) do { errno = 0; long r_ = (call); int e_ = errno; expect(where, what, r_, e_, want); } while (0)

static void check(const char *where) {
    char dir[64], name[300], fits[300], path[700];
    snprintf(dir, sizeof(dir), "%s/ntl.%d", where, (int) getpid());
    if (mkdir(dir, 0700) != 0 || chdir(dir) != 0)
        return;
    memset(name, 'n', 256);
    name[256] = '\0';
    memset(fits, 'f', 255);
    fits[255] = '\0';
    struct stat st;

    E("open of 255", close(open(fits, O_CREAT | O_RDWR, 0600)), 0);
    E("stat of 255", stat(fits, &st), 0);
    E("unlink of 255", unlink(fits), 0);

    E("stat", stat(name, &st), ENAMETOOLONG);
    E("lstat", lstat(name, &st), ENAMETOOLONG);
    E("access", access(name, F_OK), ENAMETOOLONG);
    E("open", open(name, O_RDONLY), ENAMETOOLONG);
    E("open O_CREAT", open(name, O_CREAT | O_RDWR, 0600), ENAMETOOLONG);
    E("open O_CREAT|O_EXCL", open(name, O_CREAT | O_EXCL | O_RDWR, 0600), ENAMETOOLONG);
    E("mkdir", mkdir(name, 0700), ENAMETOOLONG);
    E("mknod", mknod(name, S_IFIFO | 0600, 0), ENAMETOOLONG);
    E("rmdir", rmdir(name), ENAMETOOLONG);
    E("unlink", unlink(name), ENAMETOOLONG);
    E("symlink", symlink("x", name), ENAMETOOLONG);
    E("chdir", chdir(name), ENAMETOOLONG);
    E("chmod", chmod(name, 0600), ENAMETOOLONG);
    E("truncate", truncate(name, 0), ENAMETOOLONG);
    E("readlink", readlink(name, path, sizeof(path)), ENAMETOOLONG);
    E("execve", execve(name, (char *[]) {name, NULL}, (char *[]) {NULL}), ENAMETOOLONG);
    close(open("a", O_CREAT | O_RDWR, 0600));
    E("rename to", rename("a", name), ENAMETOOLONG);
    E("link to", link("a", name), ENAMETOOLONG);

    // What comes before it in the path has its own say first, and what follows none.
    snprintf(path, sizeof(path), "%s/x", name);
    E("in the middle", stat(path, &st), ENAMETOOLONG);
    snprintf(path, sizeof(path), "none/%s", name);
    E("in a directory that is not there", stat(path, &st), ENOENT);
    snprintf(path, sizeof(path), "a/%s", name);
    E("in a file", stat(path, &st), ENOTDIR);
    // The target of a link is held to it as well.
    E("symlink with a long target", symlink(name, "l"), 0);
    E("through a link", stat("l", &st), ENAMETOOLONG);
    E("the link itself", lstat("l", &st), 0);
    unlink("l");
    unlink("a");
    if (chdir("/") == 0)
        rmdir(dir);
}

int main(void) {
    alarm(60);
    check("/tmp");
    check("/var/tmp");
    check("/dev/shm");
    struct stat st;
    char path[300] = "/proc/";
    memset(path + 6, 'n', 256);
    const char *where = "/proc";
    E("stat", stat(path, &st), ENOENT);
    printf("name_too_long: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
