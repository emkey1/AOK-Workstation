// What checkpoint_overlay.sh saves and restores: an overlay, and a program using
// it. Its directory (argv[1]) is on the root or on a tmpfs, and the overlay was
// mounted with relative paths, which mean nothing to a restore.
//
// "before" checks run, then it says it is ready (READY, on /realmnt) and waits
// for "go" there, which comes after the restore.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static const char *when = "before";
static const char *dir;

static void check(const char *what, int ok, const char *got) {
    printf("%s %s %s%s%s\n", ok ? "OK" : "BAD", what, when, ok ? "" : ": ", ok ? "" : got);
    fflush(stdout);
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) < 0)
        check(path, 0, strerror(errno));
    close(fd);
}

static const char *get_fd(int fd, off_t at) {
    static char buf[256];
    ssize_t n = pread(fd, buf, sizeof(buf) - 1, at);
    if (n < 0)
        return strerror(errno);
    buf[n] = '\0';
    return buf;
}

static void reads(const char *path, const char *want) {
    int fd = open(path, O_RDONLY);
    const char *got = fd < 0 ? strerror(errno) : get_fd(fd, 0);
    check(path, strcmp(got, want) == 0, got);
    close(fd);
}

static void names(void) {
    reads("m/lower", "from below");
    reads("m/changed", "changed");
    reads("m/upper", "from above");
    reads("m/d/one", "1");
    reads("m/d/two", "2");
    reads("m/gone", strerror(ENOENT));
    reads("m/op/old", strerror(ENOENT));
}

int main(int argc, char **argv) {
    dir = argc > 1 ? argv[1] : ".";
    umask(022);
    if (chdir(dir) < 0) {
        check("chdir", 0, strerror(errno));
        return 1;
    }
    static const char *const dirs[] = {"l1", "l2", "u", "w", "m", "l1/d", "l2/d", "l1/op"};
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        mkdir(dirs[i], 0755);
    put("l1/lower", "from below"); put("l1/changed", "as it was"); put("l1/gone", "x");
    put("l1/d/one", "1"); put("l2/d/two", "2"); put("l1/op/old", "x"); put("l1/later", "lower text");
    mkfifo("l1/fifo", 0644);
    int r = mount("overlay", "m", "overlay", 0, "lowerdir=l2:l1,upperdir=u,workdir=w");
    check("mount", r == 0, strerror(errno));
    put("m/changed", "changed"); put("m/upper", "from above");
    unlink("m/gone"); unlink("m/op/old"); rmdir("m/op"); mkdir("m/op", 0755);
    names();

    char c[16] = "";
    int lower = open("m/later", O_RDONLY);
    r = (int) read(lower, c, 6);
    check("lower file read in part", r == 6 && strcmp(c, "lower ") == 0, c);
    int upper = open("m/log", O_RDWR | O_CREAT | O_APPEND, 0644);
    r = (int) write(upper, "first ", 6);
    int nameless = open("m/tmp", O_RDWR | O_CREAT, 0600);
    r += (int) write(nameless, "nameless", 8);
    unlink("m/tmp");
    check("writes", r == 14, "short");
    int fifo = open("m/fifo", O_RDWR | O_NONBLOCK);
    r = (int) write(fifo, "in the pipe", 11);
    check("FIFO written", r == 11, strerror(errno));
    put("/realmnt/ready", "ready\n");
    while (access("/realmnt/go", F_OK) != 0)
        usleep(50000);
    when = "after";

    char line[4096], *found = NULL;
    FILE *mounts = fopen("/proc/self/mounts", "r");
    while (mounts != NULL && found == NULL && fgets(line, sizeof(line), mounts))
        if (strstr(line, " overlay ") != NULL && strstr(line, "/m ") != NULL)
            found = line;
    check("still mounted", found != NULL && strstr(line, "upperdir=") != NULL, line);
    names();
    struct stat s, below;
    check("inode number", stat("m/lower", &s) == 0 && stat("l1/lower", &below) == 0 &&
            s.st_ino == below.st_ino, "not the lower file's");
    memset(c, 0, sizeof(c));
    r = (int) read(lower, c, 4);
    check("lower file read on", r == 4 && strcmp(c, "text") == 0, c);
    r = (int) write(upper, "second", 6);
    check("log appended", r == 6 && strcmp(get_fd(upper, 0), "first second") == 0, get_fd(upper, 0));
    check("nameless file", strcmp(get_fd(nameless, 0), "nameless") == 0, get_fd(nameless, 0));
    memset(c, 0, sizeof(c));
    r = (int) read(fifo, c, sizeof(c) - 1);
    check("FIFO's contents", r == 11 && strcmp(c, "in the pipe") == 0, c);
    put("m/later", "copied up");
    check("copy-up under an open file", strcmp(get_fd(lower, 0), "copied up") == 0, get_fd(lower, 0));
    check("is in the upper directory", access("u/later", F_OK) == 0, strerror(errno));
    check("unlink", unlink("m/d/one") == 0 && access("m/d/one", F_OK) != 0, strerror(errno));
    check("lower file left alone", access("l1/d/one", F_OK) == 0, strerror(errno));
    close(lower); close(upper); close(nameless); close(fifo);
    check("umount", umount("m") == 0, strerror(errno));
    printf("DONE\n");
    return 0;
}
