// Changing a symlink through a descriptor that holds it (O_PATH | O_NOFOLLOW):
// by its /proc/self/fd link, and with AT_EMPTY_PATH.
//
// AOK walked on from the /proc link through the symlink, so chown, chmod and
// utimensat changed the file it points at, or were ENOENT where there is none.
// fuse-overlayfs changes a symlink's owner that way. AT_EMPTY_PATH said it had
// changed the owner and had not, and utimensat refused it. The answers here
// are what Linux 6.12 gave.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include "test_common.h"

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

static struct stat of(const char *path) {
    struct stat s = {0};
    if (lstat(path, &s) != 0)
        test_check(0, "lstat %s: %s", path, strerror(errno));
    return s;
}

static int set_times(int at, const char *path, time_t when, int flags) {
    struct timespec t[2] = {{when, 0}, {when, 0}};
    return utimensat(at, path, t, flags);
}

static void check_link(const char *name, const char *again) {
    char link[64], below[80];
    struct stat s, file = of("file");
    int fd = open(name, O_PATH | O_NOFOLLOW);
    test_check(fd >= 0, "%s: open: %s", name, strerror(errno));
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);

    test_check(stat(link, &s) == 0 && S_ISLNK(s.st_mode) && s.st_ino == of(name).st_ino, "%s: stat finds the symlink", name);
    test_check_eq("utimensat", set_times(AT_FDCWD, link, 1000, 0), 0);
    test_check_eq("sets the symlink's time", of(name).st_mtime, 1000);
    test_check_errno("chmod", chmod(link, 0600), EOPNOTSUPP);
    test_check_errno("truncate", truncate(link, 0), EINVAL);
    test_check_errno("open", open(link, O_RDONLY), ELOOP);
    test_check_eq("access", access(link, F_OK), 0);
    int held = open(link, O_PATH);
    test_check(held >= 0 && fstat(held, &s) == 0 && S_ISLNK(s.st_mode), "%s: O_PATH opens the symlink", name);
    close(held);
    snprintf(below, sizeof(below), "%s/", link);
    test_check_errno("as a directory", stat(below, &s), ENOTDIR);
    test_check_eq("link", linkat(AT_FDCWD, link, AT_FDCWD, again, AT_SYMLINK_FOLLOW), 0);
    test_check_eq("makes another name of it", of(again).st_ino, of(name).st_ino);
    test_check_eq("utimensat by handle", set_times(fd, "", 2000, AT_EMPTY_PATH), 0);
    test_check_eq("sets the symlink's too", of(name).st_mtime, 2000);
    if (geteuid() == 0) {
        test_check_eq("chown", chown(link, 12, 13), 0);
        s = of(name);
        test_check(s.st_uid == 12 && s.st_gid == 13, "%s: chown gives it away, %d:%d", name, (int) s.st_uid, (int) s.st_gid);
        test_check_eq("fchownat by handle", fchownat(fd, "", 14, 15, AT_EMPTY_PATH), 0);
        s = of(name);
        test_check(s.st_uid == 14 && s.st_gid == 15, "%s: so does fchownat, %d:%d", name, (int) s.st_uid, (int) s.st_gid);
    }
    s = of("file");
    test_check(s.st_uid == file.st_uid && s.st_gid == file.st_gid && s.st_mode == file.st_mode &&
            s.st_mtime == file.st_mtime && s.st_size == file.st_size, "%s: and the file is as it was", name);
    close(fd);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    char dir[] = "/tmp/opathsym.XXXXXX", rm[64];
    if (mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 2;
    umask(022);
    int fd = open("file", O_CREAT | O_RDWR, 0644);
    test_check_eq("write", write(fd, "text", 4), 4);
    close(fd);
    if (symlink("file", "good") != 0 || symlink("none", "dangling") != 0)
        return 2;
    check_link("good", "good2");
    check_link("dangling", "dangling2");
    // What is not a symlink, by its handle.
    fd = open("file", O_PATH);
    test_check_eq("a file by handle", set_times(fd, "", 3000, AT_EMPTY_PATH), 0);
    test_check_eq("has the time", of("file").st_mtime, 3000);
    test_check_errno("not without the flag", set_times(fd, "", 4000, 0), ENOENT);
    close(fd);
    test_check_eq("the working directory", set_times(AT_FDCWD, "", 3000, AT_EMPTY_PATH), 0);
    test_check_eq("has it too", of(".").st_mtime, 3000);
    // The /proc link itself, and one to a symlink that was followed.
    fd = open("good", O_RDONLY);
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    test_check_eq("a followed one", chmod(link, 0640), 0);
    test_check_eq("is the file", of("file").st_mode & 0777, 0640);
    close(fd);
    snprintf(rm, sizeof(rm), "rm -rf %s", dir);
    if (chdir("/") != 0 || system(rm) != 0)
        printf("could not remove %s\n", dir);
    return finish_suite("opath_symlink_change");
}
