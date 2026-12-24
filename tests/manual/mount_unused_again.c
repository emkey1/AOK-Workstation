// A filesystem can be unmounted once nothing in it is open any more, whatever
// was done with it before, and not while something still is.
//
// Every open of anything on a sysfs kept a reference for good, so one listing
// of a second /sys, as every chroot with its own has, and umount answered
// EBUSY until AOK was restarted.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#include "test_common.h"

int main(int argc, char **argv) {
    test_init(argc, argv);
    char dir[] = "/tmp/mount_unused_XXXXXX";
    if (mkdtemp(dir) == NULL)
        return test_check(0, "mkdtemp: %s", strerror(errno)), 1;
    static const char *const types[] = {"sysfs", "proc", "tmpfs", "devpts", "mqueue", "cgroup2"};
    int tried = 0;
    for (unsigned i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        if (mount(types[i], dir, types[i], 0, NULL) < 0)
            continue; // this kernel has none, or not for us
        tried++;
        for (int round = 0; round < 3; round++) {
            DIR *d = opendir(dir);
            struct dirent *e;
            while (d != NULL && (e = readdir(d)) != NULL) {
                struct stat st;
                // Files and directories: each may be opened its own way.
                if (e->d_name[0] == '.' || fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0 ||
                        !(S_ISDIR(st.st_mode) || S_ISREG(st.st_mode)))
                    continue;
                int fd = openat(dirfd(d), e->d_name, O_RDONLY | O_NONBLOCK);
                if (fd >= 0)
                    close(fd);
            }
            if (d != NULL)
                closedir(d);
        }
        int held = open(dir, O_RDONLY | O_DIRECTORY);
        errno = 0;
        int busy = umount(dir);
        test_check(held >= 0 && busy == -1 && errno == EBUSY, "%s: unmounted while open (%d, %s)",
                   types[i], busy, strerror(errno));
        close(held);
        int done = umount(dir);
        test_check(done == 0, "%s: not unmounted after use: %s", types[i], strerror(errno));
        if (done < 0)
            umount2(dir, MNT_DETACH);
    }
    test_check(tried >= 3, "only %d filesystems could be mounted", tried);
    rmdir(dir);
    printf("mount_unused_again: %s\n", failures_total ? "FAIL" : "PASS");
    return failures_total != 0;
}
