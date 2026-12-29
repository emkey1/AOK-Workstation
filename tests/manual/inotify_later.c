// A watch that comes to cover a file somebody has had open, and used, for a
// while.
//
// An open file remembers that nobody asked to hear of what is done with it, or
// each read and write would have to look for a watch (inotify_fd in
// kernel/inotify.c). It has to look again after everything that can change the
// answer: a watch made on the file, on its directory or on another name of it, a
// watch that asks for more, the file or a directory above it renamed to where a
// watch is or away from there.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int failures, in, fd;

// By number: musl has the function from Alpine 3.24 on only.
static int exchange(const char *one, const char *other) {
    return (int) syscall(SYS_renameat2, AT_FDCWD, one, AT_FDCWD, other, 2 /* RENAME_EXCHANGE */);
}

// What a read and a write of the open file are told as, all events together.
static unsigned use(void) {
    char c;
    _Alignas(struct inotify_event) char buf[4096];
    while (read(in, buf, sizeof(buf)) > 0)
        ;
    if (pread(fd, &c, 1, 0) != 1 || pwrite(fd, "x", 1, 0) != 1) {
        printf("FAIL using the file: %s\n", strerror(errno));
        failures++;
    }
    unsigned got = 0;
    ssize_t n;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        for (char *p = buf; p < buf + n;) {
            struct inotify_event *e = (void *) p;
            got |= e->mask;
            p += sizeof(*e) + e->len;
        }
    }
    return got;
}

static void expect(const char *what, unsigned want) {
    // Twice: the first look is what the file remembers.
    for (int i = 0; i < 2; i++) {
        unsigned got = use();
        if (got != want) {
            printf("FAIL %s%s: told %#x, want %#x\n", what, i ? ", again" : "", got, want);
            failures++;
        }
    }
}

static int watch(const char *path, unsigned mask) {
    int wd = inotify_add_watch(in, path, mask);
    if (wd < 0) {
        printf("FAIL watch %s: %s\n", path, strerror(errno));
        failures++;
    }
    return wd;
}

static void ok(int res, const char *what) {
    if (res != 0) {
        printf("FAIL %s: %s\n", what, strerror(errno));
        failures++;
    }
}

int main(void) {
    alarm(60);
    char dir[] = "/tmp/inlaterXXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0 || mkdir("a", 0700) != 0 || mkdir("b", 0700) != 0)
        return 2;
    const unsigned both = IN_ACCESS | IN_MODIFY;
    in = inotify_init1(IN_NONBLOCK);
    fd = open("a/f", O_RDWR | O_CREAT, 0600);
    if (in < 0 || fd < 0 || write(fd, "x", 1) != 1)
        return 2;
    // One elsewhere, that asks for everything: there is somebody listening.
    int elsewhere = watch("b", IN_ALL_EVENTS);
    expect("nobody watching", 0);

    int wd = watch("a/f", IN_MODIFY);
    expect("a watch made on the file", IN_MODIFY);
    watch("a/f", IN_ACCESS | IN_MASK_ADD);
    expect("a watch that asks for more", both);
    watch("a/f", IN_ACCESS);
    expect("a watch that asks for something else", IN_ACCESS);
    ok(inotify_rm_watch(in, wd), "rm_watch");
    expect("the watch removed", 0);

    wd = watch("a", both);
    expect("a watch made on its directory", both);
    ok(inotify_rm_watch(in, wd), "rm_watch");
    expect("that one removed", 0);

    // To where the watch is, and away.
    ok(rename("a/f", "b/f"), "rename");
    expect("renamed into the watched directory", both);
    ok(rename("b/f", "a/f"), "rename back");
    expect("renamed out of it", 0);

    // Its directory moves; what is watched is a directory's own files.
    ok(mkdir("b/sub", 0700), "mkdir");
    ok(rename("a", "b/a"), "rename its directory");
    expect("its directory renamed into the watched one", 0);
    ok(rename("b/a", "a"), "rename its directory back");
    wd = watch("a", both);
    ok(rename("a", "c"), "rename the watched directory");
    expect("the watched directory renamed", both);
    ok(rename("c", "a"), "rename it back");
    ok(inotify_rm_watch(in, wd), "rm_watch");
    expect("back, with no watch", 0);

    // By another name of the file.
    ok(link("a/f", "other"), "link");
    expect("another name", 0);
    wd = watch("other", both);
    expect("a watch made on another name of it", both);
    ok(inotify_rm_watch(in, wd), "rm_watch");
    expect("without it", 0);
    ok(unlink("other"), "unlink");

    // Exchanged with one in the watched directory.
    int g = open("b/g", O_RDWR | O_CREAT, 0600);
    close(g);
    if (exchange("a/f", "b/g") == 0) {
        expect("exchanged into the watched directory", both);
        ok(exchange("a/f", "b/g"), "exchange back");
        expect("exchanged back", 0);
    } else {
        printf("  no RENAME_EXCHANGE here: %s\n", strerror(errno));
    }

    // Through a bind mount made since, for who may make one.
    if (mkdir("bind", 0700) == 0 && mount("a", "bind", NULL, MS_BIND, NULL) == 0) {
        expect("its directory mounted elsewhere too", 0);
        wd = watch("bind", both);
        expect("a watch made through the mount", both);
        ok(inotify_rm_watch(in, wd), "rm_watch");
        ok(umount("bind"), "umount");
        expect("unmounted", 0);
    } else {
        printf("  no bind mount for this user\n");
    }

    // With its name gone, and another file with that name.
    wd = watch("a/f", both);
    ok(unlink("a/f"), "unlink");
    expect("a watched file whose name is gone", both);
    close(fd);
    fd = open("a/f", O_RDWR | O_CREAT, 0600);
    if (pwrite(fd, "x", 1, 0) != 1)
        return 2;
    expect("another file by that name", 0);

    ok(inotify_rm_watch(in, elsewhere), "rm_watch");
    close(fd);
    unlink("a/f");
    unlink("b/g");
    rmdir("b/sub");
    rmdir("bind");
    rmdir("a");
    rmdir("b");
    if (chdir("/") == 0)
        rmdir(dir);
    printf(failures != 0 ? "inotify_later: FAIL (%d)\n" : "inotify_later: PASS\n", failures);
    return failures != 0;
}
