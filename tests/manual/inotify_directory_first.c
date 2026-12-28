// Of an event on a file, the watch on its directory hears before the one on it.
//
// AOK told them the other way round. And IN_EXCL_UNLINK, which asks not to hear of a
// file that has lost its name, did nothing; fdinfo left it and IN_ONESHOT out.
//
// Build: gcc -O2 -o inotify_directory_first inotify_directory_first.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

// Every event there is, as "watch:mask:name ".
static void expect(int line, int fd, const char *want) {
    char buf[4096] __attribute__((aligned(8))), got[1024] = "";
    ssize_t n = read(fd, buf, sizeof(buf));
    for (ssize_t at = 0; at < n;) {
        struct inotify_event *e = (struct inotify_event *) (buf + at);
        snprintf(got + strlen(got), sizeof(got) - strlen(got), "%d:%x:%s ", e->wd, e->mask, e->len ? e->name : "");
        at += (ssize_t) (sizeof(*e) + e->len);
    }
    if (strcmp(got, want) != 0) {
        printf("  FAIL: line %d: \"%s\", not \"%s\"\n", line, got, want);
        failures++;
    }
}

static void mask_shown(int fd, unsigned want) {
    char path[64], line[256];
    unsigned mask = 0;
    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
    FILE *f = fopen(path, "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
        char *at = strstr(line, " mask:");
        if (at != NULL)
            mask = (unsigned) strtoul(at + 6, NULL, 16);
    }
    if (f != NULL)
        fclose(f);
    if (mask != want) {
        printf("  FAIL: fdinfo's mask is %x, not %x\n", mask, want);
        failures++;
    }
}

int main(void) {
    alarm(60);
    char dir[] = "/tmp/indfXXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 1;
    int f = open("file", O_CREAT | O_RDWR, 0600);
    mkdir("sub", 0700);

    int in = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(in, "file", IN_ATTRIB | IN_MODIFY);
    inotify_add_watch(in, "sub", IN_ATTRIB);
    inotify_add_watch(in, ".", IN_ATTRIB | IN_MODIFY);
    fchmodat(AT_FDCWD, "file", 0640, 0);
    chmod("sub", 0750);
    expect(__LINE__, in, "3:4:file 1:4: 3:40000004:sub 2:40000004: ");
    if (write(f, "x", 1) != 1)
        failures++;
    expect(__LINE__, in, "3:2:file 1:2: ");
    close(in);

    // A file with no name left: heard of, unless asked not to.
    for (int excl = 0; excl <= 1; excl++) {
        int g = open("gone", O_CREAT | O_RDWR, 0600);
        in = inotify_init1(IN_NONBLOCK);
        inotify_add_watch(in, ".", IN_MODIFY | (excl ? IN_EXCL_UNLINK : 0));
        mask_shown(in, IN_MODIFY | (excl ? IN_EXCL_UNLINK : 0));
        if (write(g, "x", 1) != 1)
            failures++;
        expect(__LINE__, in, "1:2:gone ");
        unlink("gone");
        if (write(g, "y", 1) != 1)
            failures++;
        expect(__LINE__, in, excl ? "" : "1:2:gone ");
        // (Another file there is still of interest.)
        if (write(f, "z", 1) != 1)
            failures++;
        expect(__LINE__, in, "1:2:file ");
        close(in);
        close(g);
    }
    in = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(in, "file", IN_MODIFY | IN_ONESHOT);
    mask_shown(in, IN_MODIFY | IN_ONESHOT);
    close(in);

    unlink("file");
    rmdir("sub");
    if (chdir("/") == 0)
        rmdir(dir);
    printf("inotify_directory_first: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
