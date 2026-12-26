// checkpoint_fanotify.c -- fanotify groups across a checkpoint. Driven by
// checkpoint_fanotify.sh: it needs ISH_GUEST_CHECKPOINT=1, and its second life is a
// separate ish run from the image (ISH_RESTORE). Deliberately does not include
// test_common.h, which would enlist it in suites that run it without either.
//
//     checkpoint_fanotify <image path>
//
// Mount IDs do not outlive a boot, and marks and events go by them: so marks of all
// three kinds, on the root and on a tmpfs, have to be of the same files after; the
// events that wait have to be read, one with the file it is of and one with a
// directory's handle and a name; and a program that waits to be allowed to open a
// file has to be asked about again. All checked in both lives.
// Prints "life: original" or "life: restored", then RESULT: PASS or FAIL <n>.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIR "/tmp/ckpt_fanotify"
#define OPEN 0x20u
#define CREATE 0x100u
#define OPEN_PERM 0x10000u
#define ONDIR 0x40000000u
#define ON_CHILD 0x08000000u

struct event { uint32_t len; uint8_t vers, pad; uint16_t meta; uint64_t mask; int32_t fd, pid; } __attribute__((packed));

static int failures;
static void check(int ok, const char *what) {
    if (!ok)
        printf("FAIL %s (errno %d)\n", what, errno);
    failures += !ok;
}
static int init(unsigned flags) {
    int g = (int) syscall(SYS_fanotify_init, flags | 2, O_RDONLY);
    check(g >= 0, "fanotify_init");
    return g;
}
static void mark(int g, unsigned flags, uint64_t mask, const char *path) {
    check(syscall(SYS_fanotify_mark, g, flags | 1, mask, AT_FDCWD, path) == 0, path);
}
static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    check(write(fd, text, strlen(text)) == (ssize_t) strlen(text), path);
    close(fd);
}
static void touch(const char *path) {
    close(open(path, O_RDONLY));
}
static int marks_of(int g) {
    char path[64], text[4096] = "";
    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", g);
    int fd = open(path, O_RDONLY), n = -1;
    if (read(fd, text, sizeof(text) - 1) < 0)
        return -1;
    close(fd);
    for (char *at = text; (at = strstr(at, "fanotify ")) != NULL; at++)
        n++;
    return n;
}
// The next event, whose file has to read `text`.
static void heard(int g, unsigned mask, const char *text, const char *what) {
    struct event e = {.fd = -1};
    char got[16] = "";
    int ok = read(g, &e, sizeof(e)) == sizeof(e) && e.mask == mask && read(e.fd, got, 15) >= 0 && strcmp(got, text) == 0;
    if (!ok)
        printf("  event %#llx \"%s\"\n", (unsigned long long) e.mask, got);
    check(ok, what);
    if (e.fd >= 0)
        close(e.fd);
}
static void silent(int g, const char *what) {
    struct event e;
    check(read(g, &e, sizeof(e)) < 0 && errno == EAGAIN, what);
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    mkdir(DIR, 0700);
    mkdir(DIR "/ram", 0700);
    if (mount("none", DIR "/ram", "tmpfs", 0, NULL) != 0)
        perror("mount");
    put(DIR "/f", "root"), put(DIR "/other", "other"), put(DIR "/asked", "asked");
    put(DIR "/ram/f", "ram"), put(DIR "/ram/quiet", "quiet"), mkdir(DIR "/ram/d", 0700);

    int files = init(0), whole = init(0), mounts = init(0), names = init(0xc00), asks = init(4);
    mark(files, 0, OPEN, DIR "/f");
    mark(files, 0, OPEN, DIR "/ram/f");
    mark(whole, 0x100, OPEN, DIR "/ram");
    mark(whole, 0x60, OPEN, DIR "/ram/quiet");
    mark(mounts, 0x10, OPEN, DIR "/ram");
    mark(names, 0, CREATE | ONDIR, DIR "/ram/d");
    mark(asks, 0, OPEN_PERM, DIR "/asked");

    // What waits at the save, and is read after it in both lives.
    touch(DIR "/f");
    touch(DIR "/ram/f");
    mkdir(DIR "/ram/d/new", 0700);
    struct event e = {.fd = -1};
    struct pollfd p = {.fd = asks, .events = POLLIN};
    pid_t child = fork();
    if (child == 0) {
        // Asked about, and the question read and not answered, at the save.
        close(asks);
        _exit(open(DIR "/asked", O_RDONLY) < 0 ? 1 : 0);
    }
    check(poll(&p, 1, 5000) == 1 && read(asks, &e, sizeof(e)) == sizeof(e), "the question");

    printf("A-BEFORE-SAVE\n");
    fflush(stdout);
    char status[4096] = "";
    int fd = open("/proc/ish/checkpoint", O_WRONLY);
    dprintf(fd, "save %s\n", argv[1]);
    close(fd);
    fd = open("/proc/ish/checkpoint", O_RDONLY);
    if (read(fd, status, sizeof(status) - 1) < 0)
        perror("/proc/ish/checkpoint");
    close(fd);
    char *line = strstr(status, "restored ");
    int restored = line != NULL && strncmp(line + 9 + strspn(line + 9, " "), "yes", 3) == 0;
    printf("life: %s\n", restored ? "restored" : "original");

    check(marks_of(files) == 2 && marks_of(whole) == 2 && marks_of(mounts) == 1 && marks_of(names) == 1 &&
            marks_of(asks) == 1, "the marks");
    heard(files, OPEN, "root", "the event of a file on the root");
    heard(files, OPEN, "ram", "the event of a file on the tmpfs");
    heard(whole, OPEN, "ram", "the event of the filesystem's mark");
    heard(mounts, OPEN, "ram", "the event of the mount's mark");
    struct { struct event e; uint8_t type, pad; uint16_t len; uint64_t fsid; uint32_t bytes; int type2; unsigned char id[64]; } __attribute__((packed)) r;
    struct { uint32_t bytes; int type; unsigned char id[128]; } h = {.bytes = 128};
    int mount_id;
    check(read(names, &r, sizeof(r)) > 0 && r.e.mask == (CREATE | ONDIR) && r.type == 2, "the event with a name");
    check(syscall(SYS_name_to_handle_at, AT_FDCWD, DIR "/ram/d", &h, &mount_id, 0) == 0 && h.bytes == r.bytes &&
            memcmp(h.id, r.id, h.bytes) == 0 && strcmp((char *) r.id + r.bytes, "new") == 0, "its handle and name");

    // And the marks at work.
    silent(files, "nothing more of the files");
    touch(DIR "/other"), touch(DIR "/ram/quiet");
    silent(files, "a file with no mark");
    silent(whole, "a file that is ignored");
    heard(mounts, OPEN, "quiet", "a file on the mount");
    touch(DIR "/f"), touch(DIR "/ram/f");
    heard(files, OPEN, "root", "the file on the root");
    heard(files, OPEN, "ram", "the file on the tmpfs");
    heard(whole, OPEN, "ram", "a file on the filesystem");
    heard(mounts, OPEN, "ram", "it on the mount");
    rmdir(DIR "/ram/d/new"), mkdir(DIR "/ram/d/new2", 0700), rmdir(DIR "/ram/d/new2");
    check(read(names, &r, sizeof(r)) > 0 && r.e.mask == (CREATE | ONDIR), "a new name");

    // Asked again, and allowed.
    close(e.fd);
    check(poll(&p, 1, 5000) == 1 && read(asks, &e, sizeof(e)) == sizeof(e) && e.mask == OPEN_PERM, "the question, again");
    struct { int32_t fd; uint32_t answer; } a = {e.fd, 1};
    check(write(asks, &a, sizeof(a)) == sizeof(a), "the answer");
    int ended = -1;
    check(waitpid(child, &ended, 0) == child && ended == 0, "the program that waited");
    printf(failures ? "RESULT: FAIL %d\n" : "RESULT: PASS\n", failures);
    fflush(stdout);
    return failures != 0;
}
