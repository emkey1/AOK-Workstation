// What is told of each thing that can be done to a file, by fanotify in each of
// its ways of telling and by inotify: every operation below is done with twelve
// listeners about, and what each of them reads is compared with what the same
// operation gave on Linux 6.18 (fanotify_events.h, which `fanotify_events -p`
// writes there).
//
// An event is its mask in hex, and with it the name of the file its descriptor
// is of, or its records: {type file name}, the file being told by its handle.
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define ONDIR 0x40000000u
#define ON_CHILD 0x08000000u
#define RENAMES 0x10000000u
#define ALL 0xfffu
#define FD_ONES 0x103bu // what a descriptor can go with

#define ADD 1
#define MOUNTS 0x10
#define FILESYSTEM 0x100

static int fails;
static const char *base;
static char dir[256];

static long mark(int g, unsigned flags, uint64_t mask, const char *path) {
#if __SIZEOF_LONG__ == 4
    return syscall(SYS_fanotify_mark, g, flags, (unsigned) mask, (unsigned) (mask >> 32), AT_FDCWD, path);
#else
    return syscall(SYS_fanotify_mark, g, flags, mask, AT_FDCWD, path);
#endif
}

// ---- the files, by their handles ----

struct handle { unsigned bytes; int type; unsigned char id[128]; };
static struct { struct handle h; char name[32]; } known[64];
static int nknown;

static void know(const char *path, const char *name) {
    struct handle h = {.bytes = sizeof(h.id)};
    int mount;
    if (syscall(SYS_name_to_handle_at, AT_FDCWD, path, &h, &mount, 0x200) < 0)
        return;
    for (int i = 0; i < nknown; i++) {
        if (known[i].h.bytes == h.bytes && memcmp(known[i].h.id, h.id, h.bytes) == 0) {
            snprintf(known[i].name, sizeof(known[i].name), "%s", name);
            return;
        }
    }
    known[nknown].h = h;
    snprintf(known[nknown++].name, sizeof(known[0].name), "%s", name);
}

// Every file there is, before and after each operation.
static void know_all(void) {
    static const char *names[] = {".", "f", "g", "d", "d/x", "l", "s", "p", "n", "m", "y", "sock", "e", "tmp"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(*names); i++) {
        int seen = 0;
        struct handle h = {.bytes = sizeof(h.id)};
        int mount;
        if (syscall(SYS_name_to_handle_at, AT_FDCWD, names[i], &h, &mount, 0x200) < 0)
            continue;
        for (int k = 0; k < nknown; k++)
            seen |= known[k].h.bytes == h.bytes && memcmp(known[k].h.id, h.id, h.bytes) == 0;
        if (!seen)
            know(names[i], names[i]);
    }
}

static const char *known_as(const unsigned char *at) {
    struct handle h;
    memcpy(&h, at, 8);
    for (int i = 0; i < nknown; i++) {
        if (known[i].h.bytes == h.bytes && known[i].h.type == h.type && memcmp(known[i].h.id, at + 8, h.bytes) == 0)
            return known[i].name;
    }
    return "?";
}

// ---- the listeners ----

enum { FD_DIR, FD_MOUNT, FID_DIR, DFID_DIR, BOTH_DIR, NAME_DIR, ALL_FS, DFID_FS, TARGET_DIR, FID_FILE, NAME_FILE,
    INOTIFY_DIR, INOTIFY_FILE, NLISTEN };
static const char *const listener_names[] = {"fd dir", "fd mount", "fid dir", "dfid dir", "fid+dfid dir",
    "name dir", "all fs", "dfid fs", "target dir", "fid file", "name file", "inotify dir", "inotify file"};
static int listeners[NLISTEN];

static void listen_one(int i, unsigned init, unsigned flags, uint64_t mask, const char *path) {
    listeners[i] = (int) syscall(SYS_fanotify_init, init | 3, O_RDONLY);
    if (listeners[i] < 0 || mark(listeners[i], ADD | flags, mask, path) < 0) {
        printf("FAIL listener \"%s\": %s\n", listener_names[i], strerror(errno));
        fails++;
    }
}

static void listen_all(bool own) {
    for (int i = 0; i < NLISTEN; i++)
        listeners[i] = -1;
    listen_one(FD_DIR, 0, 0, FD_ONES | ONDIR | ON_CHILD, ".");
    listen_one(FID_DIR, 0x200, 0, ALL | ONDIR | ON_CHILD, ".");
    listen_one(DFID_DIR, 0x400, 0, ALL | ONDIR | ON_CHILD, ".");
    listen_one(BOTH_DIR, 0x600, 0, ALL | ONDIR | ON_CHILD, ".");
    listen_one(NAME_DIR, 0xc00, 0, ALL | RENAMES | ONDIR | ON_CHILD, ".");
    listen_one(TARGET_DIR, 0x1e00, 0, ALL | RENAMES | ONDIR | ON_CHILD, ".");
    listen_one(FID_FILE, 0x200, 0, ALL, "f");
    listen_one(NAME_FILE, 0xe00, 0, ALL, "f");
    if (own) {
        // Everything on the filesystem, which is no one else's.
        listen_one(FD_MOUNT, 0, MOUNTS, FD_ONES | ONDIR, ".");
        listen_one(ALL_FS, 0xe00, FILESYSTEM, ALL | RENAMES | ONDIR, ".");
        listen_one(DFID_FS, 0x400, FILESYSTEM, ALL | ONDIR, ".");
    }
    listeners[INOTIFY_DIR] = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    listeners[INOTIFY_FILE] = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_add_watch(listeners[INOTIFY_DIR], ".", IN_ALL_EVENTS) < 0 ||
            inotify_add_watch(listeners[INOTIFY_FILE], "f", IN_ALL_EVENTS) < 0) {
        printf("FAIL inotify: %s\n", strerror(errno));
        fails++;
    }
}

static char text[4096];
static void say(const char *format, ...) {
    size_t at = strlen(text);
    va_list args;
    va_start(args, format);
    vsnprintf(text + at, sizeof(text) - at, format, args);
    va_end(args);
}

static void hear_fanotify(int g) {
    static unsigned char buf[65536] __attribute__((aligned(8)));
    ssize_t n;
    while ((n = read(g, buf, sizeof(buf))) > 0) {
        for (ssize_t at = 0; at < n;) {
            struct { uint32_t len; uint8_t vers, pad; uint16_t meta; uint64_t mask; int32_t fd, pid; } __attribute__((packed)) m;
            memcpy(&m, buf + at, sizeof(m));
            say("%s%llx", text[0] ? " " : "", (unsigned long long) m.mask);
            if (m.vers != 3 || m.meta != 24)
                say("!version");
            if (m.pid != getpid())
                say("!pid");
            if (m.fd >= 0) {
                char link[64], path[PATH_MAX] = "";
                snprintf(link, sizeof(link), "/proc/self/fd/%d", m.fd);
                ssize_t len = readlink(link, path, sizeof(path) - 1);
                path[len < 0 ? 0 : len] = '\0';
                const char *name = strcmp(path, dir) == 0 ? "." :
                    strncmp(path, dir, strlen(dir)) == 0 ? path + strlen(dir) + 1 : path;
                say(":%s", name);
                close(m.fd);
            }
            for (ssize_t r = at + m.meta; r < at + m.len;) {
                uint16_t len;
                memcpy(&len, buf + r + 2, sizeof(len));
                uint32_t bytes;
                memcpy(&bytes, buf + r + 12, sizeof(bytes));
                say("{%d %s", buf[r], known_as(buf + r + 12));
                if (buf[r] == 2 || buf[r] == 10 || buf[r] == 12)
                    say(" %s", (char *) buf + r + 20 + bytes);
                say("}");
                if (len % 4 != 0 || len < 20 + bytes)
                    say("!length");
                r += len;
            }
            at += m.len;
        }
    }
}

static void hear_inotify(int g) {
    static char buf[65536] __attribute__((aligned(8)));
    ssize_t n;
    while ((n = read(g, buf, sizeof(buf))) > 0) {
        for (ssize_t at = 0; at < n;) {
            struct inotify_event e;
            memcpy(&e, buf + at, sizeof(e));
            say("%s%x", text[0] ? " " : "", e.mask);
            if (e.len > 0)
                say(":%s", buf + at + sizeof(e));
            at += (ssize_t) (sizeof(e) + e.len);
        }
    }
}

// ---- the operations, each in a directory with f, g, d/ and d/x in it ----

static char some[64];
static void failed(const char *what) {
    say("%s: %s; ", what, strerror(errno));
}
#define TRY(call) do { if ((call) < 0) failed(#call); } while (0)

static int opened(const char *path, int flags) {
    int fd = open(path, flags, 0644);
    if (fd < 0)
        failed(path);
    return fd;
}

static void do_open(void) { close(opened("f", O_RDONLY)); }
static void do_open_dir(void) { close(opened("d", O_RDONLY)); }
static void do_open_self(void) { close(opened(".", O_RDONLY)); }
static void do_open_place(void) { close(opened("f", O_PATH)); }
static void do_open_empty(void) { close(opened("f", O_WRONLY | O_TRUNC)); }
static void do_open_other(void) { close(opened("d/x", O_RDONLY)); }
static void do_open_fifo(void) { close(opened("p", O_RDWR)); }
static int at;
static void open_rdwr(void) { at = opened("f", O_RDWR); }
static void do_read(void) { TRY(read(at, some, 4)); TRY(read(at, some, 0)); }
static void do_read_end(void) { TRY(lseek(at, 0, SEEK_END)); TRY(read(at, some, 4)); }
static void do_pread(void) { TRY(pread(at, some, 4, 1)); }
static void do_readv(void) { struct iovec v = {some, 4}; TRY(readv(at, &v, 1)); }
static void do_preadv(void) { struct iovec v = {some, 4}; TRY(preadv(at, &v, 1, 1)); }
static void do_write(void) { TRY(write(at, "aaaa", 4)); TRY(write(at, "aaaa", 4)); }
static void do_pwrite(void) { TRY(pwrite(at, "aaaa", 4, 1)); }
static void do_writev(void) { struct iovec v = {some, 4}; TRY(writev(at, &v, 1)); }
static void do_pwritev(void) { struct iovec v = {some, 4}; TRY(pwritev(at, &v, 1, 1)); }
static int to;
static void open_two(void) { open_rdwr(); to = opened("g", O_RDWR); }
static void do_sendfile(void) { TRY(sendfile(to, at, NULL, 4)); }
static void do_copy(void) { TRY(syscall(SYS_copy_file_range, at, NULL, to, NULL, 4, 0)); }
static void do_splice(void) {
    int p[2];
    TRY(pipe(p));
    TRY(syscall(SYS_splice, at, NULL, p[1], NULL, 4, 0));
    TRY(syscall(SYS_splice, p[0], NULL, to, NULL, 4, 0));
    close(p[0]);
    close(p[1]);
}
static void do_truncate(void) { TRY(truncate("f", 2)); }
static void do_ftruncate(void) { TRY(ftruncate(at, 2)); }
static void do_fallocate(void) { TRY(fallocate(at, 0, 0, 100)); }
static void do_fallocate_keep(void) { TRY(fallocate(at, 1, 0, 100)); }
static void do_punch(void) { TRY(fallocate(at, 3, 0, 1)); }
static void do_chmod(void) { TRY(chmod("f", 0600)); }
static void do_fchmod(void) { TRY(fchmod(at, 0600)); }
static void do_chown(void) { TRY(chown("f", 1, 1)); }
static void do_chmod_dir(void) { TRY(chmod("d", 0700)); }
static void do_chmod_self(void) { TRY(chmod(".", 0711)); }
static void do_utimes(void) { TRY(utimes("f", NULL)); }
static void do_mtime(void) { struct timespec t[2] = {{0, UTIME_OMIT}, {5, 0}}; TRY(utimensat(AT_FDCWD, "f", t, 0)); }
static void do_atime(void) { struct timespec t[2] = {{5, 0}, {0, UTIME_OMIT}}; TRY(utimensat(AT_FDCWD, "f", t, 0)); }
static void do_futimens(void) { struct timespec t[2] = {{5, 0}, {5, 0}}; TRY(futimens(at, t)); }
static void do_list(void) {
    DIR *d = opendir("d");
    while (readdir(d) != NULL);
    closedir(d);
}
static void do_create(void) { close(opened("n", O_CREAT | O_EXCL | O_WRONLY)); }
static void do_mkdir(void) { TRY(mkdir("m", 0755)); }
static void do_symlink(void) { TRY(symlink("f", "s")); }
static void do_mknod(void) { TRY(mknod("n", S_IFIFO | 0644, 0)); }
static void do_link(void) { TRY(link("f", "l")); }
static void do_bind(void) {
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "sock"};
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    TRY(bind(s, (void *) &a, sizeof(a)));
    close(s);
}
static void do_rename(void) { TRY(rename("f", "y")); }
static void do_rename_over(void) { TRY(rename("f", "g")); }
static void do_rename_over_f(void) { TRY(rename("g", "f")); }
static void do_rename_dir(void) { TRY(rename("d", "m")); }
static void do_rename_out(void) { TRY(rename("f", "d/y")); }
static void do_rename_in(void) { TRY(rename("d/x", "y")); }
static void do_rename_same(void) { TRY(rename("f", "f")); }
static void do_rename_link(void) { TRY(rename("f", "l")); TRY(access("f", F_OK)); TRY(access("l", F_OK)); }
static void add_link(void) { TRY(link("f", "l")); }
static void do_exchange(void) { TRY(syscall(SYS_renameat2, AT_FDCWD, "f", AT_FDCWD, "g", 2)); }
static void do_unlink(void) { TRY(unlink("f")); }
static void do_unlink_g(void) { TRY(unlink("g")); }
static void do_close(void) { TRY(close(at)); at = -1; }
static void do_unlink_close(void) { do_unlink(); do_close(); }
static void do_rmdir(void) { TRY(unlink("d/x")); TRY(rmdir("d")); }
static void do_unlink_fifo(void) { TRY(unlink("p")); }
static void do_failed(void) {
    int ok = open("f", O_CREAT | O_EXCL | O_RDWR, 0600) < 0 && mkdir("d", 0755) < 0 && rmdir("d") < 0 &&
        unlink("none") < 0 && rename("none", "f") < 0 && link("g", "f") < 0 && open("f", O_DIRECTORY) < 0;
    if (!ok)
        failed("what must fail");
}
static void do_stat(void) { struct stat s; TRY(stat("f", &s)); TRY(access("f", R_OK)); TRY(readlink("/proc/self/exe", some, 4)); }

static const struct op { const char *name; void (*first)(void), (*run)(void); } ops[] = {
    {"stat", NULL, do_stat}, {"calls that fail", NULL, do_failed},
    {"open", NULL, do_open}, {"open a directory", NULL, do_open_dir}, {"open the directory", NULL, do_open_self},
    {"open O_PATH", NULL, do_open_place}, {"open O_TRUNC", NULL, do_open_empty},
    {"open in another", NULL, do_open_other}, {"open a FIFO", NULL, do_open_fifo},
    {"list", NULL, do_list},
    {"read", open_rdwr, do_read}, {"read at the end", open_rdwr, do_read_end}, {"pread", open_rdwr, do_pread},
    {"readv", open_rdwr, do_readv}, {"preadv", open_rdwr, do_preadv},
    {"write twice", open_rdwr, do_write}, {"pwrite", open_rdwr, do_pwrite}, {"writev", open_rdwr, do_writev},
    {"pwritev", open_rdwr, do_pwritev}, {"sendfile", open_two, do_sendfile},
    {"copy_file_range", open_two, do_copy}, {"splice", open_two, do_splice},
    {"close", open_rdwr, do_close},
    {"truncate", NULL, do_truncate}, {"ftruncate", open_rdwr, do_ftruncate},
    {"fallocate", open_rdwr, do_fallocate}, {"fallocate, size kept", open_rdwr, do_fallocate_keep},
    {"punch a hole", open_rdwr, do_punch},
    {"chmod", NULL, do_chmod}, {"fchmod", open_rdwr, do_fchmod}, {"chown", NULL, do_chown},
    {"chmod a directory", NULL, do_chmod_dir}, {"chmod the directory", NULL, do_chmod_self},
    {"utimes", NULL, do_utimes}, {"mtime alone", NULL, do_mtime}, {"atime alone", NULL, do_atime},
    {"futimens", open_rdwr, do_futimens},
    {"create", NULL, do_create}, {"mkdir", NULL, do_mkdir}, {"symlink", NULL, do_symlink},
    {"mknod", NULL, do_mknod}, {"link", NULL, do_link}, {"bind", NULL, do_bind},
    {"rename", NULL, do_rename}, {"rename over g", NULL, do_rename_over}, {"rename over f", NULL, do_rename_over_f},
    {"rename a directory", NULL, do_rename_dir}, {"rename out", NULL, do_rename_out},
    {"rename in", NULL, do_rename_in}, {"rename to itself", NULL, do_rename_same},
    {"rename to its link", add_link, do_rename_link}, {"exchange", NULL, do_exchange},
    {"unlink", NULL, do_unlink}, {"unlink an unmarked one", NULL, do_unlink_g},
    {"unlink an open one", open_rdwr, do_unlink}, {"unlink an open one, close", open_rdwr, do_unlink_close},
    {"unlink one of two", add_link, do_unlink}, {"rmdir", NULL, do_rmdir}, {"unlink a FIFO", NULL, do_unlink_fifo},
};

static const struct { const char *op, *listener, *heard; } wanted[] = {
#include "fanotify_events.h"
};

static void check(bool print, bool own, const char *op, const char *listener) {
    if (print) {
        if (text[0] != '\0')
            printf("{\"%s\", \"%s\", \"%s\"},\n", op, listener, text);
        return;
    }
    const char *want = "";
    for (unsigned i = 0; i < sizeof(wanted) / sizeof(*wanted); i++) {
        if (strcmp(wanted[i].op, op) == 0 && strcmp(wanted[i].listener, listener) == 0)
            want = wanted[i].heard;
    }
    if (strcmp(text, want) != 0) {
        printf("FAIL %s, %s, on %s: \"%s\", not \"%s\"\n", op, listener, own ? "tmpfs" : base, text, want);
        fails++;
    }
}

static void put(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY, 0644);
    if (fd < 0 || write(fd, "0123456789", 10) != 10) {
        printf("FAIL %s: %s\n", path, strerror(errno));
        fails++;
    }
    close(fd);
}

static void run(const struct op *op, bool print, bool own) {
    char scratch[128];
    snprintf(scratch, sizeof(scratch), "%s/fan.XXXXXX", base);
    if (mkdtemp(scratch) == NULL || chdir(scratch) < 0 || (own && mount("fan", scratch, "tmpfs", 0, NULL) < 0) ||
            chdir(scratch) < 0 || mkdir("w", 0755) < 0 || chdir("w") < 0 || getcwd(dir, sizeof(dir)) == NULL ||
            mkdir("d", 0755) < 0 || mkfifo("p", 0644) < 0) {
        printf("FAIL cannot make a place in %s: %s\n", base, strerror(errno));
        fails++;
        return;
    }
    put("f");
    put("g");
    put("d/x");
    nknown = 0;
    at = to = -1;
    if (op->first != NULL)
        op->first();
    know_all();
    listen_all(own);
    text[0] = '\0';
    op->run();
    if (text[0] != '\0') {
        printf("FAIL %s: %s\n", op->name, text);
        fails++;
    }
    int saved = open(".", O_PATH);
    know_all();
    for (int i = 0; i < NLISTEN; i++) {
        text[0] = '\0';
        if (listeners[i] < 0)
            continue;
        if (i >= INOTIFY_DIR)
            hear_inotify(listeners[i]);
        else
            hear_fanotify(listeners[i]);
        check(print, own, op->name, listener_names[i]);
    }
    for (int i = 0; i < NLISTEN; i++)
        close(listeners[i]);
    close(saved);
    close(at);
    close(to);
    static const char *left[] = {"f", "g", "l", "s", "p", "n", "y", "sock", "d/x", "d/y", "m/x"};
    for (unsigned i = 0; i < sizeof(left) / sizeof(*left); i++)
        unlink(left[i]);
    rmdir("d");
    rmdir("m");
    if (chdir("..") < 0 || rmdir("w") < 0 || chdir("/") < 0 || (own && umount(scratch) < 0) || rmdir(scratch) < 0) {
        printf("FAIL %s: cleaning up: %s\n", op->name, strerror(errno));
        fails++;
    }
}

int main(int argc, char **argv) {
    bool print = argc > 1 && strcmp(argv[1], "-p") == 0;
    alarm(60);
    base = "/tmp";
    for (unsigned i = 0; i < sizeof(ops) / sizeof(*ops); i++) {
        run(&ops[i], print, true);
        if (!print)
            run(&ops[i], print, false);
    }
    if (!print)
        printf("fanotify_events: %s\n", fails == 0 ? "PASS" : "FAIL");
    return fails != 0;
}
