// What runc and crun ask of the kernel before they start a container.
//
// runc (filepath-securejoin) takes a /proc for a real one only when its top is
// inode 1, PROC_ROOT_INO: "unsafe procfs detected: incorrect procfs root inode
// number". crun starts itself again from a read-only copy of its own mount
// (open_tree(OPEN_TREE_CLONE), mount_setattr, execveat), and knows the copy by
// fstatfs of /proc/self/exe saying ST_RDONLY; when it did not say so, crun
// started itself again for ever. Its descriptor of the copy is close-on-exec, so
// the copy is on no list by then and only the running program holds it: a file
// on a mount that is gone keeps the mount's settings, opened again too.
//
// Then, in the container's own namespaces, crun makes its root by
// pivot_root(".", ".") and unmounts "." until it is refused. The old root goes
// the first time. The second it is the caller's directory still and on no mount,
// EINVAL; here it unmounted the root of the namespace the caller had come from.
// And it makes the container's /dev/kmsg on a tmpfs, which crashed AOK.
//
// Mounts need CAP_SYS_ADMIN: as an ordinary user it enters a user namespace.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#define NR_open_tree 428
#define NR_mount_setattr 442
#define OPEN_TREE_CLONE_ 1
#define OPEN_TREE_CLOEXEC_ O_CLOEXEC
#define ATTR_RDONLY 1
struct attr { unsigned long long set, clr, propagation, userns_fd; };

static int fails;
#define CHECK(ok, ...) do { bool_t ok_ = (ok); printf(ok_ ? "ok    " : "FAIL  "); printf(__VA_ARGS__); \
    printf("\n"); if (!ok_) fails++; } while (0)
typedef int bool_t;

// ST_RDONLY as fstatfs says it: 1, 0, or -1.
static int fd_readonly(int fd) {
    struct statfs s;
    return fstatfs(fd, &s) < 0 ? -1 : (s.f_flags & ST_RDONLY) != 0;
}
static int path_readonly(const char *path) {
    struct statfs s;
    return statfs(path, &s) < 0 ? -1 : (s.f_flags & ST_RDONLY) != 0;
}

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        if (write(fd, text, strlen(text)) < 0)
            perror(path);
        close(fd);
    }
}

// The program again, from the read-only copy: what it is told of itself.
static int started_again(void) {
    int exe = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    int again = open("/proc/self/exe", O_PATH | O_CLOEXEC);
    int bits = 0;
    if (exe >= 0 && fd_readonly(exe) == 1)
        bits |= 1;
    if (again >= 0 && fd_readonly(again) == 1)
        bits |= 2;
    if (path_readonly("/proc/self/exe") == 1)
        bits |= 4;
    char link[4096];
    if (readlink("/proc/self/exe", link, sizeof(link)) > 0)
        bits |= 8;
    int writes = open("/proc/self/exe", O_RDWR | O_CLOEXEC);
    if (writes < 0 && (errno == EROFS || errno == ETXTBSY))
        bits |= 16;
    return bits;
}

static int mounts_listed(void) {
    char buf[65536];
    int lines = 0, fd = open("/proc/self/mountinfo", O_RDONLY);
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0)
        for (ssize_t i = 0; i < n; i++)
            lines += buf[i] == '\n';
    close(fd);
    return lines;
}

// crun's way into a container's root. What went as it should, in bits.
static int enter_root(const char *root) {
    if (unshare(CLONE_NEWNS) < 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 ||
            mount("container", root, "tmpfs", 0, NULL) < 0)
        return 0;
    int old = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC), new = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    int bits = 0;
    if (fchdir(new) == 0 && syscall(SYS_pivot_root, ".", ".") == 0 && fchdir(old) == 0)
        bits |= 1;
    if (mount(NULL, ".", NULL, MS_REC | MS_PRIVATE, NULL) == 0)
        bits |= 2;
    if (umount2(".", MNT_DETACH) == 0)
        bits |= 4;
    errno = 0;
    if (umount2(".", MNT_DETACH) < 0 && errno == EINVAL)
        bits |= 8;
    if (mount("x", ".", "tmpfs", 0, NULL) < 0)
        bits |= 16;
    if (chdir("/") == 0 && mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0)
        bits |= 32;
    struct stat st;
    if (mkdir("/here", 0755) == 0 && stat("/proc", &st) < 0)
        bits |= 64;
    return bits;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "again") == 0)
        return started_again();
    // The rest is run by a copy started inside the namespaces, and by its path:
    // this one's /proc/self/exe is on a mount of the namespace it left, which
    // cannot be cloned (EINVAL).
    if (argc > 1 && strcmp(argv[1], "inside") == 0)
        goto inside;

    if (geteuid() != 0) {
        char map[64];
        unsigned uid = getuid(), gid = getgid();
        if (unshare(CLONE_NEWUSER) < 0) {
            printf("container_runtime_start: SKIP neither root nor a user namespace (%s)\n", strerror(errno));
            return 77;
        }
        write_file("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "0 %u 1", uid);
        write_file("/proc/self/uid_map", map);
        snprintf(map, sizeof(map), "0 %u 1", gid);
        write_file("/proc/self/gid_map", map);
    }
    char self[4096];
    ssize_t len = readlink("/proc/self/exe", self, sizeof(self) - 1);
    self[len > 0 ? len : 0] = '\0';
    if (unshare(CLONE_NEWNS) < 0) {
        printf("container_runtime_start: SKIP no mount namespace (%s)\n", strerror(errno));
        return 77;
    }
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    execl(self, argv[0], "inside", (char *) NULL);
    perror("exec");
    return 1;

    struct stat st;
inside:
    CHECK(stat("/proc", &st) == 0 && st.st_ino == 1, "the top of /proc is inode 1 (%llu)",
            (unsigned long long) st.st_ino);
    int proc = open("/proc", O_RDONLY | O_DIRECTORY);
    CHECK(fstat(proc, &st) == 0 && st.st_ino == 1, "by a descriptor too (%llu)", (unsigned long long) st.st_ino);
    CHECK(stat("/proc/self/..", &st) == 0 && st.st_ino == 1, "and from below it (%llu)",
            (unsigned long long) st.st_ino);
    CHECK(stat("/proc/sys", &st) == 0 && st.st_ino > 1, "nothing else is: /proc/sys");
    CHECK(stat("/proc/version", &st) == 0 && st.st_ino > 1, "nothing else is: /proc/version");

    // A read-only bind of a writable place.
    char dir[] = "/tmp/container_start.XXXXXX", at[128], file[128], in[128];
    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(at, sizeof(at), "%s/bind", dir);
    snprintf(file, sizeof(file), "%s/file", dir);
    snprintf(in, sizeof(in), "%s/bind/file", dir);
    mkdir(at, 0755);
    close(open(file, O_CREAT | O_WRONLY, 0644));
    CHECK(mount(dir, at, NULL, MS_BIND, NULL) == 0, "bind");
    int before = open(in, O_RDONLY);
    CHECK(mount(NULL, at, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) == 0, "made read-only");
    int after = open(in, O_RDONLY), handle = open(in, O_PATH), plain = open(file, O_RDONLY);
    CHECK(path_readonly(in) == 1, "statfs of a file in it: read-only (%d)", path_readonly(in));
    CHECK(fd_readonly(after) == 1, "fstatfs of one opened there: read-only (%d)", fd_readonly(after));
    CHECK(fd_readonly(handle) == 1, "of an O_PATH handle (%d)", fd_readonly(handle));
    CHECK(fd_readonly(before) == 1, "of one opened before it was read-only (%d)", fd_readonly(before));
    CHECK(fd_readonly(plain) == 0, "of the same file by its other name: not (%d)", fd_readonly(plain));
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", after);
    int reopened = open(link, O_RDONLY);
    CHECK(fd_readonly(reopened) == 1, "opened again by /proc/self/fd (%d)", fd_readonly(reopened));
    CHECK(path_readonly(link) == 1, "statfs of /proc/self/fd/N (%d)", path_readonly(link));
    CHECK(open(link, O_RDWR) < 0 && errno == EROFS, "and not for writing (%s)", strerror(errno));
    snprintf(link, sizeof(link), "/proc/self/fd/%d", plain);
    int writable = open(link, O_RDWR);
    CHECK(writable >= 0, "the other one is");
    // Gone from the tree, and still what the descriptors are on.
    CHECK(umount2(at, MNT_DETACH) == 0, "umount -l");
    CHECK(fd_readonly(after) == 1, "a file on it: still read-only (%d)", fd_readonly(after));
    snprintf(link, sizeof(link), "/proc/self/fd/%d", after);
    int late = open(link, O_RDONLY), late_path = open(link, O_PATH);
    CHECK(fd_readonly(late) == 1, "opened again by /proc/self/fd (%d)", fd_readonly(late));
    CHECK(fd_readonly(late_path) == 1, "with O_PATH (%d)", fd_readonly(late_path));
    CHECK(path_readonly(link) == 1, "statfs of the link (%d)", path_readonly(link));
    errno = 0;
    CHECK(open(link, O_RDWR) < 0 && errno == EROFS, "and not for writing (%s)", strerror(errno));
    errno = 0;
    CHECK(open(link, O_RDONLY | O_TRUNC) < 0 && errno == EROFS, "nor to be emptied (%s)", strerror(errno));
    CHECK(mount(dir, at, NULL, MS_BIND, NULL) == 0, "a writable bind");
    int there = open(in, O_RDONLY);
    CHECK(umount2(at, MNT_DETACH) == 0, "umount -l");
    snprintf(link, sizeof(link), "/proc/self/fd/%d", there);
    int again = open(link, O_RDWR);
    CHECK(again >= 0 && write(again, "x", 1) == 1, "a file on it opens for writing");
    CHECK(fd_readonly(again) == 0, "and is not read-only (%d)", fd_readonly(again));
    close(late), close(late_path), close(there), close(again);
    close(before), close(after), close(handle), close(plain), close(reopened), close(writable);
    rmdir(at), unlink(file), rmdir(dir);

    // What crun does.
    CHECK(path_readonly("/proc/self/exe") == 0, "this program is not on a read-only mount");
    int tree = syscall(NR_open_tree, AT_FDCWD, "/proc/self/exe", OPEN_TREE_CLONE_ | OPEN_TREE_CLOEXEC_);
    CHECK(tree >= 0, "open_tree(OPEN_TREE_CLONE) of /proc/self/exe (%s)", tree < 0 ? strerror(errno) : "ok");
    if (tree >= 0) {
        struct attr a = {.set = ATTR_RDONLY, .propagation = MS_PRIVATE};
        CHECK(fd_readonly(tree) == 0, "the copy is writable at first (%d)", fd_readonly(tree));
        CHECK(syscall(NR_mount_setattr, tree, "", AT_EMPTY_PATH, &a, sizeof(a)) == 0, "made read-only");
        CHECK(fd_readonly(tree) == 1, "and says so (%d)", fd_readonly(tree));
        fflush(stdout);
        // With the descriptor open here meanwhile, and then the child's the last.
        for (int last = 0; last <= 1; last++) {
            int ready[2];
            if (pipe(ready) < 0)
                return 1;
            pid_t child = fork();
            if (child == 0) {
                char *args[] = {argv[0], "again", NULL}, *env[] = {NULL};
                char c;
                close(ready[1]);
                if (read(ready[0], &c, 1) < 0) // until it is closed there
                    _exit(101);
                close(ready[0]);
                syscall(SYS_execveat, tree, "", args, env, AT_EMPTY_PATH);
                _exit(100);
            }
            if (last)
                close(tree);
            close(ready[0]), close(ready[1]);
            int status = 0;
            waitpid(child, &status, 0);
            int bits = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
            CHECK(bits >= 0 && bits < 100, "started again from it%s (%d)", last ? ", the last to hold it" : "", bits);
            CHECK(bits > 0 && bits & 1, "its /proc/self/exe, opened: read-only");
            CHECK(bits > 0 && bits & 2, "with O_PATH: read-only");
            CHECK(bits > 0 && bits & 4, "statfs of the name: read-only");
            CHECK(bits > 0 && bits & 8, "and the link has a text");
            CHECK(bits > 0 && bits & 16, "and does not open for writing");
        }
        CHECK(path_readonly("/proc/self/exe") == 0, "this one still is not on a read-only mount");
    }

    // Into a container's root, and what is left here.
    char root[] = "/tmp/container_root.XXXXXX";
    if (mkdtemp(root) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    int listed = mounts_listed();
    fflush(stdout);
    pid_t child = fork();
    if (child == 0)
        _exit(enter_root(root));
    int status = 0;
    waitpid(child, &status, 0);
    int bits = WIFEXITED(status) ? WEXITSTATUS(status) : 0;
    CHECK(bits & 1, "pivot_root(\".\", \".\") and back to the old root");
    CHECK(bits & 2, "which is made private");
    CHECK(bits & 4, "umount2(\".\", MNT_DETACH) takes it");
    CHECK(bits & 8, "and again is EINVAL");
    CHECK(bits & 16, "nor is anything mounted there");
    CHECK(bits & 32, "the new root is a mount still");
    CHECK(bits & 64, "and the root");
    CHECK(mounts_listed() == listed, "the mounts here are as they were (%d, %d)", listed, mounts_listed());

    // A node of /dev/kmsg on a tmpfs, which only the machine's root can make.
    if (mount("dev", root, "tmpfs", 0, NULL) == 0) {
        char node[128];
        snprintf(node, sizeof(node), "%s/kmsg", root);
        if (mknod(node, S_IFCHR | 0600, makedev(1, 11)) == 0) {
            int kmsg = open(node, O_RDONLY | O_NONBLOCK), handle = open(node, O_PATH);
            CHECK(kmsg < 0 || (fstat(kmsg, &st) == 0 && st.st_rdev == makedev(1, 11)), "fstat of /dev/kmsg on a tmpfs");
            CHECK(fstat(handle, &st) == 0 && st.st_rdev == makedev(1, 11), "and of an O_PATH handle");
            close(kmsg), close(handle);
        }
        umount2(root, MNT_DETACH);
    }
    rmdir(root);
    printf("%s\n", fails ? "container_runtime_start: FAIL" : "container_runtime_start: PASS");
    return fails != 0;
}
