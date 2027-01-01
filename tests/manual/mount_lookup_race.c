// Path lookups in some processes while another moves the mounts they go through.
//
// A lookup finds the mount its path is on, and then takes that mount's point off
// the front of the path. AOK read the point's length again for that, after it had
// let go of the mount table: a mount moved, or lazily unmounted, in between has a
// point of another length, and what was left of the path was not a path. The app
// ended there. And a lookup starts from the process's root or working directory,
// which pivot_root in another process replaces: that had to stay until the lookup
// was done with it.
//
//   unmount   stat() of a file in a mount that comes and goes (umount -l)
//   move      the same while the mount goes from one point to another (MS_MOVE)
//   pivot     lookups from "/" and "." while another process pivots again and
//             again; in the end each is at the last root
//
// A lookup meanwhile may find the file or not. Needs root (or, on Linux, a user
// namespace).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { LOOKERS = 4, SECONDS = 2 };
static char base[64];

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

// Lookers who stat `paths` until `go` is closed; then `last` has to be there, from
// "/" and from ".". Each is in place before this returns: one that is still going
// to "/" as it is replaced stays at the old one, on Linux too.
static void start(pid_t *kids, const char *const *paths, int go[2], const char *last) {
    int ready[2];
    char c;
    if (pipe(ready) != 0)
        exit(1);
    fflush(stdout);
    for (int i = 0; i < LOOKERS; i++) {
        if ((kids[i] = fork()) != 0)
            continue;
        close(go[1]);
        fcntl(go[0], F_SETFL, O_NONBLOCK);
        struct stat st;
        if ((last != NULL && chdir("/") != 0) || write(ready[1], "r", 1) != 1)
            _exit(3);
        close(ready[0]);
        close(ready[1]);
        while (read(go[0], &c, 1) < 0 && errno == EAGAIN)
            for (int n = 0; n < 50; n++)
                for (int p = 0; paths[p] != NULL; p++)
                    if (stat(paths[p], &st) != 0 && errno != ENOENT && errno != ENOTDIR)
                        _exit(1);
        _exit(last != NULL && (stat(last, &st) != 0 || stat(last + 1, &st) != 0) ? 2 : 0);
    }
    close(go[0]);
    close(ready[1]);
    for (int i = 0; i < LOOKERS && read(ready[0], &c, 1) == 1; i++)
        ;
    close(ready[0]);
}

static int finish(const char *name, pid_t *kids, int go[2], int rounds) {
    close(go[1]);
    int bad = rounds < 10;
    for (int i = 0; i < LOOKERS; i++) {
        int status = -1;
        if (waitpid(kids[i], &status, 0) != kids[i] || status != 0) {
            printf("mount_lookup_race: %s: a process ended with status %#x\n", name, status);
            bad = 1;
        }
    }
    printf("lookup_race_%s: %s (%d rounds)\n", name, bad ? "FAIL" : "PASS", rounds);
    return bad;
}

static int failed(const char *what) {
    printf("mount_lookup_race: %s: %s\n", what, strerror(errno));
    return -1;
}

static int fill(const char *dir) {
    char path[160];
    snprintf(path, sizeof(path), "%s/file", dir);
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd < 0)
        return failed("a file in the mount");
    close(fd);
    return 0;
}

static int case_mounts(int move) {
    char a[128], b[128], in_a[160], in_b[160];
    snprintf(a, sizeof(a), "%s/a", base);
    snprintf(b, sizeof(b), "%s/a-longer-name-than-that", base);
    snprintf(in_a, sizeof(in_a), "%s/file", a);
    snprintf(in_b, sizeof(in_b), "%s/file", b);
    mkdir(a, 0755);
    mkdir(b, 0755);
    const char *const paths[] = {in_a, in_b, NULL};
    int go[2], rounds = 0;
    pid_t kids[LOOKERS];
    if (pipe(go) != 0)
        return 1;
    if (move && (mount("race", a, "tmpfs", 0, NULL) != 0 || fill(a) != 0))
        return 1;
    start(kids, paths, go, NULL);
    for (double end = now() + SECONDS; now() < end; rounds++) {
        if (move) {
            if (mount(a, b, NULL, MS_MOVE, NULL) != 0 || mount(b, a, NULL, MS_MOVE, NULL) != 0) {
                rounds = failed("MS_MOVE");
                break;
            }
        } else if (mount("race", a, "tmpfs", 0, NULL) != 0 || fill(a) != 0 || umount2(a, MNT_DETACH) != 0) {
            rounds = failed("mount and umount -l");
            break;
        }
    }
    int bad = finish(move ? "move" : "unmount", kids, go, rounds);
    if (move)
        umount2(a, MNT_DETACH);
    return bad;
}

static int case_pivot(void) {
    const char *const paths[] = {"/file", "file", "/next", "..", NULL};
    char at[128];
    snprintf(at, sizeof(at), "%s/root", base);
    mkdir(at, 0755);
    int go[2], rounds = 0;
    pid_t kids[LOOKERS];
    if (pipe(go) != 0)
        return 1;
    start(kids, paths, go, "/file");
    for (double end = now() + SECONDS; now() < end; rounds++) {
        if (mount("race", at, "tmpfs", 0, NULL) != 0 || fill(at) != 0 || chdir(at) != 0 ||
                mkdir("next", 0755) != 0 || mkdir("old", 0755) != 0) {
            rounds = failed("the next root");
            break;
        }
        const int dot = rounds % 2;
        if (syscall(SYS_pivot_root, ".", dot ? "." : "old") != 0 || umount2(dot ? "." : "/old", MNT_DETACH) != 0 || chdir("/") != 0) {
            rounds = failed("pivot_root");
            break;
        }
        strcpy(at, "/next");
    }
    return finish("pivot", kids, go, rounds);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    if (geteuid() != 0 && unshare(CLONE_NEWUSER) != 0) {
        printf("mount_lookup_race: SKIP (not root, and no user namespace to be root in)\n");
        return 0;
    }
    strcpy(base, "/tmp/mount_lookup_race.XXXXXX");
    if (mkdtemp(base) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    // All of it in a mount namespace of a child's, which takes the mounts with it.
    pid_t pid = fork();
    if (pid == 0) {
        if (unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 ||
                mount("race", base, "tmpfs", 0, NULL) != 0) {
            failed("a mount namespace");
            _exit(1);
        }
        int bad = case_mounts(0);
        bad |= case_mounts(1);
        bad |= case_pivot();
        _exit(bad);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    rmdir(base);
    printf("mount_lookup_race: %s\n", status == 0 ? "PASS" : "FAIL");
    return status != 0;
}
