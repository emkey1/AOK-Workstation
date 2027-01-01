// Files of a filesystem that a user namespace mounted, and files that are namespaces.
// The expectations are Linux 6.18's (it needs root there; here it is root).
//
//   unmapped   a tmpfs mounted in a user namespace takes a new name only from a caller
//              whose user AND group the namespace has numbers for: EOVERFLOW to others,
//              who may still open, change and take away what is there
//   nsfile     /proc/self/ns/net is read only: EPERM, whoever asks
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME "userns_files"
static int failures;

static void is(const char *what, long ret, int want) {
    const int err = ret < 0 ? errno : 0;
    if (err != want) {
        printf(NAME ": %s: %s, not %s\n", what, err ? strerror(err) : "done", want ? strerror(want) : "done");
        failures++;
    }
    errno = 0;
}
#define MUST(cond) do { if (!(cond)) { printf(NAME ": line %d: %s (%s)\n" NAME ": FAIL\n", __LINE__, #cond, strerror(errno)); exit(1); } } while (0)

static void put(pid_t pid, const char *file, const char *text) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/%s", pid, file);
    int fd = open(path, O_WRONLY);
    MUST(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t) strlen(text));
    close(fd);
}

static void unmapped(void) {
    char dir[] = "/tmp/userns_files.XXXXXX", path[96], c;
    int up[2], down[2];
    MUST(mkdtemp(dir) != NULL && chmod(dir, 0755) == 0 && pipe(up) == 0 && pipe(down) == 0);
    pid_t pid = fork();
    MUST(pid >= 0);
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        MUST(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0);
        MUST(write(up[1], "", 1) == 1 && read(down[0], &c, 1) == 1);
        MUST(setresgid(0, 0, 0) == 0 && setresuid(0, 0, 0) == 0);
        MUST(mount("tmpfs", dir, "tmpfs", 0, "mode=777") == 0);
        int fd = open(strcat(strcpy(path, dir), "/f"), O_CREAT | O_RDWR, 0666);
        MUST(fd >= 0 && fchmod(fd, 0666) == 0);
        MUST(mkdir(strcat(strcpy(path, dir), "/d"), 0777) == 0);
        MUST(write(up[1], "", 1) == 1);
        pause();
    }
    MUST(read(up[0], &c, 1) == 1);
    put(pid, "uid_map", "0 1000 10");
    put(pid, "gid_map", "0 1000 10");
    MUST(write(down[1], "", 1) == 1 && read(up[0], &c, 1) == 1);
    snprintf(path, sizeof(path), "/proc/%d/root%s", pid, dir);
    MUST(chdir(path) == 0);
    is("opening f", open("f", O_RDWR), 0);
    is("opening or making f", open("f", O_RDWR | O_CREAT, 0600), 0);
    is("making f", open("f", O_RDWR | O_CREAT | O_EXCL, 0600), EEXIST);
    is("making n", open("n", O_RDWR | O_CREAT, 0600), EOVERFLOW);
    is("mkdir of d", mkdir("d", 0700), EEXIST);
    is("mkdir of n", mkdir("n", 0700), EOVERFLOW);
    is("symlink", symlink("x", "n"), EOVERFLOW);
    is("mknod", mknod("n", S_IFIFO | 0600, 0), EOVERFLOW);
    is("link", link("f", "n"), EOVERFLOW);
    is("rename", rename("f", "n"), EOVERFLOW);
    is("O_TMPFILE", open(".", O_TMPFILE | O_RDWR, 0600), EOVERFLOW);
    setfsgid(1001);
    is("making n with a group it has", open("n", O_RDWR | O_CREAT, 0600), EOVERFLOW);
    setfsuid(1001);
    is("making n with a user and a group it has", open("n", O_RDWR | O_CREAT, 0600), 0);
    setfsuid(0);
    setfsgid(0);
    is("rename over n", rename("f", "n"), 0);
    is("unlink", unlink("n"), 0);
    is("rmdir", rmdir("d"), 0);
    MUST(chdir("/") == 0);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    rmdir(dir);
}

static void nsfile(void) {
    const char *file = "/proc/self/ns/net";
    is("reading and writing a namespace", open(file, O_RDWR), EPERM);
    is("writing a namespace", open(file, O_WRONLY), EPERM);
    is("emptying a namespace", open(file, O_RDONLY | O_TRUNC), EPERM);
    is("a namespace as a directory", open(file, O_RDWR | O_DIRECTORY), ENOTDIR);
    is("a namespace's place", open(file, O_RDWR | O_PATH), 0);
    is("reading a namespace", open(file, O_RDONLY | O_CREAT, 0600), 0);
}

int main(void) {
    alarm(30);
    setvbuf(stdout, NULL, _IONBF, 0);
    nsfile();
    unmapped();
    printf(NAME ": %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
