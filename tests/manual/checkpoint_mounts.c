// Mounts and chroots after a checkpoint and a restore; run by
// checkpoint_mounts.sh. Every check is made twice, before the save (so what is
// expected is what a running session shows) and after the restore. Before,
// every process came back in the machine's own root, and a bind or a /proc
// mounted in a chroot was gone.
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
#include <sys/wait.h>
#include <unistd.h>

#define J "/root/ckpt_jail"
static const char *when = "before";

static void ok(const char *what, int good) {
    printf("%s %s %s%s%s\n", good ? "OK" : "BAD", what, when, good ? "" : ": ", good ? "" : strerror(errno));
    fflush(stdout);
}
static void put(const char *path, const char *text) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t) strlen(text)) {
        printf("FAIL cannot write %s: %s\n", path, strerror(errno));
        exit(1);
    }
    close(fd);
}
static int has(const char *path, const char *text) {
    char buf[64] = "";
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    return n == (ssize_t) strlen(text) && strcmp(buf, text) == 0;
}
static void must(const char *what, int r) {
    if (r < 0) {
        printf("FAIL %s: %s\n", what, strerror(errno));
        exit(1);
    }
}
static void bind_at(const char *from, const char *to) {
    mkdir(to, 0755);
    must(to, mount(from, to, NULL, MS_BIND, NULL));
}
static void enter(const char *root, const char *cwd) {
    must(root, chroot(root));
    must(cwd, chdir(cwd));
}

static void in_jail(void) {
    char cwd[256] = "";
    ok("chroot", has("/mark", "inside"));
    ok("chroot-dotdot", has("/../../mark", "inside"));
    ok("cwd", getcwd(cwd, sizeof(cwd)) != NULL && strcmp(cwd, "/work") == 0);
    ok("relative", has("here", "work"));
    ok("bind", has("/shared/file", "shared"));
    ok("bind-of-tmpfs", has("/ram/deep/file", "ram"));
    ok("tmpfs-in-bind", has("/shared/tmp/file", "tmp"));
    ok("read-only-bind", has("/ro/file", "shared") && open("/ro/new", O_CREAT | O_WRONLY, 0644) < 0 && errno == EROFS);
    char self[64];
    snprintf(self, sizeof(self), "/proc/%d/comm", (int) getpid());
    ok("proc", access(self, R_OK) == 0);
    ok("file-bind", has("/one", "one"));
}
static void in_self_bound(void) {
    ok("self-bound", has("/mark", "self") && has("/sub/file", "shared"));
}
static void dropped(void) {
    char c;
    int fd = open("secret", O_RDONLY); // the directory is another user's, 0711
    ok("cwd-of-another", fd >= 0 && read(fd, &c, 1) == 1 && c == 's');
    if (fd >= 0) close(fd);
    ok("still-dropped", geteuid() == 1234 && open(".", O_RDONLY) < 0 && errno == EACCES);
}
static void shares_fs(void) {
    ok("shared-fs", has("/mark", "inside") && has("here", "work"));
}
static void gone(void) {
    if (when[0] == 'a')
        printf("BAD let go in a root that is not its own: %s\n", access("/root", F_OK) == 0 ? "the machine's" : "another");
}

static void setup_jail(void) { enter(J "/a", "/work"); }
static void setup_self(void) { enter(J "/self", "/"); }
static void setup_dropped(void) { must("chdir", chdir(J "/private")); must("setuid", setgid(1234) | setuid(1234)); }
static void setup_gone(void) { enter(J "/gone", "/"); }

struct child { void (*setup)(void), (*check)(void); pid_t pid; int in[2], out[2]; };
static struct child children[] = {
    {setup_jail, in_jail}, {setup_self, in_self_bound}, {setup_dropped, dropped},
    {setup_jail, shares_fs}, {setup_gone, gone},
};
#define N (int) (sizeof(children) / sizeof(children[0]))

static int sharer(void *arg) {
    struct child *c = arg;
    char b;
    while (read(c->in[0], &b, 1) == 1) {
        when = b == 'a' ? "after" : "before";
        c->check();
        must("answer", write(c->out[1], "x", 1));
    }
    _exit(0);
}
static void ask(char b) {
    for (int i = 0; i < N; i++) {
        char x;
        if (write(children[i].in[1], &b, 1) != 1 || read(children[i].out[0], &x, 1) != 1)
            printf("%s\n", children[i].check == gone ? "OK root-gone-killed" : "BAD a child did not answer");
    }
}

int main(void) {
    setbuf(stdout, NULL);
    signal(SIGPIPE, SIG_IGN);
    umask(022);
    const char *dirs[] = {J, J "/a", J "/a/work", J "/a/proc", J "/self", J "/gone", J "/share", J "/share/tmp",
                          "/run", J "/private"};
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        mkdir(dirs[i], 0755);
    put(J "/a/mark", "inside"); put(J "/a/work/here", "work"); put(J "/self/mark", "self");
    put(J "/share/file", "shared"); put(J "/one", "one"); put(J "/a/one", "");
    put(J "/private/secret", "s"); must("chmod", chmod(J "/private", 0711));
    must("tmpfs", mount("tmpfs", "/run", "tmpfs", 0, ""));
    mkdir("/run/ram", 0755); mkdir("/run/ram/deep", 0755); put("/run/ram/deep/file", "ram");
    bind_at(J "/share", J "/a/shared");
    must("tmpfs in a bind", mount("tmpfs", J "/a/shared/tmp", "tmpfs", 0, "")); put(J "/a/shared/tmp/file", "tmp");
    bind_at("/run/ram", J "/a/ram");
    bind_at(J "/share", J "/a/ro");
    must("remount", mount(NULL, J "/a/ro", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL));
    must("proc", mount("proc", J "/a/proc", "proc", 0, NULL));
    must("file bind", mount(J "/one", J "/a/one", NULL, MS_BIND, NULL));
    bind_at(J "/self", J "/self");
    bind_at(J "/share", J "/self/sub");

    for (int i = 0; i < N; i++) {
        struct child *c = &children[i];
        must("pipe", pipe(c->in) | pipe(c->out));
        if ((c->pid = fork()) == 0) {
            for (int j = 0; j <= i; j++) { close(children[j].in[1]); close(children[j].out[0]); }
            c->setup();
            if (c->check == shares_fs) {
                static char stack[65536] __attribute__((aligned(16)));
                must("clone", clone(sharer, stack + sizeof(stack), CLONE_FS | SIGCHLD, c));
                close(c->in[0]); close(c->out[1]);
                for (;;) pause();
            }
            sharer(c);
        }
        close(c->in[0]); close(c->out[1]);
    }
    ask('b');
    ok("main-root", access(J "/a/mark", F_OK) == 0);
    int fd = open("/realmnt/ready", O_CREAT | O_WRONLY, 0644);
    close(fd);
    while (access("/realmnt/go", F_OK) != 0)
        usleep(50000);
    when = "after";
    ask('a');
    ok("main-root", access(J "/a/mark", F_OK) == 0 && access("/realmnt/go", F_OK) == 0);
    for (int i = 0; i < N; i++) { kill(children[i].pid, SIGKILL); }
    printf("DONE\n");
    return 0;
}
