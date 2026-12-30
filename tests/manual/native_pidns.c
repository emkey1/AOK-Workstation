// native_pidns.c -- AOK's native shells in a pid namespace.
//
// A native shell started a program and was given its number on the machine,
// where everything else there, wait() among it, goes by the namespace's. So it
// did not know its own child again: every command's status was 127, `wait` ran
// for ever, and `kill $!` found nobody. Found as a script under pasta, which
// gives what it starts a pid namespace, that never ended.
//
// The guest's own /bin/sh is the control. Skips the native ones where they are
// missing, real Linux included.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

// (By its path: zsh started as `sh` finds nothing by name in a child, docs/TODO.md, and
// its 127 for that was taken for one of the kill's whenever it came first.)
static const char script[] =
    "echo shell $$; /bin/sleep 0.2 & wait; echo waited $?; "
    "(exit 3) & wait $!; echo job $?; "
    "(exit 4); echo subshell $?; /bin/sh -c 'exit 5'; echo command $?; "
    "true | (exit 6); echo pipeline $?; "
    "x=$(echo in; exit 7); echo substituted $x $?; "
    "/bin/sleep 30 & kill $!; wait $!; echo killed $?";
static const char want[] =
    "shell 1\nwaited 0\njob 3\nsubshell 4\ncommand 5\npipeline 6\nsubstituted in 7\nkilled 143\n";

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        (void) !write(fd, text, strlen(text));
        close(fd);
    }
}

// 0 for what it should say, 77 if there is no namespace to be had.
static int run(const char *shell) {
    char out[1024], map[64];
    int p[2];
    // What it says to stderr, shown when it goes wrong: whose 127 it was, the shell's or
    // the child's, is only told there.
    FILE *err = tmpfile();
    if (err == NULL || pipe(p) < 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        const unsigned uid = geteuid(), gid = getegid();
        if (unshare(CLONE_NEWUSER | CLONE_NEWPID) < 0)
            _exit(77);
        put("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "0 %u 1", uid);
        put("/proc/self/uid_map", map);
        snprintf(map, sizeof(map), "0 %u 1", gid);
        put("/proc/self/gid_map", map);
        pid_t init = fork();
        if (init == 0) {
            dup2(p[1], 1);
            dup2(fileno(err), 2);
            close(p[0]);
            close(p[1]);
            execl(shell, "sh", "-c", script, (char *) NULL);
            _exit(127);
        }
        close(p[0]);
        close(p[1]);
        int status;
        for (int i = 0; i < 200; i++) {
            if (waitpid(init, &status, WNOHANG) == init)
                _exit(status != 0);
            usleep(50000);
        }
        kill(init, SIGKILL);
        waitpid(init, &status, 0);
        _exit(2);
    }
    close(p[1]);
    size_t n = 0;
    ssize_t r;
    while (n + 1 < sizeof(out) && ((r = read(p[0], out + n, sizeof(out) - 1 - n)) > 0 || (r < 0 && errno == EINTR)))
        n += r > 0 ? (size_t) r : 0;
    out[n] = '\0';
    close(p[0]);
    int status;
    waitpid(pid, &status, 0);
    if (status == 0 && strcmp(out, want) == 0) {
        fclose(err);
        return 0;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
        fclose(err);
        return 77;
    }
    printf("%s: %s, and said:\n%s", shell,
            WIFEXITED(status) && WEXITSTATUS(status) == 2 ? "did not end in 10 seconds" : "not as it should be", out);
    rewind(err);
    printf("and to stderr:\n");
    while (fgets(out, sizeof(out), err) != NULL)
        fputs(out, stdout);
    fclose(err);
    return 1;
}

int main(void) {
    static const char *const shells[] = {"/bin/sh", "/AOK/native/dash", "/AOK/native/zsh"};
    int failures = 0;
    for (size_t i = 0; i < sizeof(shells) / sizeof(shells[0]); i++) {
        if (access(shells[i], X_OK) != 0)
            continue;
        int r = run(shells[i]);
        if (r == 77) {
            printf("native_pidns: SKIP (no pid namespaces here)\n");
            return 0;
        }
        failures += r != 0;
    }
    printf("native_pidns: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
