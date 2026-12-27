// The native ps has procps-ng's options, columns and layouts. It had a dozen
// options of its own, no terminal column, and refused `ps -ef --forest`, and it
// is the ps of any root where native-links.sh has run.
//
// What procps-ng 4.0.4 prints, for processes this test has made: checked by
// running it with AOK_PS=/usr/bin/ps, on AOK and on Linux 6.12. Beside this, 502
// command lines were compared with procps's ps on the same processes.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#define SMALLCLUE "/AOK/native/smallclue"
static char ps[300];
static char out[65536];
static int status;

// Runs ps with these words, and leaves what it printed in out.
static void run(const char *words) {
    char copy[512], *argv[32] = {ps}, *rest = NULL;
    int argc = 1, fds[2];
    snprintf(copy, sizeof(copy), "%s", words);
    for (char *w = strtok_r(copy, " ", &rest); w != NULL && argc < 31; w = strtok_r(NULL, " ", &rest))
        argv[argc++] = w;
    if (pipe(fds) < 0)
        return;
    pid_t child = fork();
    if (child == 0) {
        dup2(fds[1], 1);
        dup2(open("/dev/null", 2), 2);
        close(fds[0]), close(fds[1]);
        execv(ps, argv);
        _exit(127);
    }
    close(fds[1]);
    size_t len = 0;
    ssize_t n;
    while (len < sizeof(out) - 1 && (n = read(fds[0], out + len, sizeof(out) - 1 - len)) > 0)
        len += (size_t) n;
    out[len] = '\0';
    close(fds[0]);
    waitpid(child, &status, 0);
    status = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static void expect(const char *words, int rc, const char *format, ...) __attribute__((format(printf, 3, 4)));
static void expect(const char *words, int rc, const char *format, ...) {
    char want[8192];
    va_list args;
    va_start(args, format);
    vsnprintf(want, sizeof(want), format, args);
    va_end(args);
    run(words);
    if (status != rc || strcmp(out, want) != 0) {
        failf(words, (uint64_t) status, 0, 0, (uint64_t) rc, 0, 0);
        printf("--- got\n%s--- want\n%s", out, want);
    }
}
static void header(const char *words, const char *want) {
    run(words);
    out[strcspn(out, "\n")] = '\0';
    if (status != 0 || strcmp(out, want) != 0) {
        failf(words, (uint64_t) status, 0, 0, 0, 0, 0);
        printf("--- got\n%s\n--- want\n%s\n", out, want);
    }
}

static void *waits(void *name) {
    prctl(PR_SET_NAME, name);
    pause();
    return NULL;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    char dir[] = "/tmp/native_ps.XXXXXX";
    const char *given = getenv("AOK_PS");
    if (given == NULL && access(SMALLCLUE, X_OK) != 0) {
        printf("native_ps: SKIP (no %s)\n", SMALLCLUE);
        return 0;
    }
    if (mkdtemp(dir) == NULL)
        return 1;
    snprintf(ps, sizeof(ps), "%s/ps", dir);
    if (symlink(given != NULL ? given : SMALLCLUE, ps) != 0)
        return 1;
    alarm(test_watchdog_secs(60));
    setenv("LC_ALL", "C", 1);
    unsetenv("COLUMNS");

    // A parent in a session of its own with a child, one with threads, a zombie.
    int ready[2];
    if (pipe(ready) < 0)
        return 1;
    pid_t parent = fork();
    if (parent == 0) {
        setsid();
        prctl(PR_SET_NAME, "ps-parent");
        pid_t child = fork();
        if (child == 0) {
            prctl(PR_SET_NAME, "ps-child");
            pause();
            _exit(0);
        }
        (void) !write(ready[1], &child, sizeof(child));
        pause();
        _exit(0);
    }
    pid_t child = 0;
    (void) !read(ready[0], &child, sizeof(child));
    pid_t threads = fork();
    if (threads == 0) {
        pthread_t t;
        prctl(PR_SET_NAME, "ps-main");
        pthread_create(&t, NULL, waits, "ps-second");
        pause();
        _exit(0);
    }
    pid_t zombie = fork();
    if (zombie == 0) {
        prctl(PR_SET_NAME, "ps-gone");
        _exit(3);
    }
    usleep(300000);

    char w[256];
    int wide = 5;
    FILE *f = fopen("/proc/sys/kernel/pid_max", "r");
    if (f != NULL) {
        char text[32] = "";
        if (fgets(text, sizeof(text), f) != NULL && strcspn(text, "\n") > 5)
            wide = (int) strcspn(text, "\n");
        fclose(f);
    }

    // The columns asked for, their order, widths and headers.
    snprintf(w, sizeof(w), "-o pid,ppid,comm -p %d,%d", (int) parent, (int) child);
    expect(w, 0, "%*s %*s COMMAND\n%*d %*d ps-parent\n%*d %*d ps-child\n", wide, "PID", wide, "PPID",
        wide, (int) parent, wide, (int) getpid(), wide, (int) child, wide, (int) parent);
    snprintf(w, sizeof(w), "-o pid= -o comm= -p %d", (int) parent);
    expect(w, 0, "%*d ps-parent\n", wide, (int) parent);
    snprintf(w, sizeof(w), "-o comm:4,tname=T,sid=S -p %d", (int) child);
    // (A header is not cut to the width; what follows borrows from its padding.)
    expect(w, 0, "COMMAND T%*s\nps-c ?        %*d\n", wide + 5, "S", wide, (int) parent);
    snprintf(w, sizeof(w), "ho comm p %d", (int) child);
    expect(w, 0, "ps-child\n");
    // A session's leader, and one with no terminal.
    snprintf(w, sizeof(w), "-o stat=,tty=,tpgid= -p %d", (int) parent);
    expect(w, 0, "Ss   ?        %*d\n", wide, -1);
    // Which: by parent, by name, by session, the others, none.
    snprintf(w, sizeof(w), "-o comm= --ppid %d", (int) parent);
    expect(w, 0, "ps-child\n");
    expect("-C ps-child,ps-parent -o comm=", 0, "ps-parent\nps-child\n");
    snprintf(w, sizeof(w), "-s %d -o comm=", (int) parent);
    expect(w, 0, "ps-parent\nps-child\n");
    expect("-C ps-nothing -o comm=", 1, "%s", "");
    // Order, and a tree.
    snprintf(w, sizeof(w), "-s %d -o comm= --sort -pid", (int) parent);
    expect(w, 0, "ps-child\nps-parent\n");
    snprintf(w, sizeof(w), "-s %d -o comm= --forest", (int) parent);
    expect(w, 0, "ps-parent\n \\_ ps-child\n");
    snprintf(w, sizeof(w), "-H -s %d -o comm=", (int) parent);
    expect(w, 0, "ps-parent\n  ps-child\n");
    // Threads: each on its line, or under their process.
    snprintf(w, sizeof(w), "-L -o comm=,nlwp= -p %d", (int) threads);
    expect(w, 0, "ps-main            2\nps-second          2\n");
    snprintf(w, sizeof(w), "-m -o pid=,comm=,s= -p %d", (int) threads);
    expect(w, 0, "%*d ps-main         -\n%*s -               S\n%*s -               S\n", wide, (int) threads,
        wide, "-", wide, "-");
    // One that has ended.
    snprintf(w, sizeof(w), "-o s=,args= -p %d", (int) zombie);
    expect(w, 0, "Z [ps-gone] <defunct>\n");
    // Refusals.
    expect("-o bogus", 1, "%s", "");
    expect("--bogus", 1, "%s", "");
    expect("-p abc", 1, "%s", "");

    // The layouts.
    if (wide == 5) {
        header("-e", "  PID TTY          TIME CMD");
        header("-ef", "UID        PID  PPID  C STIME TTY          TIME CMD");
        header("-eF", "UID        PID  PPID  C    SZ   RSS PSR STIME TTY          TIME CMD");
        header("-el", "F S   UID   PID  PPID  C PRI  NI ADDR SZ WCHAN  TTY          TIME CMD");
        header("-ej", "  PID  PGID   SID TTY          TIME CMD");
        header("-eLf", "UID        PID  PPID   LWP  C NLWP STIME TTY          TIME CMD");
        header("aux", "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND");
        header("ax", "  PID TTY      STAT   TIME COMMAND");
        header("axl", "F   UID   PID  PPID PRI  NI    VSZ   RSS WCHAN  STAT TTY        TIME COMMAND");
        header("axj", " PPID   PID  PGID   SID TTY      TPGID STAT   UID   TIME COMMAND");
    }

    kill(child, SIGKILL), kill(parent, SIGKILL), kill(threads, SIGKILL);
    while (waitpid(-1, NULL, WNOHANG) > 0 || errno == EINTR)
        ;
    unlink(ps);
    rmdir(dir);
    return finish_suite("native_ps");
}
