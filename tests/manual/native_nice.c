// The native nice changes the nice value of what it runs and nothing else. In a
// native program getpriority and setpriority reached iOS, where they are the whole
// app's: each `nice` lowered it for good, and the next one began there. Expected
// values: GNU nice on Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#define SMALLCLUE "/AOK/native/smallclue"

static void check(const char *what, const char *file, char *const argv[], const char *want) {
    int p[2];
    char out[512];
    size_t len = 0;
    ssize_t n;
    if (pipe(p) < 0)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        execv(file, argv);
        _exit(127);
    }
    close(p[1]);
    while (len < sizeof(out) - 1 && ((n = read(p[0], out + len, sizeof(out) - 1 - len)) > 0 || (n < 0 && errno == EINTR)))
        len += n > 0 ? (size_t) n : 0;
    close(p[0]);
    out[len] = '\0';
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
        ;
    if (strcmp(out, want) != 0) {
        printf("FAIL: %s: \"%s\", expected \"%s\"\n", what, out, want);
        failures_total++;
    }
}
#define NICE(what, want, ...) check(what, SMALLCLUE, (char *[]) {(char *) "nice", __VA_ARGS__ NULL}, want)
#define A(s) (char *) s

int main(void) {
    if (access(SMALLCLUE, X_OK) != 0) {
        printf("native_nice: SKIP (no " SMALLCLUE ")\n");
        return 0;
    }
    alarm(60);
    if (setpriority(PRIO_PROCESS, 0, 0) != 0) {
        printf("native_nice: SKIP (cannot begin at 0: %s)\n", strerror(errno));
        return 0;
    }
    // Twice: the second would begin where the first left the app.
    for (int i = 0; i < 2; i++) {
        NICE("nice", "0\n", );
        NICE("nice nice", "10\n", A(SMALLCLUE), A("nice"), );
        NICE("nice -n 5", "5\n", A("-n"), A("5"), A(SMALLCLUE), A("nice"), );
        NICE("nice -n 3 nice -n 4", "7\n", A("-n"), A("3"), A(SMALLCLUE), A("nice"), A("-n"), A("4"), A(SMALLCLUE), A("nice"), );
        NICE("nice -n 100", "19\n", A("-n"), A("100"), A(SMALLCLUE), A("nice"), );
    }
    if (geteuid() == 0)
        NICE("nice -n -5 as root", "-5\n", A("-n"), A("-5"), A(SMALLCLUE), A("nice"), );
    errno = 0;
    if (getpriority(PRIO_PROCESS, 0) != 0 || errno != 0) {
        printf("FAIL: the test's own nice value is %d\n", getpriority(PRIO_PROCESS, 0));
        failures_total++;
    }
    return finish_suite("native_nice");
}
