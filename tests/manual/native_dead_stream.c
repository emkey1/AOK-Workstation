// native_dead_stream.c -- a native program killed by a signal takes its
// buffered output with it, as a process does on Linux.
//
// It did not. Native programs are threads of one host process, and the
// shim's stdio streams were registered against the host thread's id. A native
// `seq` killed by SIGPIPE died with 1 KB of numbers still in its stdout
// buffer; the system handed its thread id to a later thread, and the next
// native program there that flushed "its own" streams -- dash, on an exec,
// since native dash execs in place -- wrote seq's numbers into ITS stdout
// first. native_tz_roots read "284" for a time zone that way. Each new image
// now throws away whatever is still registered to its thread
// (kernel/native_libc/stdio.inc, nlibc_streams_discard_stale).
//
// Rounds of: native seq into a pipe, read a little, close the pipe (seq dies of
// SIGPIPE with output buffered); then several native dash -c 'smallclue echo'
// with stdout on a file, and that file must hold exactly the echo.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "test_common.h"

#define SMALLCLUE "/AOK/native/smallclue"
#define DASH "/AOK/native/dash"
#define ROUNDS 6
#define ECHOES 6

static int kill_seq_with_output_buffered(void) {
    int fds[2];
    if (pipe(fds) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        signal(SIGPIPE, SIG_DFL);
        dup2(fds[1], 1);
        close(fds[0]);
        close(fds[1]);
        char *argv[] = {"seq", "1", "1000000", NULL};
        execv(SMALLCLUE, argv);
        _exit(127);
    }
    close(fds[1]);
    char buf[64];
    ssize_t n = read(fds[0], buf, sizeof(buf));
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    return n > 0 ? 0 : -1;
}

// dash -c 'smallclue echo <word>' with stdout on `path`; what the file holds.
static void dash_echo(const char *path, const char *word, char *got, size_t size) {
    got[0] = '\0';
    pid_t pid = fork();
    if (pid < 0)
        return;
    if (pid == 0) {
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0)
            _exit(121);
        dup2(fd, 1);
        close(fd);
        char script[64];
        snprintf(script, sizeof(script), SMALLCLUE " echo %s", word);
        execl(DASH, "dash", "-c", script, (char *) NULL);
        _exit(122);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return;
    ssize_t n = read(fd, got, size - 1);
    close(fd);
    got[n > 0 ? n : 0] = '\0';
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (access(SMALLCLUE, X_OK) != 0 || access(DASH, X_OK) != 0) {
        printf("native_dead_stream: SKIP (no native smallclue or dash)\n");
        return 0;
    }
    alarm(test_watchdog_secs(120));
    char path[] = "/tmp/native_dead_stream.XXXXXX";
    int tfd = mkstemp(path);
    if (tfd < 0) {
        printf("FAIL: mkstemp\n");
        failures_total++;
        return finish_suite("native_dead_stream");
    }
    close(tfd);

    int bad = 0, total = 0;
    char first_bad[96] = "";
    for (int round = 0; round < ROUNDS; round++) {
        if (kill_seq_with_output_buffered() != 0) {
            printf("FAIL: round %d: seq wrote nothing\n", round);
            failures_total++;
            continue;
        }
        for (int i = 0; i < ECHOES; i++) {
            char word[16], want[20], got[256];
            snprintf(word, sizeof(word), "w%d_%d", round, i);
            snprintf(want, sizeof(want), "%s\n", word);
            dash_echo(path, word, got, sizeof(got));
            total++;
            if (strcmp(got, want) != 0) {
                if (bad++ == 0) {
                    got[strcspn(got, "\n")] = '|';
                    snprintf(first_bad, sizeof(first_bad), "%s: got \"%.40s\"", word, got);
                }
            }
        }
    }
    unlink(path);
    if (bad != 0) {
        printf("FAIL: %d of %d echoes carried other output; first %s\n", bad, total, first_bad);
        failures_total++;
    } else {
        test_logf("ok: %d echoes, each its own output only\n", total);
    }
    return finish_suite("native_dead_stream");
}
