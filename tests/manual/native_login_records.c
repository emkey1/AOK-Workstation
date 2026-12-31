// The native programs read login records in the layout the guest's glibc
// writes: 400 bytes with 64-bit times on arm64, 384 with 32-bit times on the
// others (glibc's __WORDSIZE_TIME64_COMPAT32). riscv64 and ppc64 were taken
// for the first, and everything past the first record was garbage. SmallCLUE's
// who reads a file named to it; zsh's `log` reads /var/run/utmp through the C
// library the native programs get, so that file is bound over in a mount
// namespace of the test's own.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#define SMALLCLUE "/AOK/native/smallclue"
#define ZSH "/AOK/native/zsh"
#define DIR "/tmp/native_login_records"

#if defined(__aarch64__)
#define RECORD 400
#else
#define RECORD 384
#endif

static void put(FILE *f, int type, const char *user, const char *line, int64_t when) {
    unsigned char rec[RECORD];
    memset(rec, 0, sizeof(rec));
    int32_t pid = getpid();
    int16_t t = (int16_t) type;
    memcpy(rec, &t, 2);
    memcpy(rec + 4, &pid, 4);
    memcpy(rec + 8, line, strlen(line));
    memcpy(rec + 40, line + strlen(line) - 1, 1);
    memcpy(rec + 44, user, strlen(user));
    memcpy(rec + 76, "host.example", 12);
#if RECORD == 400
    memcpy(rec + 344, &when, 8);
#else
    int32_t sec = (int32_t) when;
    memcpy(rec + 340, &sec, 4);
#endif
    fwrite(rec, sizeof(rec), 1, f);
}

static int run(char *out, size_t size, const char *path, char *const args[], int bind) {
    int p[2];
    out[0] = '\0';
    if (pipe(p) != 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        setenv("TZ", "UTC0", 1);
        if (bind) {
            // through the link /var/run usually is
            char real[4096];
            if (unshare(CLONE_NEWNS) != 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 ||
                    realpath("/var/run", real) == NULL || mount(DIR "/run", real, NULL, MS_BIND, NULL) != 0)
                _exit(77);
        }
        execv(path, args);
        _exit(127);
    }
    close(p[1]);
    size_t n = 0;
    ssize_t r;
    while (n < size - 1 && (r = read(p[0], out + n, size - 1 - n)) > 0)
        n += (size_t) r;
    out[n] = '\0';
    close(p[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        continue;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (access(SMALLCLUE, X_OK) != 0) {
        printf("native_login_records: SKIP (no native programs here)\n");
        return 0;
    }
    mkdir(DIR, 0755);
    mkdir(DIR "/run", 0755);
    FILE *f = fopen(DIR "/run/utmp", "w");
    test_check(f != NULL, "utmp: %s", strerror(errno));
    if (f == NULL)
        return finish_suite("native_login_records");
    put(f, 2, "reboot", "~", 1700000000);
    put(f, 7, "alice", "pts/7", 1700000060);
    put(f, 7, "bob", "pts/8", 1700003600);
    fclose(f);

    char out[4096];
    unlink(DIR "/who");
    test_check(symlink(SMALLCLUE, DIR "/who") == 0, "symlink: %s", strerror(errno));
    char *who[] = {"who", DIR "/run/utmp", NULL};
    int status = run(out, sizeof(out), DIR "/who", who, 0);
    test_check(status == 0 && strstr(out, "alice") && strstr(out, "bob") && strstr(out, "pts/8") &&
            strstr(out, "22:14") && strstr(out, "23:13"), "who (status %d) said:\n%s", status, out);

    if (access(ZSH, X_OK) == 0 && geteuid() == 0) {
        char *zsh[] = {"zsh", "-fc", "zmodload zsh/watch; watch=(all); WATCHFMT='%n has %a %l at %T'; log", NULL};
        status = run(out, sizeof(out), ZSH, zsh, 1);
        if (status == 77)
            test_logf("no mount namespace: %s\n", "zsh's log not checked");
        else
            test_check(status == 0 && strstr(out, "alice has logged on") && strstr(out, "bob has logged on") &&
                    strstr(out, "22:14") && strstr(out, "23:13"), "zsh's log (status %d) said:\n%s", status, out);
    }
    unlink(DIR "/run/utmp");
    unlink(DIR "/who");
    rmdir(DIR "/run");
    rmdir(DIR);
    return finish_suite("native_login_records");
}
