// The app's terminals stay in /run/utmp while a distribution boots.
//
// The app opens its terminal beside init, so its login is recorded before the
// boot scripts have run, and Devuan's bootmisc then truncates /run/utmp: `who`
// did not know of the terminal it was typed in. /AOK/native/login-records puts
// back the logins that have gone and whose processes are still there. Here it
// watches a utmp and a wtmp of the test's own, bound over the real ones in a
// mount namespace.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define KEEPER "/AOK/native/login-records"
#define DIR "/tmp/native_login_keep"
#define UTMP "/var/run/utmp"
#define WTMP "/var/log/wtmp"

// The guest's glibc's record: 400 bytes on arm64, 384 on the others.
#if defined(__aarch64__)
#define RECORD 400
#else
#define RECORD 384
#endif

enum { INIT_PROCESS = 5, USER_PROCESS = 7, DEAD_PROCESS = 8 };

// `where`: which record of the file, or -1 to append one.
static void put(const char *path, int where, int type, pid_t who, const char *user, const char *line,
        const char *id, int64_t when) {
    unsigned char rec[RECORD];
    memset(rec, 0, sizeof(rec));
    int32_t pid = who;
    int16_t t = (int16_t) type;
    memcpy(rec, &t, 2);
    memcpy(rec + 4, &pid, 4);
    memcpy(rec + 8, line, strlen(line));
    memcpy(rec + 40, id, strlen(id));
    memcpy(rec + 44, user, strlen(user));
#if RECORD == 400
    memcpy(rec + 344, &when, 8);
#else
    int32_t sec = (int32_t) when;
    memcpy(rec + 340, &sec, 4);
#endif
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    lseek(fd, where < 0 ? 0 : where * RECORD, where < 0 ? SEEK_END : SEEK_SET);
    test_check(write(fd, rec, sizeof(rec)) == RECORD, "%s: %s", path, strerror(errno));
    close(fd);
}

// How many logins utmp has for USER on LINE, with PID and the time WHEN.
static int logins(const char *user, const char *line, pid_t who, int64_t when) {
    unsigned char rec[RECORD];
    int found = 0;
    int fd = open(UTMP, O_RDONLY);
    while (fd >= 0 && read(fd, rec, sizeof(rec)) == RECORD) {
        int16_t type;
        int32_t pid;
        int64_t sec = 0;
        memcpy(&type, rec, 2);
        memcpy(&pid, rec + 4, 4);
#if RECORD == 400
        memcpy(&sec, rec + 344, 8);
#else
        memcpy(&sec, rec + 340, 4);
#endif
        if (type == USER_PROCESS && pid == who && strncmp((char *) rec + 8, line, 32) == 0 &&
                strncmp((char *) rec + 44, user, 32) == 0 && (when == 0 || sec == when))
            found++;
    }
    if (fd >= 0)
        close(fd);
    return found;
}

static void nap(int ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        continue;
}

static int comes_back(const char *user, const char *line, pid_t who, int64_t when) {
    for (int i = 0; i < 200; i++) {
        if (logins(user, line, who, when) == 1)
            return 1;
        nap(50);
    }
    return 0;
}

static pid_t session(void) {
    pid_t pid = fork();
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        for (;;)
            pause();
    }
    return pid;
}

static void end(pid_t pid) {
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
        continue;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (access(KEEPER, X_OK) != 0) {
        printf("native_login_keep: SKIP (no native programs here)\n");
        return 0;
    }
    if (geteuid() != 0) {
        printf("native_login_keep: SKIP (needs root)\n");
        return 0;
    }
    mkdir(DIR, 0755);
    mkdir(DIR "/run", 0755);
    mkdir(DIR "/log", 0755);
    unlink(DIR "/run/utmp");
    unlink(DIR "/log/wtmp");
    char run[4096], log[4096];
    test_check(unshare(CLONE_NEWNS) == 0 && mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0 &&
            realpath("/var/run", run) != NULL && mount(DIR "/run", run, NULL, MS_BIND, NULL) == 0 &&
            realpath("/var/log", log) != NULL && mount(DIR "/log", log, NULL, MS_BIND, NULL) == 0,
            "a /run and a /var/log of its own: %s", strerror(errno));
    if (failures_total != 0)
        return finish_suite("native_login_keep");

    int64_t now = time(NULL);
    pid_t alice = session(), bob = session(), carol = session(), dave = session(), old = session();
    // alice as util-linux's login files her: pts/1 under the ID "1".
    put(UTMP, -1, USER_PROCESS, alice, "alice", "pts/1", "1", now);
    // bob is in wtmp alone, as when utmp was not there for login to write to.
    put(WTMP, -1, USER_PROCESS, bob, "bob", "pts/2", "2", now);
    // carol logged out: her end is what wtmp says last, though the process that
    // had her number is there.
    put(WTMP, -1, USER_PROCESS, carol, "carol", "pts/3", "3", now - 1);
    put(WTMP, -1, DEAD_PROCESS, carol, "", "pts/3", "3", now);
    put(UTMP, -1, USER_PROCESS, dave, "dave", "pts/4", "4", now);
    // A login of an earlier boot, whose number a process of this one has.
    put(UTMP, -1, USER_PROCESS, old, "old", "pts/5", "5", 1000000000);

    pid_t keeper = fork();
    if (keeper == 0) {
        execl(KEEPER, "login-records", "60", (char *) NULL);
        _exit(127);
    }
    test_check(comes_back("bob", "pts/2", bob, now), "a login only wtmp has is not in utmp");
    end(dave);

    // What bootmisc does.
    test_check(truncate(UTMP, 0) == 0, "truncate: %s", strerror(errno));
    test_check(comes_back("alice", "pts/1", alice, now), "alice is gone with the truncated utmp");
    test_check(comes_back("bob", "pts/2", bob, now), "bob is gone with the truncated utmp");

    // The getty on tty1 has the ID "1" too, and pututline finds a record by it.
    truncate(UTMP, 0);
    put(UTMP, 0, INIT_PROCESS, getpid(), "", "tty1", "1", now);
    test_check(comes_back("alice", "pts/1", alice, now), "alice is gone with the getty's record");
    test_check(comes_back("bob", "pts/2", bob, now), "bob is gone with the getty's record");
    unsigned char first[44];
    int fd = open(UTMP, O_RDONLY);
    test_check(read(fd, first, sizeof(first)) == sizeof(first) && first[0] == INIT_PROCESS &&
            strcmp((char *) first + 8, "tty1") == 0, "the getty's record was written over");
    close(fd);

    // One each, however long it goes on, and nobody who is not there.
    nap(1000);
    test_check(logins("alice", "pts/1", alice, now) == 1, "alice is there %d times",
            logins("alice", "pts/1", alice, now));
    test_check(logins("carol", "pts/3", carol, 0) == 0, "carol, who logged out, is back");
    test_check(logins("dave", "pts/4", dave, 0) == 0, "dave, whose process has ended, is back");
    test_check(logins("old", "pts/5", old, 0) == 0, "a login of an earlier boot is back");

    // The next login on a line is the one that is kept.
    put(WTMP, -1, USER_PROCESS, carol, "carol", "pts/1", "1", now + 1);
    test_check(comes_back("carol", "pts/1", carol, now + 1), "the later login on pts/1 is not in utmp");
    test_check(logins("alice", "pts/1", alice, 0) == 0, "the earlier login on pts/1 is still in utmp");

    end(keeper);
    int status = -1;
    pid_t brief = fork();
    if (brief == 0) {
        execl(KEEPER, "login-records", "0", (char *) NULL);
        _exit(127);
    }
    while (waitpid(brief, &status, 0) < 0 && errno == EINTR)
        continue;
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "when the time is up: status %#x", status);

    end(alice);
    end(bob);
    end(carol);
    end(old);
    umount(run);
    umount(log);
    unlink(DIR "/run/utmp");
    unlink(DIR "/log/wtmp");
    rmdir(DIR "/run");
    rmdir(DIR "/log");
    rmdir(DIR);
    return finish_suite("native_login_keep");
}
