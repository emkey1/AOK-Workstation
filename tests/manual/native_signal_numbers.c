// The numbers of signals in the native programs are Linux's, going out and coming
// in, and what they start can be killed.
//
// Native programs are compiled with Darwin's constants, where SIGUSR1 is 30 and
// SIGSTOP 17, and each made its numbers of them: `$?` of a child that SIGUSR1 had
// ended was 158, `kill -19` sent SIGCONT and `kill -18` SIGTSTP, and a trap set
// for 10 was SIGBUS's. The expected answers here are those of zsh 5.9, dash 0.5.12
// and coreutils 9 on Linux.
//
// Also here, since they were found beside it: a zsh that was started as `sh` lost
// PATH in every subshell, and `timeout` started a command with the very signal
// blocked that it was going to send it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

#define ZSH "/AOK/native/zsh"
#define DASH "/AOK/native/dash"
#define SMALLCLUE "/AOK/native/smallclue"

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

// What `file` writes, its lines joined with '|', run under the name argv[0].
static int run(const char *file, char *const argv[], char *out, size_t size) {
    int p[2];
    if (pipe(p) < 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
        execv(file, argv);
        _exit(127);
    }
    close(p[1]);
    size_t len = 0;
    ssize_t n;
    while (len < size - 1 && ((n = read(p[0], out + len, size - 1 - len)) > 0 || (n < 0 && errno == EINTR)))
        len += n > 0 ? (size_t) n : 0;
    close(p[0]);
    while (len > 0 && out[len - 1] == '\n')
        len--;
    out[len] = '\0';
    for (char *c = out; *c != '\0'; c++)
        if (*c == '\n')
            *c = '|';
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    return status;
}

static void expect(const char *what, const char *got, const char *want) {
    if (strcmp(got, want) != 0) {
        printf("FAIL: %s: \"%s\", expected \"%s\"\n", what, got, want);
        failures_total++;
    }
}

static void shell(const char *file, const char *name, const char *script, const char *want) {
    char out[4096];
    char *argv[] = {(char *) name, (char *) "-c", (char *) script, NULL};
    char *zsh[] = {(char *) name, (char *) "-fc", (char *) script, NULL};
    run(file, strcmp(file, ZSH) == 0 ? zsh : argv, out, sizeof(out));
    char what[256];
    snprintf(what, sizeof(what), "%s as %s: %.180s", strrchr(file, '/') + 1, name, script);
    expect(what, out, want);
}

#define DIES(sig) "/bin/sh -c 'kill -" sig " $$'"

static void both_shells(const char *script, const char *want) {
    shell(ZSH, "zsh", script, want);
    shell(DASH, "dash", script, want);
}

// What signal `kill -N` of a native program sends, asked of the child it hits.
static void kill_sends(const char *file, const char *applet) {
    static const int numbers[] = {7, 10, 12, 16, 23, 30, 31, 15, 40};
    for (size_t i = 0; i < sizeof(numbers) / sizeof(numbers[0]); i++) {
        // dash knows the real-time signals by no number
        if (numbers[i] == 40 && strcmp(file, DASH) == 0)
            continue;
        int sig = numbers[i];
        pid_t pid = fork();
        if (pid == 0) {
            for (;;)
                pause();
        }
        if (sig == 23)          // ignored by default: caught here instead
            sig = 0;
        char script[128], number[16], target[16], out[256];
        snprintf(number, sizeof(number), "-%d", sig);
        snprintf(target, sizeof(target), "%d", (int) pid);
        snprintf(script, sizeof(script), "kill %s %s", number, target);
        char *by_shell[] = {(char *) "sh", (char *) "-c", script, NULL};
        char *by_applet[] = {(char *) "smallclue", (char *) applet, number, target, NULL};
        run(file, applet != NULL ? by_applet : by_shell, out, sizeof(out));
        int status = 0;
        usleep(20000);
        if (sig == 0)
            kill(pid, SIGKILL);
        pid_t got = 0;
        for (int tries = 0; tries < 100 && got == 0; tries++) {
            got = waitpid(pid, &status, WNOHANG);
            usleep(20000);
        }
        if (got == 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            status = 0;
        }
        int want = sig == 0 ? SIGKILL : sig;
        if (out[0] != '\0' || !WIFSIGNALED(status) || WTERMSIG(status) != want) {
            printf("FAIL: %s kill -%d: signal %d, said \"%s\"\n", file, sig,
                    WIFSIGNALED(status) ? WTERMSIG(status) : 0, out);
            failures_total++;
        }
    }
    // and the two that stop and continue
    pid_t pid = fork();
    if (pid == 0)
        for (;;)
            pause();
    for (int i = 0; i < 2; i++) {
        char number[16], target[16], script[64], out[256];
        snprintf(number, sizeof(number), "-%d", i == 0 ? 19 : 18);
        snprintf(target, sizeof(target), "%d", (int) pid);
        snprintf(script, sizeof(script), "kill %s %s", number, target);
        char *by_shell[] = {(char *) "sh", (char *) "-c", script, NULL};
        char *by_applet[] = {(char *) "smallclue", (char *) applet, number, target, NULL};
        run(file, applet != NULL ? by_applet : by_shell, out, sizeof(out));
        int status = 0;
        pid_t got = 0;
        for (int tries = 0; tries < 100 && got == 0; tries++) {
            got = waitpid(pid, &status, WNOHANG | WUNTRACED | WCONTINUED);
            usleep(20000);
        }
        if (got != pid || (i == 0 ? !WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP : !WIFCONTINUED(status))) {
            printf("FAIL: %s kill %s: status %#x\n", file, number, got == pid ? status : -1);
            failures_total++;
        }
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}

static void numbers(void) {
    both_shells("exec 2>/dev/null; " DIES("USR1") "; a=$?; " DIES("USR2") "; b=$?; " DIES("BUS") "; c=$?; "
            DIES("SYS") "; d=$?; " DIES("PWR") "; e=$?; " DIES("16") "; echo $a $b $c $d $e $?",
            "138 140 135 159 158 144");
    // in a subshell, from a background job, and after a wait
    shell(ZSH, "zsh", "print $(" DIES("USR1") "; print $?); (" DIES("USR2") "; print $?); "
            DIES("USR1") " & wait $!; print $?; " DIES("USR2") " | :; print $pipestatus; "
            "sleep 9 & kill -STOP $!; kill -10 $!; kill -CONT $!; wait $!; print $?",
            "138|140|138|140 0|138");
    shell(DASH, "dash", "exec 2>/dev/null; " DIES("USR1") " & wait $!; echo $?", "138");
    // and dash says which, in Linux's words
    shell(DASH, "dash", DIES("USR2") "; :", "User defined signal 2");
    shell(ZSH, "zsh", "kill -l 138 140 10 7 USR1 STOP SIGCHLD; print $signals[11] $signals[20] $#signals; kill -l",
            "USR1|USR2|USR1|BUS|10|19|17|USR1 STOP 34|"
            "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP "
            "TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS");
    shell(DASH, "dash", "kill -l 138; kill -l 10; kill -l 19; kill -l | head -8 | tail -1", "USR1|USR1|STOP|BUS");
    both_shells("trap 'echo ten' 10; trap 'echo twelve' USR2; kill -USR1 $$; kill -12 $$; :; trap - 10 12; trap",
            "ten|twelve");
    shell(ZSH, "zsh", "TRAPUSR1() { print $1 }; TRAPCHLD() { : }; kill -USR1 $$; :; TRAPURG() { print $1 }; kill -23 $$; :", "10|23");
    // one sent to oneself is there before the next command
    both_shells("trap 'x=T' USR1; i=0; while [ $i -lt 50 ]; do x=; kill -USR1 $$; [ \"$x\" ] || echo late $i; i=$((i + 1)); done; echo end",
            "end");
    both_shells("trap 'echo T; exit 6' USR1; kill -USR1 $$; echo no", "T");
    // a wait that a trapped signal ends says which
    both_shells("trap : USR1; sleep 9 & p=$!; { sleep 0.5; kill -USR1 $$; } & wait $p; echo $?; kill $p", "138");
    // ...without an operand too, and when who sent it ends at once, each time
    both_shells("trap : USR1; i=0; while [ $i -lt 25 ]; do sleep 9 & p=$!; { kill -USR1 $$; } & wait $p; a=$?; "
            "{ kill -USR1 $$; } & wait; [ $a$? = 138138 ] || echo $i $a; kill $p; i=$((i + 1)); done 2>/dev/null; echo end", "end");
    // and every operand is waited for, whatever the one before it ended with
    both_shells("(exit 3) & p=$!; { sleep 0.5; exit 4; } & q=$!; wait $p $q; echo $?; (exit 3) & wait $!; echo $?", "4|3");
    kill_sends(ZSH, NULL);
    kill_sends(DASH, NULL);
    kill_sends(SMALLCLUE, "kill");
}

static void applet(const char *want_out, int want_status, char *const argv[]) {
    char out[1024], what[128];
    int status = run(SMALLCLUE, argv, out, sizeof(out));
    snprintf(what, sizeof(what), "smallclue %s %s", argv[1], argv[2]);
    expect(what, out, want_out);
    // As a shell gives it: one that became the command dies of the signal itself.
    int code = WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
    if (code != want_status) {
        printf("FAIL: %s: status %#x, expected %d\n", what, status, want_status);
        failures_total++;
    }
}
#define APPLET(out, status, ...) applet(out, status, (char *[]) {(char *) "smallclue", __VA_ARGS__, NULL})

// kill's other ways to say a signal, whom it is for, and the names it has for them.
static void kill_words(void) {
    static const struct { const char *script, *want; } all[] = {
        {"K -l 9; K -l 138; K -l 30; K -l 34; K -l 40; K -l 64; K -l TERM; K -l SIGUSR1; K -l rtmin+3", "KILL|USR1|PWR|RTMIN|RTMIN+6|RTMAX|15|10|37"},
        {"K -l 9 USR2; K -l 65 2>&1; echo $?", "KILL|12|kill: unknown signal name 65|1"},
        {"K -l", "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT|"
                "CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS"},
        {"exec 2>/dev/null; for s in '-s RTMIN+2' -RTMAX --signal=SIGRTMAX-1 '-n 36' -PWR '-s USR1 --'; do sleep 9 & K $s $!; wait $!; echo $?; done",
                "164|192|191|164|158|138"},
        // a group, and the caller's own
        {"exec 2>/dev/null; trap '' TERM; setsid sh -c 'trap - TERM; sleep 9 & echo $$ > /tmp/nsn.pid; wait' & sleep 0.5; "
                "K -KILL -- -$(cat /tmp/nsn.pid); echo $?; wait $!; echo $?; rm /tmp/nsn.pid", "0|137"},
        {"setsid sh -c 'trap \"echo got\" TERM; " SMALLCLUE " kill 0; :' 2>/dev/null", "got"},
        {SMALLCLUE " timeout -v -s RTMIN+1 0.1 sleep 9 2>&1; echo $?", "timeout: sending signal RTMIN+1 to command 'sleep'|124"},
    };
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        char script[1024], out[1024];
        snprintf(script, sizeof(script), "K() { " SMALLCLUE " kill \"$@\"; }; %s", all[i].script);
        char *argv[] = {(char *) "sh", (char *) "-c", script, NULL};
        run("/bin/sh", argv, out, sizeof(out));
        expect(all[i].script, out, all[i].want);
    }
}

static void applets(void) {
    char sh[] = "/bin/sh", c[] = "-c", usr1[] = "kill -USR1 $$";
    kill_words();
    APPLET("", 138, "env", sh, c, usr1);
    APPLET("", 138, "timeout", "9", sh, c, usr1);
    APPLET("138 3", 0, "awk", "BEGIN { a = system(\"kill -USR1 $$\"); print a, system(\"exit 3\") }");
    char out[256];
    char *xargs[] = {(char *) "sh", c, (char *) "echo a | " SMALLCLUE " xargs /bin/sh -c 'kill -USR2 $$'; echo $?", NULL};
    run(sh, xargs, out, sizeof(out));
    expect("smallclue xargs", out, "xargs: /bin/sh: terminated by signal 12|125");

    // The command gets the signal. It waited out its ten seconds.
    static const struct { const char *sig; int status; } limits[] = {{"TERM", 143}, {"USR1", 138}, {"10", 138}, {"HUP", 129}};
    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        long from = now_ms();
        APPLET("", limits[i].status, "timeout", "--preserve-status", "-s", (char *) limits[i].sig, "0.2", "/bin/sleep", "10");
        long took = now_ms() - from;
        if (took > 8000) {
            printf("FAIL: timeout -s %s: the command ran on for %ld ms\n", limits[i].sig, took);
            failures_total++;
        }
    }
    APPLET("", 124, "timeout", "0.2", "/bin/sleep", "10");
    // What a program has blocked for itself, its child has too.
    char *blocked[] = {(char *) "smallclue", (char *) "env", (char *) "--block-signal=USR1", (char *) "/bin/sh", c,
            (char *) "grep SigBlk /proc/self/status | cut -f2", NULL};
    run(SMALLCLUE, blocked, out, sizeof(out));
    expect("smallclue env --block-signal=USR1", out, "0000000000000200");
}

// Checked against zsh 5.9 under the same two names.
static void as_sh(void) {
    static const char *const names[] = {"sh", "ksh"};
    for (size_t i = 0; i < 2; i++) {
        const char *n = names[i];
        shell(ZSH, n, "ls -d /; (ls -d /); echo $(ls -d /); ls -d / | cat; { ls -d /; } & wait", "/|/|/|/|/");
        // `path' and the others are ordinary names there
        shell(ZSH, n, "path=mine; status=7; argv=q; PROMPT=p; (echo $path $status $argv $PROMPT; ls -d /)", "mine 7 q p|/");
        shell(ZSH, n, "x=$(path=mine; echo $path $(ls -d /)); echo \"$x\"", "mine /");
        shell(ZSH, n, "set -- a 'b c' d; (echo $# \"$2\"; (echo $# \"$2\")); set --; (echo $#)", "3 b c|3 b c|0");
        shell(ZSH, n, "CDPATH=/etc; (echo $CDPATH); PATH=/bin:/usr/bin; (echo $PATH; env | grep ^PATH=); env | grep -c AOK_ZSH_S",
                "/etc|/bin:/usr/bin|PATH=/bin:/usr/bin|0");
        shell(ZSH, n, "unset PATH; (echo \"[$PATH]\")", "[]");
    }
    // and in a zsh they are not, whatever it emulates later
    shell(ZSH, "zsh", "path=(/bin /usr/bin); cdpath=(/etc); set -- a 'b c' ''; (print -r $PATH $CDPATH $# $argv[2]); "
            "emulate sh; (echo $PATH; ls -d /; emulate -R zsh; print $path)",
            "/bin:/usr/bin /etc 3 b c|/bin:/usr/bin|/|/bin /usr/bin");
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    // A shell's job in the background has these ignored, which `trap` then lists.
    signal(SIGINT, SIG_DFL);
    signal(SIGQUIT, SIG_DFL);
    alarm(test_watchdog_secs(100));
    if (access(ZSH, X_OK) != 0 || access(DASH, X_OK) != 0 || access(SMALLCLUE, X_OK) != 0) {
        printf("native_signal_numbers: SKIP (no native programs)\n");
        return 0;
    }
    numbers();
    applets();
    as_sh();
    return finish_suite("native_signal_numbers");
}
