// A native program takes its signals where it makes a system call, and a loop of
// zsh's own commands makes none but the ones around each pipeline, which ask for
// nothing when the mask is already so. Such a loop has to stay one that can be
// interrupted: ended by a signal with its default action, by one with a trap, and
// stopped and continued, each within a moment.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ZSH "/AOK/native/zsh"

static int failures;

static void nap(int ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

static pid_t start(const char *script) {
    int ready[2];
    char c;
    if (pipe(ready) != 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(ready[1], 1);
        close(ready[0]);
        close(ready[1]);
        // A suite a shell started in the background has SIGINT ignored, and what
        // is ignored at the start stays so in a shell.
        signal(SIGINT, SIG_DFL);
        execl(ZSH, "zsh", "-fc", script, (char *) NULL);
        _exit(127);
    }
    close(ready[1]);
    if (read(ready[0], &c, 1) != 1) {
        printf("native_zsh_loop_signals: it never started: %s\n", script);
        failures++;
    }
    close(ready[0]);
    nap(20);    // well into its loop
    return pid;
}

// Its status, within five seconds.
static int ends(pid_t pid, int flags) {
    int status = -1;
    for (int i = 0; i < 1000; i++) {
        if (waitpid(pid, &status, flags | WNOHANG) == pid)
            return status;
        nap(5);
    }
    return -1;
}

static void check(const char *what, const char *script, int sig, int want_signal, int want_code) {
    pid_t pid = start(script);
    kill(pid, sig);
    int status = ends(pid, 0);
    if (status != -1 && (want_signal ? WIFSIGNALED(status) && WTERMSIG(status) == want_signal :
                WIFEXITED(status) && WEXITSTATUS(status) == want_code))
        return;
    printf("native_zsh_loop_signals: %s: status %#x\n", what, status);
    failures++;
    if (status == -1) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
}

int main(void) {
    if (access(ZSH, X_OK) != 0) {
        printf("native_zsh_loop_signals: SKIP (no " ZSH ")\n");
        return 0;
    }
    check("SIGTERM in a loop", "print; while :; do :; done", SIGTERM, SIGTERM, 0);
    check("SIGINT in a loop", "print; while :; do :; done", SIGINT, SIGINT, 0);
    check("SIGKILL in a loop", "print; while :; do :; done", SIGKILL, SIGKILL, 0);
    check("a trap in a loop", "trap 'exit 3' TERM; print; while :; do :; done", SIGTERM, 0, 3);
    check("a trap in a function", "trap 'exit 4' USR1; f() { [[ a = a ]] }; print; while :; do f; done", SIGUSR1, 0, 4);
    check("a trap that says to go on", "trap 'n=5' USR1; n=0; print; while (( ! n )); do :; done; exit $n", SIGUSR1, 0, 5);
    check("a child's end in a loop", "trap 'exit 6' CHLD; print; /AOK/native/smallclue sleep 0.1 & while :; do :; done",
            SIGCONT, 0, 6);

    pid_t pid = start("trap 'exit 7' TERM; print; while :; do :; done");
    kill(pid, SIGSTOP);
    int status = ends(pid, WUNTRACED);
    if (status == -1 || !WIFSTOPPED(status)) {
        printf("native_zsh_loop_signals: a stop in a loop: status %#x\n", status);
        failures++;
    }
    kill(pid, SIGTERM);
    kill(pid, SIGCONT);
    status = ends(pid, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 7) {
        printf("native_zsh_loop_signals: a trap after a stop: status %#x\n", status);
        failures++;
        kill(pid, SIGKILL);
    }

    if (failures != 0) {
        printf("native_zsh_loop_signals: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("native_zsh_loop_signals: PASS\n");
    return 0;
}
