// ^Z on a command that a function of native zsh is running.
//
// zsh answers that by forking: the copy carries the rest of the function in
// the background and the shell goes back to its prompt. A native program
// cannot fork, so "zsh: fork failed" was all ^Z did, and the command stayed
// stopped with the terminal. Now a command that nothing follows is suspended
// as a job of its own; where more follows it, zsh says so and the command runs
// on, and its status afterwards is the command's.
//
// SKIPs where there is no native zsh.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define SHELL "/AOK/native/zsh"

static int failures, terminal;
static char seen[65536];

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

static void type(const char *text) {
    if (write(terminal, text, strlen(text)) != (ssize_t) strlen(text)) {
        printf("native_zsh_suspend: cannot type: %s\n", strerror(errno));
        exit(1);
    }
}

// Reads until `want` is in what came since the last expect, and drops all of
// it. `never` must not be there by then.
static void expect(const char *step, const char *want, const char *never) {
    size_t used = 0;
    long end = now_ms() + 15000;
    seen[0] = '\0';
    while (strstr(seen, want) == NULL && now_ms() < end && used < sizeof(seen) - 1) {
        struct pollfd p = {.fd = terminal, .events = POLLIN};
        if (poll(&p, 1, 200) <= 0)
            continue;
        ssize_t n = read(terminal, seen + used, sizeof(seen) - 1 - used);
        if (n <= 0)
            break;
        for (ssize_t i = 0; i < n; i++)
            if (seen[used + i] == '\0')
                seen[used + i] = ' ';
        used += (size_t) n;
        seen[used] = '\0';
    }
    if (strstr(seen, want) == NULL || (never != NULL && strstr(seen, never) != NULL)) {
        printf("native_zsh_suspend: %s: wanted \"%s\", got \"%s\"\n", step, want, seen);
        failures++;
    }
}

int main(void) {
    if (access(SHELL, X_OK) != 0) {
        printf("native_zsh_suspend: SKIP (no " SHELL ")\n");
        return 0;
    }
    terminal = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    int unlock = 0, n = 0;
    if (terminal < 0 || ioctl(terminal, TIOCSPTLCK, &unlock) != 0 || ioctl(terminal, TIOCGPTN, &n) != 0) {
        printf("native_zsh_suspend: no terminal: %s\n", strerror(errno));
        return 1;
    }
    char name[32];
    snprintf(name, sizeof(name), "/dev/pts/%d", n);
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        int s = open(name, O_RDWR);
        ioctl(s, TIOCSCTTY, 0);
        dup2(s, 0);
        dup2(s, 1);
        dup2(s, 2);
        if (s > 2)
            close(s);
        setenv("TERM", "xterm", 1);
        execl(SHELL, "zsh", "-f", "-i", (char *) NULL);
        _exit(127);
    }
    // Split in the command, so that its echo is not taken for its answer.
    type("unsetopt zle prompt_cr prompt_sp; PS1=; stty -echo; print READY${:-1}\n");
    expect("start", "READY1", NULL);

    // Nothing follows: an ordinary job, the first.
    type("f() { sh -c 'echo on; exec sleep 30' }; f\n");
    expect("a function", "on", NULL);
    type("\x1a");
    expect("^Z in a function", "suspended", "fork failed");
    type("print A $? ${(k)jobstates} ${jobstates[1]%%:*} B\n");
    expect("its job", "A 148 1 suspended B", NULL);
    type("kill %1; wait %1 2>/dev/null; print C ${#jobstates}\n");
    expect("its end", "C 0", NULL);

    // Inside an `if` inside a function, and brought back to the end.
    type("g() { if true; then sh -c 'echo on; read x; exit 7'; fi }; g\n");
    expect("an if", "on", NULL);
    type("\x1a");
    expect("^Z in an if", "suspended", "fork failed");
    type("fg\n");
    expect("fg", "continued", NULL);
    type("x\n");
    type("print D $? ${#jobstates}\n");
    expect("its status after fg", "D 7 0", NULL);

    // More follows: refused, in words, and the rest still runs.
    type("h() { sh -c 'echo on; read x; exit 5'; print E $? }; h\n");
    expect("more follows", "on", NULL);
    type("\x1a");
    expect("^Z where more follows", "can't be suspended", "fork failed");
    type("x\n");
    expect("the rest of the function", "E 5", NULL);

    type("exit\n");
    int status;
    long end = now_ms() + 10000;
    pid_t got;
    while ((got = waitpid(pid, &status, WNOHANG)) == 0 && now_ms() < end)
        usleep(20000);
    if (got != pid) {
        printf("native_zsh_suspend: zsh did not exit\n");
        kill(pid, SIGKILL);
        failures++;
    }

    if (failures != 0) {
        printf("native_zsh_suspend: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("native_zsh_suspend: PASS\n");
    return 0;
}
