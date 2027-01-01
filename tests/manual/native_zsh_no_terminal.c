// Native zsh asks a terminal what it can do when its line editor is loaded, and
// waits up to half a second for the answer. With no terminal there is nobody to
// ask: an interactive shell then (`zsh -ic cmd` from a program, `ssh host zsh -i`)
// wrote to stderr and waited all the same, which Devuan's own /etc/zsh/zshrc is
// enough for. A dumb terminal shows the questions and answers none of them.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ZSH "/AOK/native/zsh"
#define DONE "<done>"

static int failures;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

// What an interactive zsh that loads its editor writes, and how long it takes, on a
// terminal called `term` or on none. `answer` is said when a question comes.
static double run(const char *term, const char *answer, char *out, size_t size) {
    int master = -1, ends[2] = {-1, -1};
    char name[64] = "";
    if (term != NULL) {
        int unlock = 0, number = -1;
        master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        if (master < 0 || ioctl(master, TIOCSPTLCK, &unlock) != 0 || ioctl(master, TIOCGPTN, &number) != 0) {
            printf("native_zsh_no_terminal: no pty: %s\n", strerror(errno));
            exit(1);
        }
        snprintf(name, sizeof(name), "/dev/pts/%d", number);
    } else if (pipe(ends) != 0) {
        exit(1);
    }
    const double start = now();
    const pid_t pid = fork();
    if (pid == 0) {
        setsid();
        int in = open(term != NULL ? name : "/dev/null", O_RDWR);
        if (term != NULL)
            ioctl(in, TIOCSCTTY, 0);
        dup2(in, 0);
        dup2(term != NULL ? in : ends[1], 1);
        dup2(term != NULL ? in : ends[1], 2);
        if (term != NULL)
            close(master);
        else
            close(ends[0]), close(ends[1]);
        setenv("TERM", term != NULL ? term : "xterm-256color", 1);
        unsetenv("TERM_PROGRAM");
        execl(ZSH, "zsh", "-fic", "zmodload zsh/zle; print '" DONE "'", (char *) NULL);
        _exit(127);
    }
    if (term == NULL)
        close(ends[1]);
    const int from = term != NULL ? master : ends[0];
    size_t used = 0;
    double took = -1;
    while (used + 1 < size && now() - start < 20000) {
        struct pollfd p = {.fd = from, .events = POLLIN};
        if (poll(&p, 1, 1000) <= 0)
            continue;
        ssize_t n = read(from, out + used, size - 1 - used);
        if (n <= 0)
            break;
        used += n;
        out[used] = '\0';
        if (answer != NULL && strstr(out, "\033[c") != NULL) {
            if (write(master, answer, strlen(answer)) < 0)
                break;
            answer = NULL;
        }
        if (strstr(out, DONE) != NULL) {
            took = now() - start;
            break;
        }
    }
    out[used] = '\0';
    close(from);
    waitpid(pid, NULL, 0);
    return took;
}

// The best of a few, so that a busy machine does not count.
static double best(const char *term, const char *answer, char *out, size_t size) {
    double least = -1;
    for (int i = 0; i < 5; i++) {
        const double took = run(term, answer, out, size);
        if (took >= 0 && (least < 0 || took < least))
            least = took;
    }
    return least;
}

static void is_quick(const char *what, double took) {
    if (took >= 0 && took < 400)
        return;
    printf("native_zsh_no_terminal: %s: %.0f ms, expected well under 500\n", what, took);
    failures++;
}

int main(void) {
    static char out[65536];
    if (access(ZSH, X_OK) != 0) {
        printf("native_zsh_no_terminal: SKIP (no " ZSH ")\n");
        return 0;
    }
    is_quick("no terminal", best(NULL, NULL, out, sizeof(out)));
    if (strchr(out, '\033') != NULL) {
        printf("native_zsh_no_terminal: questions asked of no terminal\n");
        failures++;
    }
    is_quick("a dumb terminal", best("dumb", NULL, out, sizeof(out)));
    if (strstr(out, "\033[c") != NULL) {
        printf("native_zsh_no_terminal: questions asked of a dumb terminal\n");
        failures++;
    }
    // And one that can answer is still asked.
    is_quick("a terminal that answers", best("xterm-256color", "\033[?62;22c", out, sizeof(out)));
    if (strstr(out, "\033[c") == NULL) {
        printf("native_zsh_no_terminal: a real terminal was not asked what it is\n");
        failures++;
    }

    if (failures != 0) {
        printf("native_zsh_no_terminal: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("native_zsh_no_terminal: PASS\n");
    return 0;
}
