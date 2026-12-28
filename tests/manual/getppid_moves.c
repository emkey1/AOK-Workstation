// getppid after everything that changes a process's parent, or which of its
// threads stands for it. The number is kept with the process and is not looked
// up when asked for, so each of these has to put it right: /proc/self/stat,
// which looks, has to say the same.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static int stat_ppid(void) {
    char line[512] = "";
    FILE *f = fopen("/proc/self/stat", "r");
    if (f == NULL || fgets(line, sizeof(line), f) == NULL)
        return -1;
    fclose(f);
    char *end = strrchr(line, ')');
    int ppid = -1;
    if (end != NULL)
        sscanf(end + 1, " %*c %d", &ppid);
    return ppid;
}

// 0 if getppid says `want` and so does /proc.
static int differs(const char *what, int want) {
    int got = (int) syscall(SYS_getppid), listed = stat_ppid();
    if (got == want && listed == want)
        return 0;
    printf("FAIL %s: getppid %d, /proc %d, want %d\n", what, got, listed, want);
    fflush(stdout);
    return 1;
}

// The next `count` children to end, each with 0.
static void reap(const char *what, int count) {
    while (count-- > 0) {
        int status = -1;
        if (wait(&status) < 0 || status != 0) {
            printf("FAIL %s: a child ended with %#x\n", what, status);
            failures++;
        }
    }
}

struct exec {
    const char *as, *number;
};

static void *exec_from_here(void *arg) {
    struct exec *e = arg;
    execl("/proc/self/exe", "getppid_moves", e->as, e->number, (char *) NULL);
    _exit(4);
}

// This process execs itself, from a thread that is not its first.
static void exec_from_a_thread(const char *as, int number) {
    char text[16];
    snprintf(text, sizeof(text), "%d", number);
    struct exec e = {as, text};
    pthread_t t;
    pthread_create(&t, NULL, exec_from_here, &e);
    for (;;)
        pause();
}

struct ask {
    const char *what;
    int want, differs;
};

static void *ask_from_here(void *arg) {
    struct ask *ask = arg;
    ask->differs = differs(ask->what, ask->want);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "child-exec") == 0)
        return differs("after an exec by a thread that is not the first", atoi(argv[2]));
    if (argc == 3 && strcmp(argv[1], "parent-exec") == 0) {
        // Its child is waiting to hear of the exec.
        int status = -1;
        return write(atoi(argv[2]), "x", 1) != 1 || wait(&status) < 0 || status != 0;
    }

    alarm(60);
    int me = getpid();

    if (fork() == 0) {
        struct ask ask = {"a child's second thread", me, 0};
        pthread_t t;
        pthread_create(&t, NULL, ask_from_here, &ask);
        pthread_join(t, NULL);
        _exit(ask.differs | differs("a child", me));
    }
    reap("a child", 1);

    if (fork() == 0)
        exec_from_a_thread("child-exec", me);
    reap("an exec by a thread that is not the first", 1);

    if (fork() == 0) {
        int parent = getpid(), said[2];
        if (pipe(said) != 0)
            _exit(5);
        if (fork() == 0) {
            char c;
            _exit(differs("before the parent's exec", parent) | (read(said[0], &c, 1) != 1) |
                    differs("after the parent's exec", parent));
        }
        exec_from_a_thread("parent-exec", said[1]);
    }
    reap("a parent that execs", 1);

    // A child that is its creator's sibling.
    if (fork() == 0) {
        long sibling = syscall(SYS_clone, CLONE_PARENT | SIGCHLD, 0, 0, 0, 0);
        if (sibling == 0)
            _exit(differs("a child made with CLONE_PARENT", me));
        _exit(sibling < 0);
    }
    reap("a child made with CLONE_PARENT", 2);

    // One whose parent goes first is this process's, which asked for such.
    prctl(PR_SET_CHILD_SUBREAPER, 1);
    if (fork() == 0) {
        int parent = getpid();
        if (fork() == 0) {
            for (int i = 0; i < 5000 && syscall(SYS_getppid) == parent; i++)
                usleep(1000);
            struct ask ask = {"an orphan's second thread", me, 0};
            pthread_t t;
            pthread_create(&t, NULL, ask_from_here, &ask);
            pthread_join(t, NULL);
            _exit(ask.differs | differs("an orphan", me));
        }
        usleep(20000);
        _exit(0);
    }
    reap("an orphan", 2);

    printf(failures != 0 ? "getppid_moves: FAIL (%d)\n" : "getppid_moves: PASS\n", failures);
    return failures != 0;
}
