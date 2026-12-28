// A handler whose stack cannot be written is a SIGSEGV, which may have a handler too.
//
// Linux's force_sigsegv: when the frame of a handler cannot be put on its stack --
// an alternate stack that is read-only, unmapped or full -- the program gets
// SIGSEGV (SI_KERNEL, no address), on that signal's own stack, and goes on if its
// handler returns. It ends only if SIGSEGV is blocked, ignored, has no handler, or
// is the very signal whose frame could not be written. AOK ended it every time.
//
// And SA_RESETHAND takes away the handler alone: sigaction reads the flags and the
// mask back as they were set. AOK forgot them too.
//
// Build: gcc -O2 -o signal_no_stack signal_no_stack.c
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define STACK 65536

static int failures;
static char *altstack;
static volatile sig_atomic_t usr1_ran, segv_ran, segv_code, segv_on_altstack;
static void *volatile segv_addr;

#define check(what, cond) do { \
    if (!(cond)) { printf("  FAIL: %s\n", what); failures++; } } while (0)

static void on_usr1(int sig) { (void) sig; usr1_ran++; }

static void on_segv(int sig, siginfo_t *info, void *uc) {
    (void) sig; (void) uc;
    char here;
    segv_ran++;
    segv_code = info->si_code;
    segv_addr = info->si_addr;
    segv_on_altstack = &here >= altstack && &here < altstack + STACK;
}

static void handle(int sig, void *handler, int flags) {
    struct sigaction sa = {.sa_flags = flags};
    sa.sa_sigaction = (void (*)(int, siginfo_t *, void *)) handler;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGUSR2);
    sigaction(sig, &sa, NULL);
}

static void set_altstack(void) {
    altstack = mmap(NULL, STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    stack_t st = {.ss_sp = altstack, .ss_size = STACK};
    if (altstack == MAP_FAILED || sigaltstack(&st, NULL) != 0) {
        perror("  FAIL: an alternate stack");
        exit(1);
    }
}

enum how { DEFAULT, IGNORED, BLOCKED, SAME_STACK };

// SIGUSR1 has no stack, and SIGSEGV cannot be handled either: the child ends of it.
static void ends(const char *what, enum how how) {
    pid_t pid = fork();
    if (pid == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(20);
        set_altstack();
        handle(SIGUSR1, on_usr1, SA_ONSTACK);
        if (how == DEFAULT || how == IGNORED)
            signal(SIGSEGV, how == DEFAULT ? SIG_DFL : SIG_IGN);
        else
            handle(SIGSEGV, on_segv, SA_SIGINFO | (how == SAME_STACK ? SA_ONSTACK : 0));
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGSEGV);
        if (how == BLOCKED)
            sigprocmask(SIG_BLOCK, &set, NULL);
        mprotect(altstack, STACK, PROT_READ);
        raise(SIGUSR1);
        _exit(17);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        printf("  FAIL: SIGSEGV %s: the program ended with %#x\n", what, status);
        failures++;
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction now;

    set_altstack();
    handle(SIGUSR1, on_usr1, SA_ONSTACK);
    handle(SIGSEGV, on_segv, SA_SIGINFO);
    for (int round = 1; round <= 3; round++) {
        segv_ran = usr1_ran = 0;
        mprotect(altstack, STACK, PROT_READ);
        check("raise with a read-only stack", raise(SIGUSR1) == 0);
        check("one SIGSEGV for the handler with no stack", segv_ran == 1);
        check("that handler did not run", usr1_ran == 0);
        check("SI_KERNEL and no address", segv_code == 0x80 && segv_addr == NULL);
        check("on the ordinary stack", !segv_on_altstack);
        mprotect(altstack, STACK, PROT_READ | PROT_WRITE);
        check("raise with a stack again", raise(SIGUSR1) == 0);
        check("the handler runs, and no SIGSEGV", usr1_ran == 1 && segv_ran == 1);
    }
    sigset_t blocked;
    sigprocmask(SIG_BLOCK, NULL, &blocked);
    check("no signal left blocked", !sigismember(&blocked, SIGUSR1) && !sigismember(&blocked, SIGUSR2) &&
            !sigismember(&blocked, SIGSEGV));

    // Once, and the flags and the mask stay.
    handle(SIGUSR1, on_usr1, SA_ONSTACK | SA_RESETHAND | SA_NODEFER);
    usr1_ran = 0;
    raise(SIGUSR1);
    sigaction(SIGUSR1, NULL, &now);
    check("SA_RESETHAND: ran once", usr1_ran == 1);
    check("SA_RESETHAND: SIG_DFL after it", now.sa_handler == SIG_DFL);
    check("SA_RESETHAND: the flags stay",
            (~now.sa_flags & (SA_ONSTACK | SA_RESETHAND | SA_NODEFER)) == 0);
    check("SA_RESETHAND: the mask stays", sigismember(&now.sa_mask, SIGUSR2) == 1);
    // Used up by a delivery that came to nothing too.
    handle(SIGUSR1, on_usr1, SA_ONSTACK | SA_RESETHAND);
    segv_ran = usr1_ran = 0;
    mprotect(altstack, STACK, PROT_READ);
    raise(SIGUSR1);
    sigaction(SIGUSR1, NULL, &now);
    check("SA_RESETHAND with no stack: SIG_DFL after it", now.sa_handler == SIG_DFL && segv_ran == 1 && usr1_ran == 0);

    ends("not handled", DEFAULT);
    ends("ignored", IGNORED);
    ends("blocked", BLOCKED);
    ends("on the same stack", SAME_STACK);

    printf("signal_no_stack: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
