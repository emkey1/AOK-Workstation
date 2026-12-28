// get_mempolicy writes what it says it knows.
//
// AOK answered success to every call and wrote nothing, so the caller's mode and
// node mask were whatever had been in them. A machine with one node, and a program
// that sets no policy, has: MPOL_DEFAULT, no nodes in its mask, node 0 allowed.
//
// Build: gcc -O2 -o get_mempolicy_answers get_mempolicy_answers.c
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define NODE 1
#define ADDR 2
#define ALLOWED 4

static int failures;

static void expect(const char *what, long got, int want) {
    int err = got < 0 ? errno : 0;
    if (err != want) {
        printf("  FAIL: %s: %s, not %s\n", what, strerror(err), strerror(want));
        failures++;
    }
}
#define check(what, cond) do { \
    if (!(cond)) { printf("  FAIL: %s\n", what); failures++; } } while (0)

static long ask(int *mode, unsigned long *nodes, unsigned long max, void *addr, unsigned long flags) {
    return syscall(SYS_get_mempolicy, mode, nodes, max, addr, flags);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int mode = 77;
    unsigned long nodes[128];
    // Enough for the most nodes a kernel is built for.
    unsigned long max = sizeof(nodes) * 8;
    errno = 0;
    if (ask(NULL, NULL, 0, NULL, 0) < 0 && errno == ENOSYS) {
        printf("  this kernel has no memory policies\nget_mempolicy_answers: PASS\n");
        return 0;
    }

    memset(nodes, 0xff, sizeof(nodes));
    expect("the program's policy", ask(&mode, nodes, max, NULL, 0), 0);
    unsigned long any = 0;
    for (unsigned i = 0; i < sizeof(nodes) / sizeof(*nodes); i++)
        any |= nodes[i];
    check("the mode is MPOL_DEFAULT", mode == 0);
    check("which has no nodes", any == 0);

    char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    *page = 1;
    mode = 77;
    expect("the policy at an address", ask(&mode, NULL, 0, page, ADDR), 0);
    check("the same", mode == 0);
    mode = 77;
    expect("the node of an address", ask(&mode, NULL, 0, page, ADDR | NODE), 0);
    check("a node there is", mode >= 0 && mode < 64);

    memset(nodes, 0, sizeof(nodes));
    expect("the nodes allowed", ask(NULL, nodes, max, NULL, ALLOWED), 0);
    check("node 0 is", nodes[0] & 1);

    munmap(page, 4096);
    expect("an address with nothing there", ask(&mode, NULL, 0, page, ADDR), EFAULT);
    expect("an address without MPOL_F_ADDR", ask(&mode, NULL, 0, nodes, 0), EINVAL);
    expect("a node without an address", ask(&mode, NULL, 0, NULL, NODE), EINVAL);
    expect("the nodes allowed at an address", ask(NULL, nodes, max, nodes, ALLOWED | ADDR), EINVAL);
    expect("a flag there is not", ask(&mode, NULL, 0, NULL, 8), EINVAL);
    expect("a mask of no nodes", ask(&mode, nodes, 0, NULL, 0), EINVAL);
    expect("a mode that cannot be written", ask((int *) page, NULL, 0, NULL, 0), EFAULT);

    printf("get_mempolicy_answers: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
