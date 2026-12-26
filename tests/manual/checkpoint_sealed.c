// checkpoint_sealed.c -- sealed memory (mseal) across a checkpoint. Driven by
// checkpoint_sealed.sh: it needs ISH_GUEST_CHECKPOINT=1, and its second life is a
// separate ish run from the image (ISH_RESTORE). Deliberately does not include
// test_common.h, which would enlist it in suites that run it without either.
//
//     checkpoint_sealed <image path>
//
// The dynamic linker seals a program's code so that nothing can change it. A
// restore that forgot the seals would hand back a program without them, and one
// that applied them too early could not put the memory back at all. Three pages,
// the first and the last sealed; checked in both lives. Prints "life: original"
// or "life: restored", then RESULT: PASS or FAIL <n>.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int failures;
static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "OK" : "FAIL", what);
    if (!ok)
        failures++;
}

static void checks(char *m, long page) {
    check(m[0] == 'a' && m[page] == 'b' && m[2 * page] == 'c', "CONTENTS");
    check(mprotect(m, page, PROT_READ | PROT_WRITE) < 0 && errno == EPERM, "FIRST-SEALED");
    check(munmap(m + 2 * page, page) < 0 && errno == EPERM, "LAST-SEALED");
    check(mprotect(m + page, page, PROT_READ) == 0 && mprotect(m + page, page, PROT_READ | PROT_WRITE) == 0, "MIDDLE-FREE");
    m[2 * page] = 'c';
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    long page = sysconf(_SC_PAGESIZE);
    char *m = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    m[0] = 'a', m[page] = 'b', m[2 * page] = 'c';
    mprotect(m, page, PROT_READ);
    check(syscall(462, m, page, 0L) == 0 && syscall(462, m + 2 * page, page, 0L) == 0, "SEAL");
    checks(m, page);
    printf("A-BEFORE-SAVE\n");
    fflush(stdout);

    char status[4096] = "";
    int fd = open("/proc/ish/checkpoint", O_WRONLY);
    dprintf(fd, "save %s\n", argv[1]);
    close(fd);
    fd = open("/proc/ish/checkpoint", O_RDONLY);
    if (read(fd, status, sizeof(status) - 1) < 0)
        perror("/proc/ish/checkpoint");
    close(fd);
    char *line = strstr(status, "restored ");
    int restored = line != NULL && strncmp(line + 9 + strspn(line + 9, " "), "yes", 3) == 0;
    printf("life: %s\n", restored ? "restored" : "original");
    checks(m, page);
    printf(failures ? "RESULT: FAIL %d\n" : "RESULT: PASS\n", failures);
    return failures != 0;
}
