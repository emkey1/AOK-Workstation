// A thread's stack takes the app's address space where it is used, not for all
// of its 8 MB, and is the same memory otherwise.
//
// An iPad has some 60 GB of address space for an app to use, and every process
// in AOK is in that one app. A stack's 8 MB were all taken as soon as the stack was made,
// and kept until its thread was joined: ./bmt of /AOK/tools/iSH_benchmark.tgz,
// with 10,000 threads it joins at the end, stopped at 7,765 of them on an iPad,
// and no process could fork while it had them.
//
// The memory is taken when it is touched now (MEM_BACK_LATER_MIN_PAGES in
// emu/memory.h), so the rest of this checks what an ordinary mapping does, on
// memory that starts without: mapped with MAP_STACK, and made usable by an
// mprotect, which is how glibc up to 2.41 and musl make a stack.
#define _GNU_SOURCE
#include "test_common.h"
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/wait.h>

#define MB (1024 * 1024)
#define SIZE (8 * MB)
#define THREADS 160

static long page;

// MB of address space the app's plain mappings take, -1 where it is not told.
static long host_mb(void) {
    char line[256];
    long mb = -1;
    FILE *f = fopen("/proc/ish/host_vm", "r");
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof(line), f) != NULL)
        if (strncmp(line, "untagged", 8) == 0 && strrchr(line, ' ') != NULL)
            mb = atol(strrchr(line, ' '));
    fclose(f);
    return mb;
}

static unsigned char *stack(int by_mprotect) {
    unsigned char *p = mmap(NULL, SIZE, by_mprotect ? PROT_NONE : PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | (by_mprotect ? 0 : MAP_STACK), -1, 0);
    if (p == MAP_FAILED || (by_mprotect && mprotect(p + page, SIZE - page, PROT_READ | PROT_WRITE) != 0)) {
        printf("FAIL no 8 MB mapping: %s\n", strerror(errno));
        exit(1);
    }
    return p;
}

static int all(const unsigned char *p, size_t n, unsigned char want) {
    for (size_t i = 0; i < n; i++)
        if (p[i] != want)
            return 0;
    return 1;
}

static sigjmp_buf jump;
static void on_segv(int sig) { siglongjmp(jump, sig); }
static int store_faults(volatile unsigned char *p) {
    if (sigsetjmp(jump, 1) != 0)
        return 1;
    *p = 1;
    return 0;
}

static long status_kb(const char *key) {
    char line[256];
    long kb = -1;
    FILE *f = fopen("/proc/self/status", "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL)
        if (strncmp(line, key, strlen(key)) == 0)
            kb = atol(line + strlen(key) + 1);
    if (f != NULL)
        fclose(f);
    return kb;
}

static void check_memory(const char *how, int by_mprotect) {
    unsigned char *p = stack(by_mprotect);
    size_t at[] = {page, page * 3, 1 * MB + 5 * page, 4 * MB, 4 * MB + 31 * page, 6 * MB + 7, SIZE - 1};
    size_t n = sizeof(at) / sizeof(*at);
    unsigned char vec[SIZE / 4096];

    test_check(mincore(p + 2 * MB, 2 * MB, vec) == 0 && all(vec, 2 * MB / page, 0), "%s: untouched is not in memory", how);
    int zero = 1;
    for (size_t i = 0; i < n; i++)
        zero &= p[at[i]] == 0;
    test_check(zero, "%s: untouched reads as zeroes", how);
    for (size_t i = 0; i < n; i++)
        p[at[i]] = (unsigned char) (i + 1);
    size_t others = 0;
    for (size_t i = page; i < SIZE; i++)
        others += p[i] != 0;
    int kept = 1;
    for (size_t i = 0; i < n; i++)
        kept &= p[at[i]] == i + 1;
    test_check(kept && others == n, "%s: %zu stores are there and nothing else is (%zu)", how, n, others);
    munmap(p, SIZE);

    // A system call into it, and out of it, before anything touched it.
    p = stack(by_mprotect);
    int fd[2];
    test_check(pipe(fd) == 0, "%s: pipe", how);
    test_check(write(fd[1], p + 3 * MB, 5000) == 5000 && read(fd[0], p + 5 * MB - 100, 5000) == 5000 &&
            all(p + 5 * MB - 100, 5000, 0), "%s: a system call reads zeroes from it", how);
    memset(p + SIZE - 5000, 7, 5000);
    test_check(write(fd[1], p + SIZE - 5000, 5000) == 5000 && read(fd[0], p + 2 * MB - 100, 5000) == 5000 &&
            all(p + 2 * MB - 100, 5000, 7) && p[2 * MB - 101] == 0 && p[2 * MB + 4900] == 0,
            "%s: a system call writes across two pieces of it", how);
    close(fd[0]);
    close(fd[1]);

    // As a debugger reaches it.
    char got[2 * 4096], put[64];
    memset(put, 9, sizeof(put));
    struct iovec here = {got, sizeof(got)}, there = {p + 1 * MB, sizeof(got)};
    test_check(process_vm_readv(getpid(), &here, 1, &there, 1, 0) == sizeof(got) &&
            all((unsigned char *) got, sizeof(got), 0), "%s: process_vm_readv reads zeroes", how);
    int mem = open("/proc/self/mem", O_RDWR);
    test_check(mem >= 0 && pwrite(mem, put, sizeof(put), (off_t) (uintptr_t) (p + 7 * MB)) == sizeof(put) &&
            all(p + 7 * MB, sizeof(put), 9) && p[7 * MB + sizeof(put)] == 0, "%s: /proc/self/mem writes it", how);
    if (mem >= 0)
        close(mem);

    // Each side of a fork has its own, whoever touches it first.
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int ok = p[4 * MB] == 0;
        p[4 * MB] = 1;
        p[6 * MB] = 2;
        usleep(100000);
        _exit(ok && p[4 * MB] == 1 && p[6 * MB] == 2 && p[5 * MB + 300 * 1024] == 0 && p[SIZE - 1] == 7 ? 0 : 1);
    }
    p[5 * MB + 300 * 1024] = 3;
    p[4 * MB + 1] = 4;
    int status = -1;
    test_check(child > 0 && waitpid(child, &status, 0) == child && status == 0, "%s: a child has a copy of its own", how);
    test_check(p[4 * MB] == 0 && p[4 * MB + 1] == 4 && p[6 * MB] == 0 && p[5 * MB + 300 * 1024] == 3,
            "%s: and the parent keeps its own", how);

    // Protection, on what has not been touched.
    test_check(mprotect(p + 3 * MB, 2 * page, PROT_READ) == 0 && p[3 * MB] == 0 && store_faults(p + 3 * MB) &&
            !store_faults(p + 3 * MB + 2 * page), "%s: a read-only page refuses a store", how);
    test_check(mprotect(p + 3 * MB, 2 * page, PROT_READ | PROT_WRITE) == 0 && !store_faults(p + 3 * MB),
            "%s: and takes it when it may", how);
    test_check(mprotect(p + 1 * MB, 2 * MB, PROT_NONE) == 0 && store_faults(p + 1 * MB + 9) &&
            mprotect(p + 1 * MB, 2 * MB, PROT_READ | PROT_WRITE) == 0 && p[2 * MB - 100] == 7 &&
            p[1 * MB + 9] == 0, "%s: PROT_NONE and back keeps what was written", how);

    // What a thread's end does to its stack.
    test_check(madvise(p + page, SIZE - page, MADV_DONTNEED) == 0 && all(p + page, SIZE - page, 0),
            "%s: MADV_DONTNEED leaves zeroes", how);
    munmap(p, SIZE);

    // Locked is in memory, touched or not.
    p = stack(by_mprotect);
    long rss = status_kb("VmRSS:");
    if (mlock(p + 2 * MB, 1 * MB) == 0) {
        long more = status_kb("VmRSS:") - rss;
        test_check(more >= 900, "%s: mlock brings it in (%ld KB)", how, more);
        test_check(mincore(p + 2 * MB, 1 * MB, vec) == 0 && (vec[0] & 1) && all(p + 2 * MB, 1 * MB, 0),
                "%s: and it reads as zeroes", how);
        p[2 * MB + 5] = 5;
        test_check(munlock(p + 2 * MB, 1 * MB) == 0 && p[2 * MB + 5] == 5 &&
                madvise(p + 2 * MB, 1 * MB, MADV_DONTNEED) == 0 && p[2 * MB + 5] == 0, "%s: munlock", how);
    } else if (test_verbose) {
        printf("  mlock: %s\n", strerror(errno));
    }
    unsigned char *q = mremap(p + 4 * MB, 2 * MB, 4 * MB, MREMAP_MAYMOVE);
    test_check(q != MAP_FAILED && (q[1 * MB] = 1) == 1 && (q[3 * MB] = 2) == 2 && q[0] == 0 && q[2 * MB] == 0,
            "%s: mremap moves and grows it", how);
}

static pthread_barrier_t together;
static int deep(int n) {
    volatile char room[16384];
    memset((char *) room, n, sizeof(room));
    int below = n > 0 ? deep(n - 1) : 0;
    return below + (room[0] == (char) n && room[sizeof(room) - 1] == (char) n);
}
static void *use(void *arg) {
    pthread_barrier_wait(&together);
    return (void *) (intptr_t) deep((int) (intptr_t) arg);
}
static void *nothing(void *arg) { return arg; }

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(120);
    page = sysconf(_SC_PAGESIZE);
    signal(SIGSEGV, on_segv);
    if (page == 4096) {
        check_memory("MAP_STACK", 0);
        check_memory("mprotect", 1);
    }

    pthread_attr_t attr;
    pthread_t t[THREADS];
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, SIZE);

    // Threads that use much of their stacks, at once.
    pthread_barrier_init(&together, NULL, 8);
    int wrong = 0;
    for (int i = 0; i < 8; i++)
        test_check(pthread_create(&t[i], &attr, use, (void *) (intptr_t) (i * 50)) == 0, "a thread that goes %d deep", i * 50);
    for (int i = 0; i < 8; i++) {
        void *frames = NULL;
        pthread_join(t[i], &frames);
        wrong += (intptr_t) frames != i * 50 + 1;
    }
    test_check(wrong == 0, "8 threads read back what they put on their stacks");

    long before = host_mb();
    int made = 0;
    while (made < THREADS && pthread_create(&t[made], &attr, nothing, NULL) == 0)
        made++;
    long more = host_mb() - before;
    test_check(made == THREADS, "%d threads nobody has joined", made);
    if (before >= 0)
        test_check(more < THREADS * 8 / 4, "their stacks take %ld MB of address space, not %d", more, THREADS * 8);
    for (int i = 0; i < made; i++)
        pthread_join(t[i], NULL);

    return finish_suite("thread_stack_memory");
}
