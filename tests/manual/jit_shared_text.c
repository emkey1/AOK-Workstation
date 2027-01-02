// Programs that run the same file at the same address have one translation of it, and
// one of them that changes its code is alone in that.
//
// Every program had its own, and a browser's eight processes one each of everything they
// run: 977 MB at the most over five pages, where one for all of them is 530.
//
//   1. Six programs map a file of functions at one address and run them all. The first
//      translates it; the others hardly anything. /proc/ish/jit_idle says what is shared.
//   2. One writes a function of its own copy, one puts another file there, one takes the
//      right to run it away and gives it back, one goes on in a child of its own. Each
//      gets what it then has, and the others what they had.
//   3. Threads run it in several of them while it is taken from under them, some hundreds
//      of times, and while the others come and go.
//   4. The file is written in place. Who maps it then runs what is in it now, though
//      others run it from before; and one of those sees it when it says that its code
//      changed, where the processor has a way to say so.
//   5. The same for a file that is written through a mapping, which shows in no time of
//      the file's until later.
//   6. And of an overlay, as a container's programs are: shared too. Of one that has been
//      copied up since it was mapped it is not, and that may not cost much for every
//      function: with each, all the program's pages were looked at, and Gitea took 86 s
//      to start where it had taken 20.
//
// Needs root (it writes under /proc, and mounts); skips where nothing is shared.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define IDLE "/proc/ish/jit_idle"
#define PROGRAMS 6
#define FN_BYTES 16
#define SIZE (32 * 4096)
#define FNS (SIZE / FN_BYTES)

static long long field(const char *name) {
    char buf[1024];
    int fd = open(IDLE, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = '\0';
    char *at = strstr(buf, name);
    return at != NULL ? atoll(at + strlen(name)) : -1;
}

static bool put(const char *value) {
    int fd = open(IDLE, O_WRONLY);
    if (fd < 0)
        return false;
    bool ok = write(fd, value, strlen(value)) == (ssize_t) strlen(value);
    return close(fd) == 0 && ok;
}

// uint32_t f(uint32_t x) { return x + n; }, for n below 16
static void make_fn(unsigned char *at, unsigned n) {
#if defined(__x86_64__)
    const unsigned char code[] = { 0x8d, 0x47, (unsigned char) n, 0xc3 };
#elif defined(__i386__)
    const unsigned char code[] = { 0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, (unsigned char) n, 0xc3 };
#elif defined(__aarch64__)
    const unsigned char code[] = { 0x00, (unsigned char) (n << 2), 0x00, 0x11, 0xc0, 0x03, 0x5f, 0xd6 };
#elif defined(__riscv)
    const unsigned char code[] = { 0x1b, 0x05, (unsigned char) (n << 4 | 5), 0x00, 0x67, 0x80, 0x00, 0x00 };
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const unsigned char code[] = { (unsigned char) n, 0x00, 0x63, 0x38, 0x20, 0x00, 0x80, 0x4e };
#else
#define NO_CODE 1
    const unsigned char code[] = { (unsigned char) n };
#endif
    memcpy(at, code, sizeof(code));
}

static void fill(unsigned char *image, unsigned n) {
    memset(image, 0, SIZE);
    for (unsigned i = 0; i < FNS; i++)
        make_fn(image + i * FN_BYTES, n);
}

// Say that the code there may have changed.
static void flush(unsigned char *at, size_t size) {
#if defined(__powerpc64__)
    for (size_t i = 0; i < size; i += 128)
        __asm__ volatile("dcbst 0,%0\n\tsync\n\ticbi 0,%0" : : "r" (at + i) : "memory");
    __asm__ volatile("sync\n\tisync" : : : "memory");
#else
    __builtin___clear_cache((char *) at, (char *) at + size);
#endif
}

static unsigned char image[SIZE];
static unsigned char *place;    // where each of them has it
static char path[3][64];

static bool write_file(const char *name, unsigned n) {
    fill(image, n);
    int fd = open(name, O_RDWR | O_CREAT, 0755);
    bool ok = fd >= 0 && pwrite(fd, image, SIZE, 0) == SIZE;
    return fd >= 0 && close(fd) == 0 && ok;
}

static bool map_file(const char *name) {
    int fd = open(name, O_RDONLY);
    void *at = mmap(place, SIZE, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, 0);
    close(fd);
    return at == place;
}

static uint32_t run_all(void) {
    uint32_t x = 0;
    for (unsigned i = 0; i < FNS; i++) {
        uint32_t (*fn)(uint32_t);
        void *at = place + i * FN_BYTES;
        memcpy(&fn, &at, sizeof(fn));
        x = fn(x);
    }
    return x;
}

static sigjmp_buf out;
static void on_segv(int sig) {
    (void) sig;
    siglongjmp(out, 1);
}

static atomic_int stop;
static atomic_ulong rounds, wrong;
static uint32_t right;
static void *runner(void *arg) {
    (void) arg;
    while (!atomic_load(&stop)) {
        if (run_all() != right)
            atomic_fetch_add(&wrong, 1);
        atomic_fetch_add(&rounds, 1);
    }
    return NULL;
}

// A program: it does what each letter says, and answers with a number.
static _Noreturn void program(const char *name, int in, int answers) {
    pthread_t threads[3];
    char c;
    if (!map_file(name))
        _exit(2);
    signal(SIGSEGV, on_segv);
    while (read(in, &c, 1) == 1) {
        uint32_t got = 0;
        switch (c) {
        case 'r': // run
            got = run_all();
            break;
        case 'w': // write one function of it
            if (mprotect(place + 5 * 4096, 4096, PROT_READ | PROT_WRITE) != 0)
                break;
            make_fn(place + 5 * 4096 + 7 * FN_BYTES, 9);
            mprotect(place + 5 * 4096, 4096, PROT_READ | PROT_EXEC);
            flush(place + 5 * 4096, 4096);
            got = run_all();
            break;
        case 'm': // another file there
            if (munmap(place, SIZE) == 0 && map_file(path[1]))
                got = run_all();
            break;
        case 'n': // no right to run a page of it
            mprotect(place + 9 * 4096, 4096, PROT_READ);
            if (sigsetjmp(out, 1) == 0)
                got = run_all();
            else
                got = 0xbad;
            break;
        case 'y': // and again
            mprotect(place + 9 * 4096, 4096, PROT_READ | PROT_EXEC);
            got = run_all();
            break;
        case 'f': { // in a child
            pid_t pid = fork();
            if (pid == 0)
                _exit(run_all() == 3 * FNS ? 0 : 1);
            int status = -1;
            if (pid > 0)
                waitpid(pid, &status, 0);
            got = status == 0 ? run_all() : 0;
            break;
        }
        case 't': // threads, from here on
            right = run_all();
            atomic_store(&stop, 0);
            for (int i = 0; i < 3; i++)
                if (pthread_create(&threads[i], NULL, runner, NULL) != 0)
                    _exit(3);
            got = 1;
            break;
        case 's': // and no more
            atomic_store(&stop, 1);
            for (int i = 0; i < 3; i++)
                pthread_join(threads[i], NULL);
            got = atomic_load(&wrong) == 0 && atomic_load(&rounds) > 3 ? right : (uint32_t) atomic_load(&wrong);
            break;
        case 'c': // its code may have changed
            flush(place, SIZE);
            got = run_all();
            break;
        case 'i': // the same, by the instruction where there is a call too
#if defined(__riscv)
            __asm__ volatile("fence.i" : : : "memory");
#endif
            got = run_all();
            break;
        case 'q':
            _exit(0);
        }
        if (write(answers, &got, sizeof(got)) != sizeof(got))
            break;
    }
    _exit(0);
}

struct child {
    pid_t pid;
    int in, answers;
};

static struct child start(const char *name) {
    struct child c = { .pid = -1 };
    int in[2], answers[2];
    if (pipe2(in, O_CLOEXEC) != 0 || pipe2(answers, O_CLOEXEC) != 0)
        return c;
    c.pid = fork();
    if (c.pid == 0) {
        close(in[1]);
        close(answers[0]);
        program(name, in[0], answers[1]);
    }
    close(in[0]);
    close(answers[1]);
    c.in = in[1];
    c.answers = answers[0];
    return c;
}

static uint32_t ask(struct child c, char what) {
    uint32_t got = 0xdead;
    if (write(c.in, &what, 1) != 1 || read(c.answers, &got, sizeof(got)) != sizeof(got))
        return 0xdead;
    return got;
}

static void end(struct child c, const char *which) {
    int status = -1;
    // (Said, not by closing the pipe: the programs started later have it too.)
    test_check(write(c.in, "q", 1) == 1, "%s is gone", which);
    close(c.in);
    waitpid(c.pid, &status, 0);
    close(c.answers);
    test_check(status == 0, "%s ended with %#x", which, status);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec + (double) t.tv_nsec / 1e9;
}

static uint32_t run_at(unsigned char *at) {
    unsigned char *was = place;
    place = at;
    uint32_t x = run_all();
    place = was;
    return x;
}

#define BIG (64 << 20)

static void overlay(const char *dir) {
    char base[80], lower[96], upper[96], work[96], merged[96], name[128], big[128], options[400];
    snprintf(base, sizeof(base), "%s/shared_text.%d.o", dir, (int) getpid());
    snprintf(lower, sizeof(lower), "%s/l", base);
    snprintf(merged, sizeof(merged), "%s/m", base);
    bool made = mkdir(base, 0755) == 0 && mkdir(lower, 0755) == 0 && mkdir(merged, 0755) == 0;
    test_check(made, "directories: %s", strerror(errno));
    // (Its upper files on a tmpfs: a layer of some of the filesystems this runs on will not do.)
    snprintf(name, sizeof(name), "%s/f", lower);
    snprintf(big, sizeof(big), "%s/big", lower);
    made = write_file(name, 3) && write_file(big, 3) && truncate(big, BIG) == 0;
    test_check(made, "files: %s", strerror(errno));
    snprintf(name, sizeof(name), "%s/t", base);
    test_check(mkdir(name, 0755) == 0 && mount("t", name, "tmpfs", 0, NULL) == 0, "a tmpfs: %s", strerror(errno));
    snprintf(upper, sizeof(upper), "%s/u", name);
    snprintf(work, sizeof(work), "%s/w", name);
    snprintf(options, sizeof(options), "lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work);
    made = mkdir(upper, 0755) == 0 && mkdir(work, 0755) == 0 && mount("o", merged, "overlay", 0, options) == 0;
    test_check(made, "an overlay: %s", strerror(errno));
    if (made) {
        snprintf(name, sizeof(name), "%s/f", merged);
        long long uses = field("shared_uses "), before = field("translated ");
        struct child one = start(name);
        test_check_eq("one of an overlay", ask(one, 'r'), 3 * FNS);
        long long first = field("translated ") - before;
        before = field("translated ");
        struct child two = start(name);
        test_check_eq("another of it", ask(two, 'r'), 3 * FNS);
        long long second = field("translated ") - before;
        test_logf("of an overlay: the first translated %lld KB, the second %lld KB\n", first >> 10, second >> 10);
        test_check(second < first / 2, "the second translated %lld bytes, the first %lld", second, first);
        test_check(field("shared_uses ") >= uses + 2, "%lld uses, and %lld before", field("shared_uses "), uses);

        snprintf(big, sizeof(big), "%s/big", merged);
        int fd = open(big, O_RDONLY);
        unsigned char *old = mmap(NULL, BIG, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
        close(fd);
        fd = open(big, O_RDWR); // copies it up
        test_check(old != MAP_FAILED && fd >= 0, "%s: %s", big, strerror(errno));
        close(fd);
        unsigned char *own = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        double best[2] = { 1e9, 1e9 };
        if (old != MAP_FAILED && own != MAP_FAILED) {
            fill(own, 3);
            flush(own, SIZE);
            mprotect(own, SIZE, PROT_READ | PROT_EXEC);
            for (int i = 0; i < 10; i++) {
                put("drop");
                double at = now();
                test_check_eq(i % 2 == 0 ? "its own" : "copied up", run_at(i % 2 == 0 ? own : old), 3 * FNS);
                at = now() - at;
                if (at < best[i % 2])
                    best[i % 2] = at;
            }
            test_logf("%d functions: %.2f ms of its own, %.2f of a file that was copied up\n", FNS, best[0] * 1e3,
                    best[1] * 1e3);
            test_check(best[1] < best[0] * 5, "a file that is not shared took %.2f ms, and memory %.2f",
                    best[1] * 1e3, best[0] * 1e3);
            munmap(old, BIG);
            munmap(own, SIZE);
        }
        end(one, "one of an overlay");
        end(two, "another of it");
        test_check(umount(merged) == 0, "unmounting it: %s", strerror(errno));
    }
    snprintf(name, sizeof(name), "%s/t", base);
    umount(name);
    rmdir(name);
    rmdir(merged);
    snprintf(name, sizeof(name), "%s/f", lower);
    unlink(name);
    snprintf(name, sizeof(name), "%s/big", lower);
    unlink(name);
    rmdir(lower);
    test_check(rmdir(base) == 0, "%s is left: %s", base, strerror(errno));
}

int main(int argc, char **argv) {
    test_init(argc, argv);
#ifdef NO_CODE
    printf("jit_shared_text: SKIP (no code for this processor)\n");
    return 77;
#endif
    if (field("shared_uses ") < 0 || geteuid() != 0) {
        printf("jit_shared_text: SKIP (%s)\n", geteuid() != 0 ? "needs root" : "programs share no translations here");
        return 77;
    }
    signal(SIGPIPE, SIG_IGN);
    alarm(test_watchdog_secs(120));
    const char *dir = getenv("TMPDIR") != NULL ? getenv("TMPDIR") : "/var/tmp";
    for (int i = 0; i < 3; i++)
        snprintf(path[i], sizeof(path[i]), "%s/shared_text.%d.%d", dir, (int) getpid(), i);
    place = mmap(NULL, SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    test_check(write_file(path[0], 3) && write_file(path[1], 5) && write_file(path[2], 3) && place != MAP_FAILED,
            "the files: %s", strerror(errno));

    // 1.
    struct child c[PROGRAMS];
    long long first = 0, others = 0, uses = field("shared_uses "), bytes = field("shared_bytes ");
    for (int i = 0; i < PROGRAMS; i++) {
        c[i] = start(path[0]);
        long long before = field("translated ");
        test_check_eq("what they come to", ask(c[i], 'r'), 3 * FNS);
        *(i == 0 ? &first : &others) += field("translated ") - before;
    }
    test_logf("the first translated %lld KB, the other %d %lld KB; %lld uses, %lld KB shared\n", first >> 10,
            PROGRAMS - 1, others >> 10, field("shared_uses "), field("shared_bytes ") >> 10);
    test_check(first > FNS * 32, "%d functions came to %lld bytes", FNS, first);
    test_check(others < first, "%d others translated %lld bytes more, the first %lld", PROGRAMS - 1, others, first);
    test_check(field("shared_uses ") >= uses + PROGRAMS, "%lld uses of shared code, and %lld before",
            field("shared_uses "), uses);
    test_check(field("shared_bytes ") > bytes + FNS * 32, "%lld bytes are shared, and %lld were",
            field("shared_bytes "), bytes);

    // 2.
    test_check_eq("one with a function of its own", ask(c[0], 'w'), 3 * FNS + 6);
    test_check_eq("one with another file", ask(c[1], 'm'), 5 * FNS);
    test_check_eq("one that may not run a page", ask(c[2], 'n'), 0xbad);
    test_check_eq("one that forks", ask(c[3], 'f'), 3 * FNS);
    for (int i = 0; i < PROGRAMS; i++)
        test_check_eq("each again", ask(c[i], i == 2 ? 'n' : 'r'),
                i == 0 ? 3 * FNS + 6 : i == 1 ? 5 * FNS : i == 2 ? 0xbad : 3 * FNS);
    test_check_eq("one that may again", ask(c[2], 'y'), 3 * FNS);

    // 3.
    for (int i = 2; i < PROGRAMS; i++)
        test_check_eq("threads", ask(c[i], 't'), 1);
    for (int i = 0; i < 300; i++) {
        test_check(put(i % 3 == 0 ? "age" : "drop"), "not dropped");
        if (i % 20 == 0) {
            struct child more = start(path[0]);
            test_check_eq("one more", ask(more, i % 40 == 0 ? 'f' : 'w'), 3 * FNS + (i % 40 == 0 ? 0 : 6));
            end(more, "one more");
        }
        nanosleep(&(struct timespec) { .tv_nsec = 1000000 }, NULL);
    }
    for (int i = 2; i < PROGRAMS; i++)
        test_check_eq("what the threads had", ask(c[i], 's'), 3 * FNS);

    // 4.
    test_check(write_file(path[0], 7), "writing the file: %s", strerror(errno));
    struct child late = start(path[0]);
    test_check_eq("who maps it after that", ask(late, 'r'), 7 * FNS);
#if !defined(__x86_64__) && !defined(__i386__)
    test_check_eq("who says its code changed", ask(c[4], 'c'), 7 * FNS);
#endif
#if defined(__riscv)
    test_check_eq("who says so by fence.i", ask(c[5], 'i'), 7 * FNS);
#endif
    end(late, "the late one");

    // 5.
    struct child early = start(path[2]);
    test_check_eq("before", ask(early, 'r'), 3 * FNS);
    int fd = open(path[2], O_RDWR);
    unsigned char *shared = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    test_check(shared != MAP_FAILED, "mapping it to write: %s", strerror(errno));
    if (shared != MAP_FAILED) {
        for (unsigned i = 0; i < FNS; i++)
            make_fn(shared + i * FN_BYTES, 11);
        late = start(path[2]);
        test_check_eq("who maps it written", ask(late, 'r'), 11 * FNS);
        end(late, "the last one");
#if !defined(__x86_64__) && !defined(__i386__)
        test_check_eq("who had it, and says so", ask(early, 'c'), 11 * FNS);
#endif
    }
    end(early, "the early one");
    for (int i = 0; i < PROGRAMS; i++)
        end(c[i], "a program");
    for (int i = 0; i < 3; i++)
        unlink(path[i]);

    // 6.
    overlay(dir);
    return finish_suite("jit_shared_text");
}
