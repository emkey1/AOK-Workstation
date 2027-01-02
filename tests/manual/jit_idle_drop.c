// A program that runs nothing gives its translated code back, and one whose code
// is taken while it runs does not notice.
//
// Every process kept the translation of all the code it had ever run until it
// ended, a desktop's thirty some 230 MB on an M4 iPad, and iOS ends an app for
// its size. /proc/ish/jit_idle has the seconds a program may be idle before its
// blocks are freed; "drop" frees every program's at once, which is what happens
// when memory is short or the app has left the screen.
//
//   1. Idle children give theirs back, and work when they are woken.
//   2. Threads in loops, recursion, calls through pointers and signal handlers,
//      with children forked beside them, get the right answers while every block
//      they have is freed under them, some hundreds of times; and again while only
//      what they have not run lately is, which leaves them most of it.
//   3. Programs that are busy, and together have more than the limit, give theirs
//      back too, and get the right answers; without a limit they keep them.
//   4. A program that runs ever more code stays near the limit as it does so, not
//      only when somebody next looks, and what it runs all the time is not what goes.
//   5. The file refuses what it does not know.
//
// Needs root (it writes under /proc); skips on a kernel without the file.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define IDLE "/proc/ish/jit_idle"
#define SLEEPERS 4
#define THREADS 4
#define DROPS 300
#define BUSY 8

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
    if (name == NULL)
        return atoll(buf);
    char *at = strstr(buf, name);
    return at != NULL ? atoll(at + strlen(name)) : -1;
}

static int put(const char *value) {
    int fd = open(IDLE, O_WRONLY);
    if (fd < 0)
        return errno;
    // The refusal may come from the write or from the close.
    ssize_t n = write(fd, value, strlen(value));
    int err = n < 0 ? errno : 0;
    if (close(fd) != 0 && err == 0)
        err = errno;
    return err;
}

// ---- work with an answer
typedef uint32_t (*step_fn)(uint32_t);
static __attribute__((noinline)) uint32_t step_a(uint32_t x) { return x * 1664525u + 1013904223u; }
static __attribute__((noinline)) uint32_t step_b(uint32_t x) { return (x << 7) ^ (x >> 3) ^ 0x5bd1e995u; }
static __attribute__((noinline)) uint32_t step_c(uint32_t x) { return x % 65521u * 31u + (x >> 16); }
static __attribute__((noinline)) uint32_t step_d(uint32_t x) { return x & 1 ? 3 * x + 1 : x / 2; }
static step_fn volatile steps[4] = { step_a, step_b, step_c, step_d };

static __attribute__((noinline)) uint32_t deep(uint32_t x, int depth) {
    if (depth == 0)
        return steps[x & 3](x);
    uint32_t y = deep(x ^ (uint32_t) depth, depth - 1);
    return y + steps[(y >> 5) & 3](y);
}

static int by_value(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *) a, y = *(const uint32_t *) b;
    return x < y ? -1 : x > y;
}

// Code of this program's own: what programs run of a file they have one translation of
// together (jit_shared_text.c), which is not any one's to give back.
#define OWN 2000     // that it runs all the time
#define OWN_ONCE 2000
#define FN_BYTES 16

// uint32_t f(uint32_t x) { return x + 3; }
static const unsigned char fn_code[] = {
#if defined(__x86_64__)
    0x8d, 0x47, 0x03, 0xc3,
#elif defined(__i386__)
    0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, 0x03, 0xc3,
#elif defined(__aarch64__)
    0x00, 0x0c, 0x00, 0x11, 0xc0, 0x03, 0x5f, 0xd6,
#elif defined(__riscv)
    0x1b, 0x05, 0x35, 0x00, 0x67, 0x80, 0x00, 0x00,
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    0x03, 0x00, 0x63, 0x38, 0x20, 0x00, 0x80, 0x4e,
#else
    0,
#endif
};

static uint32_t run_from(unsigned char *code, unsigned from, unsigned count, uint32_t x) {
    for (unsigned i = from; i < from + count; i++) {
        step_fn fn;
        void *at = code + (size_t) i * FN_BYTES;
        memcpy(&fn, &at, sizeof(fn));
        x = fn(x);
    }
    return x;
}

static unsigned char *own;

static bool make_own(void) {
    const size_t size = (OWN + OWN_ONCE) * FN_BYTES;
    own = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (own == MAP_FAILED)
        return false;
    for (size_t at = 0; at < size; at += FN_BYTES)
        memcpy(own + at, fn_code, sizeof(fn_code));
    __builtin___clear_cache((char *) own, (char *) own + size);
    return mprotect(own, size, PROT_READ | PROT_EXEC) == 0;
}

static uint32_t work(uint32_t seed) {
    uint32_t v[64], x = seed;
    for (int i = 0; i < 64; i++)
        v[i] = x = steps[(x >> 9) & 3](x + (uint32_t) i);
    qsort(v, 64, sizeof(v[0]), by_value);
    for (int i = 1; i < 64; i++)
        if (v[i - 1] > v[i])
            return 0;
    char text[64];
    snprintf(text, sizeof(text), "%u %x %.3f", v[7], v[41], v[20] / 7.0);
    for (const char *p = text; *p != '\0'; p++)
        x = x * 33 + (unsigned char) *p;
    if (sizeof(fn_code) >= 4)
        x = run_from(own, 0, OWN, x);
    return deep(x, 40) | 1;
}

#define SEEDS 16
static uint32_t expected[SEEDS];

// ---- 1. idle children
static void sleepers(void) {
    int go[SLEEPERS][2], answer[SLEEPERS][2];
    pid_t pids[SLEEPERS];
    long long programs = field("programs_dropped ");
    for (int i = 0; i < SLEEPERS; i++) {
        if (pipe(go[i]) != 0 || pipe(answer[i]) != 0 || (pids[i] = fork()) < 0) {
            test_check(0, "setting up child %d: %s", i, strerror(errno));
            return;
        }
        if (pids[i] == 0) {
            char c;
            close(go[i][1]); // or this end would keep the read below waiting
            uint32_t before = work((uint32_t) i);
            if (read(go[i][0], &c, 1) != 1)
                _exit(1);
            uint32_t got[2] = { before, work((uint32_t) i) };
            _exit(write(answer[i][1], got, sizeof(got)) == sizeof(got) ? 0 : 1);
        }
        close(go[i][0]);
        close(answer[i][1]);
    }
    // Looked for every five seconds, and idle since the look before.
    int waited = 0;
    while (field("programs_dropped ") < programs + SLEEPERS && waited++ < 60)
        sleep(1);
    long long now = field("programs_dropped ");
    test_check(now >= programs + SLEEPERS,
            "%d idle children: translated code was given back %lld times in %d s",
            SLEEPERS, now - programs, waited);
    for (int i = 0; i < SLEEPERS; i++) {
        uint32_t got[2] = { 0, 0 };
        int status = -1;
        if (write(go[i][1], "g", 1) != 1 || read(answer[i][0], got, sizeof(got)) != sizeof(got))
            test_check(0, "child %d did not answer: %s", i, strerror(errno));
        waitpid(pids[i], &status, 0);
        test_check(status == 0 && got[0] == expected[i] && got[1] == expected[i],
                "child %d woken after its code was freed: status %#x, %#x then %#x, wanted %#x",
                i, status, got[0], got[1], expected[i]);
        close(go[i][1]);
        close(answer[i][0]);
    }
}

// ---- 2. taken while running
static atomic_int stop;
static atomic_ulong rounds, wrong, handled;

static void on_alarm(int sig) {
    (void) sig;
    if (deep(77, 5) != 0)
        atomic_fetch_add(&handled, 1);
}

static void *worker(void *arg) {
    unsigned n = (unsigned) (uintptr_t) arg;
    while (!atomic_load(&stop)) {
        unsigned i = n++ % SEEDS;
        if (work(i) != expected[i])
            atomic_fetch_add(&wrong, 1);
        atomic_fetch_add(&rounds, 1);
    }
    return NULL;
}

static void running(const char *how) {
    pthread_t threads[THREADS];
    const int dropping = strcmp(how, "drop") == 0;
    atomic_store(&stop, 0);
    atomic_store(&wrong, 0);
    atomic_store(&handled, 0);
    struct sigaction sa = { .sa_handler = on_alarm, .sa_flags = SA_RESTART };
    struct itimerval every = { { 0, 3000 }, { 0, 3000 } }, never = { { 0, 0 }, { 0, 0 } };
    sigaction(SIGALRM, &sa, NULL);
    int started = 0;
    for (; started < THREADS; started++)
        if (pthread_create(&threads[started], NULL, worker, (void *) (uintptr_t) started) != 0)
            break;
    test_check(started == THREADS, "started %d threads of %d", started, THREADS);
    setitimer(ITIMER_REAL, &every, NULL);
    long long bytes = field("bytes_dropped "), programs = field("programs_dropped ");
    unsigned long before = atomic_load(&rounds);
    int bad_children = 0, refused = 0;
    for (int i = 0; i < DROPS; i++) {
        // So that there is something to take, whether or not a worker had a turn.
        if (sizeof(fn_code) >= 4)
            run_from(own, 0, 1, 0);
        refused += put(how) != 0;
        if (i % 20 == 0) {
            pid_t pid = fork();
            if (pid == 0) {
                setitimer(ITIMER_REAL, &never, NULL);
                _exit(work(3) == expected[3] ? 0 : 1);
            }
            int status = -1;
            while (pid > 0 && waitpid(pid, &status, 0) < 0 && errno == EINTR)
                ;
            bad_children += status != 0;
        }
        nanosleep(&(struct timespec) { .tv_nsec = 1000000 }, NULL);
    }
    setitimer(ITIMER_REAL, &never, NULL);
    atomic_store(&stop, 1);
    for (int i = 0; i < started; i++)
        pthread_join(threads[i], NULL);
    test_logf("%s: %lu rounds, %lu signals, %lld drops of %lld KB\n", how, atomic_load(&rounds) - before,
            atomic_load(&handled), field("programs_dropped ") - programs,
            (field("bytes_dropped ") - bytes) / 1024);
    test_check(refused == 0, "%d of %d drops were refused", refused, DROPS);
    test_check(atomic_load(&wrong) == 0, "%lu wrong answers of %lu while code was being freed",
            atomic_load(&wrong), atomic_load(&rounds));
    test_check(bad_children == 0, "%d forked children had wrong answers", bad_children);
    test_check(atomic_load(&rounds) > before + 20, "only %lu rounds were run beside %d drops",
            atomic_load(&rounds) - before, DROPS);
    test_check(atomic_load(&handled) > 0, "no signal was handled");
    // This process's own, nearly every time.
    if (dropping)
        test_check(field("programs_dropped ") - programs >= DROPS / 2,
                "%d drops took a program's code only %lld times", DROPS,
                field("programs_dropped ") - programs);
    else
        test_check(field("bytes_dropped ") > bytes, "nothing was given back in %d times", DROPS);
}

// ---- 3. more than the limit
static void over_limit(void) {
    pid_t pids[BUSY];
    int go[2], started = 0;
    if (pipe(go) != 0)
        return;
    test_check(put("limit 0") == 0 && field("limit ") == 0, "no limit reads %lld", field("limit "));
    long long over = field("over_limit ");
    for (; started < BUSY; started++) {
        if ((pids[started] = fork()) < 0)
            break;
        if (pids[started] == 0) {
            char c;
            close(go[1]);
            fcntl(go[0], F_SETFL, O_NONBLOCK);
            unsigned bad = 0, n = (unsigned) started;
            if (sizeof(fn_code) >= 4)
                bad += run_from(own, OWN, OWN_ONCE, 0) != 3 * OWN_ONCE;
            while (read(go[0], &c, 1) < 0) {
                n = (n + 1) % SEEDS;
                bad += work(n) != expected[n];
                usleep(2000);
            }
            _exit(bad != 0);
        }
    }
    close(go[0]);
    test_check(started == BUSY, "started %d busy programs of %d", started, BUSY);
    sleep(7); // one look at them, and a little
    test_check(field("over_limit ") == over, "without a limit %lld programs gave their code back",
            field("over_limit ") - over);
    test_logf("%d busy programs, %lld KB\n", BUSY, field("bytes ") / 1024);
    test_check(put("limit 1") == 0 && field("limit ") == 1 << 20, "1 MB reads %lld", field("limit "));
    int waited = 0;
    while (field("over_limit ") < over + 2 && waited++ < 40)
        sleep(1);
    test_check(field("over_limit ") >= over + 2, "over the limit, code was given back %lld times in %d s",
            field("over_limit ") - over, waited);
    close(go[1]);
    for (int i = 0; i < started; i++) {
        int status = -1;
        waitpid(pids[i], &status, 0);
        test_check(status == 0, "busy program %d: status %#x", i, status);
    }
}

// ---- 4. ever more code
#define COLD 120000
#define WARM 10000
#define TURN 4000
static void ever_more(void) {
    if (sizeof(fn_code) < 4)
        return;
    const size_t size = (size_t) (WARM + COLD) * FN_BYTES;
    unsigned char *code = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) {
        test_check(0, "mapping %zu bytes: %s", size, strerror(errno));
        return;
    }
    for (size_t at = 0; at < size; at += FN_BYTES)
        memcpy(code + at, fn_code, sizeof(fn_code));
    __builtin___clear_cache((char *) code, (char *) code + size);
    test_check(mprotect(code, size, PROT_READ | PROT_EXEC) == 0, "making it code: %s", strerror(errno));
    // Long enough that time alone takes nothing, and then room for a third of it.
    test_check(put("600") == 0 && put("limit 0") == 0, "no limit, and 600 s");
    long long before = field("translated ");
    uint32_t x = run_from(code, 0, WARM, 0);
    long long warm = field("translated ") - before, cold = warm * (COLD / WARM);
    test_check(warm > WARM * 32, "%d functions came to %lld bytes", WARM, warm);
    char value[32];
    long long limit = (cold / 3 >> 20) + 1;
    snprintf(value, sizeof(value), "limit %lld", limit);
    limit <<= 20;
    test_check(put(value) == 0, "%s", value);
    before = field("translated ");
    long long most = 0;
    for (unsigned i = 0; i < COLD; i += TURN) {
        for (unsigned j = i; j < i + TURN; j += TURN / 20) {
            x = run_from(code, WARM + j, TURN / 20, x);
            usleep(1000);
            long long now = field("bytes ");
            if (now > most)
                most = now;
        }
        x = run_from(code, 0, WARM, x);
    }
    long long made = field("translated ") - before;
    test_logf("%d functions once, %lld KB, and %d each time, %lld KB, with %lld KB: most %lld KB, "
            "%lld KB translated\n", COLD, cold >> 10, WARM, warm >> 10, limit >> 10, most >> 10, made >> 10);
    test_check(x == 3u * (WARM + COLD + WARM * (COLD / TURN)), "the functions add up to %u", x);
    test_check(made > cold / 2, "only %lld bytes were translated", made);
    test_check(most > 0 && most < limit + limit / 2, "%lld bytes of a limit of %lld", most, limit);
    // Once more each, and a third to spare, is far from each time there was no room.
    test_check(made < cold + cold / 3 + warm, "%lld bytes translated for %lld and %lld", made, cold, warm);
    munmap(code, size);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    long long was = field(NULL);
    if (was < 0 || geteuid() != 0) {
        printf("jit_idle_drop: SKIP (%s)\n", was < 0 ? "no " IDLE : "needs root");
        return 0;
    }
    alarm(test_watchdog_secs(180));
    test_check(make_own(), "making code: %s", strerror(errno));
    for (uint32_t i = 0; i < SEEDS; i++)
        expected[i] = work(i);

    test_check(put("5\n") == 0 && field(NULL) == 5, "set to 5 s, it reads %lld", field(NULL));
    sleepers();
    long long limit = field("limit ");
    test_check(limit >= 0, "no limit in " IDLE);
    if (limit >= 0) {
        char value[32];
        over_limit();
        ever_more();
        test_check(put("5") == 0, "back to 5 s");
        snprintf(value, sizeof(value), "limit %lld", limit >> 20);
        test_check(put(value) == 0 && field("limit ") >> 20 == limit >> 20,
                "the limit, put back to %lld, reads %lld", limit, field("limit "));
    }
    alarm(0); // SIGALRM is the timer's from here, and nothing waits without an end
    running("drop");
    running("age");

    static const char *const bad[] = { "x", "-1", "5s", "99999999999999999999", "limit", "limit ", "limit x" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        test_check_eq(bad[i], put(bad[i]), EINVAL);

    char back[32];
    snprintf(back, sizeof(back), "%lld", was);
    test_check(put(back) == 0 && field(NULL) == was, "put back to %lld, it reads %lld",
            was, field(NULL));
    return finish_suite("jit_idle_drop");
}
