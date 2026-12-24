// ntsync_objects.c -- /dev/ntsync: Windows NT's semaphores, mutexes and
// events, which Wine uses for its waits and signals (kernel/ntsync.c).
//
// Every expectation is Linux's: drivers/misc/ntsync.c and its self-test in
// tools/testing/selftests/drivers/ntsync. It runs on a Linux 6.14 or later
// with the ntsync module loaded, as well as here, and passes on 6.14.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <poll.h>
#include <time.h>

#include "test_common.h"

// linux/ntsync.h, which few roots have, or have an older one of.
struct nt_sem { uint32_t count, max; };
struct nt_mutex { uint32_t owner, count; };
struct nt_event { uint32_t manual, signaled; };
struct nt_wait {
    uint64_t timeout, objs;
    uint32_t count, index, flags, owner, alert, pad;
};
#define NT_CREATE_SEM   _IOW('N', 0x80, struct nt_sem)
#define NT_SEM_RELEASE  _IOWR('N', 0x81, uint32_t)
#define NT_WAIT_ANY     _IOWR('N', 0x82, struct nt_wait)
#define NT_WAIT_ALL     _IOWR('N', 0x83, struct nt_wait)
#define NT_CREATE_MUTEX _IOW('N', 0x84, struct nt_mutex)
#define NT_MUTEX_UNLOCK _IOWR('N', 0x85, struct nt_mutex)
#define NT_MUTEX_KILL   _IOW('N', 0x86, uint32_t)
#define NT_CREATE_EVENT _IOW('N', 0x87, struct nt_event)
#define NT_EVENT_SET    _IOR('N', 0x88, uint32_t)
#define NT_EVENT_RESET  _IOR('N', 0x89, uint32_t)
#define NT_EVENT_PULSE  _IOR('N', 0x8a, uint32_t)
#define NT_SEM_READ     _IOR('N', 0x8b, struct nt_sem)
#define NT_MUTEX_READ   _IOR('N', 0x8c, struct nt_mutex)
#define NT_EVENT_READ   _IOR('N', 0x8d, struct nt_event)

#define ME 123
#define OTHER 456
#define UNTOUCHED 0xdeadbeef

static int dev;

static void expect(int line, const char *what, long long got, long long want) {
    test_logf("line %d: %s = %lld\n", line, what, got);
    if (got != want) {
        printf("FAIL line %d: %s: got %lld, want %lld\n", line, what, got, want);
        failures_total++;
    }
}
#define EQ(got, want) expect(__LINE__, #got, (long long) (got), (long long) (want))

// An ioctl's answer as one number: its result, or minus its errno.
static int nt(int fd, unsigned long cmd, void *arg) {
    int r = ioctl(fd, cmd, arg);
    return r < 0 ? -errno : r;
}

static int sem_new(uint32_t count, uint32_t max) {
    return nt(dev, NT_CREATE_SEM, &(struct nt_sem) {count, max});
}
static int mutex_new(uint32_t owner, uint32_t count) {
    return nt(dev, NT_CREATE_MUTEX, &(struct nt_mutex) {owner, count});
}
static int event_new(uint32_t manual, uint32_t signaled) {
    return nt(dev, NT_CREATE_EVENT, &(struct nt_event) {manual, signaled});
}
static void sem_is(int line, int fd, uint32_t count, uint32_t max) {
    struct nt_sem s = {UNTOUCHED, UNTOUCHED};
    expect(line, "SEM_READ", nt(fd, NT_SEM_READ, &s), 0);
    expect(line, "semaphore count", s.count, count);
    expect(line, "semaphore max", s.max, max);
}
static void mutex_is(int line, int fd, int res, uint32_t owner, uint32_t count) {
    struct nt_mutex m = {UNTOUCHED, UNTOUCHED};
    expect(line, "MUTEX_READ", nt(fd, NT_MUTEX_READ, &m), res);
    expect(line, "mutex owner", m.owner, owner);
    expect(line, "mutex count", m.count, count);
}
static void event_is(int line, int fd, uint32_t manual, uint32_t signaled) {
    struct nt_event e = {UNTOUCHED, UNTOUCHED};
    expect(line, "EVENT_READ", nt(fd, NT_EVENT_READ, &e), 0);
    expect(line, "event manual", e.manual, manual);
    expect(line, "event signaled", e.signaled, signaled);
}
#define SEM_IS(...) sem_is(__LINE__, __VA_ARGS__)
#define MUTEX_IS(...) mutex_is(__LINE__, __VA_ARGS__)
#define EVENT_IS(...) event_is(__LINE__, __VA_ARGS__)

// Release, unlock and the event calls, with the previous value they report.
static int sem_release(int fd, uint32_t n, uint32_t *prev) {
    *prev = n;
    return nt(fd, NT_SEM_RELEASE, prev);
}
static int mutex_unlock(int fd, uint32_t owner, uint32_t *prev) {
    struct nt_mutex m = {owner, UNTOUCHED};
    int r = nt(fd, NT_MUTEX_UNLOCK, &m);
    *prev = m.count;
    return r;
}
static int event_call(int fd, unsigned long cmd, uint32_t *prev) {
    *prev = UNTOUCHED;
    return nt(fd, cmd, prev);
}

static uint64_t now_ns(clockid_t clock) {
    struct timespec ts;
    clock_gettime(clock, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
}
#define FOREVER UINT64_MAX
#define MS(n) ((uint64_t) (n) * 1000000)
static uint64_t in_ms(int ms) { return now_ns(CLOCK_MONOTONIC) + MS(ms); }

static uint32_t last_index;
static int wait_full(unsigned long cmd, const int *objs, uint32_t n, uint32_t owner,
        uint32_t alert, uint64_t timeout) {
    struct nt_wait w = {
        .timeout = timeout, .objs = (uintptr_t) objs, .count = n, .index = UNTOUCHED,
        .owner = owner, .alert = alert,
    };
    int r = nt(dev, cmd, &w);
    last_index = w.index;
    return r;
}
// With an expired deadline: take what is there, or say no.
static int any_now(const int *objs, uint32_t n, uint32_t owner) {
    return wait_full(NT_WAIT_ANY, objs, n, owner, 0, 0);
}
static int all_now(const int *objs, uint32_t n, uint32_t owner) {
    return wait_full(NT_WAIT_ALL, objs, n, owner, 0, 0);
}

// ---- each kind of object ---------------------------------------------------

static void test_sem(void) {
    uint32_t prev;
    EQ(sem_new(3, 2), -EINVAL);
    int s = sem_new(2, 2);
    EQ(s >= 0, 1);
    SEM_IS(s, 2, 2);
    EQ(sem_release(s, 0, &prev), 0); EQ(prev, 2);
    EQ(sem_release(s, 1, &prev), -EOVERFLOW); EQ(prev, 1);
    EQ(any_now(&s, 1, ME), 0); EQ(last_index, 0);
    EQ(any_now(&s, 1, ME), 0);
    EQ(any_now(&s, 1, ME), -ETIMEDOUT); EQ(last_index, UNTOUCHED);
    SEM_IS(s, 0, 2);
    EQ(sem_release(s, 3, &prev), -EOVERFLOW);
    EQ(sem_release(s, UINT32_MAX, &prev), -EOVERFLOW);
    SEM_IS(s, 0, 2);
    EQ(sem_release(s, 2, &prev), 0); EQ(prev, 0);
    SEM_IS(s, 2, 2);
    close(s);
    // The largest there can be, and a sum that wraps.
    s = sem_new(1, UINT32_MAX);
    EQ(sem_release(s, UINT32_MAX, &prev), -EOVERFLOW);
    EQ(sem_release(s, UINT32_MAX - 1, &prev), 0); EQ(prev, 1);
    SEM_IS(s, UINT32_MAX, UINT32_MAX);
    close(s);
}

static void test_mutex(void) {
    uint32_t prev, owner;
    EQ(mutex_new(ME, 0), -EINVAL);
    EQ(mutex_new(0, 2), -EINVAL);
    int m = mutex_new(ME, 2);
    EQ(m >= 0, 1);
    MUTEX_IS(m, 0, ME, 2);
    EQ(mutex_unlock(m, 0, &prev), -EINVAL);
    EQ(mutex_unlock(m, OTHER, &prev), -EPERM); EQ(prev, UNTOUCHED);
    MUTEX_IS(m, 0, ME, 2);
    EQ(any_now(&m, 1, OTHER), -ETIMEDOUT);
    EQ(mutex_unlock(m, ME, &prev), 0); EQ(prev, 2);
    EQ(mutex_unlock(m, ME, &prev), 0); EQ(prev, 1);
    MUTEX_IS(m, 0, 0, 0);
    EQ(mutex_unlock(m, ME, &prev), -EPERM);
    // Taken, and taken again by the same owner.
    EQ(any_now(&m, 1, OTHER), 0);
    EQ(any_now(&m, 1, OTHER), 0);
    MUTEX_IS(m, 0, OTHER, 2);
    EQ(any_now(&m, 1, ME), -ETIMEDOUT);
    // Its owner dies.
    owner = 0; EQ(nt(m, NT_MUTEX_KILL, &owner), -EINVAL);
    owner = ME; EQ(nt(m, NT_MUTEX_KILL, &owner), -EPERM);
    owner = OTHER; EQ(nt(m, NT_MUTEX_KILL, &owner), 0);
    MUTEX_IS(m, -EOWNERDEAD, 0, 0);
    MUTEX_IS(m, -EOWNERDEAD, 0, 0);
    EQ(any_now(&m, 1, ME), -EOWNERDEAD); EQ(last_index, 0);
    MUTEX_IS(m, 0, ME, 1);
    close(m);
    // Full: not even its owner can take it once more.
    m = mutex_new(ME, UINT32_MAX);
    EQ(any_now(&m, 1, ME), -ETIMEDOUT);
    close(m);
}

static void test_event(void) {
    uint32_t prev;
    int e = event_new(1, 0);
    EVENT_IS(e, 1, 0);
    EQ(any_now(&e, 1, ME), -ETIMEDOUT);
    EQ(event_call(e, NT_EVENT_SET, &prev), 0); EQ(prev, 0);
    EQ(event_call(e, NT_EVENT_SET, &prev), 0); EQ(prev, 1);
    EQ(any_now(&e, 1, ME), 0);
    EQ(any_now(&e, 1, ME), 0);
    EVENT_IS(e, 1, 1);
    EQ(event_call(e, NT_EVENT_RESET, &prev), 0); EQ(prev, 1);
    EQ(event_call(e, NT_EVENT_RESET, &prev), 0); EQ(prev, 0);
    EQ(event_call(e, NT_EVENT_PULSE, &prev), 0); EQ(prev, 0);
    EVENT_IS(e, 1, 0);
    EQ(event_call(e, NT_EVENT_SET, &prev), 0);
    EQ(event_call(e, NT_EVENT_PULSE, &prev), 0); EQ(prev, 1);
    EVENT_IS(e, 1, 0);
    close(e);
    // One that resets itself is taken by the wait.
    e = event_new(0, 1);
    EVENT_IS(e, 0, 1);
    EQ(any_now(&e, 1, ME), 0);
    EVENT_IS(e, 0, 0);
    EQ(any_now(&e, 1, ME), -ETIMEDOUT);
    close(e);
    // Any other number is true, and reads back as 1.
    e = event_new(7, 9);
    EVENT_IS(e, 1, 1);
    close(e);
}

// ---- what is refused -------------------------------------------------------

static void test_refusals(void) {
    uint32_t v = 1;
    struct nt_mutex mu = {ME, 0};
    int s = sem_new(1, 1), m = mutex_new(0, 0), e = event_new(0, 0);
    // A call on the wrong kind of object.
    EQ(nt(m, NT_SEM_RELEASE, &v), -EINVAL);
    EQ(nt(e, NT_SEM_READ, &mu), -EINVAL);
    EQ(nt(s, NT_MUTEX_UNLOCK, &mu), -EINVAL);
    EQ(nt(s, NT_MUTEX_KILL, &v), -EINVAL);
    EQ(nt(s, NT_MUTEX_READ, &mu), -EINVAL);
    EQ(nt(s, NT_EVENT_SET, &v), -EINVAL);
    EQ(nt(m, NT_EVENT_RESET, &v), -EINVAL);
    EQ(nt(m, NT_EVENT_PULSE, &v), -EINVAL);
    EQ(nt(s, NT_EVENT_READ, &mu), -EINVAL);
    // A call on the wrong kind of descriptor, and no call at all.
    EQ(nt(dev, NT_SEM_READ, &mu), -ENOTTY);
    EQ(nt(s, NT_CREATE_SEM, &mu), -ENOTTY);
    EQ(nt(dev, _IO('N', 0x7f), NULL), -ENOTTY);
    EQ(nt(s, _IO('N', 0x7f), NULL), -ENOTTY);
    // Bad addresses. The address is looked at before the kind of object.
    EQ(nt(dev, NT_CREATE_SEM, NULL), -EFAULT);
    EQ(nt(dev, NT_WAIT_ANY, NULL), -EFAULT);
    EQ(nt(m, NT_SEM_RELEASE, NULL), -EFAULT);
    EQ(nt(s, NT_SEM_READ, NULL), -EFAULT);
    EQ(wait_full(NT_WAIT_ANY, NULL, 1, ME, 0, 0), -EFAULT);

    // A write-back that cannot land: the event is set all the same. And
    // creating only reads its argument, so read-only memory will do.
    size_t page = (size_t) sysconf(_SC_PAGESIZE);
    uint32_t *ro = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ro[0] = 1; ro[1] = 5;
    mprotect(ro, page, PROT_READ);
    EQ(nt(e, NT_EVENT_SET, ro), -EFAULT);
    EVENT_IS(e, 0, 1);
    int s2 = nt(dev, NT_CREATE_SEM, ro);
    EQ(s2 >= 0, 1);
    SEM_IS(s2, 1, 5);
    close(s2);
    munmap(ro, page);

    // A wait's own arguments.
    struct nt_wait w = {.objs = (uintptr_t) &s, .count = 1, .owner = ME};
    w.pad = 1; EQ(nt(dev, NT_WAIT_ANY, &w), -EINVAL); w.pad = 0;
    w.flags = 2; EQ(nt(dev, NT_WAIT_ANY, &w), -EINVAL); w.flags = 0;
    // Owner 0 is refused since a Linux later than 6.14, which let it by.
    int unset = event_new(0, 0);
    w.owner = 0; w.objs = (uintptr_t) &unset;
    if (access("/proc/ish", F_OK) == 0 || nt(dev, NT_WAIT_ANY, &w) != -ETIMEDOUT) {
        EQ(nt(dev, NT_WAIT_ANY, &w), -EINVAL);
        EQ(nt(dev, NT_WAIT_ALL, &w), -EINVAL);
    }
    close(unset);
    int many[65];
    for (int i = 0; i < 65; i++)
        many[i] = s;
    EQ(any_now(many, 65, ME), -EINVAL);
    EQ(any_now(many, UINT32_MAX, ME), -EINVAL);
    SEM_IS(s, 1, 1);
    EQ(any_now(many, 64, ME), 0);           // the same one 64 times, taken once
    SEM_IS(s, 0, 1);
    EQ(all_now(many, 2, ME), -EINVAL);      // but not in a wait for all
    int pair[2] = {s, -1};
    EQ(any_now(pair, 2, ME), -EINVAL);
    pair[1] = dev; EQ(any_now(pair, 2, ME), -EINVAL);
    pair[1] = 1; EQ(any_now(pair, 2, ME), -EINVAL);
    EQ(wait_full(NT_WAIT_ANY, &s, 1, ME, (uint32_t) dev, 0), -EINVAL);
    EQ(wait_full(NT_WAIT_ALL, &s, 1, ME, (uint32_t) s, 0), -EINVAL);

    // Another open of the device is another world.
    int dev2 = open("/dev/ntsync", O_CLOEXEC | O_RDONLY);
    int alien = nt(dev2, NT_CREATE_SEM, &(struct nt_sem) {1, 1});
    EQ(alien >= 0, 1);
    pair[0] = e; pair[1] = alien;
    EQ(any_now(pair, 2, ME), -EINVAL);
    EVENT_IS(e, 0, 1);                      // and nothing was taken
    // Its objects outlive its descriptor.
    close(dev2);
    SEM_IS(alien, 1, 1);
    close(alien);
    close(s); close(m); close(e);
}

static void test_descriptors(void) {
    struct stat st;
    char buf[64], link[64] = {0};
    EQ(stat("/dev/ntsync", &st), 0);
    EQ(S_ISCHR(st.st_mode), 1);
    EQ(st.st_mode & 0777, 0666);
    EQ(st.st_rdev >> 8 & 0xff, 10);         // a misc device
    int s = sem_new(1, 1);
    EQ(fcntl(s, F_GETFD), FD_CLOEXEC);
    EQ(fcntl(s, F_GETFL) & O_ACCMODE, O_RDWR);
    snprintf(buf, sizeof(buf), "/proc/self/fd/%d", s);
    ssize_t n = readlink(buf, link, sizeof(link) - 1);
    EQ(n == 17 && strcmp(link, "anon_inode:ntsync") == 0, 1);
    int fds[2] = {dev, s};
    for (int i = 0; i < 2; i++) {
        EQ(read(fds[i], buf, 1) < 0 ? -errno : 0, -EINVAL);
        EQ(write(fds[i], buf, 1) < 0 ? -errno : 0, i == 0 ? -EBADF : -EINVAL);  // dev is O_RDONLY
        // Neither can be polled: poll says ready, epoll will not have it.
        struct pollfd p = {.fd = fds[i], .events = POLLIN | POLLOUT};
        EQ(poll(&p, 1, 0), 1);
        EQ(p.revents, POLLIN | POLLOUT);
        int ep = epoll_create1(0);
        struct epoll_event ev = {.events = EPOLLIN};
        EQ(epoll_ctl(ep, EPOLL_CTL_ADD, fds[i], &ev) < 0 ? -errno : 0, -EPERM);
        close(ep);
    }
    close(s);
}

// ---- several objects -------------------------------------------------------

static void test_any(void) {
    uint32_t prev;
    int o[2] = {sem_new(1, 2), mutex_new(0, 0)};
    EQ(any_now(o, 2, ME), 0); EQ(last_index, 0);
    SEM_IS(o[0], 0, 2);
    MUTEX_IS(o[1], 0, 0, 0);                // only the first that was ready
    EQ(any_now(o, 2, ME), 0); EQ(last_index, 1);
    MUTEX_IS(o[1], 0, ME, 1);
    EQ(sem_release(o[0], 1, &prev), 0);
    EQ(any_now(o, 2, ME), 0); EQ(last_index, 0);
    EQ(any_now(o, 2, OTHER), -ETIMEDOUT); EQ(last_index, UNTOUCHED);
    uint32_t owner = ME;
    EQ(nt(o[1], NT_MUTEX_KILL, &owner), 0);
    EQ(any_now(o, 2, OTHER), -EOWNERDEAD); EQ(last_index, 1);
    // Nothing to wait for is a sleep.
    EQ(any_now(NULL, 0, ME), -ETIMEDOUT);
    close(o[0]); close(o[1]);
}

static void test_all(void) {
    uint32_t prev, owner = OTHER;
    int o[2] = {sem_new(2, 2), mutex_new(0, 0)};
    EQ(all_now(o, 2, ME), 0); EQ(last_index, 0);
    SEM_IS(o[0], 1, 2);
    MUTEX_IS(o[1], 0, ME, 1);
    EQ(all_now(o, 2, OTHER), -ETIMEDOUT);
    SEM_IS(o[0], 1, 2);                     // nothing taken by halves
    EQ(all_now(o, 2, ME), 0);
    SEM_IS(o[0], 0, 2);
    MUTEX_IS(o[1], 0, ME, 2);
    EQ(all_now(o, 2, ME), -ETIMEDOUT);
    MUTEX_IS(o[1], 0, ME, 2);
    EQ(sem_release(o[0], 1, &prev), 0);
    EQ(mutex_unlock(o[1], ME, &prev), 0);
    EQ(mutex_unlock(o[1], ME, &prev), 0);
    EQ(all_now(&o[1], 1, OTHER), 0);
    EQ(nt(o[1], NT_MUTEX_KILL, &owner), 0);
    EQ(all_now(o, 2, ME), -EOWNERDEAD); EQ(last_index, 0);
    SEM_IS(o[0], 0, 2);
    MUTEX_IS(o[1], 0, ME, 1);
    close(o[0]);
    // Events: only the one that resets itself is taken.
    o[0] = event_new(1, 1);
    int e[2] = {o[0], event_new(0, 1)};
    EQ(all_now(e, 2, ME), 0);
    EVENT_IS(e[0], 1, 1);
    EVENT_IS(e[1], 0, 0);
    EQ(all_now(e, 2, ME), -ETIMEDOUT);
    // All of nothing is had at once.
    EQ(all_now(NULL, 0, ME), 0); EQ(last_index, 0);
    close(o[0]); close(o[1]); close(e[1]);
}

static void test_alert(void) {
    uint32_t prev;
    int a = event_new(0, 0);
    int o[2] = {sem_new(0, 2), sem_new(1, 2)};
    // The objects come first, then the alert, reported as one past them.
    EQ(event_call(a, NT_EVENT_SET, &prev), 0);
    EQ(wait_full(NT_WAIT_ANY, o, 2, ME, (uint32_t) a, 0), 0); EQ(last_index, 1);
    EVENT_IS(a, 0, 1);
    EQ(wait_full(NT_WAIT_ANY, o, 2, ME, (uint32_t) a, 0), 0); EQ(last_index, 2);
    EVENT_IS(a, 0, 0);
    EQ(wait_full(NT_WAIT_ANY, o, 2, ME, (uint32_t) a, 0), -ETIMEDOUT);
    EQ(event_call(a, NT_EVENT_SET, &prev), 0);
    EQ(wait_full(NT_WAIT_ANY, NULL, 0, ME, (uint32_t) a, 0), 0); EQ(last_index, 0);
    // The same for all of them.
    EQ(sem_release(o[0], 1, &prev), 0);
    EQ(sem_release(o[1], 1, &prev), 0);
    EQ(event_call(a, NT_EVENT_SET, &prev), 0);
    EQ(wait_full(NT_WAIT_ALL, o, 2, ME, (uint32_t) a, 0), 0); EQ(last_index, 0);
    EVENT_IS(a, 0, 1);
    EQ(wait_full(NT_WAIT_ALL, o, 2, ME, (uint32_t) a, 0), 0); EQ(last_index, 2);
    EVENT_IS(a, 0, 0);
    // An alert that is also one of the objects is that object.
    EQ(event_call(a, NT_EVENT_SET, &prev), 0);
    int with[2] = {o[0], a};
    EQ(wait_full(NT_WAIT_ANY, with, 2, ME, (uint32_t) a, 0), 0); EQ(last_index, 1);
    // 64 objects still leave room for it.
    int many[64];
    for (int i = 0; i < 64; i++)
        many[i] = o[0];
    EQ(event_call(a, NT_EVENT_SET, &prev), 0);
    EQ(wait_full(NT_WAIT_ANY, many, 64, ME, (uint32_t) a, 0), 0); EQ(last_index, 64);
    close(a); close(o[0]); close(o[1]);
}

// ---- waking ----------------------------------------------------------------

struct waiter {
    pthread_t thread;
    unsigned long cmd;
    int objs[4];
    uint32_t n, owner, alert;
    uint64_t timeout;
    int res;
    uint32_t index;
    int done;
};
static void *waiter_main(void *arg) {
    struct waiter *t = arg;
    struct nt_wait w = {.timeout = t->timeout, .objs = (uintptr_t) t->objs, .count = t->n,
        .index = UNTOUCHED, .owner = t->owner, .alert = t->alert};
    t->res = nt(dev, t->cmd, &w);
    t->index = w.index;
    __atomic_store_n(&t->done, 1, __ATOMIC_RELEASE);
    return NULL;
}
// Start one, and give it time to be asleep.
static void waiter_start(struct waiter *t) {
    t->done = 0;
    pthread_create(&t->thread, NULL, waiter_main, t);
    usleep(30000);
}
static void still_waiting(int line, struct waiter *t) {
    usleep(20000);
    expect(line, "wait ended early", __atomic_load_n(&t->done, __ATOMIC_ACQUIRE), 0);
}
static void woken(int line, struct waiter *t, int res, uint32_t index) {
    pthread_join(t->thread, NULL);
    expect(line, "wait's result", t->res, res);
    expect(line, "wait's index", t->index, index);
}
#define WAITING(t) still_waiting(__LINE__, t)
#define WOKEN(t, res, index) woken(__LINE__, t, res, index)

// ---- time ------------------------------------------------------------------

static void test_time(void) {
    int s = sem_new(0, 1);
    uint64_t from = now_ns(CLOCK_MONOTONIC);
    EQ(wait_full(NT_WAIT_ANY, &s, 1, ME, 0, from + MS(60)), -ETIMEDOUT);
    uint64_t took = now_ns(CLOCK_MONOTONIC) - from;
    EQ(took >= MS(60) && took < MS(5000), 1);
    from = now_ns(CLOCK_MONOTONIC);
    struct nt_wait w = {.timeout = now_ns(CLOCK_REALTIME) + MS(60), .objs = (uintptr_t) &s,
        .count = 1, .flags = 1, .owner = ME};
    EQ(nt(dev, NT_WAIT_ALL, &w), -ETIMEDOUT);
    took = now_ns(CLOCK_MONOTONIC) - from;
    EQ(took >= MS(55) && took < MS(5000), 1);
    // Long past: over at once, unless what it waits for is there.
    uint32_t prev;
    EQ(wait_full(NT_WAIT_ANY, &s, 1, ME, 0, 1), -ETIMEDOUT);
    EQ(sem_release(s, 1, &prev), 0);
    EQ(wait_full(NT_WAIT_ANY, &s, 1, ME, 0, 1), 0);
    // Any deadline with its top bit set is as good as none, not one long
    // past: these waits are still there when the semaphore is released.
    uint64_t never[3] = {UINT64_MAX - 1, 1ull << 63, INT64_MAX};
    for (int i = 0; i < 3; i++) {
        struct waiter t = {.cmd = NT_WAIT_ANY, .objs = {s}, .n = 1, .owner = ME,
            .timeout = never[i]};
        waiter_start(&t);
        WAITING(&t);
        EQ(sem_release(s, 1, &prev), 0);
        WOKEN(&t, 0, 0);
    }
    close(s);
}

static void test_wake_any(void) {
    uint32_t prev, owner = ME;
    int s = sem_new(0, 3), m = mutex_new(ME, 2), au = event_new(0, 0), ma = event_new(1, 0);
    struct waiter t = {.cmd = NT_WAIT_ANY, .objs = {s, m}, .n = 2, .owner = OTHER,
        .timeout = in_ms(20000)};
    waiter_start(&t);
    WAITING(&t);
    EQ(sem_release(s, 1, &prev), 0); EQ(prev, 0);
    WOKEN(&t, 0, 0);
    SEM_IS(s, 0, 3);
    waiter_start(&t);
    EQ(mutex_unlock(m, ME, &prev), 0);
    WAITING(&t);                            // still held once
    EQ(mutex_unlock(m, ME, &prev), 0); EQ(prev, 1);
    WOKEN(&t, 0, 1);
    MUTEX_IS(m, 0, OTHER, 1);
    // Abandoned while someone waits.
    t.owner = ME; owner = OTHER;
    waiter_start(&t);
    EQ(nt(m, NT_MUTEX_KILL, &owner), 0);
    WOKEN(&t, -EOWNERDEAD, 1);
    MUTEX_IS(m, 0, ME, 1);
    // Set and pulse, each kind of event; no deadline this time.
    int ev[2] = {au, ma};
    for (int i = 0; i < 2; i++) {
        t = (struct waiter) {.cmd = NT_WAIT_ANY, .objs = {ev[i]}, .n = 1, .owner = ME,
            .timeout = FOREVER};
        waiter_start(&t);
        EQ(event_call(ev[i], NT_EVENT_SET, &prev), 0);
        WOKEN(&t, 0, 0);
        EVENT_IS(ev[i], i, i);
        EQ(event_call(ev[i], NT_EVENT_RESET, &prev), 0);
        waiter_start(&t);
        EQ(event_call(ev[i], NT_EVENT_PULSE, &prev), 0); EQ(prev, 0);
        WOKEN(&t, 0, 0);
        EVENT_IS(ev[i], i, 0);
    }
    // First come, first served; and a manual event is for everyone.
    struct waiter q[3];
    for (int i = 0; i < 3; i++) {
        q[i] = (struct waiter) {.cmd = NT_WAIT_ANY, .objs = {s, ma}, .n = 2, .owner = ME,
            .timeout = in_ms(20000)};
        waiter_start(&q[i]);
    }
    EQ(sem_release(s, 1, &prev), 0);
    WOKEN(&q[0], 0, 0);
    WAITING(&q[1]);
    WAITING(&q[2]);
    EQ(event_call(ma, NT_EVENT_PULSE, &prev), 0);
    WOKEN(&q[1], 0, 1);
    WOKEN(&q[2], 0, 1);
    // The alert, while asleep.
    t = (struct waiter) {.cmd = NT_WAIT_ANY, .objs = {s, ma}, .n = 2, .owner = ME,
        .alert = (uint32_t) au, .timeout = in_ms(20000)};
    waiter_start(&t);
    EQ(event_call(au, NT_EVENT_SET, &prev), 0);
    WOKEN(&t, 0, 2);
    EVENT_IS(au, 0, 0);
    close(s); close(m); close(au); close(ma);
}

static void test_wake_all(void) {
    uint32_t prev;
    int ma = event_new(1, 1), au = event_new(0, 1), m = mutex_new(ME, 1), s = sem_new(0, 2);
    int alert = event_new(0, 0);
    struct waiter t = {.cmd = NT_WAIT_ALL, .objs = {ma, au, m, s}, .n = 4, .owner = OTHER,
        .alert = (uint32_t) alert, .timeout = in_ms(20000)};
    waiter_start(&t);
    EQ(sem_release(s, 1, &prev), 0);
    WAITING(&t);
    EQ(event_call(ma, NT_EVENT_RESET, &prev), 0);
    EQ(mutex_unlock(m, ME, &prev), 0);
    WAITING(&t);
    SEM_IS(s, 1, 2);
    MUTEX_IS(m, 0, 0, 0);
    EVENT_IS(au, 0, 1);
    // One waiting for only one of them may have it meanwhile.
    EQ(any_now(&s, 1, ME), 0);
    EQ(event_call(ma, NT_EVENT_SET, &prev), 0);
    WAITING(&t);
    EQ(sem_release(s, 1, &prev), 0);
    WOKEN(&t, 0, 0);
    SEM_IS(s, 0, 2);
    MUTEX_IS(m, 0, OTHER, 1);
    EVENT_IS(au, 0, 0);
    EVENT_IS(ma, 1, 1);
    // The alert ends it, and nothing is taken.
    waiter_start(&t);
    EQ(sem_release(s, 1, &prev), 0);
    EQ(event_call(alert, NT_EVENT_SET, &prev), 0);
    WOKEN(&t, 0, 4);
    SEM_IS(s, 1, 2);
    // Closing what is waited for does not end the wait.
    t.timeout = in_ms(150);
    t.alert = 0;
    waiter_start(&t);
    close(ma); close(au); close(m); close(s);
    WOKEN(&t, -ETIMEDOUT, UNTOUCHED);
    close(alert);
}

// ---- signals ---------------------------------------------------------------

static volatile sig_atomic_t handled;
static int signal_event;
static void on_signal(int sig) {
    (void) sig;
    handled++;
}
static void *poke_main(void *arg) {
    uint32_t prev;
    usleep(50000);
    pthread_kill(*(pthread_t *) arg, SIGUSR1);
    usleep(50000);
    nt(signal_event, NT_EVENT_SET, &prev);
    return NULL;
}
static void test_signals(void) {
    signal_event = event_new(0, 0);
    pthread_t self = pthread_self(), poker;
    for (int restart = 0; restart < 2; restart++) {
        struct sigaction sa = {.sa_handler = on_signal, .sa_flags = restart ? SA_RESTART : 0};
        sigaction(SIGUSR1, &sa, NULL);
        handled = 0;
        pthread_create(&poker, NULL, poke_main, &self);
        int r = wait_full(NT_WAIT_ANY, &signal_event, 1, ME, 0, in_ms(20000));
        EQ(r, restart ? 0 : -EINTR);
        EQ(last_index, restart ? 0 : UNTOUCHED);
        EQ(handled, 1);
        pthread_join(poker, NULL);
        uint32_t prev;
        event_call(signal_event, NT_EVENT_RESET, &prev);
    }
    signal(SIGUSR1, SIG_DFL);
    close(signal_event);
}

// ---- between processes, as Wine has it -------------------------------------

static void send_fds(int sock, const int *fds, int n) {
    char c = 'f', ctl[CMSG_SPACE(4 * sizeof(int))] = {0};
    struct iovec iov = {&c, 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl,
        .msg_controllen = CMSG_SPACE((size_t) n * sizeof(int))};
    struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN((size_t) n * sizeof(int));
    memcpy(CMSG_DATA(h), fds, (size_t) n * sizeof(int));
    EQ(sendmsg(sock, &msg, 0), 1);
}
static int recv_fds(int sock, int *fds, int n) {
    char c, ctl[CMSG_SPACE(4 * sizeof(int))] = {0};
    struct iovec iov = {&c, 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl,
        .msg_controllen = sizeof(ctl)};
    if (recvmsg(sock, &msg, 0) != 1 || CMSG_FIRSTHDR(&msg) == NULL)
        return -1;
    memcpy(fds, CMSG_DATA(CMSG_FIRSTHDR(&msg)), (size_t) n * sizeof(int));
    return 0;
}
// A server makes the device and the events and hands them to a client that
// opened neither; they take turns.
static void test_processes(void) {
    enum { ROUNDS = 500 };
    int sv[2];
    EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(dev);
        close(sv[0]);
        int f[3];
        uint32_t prev;
        if (recv_fds(sv[1], f, 3) < 0)
            _exit(2);
        dev = f[0];
        for (int i = 0; i < ROUNDS; i++) {
            if (wait_full(NT_WAIT_ANY, &f[1], 1, ME, 0, in_ms(20000)) != 0)
                _exit(3);
            if (event_call(f[2], NT_EVENT_SET, &prev) != 0 || prev != 0)
                _exit(4);
        }
        _exit(0);
    }
    close(sv[1]);
    int f[3] = {open("/dev/ntsync", O_CLOEXEC | O_RDONLY)};
    int saved = dev;
    dev = f[0];
    f[1] = event_new(0, 0);
    f[2] = event_new(0, 0);
    send_fds(sv[0], f, 3);
    uint32_t prev;
    int bad = 0;
    for (int i = 0; i < ROUNDS && !bad; i++) {
        bad |= event_call(f[1], NT_EVENT_SET, &prev) != 0 || prev != 0;
        bad |= wait_full(NT_WAIT_ANY, &f[2], 1, ME, 0, in_ms(20000)) != 0;
    }
    EQ(bad, 0);
    int status;
    waitpid(pid, &status, 0);
    EQ(status, 0);
    dev = saved;
    for (int i = 0; i < 3; i++)
        close(f[i]);
    close(sv[0]);
}

// ---- many threads on one lock ----------------------------------------------

enum { THREADS = 4, LOOPS = 2000 };
static int stress_mutex, stress_sem;
static unsigned stress_count;
static int stress_bad;
static void *stress_main(void *arg) {
    uint32_t me = (uint32_t) (uintptr_t) arg, prev;
    int o[2] = {stress_mutex, stress_sem};
    for (int i = 0; i < LOOPS; i++) {
        struct nt_wait w = {.timeout = FOREVER, .objs = (uintptr_t) o, .count = i & 1 ? 2 : 1,
            .owner = me};
        if (nt(dev, i & 1 ? NT_WAIT_ALL : NT_WAIT_ANY, &w) != 0)
            __atomic_store_n(&stress_bad, 1, __ATOMIC_RELAXED);
        stress_count++;                     // guarded by the mutex, or it comes out short
        if (mutex_unlock(stress_mutex, me, &prev) != 0 || prev != 1)
            __atomic_store_n(&stress_bad, 1, __ATOMIC_RELAXED);
        if ((i & 1) && sem_release(stress_sem, 1, &prev) != 0)
            __atomic_store_n(&stress_bad, 1, __ATOMIC_RELAXED);
    }
    return NULL;
}
static void test_stress(void) {
    pthread_t t[THREADS];
    stress_mutex = mutex_new(0, 0);
    stress_sem = sem_new(2, 2);
    for (uintptr_t i = 0; i < THREADS; i++)
        pthread_create(&t[i], NULL, stress_main, (void *) (i + 1));
    for (int i = 0; i < THREADS; i++)
        pthread_join(t[i], NULL);
    EQ(stress_bad, 0);
    EQ(stress_count, THREADS * LOOPS);
    MUTEX_IS(stress_mutex, 0, 0, 0);
    SEM_IS(stress_sem, 2, 2);
    close(stress_mutex);
    close(stress_sem);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    dev = open("/dev/ntsync", O_CLOEXEC | O_RDONLY);
    if (dev < 0) {
        printf("FAIL: open /dev/ntsync: %s\n", strerror(errno));
        return 1;
    }
    static const struct { const char *name; void (*run)(void); } tests[] = {
        {"semaphores", test_sem}, {"mutexes", test_mutex}, {"events", test_event},
        {"refusals", test_refusals}, {"descriptors", test_descriptors},
        {"any", test_any}, {"all", test_all}, {"alert", test_alert}, {"time", test_time},
        {"wake any", test_wake_any}, {"wake all", test_wake_all}, {"signals", test_signals},
        {"processes", test_processes}, {"stress", test_stress},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        unsigned before = failures_total;
        uint64_t from = now_ns(CLOCK_MONOTONIC);
        tests[i].run();
        test_logf("%s: %s, %llu ms\n", tests[i].name, failures_total == before ? "ok" : "FAILED",
                (unsigned long long) ((now_ns(CLOCK_MONOTONIC) - from) / 1000000));
    }
    if (failures_total != 0) {
        printf("ntsync_objects: %u checks failed\n", failures_total);
        return 1;
    }
    printf("ntsync_objects: PASS\n");
    return 0;
}
