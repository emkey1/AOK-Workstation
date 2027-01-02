// read(2) and write(2) with a buffer that is only partly there, and a TCP connect
// to port 0.
//
// Linux moves what it can and says how much; EFAULT is for nothing at all. AOK
// said EFAULT for all of it, and a read had by then taken the data out of the pipe
// or the socket, so it was gone. Every number here is Linux 6.18's; where Linux
// leaves a pipe or a stream whole and AOK gives a part, the rule tested is the one
// that matters to a program: nothing is lost.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#define PAGE 4096
#define THREE (3 * PAGE)
static char *mem;   // two pages, and then none
static char big[THREE], drop[65536];
static char *volatile nowhere;
static int in, out; // the two ends
enum kind { FILE_, PIPE, STREAM, DGRAM, TCP, ZERO, KINDS };
static const char *const names[] = {"file", "pipe", "stream", "dgram", "tcp", "zero"};

static void check(int cond, const char *what, enum kind kind, long offset, long got, long left) {
    if (!cond) {
        printf("FAIL: %s, %s, buffer at %ld: got %ld (%s), %ld left\n", what, names[kind], offset, got,
               got < 0 ? strerror(errno) : "-", left);
        failures_total++;
    }
}

// The Linux these tests are checked on boots with lo down.
static void lo_up(void) {
    struct ifreq r = {.ifr_name = "lo"};
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ioctl(fd, SIOCGIFFLAGS, &r) == 0 && !(r.ifr_flags & IFF_UP)) {
        r.ifr_flags |= IFF_UP;
        ioctl(fd, SIOCSIFFLAGS, &r);
    }
    close(fd);
}

static int tcp_pair(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    out = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(l, (struct sockaddr *) &a, len) != 0 || listen(l, 1) != 0 ||
            getsockname(l, (struct sockaddr *) &a, &len) != 0 || connect(out, (struct sockaddr *) &a, len) != 0)
        return -1;
    in = accept(l, NULL, NULL);
    close(l);
    return in < 0 ? -1 : 0;
}

static int open_kind(enum kind kind) {
    int ends[2] = {-1, -1};
    char name[] = "/tmp/copy_short.XXXXXX";
    switch (kind) {
        case FILE_: ends[0] = ends[1] = mkstemp(name); unlink(name); break;
        case PIPE: pipe(ends); break;
        case STREAM: socketpair(AF_UNIX, SOCK_STREAM, 0, ends); break;
        case DGRAM: socketpair(AF_UNIX, SOCK_DGRAM, 0, ends); break;
        case TCP: return tcp_pair();
        default: ends[0] = ends[1] = open("/dev/zero", O_RDWR); break;
    }
    in = ends[0];
    out = ends[1];
    return 0;
}

static void close_kind(void) {
    close(in);
    if (out != in)
        close(out);
}

static long left(enum kind kind) {
    long total = 0, n;
    if (kind == ZERO)
        return 0;
    if (kind != FILE_)
        fcntl(in, F_SETFL, fcntl(in, F_GETFL) | O_NONBLOCK);
    if (kind == TCP)
        usleep(20000);
    while ((n = read(in, drop, sizeof(drop))) > 0)
        total += n;
    return total;
}

static const long offsets[] = {0, 100, PAGE, PAGE + 100, 2 * PAGE - 1, 2 * PAGE};

static void test_writes(enum kind kind) {
    for (unsigned i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        long offset = offsets[i], there = 2 * PAGE - offset;
        for (int vector = 0; vector < 2; vector++) {
            if (open_kind(kind) != 0)
                return;
            struct iovec v[2] = {{mem, 100}, {mem + offset, THREE}};
            long want = there + (vector ? 100 : 0);
            if (kind == PIPE)
                want &= ~(long) (PAGE - 1);     // whole pages of its own
            if (kind == STREAM || kind == DGRAM || kind == TCP || want == 0)
                want = -1;
            if (kind == ZERO)                   // takes anything, and looks at none of it
                want = THREE + (vector ? 100 : 0);
            errno = 0;
            long got = vector ? writev(out, v, 2) : write(out, mem + offset, THREE);
            int err = errno;
            if (kind == FILE_)
                lseek(in, 0, SEEK_SET);
            long rest = left(kind);
            errno = err;
            check(got == want && (got >= 0 || err == EFAULT) && (kind == ZERO || rest == (want > 0 ? want : 0)),
                  vector ? "writev" : "write", kind, offset, got, rest);
            close_kind();
        }
        if (kind == FILE_) {
            open_kind(kind);
            errno = 0;
            long got = pwrite(out, mem + offset, THREE, 5), end = lseek(out, 0, SEEK_END);
            check(got == (there != 0 ? there : -1) && (there == 0 || end == there + 5), "pwrite", kind, offset, got, end);
            close_kind();
        }
    }
}

static void test_reads(enum kind kind) {
    for (unsigned i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        long offset = offsets[i], there = 2 * PAGE - offset;
        for (long size = 1000; size <= THREE; size += THREE - 1000) {
            if (open_kind(kind) != 0)
                return;
            if (kind != ZERO && write(out, big, (size_t) size) != size)
                check(0, "filling", kind, offset, -1, 0);
            if (kind == FILE_)
                lseek(in, 0, SEEK_SET);
            errno = 0;
            long got = read(in, mem + offset, THREE);
            int err = errno;
            long rest = left(kind), have = kind == ZERO ? THREE : size;
            errno = err;
            int ok;
            if (kind == FILE_ || kind == ZERO)      // what fits, and the place in the file is after it
                ok = got == (there == 0 ? -1 : have < there ? have : there) &&
                    (kind == ZERO || rest == size - (got > 0 ? got : 0));
            else if (have <= there)
                ok = got == have && rest == 0;
            else if (kind == DGRAM)                 // the message has gone, and was not handed over
                ok = got == -1 && rest == 0;
            else                                    // nothing is lost
                ok = (got == -1 || (got > 0 && got <= there)) && rest == size - (got > 0 ? got : 0);
            check(ok && (got >= 0 || err == EFAULT), size == 1000 ? "read of 1000" : "read of 12288", kind, offset, got, rest);
            close_kind();
        }
    }
}

// The memory being there and not for writing is the same.
static void test_read_only(void) {
    open_kind(PIPE);
    write(out, big, 1000);
    mprotect(mem, PAGE, PROT_READ);
    long got = read(in, mem, 1000);
    check(got == -1 && errno == EFAULT, "read into read-only memory", PIPE, 0, got, 0);
    got = left(PIPE);
    check(got == 1000, "and the data is still there", PIPE, 0, got, 0);
    mprotect(mem, PAGE, PROT_READ | PROT_WRITE);
    close_kind();
    // At the end of a file there is nothing to copy, so no fault.
    open_kind(FILE_);
    got = read(in, nowhere, 100);
    check(got == 0, "read into NULL at the end", FILE_, 0, got, 0);
    write(out, big, 10);
    lseek(in, 0, SEEK_SET);
    got = read(in, nowhere, 100);
    check(got == -1 && errno == EFAULT && lseek(in, 0, SEEK_CUR) == 0, "read into NULL", FILE_, 0, got, lseek(in, 0, SEEK_CUR));
    close_kind();
}

// recv, recvmsg and recvfrom, which come another way than read. A stream keeps what
// did not fit; Linux may leave more of it than AOK, so what is checked is that
// what was said to have come and what is left are all there was.
static void test_recv(enum kind kind) {
    static char back[THREE];
    for (int how = 0; how < 3; how++) {
        for (int room = 0; room <= 100; room += 100) {
            if (open_kind(kind) != 0)
                return;
            write(out, big, 300);
            char *to = mem + 2 * PAGE - room;
            struct iovec iov[2] = {{mem, 0}, {to, 300}};
            struct msghdr m = {.msg_iov = iov, .msg_iovlen = 2};
            struct sockaddr_storage from;
            socklen_t len = sizeof(from);
            long got = how == 0 ? recv(in, to, 300, 0) : how == 1 ? recvmsg(in, &m, 0) :
                recvfrom(in, to, 300, 0, (struct sockaddr *) &from, &len);
            int err = errno;
            long left = recv(in, back, sizeof(back), MSG_DONTWAIT);
            errno = err;
            check(room == 0 ? got == -1 && err == EFAULT : got == -1 || got <= room, "receive", kind, room, got, left);
            check((got < 0 ? 0 : got) + left == 300, "receive loses nothing", kind, room, got, left);
            close_kind();
        }
    }
    if (kind != TCP)
        return;
    // MSG_TRUNC throws TCP data away, and needs no memory for it.
    open_kind(kind);
    write(out, big, 300);
    long got = recv(in, nowhere, 200, MSG_TRUNC);
    check(got == 200, "throw away", kind, 0, got, recv(in, back, sizeof(back), MSG_DONTWAIT));
    close_kind();
}

// With no memory at all the call still waits for data, or says that there is none
// or no more; EFAULT is for the copy.
static void test_nowhere(enum kind kind) {
    for (int how = 0; how < 3; how++) {
        struct iovec iov[2] = {{mem, 0}, {nowhere, 300}};
        struct msghdr m = {.msg_iov = iov, .msg_iovlen = 2};
        open_kind(kind);
#define GET(flags) (how == 0 ? recv(in, nowhere, 300, flags) : how == 1 ? recvmsg(in, &m, flags) : read(in, nowhere, 300))
        if (how == 2)
            fcntl(in, F_SETFL, O_NONBLOCK);
        errno = 0;
        long got = GET(MSG_DONTWAIT);
        check(got == -1 && errno == EAGAIN, "nothing there and nowhere to put it", kind, how, got, 0);
        fcntl(in, F_SETFL, 0);
        pid_t pid = fork();
        if (pid == 0) {
            usleep(100000);
            write(out, big, 300);
            _exit(0);
        }
        errno = 0;
        got = GET(0);
        int err = errno;
        long rest = recv(in, drop, sizeof(drop), MSG_DONTWAIT);
        errno = err;
        check(got == -1 && err == EFAULT && rest == 300, "waited for and nowhere to put it", kind, how, got, rest);
        waitpid(pid, NULL, 0);
        shutdown(out, SHUT_WR);
        errno = 0;
        got = GET(MSG_WAITALL);
        check(got == 0, "at the end and nowhere to put it", kind, how, got, 0);
        close_kind();
    }
}

// A pipe likewise, by read and readv.
static long get_nowhere(char *to, int vector) {
    struct iovec iov[2] = {{mem, 0}, {to, 300}};
    errno = 0;
    return vector ? readv(in, iov, 2) : read(in, to, 300);
}

static void test_pipe_nowhere(void) {
    for (int vector = 0; vector < 2; vector++) {
        open_kind(PIPE);
        fcntl(in, F_SETFL, O_NONBLOCK);
        long got = get_nowhere(nowhere, vector);
        check(got == -1 && errno == EAGAIN, "nothing there and nowhere to put it", PIPE, vector, got, 0);
        fcntl(in, F_SETFL, 0);
        pid_t pid = fork();
        if (pid == 0) {
            usleep(100000);
            write(out, big, 300);
            _exit(0);
        }
        got = get_nowhere(nowhere, vector);
        int err = errno;
        long rest = left(PIPE);
        errno = err;
        check(got == -1 && err == EFAULT && rest == 300, "waited for and nowhere to put it", PIPE, vector, got, rest);
        waitpid(pid, NULL, 0);
        errno = 0;
        got = pread(in, nowhere, 300, 0);
        check(got == -1 && errno == ESPIPE, "pread and nowhere to put it", PIPE, vector, got, 0);
        close(out);
        fcntl(in, F_SETFL, 0);
        got = get_nowhere(nowhere, vector);
        check(got == 0, "at the end and nowhere to put it", PIPE, vector, got, 0);
        close(in);
    }
}

// A packet is handed over or stays: half of it is not read and the rest thrown away.
static void test_packet(void) {
    int ends[2];
    for (int vector = 0; vector < 2; vector++) {
        for (int room = 0; room <= 100; room += 100) {
            if (pipe2(ends, O_DIRECT) != 0)
                return;
            in = ends[0];
            out = ends[1];
            write(out, big, 300);
            write(out, big, 50);
            long got = get_nowhere(mem + 2 * PAGE - room, vector);
            int err = errno;
            long first = read(in, drop, sizeof(drop)), second = read(in, drop, sizeof(drop));
            errno = err;
            check(got == -1 && err == EFAULT && first == 300 && second == 50, "packet", PIPE, room, got, first);
            // One that fits does, whatever else of the buffer is not there.
            write(out, big, 50);
            got = get_nowhere(mem + 2 * PAGE - 100, vector);
            check(got == 50, "packet that fits", PIPE, room, got, 0);
            close_kind();
        }
    }
}

// A page mapped from past the end of a file may be written by its flags, and not in fact.
static void test_past_eof(enum kind kind) {
    enum { MAPPED = 256 * 1024, THERE = 64 * 1024 };    // more than a host's page each
    char name[] = "/tmp/copy_short.XXXXXX";
    int fd = mkstemp(name);
    unlink(name);
    ftruncate(fd, THERE);
    char *file = mmap(NULL, MAPPED, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (file == MAP_FAILED) {
        check(0, "mapping a file", kind, 0, -1, 0);
        return;
    }
    for (int room = 0; room <= 100; room += 100) {
        for (int vector = 0; vector < 2; vector++) {
            if (open_kind(kind) != 0)
                break;
            write(out, big, 300);
            if (kind == FILE_)
                lseek(in, 0, SEEK_SET);
            long got = get_nowhere(file + THERE - room, vector);
            int err = errno;
            long rest = left(kind);
            errno = err;
            check(room == 0 ? got == -1 && err == EFAULT : (got == -1 && err == EFAULT) || (got > 0 && got <= room),
                  "read past the end of a file", kind, room, got, rest);
            check((got < 0 ? 0 : got) + rest == 300, "read past the end of a file loses nothing", kind, room, got, rest);
            close_kind();
        }
    }
    munmap(file, MAPPED);
}

static void test_port_0(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    long got = connect(fd, (struct sockaddr *) &a, sizeof(a));
    check(got == -1 && errno == ECONNREFUSED, "connect to port 0", TCP, 0, got, 0);
    close(fd);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    mem = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(mem + 2 * PAGE, 2 * PAGE);
    memset(mem, 'a', 2 * PAGE);
    memset(big, 'b', sizeof(big));
    lo_up();
    if (tcp_pair() != 0) {
        printf("copy_short: no loopback here, TCP left out\n");
    } else {
        close_kind();
        test_writes(TCP);
        test_reads(TCP);
        test_recv(TCP);
        test_nowhere(TCP);
        test_past_eof(TCP);
        test_port_0();
    }
    for (enum kind kind = 0; kind < KINDS; kind++) {
        if (kind == TCP)
            continue;
        test_writes(kind);
        test_reads(kind);
    }
    test_recv(STREAM);
    test_nowhere(STREAM);
    test_pipe_nowhere();
    test_packet();
    test_past_eof(FILE_);
    test_past_eof(PIPE);
    test_past_eof(STREAM);
    test_read_only();
    return finish_suite("copy_short");
}
