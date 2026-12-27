// Signal-driven I/O: O_ASYNC (F_SETFL, FIOASYNC), F_SETOWN and F_SETSIG.
//
// FIOASYNC was ENOTTY on every file and F_SETSIG was EINVAL, F_SETFL took
// O_ASYNC and forgot it, and no signal ever came. nginx asks for FIOASYNC on the
// socket pair to each of its workers, and starts none if it is refused.
//
// What each file says, and when, is Linux 6.18's.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

#ifndef F_SETSIG
#define F_SETSIG 10
#define F_GETSIG 11
#endif
struct owner_ex { int type; pid_t pid; };
#define OWNER_TID 0

// Every signal is blocked, and taken with sigtimedwait.
static int sig;
static sigset_t all;

static int take(siginfo_t *info, int ms) {
    struct timespec wait = {ms / 1000, ms % 1000 * 1000000L};
    int got;
    do
        got = sigtimedwait(&all, info, &wait);
    while (got < 0 && errno == EINTR);
    return got;
}
// One signal comes, saying this.
static void expect(int line, const char *what, int fd, int code) {
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    int got = take(&info, 5000);
    long band = code == POLL_IN ? 0x41 : code == POLL_OUT ? 0x304 : code == POLL_HUP ? 0x18 : code == POLL_PRI ? 0x82 : 0x8;
    test_check(got == sig, "line %d: %s: signal %d, not %d", line, what, got, sig);
    if (got == sig)
        test_check(info.si_code == code && info.si_fd == fd && info.si_band == band,
                "line %d: %s: code %d fd %d band %#lx, not code %d fd %d band %#lx", line, what,
                info.si_code, info.si_fd, (long) info.si_band, code, fd, band);
}
static void expect_none(int line, const char *what) {
    siginfo_t info;
    int got = take(&info, 60);
    test_check(got < 0, "line %d: %s: signal %d, code %d, where none is due", line, what, got, got < 0 ? 0 : info.si_code);
    while (take(&info, 0) > 0)
        ;
}
#define EXPECT(what, fd, code) expect(__LINE__, what, fd, code)
#define EXPECT_NONE(what) expect_none(__LINE__, what)

static int is_async(int fd) {
    return (fcntl(fd, F_GETFL) & O_ASYNC) != 0;
}
static void arm(int fd) {
    int on = 1;
    test_check(fcntl(fd, F_SETOWN, getpid()) == 0, "F_SETOWN: %s", strerror(errno));
    test_check(fcntl(fd, F_SETSIG, sig) == 0 && fcntl(fd, F_GETSIG) == sig, "F_SETSIG: %s", strerror(errno));
    test_check(ioctl(fd, FIOASYNC, &on) == 0, "FIOASYNC: %s", strerror(errno));
    test_check(is_async(fd), "F_GETFL does not say O_ASYNC");
}
static void put(int fd, const char *bytes) {
    test_check(write(fd, bytes, strlen(bytes)) == (ssize_t) strlen(bytes), "write: %s", strerror(errno));
}
static void fill(int fd) {
    static char block[65536];
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    while (write(fd, block, sizeof(block)) > 0)
        ;
    test_check(errno == EAGAIN, "filling: %s", strerror(errno));
}
static void drain(int fd) {
    static char block[65536];
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    for (int quiet = 0; quiet < 20;)
        if (read(fd, block, sizeof(block)) <= 0) {
            quiet++;
            usleep(1000);
        } else
            quiet = 0;
}

static void test_plain(void) {
    int sv[2], on = 1, off = 0;
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    test_check(fcntl(sv[0], F_GETSIG) == 0, "F_GETSIG of a new one: %d", fcntl(sv[0], F_GETSIG));
    test_check(ioctl(sv[0], FIOASYNC, &on) == 0, "FIOASYNC on a socket: %s", strerror(errno));
    put(sv[1], "a");
    EXPECT_NONE("no owner");
    fcntl(sv[0], F_SETOWN, getpid());
    put(sv[1], "a");
    // SIGIO itself says nothing more.
    siginfo_t info;
    int got = take(&info, 5000);
    test_check(got == SIGIO && info.si_code == SI_KERNEL, "SIGIO: signal %d, code %d", got, got < 0 ? 0 : info.si_code);
    test_check(ioctl(sv[0], FIOASYNC, &off) == 0 && !is_async(sv[0]), "FIOASYNC off");
    put(sv[1], "a");
    EXPECT_NONE("turned off");
    // The other flag is left alone, and the other way of asking is the same.
    fcntl(sv[0], F_SETFL, O_NONBLOCK | O_ASYNC);
    test_check((fcntl(sv[0], F_GETFL) & (O_NONBLOCK | O_ASYNC)) == (O_NONBLOCK | O_ASYNC), "F_SETFL: %#x", fcntl(sv[0], F_GETFL));
    EXPECT_NONE("what is there already");
    fcntl(sv[0], F_SETFL, 0);
    test_check(!is_async(sv[0]), "F_SETFL 0: %#x", fcntl(sv[0], F_GETFL));
    errno = 0;
    test_check(fcntl(sv[0], F_SETSIG, 65) == -1 && errno == EINVAL, "F_SETSIG 65: %s", strerror(errno));
    close(sv[0]);
    close(sv[1]);

    // A file with no signals to send.
    int ev = eventfd(0, 0);
    test_check(fcntl(ev, F_SETFL, O_ASYNC) == 0 && !is_async(ev), "F_SETFL O_ASYNC on an eventfd");
    errno = 0;
    test_check(ioctl(ev, FIOASYNC, &on) == -1 && errno == ENOTTY, "FIOASYNC on an eventfd: %s", strerror(errno));
    close(ev);
}

static void test_unix_socket(void) {
    int sv[2];
    char b[16];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    put(sv[1], "a");
    arm(sv[0]);
    EXPECT_NONE("what is there already");
    // Each arrival, read or not.
    put(sv[1], "b");
    EXPECT("data", sv[0], POLL_IN);
    put(sv[1], "c");
    EXPECT("more data", sv[0], POLL_IN);
    test_check(read(sv[0], b, sizeof(b)) == 3, "read");
    EXPECT_NONE("the read");
    int copy = dup(sv[0]);
    put(sv[1], "d");
    EXPECT("data, with a copy of the descriptor", sv[0], POLL_IN);
    close(copy);
    test_check(read(sv[0], b, sizeof(b)) == 1, "read");
    fill(sv[0]);
    EXPECT_NONE("no room");
    drain(sv[1]);
    EXPECT("room again", sv[0], POLL_OUT);
    EXPECT_NONE("room, told of");
    close(sv[1]);
    EXPECT("the peer gone", sv[0], POLL_HUP);
    close(sv[0]);
}

static void test_tcp(void) {
    int on = 1, l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    bind(l, (struct sockaddr *) &addr, sizeof(addr));
    listen(l, 4);
    getsockname(l, (struct sockaddr *) &addr, &len);
    arm(l);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    test_check(connect(c, (struct sockaddr *) &addr, sizeof(addr)) == 0, "connect: %s", strerror(errno));
    EXPECT("a connection", l, POLL_IN);
    int s = accept(l, NULL, NULL);
    test_check(!is_async(s) && fcntl(s, F_GETOWN) == 0, "the accepted one is asynchronous");
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    EXPECT_NONE("accept");

    // Out-of-band data is told to the owner, asked for or not.
    int who = getpid();
    test_check(ioctl(s, SIOCSPGRP, &who) == 0, "SIOCSPGRP: %s", strerror(errno));
    who = 0;
    test_check(ioctl(s, SIOCGPGRP, &who) == 0 && who == getpid() && fcntl(s, F_GETOWN) == who, "SIOCGPGRP: %d", who);
    put(c, "a");
    EXPECT_NONE("data, not asked for");
    test_check(send(c, "!", 1, MSG_OOB) == 1, "MSG_OOB: %s", strerror(errno));
    siginfo_t info;
    int got = take(&info, 5000);
    test_check(got == SIGURG && info.si_code == SI_KERNEL, "out-of-band data: signal %d", got);
    EXPECT_NONE("out-of-band data, told of");
    char b[16];
    test_check(recv(s, b, sizeof(b), MSG_OOB) == 1 && b[0] == '!', "recv MSG_OOB");
    drain(s);

    arm(s);
    EXPECT_NONE("nothing new");
    put(c, "a");
    EXPECT("data", s, POLL_IN);
    drain(s);
    shutdown(c, SHUT_WR);
    EXPECT("the end of it", s, POLL_IN);
    close(c);
    close(s);
    while (take(&info, 20) > 0)
        ;

    // A connect that was put off. Once in fifteen the client's was lost, for
    // good (epoll_add_wakes.c), so a number of them.
    for (int round = 0; round < 60; round++) {
        c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        arm(c);
        while (take(&info, 0) > 0)
            ;
        test_check(connect(c, (struct sockaddr *) &addr, sizeof(addr)) == 0 || errno == EINPROGRESS, "connect: %s", strerror(errno));
        int out = 0, in = 0;
        // The first is watched for a second one of either.
        while ((round == 0 || !out || !in) && (got = take(&info, round == 0 ? 300 : 3000)) > 0) {
            if (info.si_fd == c && info.si_code == POLL_OUT)
                out++;
            else if (info.si_fd == l && info.si_code == POLL_IN)
                in++;
            else
                test_check(0, "connecting: fd %d code %d", info.si_fd, info.si_code);
        }
        // (The client first: it is told of the other's close.)
        int taken = accept(l, NULL, NULL);
        close(c);
        close(taken);
        if (!test_check(out == 1 && in == 1, "connecting, round %d: %d for the client, %d for the listener", round, out, in))
            break;
    }
    close(l);
}

static void test_pipe(void) {
    int p[2];
    test_check(pipe(p) == 0, "pipe");
    arm(p[0]);
    put(p[1], "a");
    EXPECT("data", p[0], POLL_IN);
    drain(p[0]);
    close(p[1]);
    EXPECT("the writer gone", p[0], POLL_IN);
    close(p[0]);

    test_check(pipe(p) == 0, "pipe");
    arm(p[1]);
    fill(p[1]);
    EXPECT_NONE("no room");
    drain(p[0]);
    EXPECT("room again", p[1], POLL_OUT);
    siginfo_t info;
    while (take(&info, 20) > 0)
        ;
    close(p[0]);
    EXPECT("the reader gone", p[1], POLL_OUT);
    close(p[1]);
}

static void test_terminal(void) {
    int master, slave;
    test_check(openpty(&master, &slave, NULL, NULL, NULL) == 0, "openpty: %s", strerror(errno));
    struct termios raw;
    tcgetattr(slave, &raw);
    cfmakeraw(&raw);
    tcsetattr(slave, TCSANOW, &raw);
    // With no owner given, whoever asks is one: nobody has it in the foreground.
    int on = 1;
    test_check(fcntl(slave, F_SETSIG, sig) == 0 && ioctl(slave, FIOASYNC, &on) == 0, "FIOASYNC on a terminal: %s", strerror(errno));
    test_check(fcntl(slave, F_GETOWN) == getpid(), "a terminal's owner: %d", fcntl(slave, F_GETOWN));
    put(master, "a");
    EXPECT("typed", slave, POLL_IN);
    drain(slave);
    arm(master);
    put(slave, "a");
    EXPECT("written", master, POLL_IN);
    close(slave);
    close(master);
    siginfo_t info;
    while (take(&info, 20) > 0)
        ;
}

static void test_inotify(void) {
    char dir[] = "/tmp/sigio.XXXXXX", file[64];
    test_check(mkdtemp(dir) != NULL, "mkdtemp");
    int in = inotify_init();
    inotify_add_watch(in, dir, IN_CREATE);
    arm(in);
    snprintf(file, sizeof(file), "%s/x", dir);
    close(open(file, O_CREAT | O_WRONLY, 0600));
    EXPECT("a file made", in, POLL_IN);
    close(in);
    unlink(file);
    rmdir(dir);
}

// Who is told.
static volatile int thread_tid, thread_got;
static void *thread(void *unused) {
    (void) unused;
    siginfo_t info;
    thread_tid = (int) syscall(SYS_gettid);
    thread_got = take(&info, 5000);
    return NULL;
}
static void test_owner(void) {
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    arm(sv[0]);
    pthread_t t;
    pthread_create(&t, NULL, thread, NULL);
    while (thread_tid == 0)
        usleep(1000);
    struct owner_ex owner = {OWNER_TID, thread_tid}, back = {-1, -1};
    test_check(fcntl(sv[0], F_SETOWN_EX, &owner) == 0, "F_SETOWN_EX: %s", strerror(errno));
    test_check(fcntl(sv[0], F_GETOWN_EX, &back) == 0 && back.type == OWNER_TID && back.pid == thread_tid,
            "F_GETOWN_EX: %d %d", back.type, back.pid);
    put(sv[1], "a");
    EXPECT_NONE("another thread's");
    pthread_join(t, NULL);
    test_check(thread_got == sig, "the thread's: %d", thread_got);

    // A process group, both of it.
    int go[2];
    pipe(go);
    pid_t child = fork();
    if (child == 0) {
        siginfo_t info;
        setpgid(0, 0);
        pid_t second = fork();
        if (second != 0)
            write(go[1], "x", 1);
        int got = take(&info, 5000), status = 0;
        if (second == 0)
            _exit(got != sig);
        waitpid(second, &status, 0);
        _exit(got != sig || status != 0);
    }
    char b;
    read(go[0], &b, 1);
    test_check(fcntl(sv[0], F_SETOWN, -child) == 0 && fcntl(sv[0], F_GETOWN) == -child, "F_SETOWN a group: %s", strerror(errno));
    usleep(100000);
    put(sv[1], "a");
    int status;
    waitpid(child, &status, 0);
    test_check(status == 0, "a process group: %#x", status);
    EXPECT_NONE("another group's");

    // One the setter may not signal.
    if (geteuid() == 0) {
        fcntl(sv[0], F_SETOWN, 0);
        pid_t other = fork();
        if (other == 0) {
            if (setresuid(1234, 1234, 1234) != 0)
                _exit(2);
            _exit(fcntl(sv[0], F_SETOWN, getppid()) != 0);
        }
        waitpid(other, &status, 0);
        test_check(status == 0, "F_SETOWN by another user: %#x", status);
        put(sv[1], "a");
        EXPECT_NONE("set by one who may not signal us");
    }

    // A signalfd says it too.
    fcntl(sv[0], F_SETOWN, getpid());
    int sfd = signalfd(-1, &all, SFD_NONBLOCK);
    put(sv[1], "a");
    struct pollfd wait = {.fd = sfd, .events = POLLIN};
    struct signalfd_siginfo said;
    memset(&said, 0, sizeof(said));
    test_check(poll(&wait, 1, 5000) == 1 && read(sfd, &said, sizeof(said)) == sizeof(said), "signalfd");
    test_check(said.ssi_signo == (unsigned) sig && said.ssi_code == POLL_IN && said.ssi_fd == sv[0] && said.ssi_band == 0x41 && said.ssi_pid == 0,
            "signalfd: signal %u code %d fd %d band %#x pid %u", said.ssi_signo, said.ssi_code, said.ssi_fd, said.ssi_band, said.ssi_pid);
    close(sfd);
    close(sv[0]);
    close(sv[1]);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    sig = SIGRTMIN + 3;
    sigemptyset(&all);
    sigaddset(&all, sig);
    sigaddset(&all, SIGIO);
    sigaddset(&all, SIGURG);
    sigprocmask(SIG_BLOCK, &all, NULL);
    alarm(120);
    test_plain();
    test_unix_socket();
    test_tcp();
    test_pipe();
    test_terminal();
    test_inotify();
    test_owner();
    return finish_suite("signal_driven_io");
}
