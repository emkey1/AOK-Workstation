// checkpoint_fifo.c -- named FIFOs across a checkpoint. Driven by
// checkpoint_fifo.sh, which runs it with a tmpfs on /run, as on device.
//
// A named FIFO had no restore rule. With no host descriptor behind it, it had
// real_fd 0 and came back as a copy of the standard input -- sysvinit's
// /run/initctl became /dev/null. Once the standard-stream rule was made exact,
// it was refused instead, and every suspend of a sysvinit guest failed.
//
// Checked after the restore:
//   INITCTL  an O_RDWR|O_NONBLOCK holder, the way init keeps /run/initctl:
//            same flags, and bytes still round-trip through it.
//   BUFFER   bytes written before the checkpoint and not yet read are there.
//   JOIN     the writer and the reader, separate opens, still share one FIFO.
//   EPIPE    the writer is restored BEFORE its reader, so its reopen had to be
//            deferred (O_WRONLY|O_NONBLOCK with no reader is ENXIO). Once the
//            reader has gone its next write must fail EPIPE -- if the deferral
//            left it attached read-write, its own phantom read end would
//            swallow the write instead.
//   TEE      what tee(2) has duplicated is still in the pipe it came from: all of it is
//            there, in order, in an unnamed pipe and in a FIFO.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void check(const char *what, int ok, const char *detail) {
    printf("%s %s: %s\n", ok ? "OK" : "FAIL", what, detail);
    fflush(stdout);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    unlink("/run/ckinitctl");
    unlink("/run/ckfifo");
    mkfifo("/run/ckinitctl", 0600);
    mkfifo("/run/ckfifo", 0600);
    unlink("/run/cktee");
    mkfifo("/run/cktee", 0600);
    int ictl = open("/run/ckinitctl", O_RDWR | O_NONBLOCK);
    // One that checkpoint_fifo.sh removes once the session is saved, and one that has
    // no name by then.
    int lost[2][2];
    static const char *const lost_names[] = {"/tmp/ckgone", "/run/cknameless"};
    for (int i = 0; i < 2; i++) {
        unlink(lost_names[i]);
        mkfifo(lost_names[i], 0600);
        lost[i][0] = open(lost_names[i], O_RDONLY | O_NONBLOCK);
        lost[i][1] = open(lost_names[i], O_WRONLY);
        write(lost[i][1], "kept|", 5);
    }
    unlink(lost_names[1]);

    int ready[2];
    pipe(ready);
    pid_t child = fork();
    if (child == 0) {
        int rfd = open("/run/ckfifo", O_RDONLY);        // waits for the writer
        write(ready[1], "r", 1);
        for (int i = 0; i < 8; i++) sleep(1);           // checkpoint in here
        char buf[64] = {0};
        size_t got = 0;
        for (int i = 0; i < 40 && got < 13; i++) {       // "before|after|"
            ssize_t n = read(rfd, buf + got, sizeof(buf) - 1 - got);
            if (n > 0) got += (size_t) n;
            else usleep(50000);
        }
        printf("CHILD-READ=[%s]\n", buf);
        fflush(stdout);
        _exit(0);                                       // the reader goes
    }
    int wfd = open("/run/ckfifo", O_WRONLY);            // blocking, like most
    char c;
    read(ready[0], &c, 1);
    write(wfd, "before|", 7);
    int src[2], copy[2];
    pipe(src);
    pipe(copy);
    int tfifo = open("/run/cktee", O_RDWR | O_NONBLOCK);
    write(src[1], "front|back", 10);
    long teed = syscall(SYS_tee, src[0], copy[1], 6L, 0);
    write(tfifo, "named|fifo", 10);
    teed += syscall(SYS_tee, tfifo, copy[1], 6L, 0);
    for (int i = 0; i < 6; i++) sleep(1);               // checkpoint in here

    char d[128];
    // INITCTL
    int fl = fcntl(ictl, F_GETFL);
    int wr = (int) write(ictl, "ping", 4);
    char ib[8] = {0};
    int rd = (int) read(ictl, ib, sizeof(ib) - 1);
    snprintf(d, sizeof(d), "rdwr=%d nonblock=%d wrote=%d read=%d [%s]",
             (fl & O_ACCMODE) == O_RDWR, (fl & O_NONBLOCK) != 0, wr, rd, ib);
    check("INITCTL", (fl & O_ACCMODE) == O_RDWR && (fl & O_NONBLOCK) &&
                     wr == 4 && rd == 4 && strcmp(ib, "ping") == 0, d);

    // GONE, NAMELESS
    for (int i = 0; i < 2; i++) {
        char lb[32] = {0};
        write(lost[i][1], "more", 4);
        ssize_t got = read(lost[i][0], lb, sizeof(lb) - 1);
        ssize_t then = read(lost[i][0], d, sizeof(d));
        int empty = then == -1 && errno == EAGAIN;
        snprintf(d, sizeof(d), "read=%zd [%s] then empty=%d", got, lb, empty);
        check(i == 0 ? "GONE" : "NAMELESS", strcmp(lb, "kept|more") == 0 && empty, d);
    }

    // TEE
    char sb[32] = {0}, cb[32] = {0}, nb[32] = {0};
    write(src[1], "|more", 5);
    read(src[0], sb, sizeof(sb) - 1);
    read(copy[0], cb, sizeof(cb) - 1);
    read(tfifo, nb, sizeof(nb) - 1);
    snprintf(d, sizeof(d), "teed=%ld source=[%s] copy=[%s] fifo=[%s]", teed, sb, cb, nb);
    check("TEE", teed == 12 && strcmp(sb, "front|back|more") == 0 &&
                 strcmp(cb, "front|named|") == 0 && strcmp(nb, "named|fifo") == 0, d);

    // The writer's own flags: write-only and blocking, as it was opened.
    fl = fcntl(wfd, F_GETFL);
    snprintf(d, sizeof(d), "wronly=%d nonblock=%d", (fl & O_ACCMODE) == O_WRONLY,
             (fl & O_NONBLOCK) != 0);
    check("WRITER-FLAGS", (fl & O_ACCMODE) == O_WRONLY && !(fl & O_NONBLOCK), d);

    // JOIN: this reaches the child through the FIFO both reopened by path.
    write(wfd, "after|", 6);
    int st = 0;
    waitpid(child, &st, 0);

    // EPIPE: the reader is gone now.
    errno = 0;
    ssize_t n = write(wfd, "late", 4);
    snprintf(d, sizeof(d), "write=%zd errno=%d (EPIPE=%d)", n, errno, EPIPE);
    check("EPIPE", n == -1 && errno == EPIPE, d);
    return 0;
}
