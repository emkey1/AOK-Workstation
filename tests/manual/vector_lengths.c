// The lengths and the count of a vector are looked at before anything is moved.
//
// A length below zero, in any place, is EINVAL for the whole call; AOK read or
// wrote as though it were a very big one. More than 1024 pieces is EINVAL for a
// file and EMSGSIZE for a message. process_vm_readv looks at its lists before it
// looks for the process.
//
// Build: gcc -O2 -o vector_lengths vector_lengths.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static int failures;

static void expect(int line, const char *what, long r, int err, long want) {
    long got = r < 0 ? -err : r;
    if (got == want)
        return;
    printf("  FAIL: line %d: %s: %ld, not %ld\n", line, what, got, want);
    failures++;
}
#define E(call, want) do { errno = 0; long r_ = (call); int e_ = errno; expect(__LINE__, #call, r_, e_, want); } while (0)

int main(void) {
    alarm(60);
    char name[] = "/tmp/vecXXXXXX", b[64];
    int f = mkstemp(name), wr = open(name, O_WRONLY), dir = open("/tmp", O_RDONLY), ends[2], p[2];
    unlink(name);
    if (write(f, "test", 4) != 4 || socketpair(AF_UNIX, SOCK_STREAM, 0, ends) != 0 || pipe(p) != 0)
        return 1;
    size_t most = SSIZE_MAX;
    struct iovec neg = {b, (size_t) -1}, big = {b, most}, four = {b, 4};
    struct iovec late[3] = {four, four, neg}, one[1] = {neg}, large[2] = {big, {b, 0}};
    struct iovec bad_then_neg[2] = {{(void *) 16, 4}, neg};
    static struct iovec many[1025];
    for (int i = 0; i < 1025; i++)
        many[i] = (struct iovec) {b, 0};

    lseek(f, 0, SEEK_SET);
    E(readv(f, one, 1), -EINVAL);
    E(readv(f, late, 3), -EINVAL);
    E(readv(f, bad_then_neg, 2), -EINVAL);
    E(lseek(f, 0, SEEK_CUR), 0);
    E(writev(f, one, 1), -EINVAL);
    E(writev(f, late, 3), -EINVAL);
    E(preadv(f, late, 3, 0), -EINVAL);
    E(pwritev(f, late, 3, 0), -EINVAL);
    E(preadv(f, &four, 1, -1), -EINVAL);
    E(pwritev(f, &four, 1, -1), -EINVAL);
    E(lseek(f, 0, SEEK_END), 4);
    lseek(f, 0, SEEK_SET);
    // The most a length can say is only a lot.
    E(readv(f, large, 1), 4);
    E(readv(f, many, 1024), 0);
    E(readv(f, many, 1025), -EINVAL);
    E(readv(f, many, INT_MIN), -EINVAL);
    E(writev(f, many, 1025), -EINVAL);
    E(readv(f, NULL, 0), 0);
    // The descriptor first.
    E(readv(-1, one, 1), -EBADF);
    E(readv(wr, one, 1), -EBADF);
    E(preadv(-1, one, 1, 0), -EBADF);
    E(readv(dir, one, 1), -EINVAL);
    E(readv(dir, &four, 1), -EISDIR);
    E(vmsplice(p[1], late, 3, 0), -EINVAL);

    struct msghdr m = {.msg_iov = late, .msg_iovlen = 3};
    E(sendmsg(ends[0], &m, 0), -EINVAL);
    E(recvmsg(ends[1], &m, MSG_DONTWAIT), -EINVAL);
    m = (struct msghdr) {.msg_iov = many, .msg_iovlen = 1025};
    E(sendmsg(ends[0], &m, 0), -EMSGSIZE);
    E(recvmsg(ends[1], &m, MSG_DONTWAIT), -EMSGSIZE);
    m.msg_iovlen = (size_t) -1;
    E(sendmsg(ends[0], &m, 0), -EMSGSIZE);
    E(recvmsg(ends[1], &m, MSG_DONTWAIT), -EMSGSIZE);

    // No process has this number: Linux's most is 4194304.
    pid_t none = 0x7ffffff0;
    struct iovec nothing = {b, 0}, here = {b + 32, 4};
    E(process_vm_readv(none, &four, 1, &here, 1, 0), -ESRCH);
    E(process_vm_readv(none, late, 3, &here, 1, 0), -EINVAL);
    E(process_vm_readv(none, &four, 1, late, 3, 0), -EINVAL);
    E(process_vm_readv(none, &nothing, 1, &here, 1, 0), 0);
    E(process_vm_readv(none, &nothing, 1, late, 3, 0), 0);
    E(process_vm_readv(none, &four, 1, &nothing, 1, 0), 0);
    E(process_vm_readv(none, &four, 1, many, 1025, 0), -EINVAL);
    E(process_vm_readv(none, &four, 1, (void *) 16, 1, 0), -EFAULT);
    E(process_vm_writev(none, &four, 1, late, 3, 0), -EINVAL);
    E(process_vm_readv(getpid(), &four, 1, &here, 1, 0), 4);

    printf("vector_lengths: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
