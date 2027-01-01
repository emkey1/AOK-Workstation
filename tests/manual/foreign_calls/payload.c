// The programs seccomp_foreign.c starts under a filter written for another
// architecture: no libc, a few KiB each, one per architecture, kept built in
// tests/manual/seccomp_foreign_elf.h. make.sh builds them.
//
// Each makes the calls below as that architecture's own programs do -- x86's
// open and mkdir where arm64 has only openat and mkdirat -- with arguments the
// filter knows them by, and prints each call's name and result.
typedef long L;
#define AT_FDCWD -100L

#if defined(__x86_64__)
enum { WRITE = 1, EXIT = 60, GETPPID = 110, OPENAT = 257, SOCKET = 41, UNSHARE = 272,
    FCNTL = 72, PIPE = 22, FORK = 57, WAIT4 = 61, CLONE = 56 };
static L sc6(L n, L a, L b, L c, L d, L e, L f) {
    register L r10 __asm__("r10") = d, r8 __asm__("r8") = e, r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "+a"(n) : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
            : "rcx", "r11", "memory");
    return n;
}
#elif defined(__i386__)
enum { WRITE = 4, EXIT = 1, GETPPID = 64, OPENAT = 295, SOCKET = 359, UNSHARE = 310,
    FCNTL = 221, PIPE = 42, FORK = 2, WAIT4 = 114, CLONE = 120 };
static __attribute__((noinline)) L sc6(L n, L a, L b, L c, L d, L e, L f) {
    L v[7] = {n, a, b, c, d, e, f};
    L r;
    __asm__ volatile("push %%ebx; push %%ebp; mov 4(%%eax),%%ebx; mov 8(%%eax),%%ecx;"
            "mov 12(%%eax),%%edx; mov 16(%%eax),%%esi; mov 20(%%eax),%%edi;"
            "mov 24(%%eax),%%ebp; mov (%%eax),%%eax; int $0x80; pop %%ebp; pop %%ebx"
            : "=a"(r) : "a"(v) : "ecx", "edx", "esi", "edi", "memory");
    return r;
}
#elif defined(__aarch64__) || defined(__riscv)
enum { WRITE = 64, EXIT = 93, GETPPID = 173, OPENAT = 56, SOCKET = 198, UNSHARE = 97,
    FCNTL = 25, PIPE2 = 59, CLONE = 220, WAIT4 = 260 };
static L sc6(L n, L a, L b, L c, L d, L e, L f) {
# if defined(__aarch64__)
    register L nr __asm__("x8") = n, r0 __asm__("x0") = a, r1 __asm__("x1") = b,
        r2 __asm__("x2") = c, r3 __asm__("x3") = d, r4 __asm__("x4") = e, r5 __asm__("x5") = f;
    __asm__ volatile("svc 0"
# else
    register L nr __asm__("a7") = n, r0 __asm__("a0") = a, r1 __asm__("a1") = b,
        r2 __asm__("a2") = c, r3 __asm__("a3") = d, r4 __asm__("a4") = e, r5 __asm__("a5") = f;
    __asm__ volatile("ecall"
# endif
            : "+r"(r0) : "r"(nr), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5) : "memory");
    return r0;
}
#elif defined(__powerpc64__)
enum { WRITE = 4, EXIT = 1, GETPPID = 64, OPENAT = 286, SOCKET = 326, UNSHARE = 282,
    FCNTL = 55, PIPE = 42, FORK = 2, WAIT4 = 114, CLONE = 120 };
static L sc6(L n, L a, L b, L c, L d, L e, L f) {
    register L r0 __asm__("r0") = n, r3 __asm__("r3") = a, r4 __asm__("r4") = b, r5 __asm__("r5") = c,
        r6 __asm__("r6") = d, r7 __asm__("r7") = e, r8 __asm__("r8") = f;
    __asm__ volatile("sc; bns+ 1f; neg 3,3; 1:" : "+r"(r0), "+r"(r3), "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7), "+r"(r8)
            : : "r9", "r10", "r11", "r12", "cr0", "ctr", "xer", "memory");
    return r3;
}
#endif

// asm-generic's and x86's open flags; arm64 and powerpc have some elsewhere.
#if defined(__powerpc64__)
# define O_DIRECTORY 040000
# define O_NOFOLLOW 0100000
# define O_DIRECT 0400000
#elif defined(__aarch64__)
# define O_DIRECTORY 040000
# define O_NOFOLLOW 0100000
# define O_DIRECT 0200000
#else
# define O_DIRECTORY 0200000
# define O_NOFOLLOW 0400000
# define O_DIRECT 040000
#endif
#define O_APPEND 02000
// ioctl, and some of its requests, which powerpc numbers its own way.
#if defined(__powerpc64__)
enum { IOCTL = 54, TCGETS = 0x402c7413, TIOCGWINSZ = 0x40087468, BLKRRPART = 0x2000125f, TUNSETIFF = 0x800454ca };
#else
enum { TCGETS = 0x5401, TIOCGWINSZ = 0x5413, BLKRRPART = 0x125f, TUNSETIFF = 0x400454ca,
# if defined(__x86_64__)
    IOCTL = 16 };
# elif defined(__i386__)
    IOCTL = 54 };
# else
    IOCTL = 29 };
# endif
#endif
#define SIOCGIFHWADDR 0x8927

#define sc(n, a, b, c, d, e) sc6(n, (L) (a), (L) (b), (L) (c), (L) (d), (L) (e), 0)

static void say(const char *name, L v) {
    char out[80], digits[24];
    int n = 0, k = 0;
    while (name[n] != '\0') {
        out[n] = name[n];
        n++;
    }
    out[n++] = ' ';
    unsigned long u = v < 0 ? -(unsigned long) v : (unsigned long) v;
    if (v < 0)
        out[n++] = '-';
    do
        digits[k++] = (char) ('0' + u % 10);
    while ((u /= 10) != 0);
    while (k > 0)
        out[n++] = digits[--k];
    out[n++] = '\n';
    sc(WRITE, 1, out, n, 0, 0);
}

#define X "/nope/x"
#define Y "/nope/y"

__attribute__((used)) static void run(void) {
    static L buf[32];
    int fds[2] = {-1, -1};
    say("start", 0);
#if defined(__x86_64__) || defined(__i386__) || defined(__powerpc64__)
# if defined(__x86_64__)
#  define NR(amd64, i386, ppc64) amd64
# elif defined(__i386__)
#  define NR(amd64, i386, ppc64) i386
# else
#  define NR(amd64, i386, ppc64) ppc64
# endif
    say("open", sc(NR(2, 5, 5), X, O_DIRECTORY | O_NOFOLLOW | O_DIRECT, 0, 0, 0));
    say("creat", sc(NR(85, 8, 8), X, 01234, 0, 0, 0));
    say("mkdir", sc(NR(83, 39, 39), X, 01234, 0, 0, 0));
    say("rmdir", sc(NR(84, 40, 40), X, 0, 0, 0, 0));
    say("unlink", sc(NR(87, 10, 10), X, 0, 0, 0, 0));
    say("rename", sc(NR(82, 38, 38), X, Y, 0, 0, 0));
    say("link", sc(NR(86, 9, 9), X, Y, 0, 0, 0));
    say("symlink", sc(NR(88, 83, 83), X, Y, 0, 0, 0));
    say("readlink", sc(NR(89, 85, 85), X, buf, 77, 0, 0));
    say("chmod", sc(NR(90, 15, 15), X, 01234, 0, 0, 0));
    say("chown", sc(NR(92, 212, 181), X, 1234, 5678, 0, 0));
    say("lchown", sc(NR(94, 198, 16), X, 1235, 5678, 0, 0));
    say("access", sc(NR(21, 33, 33), X, 5, 0, 0, 0));
    say("mknod", sc(NR(133, 14, 14), X, 010644, 0, 0, 0));
    say("dup2", sc(NR(33, 63, 63), 1, 55, 0, 0, 0));
    say("epoll_wait", sc(NR(232, 256, 238), 99, buf, 1, 0, 0));
    say("getpgrp", sc(NR(111, 65, 65), 0, 0, 0, 0, 0) > 0);
    say("time", sc(NR(201, 13, 13), 0, 0, 0, 0, 0) != 0);
# if defined(__x86_64__)
    // ARCH_GET_FS: the processor's business, and no filter's.
    say("arch_prctl", sc(158, 0x1003, buf, 0, 0, 0));
    say("lseek", sc(8, 97, 0x123456789, 0, 0, 0));
# elif defined(__powerpc64__)
    say("lseek", sc(19, 97, 0x123456789, 0, 0, 0));
# else
    say("lseek", sc(140, 97, 1, 0x23456789, buf, 0));
    static const L args[3] = {40, 1, 0};
    say("socketcall", sc(102, 1, args, 0, 0, 0));
# endif
    say("pipe", sc(PIPE, fds, 0, 0, 0, 0));
    L child = sc(FORK, 0, 0, 0, 0, 0);
#else
    say("open", sc(OPENAT, AT_FDCWD, X, O_DIRECTORY | O_NOFOLLOW | O_DIRECT, 0, 0));
    say("creat", sc(OPENAT, AT_FDCWD, X, 01101, 01234, 0));
    say("mkdir", sc(34, AT_FDCWD, X, 01234, 0, 0));
    say("rmdir", sc(35, AT_FDCWD, X, 0x200, 0, 0));
    say("unlink", sc(35, AT_FDCWD, X, 0, 0, 0));
# if defined(__riscv)
    say("renameat2", sc(276, AT_FDCWD, X, AT_FDCWD, Y, 0));
# else
    say("rename", sc(38, AT_FDCWD, X, AT_FDCWD, Y, 0));
# endif
    say("link", sc(37, AT_FDCWD, X, AT_FDCWD, Y, 0));
    say("symlink", sc(36, X, AT_FDCWD, Y, 0, 0));
    say("readlink", sc(78, AT_FDCWD, X, buf, 77, 0));
    say("chmod", sc(53, AT_FDCWD, X, 01234, 0, 0));
    say("chown", sc(54, AT_FDCWD, X, 1234, 5678, 0));
    say("lchown", sc(54, AT_FDCWD, X, 1235, 5678, 0x100));
    say("access", sc(48, AT_FDCWD, X, 5, 0, 0));
    say("mknod", sc(33, AT_FDCWD, X, 010644, 0, 0));
    say("dup2", sc(24, 1, 55, 0, 0, 0));
    say("epoll_wait", sc(22, 99, buf, 1, 0, 0));
    say("lseek", sc(62, 97, 0x123456789, 0, 0, 0));
    say("pipe", sc(PIPE2, fds, 0, 0, 0, 0));
    L child = sc(CLONE, 17, 0, 0, 0, 0);
#endif
    if (child == 0)
        sc(EXIT, 7, 0, 0, 0, 0);
    int status = 0;
    sc(WAIT4, child, &status, 0, 0, 0);
    say("child", status >> 8);
    say("getppid", sc(GETPPID, 0, 0, 0, 0, 0));
    say("socket", sc(SOCKET, 40, 1, 0, 0, 0));
    say("tcgets", sc(IOCTL, 96, TCGETS, buf, 0, 0));
    say("winsize", sc(IOCTL, 96, TIOCGWINSZ, buf, 0, 0));
    say("blkrrpart", sc(IOCTL, 96, BLKRRPART, 0, 0, 0));
    say("tunsetiff", sc(IOCTL, 96, TUNSETIFF, buf, 0, 0));
    say("hwaddr", sc(IOCTL, 96, SIOCGIFHWADDR, buf, 0, 0));
    say("setfl", sc(FCNTL, 98, 4, O_DIRECT | O_APPEND, 0, 0));
    say("unshare", sc(UNSHARE, 0x10000000, 0, 0, 0, 0));
    say("unknown", sc(9999, 0, 0, 0, 0, 0));
    say("end", 0);
    sc(EXIT, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start: and $-16,%rsp\n call run\n");
#elif defined(__i386__)
__asm__(".globl _start\n_start: and $-16,%esp\n call run\n");
#elif defined(__aarch64__)
__asm__(".globl _start\n_start: bl run\n");
#elif defined(__powerpc64__)
__asm__(".globl _start\n_start: stdu 1,-64(1)\n bl 1f\n1: mflr 12\n addis 12,12,(run-1b)@ha\n"
        " addi 12,12,(run-1b)@l\n mtctr 12\n bctrl\n");
#else
__asm__(".globl _start\n_start: call run\n");
#endif
