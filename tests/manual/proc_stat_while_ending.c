// A process on its way out is still there to be read about.
//
// Its parent has not waited for it, so /proc/PID/stat, statm, status and comm say
// what they can, all the way to state Z. On AOK they were ESRCH from the start of
// its exit until it was a zombie, which with a large address space to give back is
// long enough to meet: whoever watched for the Z took the process for gone.
//
// Build: gcc -O2 -o proc_stat_while_ending proc_stat_while_ending.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define SIZE (64 << 20)

int main(void) {
    static const char *const names[] = {"stat", "statm", "status", "comm"};
    int failures = 0;
    long reads = 0;
    alarm(100);
    for (int round = 0; round < 12; round++) {
        int go[2];
        if (pipe(go) != 0)
            return 1;
        pid_t child = fork();
        if (child == 0) {
            char *p = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED)
                _exit(1);
            for (size_t i = 0; i < SIZE; i += 4096)
                p[i] = 1;
            if (write(go[1], "x", 1) != 1)
                _exit(1);
            _exit(0);
        }
        char buf[4096], path[64], state = 0;
        if (read(go[0], buf, 1) != 1)
            return 1;
        while (state != 'Z' && failures < 10) {
            for (int i = 0; i < 4; i++) {
                snprintf(path, sizeof(path), "/proc/%d/%s", child, names[i]);
                int fd = open(path, O_RDONLY);
                ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
                reads++;
                if (n <= 0) {
                    printf("  FAIL: round %d: %s: %s\n", round, path, n < 0 ? strerror(errno) : "empty");
                    failures++;
                } else if (i == 0) {
                    buf[n] = '\0';
                    char *end = strrchr(buf, ')');
                    state = end != NULL ? end[2] : 0;
                }
                if (fd >= 0)
                    close(fd);
            }
        }
        waitpid(child, NULL, 0);
        close(go[0]);
        close(go[1]);
    }
    printf("proc_stat_while_ending: %s (%ld reads)\n", failures ? "FAIL" : "PASS", reads);
    return failures != 0;
}
