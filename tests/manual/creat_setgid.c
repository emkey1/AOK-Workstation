// A new file keeps the set-id bits it was made with, O_TRUNC or not.
//
// O_TRUNC takes them off a file that was there. AOK took them off one that creat()
// had just made, too, unless root did it.
//
// Build: gcc -O2 -o creat_setgid creat_setgid.c
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void expect(int line, int fd, mode_t want) {
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || (st.st_mode & 07777) != want) {
        printf("  FAIL: line %d: 0%o, not 0%o\n", line, fd < 0 ? 0 : st.st_mode & 07777, want);
        failures++;
    }
    close(fd);
}

int main(void) {
    alarm(60);
    const char *at[] = {"/tmp", "/dev/shm"};
    for (int i = 0; i < 2; i++) {
        char dir[64];
        snprintf(dir, sizeof(dir), "%s/csgXXXXXX", at[i]);
        if (mkdtemp(dir) == NULL)
            continue;
        chmod(dir, 0777);
        pid_t child = fork();
        if (child == 0) {
            if (geteuid() == 0 && (setgid(1234) != 0 || setuid(1234) != 0))
                _exit(1);
            if (chdir(dir) != 0)
                _exit(1);
            umask(0);
            expect(__LINE__, creat("a", 02777), 02777);
            expect(__LINE__, creat("b", 06755), 06755);
            expect(__LINE__, open("c", O_CREAT | O_RDWR, 06755), 06755);
            // It is there now.
            expect(__LINE__, creat("b", 06755), 0755);
            expect(__LINE__, open("c", O_RDWR), 06755);
            expect(__LINE__, open("c", O_RDWR | O_TRUNC), 0755);
            // Without group execute the bit is no set-id bit.
            expect(__LINE__, creat("d", 02644), 02644);
            expect(__LINE__, creat("d", 02644), 02644);
            fflush(stdout);
            _exit(failures != 0);
        }
        int status;
        waitpid(child, &status, 0);
        if (status != 0) {
            printf("  FAIL: in %s\n", at[i]);
            failures++;
        }
        for (char name[2] = "a"; name[0] <= 'd'; name[0]++) {
            char path[80];
            snprintf(path, sizeof(path), "%s/%s", dir, name);
            unlink(path);
        }
        rmdir(dir);
    }
    printf("creat_setgid: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
