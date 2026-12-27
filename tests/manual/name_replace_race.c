// A name that is always there is always found, whole: processes look a file up
// while others replace it by rename, and none may miss it, or be told of one
// file's inode with another's size, owner or mode through one descriptor.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { LOOKERS = 5 };

struct shared {
    volatile int stop;
    volatile long looks, bad;
    char what[200];
} *all;

static void bad(const char *what, long a, long b) {
    if (__sync_fetch_and_add(&all->bad, 1) == 0)
        snprintf(all->what, sizeof(all->what), "%s (%ld, %ld)", what, a, b);
}

// Files of an odd number are 0600 and 1 byte, of an even one 0644 and 2 bytes.
static void replace(int who) {
    char tmp[32], link[32];
    snprintf(tmp, sizeof(tmp), "tmp%d", who);
    snprintf(link, sizeof(link), "ltmp%d", who);
    for (unsigned n = who; !all->stop; n++) {
        int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY, n % 2 ? 0600 : 0644);
        if (fd < 0) {
            bad("create", errno, 0);
            break;
        }
        if (write(fd, "xx", n % 2 ? 1 : 2) < 0)
            bad("write", errno, 0);
        close(fd);
        if (rename(tmp, "name") < 0)
            bad("rename", errno, 0);
        if (symlink(n % 2 ? "one" : "three", link) < 0 || rename(link, "link") < 0)
            bad("symlink", errno, 0);
    }
}

static void look(int who) {
    for (unsigned n = who; !all->stop; n++) {
        struct stat st;
        char text[16];
        switch (n % 5) {
        case 0:
            if (stat("name", &st) < 0)
                bad("stat misses a name that is always there", errno, 0);
            break;
        case 1:
            if (access("name", R_OK) < 0)
                bad("access misses a name that is always there", errno, 0);
            break;
        case 2: {
            int fd = open("name", O_RDONLY);
            if (fd < 0) {
                bad("open misses a name that is always there", errno, 0);
                break;
            }
            if (fstat(fd, &st) < 0)
                bad("fstat", errno, 0);
            else if (st.st_size != ((st.st_mode & 0777) == 0600 ? 1 : 2))
                bad("fstat gives one file's mode with another's size", st.st_mode & 0777, (long) st.st_size);
            close(fd);
            break;
        }
        case 3: {
            ssize_t len = readlink("link", text, sizeof(text));
            if (len < 0)
                bad("readlink misses a name that is always there", errno, 0);
            else if (len != 3 && len != 5)
                bad("readlink's length", len, 0);
            break;
        }
        case 4:
            if (lstat("link", &st) < 0)
                bad("lstat misses a name that is always there", errno, 0);
            else if (!S_ISLNK(st.st_mode))
                bad("lstat of the link says it is something else", st.st_mode, 0);
            break;
        }
        __sync_fetch_and_add(&all->looks, 1);
    }
}

int main(int argc, char **argv) {
    double seconds = argc > 1 ? atof(argv[1]) : 3;
    char dir[] = "/tmp/name_replace.XXXXXX";
    all = mmap(NULL, sizeof(*all), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (all == MAP_FAILED || mkdtemp(dir) == NULL || chdir(dir) < 0) {
        printf("name_replace_race: FAIL setup: %s\n", strerror(errno));
        return 1;
    }
    umask(0);
    int fd = open("name", O_CREAT | O_WRONLY, 0600);
    if (fd < 0 || write(fd, "x", 1) != 1 || close(fd) < 0 || symlink("one", "link") < 0) {
        printf("name_replace_race: FAIL setup: %s\n", strerror(errno));
        return 1;
    }
    pid_t kids[LOOKERS + 2];
    for (int i = 0; i < LOOKERS + 2; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            if (i < 2)
                replace(i);
            else
                look(i);
            _exit(0);
        }
        if (kids[i] < 0)
            bad("fork", errno, 0);
    }
    usleep((useconds_t) (seconds * 1e6));
    all->stop = 1;
    int broken = 0;
    for (int i = 0; i < LOOKERS + 2; i++) {
        int status = 0;
        if (kids[i] > 0 && (waitpid(kids[i], &status, 0) < 0 || status != 0))
            broken++;
    }
    const char *names[] = {"name", "link", "tmp0", "tmp1", "ltmp0", "ltmp1"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        unlink(names[i]);
    if (chdir("/") < 0 || rmdir(dir) < 0)
        bad("the directory is not empty at the end", errno, 0);
    printf("%ld looks\n", all->looks);
    if (all->bad || broken || all->looks == 0) {
        printf("name_replace_race: FAIL %ld times, first: %s; %d ended badly\n", all->bad, all->what, broken);
        return 1;
    }
    printf("name_replace_race: PASS\n");
    return 0;
}
