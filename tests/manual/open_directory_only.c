// O_DIRECTORY opens a directory or nothing, and never waits.
//
// What is not a directory is ENOTDIR before anything else is looked at: its
// permissions, whether it is a link that O_NOFOLLOW would refuse, whether it can be
// opened at all. AOK found that out after the open. A FIFO's open waits for the
// other end, so removing a directory tree with a FIFO in it could stop for good:
// `rm -r` tries each name as a directory first.
//
// Build: gcc -O2 -o open_directory_only open_directory_only.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int failures;

// The errno of opening `name` this way, 0 if it opened; EINTR if it waited.
static int open_error(const char *name, int flags) {
    alarm(3);
    int fd = open(name, flags);
    int err = fd < 0 ? errno : 0;
    alarm(0);
    if (fd >= 0)
        close(fd);
    return err;
}

static void expect(const char *where, const char *name, int flags, const char *how, int want) {
    int got = open_error(name, flags);
    if (got == want)
        return;
    printf("  FAIL: %s: %s with %s: %s, not %s\n", where, name, how, strerror(got), strerror(want));
    failures++;
}

static void woke(int sig) { (void) sig; }

static void check_in(const char *parent) {
    char dir[256];
    snprintf(dir, sizeof(dir), "%s/open_directory_only.XXXXXX", parent);
    if (mkdtemp(dir) == NULL || chdir(dir) != 0) {
        printf("  (%s: %s, left out)\n", parent, strerror(errno));
        return;
    }
    if (mkfifo("fifo", 0666) != 0 || close(open("file", O_CREAT | O_WRONLY, 0)) != 0 || mkdir("dir", 0755) != 0 ||
            symlink("dir", "link") != 0 || symlink("fifo", "link-to-fifo") != 0) {
        printf("  FAIL: %s: making the files: %s\n", parent, strerror(errno));
        failures++;
    }
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "socket"};
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(sock, (struct sockaddr *) &addr, sizeof(addr)) != 0) {
        printf("  FAIL: %s: bind: %s\n", parent, strerror(errno));
        failures++;
    }

    static const char *const not_directories[] = {"fifo", "file", "socket", "link-to-fifo"};
    static const struct { int flags; const char *name; } ways[] = {
        {O_RDONLY | O_DIRECTORY, "O_DIRECTORY"},
        {O_RDONLY | O_DIRECTORY | O_NOFOLLOW, "O_DIRECTORY|O_NOFOLLOW"},
        {O_RDONLY | O_DIRECTORY | O_NONBLOCK, "O_DIRECTORY|O_NONBLOCK"},
        {O_WRONLY | O_DIRECTORY, "O_WRONLY|O_DIRECTORY"},
        {O_WRONLY | O_DIRECTORY | O_NONBLOCK, "O_WRONLY|O_DIRECTORY|O_NONBLOCK"},
        {O_PATH | O_DIRECTORY, "O_PATH|O_DIRECTORY"},
    };
    // The file has no permission bits, which only somebody else than root minds.
    for (unsigned f = 0; f < sizeof(not_directories) / sizeof(*not_directories); f++)
        for (unsigned w = 0; w < sizeof(ways) / sizeof(*ways); w++)
            expect(parent, not_directories[f], ways[w].flags, ways[w].name, ENOTDIR);
    expect(parent, "link", O_RDONLY | O_DIRECTORY | O_NOFOLLOW, "O_DIRECTORY|O_NOFOLLOW", ENOTDIR);
    expect(parent, "link", O_RDONLY | O_NOFOLLOW, "O_NOFOLLOW", ELOOP);
    expect(parent, "link", O_RDONLY | O_DIRECTORY, "O_DIRECTORY", 0);
    expect(parent, "dir", O_RDONLY | O_DIRECTORY | O_NOFOLLOW, "O_DIRECTORY|O_NOFOLLOW", 0);
    expect(parent, "dir", O_WRONLY | O_DIRECTORY, "O_WRONLY|O_DIRECTORY", EISDIR);
    expect(parent, "none", O_RDONLY | O_DIRECTORY, "O_DIRECTORY", ENOENT);
    // Without it the FIFO's open does wait: these would otherwise prove nothing.
    expect(parent, "fifo", O_RDONLY, "O_RDONLY", EINTR);

    close(sock);
    static const char *const names[] = {"fifo", "file", "socket", "link", "link-to-fifo"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(*names); i++)
        unlink(names[i]);
    rmdir("dir");
    if (chdir("/") == 0)
        rmdir(dir);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa = {.sa_handler = woke}; // no SA_RESTART: a wait ends with EINTR
    sigaction(SIGALRM, &sa, NULL);
    check_in("/var/tmp");
    check_in("/dev/shm");
    printf("open_directory_only: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
