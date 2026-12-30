// Gamepads that come and go, and one worked from two places at once.
//
// The app gives each controller connected to the device a pad: the first works
// event0, which is there from boot and which the on-screen pad works too, and
// the others get event1 to event3 while they are connected. /proc/ish/input
// does the same for the command-line build, as root (evdev_gamepad.c covers
// what one pad does). Checked here:
//
//  - `gamepad 2` makes event2 with its own name, node number and sysfs
//    entries, which are listed beside event0's though there is no event1;
//  - its events are its own: nothing of them reaches event0's readers;
//  - `unplug 2` takes it away: a blocked read and a poll end, with ENODEV and
//    POLLERR|POLLHUP, reads and ioctls are ENODEV, sysfs forgets it, opening
//    the node is ENODEV;
//  - plugged in again it is at rest, a new reader gets its events, and the
//    descriptor from before stays dead and closes harmlessly;
//  - two sources on one pad: a button both hold is up when both let go, the
//    stick is where the one pushing further has it, a trigger is the fuller.
//
// Run as root. Not a Linux test: /proc/ish is AOK's.
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include "test_common.h"

static int ish_input(const char *cmd) {
    int fd = open("/proc/ish/input", O_WRONLY);
    if (fd < 0)
        return -errno;
    ssize_t n = write(fd, cmd, strlen(cmd));
    int err = n < 0 ? errno : 0;
    close(fd);
    return -err;
}

static void feed(const char *source, int pad, int type, int code, int value) {
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "%s %d %d %d %d\n", source, pad, type, code, value);
    int err = ish_input(cmd);
    test_check(err == 0, "/proc/ish/input takes \"%s\": %s", cmd, strerror(-err));
}

static int drain(int fd, struct input_event *evs, int max) {
    ssize_t n = read(fd, evs, sizeof(*evs) * max);
    return n < 0 ? -errno : (int) (n / sizeof(*evs));
}

static int axis(int fd, int code) {
    struct input_absinfo abs = {0};
    test_check(ioctl(fd, EVIOCGABS(code), &abs) == 0, "EVIOCGABS(%d): %s", code, strerror(errno));
    return abs.value;
}

static int key(int fd, int code) {
    unsigned char keys[(KEY_MAX + 8) / 8] = {0};
    test_check(ioctl(fd, EVIOCGKEY(sizeof(keys)), keys) > 0, "EVIOCGKEY: %s", strerror(errno));
    return (keys[code / 8] >> (code % 8)) & 1;
}

static void read_file(const char *path, char *buf, size_t size) {
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? 0 : read(fd, buf, size - 1);
    if (fd >= 0)
        close(fd);
    buf[n > 0 ? n : 0] = '\0';
}

static void check_file(const char *path, const char *want) {
    char got[512];
    read_file(path, got, sizeof(got));
    test_check(strcmp(got, want) == 0, "%s reads \"%s\", want \"%s\"", path, got, want);
}

static int listed(const char *dir, const char *name) {
    DIR *d = opendir(dir);
    int found = 0;
    for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;)
        found += strcmp(e->d_name, name) == 0;
    if (d != NULL)
        closedir(d);
    return found;
}

struct waiter {
    int fd;
    int result;
};
static void *blocked_read(void *arg) {
    struct waiter *w = arg;
    struct input_event ev[4];
    ssize_t n = read(w->fd, ev, sizeof(ev));
    w->result = n < 0 ? -errno : (int) n;
    return NULL;
}
static void *blocked_poll(void *arg) {
    struct waiter *w = arg;
    struct pollfd p = {.fd = w->fd, .events = POLLIN};
    int n = poll(&p, 1, 10000);
    w->result = n == 1 ? p.revents : -1;
    return NULL;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (geteuid() != 0) {
        printf("evdev_hotplug: SKIP (needs root)\n");
        return 0;
    }
    alarm(60);
    struct input_event evs[32];
    char node0[64], node2[64], buf[512];
    snprintf(node0, sizeof(node0), "/tmp/evdev-hotplug0-%d", getpid());
    snprintf(node2, sizeof(node2), "/tmp/evdev-hotplug2-%d", getpid());
    unlink(node0);
    unlink(node2);
    test_check(mknod(node0, S_IFCHR | 0600, makedev(13, 64)) == 0, "mknod 13:64: %s", strerror(errno));
    test_check(mknod(node2, S_IFCHR | 0600, makedev(13, 66)) == 0, "mknod 13:66: %s", strerror(errno));
    int fd = -1, fd0 = -1, again = -1;

    // ---- plugging in ----
    test_check(ish_input("gamepad 0\n") == 0, "gamepad 0");
    ish_input("unplug 2\n");
    test_check(open(node2, O_RDONLY) < 0 && errno == ENODEV, "with no pad 2, 13:66 is ENODEV (%s)", strerror(errno));
    test_check(ish_input("unplug 2\n") == -ENODEV, "unplugging what is not there is ENODEV");
    test_check(ish_input("gamepad 9\n") == -EINVAL, "there is no pad 9");
    if (!test_check(ish_input("gamepad 2\n") == 0, "gamepad 2"))
        goto out;
    fd0 = open(node0, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    fd = open(node2, O_RDONLY | O_CLOEXEC);
    if (!test_check(fd >= 0 && fd0 >= 0, "open both: %s", strerror(errno)))
        goto out;
    char name[128] = {0};
    ioctl(fd, EVIOCGNAME(sizeof(name)), name);
    test_check(strcmp(name, "AOK-Workstation Virtual Gamepad 3") == 0, "pad 2 is the third player's: \"%s\"", name);
    check_file("/sys/class/input/input2/name", "AOK-Workstation Virtual Gamepad 3\n");
    check_file("/sys/class/input/event2/dev", "13:66\n");
    check_file("/sys/dev/char/13:66/device/phys", "aok-gamepad/input2\n");
    check_file("/sys/class/input/input0/name", "AOK-Workstation Virtual Gamepad\n");
    test_check(listed("/sys/class/input", "event0") == 1 && listed("/sys/class/input", "event2") == 1 &&
               listed("/sys/class/input", "input2") == 1 && listed("/sys/class/input", "event1") == 0,
               "/sys/class/input lists pads 0 and 2 and no pad 1");
    test_check(listed("/sys/devices/virtual/input/input2", "event2") == 1 &&
               listed("/sys/devices/virtual/input/input2", "event0") == 0 &&
               access("/sys/devices/virtual/input/input2/event0", F_OK) < 0, "input2 holds event2 alone");
    test_check(realpath("/sys/class/input/event2/device", buf) != NULL &&
               strcmp(buf, "/sys/devices/virtual/input/input2") == 0, "event2's device is input2: %s", buf);
    int dir = open("/sys/class/input/input2", O_RDONLY | O_DIRECTORY);
    char self[64];
    snprintf(self, sizeof(self), "/proc/self/fd/%d", dir);
    ssize_t len = readlink(self, buf, sizeof(buf) - 1);
    buf[len > 0 ? len : 0] = '\0';
    test_check(strcmp(buf, "/sys/devices/virtual/input/input2") == 0, "an open input2 knows its path: %s", buf);
    close(dir);
    read_file("/sys/class/input/input2/uevent", buf, sizeof(buf));
    test_check(strstr(buf, "MODALIAS=input:") != NULL && buf[strlen(buf) - 1] == '\n' && strstr(buf, "fw\n") != NULL,
               "input2's uevent is whole: \"%s\"", buf);
    read_file("/proc/ish/input", buf, sizeof(buf));
    test_check(strstr(buf, "event2 AOK-Workstation Virtual Gamepad 3\n") != NULL, "/proc/ish/input lists it: %s", buf);

    // ---- its events are its own ----
    while (drain(fd0, evs, 32) > 0)
        ;
    feed("controller", 2, EV_KEY, BTN_START, 1);
    feed("controller", 2, EV_SYN, SYN_REPORT, 0);
    int n = drain(fd, evs, 32);
    test_check(n == 2 && evs[0].code == BTN_START && evs[0].value == 1, "event2 gets its Start (%d events)", n);
    n = drain(fd0, evs, 32);
    test_check(n == -EAGAIN, "event0 gets nothing of it (%d)", n);

    // ---- pulling it out ----
    int pfd = open(node2, O_RDONLY | O_CLOEXEC);
    struct waiter r = {fd, 0}, p = {pfd, 0};
    pthread_t rt, pt;
    pthread_create(&rt, NULL, blocked_read, &r);
    pthread_create(&pt, NULL, blocked_poll, &p);
    usleep(300 * 1000);
    test_check(ish_input("unplug 2\n") == 0, "unplug 2");
    pthread_join(rt, NULL);
    pthread_join(pt, NULL);
    test_check(r.result == -ENODEV, "a blocked read ends with ENODEV (%d)", r.result);
    test_check(p.result > 0 && (p.result & (POLLERR | POLLHUP)) == (POLLERR | POLLHUP),
               "a poll ends with POLLERR|POLLHUP (%#x)", p.result);
    test_check(drain(fd, evs, 32) == -ENODEV, "a later read is ENODEV");
    test_check(ioctl(fd, EVIOCGNAME(sizeof(name)), name) < 0 && errno == ENODEV, "an ioctl is ENODEV");
    test_check(access("/sys/class/input/event2", F_OK) < 0 && access("/sys/dev/char/13:66", F_OK) < 0 &&
               access("/sys/devices/virtual/input/input2", F_OK) < 0 &&
               listed("/sys/class/input", "event2") == 0, "sysfs has forgotten it");
    test_check(open(node2, O_RDONLY) < 0 && errno == ENODEV, "its node opens no more (%s)", strerror(errno));

    // ---- and in again ----
    test_check(ish_input("gamepad 2\n") == 0, "gamepad 2 again");
    again = open(node2, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    test_check(again >= 0 && key(again, BTN_START) == 0, "Start, held when it went, is up");
    test_check(drain(fd, evs, 32) == -ENODEV, "the old descriptor stays dead");
    close(fd);
    close(pfd);
    fd = -1;
    feed("controller", 2, EV_ABS, ABS_HAT0X, -1);
    feed("controller", 2, EV_SYN, SYN_REPORT, 0);
    n = drain(again, evs, 32);
    test_check(n == 2 && evs[0].code == ABS_HAT0X && evs[0].value == -1, "a new reader gets its events (%d)", n);
    test_check(ish_input("unplug 2\n") == 0, "unplug 2, to end");

    // ---- one pad, two sources ----
    feed("emit", 0, EV_KEY, BTN_SOUTH, 1);
    feed("emit", 0, EV_SYN, SYN_REPORT, 0);
    feed("controller", 0, EV_KEY, BTN_SOUTH, 1);
    feed("controller", 0, EV_SYN, SYN_REPORT, 0);
    n = drain(fd0, evs, 32);
    test_check(n == 2, "a button both hold goes down once (%d events)", n);
    feed("emit", 0, EV_KEY, BTN_SOUTH, 0);
    feed("emit", 0, EV_SYN, SYN_REPORT, 0);
    test_check(drain(fd0, evs, 32) == -EAGAIN && key(fd0, BTN_SOUTH) == 1, "and stays down while one still does");
    feed("controller", 0, EV_KEY, BTN_SOUTH, 0);
    feed("controller", 0, EV_SYN, SYN_REPORT, 0);
    test_check(drain(fd0, evs, 32) == 2 && key(fd0, BTN_SOUTH) == 0, "until neither does");

    feed("emit", 0, EV_ABS, ABS_X, 9000);
    feed("emit", 0, EV_ABS, ABS_Y, -9000);
    feed("emit", 0, EV_SYN, SYN_REPORT, 0);
    feed("controller", 0, EV_ABS, ABS_X, -20000);
    feed("controller", 0, EV_SYN, SYN_REPORT, 0);
    test_check(axis(fd0, ABS_X) == -20000 && axis(fd0, ABS_Y) == 0,
               "the stick pushed further has it, both axes: %d,%d", axis(fd0, ABS_X), axis(fd0, ABS_Y));
    feed("controller", 0, EV_ABS, ABS_X, 0);
    feed("controller", 0, EV_SYN, SYN_REPORT, 0);
    test_check(axis(fd0, ABS_X) == 9000 && axis(fd0, ABS_Y) == -9000,
               "let go, the other has it again: %d,%d", axis(fd0, ABS_X), axis(fd0, ABS_Y));
    feed("emit", 0, EV_ABS, ABS_X, 0);
    feed("emit", 0, EV_ABS, ABS_Y, 0);
    feed("emit", 0, EV_ABS, ABS_RZ, 60);
    feed("emit", 0, EV_SYN, SYN_REPORT, 0);
    feed("controller", 0, EV_ABS, ABS_RZ, 200);
    feed("controller", 0, EV_SYN, SYN_REPORT, 0);
    test_check(axis(fd0, ABS_RZ) == 200, "a trigger is the fuller one: %d", axis(fd0, ABS_RZ));
    feed("controller", 0, EV_ABS, ABS_RZ, 0);
    feed("controller", 0, EV_SYN, SYN_REPORT, 0);
    feed("emit", 0, EV_ABS, ABS_RZ, 0);
    feed("emit", 0, EV_SYN, SYN_REPORT, 0);
    test_check(axis(fd0, ABS_RZ) == 0 && axis(fd0, ABS_X) == 0, "and the pad is at rest at the end");

out:
    if (again >= 0)
        close(again);
    if (fd >= 0)
        close(fd);
    if (fd0 >= 0)
        close(fd0);
    unlink(node0);
    unlink(node2);
    printf("evdev_hotplug: %s\n", failures_total ? "FAIL" : "PASS");
    return failures_total != 0;
}
