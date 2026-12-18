// The virtual gamepad as an evdev device: /dev/input/event0 (13:64) and its
// /sys/class/input description, as a game finds and reads it.
//
// The app registers the gamepad at boot and feeds it from the on-screen pad;
// /proc/ish/input does the same for the command-line build, as root: `gamepad`
// registers it, `emit TYPE CODE VALUE` sends one event. Checked here:
//
//  - the identity ioctls: EVIOCGVERSION, EVIOCGID, EVIOCGNAME's length, the
//    EVIOCGBIT maps and EVIOCGABS ranges an Xbox-style pad has;
//  - events read back as the guest's own struct input_event (its headers say
//    how big that is: 24 bytes, or 16 on i386), whole packets only, a
//    repeated value filtered out, an empty packet never reported;
//  - EVIOCGKEY/EVIOCGABS tracking the state, poll, a blocked read woken by a
//    later event, two readers each getting every event, EVIOCGRAB keeping
//    them to one, EVIOCSCLOCKID moving the timestamps to CLOCK_MONOTONIC;
//  - sysfs: the class links, dev, name, and the capability bitmaps in the
//    exact form Linux's xpad pad shows (SDL decides "joystick" from those).
//
// Run as root; the device state is put back at the end, since it outlives the
// test. Not a Linux test: /proc/ish is AOK's.
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include "test_common.h"

static char node[64];

static int ish_input(const char *cmd) {
    int fd = open("/proc/ish/input", O_WRONLY);
    if (fd < 0)
        return -errno;
    ssize_t n = write(fd, cmd, strlen(cmd));
    int err = n < 0 ? errno : 0;
    close(fd);
    return n < 0 ? -err : 0;
}

static void emit(int type, int code, int value) {
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "emit %d %d %d\n", type, code, value);
    int err = ish_input(cmd);
    if (err != 0)
        test_check(0, "/proc/ish/input takes \"%s\": %s", cmd, strerror(-err));
}

static int bit(const unsigned char *bits, int n) {
    return (bits[n / 8] >> (n % 8)) & 1;
}

static int open_pad(int flags) {
    return open(node, flags | O_CLOEXEC);
}

// Reads what is ready without blocking: the number of events, or -errno.
static int drain(int fd, struct input_event *evs, int max) {
    ssize_t n = read(fd, evs, sizeof(*evs) * max);
    if (n < 0)
        return -errno;
    test_check(n % sizeof(*evs) == 0, "a read returns whole events (%zd bytes, event %zu)",
               n, sizeof(*evs));
    return (int) (n / sizeof(*evs));
}

static size_t read_file(const char *path, char *buf, size_t size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buf, size - 1);
    close(fd);
    buf[n > 0 ? n : 0] = '\0';
    return n > 0 ? (size_t) n : 0;
}

static void check_file(const char *path, const char *want) {
    char got[512];
    read_file(path, got, sizeof(got));
    test_check(strcmp(got, want) == 0, "%s reads \"%s\", want \"%s\"", path, got, want);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (geteuid() != 0) {
        printf("evdev_gamepad: SKIP (needs root)\n");
        return 0;
    }
    int err = ish_input("gamepad\n");
    if (err != 0) {
        printf("evdev_gamepad: FAIL (/proc/ish/input refused \"gamepad\": %s)\n", strerror(-err));
        return 1;
    }
    // A node of our own: the root's /dev was made before the gamepad existed
    // on the command-line build.
    snprintf(node, sizeof(node), "/tmp/evdev-gamepad-%d", getpid());
    unlink(node);
    if (!test_check(mknod(node, S_IFCHR | 0600, makedev(13, 64)) == 0, "mknod 13:64: %s", strerror(errno)))
        goto out;

    int fd = open_pad(O_RDWR | O_NONBLOCK);
    if (!test_check(fd >= 0, "open %s: %s", node, strerror(errno)))
        goto out;

    // ---- identity ----
    int version = 0;
    test_check(ioctl(fd, EVIOCGVERSION, &version) == 0 && version == 0x010001,
               "EVIOCGVERSION %#x, want 0x10001", version);
    struct input_id id = {0};
    test_check(ioctl(fd, EVIOCGID, &id) == 0 && id.bustype == BUS_VIRTUAL,
               "EVIOCGID bustype %#x, want BUS_VIRTUAL", id.bustype);
    char name[256] = {0};
    int len = ioctl(fd, EVIOCGNAME(sizeof(name)), name);
    test_check(strcmp(name, "AOK-Workstation Virtual Gamepad") == 0, "EVIOCGNAME \"%s\"", name);
    test_check_eq("EVIOCGNAME's result: the bytes copied", len, (long long) strlen(name) + 1);
    char tiny[4];
    test_check_eq("EVIOCGNAME(4) copies 4", ioctl(fd, EVIOCGNAME(sizeof(tiny)), tiny), 4);
    test_check(tiny[3] == '\0', "a cut EVIOCGNAME is still terminated");

    unsigned char evbits[(EV_MAX + 8) / 8] = {0}, keybits[(KEY_MAX + 8) / 8] = {0};
    unsigned char absbits[(ABS_MAX + 8) / 8] = {0}, relbits[(REL_MAX + 8) / 8] = {0};
    test_check(ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), evbits) > 0, "EVIOCGBIT(0)");
    test_check(bit(evbits, EV_SYN) && bit(evbits, EV_KEY) && bit(evbits, EV_ABS) &&
               !bit(evbits, EV_REL) && !bit(evbits, EV_FF), "event types: SYN, KEY and ABS only");
    test_check(ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) > 0, "EVIOCGBIT(EV_KEY)");
    static const int buttons[] = {BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST, BTN_TL, BTN_TR,
                                  BTN_SELECT, BTN_START, BTN_MODE, BTN_THUMBL, BTN_THUMBR};
    int have = 0;
    for (size_t i = 0; i < sizeof(buttons) / sizeof(buttons[0]); i++)
        have += bit(keybits, buttons[i]);
    test_check_eq("gamepad buttons present", have, 11);
    test_check(!bit(keybits, BTN_LEFT) && !bit(keybits, KEY_A), "no mouse button or keyboard key");
    test_check(ioctl(fd, EVIOCGBIT(EV_ABS, sizeof(absbits)), absbits) > 0, "EVIOCGBIT(EV_ABS)");
    test_check(bit(absbits, ABS_X) && bit(absbits, ABS_Y) && bit(absbits, ABS_RX) &&
               bit(absbits, ABS_RY) && bit(absbits, ABS_Z) && bit(absbits, ABS_RZ) &&
               bit(absbits, ABS_HAT0X) && bit(absbits, ABS_HAT0Y) && !bit(absbits, ABS_MT_SLOT),
               "axes: two sticks, two triggers, a hat");
    test_check(ioctl(fd, EVIOCGBIT(EV_REL, sizeof(relbits)), relbits) >= 0 && relbits[0] == 0,
               "no relative axes");
    struct input_absinfo abs = {0};
    test_check(ioctl(fd, EVIOCGABS(ABS_X), &abs) == 0 && abs.minimum == -32768 &&
               abs.maximum == 32767, "ABS_X range %d..%d", abs.minimum, abs.maximum);
    test_check(ioctl(fd, EVIOCGABS(ABS_RZ), &abs) == 0 && abs.minimum == 0 &&
               abs.maximum == 255, "ABS_RZ range %d..%d", abs.minimum, abs.maximum);
    test_check(ioctl(fd, EVIOCGABS(ABS_HAT0Y), &abs) == 0 && abs.minimum == -1 &&
               abs.maximum == 1, "ABS_HAT0Y range %d..%d", abs.minimum, abs.maximum);

    // ---- events ----
    struct input_event evs[16];
    int n;
    while (drain(fd, evs, 16) > 0)
        ;
    emit(EV_KEY, BTN_SOUTH, 1);
    emit(EV_ABS, ABS_X, 12345);
    n = drain(fd, evs, 16);
    test_check(n == -EAGAIN, "a packet without its SYN_REPORT is not readable (got %d)", n);
    emit(EV_SYN, SYN_REPORT, 0);
    n = drain(fd, evs, 16);
    test_check(n == 3, "the packet reads as 3 events, got %d", n);
    if (n == 3) {
        test_check(evs[0].type == EV_KEY && evs[0].code == BTN_SOUTH && evs[0].value == 1,
                   "first: BTN_SOUTH down (%d %d %d)", evs[0].type, evs[0].code, evs[0].value);
        test_check(evs[1].type == EV_ABS && evs[1].code == ABS_X && evs[1].value == 12345,
                   "second: ABS_X 12345 (%d %d %d)", evs[1].type, evs[1].code, evs[1].value);
        test_check(evs[2].type == EV_SYN && evs[2].code == SYN_REPORT, "third: SYN_REPORT");
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        long long age = (long long) now.tv_sec - (long long) evs[0].input_event_sec;
        test_check(age >= 0 && age < 5, "timestamped on CLOCK_REALTIME (%lld s old)", age);
    }

    // The input core's filtering: an unchanged value is no event, an empty
    // packet no report, an out-of-range value clamped.
    emit(EV_KEY, BTN_SOUTH, 1);
    emit(EV_SYN, SYN_REPORT, 0);
    n = drain(fd, evs, 16);
    test_check(n == -EAGAIN, "an unchanged key and an empty packet report nothing (got %d)", n);
    emit(EV_ABS, ABS_Z, 1000);
    emit(EV_SYN, SYN_REPORT, 0);
    n = drain(fd, evs, 16);
    test_check(n == 2 && evs[0].code == ABS_Z && evs[0].value == 255,
               "ABS_Z 1000 arrives clamped to 255 (%d events, value %d)", n, n > 0 ? evs[0].value : 0);
    emit(EV_KEY, KEY_A, 1);
    emit(EV_SYN, SYN_REPORT, 0);
    n = drain(fd, evs, 16);
    test_check(n == -EAGAIN, "a key the device does not have is dropped (got %d)", n);

    unsigned char keys[(KEY_MAX + 8) / 8] = {0};
    test_check(ioctl(fd, EVIOCGKEY(sizeof(keys)), keys) > 0 && bit(keys, BTN_SOUTH) &&
               !bit(keys, BTN_EAST), "EVIOCGKEY: BTN_SOUTH held, BTN_EAST not");
    test_check(ioctl(fd, EVIOCGABS(ABS_X), &abs) == 0 && abs.value == 12345,
               "EVIOCGABS(ABS_X) value %d, want 12345", abs.value);

    // A short buffer is EINVAL, as on Linux.
    char small[8];
    test_check(read(fd, small, sizeof(small)) < 0 && errno == EINVAL, "an 8-byte read is EINVAL");

    // ---- poll and a blocked read ----
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    test_check(poll(&pfd, 1, 0) == 0, "poll: nothing ready");
    emit(EV_KEY, BTN_EAST, 1);
    emit(EV_SYN, SYN_REPORT, 0);
    test_check(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN), "poll: POLLIN after a packet");
    drain(fd, evs, 16);

    int bfd = open_pad(O_RDONLY);
    pid_t child = fork();
    if (child == 0) {
        usleep(200 * 1000);
        emit(EV_KEY, BTN_EAST, 0);
        emit(EV_SYN, SYN_REPORT, 0);
        _exit(0);
    }
    struct input_event one[4];
    ssize_t got = read(bfd, one, sizeof(one));
    test_check(got == 2 * (ssize_t) sizeof(struct input_event) && one[0].code == BTN_EAST &&
               one[0].value == 0, "a blocked read wakes for a later packet (%zd bytes)", got);
    waitpid(child, NULL, 0);
    close(bfd);
    drain(fd, evs, 16);

    // ---- two readers, then a grab ----
    int fd2 = open_pad(O_RDONLY | O_NONBLOCK);
    emit(EV_ABS, ABS_RY, -100);
    emit(EV_SYN, SYN_REPORT, 0);
    test_check(drain(fd, evs, 16) == 2 && drain(fd2, evs, 16) == 2, "both readers get the packet");
    test_check(ioctl(fd2, EVIOCGRAB, 1) == 0, "EVIOCGRAB: %s", strerror(errno));
    test_check(ioctl(fd, EVIOCGRAB, 1) < 0 && errno == EBUSY, "a second grab is EBUSY");
    emit(EV_ABS, ABS_RY, -200);
    emit(EV_SYN, SYN_REPORT, 0);
    test_check(drain(fd2, evs, 16) == 2, "the grabber gets the packet");
    test_check(drain(fd, evs, 16) == -EAGAIN, "the other reader does not");
    test_check(ioctl(fd, EVIOCGRAB, 0) < 0 && errno == EINVAL, "only the grabber releases");
    test_check(ioctl(fd2, EVIOCGRAB, 0) == 0, "release");
    close(fd2);

    // ---- the clock ----
    int clock = CLOCK_MONOTONIC;
    test_check(ioctl(fd, EVIOCSCLOCKID, &clock) == 0, "EVIOCSCLOCKID MONOTONIC");
    emit(EV_ABS, ABS_RY, 0);
    emit(EV_SYN, SYN_REPORT, 0);
    n = drain(fd, evs, 16);
    if (test_check(n == 2, "a packet after the clock change (%d)", n)) {
        struct timespec mono;
        clock_gettime(CLOCK_MONOTONIC, &mono);
        long long age = (long long) mono.tv_sec - (long long) evs[0].input_event_sec;
        test_check(age >= 0 && age < 5, "timestamped on CLOCK_MONOTONIC (%lld s old)", age);
    }

    // ---- sysfs ----
    char buf[512];
    test_check(readlink("/sys/class/input/event0", buf, sizeof(buf)) > 0, "/sys/class/input/event0 is a link");
    check_file("/sys/class/input/event0/dev", "13:64\n");
    check_file("/sys/dev/char/13:64/dev", "13:64\n");
    check_file("/sys/class/input/input0/name", "AOK-Workstation Virtual Gamepad\n");
    check_file("/sys/class/input/input0/id/bustype", "0006\n");
    check_file("/sys/class/input/event0/device/capabilities/ev", "b\n");
    check_file("/sys/class/input/input0/capabilities/abs", "3003f\n");
    check_file("/sys/class/input/input0/capabilities/key",
               sizeof(long) == 8 ? "7cdb000000000000 0 0 0 0\n"
                                 : "7cdb0000 0 0 0 0 0 0 0 0 0\n");
    check_file("/sys/class/input/input0/capabilities/rel", "0\n");
    read_file("/sys/class/input/event0/uevent", buf, sizeof(buf));
    test_check(strstr(buf, "DEVNAME=input/event0") != NULL, "event0's uevent names input/event0");
    test_check(readlink("/sys/class/input/input0/subsystem", buf, sizeof(buf)) > 0 &&
               strstr(buf, "class/input") != NULL, "input0's subsystem is class/input");

    // Put the pad back at rest for whoever reads it next.
    emit(EV_KEY, BTN_SOUTH, 0);
    emit(EV_ABS, ABS_X, 0);
    emit(EV_ABS, ABS_Z, 0);
    emit(EV_SYN, SYN_REPORT, 0);
    close(fd);
out:
    unlink(node);
    printf("evdev_gamepad: %s\n", failures_total ? "FAIL" : "PASS");
    return failures_total != 0;
}
