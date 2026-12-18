#ifndef FS_INPUT_H
#define FS_INPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Linux input devices, the evdev interface: /dev/input/eventN, character major
// 13, minors from 64. The host feeds events in -- the app's on-screen gamepad
// today -- and guest programs read them exactly as from a device the kernel
// found: struct input_event records, the EVIOCG* ioctls, poll. libinput, SDL
// and evtest take them for real hardware.
//
// /sys/class/input describes them too (fs/proc/root.c), which is how libudev
// and SDL find them: no udev daemon runs to tag them, so readers fall back to
// the capability bitmaps there.
//
// One device for now, the virtual gamepad. The registry is shaped for more.

#define INPUT_MAJOR 13
#define INPUT_EVDEV_MINOR_BASE 64
#define INPUT_MAX_DEVICES 1

// Event types and codes, as <linux/input-event-codes.h> numbers them.
#define EV_SYN_ 0x00
#define EV_KEY_ 0x01
#define EV_REL_ 0x02
#define EV_ABS_ 0x03
#define EV_MSC_ 0x04
#define EV_MAX_ 0x1f
#define SYN_REPORT_ 0
#define SYN_DROPPED_ 3
#define KEY_MAX_ 0x2ff
#define ABS_MAX_ 0x3f
#define INPUT_PROP_MAX_ 0x1f

#define BTN_SOUTH_ 0x130   // BTN_A
#define BTN_EAST_ 0x131    // BTN_B
#define BTN_NORTH_ 0x133   // BTN_X
#define BTN_WEST_ 0x134    // BTN_Y
#define BTN_TL_ 0x136
#define BTN_TR_ 0x137
#define BTN_SELECT_ 0x13a
#define BTN_START_ 0x13b
#define BTN_MODE_ 0x13c
#define BTN_THUMBL_ 0x13d
#define BTN_THUMBR_ 0x13e

#define ABS_X_ 0x00
#define ABS_Y_ 0x01
#define ABS_Z_ 0x02
#define ABS_RX_ 0x03
#define ABS_RY_ 0x04
#define ABS_RZ_ 0x05
#define ABS_HAT0X_ 0x10
#define ABS_HAT0Y_ 0x11

#define BUS_VIRTUAL_ 0x06

struct input_id_ {
    uint16_t bustype, vendor, product, version;
};

struct input_absinfo_ {
    int32_t value, minimum, maximum, fuzz, flat, resolution;
};

// What a device is: its name and ids, and the events it can send.
struct input_device_desc {
    const char *name;
    const char *phys;
    struct input_id_ id;
    uint64_t evbits;                      // bit n: event type n
    uint64_t keybits[(KEY_MAX_ + 64) / 64];
    uint64_t absbits;
    struct input_absinfo_ absinfo[ABS_MAX_ + 1];
    uint32_t propbits;
};

// Registers a device, returning its index (its eventN), or a negative errno.
int input_device_register(const struct input_device_desc *desc);
// Queues one event for every reader of the device (every one but a grabber's
// rivals while it holds EVIOCGRAB). Readers are woken at each SYN_REPORT, which
// ends a packet. Callable from any host thread.
void input_device_emit(int index, uint16_t type, uint16_t code, int32_t value);
bool input_device_present(int index);
const struct input_device_desc *input_device_desc_at(int index);

// The virtual gamepad: an Xbox-style layout under its own name -- A, B, X, Y,
// both bumpers, Select, Start, Mode, both stick clicks; two sticks at
// -32768..32767, two triggers at 0..255, and the d-pad as a hat. The codes are
// xpad's, which SDL maps to a game controller without a database entry.
// Registered once; returns its index.
int input_gamepad_register(void);
int input_gamepad_index(void); // -1 until registered

// The contents of a device's /sys/class/input files, snprintf-style (NULL, 0
// gives the length), in the guest's long width where a bitmap is printed.
enum input_sysfs_attr {
    INPUT_SYSFS_NAME, INPUT_SYSFS_PHYS, INPUT_SYSFS_UNIQ, INPUT_SYSFS_PROPERTIES,
    INPUT_SYSFS_MODALIAS, INPUT_SYSFS_UEVENT,
    INPUT_SYSFS_BUSTYPE, INPUT_SYSFS_VENDOR, INPUT_SYSFS_PRODUCT, INPUT_SYSFS_VERSION,
    INPUT_SYSFS_CAP_EV, INPUT_SYSFS_CAP_KEY, INPUT_SYSFS_CAP_REL, INPUT_SYSFS_CAP_ABS,
    INPUT_SYSFS_CAP_MSC, INPUT_SYSFS_CAP_LED, INPUT_SYSFS_CAP_SND, INPUT_SYSFS_CAP_FF,
    INPUT_SYSFS_CAP_SW,
    INPUT_SYSFS_EVENT_DEV, INPUT_SYSFS_EVENT_UEVENT,
};
size_t input_sysfs_format(int index, enum input_sysfs_attr attr, char *buf, size_t bufsize);

#endif
