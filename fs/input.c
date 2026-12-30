// Linux input devices, the evdev interface (fs/input.h).
//
// Each open of /dev/input/eventN is a client with a queue of its own, as on
// Linux: every client sees every event, a reader gets whole packets (events up
// to a SYN_REPORT), a full queue is emptied and marked with SYN_DROPPED, and a
// client holding EVIOCGRAB is the only one fed. The device remembers its keys
// and axes, which EVIOCGKEY and EVIOCGABS report.
//
// Locks: a device's lock covers its client list, its state and its grab; a
// client's queue is covered by its fd's lock. The order is device, then fd,
// and poll_wakeup() runs under the device lock only -- never under an fd's --
// which is safe because ->poll takes the fd's lock alone.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/abi.h"
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/task.h"
#include "kernel/time.h"
#include "fs/dev.h"
#include "fs/fd.h"
#include "fs/input.h"
#include "fs/poll.h"
#include "util/list.h"
#include "util/sync.h"

#define EVDEV_QUEUE 512

struct evdev_event {
    int64_t ns;           // on the client's clock
    uint16_t type, code;
    int32_t value;
};

struct evdev_client {
    struct list link;     // in input_dev.clients, under the device lock
    struct fd *fd;
    int dev;
    int clock;            // CLOCK_REALTIME_, _MONOTONIC_ or _BOOTTIME_
    bool revoked;         // by EVIOCREVOKE, or the device is gone
    // Under fd->lock. `ready` counts the queued events that end in a
    // SYN_REPORT -- what a read may return.
    struct evdev_event queue[EVDEV_QUEUE];
    unsigned head, count, ready;
};

struct input_dev {
    _Atomic bool present;
    bool made;            // the lock and the list are; under the registry's lock
    struct input_device_desc desc;
    char name[80];
    char phys[64];
    lock_t lock;
    struct list clients;
    struct evdev_client *grab;
    uint64_t key_state[(KEY_MAX_ + 64) / 64];
    bool packet_open;     // an event since the last SYN_REPORT
};

static struct input_dev input_devs[INPUT_MAX_DEVICES];
static lock_t input_registry_lock = LOCK_INITIALIZER_NAMED("input_registry");

static bool evbit_test(const uint64_t *bits, unsigned n) {
    return (bits[n / 64] >> (n % 64)) & 1;
}
static void evbit_set(uint64_t *bits, unsigned n, bool on) {
    if (on)
        bits[n / 64] |= (uint64_t) 1 << (n % 64);
    else
        bits[n / 64] &= ~((uint64_t) 1 << (n % 64));
}

int input_device_register(int index, const struct input_device_desc *desc) {
    if (index < 0 || index >= INPUT_MAX_DEVICES)
        return _EINVAL;
    lock(&input_registry_lock, 0);
    struct input_dev *dev = &input_devs[index];
    if (dev->present) {
        unlock(&input_registry_lock);
        return _EBUSY;
    }
    // The lock and the list are made once and stay: a client of the device
    // that was here before may still be on its way out of them.
    if (!dev->made) {
        lock_init(&dev->lock, "input_dev");
        list_init(&dev->clients);
        dev->made = true;
    }
    lock(&dev->lock, 0);
    dev->grab = NULL;
    dev->packet_open = false;
    memset(dev->key_state, 0, sizeof(dev->key_state));
    dev->desc = *desc;
    snprintf(dev->name, sizeof(dev->name), "%s", desc->name != NULL ? desc->name : "");
    snprintf(dev->phys, sizeof(dev->phys), "%s", desc->phys != NULL ? desc->phys : "");
    dev->desc.name = dev->name;
    dev->desc.phys = dev->phys;
    // Every axis starts at its rest: a stick centred, a trigger released.
    for (int a = 0; a <= ABS_MAX_; a++)
        if ((dev->desc.absbits >> a) & 1)
            dev->desc.absinfo[a].value = 0;
    dev->present = true;
    unlock(&dev->lock);
    unlock(&input_registry_lock);
    return 0;
}

// Takes a client's device away from it: reads and ioctls are ENODEV, a blocked
// read wakes to that, and poll says POLLERR | POLLHUP.
static void evdev_client_cut(struct evdev_client *client) {
    struct fd *fd = client->fd;
    lock(&fd->lock, 0);
    client->revoked = true;
    notify(&fd->cond);
    unlock(&fd->lock);
    poll_wakeup(fd, POLL_READ | POLL_ERR | POLL_HUP);
}

void input_device_unregister(int index) {
    if (!input_device_present(index))
        return;
    struct input_dev *dev = &input_devs[index];
    lock(&input_registry_lock, 0);
    lock(&dev->lock, 0);
    dev->present = false;
    dev->grab = NULL;
    // The clients leave the list here, so that the next device at this index
    // does not find them; their close sees that they are off it.
    struct evdev_client *client, *next;
    list_for_each_entry_safe(&dev->clients, client, next, link) {
        list_remove(&client->link);
        evdev_client_cut(client);
    }
    unlock(&dev->lock);
    unlock(&input_registry_lock);
}

bool input_device_present(int index) {
    return index >= 0 && index < INPUT_MAX_DEVICES && input_devs[index].present;
}

const struct input_device_desc *input_device_desc_at(int index) {
    return input_device_present(index) ? &input_devs[index].desc : NULL;
}

// Whether the device sends this event at all.
static bool input_supports(struct input_dev *dev, uint16_t type, uint16_t code) {
    if (type > EV_MAX_ || !((dev->desc.evbits >> type) & 1))
        return false;
    switch (type) {
        case EV_SYN_: return true;
        case EV_KEY_: return code <= KEY_MAX_ && evbit_test(dev->desc.keybits, code);
        case EV_ABS_: return code <= ABS_MAX_ && ((dev->desc.absbits >> code) & 1);
        default: return false;
    }
}

static int64_t evdev_now(int clock) {
    int64_t ns = vdso_clock_ns(clock);
    return ns < 0 ? 0 : ns;
}

// Under the device lock. Appends one event to a client's queue.
static void evdev_push(struct evdev_client *client, uint16_t type, uint16_t code, int32_t value) {
    struct fd *fd = client->fd;
    lock(&fd->lock, 0);
    if (client->count == EVDEV_QUEUE) {
        // Linux's answer to a reader that fell behind: what was queued is
        // gone, and SYN_DROPPED says so -- the reader resynchronises from
        // EVIOCGKEY/EVIOCGABS.
        client->head = client->count = client->ready = 0;
        client->queue[0] = (struct evdev_event) {evdev_now(client->clock), EV_SYN_, SYN_DROPPED_, 0};
        client->count = client->ready = 1;
    }
    unsigned slot = (client->head + client->count) % EVDEV_QUEUE;
    client->queue[slot] = (struct evdev_event) {evdev_now(client->clock), type, code, value};
    client->count++;
    bool wake = type == EV_SYN_ && code == SYN_REPORT_;
    if (wake) {
        client->ready = client->count;
        notify(&fd->cond);
    }
    unlock(&fd->lock);
    if (wake)
        poll_wakeup(fd, POLL_READ);
}

void input_device_emit(int index, uint16_t type, uint16_t code, int32_t value) {
    if (!input_device_present(index))
        return;
    struct input_dev *dev = &input_devs[index];
    lock(&dev->lock, 0);
    if (!dev->present || !input_supports(dev, type, code))
        goto out;
    // The input core's filtering: a key or axis that did not change is not an
    // event, and an empty packet is not reported.
    if (type == EV_KEY_) {
        bool down = value != 0;
        if (evbit_test(dev->key_state, code) == down)
            goto out;
        evbit_set(dev->key_state, code, down);
        value = down;
    } else if (type == EV_ABS_) {
        struct input_absinfo_ *info = &dev->desc.absinfo[code];
        if (value < info->minimum)
            value = info->minimum;
        if (value > info->maximum)
            value = info->maximum;
        if (info->value == value)
            goto out;
        info->value = value;
    } else if (type == EV_SYN_ && code == SYN_REPORT_) {
        if (!dev->packet_open)
            goto out;
        dev->packet_open = false;
    }
    if (type != EV_SYN_)
        dev->packet_open = true;

    struct evdev_client *client;
    list_for_each_entry(&dev->clients, client, link) {
        if (dev->grab != NULL && dev->grab != client)
            continue;
        if (client->revoked)
            continue;
        evdev_push(client, type, code, value);
    }
out:
    unlock(&dev->lock);
}

// ---- the gamepads ------------------------------------------------------------

static const uint16_t pad_buttons[] = {
    BTN_SOUTH_, BTN_EAST_, BTN_NORTH_, BTN_WEST_, BTN_TL_, BTN_TR_,
    BTN_SELECT_, BTN_START_, BTN_MODE_, BTN_THUMBL_, BTN_THUMBR_,
};
#define PAD_BUTTONS (sizeof(pad_buttons) / sizeof(pad_buttons[0]))

// xpad's ranges: sticks signed 16-bit with its fuzz and dead zone, triggers
// 0..255, the d-pad a hat. Each stick is an X and the Y after it.
enum { PAD_STICKS = 4 };
static const struct {
    uint16_t code;
    struct input_absinfo_ info;
} pad_axes[] = {
    {ABS_X_, {0, -32768, 32767, 16, 128, 0}}, {ABS_Y_, {0, -32768, 32767, 16, 128, 0}},
    {ABS_RX_, {0, -32768, 32767, 16, 128, 0}}, {ABS_RY_, {0, -32768, 32767, 16, 128, 0}},
    {ABS_Z_, {0, 0, 255, 0, 0, 0}}, {ABS_RZ_, {0, 0, 255, 0, 0, 0}},
    {ABS_HAT0X_, {0, -1, 1, 0, 0, 0}}, {ABS_HAT0Y_, {0, -1, 1, 0, 0, 0}},
};
#define PAD_AXES (sizeof(pad_axes) / sizeof(pad_axes[0]))

// Each source's own state (fs/input.h), which a SYN_REPORT of its makes into
// the pad's. The lock is taken before a device's.
static struct {
    bool down[INPUT_PAD_SOURCES][PAD_BUTTONS];
    int32_t axis[INPUT_PAD_SOURCES][PAD_AXES];
} pads[INPUT_MAX_DEVICES];
static lock_t pads_lock = LOCK_INITIALIZER_NAMED("input_pads");

int input_gamepad_register(int pad) {
    if (pad < 0 || pad >= INPUT_MAX_DEVICES)
        return _EINVAL;
    char name[48] = "AOK-Workstation Virtual Gamepad", phys[32];
    if (pad > 0)
        snprintf(name, sizeof(name), "AOK-Workstation Virtual Gamepad %d", pad + 1);
    snprintf(phys, sizeof(phys), "aok-gamepad/input%d", pad);
    struct input_device_desc desc = {
        .name = name,
        .phys = phys,
        .id = {.bustype = BUS_VIRTUAL_, .vendor = 0, .product = 0, .version = 1},
        .evbits = 1u << EV_SYN_ | 1u << EV_KEY_ | 1u << EV_ABS_,
    };
    for (size_t i = 0; i < PAD_BUTTONS; i++)
        evbit_set(desc.keybits, pad_buttons[i], true);
    for (size_t i = 0; i < PAD_AXES; i++) {
        desc.absinfo[pad_axes[i].code] = pad_axes[i].info;
        desc.absbits |= (uint64_t) 1 << pad_axes[i].code;
    }
    lock(&pads_lock, 0);
    int err = input_device_register(pad, &desc);
    if (err == 0)
        memset(&pads[pad], 0, sizeof(pads[pad]));
    unlock(&pads_lock);
    return err == _EBUSY ? 0 : err;
}

// Under pads_lock. The sources together, sent to the device as one packet; it
// drops what did not change, and the whole packet if nothing did.
static void pad_report(int pad) {
    for (size_t b = 0; b < PAD_BUTTONS; b++) {
        bool down = false;
        for (int s = 0; s < INPUT_PAD_SOURCES; s++)
            down = down || pads[pad].down[s][b];
        input_device_emit(pad, EV_KEY_, pad_buttons[b], down);
    }
    for (size_t a = 0; a < PAD_STICKS; a += 2) {
        int furthest = 0;
        int64_t most = -1;
        for (int s = 0; s < INPUT_PAD_SOURCES; s++) {
            int64_t x = pads[pad].axis[s][a], y = pads[pad].axis[s][a + 1];
            if (x * x + y * y > most) {
                most = x * x + y * y;
                furthest = s;
            }
        }
        input_device_emit(pad, EV_ABS_, pad_axes[a].code, pads[pad].axis[furthest][a]);
        input_device_emit(pad, EV_ABS_, pad_axes[a + 1].code, pads[pad].axis[furthest][a + 1]);
    }
    for (size_t a = PAD_STICKS; a < PAD_AXES; a++) {
        // Opposite ways on the d-pad come to neither.
        int32_t sum = 0;
        for (int s = 0; s < INPUT_PAD_SOURCES; s++) {
            int32_t v = pads[pad].axis[s][a];
            sum = pad_axes[a].info.minimum < 0 ? sum + v : v > sum ? v : sum;
        }
        input_device_emit(pad, EV_ABS_, pad_axes[a].code, sum);
    }
    input_device_emit(pad, EV_SYN_, SYN_REPORT_, 0);
}

void input_gamepad_feed(int pad, enum input_pad_source source, uint16_t type, uint16_t code, int32_t value) {
    if (!input_device_present(pad) || (unsigned) source >= INPUT_PAD_SOURCES)
        return;
    lock(&pads_lock, 0);
    if (type == EV_KEY_) {
        for (size_t b = 0; b < PAD_BUTTONS; b++)
            if (pad_buttons[b] == code)
                pads[pad].down[source][b] = value != 0;
    } else if (type == EV_ABS_) {
        for (size_t a = 0; a < PAD_AXES; a++) {
            const struct input_absinfo_ *info = &pad_axes[a].info;
            if (pad_axes[a].code == code)
                pads[pad].axis[source][a] = value < info->minimum ? info->minimum :
                                            value > info->maximum ? info->maximum : value;
        }
    } else if (type == EV_SYN_ && code == SYN_REPORT_) {
        pad_report(pad);
    }
    unlock(&pads_lock);
}

void input_gamepad_release(int pad, enum input_pad_source source) {
    if (!input_device_present(pad) || (unsigned) source >= INPUT_PAD_SOURCES)
        return;
    lock(&pads_lock, 0);
    memset(pads[pad].down[source], 0, sizeof(pads[pad].down[source]));
    memset(pads[pad].axis[source], 0, sizeof(pads[pad].axis[source]));
    pad_report(pad);
    unlock(&pads_lock);
}

// ---- the evdev file ------------------------------------------------------------

static bool guest_is_32bit(void) {
    enum guest_abi abi = current != NULL ? current->abi : GUEST_ABI_ARM64;
    return guest_abi_desc(abi).pointer_size == 4;
}

// struct input_event: a timeval of two longs, then type, code and value. 24
// bytes on the 64-bit guests and 16 on i386, whose long is 32 bits.
static size_t evdev_event_size(void) {
    return guest_is_32bit() ? 16 : 24;
}

static int evdev_open(int major, int minor, struct fd *fd) {
    (void) major;
    int index = minor - INPUT_EVDEV_MINOR_BASE;
    if (!input_device_present(index))
        return _ENODEV;
    struct evdev_client *client = calloc(1, sizeof(*client));
    if (client == NULL)
        return _ENOMEM;
    client->fd = fd;
    client->dev = index;
    client->clock = CLOCK_REALTIME_;
    fd->data = client;
    struct input_dev *dev = &input_devs[index];
    lock(&dev->lock, 0);
    if (!dev->present) { // unplugged since
        unlock(&dev->lock);
        fd->data = NULL;
        free(client);
        return _ENODEV;
    }
    list_add_tail(&dev->clients, &client->link);
    unlock(&dev->lock);
    return 0;
}

static int evdev_close(struct fd *fd) {
    struct evdev_client *client = fd->data;
    if (client == NULL)
        return 0;
    struct input_dev *dev = &input_devs[client->dev];
    lock(&dev->lock, 0);
    if (!list_null(&client->link)) // it is off the list once unplugged
        list_remove(&client->link);
    if (dev->grab == client)
        dev->grab = NULL;
    unlock(&dev->lock);
    fd->data = NULL;
    free(client);
    return 0;
}

static ssize_t evdev_read(struct fd *fd, void *buf, size_t bufsize) {
    struct evdev_client *client = fd->data;
    size_t size = evdev_event_size();
    if (bufsize < size)
        return _EINVAL;
    lock(&fd->lock, 0);
    while (client->ready == 0) {
        if (client->revoked) {
            unlock(&fd->lock);
            return _ENODEV;
        }
        if (fd->flags & O_NONBLOCK_) {
            unlock(&fd->lock);
            return _EAGAIN;
        }
        if (wait_for_blocked(&fd->cond, &fd->lock, NULL)) {
            unlock(&fd->lock);
            return _EINTR;
        }
    }
    if (client->revoked) {
        unlock(&fd->lock);
        return _ENODEV;
    }
    size_t written = 0;
    while (client->ready > 0 && bufsize - written >= size) {
        struct evdev_event *ev = &client->queue[client->head];
        int64_t sec = ev->ns / 1000000000, usec = ev->ns % 1000000000 / 1000;
        char *out = (char *) buf + written;
        if (size == 16) {
            int32_t tv[2] = {(int32_t) sec, (int32_t) usec};
            memcpy(out, tv, 8);
            out += 8;
        } else {
            int64_t tv[2] = {sec, usec};
            memcpy(out, tv, 16);
            out += 16;
        }
        memcpy(out, &ev->type, 2);
        memcpy(out + 2, &ev->code, 2);
        memcpy(out + 4, &ev->value, 4);
        written += size;
        client->head = (client->head + 1) % EVDEV_QUEUE;
        client->count--;
        client->ready--;
    }
    unlock(&fd->lock);
    return (ssize_t) written;
}

// A write is events, injected as if the device had sent them, as Linux does
// for every reader of the device. Only what the device can send gets through.
static ssize_t evdev_write(struct fd *fd, const void *buf, size_t bufsize) {
    struct evdev_client *client = fd->data;
    size_t size = evdev_event_size();
    if (bufsize < size)
        return _EINVAL;
    if (client->revoked)
        return _ENODEV;
    size_t done = 0;
    while (bufsize - done >= size) {
        const char *in = (const char *) buf + done + (size - 8);
        uint16_t type, code;
        int32_t value;
        memcpy(&type, in, 2);
        memcpy(&code, in + 2, 2);
        memcpy(&value, in + 4, 4);
        input_device_emit(client->dev, type, code, value);
        done += size;
    }
    return (ssize_t) done;
}

static int evdev_poll(struct fd *fd) {
    struct evdev_client *client = fd->data;
    lock(&fd->lock, 0);
    int types = POLL_WRITE;
    if (client->ready > 0)
        types |= POLL_READ;
    if (client->revoked)
        types |= POLL_ERR | POLL_HUP;
    unlock(&fd->lock);
    return types;
}

// ioctl numbers carry their direction, size, type and number. powerpc lays
// them out differently: 13 bits of size, and three of direction above them.
struct evdev_ioc {
    unsigned dir, size, type, nr;
};
#define IOC_READ_ 1u
#define IOC_WRITE_ 2u

static struct evdev_ioc evdev_decode(unsigned cmd) {
    struct evdev_ioc ioc = {.nr = cmd & 0xff, .type = (cmd >> 8) & 0xff};
    if (current != NULL && current->abi == GUEST_ABI_PPC64) {
        ioc.size = (cmd >> 16) & 0x1fff;
        unsigned dir = cmd >> 29;
        ioc.dir = (dir & 2 ? IOC_READ_ : 0) | (dir & 4 ? IOC_WRITE_ : 0);
    } else {
        ioc.size = (cmd >> 16) & 0x3fff;
        unsigned dir = cmd >> 30;
        ioc.dir = (dir & 2 ? IOC_READ_ : 0) | (dir & 1 ? IOC_WRITE_ : 0);
    }
    return ioc;
}

#define EVIOC_GRAB 0x90
#define EVIOC_REVOKE 0x91
#define EVIOC_RMFF 0x81

static ssize_t evdev_ioctl_size(int cmd) {
    struct evdev_ioc ioc = evdev_decode((unsigned) cmd);
    if (ioc.type != 'E')
        return -1;
    // These three take their argument by value, though EVIOCGRAB and
    // EVIOCREVOKE are declared _IOW(..., int).
    if (ioc.nr == EVIOC_GRAB || ioc.nr == EVIOC_REVOKE || ioc.nr == EVIOC_RMFF)
        return 0;
    if (ioc.size == 0 || ioc.size > 4096)
        return -1;
    return ioc.size;
}

// A bitmap as the guest's ioctl sees it: little-endian bytes, as many as
// BITS_TO_LONGS(max + 1) longs of the guest's width. Copies at most `len`
// and returns how many bytes it copied, which is the ioctl's result.
static int evdev_copy_bits(void *arg, unsigned len, const uint64_t *bits, unsigned max) {
    size_t long_bytes = guest_is_32bit() ? 4 : 8;
    size_t nbits = max + 1;
    size_t nbytes = (nbits + long_bytes * 8 - 1) / (long_bytes * 8) * long_bytes;
    uint8_t bytes[128] = {0};
    if (nbytes > sizeof(bytes))
        nbytes = sizeof(bytes);
    if (bits != NULL)
        for (size_t b = 0; b < nbits; b++)
            if (evbit_test(bits, (unsigned) b))
                bytes[b / 8] |= (uint8_t) (1u << (b % 8));
    size_t n = len < nbytes ? len : nbytes;
    memcpy(arg, bytes, n);
    return (int) n;
}

static int evdev_copy_str(void *arg, unsigned len, const char *s) {
    if (s == NULL || s[0] == '\0')
        return _ENOENT;
    size_t n = strlen(s) + 1;
    if (n > len)
        n = len;
    memcpy(arg, s, n);
    if (n > 0)
        ((char *) arg)[n - 1] = '\0';
    return (int) n;
}

static int evdev_ioctl(struct fd *fd, int cmd, void *arg) {
    struct evdev_client *client = fd->data;
    struct input_dev *dev = &input_devs[client->dev];
    struct evdev_ioc ioc = evdev_decode((unsigned) cmd);
    if (client->revoked)
        return _ENODEV;
    uint64_t one[2] = {0, 0};

    if (ioc.nr == EVIOC_GRAB) {
        int ret = 0;
        lock(&dev->lock, 0);
        if ((uintptr_t) arg != 0) {
            if (dev->grab != NULL)
                ret = _EBUSY;
            else
                dev->grab = client;
        } else {
            if (dev->grab != client)
                ret = _EINVAL;
            else
                dev->grab = NULL;
        }
        unlock(&dev->lock);
        return ret;
    }
    if (ioc.nr == EVIOC_REVOKE) {
        if ((uintptr_t) arg != 0)
            return _EINVAL;
        lock(&dev->lock, 0);
        if (dev->grab == client)
            dev->grab = NULL;
        unlock(&dev->lock);
        evdev_client_cut(client);
        return 0;
    }
    if (ioc.nr == EVIOC_RMFF)
        return _EINVAL;

    switch (ioc.nr) {
        case 0x01: // EVIOCGVERSION
            if (ioc.size < 4)
                return _EINVAL;
            *(int32_t *) arg = 0x010001;
            return 0;
        case 0x02: // EVIOCGID
            if (ioc.size < sizeof(struct input_id_))
                return _EINVAL;
            memcpy(arg, &dev->desc.id, sizeof(struct input_id_));
            return 0;
        case 0x03: // EVIOCGREP
        case 0x04: // EVIOCGKEYCODE, EVIOCSKEYCODE (by direction, both refused)
            return ioc.nr == 0x03 ? _ENOSYS : _EINVAL;
        case 0x06: // EVIOCGNAME(len)
            return evdev_copy_str(arg, ioc.size, dev->name);
        case 0x07: // EVIOCGPHYS(len)
            return evdev_copy_str(arg, ioc.size, dev->phys);
        case 0x08: // EVIOCGUNIQ(len)
            return _ENOENT;
        case 0x09: // EVIOCGPROP(len)
            one[0] = dev->desc.propbits;
            return evdev_copy_bits(arg, ioc.size, one, INPUT_PROP_MAX_);
        case 0x0a: // EVIOCGMTSLOTS(len): no multitouch axes
            return _EINVAL;
        case 0x18: { // EVIOCGKEY(len)
            uint64_t state[(KEY_MAX_ + 64) / 64];
            lock(&dev->lock, 0);
            memcpy(state, dev->key_state, sizeof(state));
            unlock(&dev->lock);
            return evdev_copy_bits(arg, ioc.size, state, KEY_MAX_);
        }
        case 0x19: // EVIOCGLED(len)
            return evdev_copy_bits(arg, ioc.size, NULL, 0x0f);
        case 0x1a: // EVIOCGSND(len)
            return evdev_copy_bits(arg, ioc.size, NULL, 0x07);
        case 0x1b: // EVIOCGSW(len)
            return evdev_copy_bits(arg, ioc.size, NULL, 0x10);
        case 0x80: // EVIOCSFF: no force feedback
            return _ENOSYS;
        case 0x84: // EVIOCGEFFECTS
            if (ioc.size < 4)
                return _EINVAL;
            *(int32_t *) arg = 0;
            return 0;
        case 0x92: // EVIOCGMASK: no masks kept
            return _EINVAL;
        case 0x93: // EVIOCSMASK: accepted, and every event still delivered
            return 0;
        case 0xa0: { // EVIOCSCLOCKID
            if (ioc.size < 4)
                return _EINVAL;
            int32_t clock = *(int32_t *) arg;
            if (clock != CLOCK_REALTIME_ && clock != CLOCK_MONOTONIC_ && clock != CLOCK_BOOTTIME_)
                return _EINVAL;
            // A new clock makes what is queued incomparable, so Linux drops it.
            lock(&fd->lock, 0);
            client->clock = clock;
            client->head = client->count = client->ready = 0;
            unlock(&fd->lock);
            return 0;
        }
    }

    // EVIOCGBIT(ev, len): 0x20 + the event type; 0x20 itself is the types.
    if (ioc.nr >= 0x20 && ioc.nr < 0x20 + EV_MAX_ + 1 && (ioc.dir & IOC_READ_)) {
        unsigned type = ioc.nr - 0x20;
        switch (type) {
            case 0:
                one[0] = dev->desc.evbits;
                return evdev_copy_bits(arg, ioc.size, one, EV_MAX_);
            case EV_KEY_:
                return evdev_copy_bits(arg, ioc.size, dev->desc.keybits, KEY_MAX_);
            case EV_REL_:
                return evdev_copy_bits(arg, ioc.size, NULL, 0x0f);
            case EV_ABS_:
                one[0] = dev->desc.absbits;
                return evdev_copy_bits(arg, ioc.size, one, ABS_MAX_);
            case EV_MSC_:
                return evdev_copy_bits(arg, ioc.size, NULL, 0x07);
            case 0x05: // EV_SW
                return evdev_copy_bits(arg, ioc.size, NULL, 0x10);
            case 0x11: // EV_LED
                return evdev_copy_bits(arg, ioc.size, NULL, 0x0f);
            case 0x12: // EV_SND
                return evdev_copy_bits(arg, ioc.size, NULL, 0x07);
            case 0x15: // EV_FF
                return evdev_copy_bits(arg, ioc.size, NULL, 0x7f);
            default:
                return _EINVAL;
        }
    }
    // EVIOCGABS(abs) and EVIOCSABS(abs).
    if (ioc.nr >= 0x40 && ioc.nr < 0x40 + ABS_MAX_ + 1 && ioc.dir == IOC_READ_) {
        if (ioc.size < sizeof(struct input_absinfo_))
            return _EINVAL;
        lock(&dev->lock, 0);
        memcpy(arg, &dev->desc.absinfo[ioc.nr - 0x40], sizeof(struct input_absinfo_));
        unlock(&dev->lock);
        return 0;
    }
    if (ioc.nr >= 0xc0 && ioc.nr < 0xc0 + ABS_MAX_ + 1 && ioc.dir == IOC_WRITE_) {
        if (ioc.size < sizeof(struct input_absinfo_))
            return _EINVAL;
        struct input_absinfo_ in;
        memcpy(&in, arg, sizeof(in));
        lock(&dev->lock, 0);
        struct input_absinfo_ *info = &dev->desc.absinfo[ioc.nr - 0xc0];
        int32_t value = info->value;
        *info = in;
        info->value = value; // the value is the device's, as on Linux
        unlock(&dev->lock);
        return 0;
    }
    return _EINVAL;
}

struct dev_ops evdev_dev = {
    .open = evdev_open,
    .fd.name = "evdev",
    .fd.read = evdev_read,
    .fd.write = evdev_write,
    .fd.poll = evdev_poll,
    .fd.ioctl_size = evdev_ioctl_size,
    .fd.ioctl = evdev_ioctl,
    .fd.close = evdev_close,
};

// ---- /sys/class/input ----------------------------------------------------------

// A bitmap as sysfs prints it (input_print_bitmap): words of the guest's
// long, most significant first, space-separated, unpadded, from the highest
// non-zero word down -- "0" when empty.
static size_t input_print_bitmap(char *buf, size_t bufsize, const uint64_t *bits, unsigned max) {
    size_t long_bits = guest_is_32bit() ? 32 : 64;
    size_t nwords = (max + long_bits) / long_bits;
    uint64_t words[(KEY_MAX_ + 64) / 32] = {0};
    if (nwords > sizeof(words) / sizeof(words[0]))
        nwords = sizeof(words) / sizeof(words[0]);
    if (bits != NULL)
        for (unsigned b = 0; b <= max && b / long_bits < nwords; b++)
            if (evbit_test(bits, b))
                words[b / long_bits] |= (uint64_t) 1 << (b % long_bits);
    size_t i = nwords - 1;
    while (i > 0 && words[i] == 0)
        i--;
    size_t len = 0;
    for (;; i--) {
        size_t room = len < bufsize ? bufsize - len : 0;
        len += snprintf(buf != NULL ? buf + len : NULL, room, "%llx%s",
                        (unsigned long long) words[i], i > 0 ? " " : "");
        if (i == 0)
            break;
    }
    return len;
}

// The modalias's list for one event type: the letter, then each bit "%X,".
static size_t input_print_alias_bits(char *buf, size_t bufsize, char letter,
                                     const uint64_t *bits, unsigned min, unsigned max) {
    size_t len = snprintf(buf, bufsize, "%c", letter);
    if (bits != NULL)
        for (unsigned b = min; b <= max; b++)
            if (evbit_test(bits, b)) {
                size_t room = len < bufsize ? bufsize - len : 0;
                len += snprintf(buf != NULL ? buf + len : NULL, room, "%X,", b);
            }
    return len;
}

#define APPEND(...) do { \
    size_t room_ = len < bufsize ? bufsize - len : 0; \
    len += snprintf(buf != NULL ? buf + len : NULL, room_, __VA_ARGS__); \
} while (0)
#define APPEND_WITH(fn, ...) do { \
    size_t room_ = len < bufsize ? bufsize - len : 0; \
    len += fn(buf != NULL ? buf + len : NULL, room_, __VA_ARGS__); \
} while (0)

static size_t input_print_modalias(char *buf, size_t bufsize, const struct input_device_desc *d) {
    size_t len = 0;
    uint64_t ev[1] = {d->evbits}, abs[1] = {d->absbits};
    APPEND("input:b%04Xv%04Xp%04Xe%04X-", d->id.bustype, d->id.vendor, d->id.product, d->id.version);
    APPEND_WITH(input_print_alias_bits, 'e', ev, 0, EV_MAX_);
    APPEND_WITH(input_print_alias_bits, 'k', d->keybits, 0x71, KEY_MAX_); // from KEY_MIN_INTERESTING
    APPEND_WITH(input_print_alias_bits, 'r', NULL, 0, 0x0f);
    APPEND_WITH(input_print_alias_bits, 'a', abs, 0, ABS_MAX_);
    APPEND_WITH(input_print_alias_bits, 'm', NULL, 0, 0x07);
    APPEND_WITH(input_print_alias_bits, 'l', NULL, 0, 0x0f);
    APPEND_WITH(input_print_alias_bits, 's', NULL, 0, 0x07);
    APPEND_WITH(input_print_alias_bits, 'f', NULL, 0, 0x7f);
    APPEND_WITH(input_print_alias_bits, 'w', NULL, 0, 0x10);
    return len;
}

size_t input_sysfs_format(int index, enum input_sysfs_attr attr, char *buf, size_t bufsize) {
    const struct input_device_desc *d = input_device_desc_at(index);
    if (d == NULL)
        return snprintf(buf, bufsize, "\n");
    uint64_t ev[1] = {d->evbits}, abs[1] = {d->absbits}, prop[1] = {d->propbits};
    size_t len = 0;
    switch (attr) {
        case INPUT_SYSFS_NAME: APPEND("%s\n", d->name); break;
        case INPUT_SYSFS_PHYS: APPEND("%s\n", d->phys); break;
        case INPUT_SYSFS_UNIQ: APPEND("\n"); break;
        case INPUT_SYSFS_PROPERTIES:
            APPEND_WITH(input_print_bitmap, prop, INPUT_PROP_MAX_);
            APPEND("\n");
            break;
        case INPUT_SYSFS_MODALIAS:
            APPEND_WITH(input_print_modalias, d);
            APPEND("\n");
            break;
        case INPUT_SYSFS_BUSTYPE: APPEND("%04x\n", d->id.bustype); break;
        case INPUT_SYSFS_VENDOR: APPEND("%04x\n", d->id.vendor); break;
        case INPUT_SYSFS_PRODUCT: APPEND("%04x\n", d->id.product); break;
        case INPUT_SYSFS_VERSION: APPEND("%04x\n", d->id.version); break;
        case INPUT_SYSFS_CAP_EV: APPEND_WITH(input_print_bitmap, ev, EV_MAX_); APPEND("\n"); break;
        case INPUT_SYSFS_CAP_KEY: APPEND_WITH(input_print_bitmap, d->keybits, KEY_MAX_); APPEND("\n"); break;
        case INPUT_SYSFS_CAP_ABS: APPEND_WITH(input_print_bitmap, abs, ABS_MAX_); APPEND("\n"); break;
        case INPUT_SYSFS_CAP_REL:
        case INPUT_SYSFS_CAP_MSC:
        case INPUT_SYSFS_CAP_LED:
        case INPUT_SYSFS_CAP_SND:
        case INPUT_SYSFS_CAP_FF:
        case INPUT_SYSFS_CAP_SW:
            APPEND("0\n");
            break;
        case INPUT_SYSFS_UEVENT:
            // input_dev_uevent: the ids, the name, the bitmaps of the types
            // the device has, and the modalias.
            APPEND("PRODUCT=%x/%x/%x/%x\n", d->id.bustype, d->id.vendor, d->id.product, d->id.version);
            APPEND("NAME=\"%s\"\n", d->name);
            if (d->phys != NULL && d->phys[0] != '\0')
                APPEND("PHYS=\"%s\"\n", d->phys);
            APPEND("PROP=");
            APPEND_WITH(input_print_bitmap, prop, INPUT_PROP_MAX_);
            APPEND("\nEV=");
            APPEND_WITH(input_print_bitmap, ev, EV_MAX_);
            if ((d->evbits >> EV_KEY_) & 1) {
                APPEND("\nKEY=");
                APPEND_WITH(input_print_bitmap, d->keybits, KEY_MAX_);
            }
            if ((d->evbits >> EV_ABS_) & 1) {
                APPEND("\nABS=");
                APPEND_WITH(input_print_bitmap, abs, ABS_MAX_);
            }
            APPEND("\nMODALIAS=");
            APPEND_WITH(input_print_modalias, d);
            APPEND("\n");
            break;
        case INPUT_SYSFS_EVENT_DEV:
            APPEND("%d:%d\n", INPUT_MAJOR, INPUT_EVDEV_MINOR_BASE + index);
            break;
        case INPUT_SYSFS_EVENT_UEVENT:
            APPEND("MAJOR=%d\nMINOR=%d\nDEVNAME=input/event%d\n",
                   INPUT_MAJOR, INPUT_EVDEV_MINOR_BASE + index, index);
            break;
    }
    return len;
}
