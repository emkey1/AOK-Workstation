# The gamepad: `/dev/input/event0`

*This needs build 575 (version 1.3.2) or later.*

AOK-Workstation gives the guest one game controller, **AOK-Workstation Virtual
Gamepad**, at `/dev/input/event0`. It is an evdev device laid out like an Xbox
pad: two sticks, a d-pad, A/B/X/Y, two bumpers, two analogue triggers, Back,
Start, Guide, and the two stick clicks. Games find it the way they find a pad
plugged into a Linux PC, so a game that takes a controller needs nothing set up.

The controls are on screen. In the Wayland display's menu (**⋯**), turn on
**On-Screen Gamepad**. The pad is drawn over the desktop: sticks low in each
corner, the d-pad above the left stick, the face buttons above the right one,
bumpers and triggers along the top with Back, Guide and Start between them, and
L3 and R3 beside the sticks. Touches on a control go to the pad; touches
anywhere else still reach the desktop as the pointer. A thumb that slides off a
stick keeps it until it lifts.

While the pad is on, the software keyboard stays down, because it would cover
the sticks. **Show Keyboard** in the same menu still brings it up. A hardware
keyboard works as usual.

## Tilt steering

With the pad on, the same menu offers **Tilt Steering**. Tilting the iPad or
iPhone then works the left stick: tip the right edge down to steer right, and
the top edge away from you for up. About 20 degrees is a full push, and the
first couple of degrees count as centre, so a steady hand doesn't drift.

Straight ahead is the device held as you play: its top edge lifted about 30
degrees toward you from flat. Lying flat on a table is a push up. To make the
way you hold it your centre, hold it so and choose **Set Tilt Center Here**;
the app remembers that angle, in every orientation, and **Reset Tilt Center**
goes back to 30 degrees. The centre is only how far the top edge is lifted:
level from side to side is always straight ahead.

The pad's **TILT** button, above L3 by the left stick, turns tilt steering on
and off in one touch; it is lit while tilt steers. Turn it off in a game's
menus, where tilt would move through them by itself: nothing outside the game
can tell a menu from a race.

If a direction feels backwards, **Tilt Left/Right** and **Tilt Up/Down** in the
display menu each turn their axis round (Normal or Reversed), separately. The
app remembers them. Holding it upright, you
steer by turning it like a steering wheel. A thumb on the left stick takes
over from the tilt until it lifts.

## What a game sees

| control | evdev code | range |
| --- | --- | --- |
| left stick | `ABS_X`, `ABS_Y` | -32768 to 32767, down and right positive |
| right stick | `ABS_RX`, `ABS_RY` | -32768 to 32767 |
| left, right trigger | `ABS_Z`, `ABS_RZ` | 0 to 255 |
| d-pad | `ABS_HAT0X`, `ABS_HAT0Y` | -1, 0, 1 |
| A, B, X, Y | `BTN_SOUTH`, `BTN_EAST`, `BTN_NORTH`, `BTN_WEST` | 0, 1 |
| LB, RB | `BTN_TL`, `BTN_TR` | |
| Back, Start, Guide | `BTN_SELECT`, `BTN_START`, `BTN_MODE` | |
| L3, R3 | `BTN_THUMBL`, `BTN_THUMBR` | |

These are the codes Linux's own Xbox driver uses, so SDL needs no mapping file
for it: SDL 2 lists it as a game controller with every button and axis mapped,
with or without udev. The touch controls are digital, so a trigger is either 0
or 255.

The device is in sysfs as a Linux input device is
(`/sys/class/input/event0`, `/sys/devices/virtual/input/input0` with its
`name`, `id/` and `capabilities/`), which is what SDL and libinput read when
no udev daemon is running.

## Checking it

`evtest` (Devuan: `apt install evtest`) shows the device and prints each event:

```sh
evtest /dev/input/event0
```

Turn on the on-screen pad and press something.

## Without the touch controls

root can drive the pad from a script through `/proc/ish/input`, which is how
the tests do it. `cat /proc/ish/input` lists the devices; `emit TYPE CODE
VALUE` sends one event, and `emit 0 0 0` ends the packet:

```sh
echo "emit 1 304 1" > /proc/ish/input   # A down
echo "emit 0 0 0"   > /proc/ish/input   # report
```

## Limits

- One pad. Two players need a second device, which there is not yet.
- No rumble: the device has no force feedback, and says so.
- A controller paired with the iPad is not passed through yet; only the touch
  controls feed the pad.
- Nothing announces the pad arriving, because it is there from boot; a program
  that waits for a hot-plug event will not see one.
