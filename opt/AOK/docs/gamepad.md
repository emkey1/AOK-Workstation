# The gamepad: `/dev/input/event0`

*This needs build 575 (version 1.3.2) or later.*

AOK-Workstation gives the guest one game controller, **AOK-Workstation Virtual
Gamepad**, at `/dev/input/event0`. It is an evdev device laid out like an Xbox
pad: two sticks, a d-pad, A/B/X/Y, two bumpers, two analogue triggers, Back,
Start, Guide, and the two stick clicks. Games find it the way they find a pad
plugged into a Linux PC, so a game that takes a controller needs nothing set up.

It is worked by a real controller connected to your iPad or iPhone, by controls
drawn on the screen, or by both.

## A controller of your own

*This needs build 582 or later. It has been tested with iOS's virtual controller
only, not yet with a real one. If you have one, please
[tell us](https://github.com/emkey1/AOK-Workstation/issues) which it is and how
it does, with what `dmesg | grep gamepad` says.*

Connect it to the device as for any iPad game: pair it in **iOS Settings →
Bluetooth**, or plug it in. An Xbox, PlayStation, Switch Pro or MFi controller
that iOS takes as a game controller works, and there is nothing to turn on in
AOK-Workstation. The first one connected works `event0`, before or after the
game starts.

Up to four can be connected, one for each player. The second is a pad of its
own at `/dev/input/event1`, and so on to `event3`; each is there while its
controller is connected and gone when it disconnects. Connect them **before**
starting the game: some games look for controllers only then. A controller that
connects again takes the first free place. `cat /proc/ish/input` lists the pads,
and `dmesg | grep gamepad` says which controller is which.

- **Every control works**, with sticks and triggers as fine as the controller
  reports them. Menu is Start, Options (Create, View, −) is Back, and the
  controller's logo button is Guide. While AOK-Workstation is in front it asks
  iOS to leave those three to the game, so they take no screenshot and open no
  menu of iOS's.
- **It works wherever AOK-Workstation is in front**, in a terminal as well as in
  the Wayland display. iOS gives a controller to the app in front only: when you
  switch away, everything held is let go.
- **The screen stays on** while a controller is in use, and for two minutes
  after.
- **With the on-screen gamepad on as well**, both work the first pad, unless
  you make the on-screen one [player 2](#two-players). A button is
  down while either holds it, and a stick goes by whichever is pushed further.
  Turn [Tilt Steering](#tilt-steering) off when the device stands on a table or
  in a stand: its angle would push the left stick by itself.

## Two players

*This needs build 582 or later.*

- **Two controllers:** connect both, then start the game. The first connected
  is player 1.
- **One controller and the screen:** turn the on-screen gamepad on, open the
  display's menu again and tap **Gamepad Player** so it says 2. The on-screen
  pad is then `event1`, a pad of its own, and the controller is player 1. Do it
  before starting the game. The app remembers it; tap it again for player 1.

While the on-screen pad is player 2, a second controller is player 3. If two
were connected already, the on-screen pad shares player 2 with the second.
Many games ask for the players' controllers in their own settings, or have
each player press a button to join.

## On the screen

In the Wayland display's menu (**⋯**), turn on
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
with or without udev. The touch controls are digital, so there a trigger is
either 0 or 255; a controller's triggers give everything between.

The device is in sysfs as a Linux input device is
(`/sys/class/input/event0`, `/sys/devices/virtual/input/input0` with its
`name`, `id/` and `capabilities/`), which is what SDL and libinput read when
no udev daemon is running.

## Checking it

`evtest` (Devuan: `apt install evtest`) shows the device and prints each event:

```sh
evtest /dev/input/event0
```

Press something on the controller, or turn on the on-screen pad and press
something there.

## From a script

root can drive the pad from a script through `/proc/ish/input`, which is how
the tests do it. `cat /proc/ish/input` lists the pads; `emit TYPE CODE
VALUE` sends one event, and `emit 0 0 0` ends the packet:

```sh
echo "emit 1 304 1" > /proc/ish/input   # A down
echo "emit 0 0 0"   > /proc/ish/input   # report
```

From build 582, `gamepad 1` adds a second pad, `emit 1 TYPE CODE VALUE` works
it, and `unplug 1` takes it away. That makes no node in `/dev/input`, as a
controller does; `mknod /dev/input/event1 c 13 65` makes one.

## Limits

- No rumble: the device has no force feedback, and says so. Nor are a
  controller's motion sensors, touchpad, lights or paddles passed on.
- No remotes, and no other device that iOS does not take for a full game
  controller, with two sticks.
- No udev event announces a second controller. A program that watches
  `/dev/input` sees its node appear; one that waits for udev finds it when the
  program is next started. The first pad is there from boot, so no program has
  to wait for it.
- Up to build 581 there was one pad, and only the touch controls worked it.
