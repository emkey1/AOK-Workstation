//
//  GameControllers.m
//  AOK-Workstation
//
//  Game controllers connected to the device (see the header).
//
//  The first controller works event0, the pad that is there from boot, so a
//  game finds it whenever it was started; the on-screen pad works the same one,
//  and fs/input.c combines the two. Each further controller is a pad of its
//  own: event1 to event3 appear with theirs and go when it disconnects. A
//  controller keeps its place while it is connected, and a new one takes the
//  lowest free.
//
//  The on-screen pad can be the second player instead (the preference
//  displayGamepadPlayer): then event1 is there while the pad is on, and
//  controllers pass it over while another place is free.
//
//  Places are given out on the main thread. A controller's changes come on a
//  queue of their own, so the desktop's drawing does not hold them up, and the
//  nodes in /dev are made on another, because that waits for the guest's
//  filesystem.
//

#import <GameController/GameController.h>
#import <UIKit/UIKit.h>
#import "AppDelegate.h"
#import "AppDelegateInternal.h"
#import "GameControllers.h"
#import "UserPreferences.h"
#include "debug.h"
#include "fs/dev.h"
#include "fs/fd.h"
#include "fs/path.h"
#include "fs/input.h"
#include "kernel/fs.h"

extern void ISHApplyIdleTimerPreference(void);

static GCController *_Nullable places[INPUT_MAX_DEVICES];  // main thread
static int touchPad;  // main thread: the pad the on-screen one works, 0 or 1
static dispatch_queue_t eventQueue, nodeQueue;
static BOOL listening;            // on eventQueue: the app is active
static CFAbsoluteTime lastAwake;  // on eventQueue: when -keepAwake last ran
static dispatch_source_t awakeTimer;  // main thread

#pragma mark - What a controller sends

static int32_t StickValue(float v) {
    return (int32_t) lroundf(fmaxf(-1, fminf(1, v)) * 32767);
}

// The whole state of the controller as one packet; the kernel sends the guest
// only what changed.
static void SendState(GCExtendedGamepad *g, int pad) {
    void (^send)(uint16_t, uint16_t, int32_t) = ^(uint16_t type, uint16_t code, int32_t value) {
        input_gamepad_feed(pad, INPUT_PAD_CONTROLLER, type, code, value);
    };
    // xpad's codes: X is BTN_NORTH and Y BTN_WEST though they sit west and
    // north, which is what SDL's mapping for this layout expects.
    send(EV_KEY_, BTN_SOUTH_, g.buttonA.isPressed);
    send(EV_KEY_, BTN_EAST_, g.buttonB.isPressed);
    send(EV_KEY_, BTN_NORTH_, g.buttonX.isPressed);
    send(EV_KEY_, BTN_WEST_, g.buttonY.isPressed);
    send(EV_KEY_, BTN_TL_, g.leftShoulder.isPressed);
    send(EV_KEY_, BTN_TR_, g.rightShoulder.isPressed);
    // Not every controller has these; a missing one reads as not pressed.
    send(EV_KEY_, BTN_SELECT_, g.buttonOptions.isPressed);
    send(EV_KEY_, BTN_START_, g.buttonMenu.isPressed);
    send(EV_KEY_, BTN_MODE_, g.buttonHome.isPressed);
    send(EV_KEY_, BTN_THUMBL_, g.leftThumbstickButton.isPressed);
    send(EV_KEY_, BTN_THUMBR_, g.rightThumbstickButton.isPressed);
    // Up is positive here, and down on Linux.
    send(EV_ABS_, ABS_X_, StickValue(g.leftThumbstick.xAxis.value));
    send(EV_ABS_, ABS_Y_, -StickValue(g.leftThumbstick.yAxis.value));
    send(EV_ABS_, ABS_RX_, StickValue(g.rightThumbstick.xAxis.value));
    send(EV_ABS_, ABS_RY_, -StickValue(g.rightThumbstick.yAxis.value));
    send(EV_ABS_, ABS_Z_, (int32_t) lroundf(g.leftTrigger.value * 255));
    send(EV_ABS_, ABS_RZ_, (int32_t) lroundf(g.rightTrigger.value * 255));
    send(EV_ABS_, ABS_HAT0X_, (int32_t) g.dpad.right.isPressed - (int32_t) g.dpad.left.isPressed);
    send(EV_ABS_, ABS_HAT0Y_, (int32_t) g.dpad.down.isPressed - (int32_t) g.dpad.up.isPressed);
    send(EV_SYN_, SYN_REPORT_, 0);
}

// iOS does not count a controller as use of the device, so the screen would dim
// and lock in the middle of a game. While one is being used, and for two
// minutes after, it stays on; then the user's own setting holds again.
static void KeepAwake(void) {
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (now - lastAwake < 10)
        return;
    lastAwake = now;
    dispatch_async(dispatch_get_main_queue(), ^{
        UIApplication.sharedApplication.idleTimerDisabled = YES;
        if (awakeTimer == nil) {
            awakeTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
            dispatch_source_set_event_handler(awakeTimer, ^{
                dispatch_source_cancel(awakeTimer);
                awakeTimer = nil;
                ISHApplyIdleTimerPreference();
            });
            dispatch_activate(awakeTimer);
        }
        dispatch_source_set_timer(awakeTimer, dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_SEC),
                                  DISPATCH_TIME_FOREVER, NSEC_PER_SEC);
    });
}

#pragma mark - The nodes

void ISHGameControllerSyncNode(int pad) {
    char path[32];
    snprintf(path, sizeof(path), "/dev/input/event%d", pad);
    dev_t_ device = dev_make(INPUT_MAJOR, INPUT_EVDEV_MINOR_BASE + pad);
    if (input_device_present(pad)) {
        EnsureCharacterDevice(path, S_IFCHR|0666, device);
        return;
    }
    struct statbuf stat;
    if (generic_statat(AT_PWD, path, &stat, AT_SYMLINK_NOFOLLOW_) == 0 &&
            S_ISCHR(stat.mode) && stat.rdev == device)
        generic_unlinkat(AT_PWD, path);
}

// The guest may still be starting when a controller is there from launch, so
// this waits for it: a try a second, for a minute.
static void SyncNodeInGuest(int pad, int tries) {
    if (ISHGuestHalted() || ISHGuestSuspended())
        return;
    if (ISHRunAsGuestInit(^{ ISHGameControllerSyncNode(pad); }) || tries <= 1)
        return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), nodeQueue, ^{
        SyncNodeInGuest(pad, tries - 1);
    });
}

#pragma mark - Controllers coming and going

static void Connected(GCController *controller) {
    GCExtendedGamepad *g = controller.extendedGamepad;
    // A remote, or anything else without a pad's two sticks.
    if (g == nil)
        return;
    int pad = -1;
    for (int i = INPUT_MAX_DEVICES - 1; i >= 0; i--) {
        if (places[i] == controller)
            return;
        if (places[i] == nil && !(i > 0 && i == touchPad))
            pad = i;
    }
    // With every other place taken it shares the on-screen pad's.
    if (pad < 0 && places[touchPad] == nil)
        pad = touchPad;
    const char *name = (controller.vendorName ?: @"a controller").UTF8String;
    if (pad < 0) {
        printk("gamepad: %s has no place, %d are connected\n", name, INPUT_MAX_DEVICES);
        return;
    }
    int err = input_gamepad_register(pad);
    if (err < 0) {
        printk("gamepad: %s: event%d could not be made (%d)\n", name, pad, err);
        return;
    }
    places[pad] = controller;
    controller.playerIndex = (GCControllerPlayerIndex) pad;  // its lights
    controller.handlerQueue = eventQueue;
    // iOS keeps some presses of these for itself: a screenshot, the Home
    // Screen's games. A game in the guest wants them.
    if (@available(iOS 14.0, *)) {
        g.buttonMenu.preferredSystemGestureState = GCSystemGestureStateDisabled;
        g.buttonOptions.preferredSystemGestureState = GCSystemGestureStateDisabled;
        g.buttonHome.preferredSystemGestureState = GCSystemGestureStateDisabled;
    }
    g.valueChangedHandler = ^(GCExtendedGamepad *gamepad, __unused GCControllerElement *element) {
        if (!listening)
            return;
        SendState(gamepad, pad);
        KeepAwake();
    };
    // What is held already.
    dispatch_async(eventQueue, ^{
        if (listening)
            SendState(g, pad);
    });
    dispatch_async(nodeQueue, ^{ SyncNodeInGuest(pad, 60); });
    printk("gamepad: %s (%s) is /dev/input/event%d\n", name, controller.productCategory.UTF8String, pad);
}

// A pad after the first goes when nothing works it any longer.
static void RemoveIfUnused(int pad) {
    if (pad == 0 || places[pad] != nil || touchPad == pad)
        return;
    dispatch_sync(eventQueue, ^{ input_device_unregister(pad); });
    dispatch_async(nodeQueue, ^{ SyncNodeInGuest(pad, 60); });
}

static void Disconnected(GCController *controller) {
    for (int pad = 0; pad < INPUT_MAX_DEVICES; pad++) {
        if (places[pad] != controller)
            continue;
        controller.extendedGamepad.valueChangedHandler = nil;
        places[pad] = nil;
        // After any change that is already on its way, or it would press the
        // button again. Pad 0 stays, at rest: it is there with no controller.
        // This waits for the queue so that a controller taking the place next
        // finds it empty.
        dispatch_sync(eventQueue, ^{ input_gamepad_release(pad, INPUT_PAD_CONTROLLER); });
        RemoveIfUnused(pad);
        printk("gamepad: event%d's controller is gone\n", pad);
    }
}

#pragma mark - The on-screen pad's place

// Follows the preferences, from launch on, so that the second player is there
// before a game starts.
static void UpdateTouchPad(void) {
    UserPreferences *prefs = UserPreferences.shared;
    int want = prefs.displayGamepad && prefs.displayGamepadPlayer == 2 ? 1 : 0;
    if (want == touchPad)
        return;
    if (want > 0) {
        int err = input_gamepad_register(want);
        if (err < 0) {
            printk("gamepad: event%d could not be made for the on-screen pad (%d)\n", want, err);
            return;
        }
        dispatch_async(nodeQueue, ^{ SyncNodeInGuest(want, 60); });
    }
    int old = touchPad;
    touchPad = want;
    // What a thumb still holds is sent to the new pad when it next moves.
    input_gamepad_release(old, INPUT_PAD_TOUCH);
    RemoveIfUnused(old);
    printk("gamepad: the on-screen pad is /dev/input/event%d\n", want);
}

void ISHGameControllersFeedTouch(uint16_t type, uint16_t code, int32_t value) {
    input_gamepad_feed(touchPad, INPUT_PAD_TOUCH, type, code, value);
}

#pragma mark - The app in front

// iOS sends an app that is not in front nothing, the release of a held button
// included, so everything is let go on the way out and read again on the way in.
static void SetListening(BOOL on) {
    dispatch_async(eventQueue, ^{ listening = on; });
    for (int pad = 0; pad < INPUT_MAX_DEVICES; pad++) {
        GCExtendedGamepad *g = places[pad].extendedGamepad;
        if (g == nil)
            continue;
        dispatch_async(eventQueue, ^{
            if (on)
                SendState(g, pad);
            else
                input_gamepad_release(pad, INPUT_PAD_CONTROLLER);
        });
    }
}

void ISHGameControllersStart(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        eventQueue = dispatch_queue_create("app.ish.gamepad.events",
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0));
        nodeQueue = dispatch_queue_create("app.ish.gamepad.nodes", DISPATCH_QUEUE_SERIAL);
        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        NSOperationQueue *main = NSOperationQueue.mainQueue;
        [center addObserverForName:GCControllerDidConnectNotification object:nil queue:main
                        usingBlock:^(NSNotification *note) { Connected(note.object); }];
        [center addObserverForName:GCControllerDidDisconnectNotification object:nil queue:main
                        usingBlock:^(NSNotification *note) { Disconnected(note.object); }];
        [center addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:main
                        usingBlock:^(__unused NSNotification *note) { SetListening(YES); }];
        [center addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:main
                        usingBlock:^(__unused NSNotification *note) { SetListening(NO); }];
        // (Posted on whichever thread wrote the default.)
        [center addObserverForName:NSUserDefaultsDidChangeNotification object:nil queue:nil
                        usingBlock:^(__unused NSNotification *note) {
            dispatch_async(dispatch_get_main_queue(), ^{ UpdateTouchPad(); });
        }];
        UpdateTouchPad();
        SetListening(UIApplication.sharedApplication.applicationState == UIApplicationStateActive);
        for (GCController *controller in GCController.controllers)
            Connected(controller);
    });
}

void ISHGameControllersClaimView(UIView *view) {
    if (@available(iOS 18.0, *)) {
        GCEventInteraction *interaction = [[GCEventInteraction alloc] init];
        interaction.handledEventTypes = GCUIEventTypeGamepad;
        [view addInteraction:interaction];
    }
}

#pragma mark - A controller for tests

NSString *ISHGameControllersTest(NSString *command, NSArray<NSString *> *args) {
    // What the on-screen pad sends for its A button.
    if ([command isEqualToString:@"touch"] && args.count == 1) {
        ISHGameControllersFeedTouch(EV_KEY_, BTN_SOUTH_, args[0].intValue);
        ISHGameControllersFeedTouch(EV_SYN_, SYN_REPORT_, 0);
        return nil;
    }
    if (@available(iOS 17.0, *)) {
        static GCVirtualController *virtual;  // iOS makes one at a time
        if ([command isEqualToString:@"connect"]) {
            GCVirtualControllerConfiguration *config = [GCVirtualControllerConfiguration new];
            config.elements = [NSSet setWithArray:@[
                GCInputLeftThumbstick, GCInputRightThumbstick, GCInputButtonA, GCInputButtonB,
                GCInputButtonX, GCInputButtonY, GCInputLeftShoulder, GCInputRightShoulder,
                GCInputLeftTrigger, GCInputRightTrigger, GCInputDirectionPad]];
            config.hidden = YES;
            virtual = [[GCVirtualController alloc] initWithConfiguration:config];
            [virtual connectWithReplyHandler:^(NSError *error) {
                if (error != nil)
                    printk("gamepad: the virtual controller: %s\n", error.localizedDescription.UTF8String);
            }];
            return nil;
        }
        if (virtual == nil)
            return @"no virtual controller; gamepad connect first";
        if ([command isEqualToString:@"disconnect"]) {
            [virtual disconnect];
            virtual = nil;
            return nil;
        }
        // Elements by GameController's own names: "Button A", with _ for the space.
        NSString *element = [args.firstObject stringByReplacingOccurrencesOfString:@"_" withString:@" "];
        if ([command isEqualToString:@"press"] && args.count == 1)
            [virtual setValue:1 forButtonElement:element];
        else if ([command isEqualToString:@"release"] && args.count == 1)
            [virtual setValue:0 forButtonElement:element];
        else if ([command isEqualToString:@"trigger"] && args.count == 2)
            [virtual setValue:args[1].doubleValue forButtonElement:element];
        else if ([command isEqualToString:@"stick"] && args.count == 3)
            [virtual setPosition:CGPointMake(args[1].doubleValue, args[2].doubleValue)
                forDirectionPadElement:element];
        else
            return @"gamepad: connect, disconnect, press E, release E, trigger E V or stick E X Y";
        return nil;
    }
    return @"needs iOS 17";
}
