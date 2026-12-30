//
//  GameControllers.h
//  AOK-Workstation
//
//  Game controllers connected to the device -- Xbox, PlayStation, Switch and
//  MFi pads, by Bluetooth or cable -- as the guest's gamepads,
//  /dev/input/eventN (fs/input.c).
//

#import <Foundation/Foundation.h>

@class UIView;

NS_ASSUME_NONNULL_BEGIN

// Watches for controllers from here on; those already connected count. Main
// thread, once, at launch; the guest need not have booted yet.
void ISHGameControllersStart(void);

// Makes /dev/input/event<pad> what the kernel has: a node while the pad is
// registered, none while it is not. With `current` a guest task.
void ISHGameControllerSyncNode(int pad);

// While this view is on screen a controller's buttons go to the guest alone,
// and do not also move through the app's own controls.
void ISHGameControllersClaimView(UIView *view);

// An event from the on-screen pad, to the player's pad the preferences give it.
// Main thread.
void ISHGameControllersFeedTouch(uint16_t type, uint16_t code, int32_t value);

// For WorkspaceTestHooks: a controller that is not there. iOS makes a
// GCController of its virtual one, so all of this runs as for a real one.
// `command` is connect, disconnect, press, release, stick, trigger, or touch
// for the on-screen pad's A button. Returns what went wrong, or nil.
NSString *_Nullable ISHGameControllersTest(NSString *command, NSArray<NSString *> *args);

NS_ASSUME_NONNULL_END
