//
//  DisplayGamepadView.h
//  AOK-Workstation
//
//  The Display's on-screen gamepad: two sticks, a d-pad, A/B/X/Y, bumpers,
//  triggers, Back, Start and Guide, drawn over the desktop and fed to the
//  guest as the virtual gamepad, /dev/input/event0 (fs/input.c).
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface DisplayGamepadView : UIView

// Lets go of everything held -- sticks centred, buttons up -- and tells the
// guest so. Called when the pad is hidden, so nothing stays pressed.
- (void)releaseAll;

@end

NS_ASSUME_NONNULL_END
