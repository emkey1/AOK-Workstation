//
//  DisplayGamepadView.h
//  AOK-Workstation
//
//  The Display's on-screen gamepad: two sticks, a d-pad, A/B/X/Y, bumpers,
//  triggers, Back, Start and Guide, drawn over the desktop and fed to the
//  guest as the virtual gamepad, /dev/input/event0 (fs/input.c), or as the
//  second player's, event1.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface DisplayGamepadView : UIView

// Lets go of everything held -- sticks centred, buttons up -- and tells the
// guest so. Called when the pad is hidden, so nothing stays pressed.
- (void)releaseAll;

// Tilting the device works the left stick while this is on and the pad is on
// screen (DisplayTilt.h). A thumb on the stick takes precedence.
@property (nonatomic) BOOL tiltEnabled;
// Makes the angle the device is held at now tilt steering's centre (the
// preference displayGamepadTiltCentre). NO, changing nothing, if there is
// no motion reading yet.
- (BOOL)setTiltCentreHere;

@end

NS_ASSUME_NONNULL_END
