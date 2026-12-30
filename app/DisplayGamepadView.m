//
//  DisplayGamepadView.m
//  AOK-Workstation
//
//  The Display's on-screen gamepad (see the header).
//
//  Every control is a region with what it sends. A touch belongs to the
//  control it began on until it ends, so a thumb can slide a stick past its
//  ring or roll across the d-pad without letting go. Touches that begin
//  anywhere else fall through (-hitTest:withEvent:) to the desktop beneath,
//  which keeps the pointer working around the pad.
//
//  Events go straight to the kernel's device, one packet per change, from
//  the main thread: input_gamepad_feed() only takes locks and queues. Which
//  pad they work is GameControllers.m's to say: the first, which a controller
//  connected to the device can work at the same time, or the second.
//

#import <CoreMotion/CoreMotion.h>
#import "DisplayGamepadView.h"
#include "DisplayTilt.h"
#import "GameControllers.h"
#import "UserPreferences.h"
#include "debug.h"
#include "fs/input.h"

typedef NS_ENUM(NSInteger, GamepadControlKind) {
    GamepadControlButton,    // a key code, 1 while held
    GamepadControlTrigger,   // an axis, 255 while held
    GamepadControlStick,     // two axes, -32767..32767
    GamepadControlDpad,      // the hat, -1..1 on each axis
    GamepadControlTilt,      // turns tilt steering on and off; sends nothing
};

@interface GamepadControl : NSObject
@property GamepadControlKind kind;
@property NSString *label;
@property uint16_t code;     // the key, the trigger's axis, or a stick's X axis
@property uint16_t code2;    // a stick's Y axis
@property CGPoint center;
@property CGFloat radius;
@property BOOL round;        // drawn as a circle, else a rounded rectangle
@property CGRect rect;       // for the rectangles
@property CGPoint value;     // a stick's deflection or the d-pad's direction
@property BOOL held;
@end

@implementation GamepadControl
- (BOOL)containsPoint:(CGPoint)p slop:(CGFloat)slop {
    if (self.round)
        return hypot(p.x - self.center.x, p.y - self.center.y) <= self.radius + slop;
    return CGRectContainsPoint(CGRectInset(self.rect, -slop, -slop), p);
}
@end

@implementation DisplayGamepadView {
    NSArray<GamepadControl *> *_controls;
    NSMapTable<UITouch *, GamepadControl *> *_touches;
    UIImpactFeedbackGenerator *_haptic;
    // Tilt steering: CoreMotion's gravity, 60 times a second, while tilt is on
    // and the pad is on screen, measured from the centre angle the
    // preferences hold. _lastGravity is the latest reading, for setting the
    // centre to how the device is held.
    CMMotionManager *_motion;
    BOOL _haveGravity;
    CMAcceleration _lastGravity;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = UIColor.clearColor;
        self.opaque = NO;
        self.multipleTouchEnabled = YES;
        self.contentMode = UIViewContentModeRedraw;
        self.accessibilityLabel = NSLocalizedString(@"On-screen gamepad", @"Accessibility label for the Wayland display's on-screen gamepad");
        _touches = [NSMapTable weakToStrongObjectsMapTable];
        _haptic = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
        _controls = [self makeControls];
    }
    return self;
}

- (GamepadControl *)control:(GamepadControlKind)kind label:(NSString *)label code:(uint16_t)code {
    GamepadControl *c = [GamepadControl new];
    c.kind = kind;
    c.label = label;
    c.code = code;
    return c;
}

- (NSArray<GamepadControl *> *)makeControls {
    GamepadControl *leftStick = [self control:GamepadControlStick label:@"" code:ABS_X_];
    leftStick.code2 = ABS_Y_;
    GamepadControl *rightStick = [self control:GamepadControlStick label:@"" code:ABS_RX_];
    rightStick.code2 = ABS_RY_;
    return @[
        leftStick, rightStick,
        [self control:GamepadControlDpad label:@"" code:0],
        // xpad's codes: X is BTN_NORTH and Y BTN_WEST though they sit west and
        // north, which is what SDL's mapping for this layout expects.
        [self control:GamepadControlButton label:@"A" code:BTN_SOUTH_],
        [self control:GamepadControlButton label:@"B" code:BTN_EAST_],
        [self control:GamepadControlButton label:@"X" code:BTN_NORTH_],
        [self control:GamepadControlButton label:@"Y" code:BTN_WEST_],
        [self control:GamepadControlButton label:@"LB" code:BTN_TL_],
        [self control:GamepadControlButton label:@"RB" code:BTN_TR_],
        [self control:GamepadControlTrigger label:@"LT" code:ABS_Z_],
        [self control:GamepadControlTrigger label:@"RT" code:ABS_RZ_],
        [self control:GamepadControlButton label:@"◀◀" code:BTN_SELECT_],
        [self control:GamepadControlButton label:@"▶▶" code:BTN_START_],
        [self control:GamepadControlButton label:@"●" code:BTN_MODE_],
        [self control:GamepadControlButton label:@"L3" code:BTN_THUMBL_],
        [self control:GamepadControlButton label:@"R3" code:BTN_THUMBR_],
        [self control:GamepadControlTilt label:NSLocalizedString(@"TILT", @"On-screen gamepad button that turns tilt steering on and off; keep it short, it is drawn small") code:0],
    ];
}

- (GamepadControl *)controlLabelled:(NSString *)label kind:(GamepadControlKind)kind {
    for (GamepadControl *c in _controls)
        if (c.kind == kind && [c.label isEqualToString:label])
            return c;
    return nil;
}

// Where everything goes, from the view's size: sticks low in each corner, the
// d-pad above the left one and the face buttons above the right one, as a
// thumb reaches them; shoulders along the top edge, with Back, Guide and Start
// between them, where a pad has them. (Centred at the bottom they sat under
// R3 on a portrait iPad.)
- (void)layoutSubviews {
    [super layoutSubviews];
    CGSize s = self.bounds.size;
    CGFloat unit = MIN(MAX(MIN(s.width, s.height) * 0.11, 38.0), 70.0); // a stick's ring radius
    CGFloat margin = unit * 0.5;
    CGFloat button = unit * 0.42;

    GamepadControl *leftStick = nil, *rightStick = nil, *dpad = nil;
    for (GamepadControl *c in _controls) {
        if (c.kind == GamepadControlStick && c.code == ABS_X_) leftStick = c;
        if (c.kind == GamepadControlStick && c.code == ABS_RX_) rightStick = c;
        if (c.kind == GamepadControlDpad) dpad = c;
    }
    leftStick.round = rightStick.round = YES;
    leftStick.radius = rightStick.radius = unit;
    leftStick.center = CGPointMake(margin + unit, s.height - margin - unit);
    rightStick.center = CGPointMake(s.width - margin - unit * 3.2, s.height - margin - unit);

    dpad.round = NO;
    CGFloat dsize = unit * 1.7;
    dpad.rect = CGRectMake(margin + unit - dsize / 2, leftStick.center.y - unit * 1.35 - dsize,
                           dsize, dsize);
    dpad.center = CGPointMake(CGRectGetMidX(dpad.rect), CGRectGetMidY(dpad.rect));

    CGPoint face = CGPointMake(s.width - margin - unit * 1.1, s.height - margin - unit * 2.4);
    CGFloat spread = button * 1.55;
    NSDictionary<NSString *, NSValue *> *faceOffsets = @{
        @"A": [NSValue valueWithCGPoint:CGPointMake(0, spread)],
        @"B": [NSValue valueWithCGPoint:CGPointMake(spread, 0)],
        @"X": [NSValue valueWithCGPoint:CGPointMake(-spread, 0)],
        @"Y": [NSValue valueWithCGPoint:CGPointMake(0, -spread)],
    };
    for (NSString *label in faceOffsets) {
        GamepadControl *c = [self controlLabelled:label kind:GamepadControlButton];
        CGPoint o = faceOffsets[label].CGPointValue;
        c.round = YES;
        c.radius = button;
        c.center = CGPointMake(face.x + o.x, face.y + o.y);
    }

    CGFloat shoulderW = unit * 1.5, shoulderH = unit * 0.62, gap = unit * 0.15;
    struct { NSString *label; GamepadControlKind kind; BOOL right; int row; } shoulders[] = {
        {@"LT", GamepadControlTrigger, NO, 0}, {@"LB", GamepadControlButton, NO, 1},
        {@"RT", GamepadControlTrigger, YES, 0}, {@"RB", GamepadControlButton, YES, 1},
    };
    for (size_t i = 0; i < sizeof(shoulders) / sizeof(shoulders[0]); i++) {
        GamepadControl *c = [self controlLabelled:shoulders[i].label kind:shoulders[i].kind];
        CGFloat x = shoulders[i].right ? s.width - margin - shoulderW : margin;
        CGFloat y = margin + shoulders[i].row * (shoulderH + gap);
        c.round = NO;
        c.rect = CGRectMake(x, y, shoulderW, shoulderH);
        c.center = CGPointMake(CGRectGetMidX(c.rect), CGRectGetMidY(c.rect));
    }

    CGFloat small = button * 0.75;
    NSArray<NSString *> *centre = @[@"◀◀", @"●", @"▶▶"];
    for (NSUInteger i = 0; i < centre.count; i++) {
        GamepadControl *c = [self controlLabelled:centre[i] kind:GamepadControlButton];
        c.round = YES;
        c.radius = small;
        c.center = CGPointMake(s.width / 2 + ((CGFloat) i - 1) * small * 3.0, margin + small);
    }
    // The stick clicks, which a touch stick cannot press: small buttons
    // beside each stick, on the inner side.
    GamepadControl *l3 = [self controlLabelled:@"L3" kind:GamepadControlButton];
    GamepadControl *r3 = [self controlLabelled:@"R3" kind:GamepadControlButton];
    l3.round = r3.round = YES;
    l3.radius = r3.radius = small;
    l3.center = CGPointMake(leftStick.center.x + unit + small * 1.6, leftStick.center.y + unit - small);
    r3.center = CGPointMake(rightStick.center.x - unit - small * 1.6, rightStick.center.y + unit - small);
    // Tilt on and off, above L3 beside the left stick, for the left thumb:
    // a game's menus are no place for tilt (it moves through them by itself),
    // and nothing outside the game can tell a menu from a race, so the player
    // switches it, in one touch.
    GamepadControl *tilt = nil;
    for (GamepadControl *c in _controls)
        if (c.kind == GamepadControlTilt)
            tilt = c;
    tilt.round = NO;
    CGSize tiltSize = CGSizeMake(small * 3.4, small * 1.7);
    tilt.rect = CGRectMake(l3.center.x - tiltSize.width / 2, l3.center.y - small * 3.2 - tiltSize.height / 2,
                           tiltSize.width, tiltSize.height);
    tilt.center = CGPointMake(CGRectGetMidX(tilt.rect), CGRectGetMidY(tilt.rect));
    [self setNeedsDisplay];
}

#pragma mark - Touches

- (GamepadControl *)controlAtPoint:(CGPoint)p {
    // Exact hits first, then within a little slop, so neighbours never steal
    // a touch that landed squarely on something.
    for (GamepadControl *c in _controls)
        if ([c containsPoint:p slop:0])
            return c;
    for (GamepadControl *c in _controls)
        if ([c containsPoint:p slop:8])
            return c;
    return nil;
}

- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    if (self.hidden || !self.userInteractionEnabled)
        return nil;
    return [self controlAtPoint:point] != nil ? self : nil;
}

- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    for (UITouch *t in touches) {
        GamepadControl *c = [self controlAtPoint:[t locationInView:self]];
        if (c == nil)
            continue;
        [_touches setObject:c forKey:t];
        [self press:c with:t];
    }
}

- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    for (UITouch *t in touches) {
        GamepadControl *c = [_touches objectForKey:t];
        if (c.kind == GamepadControlStick || c.kind == GamepadControlDpad)
            [self press:c with:t];
    }
}

- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    for (UITouch *t in touches) {
        GamepadControl *c = [_touches objectForKey:t];
        if (c == nil)
            continue;
        [_touches removeObjectForKey:t];
        // Another finger may still be on the same control.
        BOOL stillHeld = NO;
        for (UITouch *other in _touches)
            if ([_touches objectForKey:other] == c)
                stillHeld = YES;
        if (!stillHeld)
            [self let:c];
    }
}

- (void)touchesCancelled:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    [self touchesEnded:touches withEvent:event];
}

#pragma mark - What the controls send

- (void)send:(uint16_t)type code:(uint16_t)code value:(int32_t)value {
    ISHGameControllersFeedTouch(type, code, value);
}

- (void)report {
    [self send:EV_SYN_ code:SYN_REPORT_ value:0];
    [self setNeedsDisplay];
}

- (void)press:(GamepadControl *)c with:(UITouch *)t {
    CGPoint p = [t locationInView:self];
    if (c.kind == GamepadControlTilt) {
        // The preference, so the display menu's Tilt Steering agrees; the
        // display applies it back to tiltEnabled.
        [_haptic impactOccurred];
        c.held = YES;
        BOOL on = !self.tiltEnabled;
        self.tiltEnabled = on;
        UserPreferences.shared.displayGamepadTilt = on;
        return;
    }
    switch (c.kind) {
        case GamepadControlButton:
        case GamepadControlTrigger:
            if (!c.held)
                [_haptic impactOccurred];
            c.held = YES;
            if (c.kind == GamepadControlButton)
                [self send:EV_KEY_ code:c.code value:1];
            else
                [self send:EV_ABS_ code:c.code value:255];
            break;
        case GamepadControlStick: {
            CGFloat dx = (p.x - c.center.x) / c.radius, dy = (p.y - c.center.y) / c.radius;
            CGFloat len = hypot(dx, dy);
            if (len > 1.0) {
                dx /= len;
                dy /= len;
            }
            c.held = YES;
            c.value = CGPointMake(dx, dy);
            // Down is positive on Linux's Y axes, as it is in UIKit.
            [self send:EV_ABS_ code:c.code value:(int32_t) lround(dx * 32767)];
            [self send:EV_ABS_ code:c.code2 value:(int32_t) lround(dy * 32767)];
            break;
        }
        case GamepadControlDpad: {
            CGFloat dx = p.x - c.center.x, dy = p.y - c.center.y;
            CGFloat dead = c.rect.size.width * 0.12;
            int hx = 0, hy = 0;
            // Eight ways: an axis counts once the thumb is past the dead zone
            // and not mostly along the other axis.
            if (fabs(dx) > dead && fabs(dx) > fabs(dy) * 0.414)
                hx = dx > 0 ? 1 : -1;
            if (fabs(dy) > dead && fabs(dy) > fabs(dx) * 0.414)
                hy = dy > 0 ? 1 : -1;
            if (!c.held || (int) c.value.x != hx || (int) c.value.y != hy) {
                if (hx != 0 || hy != 0)
                    [_haptic impactOccurred];
            }
            c.held = YES;
            c.value = CGPointMake(hx, hy);
            [self send:EV_ABS_ code:ABS_HAT0X_ value:hx];
            [self send:EV_ABS_ code:ABS_HAT0Y_ value:hy];
            break;
        }
        case GamepadControlTilt:
            break;  // handled above
    }
    [self report];
}

- (void)let:(GamepadControl *)c {
    c.held = NO;
    if (c.kind == GamepadControlTilt) {
        [self setNeedsDisplay];
        return;
    }
    switch (c.kind) {
        case GamepadControlButton:
            [self send:EV_KEY_ code:c.code value:0];
            break;
        case GamepadControlTrigger:
            [self send:EV_ABS_ code:c.code value:0];
            break;
        case GamepadControlStick:
            c.value = CGPointZero;
            [self send:EV_ABS_ code:c.code value:0];
            [self send:EV_ABS_ code:c.code2 value:0];
            break;
        case GamepadControlDpad:
            c.value = CGPointZero;
            [self send:EV_ABS_ code:ABS_HAT0X_ value:0];
            [self send:EV_ABS_ code:ABS_HAT0Y_ value:0];
            break;
        case GamepadControlTilt:
            break;
    }
    [self report];
}

- (void)releaseAll {
    [_touches removeAllObjects];
    for (GamepadControl *c in _controls)
        if (c.held)
            [self let:c];
}

- (void)willMoveToWindow:(UIWindow *)newWindow {
    [super willMoveToWindow:newWindow];
    if (newWindow == nil)
        [self releaseAll];
}

- (void)didMoveToWindow {
    [super didMoveToWindow];
    [self updateTilt];
}

- (void)setHidden:(BOOL)hidden {
    [super setHidden:hidden];
    [self updateTilt];
}

#pragma mark - Tilt steering

- (void)setTiltEnabled:(BOOL)tiltEnabled {
    if (_tiltEnabled == tiltEnabled)
        return;
    _tiltEnabled = tiltEnabled;
    [self updateTilt];
    [self setNeedsDisplay];  // the TILT button shows the state
}

- (BOOL)setTiltCentreHere {
    if (!_haveGravity)
        return NO;
    int orientation = (int) self.window.windowScene.interfaceOrientation;
    double degrees = display_tilt_centre_degrees(
        (display_tilt_vec){_lastGravity.x, _lastGravity.y, _lastGravity.z}, orientation);
    UserPreferences.shared.displayGamepadTiltCentre = degrees;
    // What was measured, for when a direction seems wrong: dmesg shows it.
    printk("tilt: centre set to %.1f degrees (gravity %.3f %.3f %.3f, interface orientation %d)\n",
           degrees, _lastGravity.x, _lastGravity.y, _lastGravity.z, orientation);
    return YES;
}

- (GamepadControl *)leftStick {
    for (GamepadControl *c in _controls)
        if (c.kind == GamepadControlStick && c.code == ABS_X_)
            return c;
    return nil;
}

// Runs the motion updates exactly while tilt is on and the pad can be seen.
- (void)updateTilt {
    BOOL run = _tiltEnabled && self.window != nil && !self.hidden;
    if (run && _motion == nil) {
        CMMotionManager *motion = [[CMMotionManager alloc] init];
        if (!motion.deviceMotionAvailable)
            return;
        _motion = motion;
        _haveGravity = NO;
        motion.deviceMotionUpdateInterval = 1.0 / 60;
        __weak DisplayGamepadView *weakSelf = self;
        [motion startDeviceMotionUpdatesToQueue:NSOperationQueue.mainQueue
                                    withHandler:^(CMDeviceMotion *m, __unused NSError *error) {
            if (m != nil)
                [weakSelf tiltWithGravity:m.gravity];
        }];
    } else if (!run && _motion != nil) {
        [_motion stopDeviceMotionUpdates];
        _motion = nil;
        // Steering stops centred, unless a thumb has the stick.
        GamepadControl *stick = [self leftStick];
        if (stick != nil && !stick.held && !CGPointEqualToPoint(stick.value, CGPointZero)) {
            stick.value = CGPointZero;
            [self send:EV_ABS_ code:stick.code value:0];
            [self send:EV_ABS_ code:stick.code2 value:0];
            [self report];
        }
    }
}

- (void)tiltWithGravity:(CMAcceleration)g {
    _lastGravity = g;
    _haveGravity = YES;
    GamepadControl *stick = [self leftStick];
    // A thumb on the stick overrides the tilt; it takes over again on release.
    if (stick == nil || stick.held)
        return;
    int orientation = (int) self.window.windowScene.interfaceOrientation;
    int32_t x, y;
    display_tilt_vec centre = display_tilt_centre(UserPreferences.shared.displayGamepadTiltCentre, orientation);
    display_tilt_axes((display_tilt_vec){g.x, g.y, g.z}, centre, orientation, &x, &y);
    display_tilt_reverse((int) UserPreferences.shared.displayGamepadTiltReverse, &x, &y);
    CGPoint value = CGPointMake(x / 32767.0, y / 32767.0);
    if (CGPointEqualToPoint(value, stick.value))
        return;
    stick.value = value;
    [self send:EV_ABS_ code:stick.code value:x];
    [self send:EV_ABS_ code:stick.code2 value:y];
    [self report];
}

#pragma mark - Drawing

- (void)drawRect:(CGRect)rect {
    UIColor *fill = [UIColor colorWithWhite:1.0 alpha:0.14];
    UIColor *pressed = [UIColor colorWithWhite:1.0 alpha:0.38];
    UIColor *edge = [UIColor colorWithWhite:1.0 alpha:0.45];
    UIColor *text = [UIColor colorWithWhite:1.0 alpha:0.85];
    for (GamepadControl *c in _controls) {
        UIBezierPath *shape;
        switch (c.kind) {
            case GamepadControlStick: {
                shape = [UIBezierPath bezierPathWithArcCenter:c.center radius:c.radius startAngle:0
                                                    endAngle:2 * M_PI clockwise:YES];
                [fill setFill];
                [shape fill];
                [edge setStroke];
                shape.lineWidth = 1.5;
                [shape stroke];
                CGPoint knob = CGPointMake(c.center.x + c.value.x * c.radius * 0.6,
                                           c.center.y + c.value.y * c.radius * 0.6);
                UIBezierPath *thumb = [UIBezierPath bezierPathWithArcCenter:knob radius:c.radius * 0.42
                                                                 startAngle:0 endAngle:2 * M_PI clockwise:YES];
                [(c.held ? pressed : fill) setFill];
                [thumb fill];
                [edge setStroke];
                [thumb stroke];
                continue;
            }
            case GamepadControlDpad: {
                CGRect r = c.rect;
                CGFloat arm = r.size.width / 3;
                NSArray<NSValue *> *arms = @[
                    [NSValue valueWithCGRect:CGRectMake(r.origin.x + arm, r.origin.y, arm, arm)],          // up
                    [NSValue valueWithCGRect:CGRectMake(r.origin.x + arm, r.origin.y + 2 * arm, arm, arm)], // down
                    [NSValue valueWithCGRect:CGRectMake(r.origin.x, r.origin.y + arm, arm, arm)],          // left
                    [NSValue valueWithCGRect:CGRectMake(r.origin.x + 2 * arm, r.origin.y + arm, arm, arm)], // right
                    [NSValue valueWithCGRect:CGRectMake(r.origin.x + arm, r.origin.y + arm, arm, arm)],    // centre
                ];
                BOOL lit[5] = {c.value.y < 0, c.value.y > 0, c.value.x < 0, c.value.x > 0, NO};
                [edge setStroke];
                for (NSUInteger i = 0; i < arms.count; i++) {
                    UIBezierPath *a = [UIBezierPath bezierPathWithRoundedRect:arms[i].CGRectValue cornerRadius:4];
                    [(lit[i] ? pressed : fill) setFill];
                    [a fill];
                    if (i < 4) {
                        a.lineWidth = 1.0;
                        [a stroke];
                    }
                }
                continue;
            }
            case GamepadControlTilt: {
                // Lit while tilt steers, in the system tint so it reads as a
                // state rather than a press.
                shape = [UIBezierPath bezierPathWithRoundedRect:c.rect cornerRadius:c.rect.size.height / 2];
                UIColor *on = [self.tintColor colorWithAlphaComponent:0.55];
                [(self.tiltEnabled ? on : (c.held ? pressed : fill)) setFill];
                [shape fill];
                [edge setStroke];
                shape.lineWidth = 1.5;
                [shape stroke];
                break;
            }
            default:
                if (c.round)
                    shape = [UIBezierPath bezierPathWithArcCenter:c.center radius:c.radius startAngle:0
                                                         endAngle:2 * M_PI clockwise:YES];
                else
                    shape = [UIBezierPath bezierPathWithRoundedRect:c.rect cornerRadius:c.rect.size.height / 2];
                [(c.held ? pressed : fill) setFill];
                [shape fill];
                [edge setStroke];
                shape.lineWidth = 1.5;
                [shape stroke];
                break;
        }
        if (c.label.length > 0) {
            CGFloat size = c.round ? c.radius * 0.8 : c.rect.size.height * 0.45;
            NSDictionary *attrs = @{
                NSFontAttributeName: [UIFont systemFontOfSize:size weight:UIFontWeightSemibold],
                NSForegroundColorAttributeName: text,
            };
            CGSize ts = [c.label sizeWithAttributes:attrs];
            [c.label drawAtPoint:CGPointMake(c.center.x - ts.width / 2, c.center.y - ts.height / 2)
                  withAttributes:attrs];
        }
    }
}

@end
