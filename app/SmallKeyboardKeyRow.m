//
//  SmallKeyboardKeyRow.m
//  AOK-Workstation
//

#import "SmallKeyboardKeyRow.h"

static const CGFloat kPanelGap = 6;
static const CGFloat kPanelMinimumWidth = 320;
// Less than this is no keyboard: the Home indicator's inset, or a hardware keyboard's bar.
static const CGFloat kKeyboardMinimumHeight = 100;
// With no word of the small keyboard moving for this long, a drag of it is over.
static const NSTimeInterval kSettleTime = 0.5;
// How long the keyboard is given up for, to have the layout guide find it again.
static const NSTimeInterval kRetakeTime = 0.3;

// As the last keyboard anywhere in the app was.
static BOOL lastKeyboardWasSmall;

// Fills the window and takes no touches. Its own keyboard layout guide follows a
// floating keyboard too, which the guides the docked rows hang from must not.
@interface ISHKeyboardTrackerView : UIView
@property (nonatomic, copy, nullable) void (^keyboardMoved)(CGRect frame);
@property (nonatomic) UIView *probe;
@end

@implementation ISHKeyboardTrackerView

- (instancetype)initWithFrame:(CGRect)frame {
    if (self = [super initWithFrame:frame]) {
        self.userInteractionEnabled = NO;
        self.accessibilityElementsHidden = YES;
        self.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        _probe = [[UIView alloc] init];
        _probe.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:_probe];
        UIKeyboardLayoutGuide *keyboard = self.keyboardLayoutGuide;
        keyboard.followsUndockedKeyboard = YES;
        [NSLayoutConstraint activateConstraints:@[
            [_probe.leadingAnchor constraintEqualToAnchor:keyboard.leadingAnchor],
            [_probe.trailingAnchor constraintEqualToAnchor:keyboard.trailingAnchor],
            [_probe.topAnchor constraintEqualToAnchor:keyboard.topAnchor],
            [_probe.bottomAnchor constraintEqualToAnchor:keyboard.bottomAnchor],
        ]];
    }
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    if (self.keyboardMoved != nil)
        self.keyboardMoved(self.probe.frame);
}

@end

// Where the small keyboard is comes from two places, neither enough alone (iOS 17.5,
// 26.5 and 27.0 simulators, 2027-01-02):
//  - UIKit's notifications have the place it came to rest, and whether it is small,
//    once it has finished shrinking or growing. They say nothing during a drag, and at
//    its end they repeat the place it was dragged from, until the input views are
//    reloaded. iOS 17 goes on counting in the ordinary row after it has gone, and iOS 26
//    has only that row to report when the keyboard comes up small.
//  - The layout guide follows the finger. But let go of, the keyboard glides on to an
//    edge, and the guide stays behind by up to hundreds of points; while the keyboard
//    shrinks it is wrong, and it can lose the keyboard altogether.
// So the notifications decide, and the guide moves a panel that is already up, and is
// believed about a small keyboard when nothing else has been said for a while.
@implementation ISHSmallKeyboardKeyRow {
    void (^_change)(void);
    __weak UIResponder *_responder;
    ISHKeyboardTrackerView *_tracker;
    UIView *_panel;
    UIView *_row;
    CGFloat _height;
    CGRect _keyboard; // the small keyboard, in the window; CGRectNull when it is not up
    NSUInteger _moves; // counted, so that only the last one is acted on
    CFTimeInterval _measuredAt; // when UIKit was last asked to measure again
    CGRect _unreported; // a small keyboard only the guide has told of, or CGRectNull
    BOOL _dragging;
}

- (instancetype)initWithResponder:(UIResponder *)responder change:(void (^)(void))change {
    if (self = [super init]) {
        _responder = responder;
        _change = [change copy];
        _keyboard = CGRectNull;
        _unreported = CGRectNull;
    }
    return self;
}

- (void)dealloc {
    UIView *tracker = _tracker, *panel = _panel;
    if (tracker == nil && panel == nil)
        return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [tracker removeFromSuperview];
        [panel removeFromSuperview];
    });
}

- (BOOL)keyboardIsSmall {
    return lastKeyboardWasSmall;
}

- (void)watchInWindow:(UIWindow *)window {
    // Only an iPad has the small keyboard.
    if (window != nil && window.traitCollection.userInterfaceIdiom != UIUserInterfaceIdiomPad)
        return;
    if (_tracker.superview == window)
        return;
    [NSNotificationCenter.defaultCenter removeObserver:self];
    _tracker.keyboardMoved = nil;
    [_tracker removeFromSuperview];
    _tracker = nil;
    _keyboard = CGRectNull;
    _unreported = CGRectNull;
    _keyboardIsDocked = NO;
    _dragging = NO;
    if (window == nil) {
        [self removeRow];
        return;
    }
    _tracker = [[ISHKeyboardTrackerView alloc] initWithFrame:window.bounds];
    __weak typeof(self) weakSelf = self;
    _tracker.keyboardMoved = ^(CGRect frame) {
        [weakSelf _guideMovedTo:frame];
    };
    [window addSubview:_tracker];
    // A floating keyboard is reported as changed, and as hidden.
    for (NSNotificationName name in @[UIKeyboardDidChangeFrameNotification, UIKeyboardDidHideNotification])
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(_keyboardCameToRest:)
                                                   name:name object:nil];
}

- (BOOL)_isSmallKeyboard:(CGRect)frame {
    // A split keyboard, or an undocked one, is as wide as the window and keeps the ordinary row.
    return [self _isKeyboard:frame] && CGRectGetWidth(frame) < CGRectGetWidth(_tracker.bounds) - 1;
}

- (BOOL)_isKeyboard:(CGRect)frame {
    return !CGRectIsNull(frame) && CGRectGetWidth(frame) > 0 &&
        CGRectGetHeight(frame) > kKeyboardMinimumHeight && CGRectIntersectsRect(frame, _tracker.bounds);
}

- (void)_keyboardCameToRest:(NSNotification *)notification {
    CGRect frame = [notification.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    if (_tracker == nil || CGRectIsEmpty(frame))
        return;
    // As in -[TerminalViewController keyboardDidSomething:]: never through a UIScreen.
    frame = [_tracker convertRect:frame fromView:_tracker.window];
    BOOL small = [self _isSmallKeyboard:frame];
    _keyboardIsDocked = !small && [self _isKeyboard:frame];
    if (small || _keyboardIsDocked)
        _unreported = CGRectNull;
    if (!small)
        _keyboard = CGRectNull;
    else if (!_dragging)
        _keyboard = [self _withoutOrdinaryRow:frame by:_tracker.keyboardLayoutGuide.layoutFrame];
    [self _placePanel];
    if (small && !_dragging && CACurrentMediaTime() - _measuredAt > kSettleTime)
        [self _measureAgainOnceSettled];
    if (small || _keyboardIsDocked)
        [self _sawSmall:small];
}

- (void)_sawSmall:(BOOL)small {
    if (small == lastKeyboardWasSmall)
        return;
    lastKeyboardWasSmall = small;
    // Not from inside the notification: the owner reloads its input views.
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        typeof(self) self = weakSelf;
        if (self != nil)
            self->_change();
        if (self != nil && small)
            [self _retakeKeyboardIfLost];
    });
}

static UIView *firstResponderIn(UIView *view) {
    if (view.isFirstResponder)
        return view;
    for (UIView *subview in view.subviews) {
        UIView *found = firstResponderIn(subview);
        if (found != nil)
            return found;
    }
    return nil;
}

// A keyboard that became small while UIKit held the ordinary row is lost to the guide
// for good once the row is taken away, and the panel would not follow a drag. Reloading
// the input views, an empty row in its place and giving the keyboard up for no time at
// all do not help; giving it up for a moment does.
- (void)_retakeKeyboardIfLost {
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (kRetakeTime * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        typeof(self) self = weakSelf;
        if (self == nil)
            return;
        UIResponder *responder = self->_responder;
        UIWindow *window = self->_tracker.window;
        if (window == nil || !responder.isFirstResponder || !lastKeyboardWasSmall ||
            CGRectIsNull(self->_keyboard) || [self _isSmallKeyboard:self->_tracker.keyboardLayoutGuide.layoutFrame])
            return;
        if (![responder resignFirstResponder])
            return;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (kRetakeTime * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            // Unless something else was given the keyboard meanwhile.
            if (firstResponderIn(window) == nil)
                [responder becomeFirstResponder];
        });
    });
}

// The same keyboard, seen by the guide without the ordinary row that `frame` counts in.
- (CGRect)_withoutOrdinaryRow:(CGRect)frame by:(CGRect)guide {
    if (![self _isSmallKeyboard:guide] || CGRectGetHeight(guide) >= CGRectGetHeight(frame) ||
        fabs(CGRectGetMaxY(guide) - CGRectGetMaxY(frame)) > 2 ||
        fabs(CGRectGetMidX(guide) - CGRectGetMidX(frame)) > 10)
        return frame;
    return CGRectMake(CGRectGetMinX(frame), CGRectGetMinY(guide), CGRectGetWidth(frame), CGRectGetHeight(guide));
}

- (void)_guideMovedTo:(CGRect)frame {
    if (![self _isKeyboard:frame])
        _unreported = CGRectNull;
    if (CGRectIsNull(_keyboard) && [self _isSmallKeyboard:frame]) {
        // On its way to or from small, as a rule, and a notification will say which.
        _unreported = frame;
        [self _believeGuideOnceSettled];
        return;
    }
    if (!CGRectIsNull(_keyboard)) {
        CGRect shorter = [self _withoutOrdinaryRow:_keyboard by:frame];
        if (!CGRectEqualToRect(shorter, _keyboard)) {
            _keyboard = shorter;
            [self _placePanel];
            return;
        }
    }
    if (CGRectIsNull(_keyboard) || ![self _isSmallKeyboard:frame] ||
        // Another width or height is no drag: with the ordinary row still in UIKit's
        // hands the guide counts it in, for one.
        fabs(CGRectGetWidth(frame) - CGRectGetWidth(_keyboard)) > 2 ||
        fabs(CGRectGetHeight(frame) - CGRectGetHeight(_keyboard)) > 2 ||
        (fabs(CGRectGetMinX(frame) - CGRectGetMinX(_keyboard)) < 2 &&
         fabs(CGRectGetMinY(frame) - CGRectGetMinY(_keyboard)) < 2))
        return;
    _keyboard = frame;
    _dragging = YES;
    [self _placePanel];
    [self _measureAgainOnceSettled];
}

- (void)_believeGuideOnceSettled {
    NSUInteger move = ++_moves;
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (kSettleTime * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        typeof(self) self = weakSelf;
        if (self == nil || move != self->_moves || self->_tracker == nil || CGRectIsNull(self->_unreported))
            return;
        self->_keyboard = self->_unreported;
        self->_unreported = CGRectNull;
        [self _placePanel];
        [self _sawSmall:YES];
        // The guide may have counted in the ordinary row.
        [self _measureAgainOnceSettled];
    });
}

// Has UIKit say where the keyboard is, after a drag or a report that may be wrong: after
// a rotation or a change between light and dark it has the top 53 points too low (iOS
// 27.0 simulator). The answer comes as a notification, which is not asked about again.
- (void)_measureAgainOnceSettled {
    NSUInteger move = ++_moves;
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (kSettleTime * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        typeof(self) self = weakSelf;
        if (self == nil || move != self->_moves)
            return;
        self->_dragging = NO;
        if (CGRectIsNull(self->_keyboard) || !self->_responder.isFirstResponder)
            return;
        self->_measuredAt = CACurrentMediaTime();
        [UIView animateWithDuration:0.2 animations:^{
            [self->_responder reloadInputViews];
        }];
    });
}

- (void)showRow:(UIView *)row height:(CGFloat)height backgroundColor:(UIColor *)color {
    UIWindow *window = _tracker.window;
    if (window == nil)
        return;
    if (_panel == nil) {
        _panel = [[UIView alloc] init];
        _panel.layer.cornerRadius = 12;
        _panel.clipsToBounds = YES;
    }
    _panel.backgroundColor = color;
    _height = height;
    if (_panel.superview != window)
        [window addSubview:_panel];
    if (_row != row || row.superview != _panel) {
        if (_row != row && _row.superview == _panel)
            [_row removeFromSuperview];
        _row = row;
        row.translatesAutoresizingMaskIntoConstraints = YES;
        row.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        row.frame = _panel.bounds;
        [_panel addSubview:row];
    }
    [self _placePanel];
}

- (BOOL)isShowingRow:(UIView *)row {
    return row != nil && _row == row && row.superview == _panel;
}

- (void)removeRow {
    if (_row.superview == _panel)
        [_row removeFromSuperview];
    _row = nil;
    [_panel removeFromSuperview];
}

// On the keyboard; under it when there is no room above.
- (void)_placePanel {
    if (_panel.superview == nil)
        return;
    _panel.hidden = CGRectIsNull(_keyboard);
    if (_panel.hidden)
        return;
    CGRect bounds = UIEdgeInsetsInsetRect(_tracker.bounds, _tracker.safeAreaInsets);
    CGFloat width = MIN(MAX(CGRectGetWidth(_keyboard), kPanelMinimumWidth), CGRectGetWidth(bounds));
    CGFloat x = CGRectGetMidX(_keyboard) - width / 2;
    x = MAX(MIN(x, CGRectGetMaxX(bounds) - width), CGRectGetMinX(bounds));
    CGFloat y = CGRectGetMinY(_keyboard) - kPanelGap - _height;
    if (y < CGRectGetMinY(bounds))
        y = MIN(CGRectGetMaxY(_keyboard) + kPanelGap, CGRectGetMaxY(bounds) - _height);
    CGRect frame = CGRectMake(x, y, width, _height);
    if (!CGRectEqualToRect(_panel.frame, frame)) {
        _panel.frame = frame;
        [_panel layoutIfNeeded];
    }
}

@end
