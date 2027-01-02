//
//  TerminalViewController+Layout.m
//  AOK-Workstation
//
//  Fitting the terminal around the keyboard and the window: the accessory
//  bar and the self-hosted key row, safe-area and bottom padding, and the
//  keyboard notifications that drive them.
//

#import "TerminalViewControllerInternal.h"
#import <os/log.h>
#import "AppDelegate.h"
#import "UIApplication+OpenURL.h"
#import "TerminalView.h"
#import "BarButton.h"
#import "ArrowBarButton.h"
#import "UserPreferences.h"
#import "AboutViewController.h"
#import "CurrentRoot.h"
#import "Diagnostics.h"
#import "ExternalDisplaySceneDelegate.h"
#import "Roots.h"
#import "NSObject+SaneKVO.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "ShellFileBrowser.h"
#import "Snippets.h"
#import "SceneDelegate.h"
#import <GameController/GameController.h>
#import <objc/runtime.h>
#include "kernel/init.h"
#include "kernel/task.h"
#include "kernel/calls.h"
#include "kernel/checkpoint.h"
#include "kernel/fs.h"
#include "fs/devices.h"
#include "fs/path.h"

@implementation TerminalViewController (Layout)

// Whether the bar is hidden with a hardware keyboard attached is entirely the user's
// call via the "Hide extra keys with external keyboard" switch -- it used to be forced
// on iPad regardless of that switch, which defeated the setting there and is exactly
// what discussion #450 asked to have back (an Esc key alongside a hardware keyboard).
- (BOOL)_keyRowHiddenByPreference {
    return self.hasExternalKeyboard && UserPreferences.shared.hideExtraKeysWithExternalKeyboard;
}

- (BOOL)_hardwareKeyboardAttached {
    return GCKeyboard.coalescedKeyboard != nil;
}

// UIKit hosts the key row (as the terminal's inputAccessoryView) only while no
// hardware keyboard is attached. With one, the row is a plain subview of this
// view instead (-_updateSelfHostedKeyRow), and UIKit is given no accessory view.
//
// Why: on an iPad with Apple Intelligence and a hardware keyboard, UIKit puts the
// keyboard in a floating-assistant placement, and there installing any accessory
// view raises inside UIKit. -[UIInputWindowControllerHostingItem
// setInputAccessoryView:] then calls -inputAssistantHostView, which pins a new host
// view to the responder's input assistant view, and the terminal has none: its
// shortcut groups are emptied (TerminalView -awakeFromNib), so the anchor is nil
// and +[NSLayoutConstraint constraintWithAnchor:...] throws. That is Organizer point
// DJKaaL975OyXR-: iPad13,9 on 564 and 565, iPad14,3 on 570, all iOS 27.2.1, all
// from -[UIInputWindowController changeToInputViewSet:] installing a non-nil
// accessory at the end of a placement move. Waiting for the keyboard to settle
// before a reload (567) did not stop it (570), because UIKit installs the
// accessory again on its own moves. An input view set whose accessory is nil
// never gets there: changeToInputViewSet: only takes the old accessory out of its
// superview (disassembled from the iOS 27.0 simulator runtime, 2026-12-05).
//
// Nor while iPadOS's small floating keyboard is up: UIKit leaves an accessory view
// at the bottom of the screen then, as wide as the screen. The row goes onto that
// keyboard instead (SmallKeyboardKeyRow.h).
- (UIInputView *)_wantedAccessoryBar {
    return [self _hardwareKeyboardAttached] || self.smallKeyboardKeyRow.keyboardIsSmall ? nil : self.barView;
}

// The keyboard became the small floating one, or an ordinary one again.
- (void)_smallKeyboardChanged {
    if (!self.termView.isFirstResponder)
        return;
    [self _updateAccessoryBar];
    if (!self.smallKeyboardKeyRow.keyboardIsSmall || [self _hardwareKeyboardAttached])
        return;
    // Nothing is at the bottom now, and no notification says so once the row has left.
    self.bottomConstraint.constant = self.embeddedInWorkspaceWindow ? 0
        : self.view.safeAreaInsets.bottom + [self _idleBottomPadding];
    [self.view layoutIfNeeded];
}

// Handing the row back to UIKit is the dangerous direction: it must not happen
// while UIKit can still be in a floating-assistant placement. So with the
// keyboard up it waits until the keyboard has settled and a software keyboard is
// on screen (-_applyPendingAccessoryBarChange), and the row stays self-hosted
// until then. Taking the row away from UIKit is safe at any moment.
- (void)_updateAccessoryBar {
    UIInputView *wanted = [self _wantedAccessoryBar];
    if (self.termView.inputAccessoryView == wanted) {
        self.accessoryBarChangePending = NO;
    } else if (wanted == nil || !self.termView.isFirstResponder) {
        // Taking it from UIKit, or no keyboard is up for this view: nothing to wait for.
        self.accessoryBarChangePending = NO;
        [self _setTerminalAccessoryView:wanted];
    } else {
        if (!self.accessoryBarChangePending)
            self.accessoryBarChangePendingSince = CACurrentMediaTime();
        self.accessoryBarChangePending = YES;
        [self _scheduleAccessoryBarChange];
    }
    [self _updateSelfHostedKeyRow];
}

- (void)_scheduleAccessoryBarChange {
    if (self.accessoryBarChangeScheduled)
        return;
    self.accessoryBarChangeScheduled = YES;
    // Never from inside the keyboard notification or style pass that asked for it.
    dispatch_async(dispatch_get_main_queue(), ^{
        self.accessoryBarChangeScheduled = NO;
        [self _applyPendingAccessoryBarChange];
    });
}

- (void)_applyPendingAccessoryBarChange {
    if (!self.accessoryBarChangePending)
        return;
    UIInputView *wanted = [self _wantedAccessoryBar];
    // Only a row being handed to UIKit waits, and only while the keyboard is up.
    BOOL mustWait = wanted != nil && self.termView.isFirstResponder &&
        (self.keyboardInMotion ||
         !(self.softwareKeyboardCoversBottom || self.smallKeyboardKeyRow.keyboardIsDocked));
    if (mustWait) {
        // -keyboardDidSomething: tries again when a move ends. A move whose end is
        // never announced, or a software keyboard that never comes, must not keep
        // the row from UIKit for good, though: by then UIKit and GameController
        // agree there is no hardware keyboard. Generous, because a main thread busy
        // at start-up stretches a quarter-second move well past a second.
        const CFTimeInterval giveUpAfter = 5.0;
        CFTimeInterval since = MAX(self.accessoryBarChangePendingSince,
                                   self.keyboardInMotion ? self.keyboardMotionStartedAt : 0);
        CFTimeInterval waited = CACurrentMediaTime() - since;
        if (waited < giveUpAfter) {
            if (!self.accessoryBarRetryScheduled) {
                self.accessoryBarRetryScheduled = YES;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) ((giveUpAfter - waited) * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    self.accessoryBarRetryScheduled = NO;
                    [self _applyPendingAccessoryBarChange];
                });
            }
            return;
        }
        self.keyboardInMotion = NO;
    }
    self.accessoryBarChangePending = NO;
    [self _setTerminalAccessoryView:wanted];
    [self _updateSelfHostedKeyRow];
}

- (void)_setTerminalAccessoryView:(UIInputView *)view {
    if (self.termView.inputAccessoryView == view)
        return;
    // UIKit adds the row to its own host; take it out of ours first.
    if (view != nil) {
        [self _removeSelfHostedKeyRow];
        if ([self.smallKeyboardKeyRow isShowingRow:view]) {
            [self.smallKeyboardKeyRow removeRow];
            view.translatesAutoresizingMaskIntoConstraints = self.barViewTranslatesAutoresizingMask;
        }
        [self _setKeyRowInTwoLines:NO];
    }
    self.termView.inputAccessoryView = view;
    [self _updateFloatingSettingsButtonVisibility];
    if (self.termView.isFirstResponder) {
        self.ignoreKeyboardMotion = YES; // avoid infinite recursion
        [self.termView reloadInputViews];
        self.ignoreKeyboardMotion = NO;
    }
}

// The row UIKit is not hosting, shown in this view while the terminal has the
// keyboard -- when UIKit would have shown its accessory view.
- (BOOL)_selfHostedKeyRowWanted {
    return self.barView != nil && self.termView.inputAccessoryView == nil &&
        self.termView.isFirstResponder && ![self _keyRowHiddenByPreference];
}

- (void)_updateSelfHostedKeyRow {
    if (!self.isViewLoaded)
        return;
    UIInputView *bar = self.barView;
    UIWindow *window = self.termView.isFirstResponder ? self.view.window : nil;
    [self.smallKeyboardKeyRow watchInWindow:window];
    BOOL onSmallKeyboard = [self _selfHostedKeyRowWanted] && window != nil &&
        self.smallKeyboardKeyRow.keyboardIsSmall && ![self _hardwareKeyboardAttached];
    [self _setKeyRowInTwoLines:onSmallKeyboard];
    if (onSmallKeyboard) {
        [self _removeSelfHostedKeyRow];
        [self.smallKeyboardKeyRow showRow:bar height:kSmallKeyRowHeight
                          backgroundColor:UserPreferences.shared.keyboardAppearance == UIKeyboardAppearanceLight
                                              ? [UIColor colorWithRed:209/255. green:212/255. blue:217/255. alpha:1]
                                              : [UIColor colorWithWhite:0.11 alpha:1]];
        return;
    }
    if ([self.smallKeyboardKeyRow isShowingRow:bar]) {
        [self.smallKeyboardKeyRow removeRow];
        bar.translatesAutoresizingMaskIntoConstraints = self.barViewTranslatesAutoresizingMask;
    }
    if (![self _selfHostedKeyRowWanted]) {
        if (self.selfHostedKeyRowConstraints != nil) {
            [self _removeSelfHostedKeyRow];
            // The terminal no longer has to end above it.
            [self _updateSafeAreaCompensation];
        }
        return;
    }
    if (bar.superview == self.view && self.selfHostedKeyRowConstraints != nil)
        return;
    // Not here yet, or UIKit took it out of this view while letting go of it.
    [self _removeSelfHostedKeyRow];
    bar.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:bar];
    // Rides a software keyboard's top if one is brought up; without one, sits on
    // the view's bottom edge, its keys clear of the Home indicator through the
    // row's own safe area (the stack is pinned to it in the storyboard).
    UILayoutGuide *keyboard = self.view.keyboardLayoutGuide;
    if (@available(iOS 17.0, *))
        self.view.keyboardLayoutGuide.usesBottomSafeArea = NO;
    self.selfHostedKeyRowConstraints = @[
        [bar.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [bar.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [bar.bottomAnchor constraintEqualToAnchor:keyboard.topAnchor],
    ];
    [NSLayoutConstraint activateConstraints:self.selfHostedKeyRowConstraints];
    [self _updateFloatingSettingsButtonVisibility];
    [self _scheduleKeepClearOfKeyRow];
}

- (void)_removeSelfHostedKeyRow {
    UIInputView *bar = self.barView;
    if (self.selfHostedKeyRowConstraints != nil) {
        [NSLayoutConstraint deactivateConstraints:self.selfHostedKeyRowConstraints];
        self.selfHostedKeyRowConstraints = nil;
    }
    if (bar.superview == self.view) {
        [bar removeFromSuperview];
        bar.translatesAutoresizingMaskIntoConstraints = self.barViewTranslatesAutoresizingMask;
    }
    [self _updateFloatingSettingsButtonVisibility];
}

- (BOOL)_keyRowSelfHosted {
    return self.selfHostedKeyRowConstraints != nil && self.barView.superview == self.view;
}

// From a layout pass: -_keepClearOfExtraKeys lays out again, so not from inside one.
- (void)_scheduleKeepClearOfKeyRow {
    if (self.keepClearOfKeyRowScheduled)
        return;
    self.keepClearOfKeyRowScheduled = YES;
    dispatch_async(dispatch_get_main_queue(), ^{
        self.keepClearOfKeyRowScheduled = NO;
        [self _keepClearOfExtraKeys];
    });
}
- (void)_updateStyleAnimated {
    [self _updateStyleFromPreferences:YES];
}

- (UIStatusBarStyle)preferredStatusBarStyle {
    return UserPreferences.shared.statusBarStyle;
}

- (BOOL)prefersStatusBarHidden {
    return UserPreferences.shared.hideStatusBar;
}

// When "Maximize Screen Space" is enabled together with "Hide extra keys with external
// keyboard", drop the bottom safe-area inset so the terminal extends into the
// home-indicator strip. Only consulted on the external-keyboard layout paths, where the
// on-screen keyboard isn't covering the bottom of the screen.
- (CGFloat)_externalKeyboardBottomInset {
    if (UserPreferences.shared.maximizeScreenSpace &&
        UserPreferences.shared.hideExtraKeysWithExternalKeyboard)
        return 0;
    return self.view.safeAreaInsets.bottom;
}

// Mirror that decision into hterm's internal screen padding: with an external keyboard
// and maximize enabled, drop the 4pt edge padding too. No-op if the terminal webview
// hasn't loaded yet; a later keyboard-frame change re-applies it.
- (void)_applyScreenPadding {
    int padding = (UserPreferences.shared.maximizeScreenSpace && self.hasExternalKeyboard) ? 0 : 4;
    NSString *script = [NSString stringWithFormat:@"exports.setScreenPaddingSize(%d)", padding];
    [self.termView.terminal.webView evaluateJavaScript:script completionHandler:nil];
}

// The margin the user asked for below the terminal (#616, Settings >
// Appearance > Bottom Padding). Only while no on-screen keyboard covers the
// bottom of the screen: with one up, the terminal already ends well above the
// Home indicator, and the margin would only cost rows. A Workspace window's
// terminal is not at the bottom of the screen at all.
- (CGFloat)_idleBottomPadding {
    if (self.embeddedInWorkspaceWindow)
        return 0;
    return MAX(0, UserPreferences.shared.terminalBottomPadding.doubleValue);
}

- (void)_updateSafeAreaCompensation {
    if (self.embeddedInWorkspaceWindow) {
        if (!UIEdgeInsetsEqualToEdgeInsets(self.additionalSafeAreaInsets, UIEdgeInsetsZero)) {
            self.additionalSafeAreaInsets = UIEdgeInsetsZero;
        }
        if (self.hasExternalKeyboard) {
            self.bottomConstraint.constant = 0;
        }
        [self _updateFloatingSettingsButtonVisibility];
        if ([self _keyRowSelfHosted])
            [self _scheduleKeepClearOfKeyRow];
        return;
    }

    CGFloat statusBarHeight = 0;
    if (@available(iOS 13.0, *)) {
        statusBarHeight = self.view.window.windowScene.statusBarManager.statusBarFrame.size.height;
    } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        statusBarHeight = UIApplication.sharedApplication.statusBarFrame.size.height;
#pragma clang diagnostic pop
    }

    // The status bar is the only thing above the terminal in full screen, but not
    // in an iPadOS 26 window: the window's close/minimize/zoom controls sit over its
    // top-leading corner, lower than the status bar height reaches, and they drew
    // over the terminal's first rows (#580). Keep clear of whichever is lower. In
    // full screen the controls live in the menu bar, the helper returns 0, and the
    // inset is the status bar's as before.
    CGFloat requiredTopInset = MAX(statusBarHeight, ISHWindowingControlsTopInset(self.view));
    CGFloat baseTopInset = MAX(0, self.view.safeAreaInsets.top - self.additionalSafeAreaInsets.top);
    UIEdgeInsets extraInsets = self.additionalSafeAreaInsets;
    extraInsets.top = MAX(0, requiredTopInset - baseTopInset);
    if (!UIEdgeInsetsEqualToEdgeInsets(self.additionalSafeAreaInsets, extraInsets)) {
        self.additionalSafeAreaInsets = extraInsets;
    }

    if (self.hasExternalKeyboard) {
        self.bottomConstraint.constant = [self _externalKeyboardBottomInset] + [self _idleBottomPadding];
    }
    [self _updateFloatingSettingsButtonVisibility];
    if ([self _keyRowSelfHosted])
        [self _scheduleKeepClearOfKeyRow];
}

// The margin was changed in Settings. With a hardware keyboard the line above
// has it; with no keyboard at all the inset is the one the last keyboard
// notification worked out, plus the margin as it is now. (Only here, and not
// on every safe-area change: -_keepClearOfExtraKeys may have raised the inset
// since, and nothing but a new keyboard frame should lower it again.)
- (void)_bottomPaddingPreferenceChanged {
    [self _updateSafeAreaCompensation];
    if (!self.embeddedInWorkspaceWindow && !self.hasExternalKeyboard &&
        self.haveBottomInsetWithoutKeyboard && !self.softwareKeyboardCoversBottom) {
        self.bottomConstraint.constant = self.bottomInsetWithoutKeyboard + [self _idleBottomPadding];
        [self.view layoutIfNeeded];
        [self _keepClearOfExtraKeys];
    }
    [self.view setNeedsUpdateConstraints];
    [self.view setNeedsLayout];
}

- (void)viewSafeAreaInsetsDidChange {
    [super viewSafeAreaInsetsDidChange];
    [self _updateSafeAreaCompensation];
}

// Where the window controls sit is part of the window's corner-adapted safe
// area, which ISHWindowingControlsTopInset reads, and nothing here is told when
// that alone changes. The size transition and the safe-area callback recompute
// the top inset, but a window at the top of the screen has the status bar's
// 32pt of plain safe area whether or not its controls have been accounted for,
// so if the corner region settles after those have run, the inset keeps its old
// value. Coming from full screen that is the status bar's 32pt, with the
// controls over the first rows: missing that one recompute on the way from
// full screen to the top half of the screen reproduced #580's 555 screenshot
// exactly in the iPadOS 26.5 simulator.
//
// So pin an invisible view to this view's corner-adapted layout guide. Any
// change to the corner region moves it, moving it lays this view out, and
// -viewDidLayoutSubviews works the inset out again. The probe is only a
// trigger: its position includes the inset set from it, so the inset itself
// still comes from the window.
- (void)_installWindowingControlsProbe {
#if __IPHONE_OS_VERSION_MAX_ALLOWED >= 260000
    if (@available(iOS 26.0, *)) {
        UIView *probe = [[UIView alloc] init];
        probe.translatesAutoresizingMaskIntoConstraints = NO;
        probe.hidden = YES;
        probe.userInteractionEnabled = NO;
        probe.accessibilityElementsHidden = YES;
        [self.view addSubview:probe];
        UILayoutGuide *corner = [self.view layoutGuideForLayoutRegion:[UIViewLayoutRegion safeAreaLayoutRegionWithCornerAdaptation:UIViewLayoutRegionAdaptivityAxisVertical]];
        [NSLayoutConstraint activateConstraints:@[
            [probe.topAnchor constraintEqualToAnchor:corner.topAnchor],
            [probe.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
            [probe.widthAnchor constraintEqualToConstant:0],
            [probe.heightAnchor constraintEqualToConstant:0],
        ]];
        self.windowingControlsProbe = probe;
        self.windowingControlsProbeTop = -1;
    }
#endif
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    // The self-hosted row follows the keyboard layout guide; the terminal ends above it.
    if ([self _keyRowSelfHosted])
        [self _scheduleKeepClearOfKeyRow];
    UIView *probe = self.windowingControlsProbe;
    if (probe == nil || self.view.window == nil)
        return;
    CGFloat top = CGRectGetMinY(probe.frame);
    if (top == self.windowingControlsProbeTop)
        return;
    self.windowingControlsProbeTop = top;
    [self _updateSafeAreaCompensation];
}

// Resizing a window, or taking it full screen and back, does not always change
// the safe area this controller sees -- and whether the window controls cover the
// content depends on the window's size (see ISHWindowingControlsTopInset), so the
// top inset has to be worked out again once the new size is in place.
- (void)viewWillTransitionToSize:(CGSize)size withTransitionCoordinator:(id<UIViewControllerTransitionCoordinator>)coordinator {
    [super viewWillTransitionToSize:size withTransitionCoordinator:coordinator];
    __weak typeof(self) weakSelf = self;
    [coordinator animateAlongsideTransition:nil completion:^(id<UIViewControllerTransitionCoordinatorContext> context) {
        [weakSelf _updateSafeAreaCompensation];
    }];
}

- (void)keyboardDidSomething:(NSNotification *)notification {
    // Recorded before the ignore below: a move our own reload started is still a move
    // (see -_updateAccessoryBar).
    if ([notification.name isEqualToString:UIKeyboardDidChangeFrameNotification]) {
        self.keyboardInMotion = NO;
        if (self.accessoryBarChangePending)
            [self _scheduleAccessoryBarChange];
        // Back in this view if UIKit took it out while letting go of it.
        [self _updateSelfHostedKeyRow];
    } else {
        self.keyboardInMotion = YES;
        self.keyboardMotionStartedAt = CACurrentMediaTime();
    }
    if (self.ignoreKeyboardMotion)
        return;

    CGRect screenKeyboardFrame = [notification.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    UIWindow *window = self.view.window;
    if (window == nil)
        return; // not installed in a window yet: nothing to lay the keyboard out against
    UIScreen *screen;
    if (@available(iOS 13.0, *)) {
        screen = window.windowScene.screen ?: UIScreen.mainScreen;
    } else {
        screen = UIScreen.mainScreen;
    }
    // Convert the keyboard frame through the WINDOW (fromView:), never through a UIScreen
    // coordinate space. The frame arrives in the window's screen space, but on iOS 16.1+
    // the keyboard is hosted in a separate scene that vends its OWN UIScreen wrapper for
    // the same physical display (identical bounds + shared UIScreenMode), and self.view's
    // window can resolve to a DIFFERENT wrapper. Converting a rect between two distinct
    // UIScreen objects is refused by UIKit ("Invalid UIScreen coordinate space conversion",
    // returning CGRectNull) -- which both spammed the log AND made this handler early-return
    // below, so keyboard avoidance silently stopped working on those setups (seen on an M4
    // iPad with a separate keyboard scene: two UIScreen wrappers, identical 1210x834 bounds).
    // A view<->window conversion is unambiguous and never crosses screens; for a full-screen
    // window it is identical to the old screen-space result, so the common case is unchanged.
    // (Matches Apple's documented keyboard-frame conversion, which uses fromView:self.view.window.)
    CGRect keyboardFrame = [self.view convertRect:screenKeyboardFrame fromView:window];
    // CGRectNull (from a refused conversion) is not equal to CGRectZero, so guard both --
    // otherwise an infinite/garbage rect slips through and gets mis-read as a hardware kbd.
    if (CGRectIsNull(keyboardFrame) || CGRectEqualToRect(keyboardFrame, CGRectZero))
        return;
    CGRect intersection = CGRectIntersection(keyboardFrame, self.view.bounds);
    keyboardFrame = intersection;
    // A short keyboard frame usually means a hardware keyboard is attached (only the
    // shortcut/assistant bar shows). But on iPad the *software* keyboard can also report
    // a short intersected frame in portrait, which used to mark it "external" and strip
    // the accessory bar entirely (hasExternalKeyboard also drives the safe-area/padding
    // math below, so misdetecting it was wrong even independent of the accessory bar).
    // Only trust the height heuristic when GameController confirms a hardware keyboard is
    // actually connected.
    BOOL smallKeyboard = keyboardFrame.size.height < 100;
    BOOL hardwareKeyboardPresent = smallKeyboard; // pre-iOS 14 fallback: old heuristic
    if (@available(iOS 14.0, *)) {
        hardwareKeyboardPresent = GCKeyboard.coalescedKeyboard != nil;
    }
    self.hasExternalKeyboard = smallKeyboard && hardwareKeyboardPresent;
    CGFloat pad = [self _externalKeyboardBottomInset];
    if (!self.hasExternalKeyboard) {
        pad = CGRectGetMaxY(self.view.bounds) - CGRectGetMinY(keyboardFrame);
        // The keyboard appears to be undocked. This means it can either be split or
        // truly floating. In the former case we want to keep the pad, but in the
        // latter we should fall back to the input accessory view instead of the
        // keyboard.
        if (pad != keyboardFrame.size.height && keyboardFrame.size.width != screen.bounds.size.width) {
            pad = MAX(self.view.safeAreaInsets.bottom, self.termView.inputAccessoryView.frame.size.height);
        }
    }
    // NSLog(@"pad %f", pad);
    // A workspace floating terminal is positioned clear of the keyboard by the workspace, so the
    // terminal must fill its own window. Applying a keyboard inset here (the narrow floating window
    // also trips the "undocked keyboard" fallback above) only reserves a dead strip at the bottom
    // of the terminal that the cursor can't reach -- _updateSafeAreaCompensation already zeroes the
    // inset for the embedded case, so match it here.
    if (self.embeddedInWorkspaceWindow)
        pad = 0;
    // (smallKeyboard: nothing on screen, or a hardware keyboard's bar.)
    self.softwareKeyboardCoversBottom = !smallKeyboard;
    if (smallKeyboard) {
        self.bottomInsetWithoutKeyboard = pad;
        self.haveBottomInsetWithoutKeyboard = YES;
        pad += [self _idleBottomPadding];
    }
    self.bottomConstraint.constant = pad;
    [self _updateFloatingSettingsButtonVisibility];

    BOOL initialLayout = self.termView.needsUpdateConstraints;
    [self.view setNeedsUpdateConstraints];
    // Once the keyboard has settled, the row it carries is where the terminal
    // has to end, whatever the frame this notification brought said.
    if ([notification.name isEqualToString:UIKeyboardDidChangeFrameNotification]) {
        [self.view layoutIfNeeded];
        [self _keepClearOfExtraKeys];
    }
    if (!initialLayout) {
        // if initial layout hasn't happened yet, the terminal view is going to be at a really weird place, so animating it is going to look really bad
        NSNumber *interval = notification.userInfo[UIKeyboardAnimationDurationUserInfoKey];
        NSNumber *curve = notification.userInfo[UIKeyboardAnimationCurveUserInfoKey];
        [UIView animateWithDuration:interval.doubleValue
                              delay:0
                            options:curve.integerValue << 16
                         animations:^{
                             [self.view layoutIfNeeded];
                         }
                         completion:nil];
    }
}

- (void)hardwareKeyboardDidChange:(NSNotification *)notification {
    self.hasExternalKeyboard = GCKeyboard.coalescedKeyboard != nil;
    [self _updateSafeAreaCompensation];
}

@end
