//
//  WorkspaceViewController+Desktops.m
//  AOK-Workstation
//
//  Desktops: which windows each Desktop shows, switching and creating
//  Desktops, their locks and names, the swipe and hotkeys that switch them, and
//  the indicator and toast.
//

#import <GameController/GameController.h>
#import "DisplayViewController.h"
#import "WorkspaceInternal.h"

@implementation WorkspaceViewController (Desktops)

// In-app Desktops: a Desktop is a set of contained windows sharing a workspaceDesktopIndex.
// Only the active Desktop's windows are visible; switching just shows/hides by index (the dock
// and Layout Manager are global chrome and stay put). Terminals keep running while hidden.
// The Desktops applet and the Launcher are global singletons — one window shared by every
// Desktop, never duplicated, so their state (launcher items, the Desktop list) stays consistent.
- (BOOL)isGlobalToolIdentifier:(NSString *)toolIdentifier {
    return [toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier] ||
           [toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier];
}

// Defensive: if more than one window exists for a global tool — duplicates created before the
// singleton guard, or restored from an old layout that had them on several Desktops — keep the
// first and close the rest so the Launcher / Desktops applet is genuinely one shared instance.
- (void)collapseGlobalToolDuplicates {
    for (NSString *toolIdentifier in @[ISHWorkspaceToolWorkspacesIdentifier, ISHWorkspaceToolLauncherIdentifier]) {
        ISHWorkspaceContainedWindowView *kept = nil;
        for (UIView *view in self.desktopWindows.copy) {
            if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
                continue;
            ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
            if (![windowView.workspaceToolIdentifier isEqualToString:toolIdentifier])
                continue;
            if (kept == nil) {
                kept = windowView;
                windowView.workspaceDesktopIndex = 0;
                windowView.hidden = NO;
            } else if (windowView.closeHandler != nil) {
                windowView.closeHandler();
            }
        }
    }
}

- (void)applyDesktopVisibility {
    [self collapseGlobalToolDuplicates];
    BOOL wayland = [self showsWaylandDesktop];
    for (UIView *view in self.desktopWindows) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView == self.dockWindow || windowView == self.dashboardWindow)
            continue;
        // Global chrome appears on every Desktop, brought to front so it isn't covered
        // -- but not on the Wayland Desktop, which has nothing on it but Wayland.
        if ([self isGlobalToolIdentifier:windowView.workspaceToolIdentifier]) {
            windowView.hidden = wayland;
            [self.desktopSurfaceView bringSubviewToFront:windowView];
            continue;
        }
        windowView.hidden = (windowView.workspaceDesktopIndex != self.activeDesktopIndex);
    }
    if (wayland)
        [self.desktopSurfaceView bringSubviewToFront:[self waylandDesktopWindow]];
    [self applyDesktopChromeVisibility];
}

// The Dock and the Modern menu button follow the style, and the Layout Manager
// what the person left it as -- except on the Wayland Desktop, which has none
// of them. (Its own menu button carries the Workspace's menu there.)
- (void)applyDesktopChromeVisibility {
    BOOL wayland = [self showsWaylandDesktop];
    BOOL modern = ISHWorkspaceUsesModernStyle();
    self.modernMenuPip.hidden = wayland || !modern;
    self.dockWindow.hidden = wayland || modern;
    if (wayland && self.dashboardWindow != nil && !self.dashboardWindow.hidden) {
        self.dashboardWindow.hidden = YES;
        self.dashboardHiddenForWaylandDesktop = YES;
    } else if (!wayland && self.dashboardHiddenForWaylandDesktop) {
        self.dashboardWindow.hidden = NO;
        self.dashboardHiddenForWaylandDesktop = NO;
    }
    [self setNeedsStatusBarAppearanceUpdate];
    [self setNeedsUpdateOfHomeIndicatorAutoHidden];
}

#pragma mark - The Wayland Desktop

- (ISHWorkspaceContainedWindowView *)waylandDesktopWindow {
    for (UIView *view in self.desktopWindows) {
        if ([view isKindOfClass:ISHWorkspaceContainedWindowView.class] &&
                ((ISHWorkspaceContainedWindowView *) view).fillsDesktop)
            return (ISHWorkspaceContainedWindowView *) view;
    }
    return nil;
}

- (BOOL)showsWaylandDesktop {
    ISHWorkspaceContainedWindowView *windowView = [self waylandDesktopWindow];
    return windowView != nil && windowView.workspaceDesktopIndex == self.activeDesktopIndex;
}

// The Desktop with windows to go to from the Wayland Desktop: the one last
// shown, else the first there is.
- (NSInteger)windowedDesktopIndex {
    ISHWorkspaceContainedWindowView *wayland = [self waylandDesktopWindow];
    NSInteger waylandIndex = wayland != nil ? wayland.workspaceDesktopIndex : -1;
    if (self.lastWindowedDesktopIndex != waylandIndex && self.lastWindowedDesktopIndex < self.desktopCount)
        return self.lastWindowedDesktopIndex;
    for (NSInteger index = 0; index < self.desktopCount; index++) {
        if (index != waylandIndex)
            return index;
    }
    self.desktopCount += 1;
    return self.desktopCount - 1;
}

- (void)leaveWaylandDesktop {
    if ([self showsWaylandDesktop])
        [self switchToDesktopIndex:[self windowedDesktopIndex]];
}

// The Wayland window, as a whole Desktop or as a window, on the given Desktop.
// One open the other way round is closed and its session handed over, so the
// programs in it carry on.
- (ISHWorkspaceContainedWindowView *)waylandWindowFillingDesktop:(BOOL)fillsDesktop atDesktopIndex:(NSInteger)index {
    ISHWorkspaceContainedWindowView *windowView = [self desktopWindowForToolIdentifier:ISHWorkspaceToolDisplayIdentifier];
    if (windowView != nil && windowView.fillsDesktop != fillsDesktop) {
        UIViewController *content = [self contentViewControllerForDesktopWindow:windowView];
        if ([content isKindOfClass:DisplayViewController.class])
            [(DisplayViewController *) content parkSession];
        if (windowView.closeHandler != nil)
            windowView.closeHandler();
        windowView = nil;
    }
    if (windowView == nil && !fillsDesktop) {
        windowView = [self openWorkspaceToolWindowWithIdentifier:ISHWorkspaceToolDisplayIdentifier];
    } else if (windowView == nil) {
        DisplayViewController *display = [DisplayViewController new];
        display.standaloneMode = YES;
        windowView = [self createDesktopWindowWithTitle:@"Wayland"
                                          preferredSize:self.desktopSurfaceView.bounds.size
                                       showsCloseButton:NO];
        windowView.workspaceToolIdentifier = ISHWorkspaceToolDisplayIdentifier;
        windowView.fillsDesktop = YES;
        windowView.workspaceDesktopIndex = index;
        [self clampDesktopWindowToVisibleBounds:windowView];
        [self attachViewController:display toDesktopWindow:windowView];
    }
    windowView.workspaceDesktopIndex = index;
    if (index + 1 > self.desktopCount)
        self.desktopCount = index + 1;
    return windowView;
}

// Goes to the Wayland Desktop, making it first if there is none.
- (void)openWaylandDesktop {
    ISHWorkspaceContainedWindowView *windowView = [self waylandDesktopWindow];
    if (windowView == nil) {
        NSInteger index = self.desktopCount;
        windowView = [self waylandWindowFillingDesktop:YES atDesktopIndex:index];
        [self setName:@"Wayland" forDesktopAtIndex:index];
    }
    [self switchToDesktopIndex:windowView.workspaceDesktopIndex];
}

// Back to a window, on the Desktop last shown, with the session still running;
// the Desktop it had goes, unless it was locked.
- (void)moveWaylandDesktopToWindow {
    ISHWorkspaceContainedWindowView *windowView = [self waylandDesktopWindow];
    if (windowView == nil)
        return;
    NSInteger waylandIndex = windowView.workspaceDesktopIndex;
    [self leaveWaylandDesktop];
    windowView = [self waylandWindowFillingDesktop:NO atDesktopIndex:self.activeDesktopIndex];
    [self removeDesktopAtIndex:waylandIndex];
    [self applyDesktopVisibility];
    [windowView bringWindowToFront];
}

// The keyboard goes where the screen went. Hidden windows keep first responder,
// so without this what is typed on the Wayland Desktop reached a terminal on
// another one, and the other way round.
- (void)moveKeyboardForWaylandDesktop {
    if ([self showsWaylandDesktop]) {
        [self.view endEditing:YES];
        [[self waylandDesktopWindow] bringWindowToFront];
        if ([self workspaceFirstResponder] == nil)
            [self becomeFirstResponder];
        return;
    }
    [self becomeFirstResponder];
    // With a hardware keyboard, straight to a terminal. Without one that would
    // only raise the on-screen keyboard.
    if (GCKeyboard.coalescedKeyboard != nil)
        [[self frontmostDesktopTerminalWindow].hostedTerminalViewController focusTerminal];
}

// Put a restored window back on its saved Desktop, growing the Desktop count to fit.
- (void)assignRestoredWindow:(ISHWorkspaceContainedWindowView *)windowView toDesktopFromDescriptor:(NSDictionary<NSString *, id> *)descriptor {
    if (windowView == nil)
        return;
    if ([self isGlobalToolIdentifier:windowView.workspaceToolIdentifier]) {
        windowView.workspaceDesktopIndex = 0;  // global singletons aren't tied to a Desktop
        return;
    }
    NSInteger index = MAX((NSInteger)0, [descriptor[@"desktopIndex"] integerValue]);
    windowView.workspaceDesktopIndex = index;
    if (index + 1 > self.desktopCount)
        self.desktopCount = index + 1;
}

- (void)postDesktopsDidChange {
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceDesktopsDidChangeNotification object:self];
}

- (void)switchToDesktopIndex:(NSInteger)index {
    index = MAX((NSInteger)0, MIN(index, self.desktopCount - 1));
    if (index == self.activeDesktopIndex)
        return;
    BOOL wasWayland = [self showsWaylandDesktop];
    if (!wasWayland)
        self.lastWindowedDesktopIndex = self.activeDesktopIndex;
    self.activeDesktopIndex = index;
    [self applyDesktopVisibility];
    if (wasWayland != [self showsWaylandDesktop])
        [self moveKeyboardForWaylandDesktop];
    [self showDesktopIndicator];
    [self postDesktopsDidChange];
}

- (void)createNewDesktop {
    self.desktopCount += 1;
    [self switchToDesktopIndex:self.desktopCount - 1];
    [self postDesktopsDidChange];
}

- (BOOL)isDesktopLockedAtIndex:(NSInteger)index {
    if (index == 0)
        return YES;  // the first Desktop is permanently protected and can't be removed
    return index >= 0 && [self.lockedDesktopIndices containsIndex:(NSUInteger)index];
}

// The names are what the Desktops applet, the switch toast and the Desktops menu
// show. A Desktop without one is named for its position, so removing a Desktop
// renumbers the unnamed ones after it, as it always has.
- (NSString *)nameForDesktopAtIndex:(NSInteger)index {
    return [self customNameForDesktopAtIndex:index]
        ?: [NSString stringWithFormat:NSLocalizedString(@"Desktop %ld", @"default desktop name with number"), (long)(index + 1)];
}

- (void)toggleDesktopLockAtIndex:(NSInteger)index {
    if (index <= 0 || index >= self.desktopCount)
        return;  // the first Desktop is always locked; only Desktops 2+ can be toggled
    if ([self.lockedDesktopIndices containsIndex:(NSUInteger)index])
        [self.lockedDesktopIndices removeIndex:(NSUInteger)index];
    else
        [self.lockedDesktopIndices addIndex:(NSUInteger)index];
    [self postDesktopsDidChange];
}

- (void)handleDesktopSwitchSwipe:(UISwipeGestureRecognizer *)recognizer {
    NSInteger delta = recognizer.direction == UISwipeGestureRecognizerDirectionLeft ? 1 : -1;
    [self switchToDesktopIndex:self.activeDesktopIndex + delta];
}

// The line (paragraph, hard-newline-delimited) containing `index` — mirrors the same convention
// MotePad's own "Ln/Col" status bar uses (see -updateStatusBar), not the visually-wrapped line.
static NSRange ISHWorkspaceLineRangeContainingIndex(NSString *text, NSUInteger index) {
    NSUInteger length = text.length;
    index = MIN(index, length);
    NSUInteger start = index;
    while (start > 0 && [text characterAtIndex:start - 1] != '\n')
        start--;
    NSUInteger end = index;
    while (end < length && [text characterAtIndex:end] != '\n')
        end++;
    return NSMakeRange(start, end - start);
}

// Cmd+Arrow, not Ctrl+Arrow: the guest terminal already claims Ctrl/Shift/Alt+Arrow (and every
// other modifier combo on arrows) for escape-sequence passthrough — e.g. Ctrl-Left/Right is a
// shell word-jump. Cmd+Arrow is the one combination arrows don't already use anywhere in the app.
//
// When a text-editing view has focus (MotePad today, any future text-input applet for free),
// this moves the cursor to the start/end of the current line instead of switching Desktops —
// the standard text-editing convention for Cmd+Arrow, reimplemented here rather than left to
// iOS's own default handling. -keyCommands always registers these two with system priority
// regardless of what's focused (see there for why): the branch lives here in the action instead.
- (void)hotkeyPreviousDesktop:(UIKeyCommand *)command {
    UIView *responder = ISHWorkspaceFindFirstResponder(self.view);
    // EDITABLE text only. A read-only text view (the Markdown reader, the
    // Diagnostics report) takes first responder when tapped, and a caret move
    // there does nothing visible -- the chord would simply stop switching
    // Desktops.
    if ([responder isKindOfClass:UITextView.class] && ((UITextView *) responder).isEditable) {
        UITextView *textView = (UITextView *)responder;
        NSRange line = ISHWorkspaceLineRangeContainingIndex(textView.text, textView.selectedRange.location);
        textView.selectedRange = NSMakeRange(line.location, 0);
        return;
    }
    [self switchToDesktopIndex:self.activeDesktopIndex - 1];
}

- (void)hotkeyNextDesktop:(UIKeyCommand *)command {
    UIView *responder = ISHWorkspaceFindFirstResponder(self.view);
    if ([responder isKindOfClass:UITextView.class] && ((UITextView *) responder).isEditable) {
        UITextView *textView = (UITextView *)responder;
        NSRange line = ISHWorkspaceLineRangeContainingIndex(textView.text, textView.selectedRange.location);
        textView.selectedRange = NSMakeRange(NSMaxRange(line), 0);
        return;
    }
    [self switchToDesktopIndex:self.activeDesktopIndex + 1];
}

- (void)hotkeyCtrlOptPreviousDesktop:(UIKeyCommand *)command {
    [self switchToDesktopIndex:self.activeDesktopIndex - 1];
}

- (void)hotkeyCtrlOptNextDesktop:(UIKeyCommand *)command {
    [self switchToDesktopIndex:self.activeDesktopIndex + 1];
}

- (void)hotkeyGoToDesktop:(UIKeyCommand *)command {
    NSInteger index = command.input.integerValue - 1;
    if (index >= 0 && index < self.desktopCount)
        [self switchToDesktopIndex:index];
}

// A brief "Desktop N / M" toast so the swipe-only switch stays oriented.
- (void)showDesktopIndicator {
    [self showDesktopToastWithText:
        ([self customNameForDesktopAtIndex:self.activeDesktopIndex] != nil
             ? [NSString stringWithFormat:@"  %@  %ld / %ld  ",
                [self customNameForDesktopAtIndex:self.activeDesktopIndex],
                (long)(self.activeDesktopIndex + 1), (long)self.desktopCount]
             : [NSString stringWithFormat:NSLocalizedString(@"  Desktop %ld / %ld  ", @"toast when switching desktops: current / total"),
                (long)(self.activeDesktopIndex + 1), (long)self.desktopCount])
                           holdFor:0.7];
}

// The same transient label the desktop switch uses, for anything that needs to
// say one short thing and get out of the way. `holdFor` is how long it stays at
// full strength before fading; a NEGATIVE hold keeps it there, for "doing
// something slow", where the fade has to wait for the something to finish.
//
// The desktop switch keeps the 0.7s it was tuned with -- it says two numbers
// you already expected. A message you have to READ needs longer.
- (void)hideDesktopToast {
    self.desktopIndicatorLabel.hidden = YES;
    self.desktopIndicatorLabel.alpha = 0.0;
}

- (void)showDesktopToastWithText:(NSString *)text holdFor:(NSTimeInterval)holdFor {
    if (self.desktopIndicatorLabel == nil) {
        UILabel *label = [UILabel new];
        label.translatesAutoresizingMaskIntoConstraints = NO;
        label.textAlignment = NSTextAlignmentCenter;
        label.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightSemibold];
        label.textColor = UIColor.whiteColor;
        label.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.55];
        label.layer.cornerRadius = 14.0;
        label.layer.masksToBounds = YES;
        label.userInteractionEnabled = NO;
        [self.view addSubview:label];
        [NSLayoutConstraint activateConstraints:@[
            [label.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
            [label.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:12.0],
            [label.heightAnchor constraintEqualToConstant:28.0],
            [label.widthAnchor constraintGreaterThanOrEqualToConstant:130.0],
        ]];
        self.desktopIndicatorLabel = label;
    }
    self.desktopIndicatorLabel.text = text;
    [self.view bringSubviewToFront:self.desktopIndicatorLabel];
    self.desktopIndicatorLabel.hidden = NO;
    [self.desktopIndicatorLabel.layer removeAllAnimations];
    self.desktopIndicatorLabel.alpha = 1.0;
    if (holdFor < 0.0)
        return;
    [UIView animateWithDuration:0.3 delay:holdFor options:UIViewAnimationOptionBeginFromCurrentState animations:^{
        self.desktopIndicatorLabel.alpha = 0.0;
    } completion:nil];
}

@end
