//
//  WorkspaceViewController+Keyboard.m
//  AOK-Workstation
//
//  The Workspace's keyboard: first responder, Cmd+= / Cmd+- / Cmd+0 text size
//  for the window in front, Ctrl+Tab between windows, and the key commands.
//

#import "WorkspaceInternal.h"

@implementation WorkspaceViewController (Keyboard)

// ---- text size: Cmd+= / Cmd++ / Cmd+- / Cmd+0 --------------------------------
//
// Terminal windows (TerminalViewController) and the Wayland display
// (DisplayRFBView) bind these chords themselves. When one of them holds first
// responder it is the nearer responder, so it wins and these never run. What
// reaches here is everything else: an applet's text view, an applet that is
// first responder itself, or the Workspace.

// The Workspace takes first responder when a text-scalable applet with nothing
// focused of its own comes to the front. Without that, a terminal in another
// window kept first responder, and Cmd+= resized the terminal.
- (BOOL)canBecomeFirstResponder {
    return YES;
}

- (nullable id<WorkspaceTextScalable>)textScalableForDesktopWindow:(ISHWorkspaceContainedWindowView *)windowView {
    UIViewController *contentViewController = [self contentViewControllerForDesktopWindow:windowView];
    if ([contentViewController conformsToProtocol:@protocol(WorkspaceTextScalable)])
        return (id<WorkspaceTextScalable>) contentViewController;
    return nil;
}

static UIResponder *ISHWorkspaceFirstResponderAmongViewControllers(UIViewController *viewController) {
    if (viewController.isFirstResponder)
        return viewController;
    for (UIViewController *child in viewController.childViewControllers) {
        UIResponder *responder = ISHWorkspaceFirstResponderAmongViewControllers(child);
        if (responder != nil)
            return responder;
    }
    return nil;
}

// The first responder inside the Workspace: the Workspace itself, a view
// controller in one of its windows (the File Manager is first responder
// itself), or a view.
//
// Asked of each responder with -isFirstResponder. It used to be found by
// sending an action to nil and recording who received it, and that route is
// not the first responder: it goes where UIKit sends EDITING actions, which can
// still be a text view after something else took first responder. Measured:
// with MotePad's editor left behind and the Workspace first responder, it named
// the editor, and Cmd+= resized MotePad while a Markdown window was in front.
- (nullable UIResponder *)workspaceFirstResponder {
    return ISHWorkspaceFirstResponderAmongViewControllers(self) ?: ISHWorkspaceFindFirstResponder(self.view);
}

// Called when a non-terminal window comes to the front. Leaves focus alone when
// the window already holds it -- MotePad's editor, a text field being typed in
// -- or when the applet has no text to scale, so tapping a Clock does not take
// the keyboard from a terminal.
- (void)claimKeyboardFocusForTextScalableWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView == nil || [self textScalableForDesktopWindow:windowView] == nil)
        return;
    if (ISHWorkspaceWindowContainingResponder([self workspaceFirstResponder]) == windowView)
        return;
    [self becomeFirstResponder];
}

// The window a text-size chord is for: the one holding first responder, else
// the frontmost window on the active Desktop.
- (nullable ISHWorkspaceContainedWindowView *)textSizeTargetWindow {
    ISHWorkspaceContainedWindowView *focused = ISHWorkspaceWindowContainingResponder([self workspaceFirstResponder]);
    if (focused != nil && focused != self.dockWindow && !focused.hidden &&
            focused.superview == self.desktopSurfaceView)
        return focused;
    for (UIView *view in self.desktopSurfaceView.subviews.reverseObjectEnumerator) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView == self.dockWindow || windowView.hidden)
            continue;
        return windowView;
    }
    return nil;
}

- (void)hotkeyTextSize:(UIKeyCommand *)command {
    NSInteger step = [command.input isEqualToString:@"-"] ? -1 : [command.input isEqualToString:@"0"] ? 0 : 1;
    ISHWorkspaceContainedWindowView *windowView = [self textSizeTargetWindow];
    if (windowView == nil)
        return;
    TerminalViewController *terminal = windowView.hostedTerminalViewController;
    if (terminal != nil) {
        if (step > 0)
            [terminal increaseFontSize:nil];
        else if (step < 0)
            [terminal decreaseFontSize:nil];
        else
            [terminal resetFontSize:nil];
        return;
    }
    [self adjustTextSizeForToolViewController:[self contentViewControllerForDesktopWindow:windowView] step:step];
}

// Ctrl+Tab / Ctrl+Shift+Tab: cycle which applet window is frontmost on the
// active Desktop. Forward rotates the current frontmost to the back of the
// window stack (kept above the wallpaper and other non-window subviews) and
// activates the next one, so repeated presses visit every open window;
// Shift reverses (the backmost window comes forward). Activation goes
// through the window's own bringWindowToFront -- the same path a tap uses --
// so focus hand-off (didBecomeFrontmostHandler) and the dock highlight stay
// consistent with pointer interaction. Ctrl rather than Cmd: Cmd+Tab is the
// iOS app switcher (system-reserved, unwinnable), and the guest terminal
// doesn't claim Ctrl+Tab (plain Tab passes through; the RFB applet registers
// unmodified \t only).
- (void)hotkeyCycleWindows:(UIKeyCommand *)command {
    NSMutableArray<ISHWorkspaceContainedWindowView *> *windows = [NSMutableArray array];
    for (UIView *view in self.desktopSurfaceView.subviews) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        if (windowView == self.dockWindow || windowView.hidden)
            continue;
        [windows addObject:windowView];
    }
    if (windows.count < 2)
        return;
    if ((command.modifierFlags & UIKeyModifierShift) != 0) {
        [windows.firstObject bringWindowToFront];
    } else {
        [self.desktopSurfaceView insertSubview:windows.lastObject belowSubview:windows.firstObject];
        [windows[windows.count - 2] bringWindowToFront];
    }
}

- (NSArray<UIKeyCommand *> *)keyCommands {
    UIView *editingResponder = ISHWorkspaceFindFirstResponder(self.view);
    BOOL textEditing = [editingResponder isKindOfClass:UITextView.class] && ((UITextView *) editingResponder).isEditable;
    UIKeyCommand *previous = [UIKeyCommand keyCommandWithInput:UIKeyInputLeftArrow
                                                 modifierFlags:UIKeyModifierCommand
                                                        action:@selector(hotkeyPreviousDesktop:)
                                          discoverabilityTitle:textEditing ? NSLocalizedString(@"Move to Start of Line", @"keyboard shortcut title") : NSLocalizedString(@"Previous Desktop", @"keyboard shortcut title")];
    UIKeyCommand *next = [UIKeyCommand keyCommandWithInput:UIKeyInputRightArrow
                                             modifierFlags:UIKeyModifierCommand
                                                    action:@selector(hotkeyNextDesktop:)
                                      discoverabilityTitle:textEditing ? NSLocalizedString(@"Move to End of Line", @"keyboard shortcut title") : NSLocalizedString(@"Next Desktop", @"keyboard shortcut title")];
    UIKeyCommand *cycleForward = [UIKeyCommand keyCommandWithInput:@"\t"
                                                     modifierFlags:UIKeyModifierControl
                                                            action:@selector(hotkeyCycleWindows:)
                                              discoverabilityTitle:NSLocalizedString(@"Next Window", @"keyboard shortcut title")];
    UIKeyCommand *cycleBackward = [UIKeyCommand keyCommandWithInput:@"\t"
                                                      modifierFlags:UIKeyModifierControl | UIKeyModifierShift
                                                             action:@selector(hotkeyCycleWindows:)
                                               discoverabilityTitle:NSLocalizedString(@"Previous Window", @"keyboard shortcut title")];
    // Without this, iOS's own system-reserved default for Cmd+Arrow silently wins over the app:
    // the command still shows up in the Cmd-hold discoverability HUD (which lists everything
    // registered, not just what wins), but the action never fires. Same fix TerminalView.m
    // already applies to its own keys.
    //
    // Crucially, these two commands are ALWAYS returned here, never conditionally omitted — only
    // the discoverability title varies with focus. Omitting them entirely while MotePad's text
    // view had focus (the first cut of this fix) left Cmd+Arrow permanently defeated by the
    // system default afterward, even once MotePad closed, until the app was relaunched: iOS
    // appears to decide app-vs-system priority for a given key command once per responder
    // instance and stick with it, rather than re-deciding on every query. Keeping presence and
    // the priority flag constant sidesteps that; see the actions above for the actual branch.
    if (@available(iOS 15, *)) {
        previous.wantsPriorityOverSystemBehavior = YES;
        next.wantsPriorityOverSystemBehavior = YES;
        // Ctrl+Tab is iOS's own focus-navigation chord in some contexts;
        // claim it for window cycling the same way (and per the same
        // always-present rule documented above).
        cycleForward.wantsPriorityOverSystemBehavior = YES;
        cycleBackward.wantsPriorityOverSystemBehavior = YES;
    }
    // Text size. Always present, by the rule above; only the titles vary. A
    // focused terminal lists its own identical commands in the Cmd-hold HUD,
    // so these go untitled then rather than appearing twice.
    BOOL terminalFocused = ISHWorkspaceWindowContainingResponder([self workspaceFirstResponder]).hostedTerminalViewController != nil;
    NSMutableArray<UIKeyCommand *> *commands = [@[previous, next, cycleForward, cycleBackward] mutableCopy];
    NSArray<NSArray<NSString *> *> *textSizeChords = @[@[@"+", NSLocalizedString(@"Increase Text Size", @"keyboard shortcut title")], @[@"=", @""],
                                                      @[@"-", NSLocalizedString(@"Decrease Text Size", @"keyboard shortcut title")], @[@"0", NSLocalizedString(@"Reset Text Size", @"keyboard shortcut title")]];
    for (NSArray<NSString *> *chord in textSizeChords) {
        UIKeyCommand *textSize = [UIKeyCommand keyCommandWithInput:chord[0]
                                                     modifierFlags:UIKeyModifierCommand
                                                            action:@selector(hotkeyTextSize:)];
        if (!terminalFocused && chord[1].length > 0)
            textSize.discoverabilityTitle = chord[1];
        if (@available(iOS 15, *))
            textSize.wantsPriorityOverSystemBehavior = YES;
        [commands addObject:textSize];
    }
    // Ctrl+Option+Left/Right and Ctrl+Option+1-9 switch Desktops too: the
    // keys the Wayland desktop switches its own desktops with, so one habit
    // works in both. Inside a Wayland window its view takes them first and
    // they go to labwc; everywhere else they come here. Unlike Cmd+arrows,
    // never a caret move in a text view.
    NSArray<NSArray *> *ctrlOptArrows = @[@[UIKeyInputLeftArrow, NSLocalizedString(@"Previous Desktop", @"keyboard shortcut title"), NSStringFromSelector(@selector(hotkeyCtrlOptPreviousDesktop:))],
                                          @[UIKeyInputRightArrow, NSLocalizedString(@"Next Desktop", @"keyboard shortcut title"), NSStringFromSelector(@selector(hotkeyCtrlOptNextDesktop:))]];
    for (NSArray *arrow in ctrlOptArrows) {
        UIKeyCommand *command = [UIKeyCommand keyCommandWithInput:arrow[0]
                                                    modifierFlags:UIKeyModifierControl | UIKeyModifierAlternate
                                                           action:NSSelectorFromString(arrow[2])];
        if (@available(iOS 15, *))
            command.wantsPriorityOverSystemBehavior = YES;
        [commands addObject:command];
    }
    for (NSInteger n = 1; n <= 9; n++) {
        UIKeyCommand *command = [UIKeyCommand keyCommandWithInput:[NSString stringWithFormat:@"%ld", (long) n]
                                                    modifierFlags:UIKeyModifierControl | UIKeyModifierAlternate
                                                           action:@selector(hotkeyGoToDesktop:)];
        if (@available(iOS 15, *))
            command.wantsPriorityOverSystemBehavior = YES;
        [commands addObject:command];
    }
    return commands;
}

@end
