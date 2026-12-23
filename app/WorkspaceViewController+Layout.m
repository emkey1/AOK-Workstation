//
//  WorkspaceViewController+Layout.m
//  AOK-Workstation
//
//  Saving and restoring the Workspace's arrangement: window descriptors, the
//  suspend and resume layouts, and the Desktops the user saved.
//

#import "Diagnostics.h"
#import "WorkspaceInternal.h"
#include "fs/devices.h"
#include "kernel/checkpoint.h"

// What each terminal had printed, keyed by terminal UUID, captured just before
// a checkpoint. Populated by -captureTerminalContentsThen: and read by
// -savedLayoutDescriptorForWindow:, which is synchronous and cannot wait for a
// web view itself.
static NSDictionary<NSString *, NSString *> *ISHWorkspaceCapturedTerminalContents = nil;

static NSString *const ISHWorkspaceSavedLayoutDefaultsKey = @"ISHWorkspaceSavedLayout";

// When each scene's layout was written. A scene's persistentIdentifier does
// NOT survive Suspend and Exit -- the session is discarded and the next launch
// mints a fresh one -- so the layout just saved is looked up under a key that
// no longer exists. Measured on the user's iPad: THIRTEEN orphaned scene keys,
// the real arrangement (4 Desktops, windows on 1/2/3) filed under one of them,
// and the resume reading a months-old "default" with everything on Desktop 0.
// That is the missing Desktop count, the missing applets, and the applets
// coming back on the wrong Desktops. Newest-wins is what makes a resume find
// what the suspend just wrote.
static NSString *const ISHWorkspaceSavedLayoutTimesDefaultsKey = @"ISHWorkspaceSavedLayoutTimes";

// The Desktop arrangement the user deliberately saved, with the Save icon in the
// Desktops applet.
//
// Deliberately NOT ISHWorkspaceSavedLayout. That one is rewritten automatically
// on every suspend and every background transition, so a snapshot filed there is
// overwritten by the next thing that happens to the app -- and it is read only
// when a launch resumed a checkpoint, which is why pressing Save, killing the
// app and restarting restored nothing at all. This key changes only when the
// user presses Save, and every ordinary launch reads it.
static NSString *const ISHWorkspaceSavedDesktopsDefaultsKey = @"ISHWorkspaceSavedDesktops";

// Orphans accumulate forever otherwise -- one per launch, each holding a full
// window list.
static const NSUInteger ISHWorkspaceSavedLayoutSceneLimit = 8;

static NSString *const ISHWorkspaceSavedLayoutKindDashboard = @"dashboard";
static NSString *const ISHWorkspaceSavedLayoutKindDock = @"dock";
static NSString *const ISHWorkspaceSavedLayoutKindTool = @"tool";
static NSString *const ISHWorkspaceSavedLayoutKindTerminal = @"terminal";
// On the Wayland tool's entry when it is a whole Desktop rather than a window.
static NSString *const ISHWorkspaceSavedLayoutFillsDesktopKey = @"fillsDesktop";

@implementation WorkspaceViewController (Layout)

// What a terminal tab needs to come back: which terminal it showed, the shell
// it owns, its role, its scrollback and its font size.
- (nullable NSDictionary<NSString *, id> *)savedDescriptorForTerminalTab:(TerminalViewController *)hosted
                                                                   role:(nullable NSString *)terminalRole {
    NSUUID *sessionTerminalUUID = hosted.sessionTerminalUUID ?: hosted.terminal.uuid;
    NSUUID *displayTerminalUUID = hosted.terminal.uuid;
    if (terminalRole.length == 0 && hosted.terminal != nil)
        terminalRole = ISHWorkspaceTerminalRoleForTerminal(hosted.terminal);
    if (sessionTerminalUUID == nil && displayTerminalUUID == nil)
        return nil;
    NSMutableDictionary<NSString *, id> *descriptor = [@{
        @"terminalUUID": (displayTerminalUUID ?: sessionTerminalUUID).UUIDString,
    } mutableCopy];
    if (sessionTerminalUUID != nil)
        descriptor[@"sessionTerminalUUID"] = sessionTerminalUUID.UUIDString;
    if (terminalRole.length > 0)
        descriptor[@"terminalRole"] = terminalRole;
    // The session leader pid -- the only identifier for this window's shell
    // that survives a suspend to disk. The Terminal UUID above dies with
    // the process and the restore hands out fresh pts numbers, but the
    // checkpoint restores pids, so this is what lets the window ask for
    // its OWN shell back rather than whichever one is next in the queue.
    //
    // Its OWN shell: the one on the pseudo-terminal this window started
    // (sessionTerminal), not whatever it happens to be displaying. A System
    // Console window shows tty1 while its shell sits on a pts behind it,
    // and this used to record tty1's session -- the console login's --
    // which no restore ever hands out, because only pts sessions come back
    // through the queue. So the console window asked for a pid that could
    // not match, fell back to queue order, and took the FIRST restored
    // session: the other window's ktop. That window then got the console's
    // hidden shell, or nothing. Reported as "the former ktop window was
    // blank and the console window had a wedged ktop in it".
    //
    // A window does not always start the session it shows: one that adopted
    // an existing pts never learned a pid, so the tty is asked for its
    // session -- a session leader's pid IS the session id, which is what
    // the restore reports. Only a window with no shell of its own falls
    // through to the displayed terminal, and then only for a pts.
    int sessionPid = hosted.sessionTerminal.guestSessionId;
    if (sessionPid <= 0)
        sessionPid = hosted.sessionPid;
    if (sessionPid <= 0 && hosted.sessionTerminal == nil &&
            hosted.terminal.type == TTY_PSEUDO_SLAVE_MAJOR)
        sessionPid = hosted.terminal.guestSessionId;
    if (sessionPid > 0)
        descriptor[@"sessionPid"] = @(sessionPid);
    // Whether there is a shell to ask for at all. A window with none (a
    // console with nothing behind it) must not adopt one on the way back.
    descriptor[@"ownsSession"] = @(sessionPid > 0);
    // What this terminal had printed. Not part of the guest at all -- it
    // lives in hterm -- so without this a resumed window came back blank
    // and the session's whole history was gone.
    NSString *captured = ISHWorkspaceCapturedTerminalContents[
        (displayTerminalUUID ?: sessionTerminalUUID).UUIDString];
    if (captured.length > 0)
        descriptor[@"contents"] = captured;
    CGFloat overrideFontSize = hosted.overrideFontSize;
    if (overrideFontSize > 0)
        descriptor[@"fontSize"] = @(overrideFontSize);
    return descriptor;
}

- (NSDictionary<NSString *, id> *)savedLayoutDescriptorForWindow:(ISHWorkspaceContainedWindowView *)windowView {
    NSDictionary<NSString *, NSNumber *> *frameDescriptor = [self normalizedFrameDescriptorForFrame:windowView.frame];
    if (frameDescriptor == nil)
        return nil;

    if (windowView == self.dashboardWindow) {
        return @{
            @"kind": ISHWorkspaceSavedLayoutKindDashboard,
            @"frame": frameDescriptor,
            @"hidden": @(self.dashboardWindow.hidden && !self.dashboardHiddenForWaylandDesktop),
        };
    }

    if (windowView == self.dockWindow) {
        return @{
            @"kind": ISHWorkspaceSavedLayoutKindDock,
            @"frame": frameDescriptor,
            // As its style has it; the Wayland Desktop hides it only while it shows.
            @"hidden": @(ISHWorkspaceUsesModernStyle()),
            @"pinned": @(self.dockWindow.pinnedToBottomCenter),
        };
    }

    if (windowView.hostedTerminalViewController != nil) {
        // One entry per tab. The window's own fields are its FIRST tab's, as
        // they were before tabs, so a layout saved with one tab is exactly what
        // it always was and an older build still restores the first tab; the
        // rest ride in "tabs", with the one showing in "selectedTab".
        NSArray<TerminalViewController *> *tabs = [self terminalViewControllersInWindow:windowView];
        ISHWorkspaceTerminalTabsViewController *tabsController = [self terminalTabsForWindow:windowView];
        NSMutableArray<NSDictionary<NSString *, id> *> *tabDescriptors = [NSMutableArray array];
        for (TerminalViewController *tab in tabs) {
            NSString *role = tabsController != nil ? [tabsController roleForTab:tab]
                                                   : [self persistentTerminalRoleForWindow:windowView];
            NSDictionary<NSString *, id> *tabDescriptor = [self savedDescriptorForTerminalTab:tab role:role];
            if (tabDescriptor != nil)
                [tabDescriptors addObject:tabDescriptor];
        }
        if (tabDescriptors.count == 0)
            return nil;
        NSMutableDictionary<NSString *, id> *descriptor = [tabDescriptors.firstObject mutableCopy];
        descriptor[@"kind"] = ISHWorkspaceSavedLayoutKindTerminal;
        descriptor[@"frame"] = frameDescriptor;
        descriptor[@"desktopIndex"] = @(windowView.workspaceDesktopIndex);
        if (tabDescriptors.count > 1) {
            descriptor[@"tabs"] = tabDescriptors;
            descriptor[@"selectedTab"] = @(tabsController.selectedIndex);
        }
        return descriptor;
    }

    if (windowView.workspaceToolIdentifier.length > 0) {
        NSMutableDictionary<NSString *, id> *descriptor = [@{
            @"kind": ISHWorkspaceSavedLayoutKindTool,
            @"frame": frameDescriptor,
            @"toolIdentifier": windowView.workspaceToolIdentifier,
            @"desktopIndex": @(windowView.workspaceDesktopIndex),
        } mutableCopy];
        if (windowView.fillsDesktop)
            descriptor[ISHWorkspaceSavedLayoutFillsDesktopKey] = @YES;
        // Applet-provided content state (current directory, open file) rides
        // along in the layout descriptor so the window comes back showing
        // what it showed, not just where it was.
        UIViewController *contentViewController = [self contentViewControllerForDesktopWindow:windowView];
        if ([contentViewController conformsToProtocol:@protocol(WorkspaceStatefulTool)]) {
            NSDictionary<NSString *, id> *state = [(id<WorkspaceStatefulTool>) contentViewController workspaceToolStateForSaving];
            if (state.count > 0)
                descriptor[@"state"] = state;
        }
        // The window's text size, beside its state rather than inside it, so
        // an applet does not have to save it. The terminal branch above saves
        // its own size as "fontSize" in the same way.
        if ([contentViewController conformsToProtocol:@protocol(WorkspaceTextScalable)]) {
            CGFloat textScale = ((id<WorkspaceTextScalable>) contentViewController).workspaceTextScale;
            if (textScale > 0 && fabs(textScale - 1.0) > 0.001)
                descriptor[@"textScale"] = @(textScale);
        }
        return descriptor;
    }

    return nil;
}

// The Wayland window the way it was saved, in a window or as a whole Desktop. One
// already open the other way is changed over, its session with it.
- (nullable ISHWorkspaceContainedWindowView *)waylandWindowForSavedDescriptor:(NSDictionary<NSString *, id> *)descriptor {
    return [self waylandWindowFillingDesktop:[descriptor[ISHWorkspaceSavedLayoutFillsDesktopKey] boolValue]
                              atDesktopIndex:MAX((NSInteger) 0, [descriptor[@"desktopIndex"] integerValue])];
}

- (void)closeAllRestorableDesktopWindows {
    for (ISHWorkspaceContainedWindowView *windowView in self.desktopWindows.copy) {
        if (windowView == self.dashboardWindow || windowView == self.dockWindow)
            continue;
        if (windowView.closeHandler != nil)
            windowView.closeHandler();
    }
}

- (void)applySavedDashboardDescriptor:(NSDictionary<NSString *, id> *)descriptor {
    NSDictionary<NSString *, id> *frameDescriptor = descriptor[@"frame"];
    CGSize fallbackSize = self.dashboardWindow.bounds.size.width > 0
        ? self.dashboardWindow.bounds.size
        : self.dashboardWindow.preferredSize;
    [self applySavedFrameDescriptor:frameDescriptor toWindow:self.dashboardWindow fallbackSize:fallbackSize];
    self.dashboardWindow.hidden = [descriptor[@"hidden"] boolValue];
    self.dashboardHiddenForWaylandDesktop = NO;
}

- (void)applySavedDockDescriptor:(NSDictionary<NSString *, id> *)descriptor {
    if (self.dockWindow == nil)
        return;
    NSDictionary<NSString *, id> *frameDescriptor = descriptor[@"frame"];
    CGSize fallbackSize = self.dockWindow.bounds.size.width > 0
        ? self.dockWindow.bounds.size
        : self.dockWindow.preferredSize;
    self.dockWindow.pinnedToBottomCenter = [descriptor[@"pinned"] boolValue];
    [self applySavedFrameDescriptor:frameDescriptor toWindow:self.dockWindow fallbackSize:fallbackSize];
    self.dockWindow.hidden = [descriptor[@"hidden"] boolValue];
}

- (NSString *)terminalRoleFromSavedDescriptor:(NSDictionary<NSString *, id> *)descriptor
                               displayTerminal:(Terminal *)displayTerminal {
    NSString *terminalRole = descriptor[@"terminalRole"];
    if (terminalRole.length > 0)
        return terminalRole;
    if (displayTerminal != nil)
        return ISHWorkspaceTerminalRoleForTerminal(displayTerminal);
    return ISHWorkspaceTerminalRoleSessionShell;
}

- (void)configureRestoredTerminalViewController:(TerminalViewController *)terminalViewController
                                    inWindow:(ISHWorkspaceContainedWindowView *)windowView
                            displayTerminalUUID:(NSUUID *)displayTerminalUUID
                                  terminalRole:(NSString *)terminalRole {
    Terminal *displayTerminal = [self showRestoredTerminalIn:terminalViewController
                                         displayTerminalUUID:displayTerminalUUID
                                                terminalRole:terminalRole];
    NSString *effectiveRole = terminalRole.length > 0 ? terminalRole : ISHWorkspaceTerminalRoleForTerminal(displayTerminal);
    windowView.workspaceTerminalRole = effectiveRole;
    windowView.titleLabel.text = ISHWorkspaceTitleForTerminalRole(effectiveRole, displayTerminal);
}

// Which terminal a restored tab shows, by its role: the console, the session
// shell, or the terminal it had. Returns it.
- (Terminal *)showRestoredTerminalIn:(TerminalViewController *)terminalViewController
                 displayTerminalUUID:(NSUUID *)displayTerminalUUID
                        terminalRole:(NSString *)terminalRole {
    Terminal *displayTerminal = displayTerminalUUID != nil ? [Terminal terminalWithUUID:displayTerminalUUID] : terminalViewController.terminal;
    if ([terminalRole isEqualToString:ISHWorkspaceTerminalRoleSystemConsole]) {
        if ([ISHWorkspaceTerminalRoleForTerminal(displayTerminal) isEqualToString:ISHWorkspaceTerminalRoleSystemConsole]) {
            terminalViewController.terminal = displayTerminal;
        } else {
            [terminalViewController showSystemConsoleForCurrentSession];
            displayTerminal = terminalViewController.terminal;
        }
    } else if ([terminalRole isEqualToString:ISHWorkspaceTerminalRoleSessionShell]) {
        if ([ISHWorkspaceTerminalRoleForTerminal(displayTerminal) isEqualToString:ISHWorkspaceTerminalRoleSessionShell]) {
            terminalViewController.terminal = displayTerminal;
        } else {
            [terminalViewController showSessionShellForCurrentSession];
            displayTerminal = terminalViewController.terminal;
        }
    } else if (displayTerminal != nil) {
        terminalViewController.terminal = displayTerminal;
    }
    return displayTerminal;
}

// A saved tab beyond a window's first, added to the window's tabs (unselected)
// and reconnected to its own shell the way a restored window is. nil when that
// terminal is already showing somewhere, or lives in another scene.
- (nullable TerminalViewController *)restoreTerminalTab:(NSDictionary<NSString *, id> *)tab
                                                   role:(NSString *)terminalRole
                                             intoWindow:(ISHWorkspaceContainedWindowView *)windowView {
    ISHWorkspaceTerminalTabsViewController *tabs = [self terminalTabsForWindow:windowView];
    NSUUID *displayTerminalUUID = [[NSUUID alloc] initWithUUIDString:tab[@"terminalUUID"] ?: @""];
    NSUUID *sessionTerminalUUID = [[NSUUID alloc] initWithUUIDString:tab[@"sessionTerminalUUID"] ?: @""];
    if (tabs == nil || (displayTerminalUUID == nil && sessionTerminalUUID == nil))
        return nil;
    if (@available(iOS 13.0, *)) {
        UISceneSession *existingSession = [self sceneSessionHostingTerminalUUID:(displayTerminalUUID ?: sessionTerminalUUID)];
        if (existingSession != nil && existingSession != self.view.window.windowScene.session)
            return nil;
    }
    if (displayTerminalUUID != nil && [self desktopWindowDisplayingTerminalUUID:displayTerminalUUID] != nil)
        return nil;
    Terminal *displayTerminal = displayTerminalUUID != nil ? [Terminal terminalWithUUID:displayTerminalUUID] : nil;
    if (displayTerminal != nil && displayTerminal.webView.superview != nil)
        return nil;
    TerminalViewController *terminalViewController = [self createDesktopTerminalViewController];
    if (terminalViewController == nil)
        return nil;
    // As restoreDesktopTerminalWindowWithSessionUUID: all of it before the
    // reconnect, which is what claims the restored shell.
    terminalViewController.alwaysLoginAsRoot = [terminalRole isEqualToString:ISHWorkspaceTerminalRoleSessionShell];
    terminalViewController.desiredRestoredSessionPid = [tab[@"sessionPid"] intValue];
    terminalViewController.declinesRestoredSession = !(tab[@"ownsSession"] == nil || [tab[@"ownsSession"] boolValue]);
    terminalViewController.freshSessionTerminalDisplayMode =
        [terminalRole isEqualToString:ISHWorkspaceTerminalRoleSystemConsole]
            ? ISHFreshSessionTerminalDisplayModeSystemConsole
            : ISHFreshSessionTerminalDisplayModeSessionShell;
    [tabs addTab:terminalViewController role:terminalRole select:NO];
    [terminalViewController reconnectSessionFromTerminalUUID:(sessionTerminalUUID ?: displayTerminalUUID)];
    [self showRestoredTerminalIn:terminalViewController displayTerminalUUID:displayTerminalUUID terminalRole:terminalRole];
    NSString *savedContents = tab[@"contents"];
    if ([savedContents isKindOfClass:NSString.class] && savedContents.length > 0)
        [terminalViewController.terminal writeRestoredContents:savedContents];
    CGFloat savedFontSize = [tab[@"fontSize"] doubleValue];
    if (savedFontSize > 0)
        terminalViewController.overrideFontSize = savedFontSize;
    return terminalViewController;
}

- (ISHWorkspaceContainedWindowView *)restoreDesktopTerminalWindowWithSessionUUID:(NSUUID *)sessionTerminalUUID
                                                             displayTerminalUUID:(NSUUID *)displayTerminalUUID
                                                                   terminalRole:(NSString *)terminalRole
                                                                      sessionPid:(int)sessionPid
                                                                     ownsSession:(BOOL)ownsSession {
    if (displayTerminalUUID == nil && sessionTerminalUUID == nil)
        return nil;

    if (@available(iOS 13.0, *)) {
        UISceneSession *existingSession = displayTerminalUUID != nil
            ? [self sceneSessionHostingTerminalUUID:displayTerminalUUID]
            : nil;
        if (existingSession == nil && sessionTerminalUUID != nil) {
            existingSession = [self sceneSessionHostingTerminalUUID:sessionTerminalUUID];
        }
        UISceneSession *currentSession = self.view.window.windowScene.session;
        if (existingSession != nil && existingSession != currentSession)
            return nil;
    }

    ISHWorkspaceContainedWindowView *containedWindow = displayTerminalUUID != nil
        ? [self desktopWindowDisplayingTerminalUUID:displayTerminalUUID]
        : nil;
    if (containedWindow == nil && sessionTerminalUUID != nil) {
        containedWindow = [self desktopWindowHostingTerminalUUID:sessionTerminalUUID];
        if (containedWindow != nil && terminalRole.length > 0 &&
            ![containedWindow.workspaceTerminalRole isEqualToString:terminalRole]) {
            containedWindow = nil;
        }
    }
    if (containedWindow != nil)
        return containedWindow;

    Terminal *displayTerminal = displayTerminalUUID != nil ? [Terminal terminalWithUUID:displayTerminalUUID] : nil;
    if (displayTerminal != nil && displayTerminal.webView.superview != nil)
        return nil;

    TerminalViewController *terminalViewController = [self createDesktopTerminalViewController];
    if (terminalViewController == nil)
        return nil;

    NSUUID *restoreUUID = sessionTerminalUUID ?: displayTerminalUUID;
    NSString *title = ISHWorkspaceTitleForTerminalRole(terminalRole, displayTerminal);
    // Must be set before reconnect: a dead saved terminal makes reconnect start a
    // fresh session, and a restored Session Shell window has to come back as root.
    terminalViewController.alwaysLoginAsRoot =
        [terminalRole isEqualToString:ISHWorkspaceTerminalRoleSessionShell];
    // Which shell this window was showing before a suspend, by leader pid.
    // Set BEFORE reconnect, because that is what starts the session and the
    // session is what claims a restored one. 0 when the layout predates this
    // or the window had no session, which falls back to queue order.
    terminalViewController.desiredRestoredSessionPid = sessionPid;
    // And no shell at all for a window that had none: see the property.
    terminalViewController.declinesRestoredSession = !ownsSession;
    // Which terminal a shell started HERE is shown on. Only a window whose
    // saved session did not come back starts one, and the default answer for
    // a fresh shell in Workspace mode is "the system console" -- which, for a
    // window that is not the console, put tty1 into a second window. tty1 was
    // already in the console window, so this one showed "Terminal already open
    // in another window" and nothing else: the blank, unresponsive window.
    terminalViewController.freshSessionTerminalDisplayMode =
        [terminalRole isEqualToString:ISHWorkspaceTerminalRoleSystemConsole]
            ? ISHFreshSessionTerminalDisplayModeSystemConsole
            : ISHFreshSessionTerminalDisplayModeSessionShell;
    ISHWorkspaceContainedWindowView *windowView =
        [self openDesktopTerminalWindowWithTitle:title terminalViewController:terminalViewController];
    [terminalViewController reconnectSessionFromTerminalUUID:restoreUUID];
    [self configureRestoredTerminalViewController:terminalViewController
                                         inWindow:windowView
                                 displayTerminalUUID:displayTerminalUUID
                                       terminalRole:terminalRole];
    return windowView;
}

// Ask every terminal what it has printed, then run `completion` on main.
//
// Separate from saveWorkspaceLayout because the answer crosses into a web view
// and comes back asynchronously, while building a descriptor is synchronous.
- (void)captureTerminalContentsThen:(dispatch_block_t)completion {
    NSMutableDictionary<NSString *, NSString *> *captured = [NSMutableDictionary dictionary];
    dispatch_group_t group = dispatch_group_create();
    for (UIView *subview in self.desktopSurfaceView.subviews) {
        if (![subview isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) subview;
        for (TerminalViewController *tab in [self terminalViewControllersInWindow:windowView]) {
            Terminal *terminal = tab.terminal;
            NSString *key = terminal.uuid.UUIDString;
            if (terminal == nil || key.length == 0)
                continue;
            dispatch_group_enter(group);
            [terminal fetchContentsWithCompletion:^(NSString *contents) {
                if (contents.length > 0)
                    captured[key] = contents;
                dispatch_group_leave(group);
            }];
        }
    }
    dispatch_group_notify(group, dispatch_get_main_queue(), ^{
        ISHWorkspaceCapturedTerminalContents = captured;
        if (completion != nil)
            completion();
    });
}

// The full arrangement a suspend needs: geometry, applet state and the
// terminals' scrollback. Split out so the suspend can file a copy beside its
// image (ISHWorkspaceCaptureLayoutForSuspend) as well as in the defaults.
- (NSArray<NSDictionary<NSString *, id> *> *)workspaceSuspendLayoutDescriptors {
    NSMutableArray<NSDictionary<NSString *, id> *> *layout = [NSMutableArray array];
    // First, so the restore can size the Desktops before placing anything on
    // them.
    [layout addObject:[self desktopsLayoutDescriptor]];
    for (UIView *subview in self.desktopSurfaceView.subviews) {
        if (![subview isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        NSDictionary<NSString *, id> *descriptor =
            [self savedLayoutDescriptorForWindow:(ISHWorkspaceContainedWindowView *) subview];
        if (descriptor != nil)
            [layout addObject:descriptor];
    }
    return layout;
}

- (void)saveWorkspaceLayout:(id)sender {
    NSArray<NSDictionary<NSString *, id> *> *layout = [self workspaceSuspendLayoutDescriptors];
    if (ISHWorkspaceSupportsSceneWindows()) {
        id storedValue = [NSUserDefaults.standardUserDefaults objectForKey:ISHWorkspaceSavedLayoutDefaultsKey];
        NSMutableDictionary<NSString *, id> *layoutsByScene = [storedValue isKindOfClass:NSDictionary.class]
            ? [storedValue mutableCopy]
            : [NSMutableDictionary dictionary];
        NSString *sceneIdentifier = [self currentWorkspaceLayoutStorageIdentifier];
        if (sceneIdentifier.length == 0)
            sceneIdentifier = @"default";
        layoutsByScene[sceneIdentifier] = layout;

        id storedTimes = [NSUserDefaults.standardUserDefaults objectForKey:ISHWorkspaceSavedLayoutTimesDefaultsKey];
        NSMutableDictionary<NSString *, NSNumber *> *times = [storedTimes isKindOfClass:NSDictionary.class]
            ? [storedTimes mutableCopy]
            : [NSMutableDictionary dictionary];
        times[sceneIdentifier] = @([NSDate date].timeIntervalSince1970);

        // Keep the newest few. A scene key that no longer has a layout is not
        // worth a timestamp either, so the two are pruned together and stay in
        // step -- an entry in one and not the other is what would make
        // newest-wins pick a key with nothing behind it.
        for (NSString *staleKey in times.allKeys) {
            if (layoutsByScene[staleKey] == nil)
                [times removeObjectForKey:staleKey];
        }
        if (layoutsByScene.count > ISHWorkspaceSavedLayoutSceneLimit) {
            NSArray<NSString *> *oldestFirst = [layoutsByScene.allKeys sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
                // No timestamp means it predates this and is the oldest thing here.
                double ta = [times[a] doubleValue];
                double tb = [times[b] doubleValue];
                if (ta == tb)
                    return [a compare:b];
                return ta < tb ? NSOrderedAscending : NSOrderedDescending;
            }];
            NSUInteger excess = layoutsByScene.count - ISHWorkspaceSavedLayoutSceneLimit;
            for (NSUInteger i = 0; i < excess; i++) {
                NSString *drop = oldestFirst[i];
                // Never the one just written, and never the compatibility key.
                if ([drop isEqualToString:sceneIdentifier] || [drop isEqualToString:@"default"])
                    continue;
                [layoutsByScene removeObjectForKey:drop];
                [times removeObjectForKey:drop];
            }
        }

        [NSUserDefaults.standardUserDefaults setObject:layoutsByScene forKey:ISHWorkspaceSavedLayoutDefaultsKey];
        [NSUserDefaults.standardUserDefaults setObject:times forKey:ISHWorkspaceSavedLayoutTimesDefaultsKey];
    } else {
        [NSUserDefaults.standardUserDefaults setObject:layout forKey:ISHWorkspaceSavedLayoutDefaultsKey];
    }

    // The scrollback belonged to THIS save.
    //
    // captureTerminalContentsThen: fills this in immediately before a suspend
    // writes its layout; leaving it set means the next Save button press files
    // the same stale text again -- and since the newest layout now wins on a
    // resume, that stale text is what a later resume would paint into the
    // windows. Consumed here, so a manual Save carries geometry and nothing
    // else, which is all it is for.
    ISHWorkspaceCapturedTerminalContents = nil;
}

- (void)restoreWorkspaceLayout:(id)sender {
    NSArray<NSDictionary<NSString *, id> *> *layout = [self savedWorkspaceLayoutForCurrentScene];
    if (![layout isKindOfClass:NSArray.class] || layout.count == 0) {
        UIAlertController *alert =
            [UIAlertController alertControllerWithTitle:NSLocalizedString(@"No Saved Layout", @"alert title")
                                                message:NSLocalizedString(@"Save a workspace arrangement for this workspace first, then restore it from here.", @"alert message when no saved layout exists")
                                         preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:alert animated:YES completion:nil];
        return;
    }
    [self applyArrangementWorkspaceLayout:layout];
}

// ---- the Desktops snapshot -------------------------------------------------
//
// What the Save icon in the Desktops applet writes and the Restore icon (and
// every ordinary launch) reads: how many Desktops there are, which applet sits
// on which, and where the windows are. No state -- an applet's contents and a
// terminal's scrollback belong to suspend/checkpoint.

- (NSArray<NSDictionary<NSString *, id> *> *)workspaceArrangementDescriptors {
    NSMutableArray<NSDictionary<NSString *, id> *> *layout = [NSMutableArray array];
    [layout addObject:[self desktopsLayoutDescriptor]];
    for (UIView *subview in self.desktopSurfaceView.subviews) {
        if (![subview isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        NSDictionary<NSString *, id> *descriptor =
            [self savedLayoutDescriptorForWindow:(ISHWorkspaceContainedWindowView *) subview];
        if (descriptor == nil)
            continue;
        // Placement only. "state" is an applet's contents and "contents" is a
        // terminal's scrollback; carrying either would make a Save of the
        // ARRANGEMENT quietly file a copy of the work as well.
        NSMutableDictionary<NSString *, id> *trimmed = [descriptor mutableCopy];
        [trimmed removeObjectForKey:@"state"];
        [trimmed removeObjectForKey:@"contents"];
        [layout addObject:trimmed];
    }
    return layout;
}

// Drops trailing unnamed entries, so a Desktop without a name costs nothing in a
// saved arrangement.
void ISHWorkspaceTrimDesktopNames(NSMutableArray<NSString *> *names) {
    while (names.count > 0 && names.lastObject.length == 0)
        [names removeLastObject];
}

// Names as a saved arrangement holds them. Anything that is not a string reads as
// unnamed rather than failing the restore.
static NSMutableArray<NSString *> *ISHWorkspaceDesktopNamesFromStored(id stored) {
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    if ([stored isKindOfClass:NSArray.class]) {
        for (id name in (NSArray *) stored)
            [names addObject:[name isKindOfClass:NSString.class] ? name : @""];
    }
    ISHWorkspaceTrimDesktopNames(names);
    return names;
}

// The names' part of the saved/unsaved signature: empty when no Desktop has a
// name, so an arrangement saved before Desktops could be named still matches.
static NSString *ISHWorkspaceDesktopNamesSignature(NSArray<NSString *> *names) {
    NSMutableArray<NSString *> *trimmed = [names mutableCopy] ?: [NSMutableArray array];
    ISHWorkspaceTrimDesktopNames(trimmed);
    if (trimmed.count == 0)
        return @"";
    return [@"|names:" stringByAppendingString:[trimmed componentsJoinedByString:@"\x1e"]];
}

// What the indicator compares. Structure, not pixels: how many Desktops, and
// which window is on which. Frames are saved but deliberately left out of this,
// or nudging a window by a point would light up "unsaved" mid-drag.
- (NSString *)workspaceArrangementSignature {
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (UIView *subview in self.desktopSurfaceView.subviews) {
        if (![subview isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) subview;
        if (windowView == self.dashboardWindow || windowView == self.dockWindow)
            continue;
        NSString *name = windowView.workspaceToolIdentifier;
        if (name.length == 0 && windowView.hostedTerminalViewController != nil)
            name = @"terminal";
        if (name.length == 0)
            continue;
        if (windowView.fillsDesktop)
            name = [name stringByAppendingString:@"-desktop"];
        [parts addObject:[NSString stringWithFormat:@"%@@%ld", name,
                                                    (long) windowView.workspaceDesktopIndex]];
    }
    [parts sortUsingSelector:@selector(compare:)];
    return [NSString stringWithFormat:@"%ld|%@%@", (long) self.desktopCount,
                                      [parts componentsJoinedByString:@","],
                                      ISHWorkspaceDesktopNamesSignature(self.desktopNames)];
}

- (NSArray<NSDictionary<NSString *, id> *> *)savedWorkspaceDesktops {
    id stored = [NSUserDefaults.standardUserDefaults objectForKey:ISHWorkspaceSavedDesktopsDefaultsKey];
    return [stored isKindOfClass:NSArray.class] ? stored : nil;
}

// The same signature, computed from a stored snapshot rather than the screen.
//
// So the indicator is right on a launch that did not apply the snapshot (a
// checkpoint resume, say): without this, savedDesktopsSignature would still be
// nil and a perfectly current arrangement would read as unsaved.
- (NSString *)signatureForStoredArrangement:(NSArray<NSDictionary<NSString *, id> *> *)layout {
    if (layout.count == 0)
        return nil;
    NSInteger count = 1;
    NSArray *names = nil;
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSDictionary<NSString *, id> *descriptor in layout) {
        NSString *kind = descriptor[@"kind"];
        if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindDesktops]) {
            count = MAX((NSInteger) 1, [descriptor[@"count"] integerValue]);
            names = ISHWorkspaceDesktopNamesFromStored(descriptor[@"names"]);
            continue;
        }
        NSString *name = nil;
        if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindTool])
            name = descriptor[@"toolIdentifier"];
        else if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindTerminal])
            name = @"terminal";
        if (name.length == 0)
            continue;
        if ([descriptor[ISHWorkspaceSavedLayoutFillsDesktopKey] boolValue])
            name = [name stringByAppendingString:@"-desktop"];
        [parts addObject:[NSString stringWithFormat:@"%@@%ld", name,
                                                    (long) [descriptor[@"desktopIndex"] integerValue]]];
    }
    [parts sortUsingSelector:@selector(compare:)];
    return [NSString stringWithFormat:@"%ld|%@%@", (long) count, [parts componentsJoinedByString:@","],
                                      ISHWorkspaceDesktopNamesSignature(names)];
}

- (BOOL)workspaceDesktopsArrangementIsSaved {
    NSString *saved = self.savedDesktopsSignature;
    if (saved == nil) {
        saved = [self signatureForStoredArrangement:[self savedWorkspaceDesktops]];
        self.savedDesktopsSignature = saved;
    }
    return saved != nil && [saved isEqualToString:[self workspaceArrangementSignature]];
}

- (void)saveWorkspaceDesktops {
    NSArray<NSDictionary<NSString *, id> *> *layout = [self workspaceArrangementDescriptors];
    [NSUserDefaults.standardUserDefaults setObject:layout
                                            forKey:ISHWorkspaceSavedDesktopsDefaultsKey];
    // Written through now rather than at the system's leisure: the next thing
    // this is asked to survive is the app being killed.
    [NSUserDefaults.standardUserDefaults synchronize];
    self.savedDesktopsSignature = [self workspaceArrangementSignature];
    [ISHDiagnosticsStore recordBreadcrumb:@"workspace.desktops.saved"
                                  details:@{@"desktops": @(self.desktopCount),
                                            @"windows": @(layout.count - 1)}];
    [self postDesktopsDidChange];
}

- (void)restoreWorkspaceDesktops {
    NSArray<NSDictionary<NSString *, id> *> *layout = [self savedWorkspaceDesktops];
    if (layout.count == 0) {
        UIAlertController *alert =
            [UIAlertController alertControllerWithTitle:NSLocalizedString(@"No Saved Desktops", @"alert title")
                                                message:NSLocalizedString(@"Press Save first, then Restore brings that arrangement back.", @"alert message when no saved desktops exist")
                                         preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:alert animated:YES completion:nil];
        return;
    }
    [self applyArrangementWorkspaceLayout:layout];
    self.savedDesktopsSignature = [self workspaceArrangementSignature];
    [self postDesktopsDidChange];
}

// The Restore button: put the windows back where they were, and do nothing else.
//
// This used to call the resume path, which starts by closing every window -- and
// a terminal window's close handler hangs up its pty, so Restore SIGHUPped every
// shell in the workspace and then tried to rebuild the terminals from UUIDs it
// had just killed. That is "the whole function seems to be borked", and it is
// also why things landed on the wrong Desktop: what came back was not the window
// that had been there, it was a new one built from a dead descriptor.
//
// A layout is an ARRANGEMENT: how many Desktops there are, which applet is on
// which, and where the windows sit. Anything live -- a shell, its scrollback, an
// applet's contents -- belongs to suspend/checkpoint and is deliberately not
// touched here.
- (void)applyArrangementWorkspaceLayout:(NSArray<NSDictionary<NSString *, id> *> *)layout {
    NSDictionary<NSString *, id> *desktopsDescriptor = nil;
    NSDictionary<NSString *, id> *dashboardDescriptor = nil;
    NSDictionary<NSString *, id> *dockDescriptor = nil;
    NSMutableArray<NSDictionary<NSString *, id> *> *toolDescriptors = [NSMutableArray array];
    NSMutableArray<NSDictionary<NSString *, id> *> *terminalDescriptors = [NSMutableArray array];
    for (NSDictionary<NSString *, id> *descriptor in layout) {
        NSString *kind = descriptor[@"kind"];
        if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindDesktops])
            desktopsDescriptor = descriptor;
        else if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindDashboard])
            dashboardDescriptor = descriptor;
        else if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindDock])
            dockDescriptor = descriptor;
        else if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindTool])
            [toolDescriptors addObject:descriptor];
        else if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindTerminal])
            [terminalDescriptors addObject:descriptor];
    }

    // Desktops first -- a window cannot be put on one that does not exist yet.
    // Never shrink past a Desktop that currently holds something: removing it
    // would orphan whatever is on it, and Restore is not a licence to throw
    // somebody's work away.
    NSInteger highestLiveIndex = 0;
    for (ISHWorkspaceContainedWindowView *windowView in self.desktopWindows) {
        if (![windowView isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        highestLiveIndex = MAX(highestLiveIndex, windowView.workspaceDesktopIndex);
    }
    NSInteger savedCount = MAX((NSInteger) 1, [desktopsDescriptor[@"count"] integerValue]);
    self.desktopCount = MAX(savedCount, highestLiveIndex + 1);
    self.desktopNames = ISHWorkspaceDesktopNamesFromStored(desktopsDescriptor[@"names"]);

    if (dashboardDescriptor != nil)
        [self applySavedDashboardDescriptor:dashboardDescriptor];
    if (dockDescriptor != nil)
        [self applySavedDockDescriptor:dockDescriptor];

    // The applets: open the ones that are missing, move the ones that are in the
    // wrong place, and leave every one of them running.
    NSMutableSet<NSString *> *wanted = [NSMutableSet set];
    for (NSDictionary<NSString *, id> *descriptor in toolDescriptors) {
        NSString *toolIdentifier = descriptor[@"toolIdentifier"];
        if (toolIdentifier.length == 0 || [wanted containsObject:toolIdentifier])
            continue;   // an older layout can name the same applet twice
        [wanted addObject:toolIdentifier];
        ISHWorkspaceContainedWindowView *windowView = [toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier]
            ? [self waylandWindowForSavedDescriptor:descriptor]
            : [self desktopWindowForToolIdentifier:toolIdentifier];
        if (windowView == nil)
            windowView = [self openWorkspaceToolWindowWithIdentifier:toolIdentifier];
        if (windowView == nil)
            continue;
        [self applySavedFrameDescriptor:descriptor[@"frame"]
                               toWindow:windowView
                           fallbackSize:ISHWorkspacePreferredToolContentSize(toolIdentifier)];
        // Deliberately NOT descriptor[@"state"]: a saved arrangement says where
        // the applet is, never what is in it.
        [self assignRestoredWindow:windowView toDesktopFromDescriptor:descriptor];
    }

    // An applet the layout does not mention was opened after the save, so
    // restoring the arrangement closes it. Applets only -- a terminal is never
    // closed from here whatever the layout says, because closing one kills a
    // shell.
    for (ISHWorkspaceContainedWindowView *windowView in self.desktopWindows.copy) {
        if (![windowView isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        if (windowView == self.dashboardWindow || windowView == self.dockWindow)
            continue;
        if (windowView.hostedTerminalViewController != nil)
            continue;
        NSString *toolIdentifier = windowView.workspaceToolIdentifier;
        if (toolIdentifier.length == 0 || [self isGlobalToolIdentifier:toolIdentifier])
            continue;   // Desktops and Launcher belong to every Desktop
        if ([wanted containsObject:toolIdentifier])
            continue;
        if (windowView.closeHandler != nil)
            windowView.closeHandler();
    }

    // Terminals are moved, and never closed: closing one kills a shell. One
    // whose window is gone -- every one, after a relaunch -- is opened fresh in
    // its place (openTerminalWindowForArrangementDescriptor:); bringing back the
    // SHELL it had is the checkpoint's job, not this one's.
    for (NSDictionary<NSString *, id> *descriptor in terminalDescriptors) {
        NSString *displayString = descriptor[@"terminalUUID"];
        NSString *sessionString = descriptor[@"sessionTerminalUUID"];
        NSUUID *displayUUID = displayString.length > 0
            ? [[NSUUID alloc] initWithUUIDString:displayString] : nil;
        NSUUID *sessionUUID = sessionString.length > 0
            ? [[NSUUID alloc] initWithUUIDString:sessionString] : nil;
        ISHWorkspaceContainedWindowView *windowView =
            displayUUID != nil ? [self desktopWindowDisplayingTerminalUUID:displayUUID] : nil;
        if (windowView == nil && sessionUUID != nil)
            windowView = [self desktopWindowHostingTerminalUUID:sessionUUID];
        if (windowView == nil)
            windowView = [self openTerminalWindowForArrangementDescriptor:descriptor];
        if (windowView == nil)
            continue;
        [self applySavedFrameDescriptor:descriptor[@"frame"]
                               toWindow:windowView
                           fallbackSize:ISHWorkspacePreferredTerminalContentSize()];
        [self assignRestoredWindow:windowView toDesktopFromDescriptor:descriptor];
    }

    NSInteger active = self.activeDesktopIndex;
    if (desktopsDescriptor != nil) {
        NSInteger saved = [desktopsDescriptor[@"active"] integerValue];
        if (saved >= 0 && saved < self.desktopCount)
            active = saved;
    }
    [self switchToDesktopIndex:active];
    [self applyDesktopVisibility];
    // switchToDesktopIndex posts this itself, but only when the Desktop actually
    // changes -- and the count almost always has, which is what the Desktops
    // applet is listing.
    [self postDesktopsDidChange];
    [self refreshWorkspaceStatus];
    [self applyCompactSizingToOpenWorkspaceToolWindows];
    [ISHDiagnosticsStore recordBreadcrumb:@"workspace.layout.arrangementApplied"
                                  details:@{@"desktops": @(self.desktopCount),
                                            @"active": @(self.activeDesktopIndex),
                                            @"applets": @(wanted.count),
                                            @"terminalsMoved": @(terminalDescriptors.count)}];
}

// The silent core of the restore above.
//
// Split out because a resume has to do exactly this and must NOT do the rest:
// no "No Saved Layout" alert, because a resume is not a request -- nobody
// asked, and an alert at launch would be an error message for something that
// merely has nothing to put back.
// After a checkpoint restore: the guest is running but NOTHING is on screen, so
// this rebuilds the windows -- terminals included, adopting the sessions the
// restore published. It closes what is there first, which is safe only because
// there is nothing there.
//
// NOT what the Restore button wants. See applyArrangementWorkspaceLayout:.
- (void)applyResumeWorkspaceLayout:(NSArray<NSDictionary<NSString *, id> *> *)layout {
    NSDictionary<NSString *, id> *desktopsDescriptor = nil;
    NSDictionary<NSString *, id> *dashboardDescriptor = nil;
    NSDictionary<NSString *, id> *dockDescriptor = nil;
    NSMutableArray<NSDictionary<NSString *, id> *> *windowDescriptors = [NSMutableArray array];
    for (NSDictionary<NSString *, id> *descriptor in layout) {
        NSString *kind = descriptor[@"kind"];
        if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindDesktops]) {
            desktopsDescriptor = descriptor;
        } else if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindDashboard]) {
            dashboardDescriptor = descriptor;
        } else if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindDock]) {
            dockDescriptor = descriptor;
        } else {
            [windowDescriptors addObject:descriptor];
        }
    }

    [self closeAllRestorableDesktopWindows];
    // Before any window is placed: a Desktop that held nothing has no window to
    // grow the count for it, so without this an empty Desktop disappears.
    NSInteger savedDesktopCount = [desktopsDescriptor[@"count"] integerValue];
    if (savedDesktopCount > self.desktopCount)
        self.desktopCount = savedDesktopCount;
    self.desktopNames = ISHWorkspaceDesktopNamesFromStored(desktopsDescriptor[@"names"]);
    if (dashboardDescriptor != nil)
        [self applySavedDashboardDescriptor:dashboardDescriptor];
    if (dockDescriptor != nil)
        [self applySavedDockDescriptor:dockDescriptor];

    NSSet<NSString *> *deduplicatedTerminalRoles =
        [NSSet setWithArray:@[ISHWorkspaceTerminalRoleSessionShell, ISHWorkspaceTerminalRoleSystemConsole]];
    NSMutableSet<NSString *> *restoredTerminalRoles = [NSMutableSet set];
    // Terminals that can name their shell go first, in two senses. A window
    // claims its restored session when it is created, and a window whose
    // recorded pid matches nothing falls back to the next session in the
    // queue -- so if that window is created first it takes a shell another
    // window is about to ask for by name. Creating the exact matches first
    // makes the fallback safe: by the time it runs, everything that could be
    // claimed by name has been. The saved stacking order is put back below,
    // so this changes who gets which shell and nothing the user can see.
    //
    // Every TAB claims a shell, so the unit here is a tab: a Terminal window's
    // tabs are listed one by one ({window, tab, index}), exact claims first
    // across all windows. The first of a window's tabs to be restored creates
    // the window; the rest join it, and the saved order and selection are put
    // back once all are in.
    NSMutableArray<NSDictionary<NSString *, id> *> *orderedDescriptors = [NSMutableArray array];
    NSMutableArray<NSDictionary<NSString *, id> *> *deferredTerminals = [NSMutableArray array];
    for (NSDictionary<NSString *, id> *descriptor in windowDescriptors) {
        if (![descriptor[@"kind"] isEqualToString:ISHWorkspaceSavedLayoutKindTerminal]) {
            [orderedDescriptors addObject:descriptor];
            continue;
        }
        NSArray *savedTabs = [descriptor[@"tabs"] isKindOfClass:NSArray.class] ? descriptor[@"tabs"] : nil;
        if (savedTabs.count < 2)
            savedTabs = @[descriptor];
        for (NSUInteger index = 0; index < savedTabs.count; index++) {
            NSDictionary<NSString *, id> *tab = savedTabs[index];
            if (![tab isKindOfClass:NSDictionary.class])
                continue;
            NSDictionary<NSString *, id> *unit = @{@"kind": ISHWorkspaceSavedLayoutKindTerminal,
                                                   @"window": descriptor, @"tab": tab, @"index": @(index)};
            if (checkpoint_restored_session_pending([tab[@"sessionPid"] intValue]))
                [orderedDescriptors addObject:unit];
            else
                [deferredTerminals addObject:unit];
        }
    }
    [orderedDescriptors addObjectsFromArray:deferredTerminals];
    // The terminal each restored tab ended up in, by window descriptor and tab
    // index; for putting the tabs back in order below.
    NSMapTable<NSDictionary<NSString *, id> *, NSMutableDictionary<NSNumber *, TerminalViewController *> *> *restoredTabs =
        [[NSMapTable alloc] initWithKeyOptions:NSPointerFunctionsStrongMemory | NSPointerFunctionsObjectPointerPersonality
                                  valueOptions:NSPointerFunctionsStrongMemory capacity:4];
    NSMapTable<NSDictionary<NSString *, id> *, NSMutableDictionary<NSNumber *, NSString *> *> *restoredTabRoles =
        [[NSMapTable alloc] initWithKeyOptions:NSPointerFunctionsStrongMemory | NSPointerFunctionsObjectPointerPersonality
                                  valueOptions:NSPointerFunctionsStrongMemory capacity:4];
    // Keyed by the descriptor OBJECT, not its contents: two windows of the
    // same applet at the same spot (a cascade that wrapped, or two zoomed
    // windows) have equal dictionaries, and an isEqual: map would hand both
    // lookups the same window and leave the other one at the back.
    NSMapTable<NSDictionary<NSString *, id> *, ISHWorkspaceContainedWindowView *> *windowsByDescriptor =
        [[NSMapTable alloc] initWithKeyOptions:NSPointerFunctionsStrongMemory | NSPointerFunctionsObjectPointerPersonality
                                  valueOptions:NSPointerFunctionsWeakMemory
                                      capacity:windowDescriptors.count];
    for (NSDictionary<NSString *, id> *descriptor in orderedDescriptors) {
        NSString *kind = descriptor[@"kind"];
        NSDictionary<NSString *, id> *frameDescriptor = descriptor[@"frame"];
        if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindTool]) {
            NSString *toolIdentifier = descriptor[@"toolIdentifier"];
            if (toolIdentifier.length == 0)
                continue;
            // Global singletons (Desktops/Launcher): restore only the first occurrence, ignoring
            // any saved copies on later Desktops.
            if ([self isGlobalToolIdentifier:toolIdentifier] && [self desktopWindowForToolIdentifier:toolIdentifier] != nil)
                continue;
            ISHWorkspaceContainedWindowView *windowView = [toolIdentifier isEqualToString:ISHWorkspaceToolDisplayIdentifier]
                ? [self waylandWindowForSavedDescriptor:descriptor]
                : [self openWorkspaceToolWindowWithIdentifier:toolIdentifier];
            if (windowView != nil)
                [windowsByDescriptor setObject:windowView forKey:descriptor];
            [self applySavedFrameDescriptor:frameDescriptor
                                   toWindow:windowView
                               fallbackSize:ISHWorkspacePreferredToolContentSize(toolIdentifier)];
            [self assignRestoredWindow:windowView toDesktopFromDescriptor:descriptor];
            // Before the state: a restored viewer opens its file from the state,
            // and should render it at the size it had.
            NSNumber *textScale = [descriptor[@"textScale"] isKindOfClass:NSNumber.class] ? descriptor[@"textScale"] : nil;
            UIViewController *scalableViewController = [self contentViewControllerForDesktopWindow:windowView];
            if (textScale != nil && [scalableViewController conformsToProtocol:@protocol(WorkspaceTextScalable)])
                ((id<WorkspaceTextScalable>) scalableViewController).workspaceTextScale = textScale.doubleValue;
            NSDictionary<NSString *, id> *toolState = [descriptor[@"state"] isKindOfClass:NSDictionary.class] ? descriptor[@"state"] : nil;
            if (toolState != nil) {
                UIViewController *contentViewController = [self contentViewControllerForDesktopWindow:windowView];
                if ([contentViewController conformsToProtocol:@protocol(WorkspaceStatefulTool)])
                    [(id<WorkspaceStatefulTool>) contentViewController workspaceRestoreToolState:toolState];
            }
            continue;
        }
        if ([kind isEqualToString:ISHWorkspaceSavedLayoutKindTerminal]) {
            // A unit: the saved window and one of its tabs (see above).
            NSDictionary<NSString *, id> *windowDescriptor = descriptor[@"window"];
            NSDictionary<NSString *, id> *tabDescriptor = descriptor[@"tab"];
            NSNumber *tabIndex = descriptor[@"index"];
            frameDescriptor = windowDescriptor[@"frame"];
            NSUUID *displayTerminalUUID = [[NSUUID alloc] initWithUUIDString:tabDescriptor[@"terminalUUID"] ?: @""];
            NSUUID *sessionTerminalUUID = [[NSUUID alloc] initWithUUIDString:tabDescriptor[@"sessionTerminalUUID"] ?: @""];
            if (displayTerminalUUID == nil && sessionTerminalUUID == nil)
                continue;
            Terminal *displayTerminal = displayTerminalUUID != nil ? [Terminal terminalWithUUID:displayTerminalUUID] : nil;
            NSString *terminalRole = [self terminalRoleFromSavedDescriptor:tabDescriptor displayTerminal:displayTerminal];
            if ([deduplicatedTerminalRoles containsObject:terminalRole] && [restoredTerminalRoles containsObject:terminalRole])
                continue;
            ISHWorkspaceContainedWindowView *tabsWindow = [windowsByDescriptor objectForKey:windowDescriptor];
            if (tabsWindow != nil) {
                // The window exists: this tab joins it.
                TerminalViewController *restoredTab = [self restoreTerminalTab:tabDescriptor role:terminalRole intoWindow:tabsWindow];
                if (restoredTab != nil) {
                    [[restoredTabs objectForKey:windowDescriptor] setObject:restoredTab forKey:tabIndex];
                    [[restoredTabRoles objectForKey:windowDescriptor] setObject:terminalRole forKey:tabIndex];
                    if ([deduplicatedTerminalRoles containsObject:terminalRole])
                        [restoredTerminalRoles addObject:terminalRole];
                }
                continue;
            }
            NSDictionary<NSString *, id> *fields = tabDescriptor; // the tab's, below
            // A layout from before "ownsSession" was recorded says nothing
            // either way; those windows keep the old behaviour and may adopt.
            BOOL ownsSession = fields[@"ownsSession"] == nil || [fields[@"ownsSession"] boolValue];
            ISHWorkspaceContainedWindowView *windowView =
                [self restoreDesktopTerminalWindowWithSessionUUID:(sessionTerminalUUID ?: displayTerminalUUID)
                                              displayTerminalUUID:displayTerminalUUID
                                                    terminalRole:terminalRole
                                                      sessionPid:[fields[@"sessionPid"] intValue]
                                                     ownsSession:ownsSession];
            if (windowView != nil) {
                [windowsByDescriptor setObject:windowView forKey:windowDescriptor];
                if (windowView.hostedTerminalViewController != nil) {
                    [restoredTabs setObject:[@{tabIndex: windowView.hostedTerminalViewController} mutableCopy]
                                     forKey:windowDescriptor];
                    [restoredTabRoles setObject:[@{tabIndex: terminalRole} mutableCopy] forKey:windowDescriptor];
                }
                if ([deduplicatedTerminalRoles containsObject:terminalRole])
                    [restoredTerminalRoles addObject:terminalRole];
                [self applySavedFrameDescriptor:frameDescriptor
                                       toWindow:windowView
                                   fallbackSize:ISHWorkspacePreferredTerminalContentSize()];
                [self assignRestoredWindow:windowView toDesktopFromDescriptor:windowDescriptor];
                // The history first, before the restored session writes a
                // thing, so the shell's prompt lands after it rather than in
                // the middle of it. sendOutput buffers until the web view has
                // loaded, so this is safe this early.
                NSString *savedContents = fields[@"contents"];
                if ([savedContents isKindOfClass:NSString.class] && savedContents.length > 0)
                    [windowView.hostedTerminalViewController.terminal
                        writeRestoredContents:savedContents];
                CGFloat savedFontSize = [fields[@"fontSize"] doubleValue];
                if (savedFontSize > 0)
                    windowView.hostedTerminalViewController.overrideFontSize = savedFontSize;
            }
        }
    }
    // Each Terminal window's tabs in their saved order, the saved one showing.
    for (NSDictionary<NSString *, id> *windowDescriptor in restoredTabs) {
        ISHWorkspaceContainedWindowView *windowView = [windowsByDescriptor objectForKey:windowDescriptor];
        ISHWorkspaceTerminalTabsViewController *tabsController = [self terminalTabsForWindow:windowView];
        NSDictionary<NSNumber *, TerminalViewController *> *byIndex = [restoredTabs objectForKey:windowDescriptor];
        NSDictionary<NSNumber *, NSString *> *rolesByIndex = [restoredTabRoles objectForKey:windowDescriptor];
        if (tabsController == nil || byIndex.count < 2)
            continue;
        NSArray<NSNumber *> *indices = [byIndex.allKeys sortedArrayUsingSelector:@selector(compare:)];
        NSMutableArray<TerminalViewController *> *ordered = [NSMutableArray array];
        NSMutableArray<NSString *> *roles = [NSMutableArray array];
        NSInteger selected = 0;
        NSInteger savedSelected = [windowDescriptor[@"selectedTab"] integerValue];
        for (NSNumber *index in indices) {
            if (index.integerValue == savedSelected)
                selected = (NSInteger) ordered.count;
            [ordered addObject:byIndex[index]];
            [roles addObject:rolesByIndex[index] ?: ISHWorkspaceTerminalRoleGeneric];
        }
        [tabsController arrangeTabs:ordered roles:roles selectedIndex:selected];
    }
    // The stacking the layout saved, front to back: the loop above created
    // the windows in claiming order, not this one.
    for (NSDictionary<NSString *, id> *descriptor in windowDescriptors) {
        ISHWorkspaceContainedWindowView *windowView = [windowsByDescriptor objectForKey:descriptor];
        if (windowView != nil && windowView.superview == self.desktopSurfaceView)
            [self.desktopSurfaceView bringSubviewToFront:windowView];
    }

    // Before the Desktop below is shown: opening a window leaves the Wayland
    // Desktop, which may be the one.
    [self ensureDefaultWorkspaceUtilitiesOpen];

    // The Desktop that was showing -- after the windows, because switching
    // decides which of them are visible.
    if (desktopsDescriptor != nil) {
        NSInteger active = [desktopsDescriptor[@"active"] integerValue];
        if (active >= 0 && active < self.desktopCount)
            [self switchToDesktopIndex:active];
    }

    [self applyDesktopVisibility];
    [self refreshWorkspaceStatus];
    [self applyCompactSizingToOpenWorkspaceToolWindows];
}

// Returns the saved tool-window descriptor for a tool identifier in a saved layout, or nil.
- (NSDictionary<NSString *, id> *)savedLayout:(NSArray<NSDictionary<NSString *, id> *> *)savedLayout
                    toolDescriptorForIdentifier:(NSString *)toolIdentifier {
    if (toolIdentifier.length == 0 || ![savedLayout isKindOfClass:NSArray.class])
        return nil;
    for (NSDictionary<NSString *, id> *descriptor in savedLayout) {
        if ([descriptor[@"kind"] isEqualToString:ISHWorkspaceSavedLayoutKindTool] &&
            [descriptor[@"toolIdentifier"] isEqualToString:toolIdentifier])
            return descriptor;
    }
    return nil;
}

- (NSString *)currentWorkspaceLayoutStorageIdentifier {
    // In-app Desktops are a single workspace (no per-scene layouts). On a phone the scene can be
    // discarded and reconnected on foreground with a fresh persistentIdentifier, which would
    // orphan a scene-keyed saved layout — so use a stable key there and Save/Restore survives.
    if (ISHWorkspaceUsesPhoneLayout())
        return @"default";
    if (@available(iOS 13.0, *)) {
        NSString *identifier = self.view.window.windowScene.session.persistentIdentifier;
        if (identifier.length > 0)
            return identifier;
    }
    return @"default";
}

- (NSArray<NSDictionary<NSString *, id> *> *)savedWorkspaceLayoutForCurrentScene {
    id storedValue = [NSUserDefaults.standardUserDefaults objectForKey:ISHWorkspaceSavedLayoutDefaultsKey];
    if ([storedValue isKindOfClass:NSArray.class])
        return (NSArray<NSDictionary<NSString *, id> *> *) storedValue;
    if (![storedValue isKindOfClass:NSDictionary.class])
        return nil;

    NSDictionary<NSString *, id> *layoutsByScene = (NSDictionary<NSString *, id> *) storedValue;
    NSString *sceneIdentifier = [self currentWorkspaceLayoutStorageIdentifier];
    id sceneLayout = sceneIdentifier.length > 0 ? layoutsByScene[sceneIdentifier] : nil;
    if ([sceneLayout isKindOfClass:NSArray.class])
        return (NSArray<NSDictionary<NSString *, id> *> *) sceneLayout;

    // This scene has no layout of its own, which after a Suspend and Exit is the
    // NORMAL case rather than an error: the session that saved was discarded on
    // exit and this launch minted a fresh identifier. Falling straight through
    // to "default" handed the resume whatever arrangement happened to be filed
    // under that name -- on the reporting device, one with three Desktops and
    // every window on the first, against a save that had four and windows on
    // three of them.
    //
    // The newest layout is the one the suspend just wrote, so that is the one a
    // fresh scene should adopt.
    id storedTimes = [NSUserDefaults.standardUserDefaults objectForKey:ISHWorkspaceSavedLayoutTimesDefaultsKey];
    if ([storedTimes isKindOfClass:NSDictionary.class]) {
        NSDictionary<NSString *, id> *times = (NSDictionary<NSString *, id> *) storedTimes;
        NSString *newestKey = nil;
        double newest = 0;
        for (NSString *key in times) {
            if (![layoutsByScene[key] isKindOfClass:NSArray.class])
                continue;   // a timestamp with nothing behind it
            double when = [times[key] doubleValue];
            if (when > newest) {
                newest = when;
                newestKey = key;
            }
        }
        if (newestKey != nil) {
            [ISHDiagnosticsStore recordBreadcrumb:@"workspace.layout.adoptedNewest"
                                          details:@{@"scene": sceneIdentifier ?: @"",
                                                    @"adopted": newestKey,
                                                    @"windows": @([layoutsByScene[newestKey] count])}];
            return (NSArray<NSDictionary<NSString *, id> *> *) layoutsByScene[newestKey];
        }
    }

    // Nothing stamped: data written before this existed.
    id defaultLayout = layoutsByScene[@"default"];
    if ([defaultLayout isKindOfClass:NSArray.class])
        return (NSArray<NSDictionary<NSString *, id> *> *) defaultLayout;
    return nil;
}

@end
