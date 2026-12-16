//
//  WorkspaceViewController+Terminals.m
//  AOK-Workstation
//
//  Terminal windows on the Workspace desktop: creating them, their tabs,
//  finding the one hosting a terminal, and opening a Session Shell or System
//  Console here.
//

#import "WorkspaceInternal.h"

static CGSize ISHWorkspaceMinimumTerminalContentSize(void) {
    // Half the previous minimums, so terminals can be dragged down to ~half their old smallest.
    if (ISHWorkspaceUsesPhoneLayout())
        return CGSizeMake(150, 110);
    return CGSizeMake(260, 170);
}

@implementation WorkspaceViewController (Terminals)

- (ISHWorkspaceContainedWindowView *)desktopWindowHostingTerminalUUID:(NSUUID *)terminalUUID {
    if (terminalUUID == nil)
        return nil;

    for (UIView *view in self.desktopWindows) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        ISHWorkspaceTerminalTabsViewController *tabs = [self terminalTabsForWindow:windowView];
        if (tabs != nil) {
            if ([tabs selectTabShowingTerminalUUID:terminalUUID orSessionUUID:YES])
                return windowView;
            continue;
        }
        TerminalViewController *terminalViewController = windowView.hostedTerminalViewController;
        if (terminalViewController == nil)
            continue;
        if ([terminalViewController.sessionTerminalUUID isEqual:terminalUUID])
            return windowView;
        if ([terminalViewController.terminal.uuid isEqual:terminalUUID])
            return windowView;
    }
    return nil;
}

- (TerminalViewController *)createDesktopTerminalViewController {
    TerminalViewController *terminalViewController =
        (TerminalViewController *) [[UIStoryboard storyboardWithName:@"Terminal" bundle:nil] instantiateInitialViewController];
    if (![terminalViewController isKindOfClass:TerminalViewController.class])
        return nil;
    if (@available(iOS 13.0, *)) {
        terminalViewController.sceneSession = self.view.window.windowScene.session;
    }
    terminalViewController.showsWorkspaceDashboardButton = NO;
    terminalViewController.embeddedInWorkspaceWindow = YES;
    return terminalViewController;
}

- (ISHWorkspaceContainedWindowView *)openDesktopTerminalWindowWithTitle:(NSString *)title
                                                 terminalViewController:(TerminalViewController *)terminalViewController {
    CGSize preferredSize = ISHWorkspacePreferredTerminalContentSize();
    terminalViewController.preferredContentSize = preferredSize;
    // Default open: a window scaled to orientation so terminals don't dominate. In landscape,
    // half the usable width x half the height (a quadrant); in portrait, the full usable width
    // x 1/4 the height (a wide strip). Both iPad and iPhone. Clamped/placed by
    // desktopFrameForWindowWithPreferredSize; the window stays user-resizable down to
    // ISHWorkspaceMinimumTerminalContentSize.
    CGSize windowSize = preferredSize;
    CGRect usable = [self desktopUsableBounds];
    if (CGRectGetWidth(usable) > 1.0 && CGRectGetHeight(usable) > 1.0) {
        BOOL landscape = CGRectGetWidth(usable) >= CGRectGetHeight(usable);
        windowSize = landscape
            ? CGSizeMake(CGRectGetWidth(usable) / 2.0, CGRectGetHeight(usable) / 2.0)
            : CGSizeMake(CGRectGetWidth(usable), CGRectGetHeight(usable) / 4.0);
    }
    ISHWorkspaceContainedWindowView *windowView =
        [self createDesktopWindowWithTitle:title
                             preferredSize:windowSize
                          showsCloseButton:YES];
    windowView.resizable = YES;
    windowView.titleBarDoubleTapZoomEnabled = YES;
    windowView.minimumSize = ISHWorkspaceMinimumTerminalContentSize();
    // The window holds its terminals as tabs; this one is the first.
    ISHWorkspaceTerminalTabsViewController *tabs = [ISHWorkspaceTerminalTabsViewController new];
    tabs.windowView = windowView;
    tabs.preferredContentSize = preferredSize;
    [self attachViewController:tabs toDesktopWindow:windowView];
    [tabs addTab:terminalViewController role:nil select:YES];
    __weak typeof(self) weakSelf = self;
    __weak typeof(windowView) weakTabsWindow = windowView;
    tabs.newTabHandler = ^{
        [weakSelf openNewTerminalTabInWindow:weakTabsWindow];
    };

    // A workspace terminal window owns its shell session (desktop-style): closing the window
    // ends the shell, and an exiting shell ("exit") closes the window instead of relaunching the
    // login shell. Both converge on the same teardown the chrome × uses.
    //   - Wrap the generic close handler set by attachViewController: so the × (and any
    //     programmatic close) first disposes the session, then tears the window down.
    //   - Hand the terminal a workspaceSessionDidEndHandler so a shell exit routes back through
    //     that same close handler rather than respawning.
    //     (Every tab's shell: the window closes with all of them.)
    //   - Each tab's workspaceSessionDidEndHandler (set by the tabs controller) closes that
    //     tab, and the window with its last one, rather than respawning.
    dispatch_block_t genericCloseHandler = windowView.closeHandler;
    __weak typeof(tabs) weakTabs = tabs;
    windowView.closeHandler = ^{
        [weakTabs disposeAllSessions];
        if (genericCloseHandler != nil)
            genericCloseHandler();
    };
    return windowView;
}

- (nullable ISHWorkspaceTerminalTabsViewController *)terminalTabsForWindow:(ISHWorkspaceContainedWindowView *)windowView {
    UIViewController *content = windowView != nil ? [self contentViewControllerForDesktopWindow:windowView] : nil;
    return [content isKindOfClass:ISHWorkspaceTerminalTabsViewController.class]
        ? (ISHWorkspaceTerminalTabsViewController *) content : nil;
}

// Every terminal a window holds, the selected one included.
- (NSArray<TerminalViewController *> *)terminalViewControllersInWindow:(ISHWorkspaceContainedWindowView *)windowView {
    ISHWorkspaceTerminalTabsViewController *tabs = [self terminalTabsForWindow:windowView];
    if (tabs != nil)
        return tabs.tabs;
    return windowView.hostedTerminalViewController != nil ? @[windowView.hostedTerminalViewController] : @[];
}

// A new tab in a Terminal window: a fresh shell, as a plain Terminal (the
// default-user preference applies, whatever the window's first tab is).
- (void)openNewTerminalTabInWindow:(ISHWorkspaceContainedWindowView *)windowView {
    ISHWorkspaceTerminalTabsViewController *tabs = [self terminalTabsForWindow:windowView];
    if (tabs == nil)
        return;
    TerminalViewController *terminalViewController = [self createDesktopTerminalViewController];
    if (terminalViewController == nil)
        return;
    terminalViewController.freshSessionTerminalDisplayMode = ISHFreshSessionTerminalDisplayModeSessionShell;
    terminalViewController.alwaysLoginAsRoot = NO;
    terminalViewController.declinesRestoredSession = YES;
    [tabs addTab:terminalViewController role:ISHWorkspaceTerminalRoleGeneric select:YES];
    [terminalViewController startNewSession];
    [terminalViewController showSessionShellForCurrentSession];
    [self focusDesktopWindow:windowView];
    [self refreshDockButtons];
}

// Returns the window it opened or focused, or nil.
- (nullable ISHWorkspaceContainedWindowView *)openDesktopTerminalHerePreferringConsole:(BOOL)preferConsole
                                                                        reuseExisting:(BOOL)reuseExisting
                                                                      trackPrimaryRole:(BOOL)trackPrimaryRole {
    NSString *terminalRole = preferConsole ? ISHWorkspaceTerminalRoleSystemConsole : ISHWorkspaceTerminalRoleSessionShell;
    if (reuseExisting) {
        ISHWorkspaceContainedWindowView *existingWindow = [self desktopWindowForTerminalRole:terminalRole];
        if (existingWindow != nil) {
            [self focusDesktopWindow:existingWindow];
            return existingWindow;
        }
    }

    TerminalViewController *terminalViewController = [self createDesktopTerminalViewController];
    if (terminalViewController == nil) {
        [self presentSceneActivationError:nil];
        return nil;
    }
    terminalViewController.freshSessionTerminalDisplayMode =
        preferConsole ? ISHFreshSessionTerminalDisplayModeSystemConsole
                      : ISHFreshSessionTerminalDisplayModeSessionShell;
    // The tracked Session Shell window is the admin surface: always root. The
    // untracked dock "Terminal" windows are ordinary terminals that honor the
    // default-user preference, so they're titled accordingly.
    terminalViewController.alwaysLoginAsRoot = !preferConsole && trackPrimaryRole;
    // Opened from the dock, now, by the user: see launchTerminalWithCommand.
    terminalViewController.declinesRestoredSession = YES;

    NSString *title = preferConsole ? NSLocalizedString(@"System Console", @"terminal window title")
                    : trackPrimaryRole ? NSLocalizedString(@"Session Shell", @"terminal window title") : NSLocalizedString(@"Terminal", @"terminal window title");
    ISHWorkspaceContainedWindowView *windowView =
        [self openDesktopTerminalWindowWithTitle:title terminalViewController:terminalViewController];
    [terminalViewController startNewSession];
    if (preferConsole) {
        [terminalViewController showSystemConsoleForCurrentSession];
    } else {
        [terminalViewController showSessionShellForCurrentSession];
    }

    if (trackPrimaryRole) {
        windowView.workspaceTerminalRole = terminalRole;
        windowView.titleLabel.text = ISHWorkspaceTitleForTerminalRole(terminalRole, terminalViewController.terminal);
    } else {
        windowView.workspaceTerminalRole = ISHWorkspaceTerminalRoleGeneric;
        windowView.titleLabel.text = title;
    }
    [self refreshDockButtons];
    return windowView;
}

// A terminal a saved arrangement names whose window is not here -- the case on
// every launch, since the Terminal it named went with the last process. It
// comes back as a fresh shell in a window of the same kind, with as many tabs
// as it had: an arrangement carries no processes, and a terminal that is
// simply missing read as "layouts do not save terminals". A Session Shell or
// System Console that IS open is used rather than doubled, as everywhere else.
- (nullable ISHWorkspaceContainedWindowView *)openTerminalWindowForArrangementDescriptor:(NSDictionary<NSString *, id> *)descriptor {
    NSString *role = [descriptor[@"terminalRole"] isKindOfClass:NSString.class] ? descriptor[@"terminalRole"] : nil;
    BOOL console = [role isEqualToString:ISHWorkspaceTerminalRoleSystemConsole];
    BOOL primary = console || [role isEqualToString:ISHWorkspaceTerminalRoleSessionShell];
    ISHWorkspaceContainedWindowView *windowView =
        [self openDesktopTerminalHerePreferringConsole:console reuseExisting:primary trackPrimaryRole:primary];
    if (windowView == nil)
        return nil;
    NSArray *savedTabs = [descriptor[@"tabs"] isKindOfClass:NSArray.class] ? descriptor[@"tabs"] : nil;
    NSUInteger have = [self terminalViewControllersInWindow:windowView].count;
    for (NSUInteger tab = have; tab < savedTabs.count; tab++)
        [self openNewTerminalTabInWindow:windowView];
    if (savedTabs.count > 1)
        [[self terminalTabsForWindow:windowView] selectTabAtIndex:[descriptor[@"selectedTab"] integerValue]];
    return windowView;
}

- (void)openTerminalHerePreferringConsole:(BOOL)preferConsole {
    [self openDesktopTerminalHerePreferringConsole:preferConsole
                                     reuseExisting:YES
                                   trackPrimaryRole:YES];
}

@end
