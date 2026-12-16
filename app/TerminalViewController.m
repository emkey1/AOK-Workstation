//
//  ViewController.m
//  iSH
//
//  Created by Theodore Dubois on 10/17/17.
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

static UISceneSession *ISHFindExistingWorkspaceSceneSession(UISceneSession *excludedSession) API_AVAILABLE(ios(13.0));
static UISceneSession *ISHFindExistingWorkspaceSceneSession(UISceneSession *excludedSession) {
    NSArray<NSString *> *forgottenHiddenSessions = [NSUserDefaults.standardUserDefaults arrayForKey:@"ISHWorkspaceForgottenHiddenSessions"];
    UISceneSession *bestSession = nil;
    for (UISceneSession *session in UIApplication.sharedApplication.openSessions) {
        if (session == nil || session == excludedSession)
            continue;
        if (![session.stateRestorationActivity.activityType isEqualToString:ISHSceneActivityTypeWorkspace])
            continue;
        UIScene *connectedScene = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (scene.session == session) {
                connectedScene = scene;
                break;
            }
        }
        if (connectedScene == nil && [forgottenHiddenSessions containsObject:session.persistentIdentifier])
            continue;
        if (connectedScene == nil && bestSession == nil) {
            bestSession = session;
            continue;
        }
        if (connectedScene == nil)
            continue;
        if (connectedScene.activationState == UISceneActivationStateForegroundActive)
            return session;
        if (bestSession == nil || connectedScene.activationState == UISceneActivationStateForegroundInactive) {
            bestSession = session;
        }
    }
    return bestSession;
}

@implementation TerminalViewController

static const NSInteger kMinimumTerminalFontSize = 1;
static const NSInteger kMaximumTerminalFontSize = 72;

- (Terminal *)currentConsoleTerminal {
    int major = TTY_CONSOLE_MAJOR;
    int minor = 1;
    get_console_device(&major, &minor);
    return [Terminal terminalWithType:major number:minor];
}

- (BOOL)isConsoleTerminal:(Terminal *)terminal {
    if (terminal == nil)
        return NO;
    int major = TTY_CONSOLE_MAJOR;
    int minor = 1;
    get_console_device(&major, &minor);
    return terminal.type == major && terminal.number == minor;
}

- (NSString *)consoleDisplayName {
    int major = TTY_CONSOLE_MAJOR;
    int minor = 1;
    get_console_device(&major, &minor);
    if (major == TTY_CONSOLE_MAJOR)
        return [NSString stringWithFormat:NSLocalizedString(@"System Console (/dev/console -> tty%d)", @"Terminal switcher entry; %d is a tty number"), minor];
    if (major == TTY_PSEUDO_SLAVE_MAJOR)
        return [NSString stringWithFormat:NSLocalizedString(@"System Console (/dev/console -> pts/%d)", @"Terminal switcher entry; %d is a pts number"), minor];
    return [NSString stringWithFormat:NSLocalizedString(@"System Console (/dev/console -> %d:%d)", @"Terminal switcher entry; device major:minor"), major, minor];
}

- (BOOL)shouldPreferConsoleForFreshSession {
    switch (self.freshSessionTerminalDisplayMode) {
        case ISHFreshSessionTerminalDisplayModeSessionShell:
            return NO;
        case ISHFreshSessionTerminalDisplayModeSystemConsole:
            return YES;
        case ISHFreshSessionTerminalDisplayModeAuto:
            break;
    }
    NSString *initialWindow = [NSUserDefaults.standardUserDefaults stringForKey:kPreferenceInitialWindowKey];
    if ([initialWindow isEqualToString:@"session-shell"])
        return NO;
    // A native root's init runs /etc/rc and nothing else: no getty, so the
    // console has no shell on it unless rc was edited to put one there. Shown
    // anyway, it echoes what is typed and answers nothing, while the shell this
    // window started waits on a pty no window shows -- "I never get a prompt",
    // on leaving the Workspace or the Wayland display for the plain terminal.
    if ([AppDelegate bootedRootIsNative] && ![self _consoleHasSession])
        return NO;
    return YES;
}

// Whether anything has the console as its controlling terminal.
- (BOOL)_consoleHasSession {
    int major = TTY_CONSOLE_MAJOR;
    int minor = 1;
    get_console_device(&major, &minor);
    struct tty *tty = tty_lookup_ref(major, minor, NULL);
    if (tty == NULL)
        return NO;
    lock(&tty->lock, 0);
    BOOL has = tty->session != 0;
    unlock(&tty->lock);
    tty_put(tty);
    return has;
}

// What this window should show now that it HAS a session.
//
// A resumed session shows the session it resumed. The fresh-session preference
// below is about a window that has just started a shell: in Workspace mode it
// answers "the system console", which is right for a new window and flatly
// wrong for one that has just adopted a suspended shell -- it detached the
// restored pty and put the console in its place, and because every window
// answered the same way the second one got "already installed elsewhere" and
// showed nothing at all. That is the blank Workspace restore.
- (Terminal *)preferredTerminalForCurrentSession {
    if (self.sessionWasRestored && self.sessionTerminal != nil)
        return self.sessionTerminal;
    return [self preferredTerminalForFreshSession];
}

- (Terminal *)preferredTerminalForFreshSession {
    if (![self shouldPreferConsoleForFreshSession])
        return self.sessionTerminal;
    Terminal *console = [self currentConsoleTerminal];
    return console ?: self.sessionTerminal;
}

- (BOOL)_isTerminalInstalledElsewhere:(Terminal *)terminal {
    if (terminal == nil)
        return NO;
    UIView *superview = terminal.webView.superview;
    if (superview == nil)
        return NO;
    return self.termView.terminal != terminal;
}

- (void)_applyCurrentTerminalToViewIfPossible {
    if (!self.isViewLoaded)
        return;

    if (_terminal == nil) {
        [ISHDiagnosticsStore recordBreadcrumb:@"terminalVC.applyTerminal"
                                      details:@{@"action": @"clear"}];
        self.termView.terminal = nil;
        return;
    }

    if ([self _isTerminalInstalledElsewhere:_terminal]) {
        [ISHDiagnosticsStore recordBreadcrumb:@"terminalVC.applyTerminal"
                                      details:@{@"action": @"skip-installed-elsewhere",
                                                @"terminalUUID": _terminal.uuid.UUIDString ?: @"",
                                                @"type": @(_terminal.type),
                                                @"number": @(_terminal.number)}];
        self.termView.terminal = nil;
        NSLog(@"Skipping terminal attach for %@ because it is already installed elsewhere", _terminal.uuid.UUIDString);
        [self _showTerminalStartupFailureOverlayWithText:NSLocalizedString(@"Terminal already open in another window.", @"Terminal overlay")];
        return;
    }

    [ISHDiagnosticsStore recordBreadcrumb:@"terminalVC.applyTerminal"
                                  details:@{@"action": @"attach",
                                            @"terminalUUID": _terminal.uuid.UUIDString ?: @"",
                                            @"type": @(_terminal.type),
                                            @"number": @(_terminal.number)}];
    self.termView.terminal = _terminal;
    [NSNotificationCenter.defaultCenter postNotificationName:ISHExternalDisplayContentDidBecomeAvailableNotification
                                                      object:self];
}

- (void)focusTerminal {
    [self focusTerminalAttempt:0 userAsked:NO];
}

// Focus, verified -- because -becomeFirstResponder FAILS SILENTLY.
//
// It returns NO, with no error and no log, when the view is not in a window
// yet, when the window is not key, or when the keyboard's own hosted scene is
// not connected. Every one of those happens transiently while a workspace
// window is being brought to the front, which is exactly when this is called
// (didBecomeFrontmostHandler). Nothing checked the result, so a focus that lost
// that race was lost for good and the window simply would not take input --
// reported as focus being "often unreliable", with
// "UIHostedScene-com.apple.InputUI ... No scene exists for this identity" in
// the log at the moment it failed.
//
// So: try, check, and try again on the next runloop turns. Bounded at ~400ms,
// because a retry loop that never gives up would fight a user who has
// deliberately dismissed the keyboard.
// userAsked: a tap on the terminal, which takes focus whatever the preference
// says -- a tap the PAGE handles has always raised the keyboard (term.js
// answers mousedown with native.focus(), unconditionally), and a tap the page
// could not see must not behave differently.
- (void)focusTerminalAttempt:(NSInteger)attempt userAsked:(BOOL)userAsked {
    // autoShowKeyboard is about the SOFTWARE keyboard. First-responder status
    // is what routes hardware keys too, so gating this on that preference left
    // a terminal with a hardware keyboard attached unable to receive anything
    // unless a stray tap happened to focus it -- which is what "focus is often
    // unreliable" was. iOS does not raise the software keyboard for a first
    // responder while a hardware keyboard is connected, so taking focus here
    // costs the preference nothing.
    if (!userAsked && !UserPreferences.shared.autoShowKeyboard && !self.hasExternalKeyboard)
        return;
    UIView *view = self.termView;
    if (view == nil || view.isFirstResponder)
        return;   // nothing to focus, or it already took

    UIWindow *window = view.window;
    if (window != nil) {
        // A non-key window makes becomeFirstResponder a no-op. In workspace
        // mode the contained windows are views inside one UIWindow, so this is
        // normally already true; with scene windows it may not be.
        if (!window.isKeyWindow)
            [window makeKeyWindow];
        if ([view becomeFirstResponder])
            return;
    }

    static const NSInteger kMaxAttempts = 8;
    if (attempt >= kMaxAttempts) {
        // Say so rather than fail mutely, which is the whole complaint.
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.focus.gaveUp"
                                      details:@{@"attempts": @(attempt),
                                                @"inWindow": @(view.window != nil),
                                                @"keyWindow": @(view.window.isKeyWindow),
                                                @"embedded": @(self.embeddedInWorkspaceWindow)}];
        return;
    }
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (50 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        [weakSelf focusTerminalAttempt:attempt + 1 userAsked:userAsked];
    });
}

// The resume question, asked the same way from every root.
//
// The sheets themselves live in AppDelegate.m beside the slot bookkeeping:
// Workspace-at-start and the standalone Wayland display need to ask it too, and
// they have no terminal to ask through.
- (void)_presentSessionResumePicker {
    __weak typeof(self) weakSelf = self;
    ISHSessionPresentResumePicker(self, ^(NSString *imageToConsume) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (strongSelf == nil)
            return;
        strongSelf.pendingResumeImageToDelete = imageToConsume;
        [strongSelf _bootAfterSessionChoice];
    });
}

- (void)_bootAfterSessionChoice {
    intptr_t bootError = [AppDelegate ensureBooted];
    if (bootError < 0) {
        NSString *message = [AppDelegate bootFailureTitle] ?: NSLocalizedString(@"Could not boot AOK-Workstation", @"Boot failure alert title");
        NSString *subtitle = [AppDelegate bootFailureMessage] ?: [AppDelegate descriptionForISHErrno:bootError];
        NSString *overlayText = [AppDelegate bootFailureOverlayText] ?: NSLocalizedString(@"Could not boot AOK-Workstation.", @"Terminal overlay on boot failure");
        [self _showTerminalStartupFailureOverlayWithText:overlayText];
        [self showMessage:message subtitle:subtitle];
        NSLog(@"boot failed: %@", subtitle);
        return;
    }
    // The scene asked for a session while the choice was pending and was told
    // to wait (startNewSession). This is where it gets one: the restored
    // session if a slot was chosen, a fresh shell if not.
    [self startNewSession];

    // The saved copy, if the resume was asked to consume it.
    //
    // Here and not in the picker: by this point the guest has been rebuilt and
    // a session adopted, so there is something to show for the image. Deleting
    // at the moment of choosing would have thrown away the only copy whenever
    // the restore then failed -- which is the one case where you most want it
    // back.
    NSString *consume = self.pendingResumeImageToDelete;
    self.pendingResumeImageToDelete = nil;
    ISHSessionConsumeResumedImage(consume);

    // What the boot block in viewDidLoad is followed by: the terminal cannot be
    // attached to the view until there IS a guest.
    [self _applyCurrentTerminalToViewIfPossible];
    // Via focusTerminal, so this gets the hardware-keyboard case and the
    // verify-and-retry with it.
    [self focusTerminal];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    [self _installTerminalStartupOverlay];
    [self _installWindowingControlsProbe];

    // A saved session to choose between, and somebody here to choose: hold the
    // boot until they answer, the way the first-run root picker already does.
    // ensureBooted is dispatch_once, so whoever calls it first settles the
    // question and asking afterwards would be asking about a decision already
    // made.
    //
    // The rest of viewDidLoad still runs -- only the BOOT waits. Returning
    // early here would skip the terminal view, the keyboard and every observer
    // below, and the picker is presented from viewDidAppear because a view
    // controller has no window yet at this point.
    //
    // Only on this path. A Shortcut or a background entry point also boots the
    // guest, and there is nobody looking at a dialog there, so those resume the
    // newest session as a single suspend.img always did.
    self.awaitingSessionChoice =
        !Roots.instance.needsInitialRootSelection && ISHSessionResumeChoicePending();

    if (!Roots.instance.needsInitialRootSelection && !self.awaitingSessionChoice) {
        intptr_t bootError = [AppDelegate ensureBooted];
        if (bootError < 0) {
            NSString *message = [AppDelegate bootFailureTitle] ?: NSLocalizedString(@"Could not boot AOK-Workstation", @"Boot failure alert title");
            NSString *subtitle = [AppDelegate bootFailureMessage] ?: [AppDelegate descriptionForISHErrno:bootError];
            NSString *overlayText = [AppDelegate bootFailureOverlayText] ?: NSLocalizedString(@"Could not boot AOK-Workstation.", @"Terminal overlay on boot failure");
            [self _showTerminalStartupFailureOverlayWithText:overlayText];
            [self showMessage:message subtitle:subtitle];
            NSLog(@"boot failed: %@", subtitle);
        }
    }

    // Both of these reach startSession, which calls ensureBooted itself -- so
    // skipping only the explicit boot above would have booted anyway, by the
    // back door, and consumed the very image the picker is about to offer.
    // _bootAfterSessionChoice does them once the answer is in.
    if (!self.awaitingSessionChoice) {
        [self _applyCurrentTerminalToViewIfPossible];
        [self focusTerminal];
    }

    NSNotificationCenter *center = [NSNotificationCenter defaultCenter];
    [center addObserver:self
               selector:@selector(keyboardDidSomething:)
                   name:UIKeyboardWillChangeFrameNotification
                 object:nil];
    [center addObserver:self
               selector:@selector(keyboardDidSomething:)
                   name:UIKeyboardDidChangeFrameNotification
                 object:nil];
    // hasExternalKeyboard is otherwise only recomputed inside keyboardDidSomething:, which
    // fires off software-keyboard frame changes. A hardware keyboard attaching/detaching
    // while the terminal isn't first responder (Settings screen, Workspace, backgrounded
    // app) or a Bluetooth keyboard power-cycling doesn't reliably produce one of those, so
    // the accessory bar/Esc key could go stale until some unrelated keyboard-frame event
    // happened to fire later. Listen to the authoritative hardware signal directly.
    [center addObserver:self
               selector:@selector(hardwareKeyboardDidChange:)
                   name:GCKeyboardDidConnectNotification
                 object:nil];
    [center addObserver:self
               selector:@selector(hardwareKeyboardDidChange:)
                   name:GCKeyboardDidDisconnectNotification
                 object:nil];
    [center addObserver:self
               selector:@selector(terminalDidLoad:)
                   name:TerminalDidLoadNotification
                 object:nil];
    // The bottom inset is otherwise only ever set from a keyboard-frame
    // notification, and hterm only ever learns its size from a resize event
    // inside its own iframe. Returning from the background satisfies neither
    // reliably: the keyboard frame that arrives can be the degenerate one this
    // handler drops, and a web content process that was suspended (or reclaimed
    // and rebuilt) while the view was re-laid out never sees the resize. Both
    // leave the terminal drawing at its old height, with the last rows under the
    // extra-keys row -- reported on 555, worse on some guests than others only
    // because a busier prompt redraws more of the overlap.
    [center addObserver:self
               selector:@selector(_applicationDidBecomeActive:)
                   name:UIApplicationDidBecomeActiveNotification
                 object:nil];
    [center addObserver:self
               selector:@selector(terminalLoadFailed:)
                   name:TerminalLoadFailedNotification
                 object:nil];


    [self _updateStyleFromPreferences:NO];
    [self _installFloatingWorkspaceButton];
    [self _installFloatingSettingsButton];
    [self _installFloatingTerminalSwitcherButton];
    [self _installWorkspaceButton];
    [self _installTerminalSwitcherButton];
    [self _installSaveSessionButton];
    [self _installCenterKeys];
    [self _installSnippetsGesture];
    [self _installFindBar];
    // The view asks for the keyboard when it cannot take it itself: a tap the
    // page could not see, or a reclaimed page that has come back (TerminalView).
    __weak typeof(self) weakTerminalSelf = self;
    self.termView.wantsKeyboardFocus = ^(BOOL userAsked) {
        [weakTerminalSelf focusTerminalAttempt:0 userAsked:userAsked];
    };
    // A key row this controller hosts itself shows only while the terminal has
    // the keyboard (-_updateSelfHostedKeyRow).
    self.barViewTranslatesAutoresizingMask = self.barView.translatesAutoresizingMaskIntoConstraints;
    self.termView.firstResponderDidChange = ^{
        [weakTerminalSelf _updateSelfHostedKeyRow];
    };

    if (UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPhone) {
        self.barHeight.constant = 36;
    } else {
        self.barHeight.constant = 43;
    }
    
    // SF Symbols is cool
    if (@available(iOS 13, *)) {
        [self.infoButton setImage:[UIImage systemImageNamed:@"gear"] forState:UIControlStateNormal];
        [self.pasteButton setImage:[UIImage systemImageNamed:@"doc.on.clipboard"] forState:UIControlStateNormal];
        [self.hideKeyboardButton setImage:[UIImage systemImageNamed:@"keyboard.chevron.compact.down"] forState:UIControlStateNormal];
        
        [self.tabKey setTitle:nil forState:UIControlStateNormal];
        [self.tabKey setImage:[UIImage systemImageNamed:@"arrow.right.to.line.alt"] forState:UIControlStateNormal];
        [self.controlKey setTitle:nil forState:UIControlStateNormal];
        [self.controlKey setImage:[UIImage systemImageNamed:@"control"] forState:UIControlStateNormal];
        [self.escapeKey setTitle:nil forState:UIControlStateNormal];
        [self.escapeKey setImage:[UIImage systemImageNamed:@"escape"] forState:UIControlStateNormal];
    }
    self.infoButton.accessibilityLabel = NSLocalizedString(@"Settings", @"Accessibility label for the settings button");
    self.infoButton.accessibilityHint = NSLocalizedString(@"Opens the application settings.", @"Accessibility hint for the settings button");
    self.pasteButton.accessibilityLabel = NSLocalizedString(@"Paste", @"Accessibility label for the keyboard bar Paste button");
    self.pasteButton.accessibilityHint = NSLocalizedString(@"Pastes text from the clipboard.", @"Accessibility hint for the keyboard bar Paste button");
    self.hideKeyboardButton.accessibilityLabel = NSLocalizedString(@"Hide Keyboard", @"Accessibility label for the keyboard bar button");
    self.hideKeyboardButton.accessibilityHint = NSLocalizedString(@"Dismisses the on-screen keyboard.", @"Accessibility hint for the hide keyboard button");
    self.tabKey.accessibilityLabel = NSLocalizedString(@"Tab", @"Accessibility label for the keyboard bar Tab key");
    self.tabKey.accessibilityHint = NSLocalizedString(@"Sends a tab character.", @"Accessibility hint for the Tab key");
    self.controlKey.accessibilityLabel = NSLocalizedString(@"Control", @"Accessibility label for the keyboard bar Control key");
    self.controlKey.accessibilityHint = NSLocalizedString(@"Toggles the control key modifier.", @"Accessibility hint for the Control key");
    self.escapeKey.accessibilityLabel = NSLocalizedString(@"Escape", @"Accessibility label for the keyboard bar Escape key");
    self.escapeKey.accessibilityHint = NSLocalizedString(@"Sends an escape character.", @"Accessibility hint for the Escape key");

    // Hold the arrow key in place (no directional drag) to switch Desktops without adding a
    // dedicated key to an already-tight accessory bar. Only wired up when this terminal is a
    // window inside the Workspace desktop manager, which is what owns desktop switching.
    __weak typeof(self) weakSelf = self;
    self.arrowKey.longPressHandler = ^{
        typeof(self) strongSelf = weakSelf;
        if (strongSelf == nil || !strongSelf.embeddedInWorkspaceWindow)
            return;
        UIViewController *host = strongSelf.parentViewController;
        if (![host isKindOfClass:WorkspaceViewController.class])
            return;
        [(WorkspaceViewController *)host presentDesktopSwitchMenuFromView:strongSelf.arrowKey
                                                                sourceRect:strongSelf.arrowKey.bounds];
    };
    
    [UserPreferences.shared observe:@[@"hideStatusBar"] options:0 owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self setNeedsStatusBarAppearanceUpdate];
        });
    }];
    [UserPreferences.shared observe:@[@"colorScheme", @"theme", @"hideExtraKeysWithExternalKeyboard"]
                            options:0 owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _updateStyleFromPreferences:YES];
        });
    }];
    [UserPreferences.shared observe:@[@"terminalBottomPadding"]
                            options:0 owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _bottomPaddingPreferenceChanged];
        });
    }];
    [UserPreferences.shared observe:@[@"maximizeScreenSpace", @"hideExtraKeysWithExternalKeyboard"]
                            options:0 owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _updateSafeAreaCompensation];
            [self _applyScreenPadding];
            [self.view setNeedsUpdateConstraints];
            [self.view setNeedsLayout];
        });
    }];
    [UserPreferences.shared observe:@[@"showTerminalQuickButtons"]
                            options:0 owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _updateFloatingSettingsButtonVisibility];
        });
    }];
}

- (void)_installFloatingSettingsButton {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.hidden = YES;
    button.accessibilityLabel = NSLocalizedString(@"Settings", @"Accessibility label for the settings button");
    button.accessibilityHint = NSLocalizedString(@"Opens the application settings.", @"Accessibility hint for the settings button");
    button.backgroundColor = [UIColor colorWithWhite:0 alpha:0.35];
    button.layer.cornerRadius = 22;
    button.layer.masksToBounds = NO;
    button.layer.shadowColor = UIColor.blackColor.CGColor;
    button.layer.shadowOpacity = 0.2;
    button.layer.shadowRadius = 8;
    button.layer.shadowOffset = CGSizeMake(0, 2);
    if (@available(iOS 13, *)) {
        UIImageSymbolConfiguration *config = [UIImageSymbolConfiguration configurationWithPointSize:18 weight:UIImageSymbolWeightSemibold];
        UIImage *image = [UIImage systemImageNamed:@"gearshape.fill" withConfiguration:config];
        [button setImage:image forState:UIControlStateNormal];
    } else {
        [button setTitle:@"⚙︎" forState:UIControlStateNormal];
        button.titleLabel.font = [UIFont systemFontOfSize:18 weight:UIFontWeightSemibold];
    }
    [button addTarget:self action:@selector(showAbout:) forControlEvents:UIControlEventPrimaryActionTriggered];
    [self.view addSubview:button];
    self.floatingSettingsButton = button;
    [self _installTerminalSwitcherGestureOnView:button];

    UIView *badge = [[UIView alloc] init];
    badge.translatesAutoresizingMaskIntoConstraints = NO;
    badge.hidden = YES;
    if (@available(iOS 13, *)) {
        badge.backgroundColor = UIColor.systemRedColor;
    } else {
        badge.backgroundColor = UIColor.redColor;
    }
    badge.layer.cornerRadius = 5;
    [button addSubview:badge];
    self.floatingSettingsBadge = badge;

    self.floatingSettingsBottomConstraint = [button.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-12];
    [NSLayoutConstraint activateConstraints:@[
        [button.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-12],
        self.floatingSettingsBottomConstraint,
        [button.widthAnchor constraintEqualToConstant:44],
        [button.heightAnchor constraintEqualToConstant:44],
        [badge.widthAnchor constraintEqualToConstant:10],
        [badge.heightAnchor constraintEqualToConstant:10],
        [badge.topAnchor constraintEqualToAnchor:button.topAnchor constant:5],
        [badge.trailingAnchor constraintEqualToAnchor:button.trailingAnchor constant:-5],
    ]];
}

- (void)_installFloatingWorkspaceButton {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.hidden = YES;
    button.accessibilityLabel = NSLocalizedString(@"Layout Manager", @"Accessibility label for the Workspace button");
    button.accessibilityHint = NSLocalizedString(@"Opens the workspace layout manager.", @"Accessibility hint for the Workspace button");
    button.backgroundColor = [UIColor colorWithWhite:0 alpha:0.35];
    button.layer.cornerRadius = 22;
    button.layer.masksToBounds = NO;
    button.layer.shadowColor = UIColor.blackColor.CGColor;
    button.layer.shadowOpacity = 0.2;
    button.layer.shadowRadius = 8;
    button.layer.shadowOffset = CGSizeMake(0, 2);
    if (@available(iOS 13, *)) {
        UIImageSymbolConfiguration *config = [UIImageSymbolConfiguration configurationWithPointSize:18 weight:UIImageSymbolWeightSemibold];
        UIImage *image = [UIImage systemImageNamed:@"square.grid.2x2" withConfiguration:config];
        [button setImage:image forState:UIControlStateNormal];
    } else {
        [button setTitle:@"WS" forState:UIControlStateNormal];
        button.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    }
    [button addTarget:self action:@selector(showWorkspaceDashboard:) forControlEvents:UIControlEventPrimaryActionTriggered];
    [self.view addSubview:button];
    self.floatingWorkspaceButton = button;

    [NSLayoutConstraint activateConstraints:@[
        [button.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-12],
        [button.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-12],
        [button.widthAnchor constraintEqualToConstant:44],
        [button.heightAnchor constraintEqualToConstant:44],
    ]];
}

- (void)_installFloatingTerminalSwitcherButton {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.hidden = YES;
    button.accessibilityLabel = NSLocalizedString(@"Switch Terminal", @"Accessibility label for the terminal switcher button");
    button.accessibilityHint = NSLocalizedString(@"Switches between the session shell and tty terminals.", @"Accessibility hint for the terminal switcher button");
    button.backgroundColor = [UIColor colorWithWhite:0 alpha:0.35];
    button.layer.cornerRadius = 22;
    button.layer.masksToBounds = NO;
    button.layer.shadowColor = UIColor.blackColor.CGColor;
    button.layer.shadowOpacity = 0.2;
    button.layer.shadowRadius = 8;
    button.layer.shadowOffset = CGSizeMake(0, 2);
    if (@available(iOS 13, *)) {
        UIImageSymbolConfiguration *config = [UIImageSymbolConfiguration configurationWithPointSize:18 weight:UIImageSymbolWeightSemibold];
        UIImage *image = [UIImage systemImageNamed:@"rectangle.3.group" withConfiguration:config];
        [button setImage:image forState:UIControlStateNormal];
    } else {
        [button setTitle:@"TTY" forState:UIControlStateNormal];
        button.titleLabel.font = [UIFont systemFontOfSize:18 weight:UIFontWeightSemibold];
    }
    [button addTarget:self action:@selector(showTerminalSwitcherFromButton:) forControlEvents:UIControlEventPrimaryActionTriggered];
    [self.view addSubview:button];
    self.floatingTerminalSwitcherButton = button;
    [self _installTerminalSwitcherGestureOnView:button];

    [NSLayoutConstraint activateConstraints:@[
        [button.trailingAnchor constraintEqualToAnchor:self.floatingSettingsButton.leadingAnchor constant:-12],
        [button.bottomAnchor constraintEqualToAnchor:self.floatingSettingsButton.bottomAnchor],
        [button.widthAnchor constraintEqualToConstant:44],
        [button.heightAnchor constraintEqualToConstant:44],
    ]];
}

- (void)_installWorkspaceButton {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.accessibilityLabel = NSLocalizedString(@"Layout Manager", @"Accessibility label for the Workspace button");
    button.accessibilityHint = NSLocalizedString(@"Opens the workspace layout manager.", @"Accessibility hint for the Workspace button");
    if (@available(iOS 13, *)) {
        [button setImage:[UIImage systemImageNamed:@"square.grid.2x2"] forState:UIControlStateNormal];
    } else {
        [button setTitle:@"WS" forState:UIControlStateNormal];
    }
    [button addTarget:self action:@selector(showWorkspaceDashboard:) forControlEvents:UIControlEventPrimaryActionTriggered];

    UIView *infoContainer = self.infoButton.superview;
    NSUInteger infoIndex = [self.bar.arrangedSubviews indexOfObject:infoContainer];
    if (infoIndex == NSNotFound)
        infoIndex = self.bar.arrangedSubviews.count;
    [self.bar insertArrangedSubview:button atIndex:infoIndex];
    [button.widthAnchor constraintEqualToAnchor:self.infoButton.widthAnchor].active = YES;

    self.workspaceButton = button;
}

- (void)_installTerminalSwitcherButton {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.accessibilityLabel = NSLocalizedString(@"Switch Terminal", @"Accessibility label for the terminal switcher button");
    button.accessibilityHint = NSLocalizedString(@"Switches between the session shell and tty terminals.", @"Accessibility hint for the terminal switcher button");
    if (@available(iOS 13, *)) {
        [button setImage:[UIImage systemImageNamed:@"rectangle.3.group"] forState:UIControlStateNormal];
    } else {
        [button setTitle:@"TTY" forState:UIControlStateNormal];
    }
    [button addTarget:self action:@selector(showTerminalSwitcherFromButton:) forControlEvents:UIControlEventPrimaryActionTriggered];

    UIView *infoContainer = self.infoButton.superview;
    NSUInteger infoIndex = [self.bar.arrangedSubviews indexOfObject:infoContainer];
    if (infoIndex == NSNotFound)
        infoIndex = self.bar.arrangedSubviews.count;
    [self.bar insertArrangedSubview:button atIndex:infoIndex];
    [button.widthAnchor constraintEqualToAnchor:self.infoButton.widthAnchor].active = YES;

    self.terminalSwitcherButton = button;
    [self _installTerminalSwitcherGestureOnView:button];
}

- (void)_installTerminalStartupOverlay {
    UIView *overlay = [[UIView alloc] init];
    overlay.translatesAutoresizingMaskIntoConstraints = NO;
    overlay.userInteractionEnabled = NO;
    if (@available(iOS 13, *)) {
        overlay.backgroundColor = [UIColor.secondarySystemBackgroundColor colorWithAlphaComponent:0.96];
    } else {
        overlay.backgroundColor = [UIColor colorWithWhite:1 alpha:0.96];
    }

    UIActivityIndicatorViewStyle style = UIActivityIndicatorViewStyleGray;
    if (@available(iOS 13, *)) {
        style = UIActivityIndicatorViewStyleMedium;
    }
    UIActivityIndicatorView *spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:style];
    spinner.translatesAutoresizingMaskIntoConstraints = NO;
    [spinner startAnimating];
    if (@available(iOS 13, *)) {
        spinner.color = UIColor.secondaryLabelColor;
    }

    UILabel *label = [[UILabel alloc] init];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.text = NSLocalizedString(@"Starting terminal...", @"Terminal startup overlay");
    label.textAlignment = NSTextAlignmentCenter;
    label.numberOfLines = 0;
    label.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    if (@available(iOS 13, *)) {
        label.textColor = UIColor.labelColor;
    } else {
        label.textColor = UIColor.blackColor;
    }

    [overlay addSubview:spinner];
    [overlay addSubview:label];
    [self.view addSubview:overlay];

    self.terminalStartupOverlay = overlay;
    self.terminalStartupSpinner = spinner;
    self.terminalStartupLabel = label;

    [NSLayoutConstraint activateConstraints:@[
        [overlay.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [overlay.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [overlay.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [overlay.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [spinner.centerXAnchor constraintEqualToAnchor:overlay.centerXAnchor],
        [spinner.centerYAnchor constraintEqualToAnchor:overlay.centerYAnchor constant:-18],
        [label.topAnchor constraintEqualToAnchor:spinner.bottomAnchor constant:16],
        [label.leadingAnchor constraintGreaterThanOrEqualToAnchor:overlay.leadingAnchor constant:24],
        [label.trailingAnchor constraintLessThanOrEqualToAnchor:overlay.trailingAnchor constant:-24],
        [label.centerXAnchor constraintEqualToAnchor:overlay.centerXAnchor],
    ]];
}

- (void)_bringTerminalRecoveryControlsToFront {
    if (self.floatingWorkspaceButton.superview != nil)
        [self.view bringSubviewToFront:self.floatingWorkspaceButton];
    if (self.floatingSettingsButton.superview != nil)
        [self.view bringSubviewToFront:self.floatingSettingsButton];
    if (self.floatingTerminalSwitcherButton.superview != nil)
        [self.view bringSubviewToFront:self.floatingTerminalSwitcherButton];
}

- (void)_showTerminalStartupOverlayWithText:(NSString *)text {
    self.terminalStartupLabel.text = text;
    self.terminalStartupOverlay.hidden = NO;
    [self.terminalStartupSpinner startAnimating];
    [self.view bringSubviewToFront:self.terminalStartupOverlay];
    [self _bringTerminalRecoveryControlsToFront];
}

- (void)_showTerminalStartupFailureOverlayWithText:(NSString *)text {
    self.terminalStartupLabel.text = text;
    self.terminalStartupOverlay.hidden = NO;
    [self.terminalStartupSpinner stopAnimating];
    [self.view bringSubviewToFront:self.terminalStartupOverlay];
    [self _bringTerminalRecoveryControlsToFront];
}

- (void)_hideTerminalStartupOverlay {
    self.terminalStartupOverlay.hidden = YES;
    [self.terminalStartupSpinner stopAnimating];
}

// The bar carries the gear and the switcher, so these float only while the user
// has hidden it.
- (BOOL)_shouldShowFloatingSettingsButton {
    return [self _keyRowHiddenByPreference];
}

- (void)_updateFloatingSettingsButtonVisibility {
    BOOL visible = [self _shouldShowFloatingSettingsButton];
    BOOL showWorkspaceButtons = self.showsWorkspaceDashboardButton;
    // User-toggleable (Settings ▸ Appearance ▸ Terminal Buttons): the settings gear and the
    // terminal-switcher button, in both their bar and floating forms.
    BOOL settingsEnabled = UserPreferences.shared.showTerminalQuickButtons;
    self.floatingWorkspaceButton.hidden = !(visible && showWorkspaceButtons);
    self.floatingWorkspaceButton.userInteractionEnabled = visible && showWorkspaceButtons;
    self.floatingSettingsButton.hidden = !(visible && settingsEnabled);
    self.floatingSettingsButton.userInteractionEnabled = visible && settingsEnabled;
    self.floatingTerminalSwitcherButton.hidden = !(visible && settingsEnabled);
    self.floatingTerminalSwitcherButton.userInteractionEnabled = visible && settingsEnabled;
    self.terminalSwitcherButton.hidden = visible || !settingsEnabled;
    self.terminalSwitcherButton.userInteractionEnabled = !visible && settingsEnabled;
    self.workspaceButton.hidden = !showWorkspaceButtons || visible;
    self.workspaceButton.userInteractionEnabled = showWorkspaceButtons && !visible;
    self.infoButton.alpha = settingsEnabled ? 1 : 0;
    self.infoButton.userInteractionEnabled = settingsEnabled;
    self.floatingSettingsBottomConstraint.constant = -12;
}

- (void)awakeFromNib {
    [super awakeFromNib];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(processExited:)
                                               name:ProcessExitedNotification
                                             object:nil];
}

- (void)viewDidAppear:(BOOL)animated {
    [AppDelegate maybePresentStartupMessageOnViewController:self];
    [super viewDidAppear:animated];
    if (self.awaitingSessionChoice && self.presentedViewController == nil) {
        self.awaitingSessionChoice = NO;
        [self _presentSessionResumePicker];
    }
    // A scene's own terminal asks iOS 27 for the external display; one hosted in
    // a Workspace window leaves that to the Workspace.
    if (self.parentViewController == nil)
        ISHRegisterExternalDisplayAccessory(self);
    // Re-sync against the live hardware state: a keyboard connect/disconnect notification
    // could have been missed while this view wasn't visible (e.g. it was posted to a
    // different scene, or arrived during app launch before observers were registered).
    self.hasExternalKeyboard = GCKeyboard.coalescedKeyboard != nil;
    [self _updateSafeAreaCompensation];
    if (!self.didApplyDeferredSafeAreaUpdate) {
        self.didApplyDeferredSafeAreaUpdate = YES;
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _updateSafeAreaCompensation];
            [self.view layoutIfNeeded];
        });
    }
}

- (void)startNewSession {
    // Declined while the launch is still asking which saved session to resume.
    //
    // Scene restoration starts a session DIRECTLY -- SceneDelegate's
    // ConfigureTerminalViewController calls this, and a reconnect whose
    // terminal did not survive the process falls through to it -- so guarding
    // only viewDidLoad's boot left a back door: this went on into startSession
    // -> ensureBooted, the restore ran, and the image the picker was about to
    // offer was consumed before the picker could list it. Found with a
    // breakpoint on checkpoint_restore, 2026-09-11. _bootAfterSessionChoice
    // calls this again once the answer is in.
    //
    // Declined here and not in startSession, because this method reads any
    // error from startSession as a failed start and destroys the terminal.
    if (ISHSessionResumeChoicePending()) {
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.deferred"
                                      details:@{@"reason": @"awaiting-session-choice"}];
        return;
    }
    if (self.sessionStartInProgress) {
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.ignored"
                                      details:@{@"reason": @"already-starting"}];
        return;
    }
    if (self.sessionPid > 0 && self.sessionTerminal != nil) {
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.ignored"
                                      details:@{@"reason": @"already-running",
                                                @"pid": @(self.sessionPid)}];
        self.terminal = [self preferredTerminalForCurrentSession];
        return;
    }

    self.sessionStartInProgress = YES;
    [self _showTerminalStartupOverlayWithText:NSLocalizedString(@"Starting terminal...", @"Terminal startup overlay")];
    intptr_t err = [self startSession];
    self.sessionStartInProgress = NO;
	    if (err < 0) {
	        Terminal *failedTerminal = self.sessionTerminal;
	        self.sessionTerminal = nil;
	        self.sessionPid = 0;
	        [failedTerminal destroy];
	        NSString *message = self.sessionFailureTitle ?: NSLocalizedString(@"Could not start session", @"Session start failure alert title");
	        NSString *subtitle = self.sessionFailureMessage ?: [AppDelegate descriptionForISHErrno:err];
	        NSString *overlayText = self.sessionFailureOverlayText ?: NSLocalizedString(@"Could not start session.", @"Terminal overlay on session start failure");
	        if (err == [AppDelegate bootError] && [AppDelegate bootFailureMessage] != nil) {
	            message = [AppDelegate bootFailureTitle] ?: message;
	            subtitle = [AppDelegate bootFailureMessage];
            overlayText = [AppDelegate bootFailureOverlayText] ?: overlayText;
        }
        [self _showTerminalStartupFailureOverlayWithText:overlayText];
        [self showMessage:message subtitle:subtitle];
        return;
    }
    self.terminal = [self preferredTerminalForCurrentSession];
}

- (void)disposeSessionForWorkspaceClose {
    Terminal *sessionTerminal = self.sessionTerminal;
    if (sessionTerminal == nil)
        return;
    // Clear our session bookkeeping first so a process-exit notification racing in from the
    // hangup below is filtered out by the pid guard in processExited: (and so a second call is a
    // no-op). destroy hangs up the pty, which delivers SIGHUP to the shell so it exits.
    self.sessionTerminal = nil;
    self.sessionPid = 0;
    [sessionTerminal setPendingDestroyReason:@"workspace-window-closed"];
    [sessionTerminal destroy];
}

- (void)showSystemConsoleForCurrentSession {
    Terminal *console = [self currentConsoleTerminal];
    if (console != nil) {
        self.terminal = console;
        return;
    }
    if (self.sessionTerminal != nil)
        self.terminal = self.sessionTerminal;
}

- (void)showSessionShellForCurrentSession {
    if (self.sessionTerminal != nil) {
        self.terminal = self.sessionTerminal;
        return;
    }
    Terminal *console = [self currentConsoleTerminal];
    if (console != nil)
        self.terminal = console;
}

- (void)reconnectSessionFromTerminalUUID:(NSUUID *)uuid {
    Terminal *terminal = [Terminal terminalWithUUID:uuid];
    if (terminal == nil) {
        if (self.sessionStartInProgress || self.sessionPid > 0 || self.sessionTerminal != nil) {
            [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.reconnect.deferred"
                                          details:@{@"reason": self.sessionStartInProgress ? @"starting" : @"session-exists",
                                                    @"terminalUUID": uuid.UUIDString ?: @""}];
            if (self.sessionTerminal != nil)
                self.terminal = self.sessionTerminal;
            return;
        }
        [self startNewSession];
        return;
    }
    if (terminal.type == TTY_PSEUDO_SLAVE_MAJOR) {
        self.sessionTerminal = terminal;
        self.terminal = self.sessionTerminal;
        return;
    }
    self.sessionTerminal = nil;
    self.terminal = terminal;
}

- (NSUUID *)sessionTerminalUUID {
    if (self.sessionTerminal != nil)
        return self.sessionTerminal.uuid;
    return self.terminal.uuid;
}

// Becoming active comes before the keyboard is back, so look again once it has
// had time to come back: if no keyboard-frame notification arrives, or none that
// sets the inset right, nothing else would (#612).
- (void)_applicationDidBecomeActive:(NSNotification *)notification {
    [self _reestablishTerminalGeometry];
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (0.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [weakSelf _reestablishTerminalGeometry];
    });
}

// The terminal ends where the extra-keys row begins, never under it. The inset
// is otherwise worked out from keyboard-frame notifications alone, and after a
// return from the background those were not to be relied on: on device the
// terminal came back ending a row's height too low, its last row (tmux's status
// line in the report) drawn under the keys, until a tap brought a fresh
// notification (#612). The row itself is the ground truth -- while it is on
// screen, its top edge is where the terminal has to stop -- so the inset is
// raised to clear it whenever it falls short.
//
// Only a docked keyboard's row: a floating keyboard's is narrow and sits
// over the terminal by design (see -keyboardDidSomething:), a hardware keyboard's
// has its own inset, and a Workspace window is placed clear of the keyboard. The
// exception is the row this view hosts itself (-_updateSelfHostedKeyRow), which
// is inside this view whatever the keyboard and wherever the view is.
- (void)_keepClearOfExtraKeys {
    UIView *bar;
    if ([self _keyRowSelfHosted]) {
        bar = self.barView;
    } else {
        if (self.embeddedInWorkspaceWindow || self.hasExternalKeyboard)
            return;
        bar = self.termView.inputAccessoryView;
    }
    if (bar == nil || bar.window == nil || bar.hidden)
        return;
    CGRect frame = [self.view convertRect:bar.bounds fromView:bar];
    if (CGRectIsNull(frame) || CGRectIsEmpty(frame) || !isfinite(CGRectGetMinY(frame)))
        return;
    CGRect bounds = self.view.bounds;
    if (CGRectGetWidth(frame) < CGRectGetWidth(bounds) - 1)
        return;
    CGFloat needed = CGRectGetMaxY(bounds) - CGRectGetMinY(frame);
    if (needed <= self.bottomConstraint.constant + 0.5 || needed >= CGRectGetHeight(bounds))
        return;
    [ISHDiagnosticsStore recordBreadcrumb:@"terminal.keyboardInset.raisedToExtraKeys"
                                  details:@{@"had": @(self.bottomConstraint.constant), @"needed": @(needed)}];
    self.bottomConstraint.constant = needed;
    [self.view layoutIfNeeded];
    [self.terminal resyncSize];
}

- (void)terminalDidLoad:(NSNotification *)notification {
    if (notification.object != self.terminal)
        return;
    // A fresh JS context starts with hterm's own defaults and whatever size it
    // measured as it came up, which is not necessarily the size it has now --
    // recoverTerminalWebViewWithReason: discards and rebuilds the webview, and
    // that happens under memory pressure, i.e. exactly when the app has been in
    // the background a while.
    [self _reestablishTerminalGeometry];
    [self _hideTerminalStartupOverlay];
    // The terminal is back, so anything still on screen saying it failed is now
    // a lie the user would have to dismiss by hand.
    UIAlertController *staleFailure = self.loadFailureAlert;
    self.loadFailureAlert = nil;
    if (staleFailure.presentingViewController != nil)
        [staleFailure dismissViewControllerAnimated:YES completion:nil];
    // A reload means a fresh JS context (this also fires after
    // recoverTerminalWebViewWithReason: discards the webview), so any find state
    // the bar thinks it has on the JS side is gone. Drop the native half too.
    [self hideFindBar:nil];
}

- (void)terminalLoadFailed:(NSNotification *)notification {
    if (notification.object != self.terminal)
        return;
    NSError *error = notification.userInfo[@"error"];
    NSString *subtitle = error.localizedDescription ?: NSLocalizedString(@"unknown error", @"Fallback error description");
    [self _showTerminalStartupFailureOverlayWithText:NSLocalizedString(@"Terminal UI failed to load.", @"Terminal overlay when the terminal UI cannot load")];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.presentedViewController != nil)
            return;
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"terminal UI failed to load", @"Alert title")
                                                                      message:subtitle
                                                               preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Alert button")
                                                  style:UIAlertActionStyleDefault
                                                handler:nil]];
        self.loadFailureAlert = alert;
        [self presentViewController:alert animated:YES completion:nil];
    });
}

- (void)observeValueForKeyPath:(NSString *)keyPath ofObject:(id)object change:(NSDictionary *)change context:(void *)context {
    if (object == [UserPreferences shared]) {
        [self _updateStyleFromPreferences:YES];
    } else {
        [super observeValueForKeyPath:keyPath ofObject:object change:change context:context];
    }
}

- (void)_updateStyleFromPreferences:(BOOL)animated {
    NSAssert(NSThread.isMainThread, @"This method needs to be called on the main thread");
    NSTimeInterval duration = animated ? 0.1 : 0;
    [UIView animateWithDuration:duration animations:^{
        self.view.backgroundColor = [[UIColor alloc] ish_initWithHexString:UserPreferences.shared.palette.backgroundColor];
        UIKeyboardAppearance keyAppearance = UserPreferences.shared.keyboardAppearance;
        self.termView.keyboardAppearance = keyAppearance;
        for (BarButton *button in self.barButtons) {
            button.keyAppearance = keyAppearance;
        }
        self.dotKey.keyAppearance = keyAppearance;
        self.slashKey.keyAppearance = keyAppearance;
        self.dashKey.keyAppearance = keyAppearance;
        self.colonKey.keyAppearance = keyAppearance;
        self.bangKey.keyAppearance = keyAppearance;
        self.pipeKey.keyAppearance = keyAppearance;
        for (BarButton *button in self.toolbarCustomKeys)
            button.keyAppearance = keyAppearance;
        UIColor *tintColor = keyAppearance == UIKeyboardAppearanceLight ? UIColor.blackColor : UIColor.whiteColor;
        // Give the in-bar control buttons a key-like background so they stay visible on any terminal
        // theme. Without it they are bare glyphs that vanish on a dark terminal (they only showed in
        // the Workspace because they sat over the lighter desktop, not the black terminal).
        UIColor *controlBackground = keyAppearance == UIKeyboardAppearanceLight ?
            [UIColor colorWithWhite:1.0 alpha:0.9] :
            [UIColor colorWithWhite:1.0 alpha:0.18];
        for (UIControl *control in self.barControls) {
            control.tintColor = tintColor;
            control.backgroundColor = controlBackground;
            control.layer.cornerRadius = 6;
            control.layer.masksToBounds = YES;
        }
        self.terminalSwitcherButton.tintColor = tintColor;
        self.terminalSwitcherButton.backgroundColor = controlBackground;
        self.terminalSwitcherButton.layer.cornerRadius = 6;
        self.terminalSwitcherButton.layer.masksToBounds = YES;
        self.saveSessionButton.tintColor = tintColor;
        self.saveSessionButton.backgroundColor = controlBackground;
        self.saveSessionButton.layer.cornerRadius = 6;
        self.saveSessionButton.layer.masksToBounds = YES;
        self.floatingTerminalSwitcherButton.tintColor = tintColor;
        self.floatingTerminalSwitcherButton.backgroundColor = keyAppearance == UIKeyboardAppearanceLight ?
            [UIColor colorWithWhite:1 alpha:0.78] :
            [UIColor colorWithWhite:0 alpha:0.45];
        self.workspaceButton.tintColor = tintColor;
        self.workspaceButton.backgroundColor = controlBackground;
        self.workspaceButton.layer.cornerRadius = 6;
        self.workspaceButton.layer.masksToBounds = YES;
        self.floatingWorkspaceButton.tintColor = tintColor;
        self.floatingWorkspaceButton.backgroundColor = keyAppearance == UIKeyboardAppearanceLight ?
            [UIColor colorWithWhite:1 alpha:0.78] :
            [UIColor colorWithWhite:0 alpha:0.45];
        self.floatingSettingsButton.tintColor = tintColor;
        self.floatingSettingsButton.backgroundColor = keyAppearance == UIKeyboardAppearanceLight ?
            [UIColor colorWithWhite:1 alpha:0.78] :
            [UIColor colorWithWhite:0 alpha:0.45];
    }];
    [self _updateFindBarStyle];
    [self _updateAccessoryBar];
    [self _updateFloatingSettingsButtonVisibility];
}

- (void)setHasExternalKeyboard:(BOOL)hasExternalKeyboard {
    BOOL changed = _hasExternalKeyboard != hasExternalKeyboard;
    _hasExternalKeyboard = hasExternalKeyboard;
    [self _updateStyleFromPreferences:YES];
    if (changed)
        [self _applyScreenPadding];
}

- (void)prepareForSegue:(UIStoryboardSegue *)segue sender:(id)sender {
    if ([segue.identifier isEqualToString:@"embed"]) {
        // You might want to check if this is your embed segue here
        // in case there are other segues triggered from this view controller.
        segue.destinationViewController.view.translatesAutoresizingMaskIntoConstraints = NO;
    }
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    // Hack to resolve a layering mismatch between the the UI and preferences.
    if (@available(iOS 12.0, *)) {
        if (previousTraitCollection.userInterfaceStyle != self.traitCollection.userInterfaceStyle) {
            // Ensure that the relevant things listening for this will update.
            UserPreferences.shared.colorScheme = UserPreferences.shared.colorScheme;
        }
    }
    // Rotating between portrait and landscape flips the vertical size class; re-evaluate
    // whether the '-' and ':' keys fit.
    if (previousTraitCollection.verticalSizeClass != self.traitCollection.verticalSizeClass)
        [self _updateCenterKeyVisibility];
}

#pragma mark Bar

- (IBAction)showAbout:(id)sender {
    UINavigationController *navigationController = [[UIStoryboard storyboardWithName:@"About" bundle:nil] instantiateInitialViewController];
    [self presentViewController:navigationController animated:YES completion:nil];
    [self.termView resignFirstResponder];
}

- (IBAction)showFileBrowser:(id)sender {
    // Give up the keyboard while the sheet is up. Keeping it looked right --
    // the sheet exists to put text on the command line, so why put the
    // keyboard away -- but the bar is the terminal's inputAccessoryView, and
    // an accessory view floats ABOVE a presented sheet. It covered the sheet's
    // own toolbar, which is where cd Here and Insert Path live, so the two
    // verbs the sheet exists for could not be tapped. Focus comes back in
    // -shellFileBrowserDidDismiss:.
    [self.termView resignFirstResponder];
    [ISHShellFileBrowserViewController presentFromViewController:self
                                                          ttyType:self.terminal.type
                                                        ttyNumber:self.terminal.number
                                                     fallbackPath:@"/"
                                                         delegate:self];
}

- (IBAction)showSnippets:(id)sender {
    // Gives up the keyboard for the same reason -showFileBrowser: does: the bar
    // is the terminal's inputAccessoryView, and an accessory view floats ABOVE
    // a presented sheet, so keeping focus would lay the bar over the sheet's
    // own toolbar. Focus comes back in -snippetsDidDismiss:.
    [self.termView resignFirstResponder];
    [ISHSnippetsViewController presentFromViewController:self delegate:self];
}

#pragma mark ISHSnippetsDelegate

- (void)snippets:(ISHSnippetsViewController *)snippets insertText:(NSString *)text execute:(BOOL)execute {
    // Delivered as a PASTE rather than as typing, which is the whole reason a
    // multi-line snippet is usable at all: without the bracketed wrapper every
    // newline in it runs whatever came before it the moment it lands, so
    // "insert, do not run" would be a promise the sheet could not keep.
    NSString *sequence = ISHPasteSequence(text, self.terminal.bracketedPasteEnabled, execute);
    NSData *input = [sequence dataUsingEncoding:NSUTF8StringEncoding];
    if (input != nil)
        [self.terminal sendInput:input];
}

- (void)snippetsDidDismiss:(ISHSnippetsViewController *)snippets {
    [self focusTerminal];
}

#pragma mark ISHShellFileBrowserDelegate

- (void)shellFileBrowser:(ISHShellFileBrowserViewController *)browser insertText:(NSString *)text {
    NSData *input = [text dataUsingEncoding:NSUTF8StringEncoding];
    if (input != nil)
        [self.terminal sendInput:input];
}

- (void)shellFileBrowserDidDismiss:(ISHShellFileBrowserViewController *)browser {
    [self focusTerminal];
}

- (IBAction)showWorkspaceDashboard:(id)sender {
    [self.termView resignFirstResponder];
    if (@available(iOS 13.0, *)) {
        UISceneSession *workspaceSession = ISHFindExistingWorkspaceSceneSession(self.sceneSession);
        NSUserActivity *activity = workspaceSession == nil
            ? [[NSUserActivity alloc] initWithActivityType:ISHSceneActivityTypeWorkspace]
            : nil;
        [UIApplication.sharedApplication requestSceneSessionActivation:workspaceSession
                                                         userActivity:activity
                                                              options:nil
                                                         errorHandler:^(__unused NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                ISHWindowShowWorkspace(self.view.window);
            });
        }];
        return;
    }

    ISHWindowShowWorkspace(self.view.window);
}

- (void)switchTerminal:(UIKeyCommand *)sender {
    unsigned i = (unsigned) sender.input.integerValue;
    if (i == 7)
        self.terminal = self.sessionTerminal;
    else
        self.terminal = [Terminal terminalWithType:TTY_CONSOLE_MAJOR number:i];
}

- (void)increaseFontSize:(UIKeyCommand *)command {
    [self updatePersistentFontSize:self.termView.effectiveFontSize + 1];
}
- (void)decreaseFontSize:(UIKeyCommand *)command {
    [self updatePersistentFontSize:self.termView.effectiveFontSize - 1];
}
- (void)resetFontSize:(UIKeyCommand *)command {
    if (self.embeddedInWorkspaceWindow) {
        // Unpin: fall back to tracking the global preference again.
        self.termView.overrideFontSize = 0;
        return;
    }
    [self updatePersistentFontSize:UserPreferences.shared.defaultFontSize.doubleValue];
}

- (CGFloat)overrideFontSize {
    return self.termView.overrideFontSize;
}

- (void)setOverrideFontSize:(CGFloat)overrideFontSize {
    [self loadViewIfNeeded]; // termView is an outlet; restore may apply this early
    self.termView.overrideFontSize = overrideFontSize;
}

- (void)updatePersistentFontSize:(CGFloat)fontSize {
    NSInteger clampedFontSize = MAX(kMinimumTerminalFontSize, MIN(kMaximumTerminalFontSize, lround(fontSize)));
    if (self.embeddedInWorkspaceWindow) {
        // Workspace desktop windows size independently; the global preference
        // stays the default for windows that haven't been adjusted.
        self.termView.overrideFontSize = clampedFontSize;
        return;
    }
    self.termView.overrideFontSize = 0;
    UserPreferences.shared.fontSize = @(clampedFontSize);
}

#pragma mark External display

- (BOOL)relocateContentToExternalView:(UIView *)hostView {
    if (hostView == nil)
        return NO;
    [self loadViewIfNeeded];
    // Nothing to hand over until a session has attached a terminal; the caller
    // retries when one appears.
    if (self.termView.terminal == nil)
        return NO;
    [self.termView relocateContentToView:hostView];
    return YES;
}

- (void)restoreContentFromExternalView:(UIView *)hostView {
    if (!self.isViewLoaded)
        return;
    [self.termView restoreContentFromView:hostView];
}

- (BOOL)rendersOnExternalDisplay {
    return self.isViewLoaded && self.termView.rendersOnExternalDisplay;
}

- (NSArray<UIKeyCommand *> *)keyCommands {
    static NSMutableArray<UIKeyCommand *> *commands = nil;
    if (commands == nil) {
        commands = [NSMutableArray new];
        for (unsigned i = 1; i <= 7; i++) {
            NSString *title = i == 7
                ? NSLocalizedString(@"Switch to Session Shell", @"Keyboard shortcut title")
                : [NSString stringWithFormat:NSLocalizedString(@"Switch to tty%u", @"Keyboard shortcut title; %u is a tty number"), i];
            [commands addObject:
             [UIKeyCommand keyCommandWithInput:[NSString stringWithFormat:@"%d", i]
                                 modifierFlags:UIKeyModifierCommand|UIKeyModifierAlternate|UIKeyModifierShift
                                        action:@selector(switchTerminal:)
                          discoverabilityTitle:title]];
        }
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"+"
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(increaseFontSize:)
                      discoverabilityTitle:NSLocalizedString(@"Increase Font Size", @"Keyboard shortcut title")]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"="
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(increaseFontSize:)]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"-"
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(decreaseFontSize:)
                      discoverabilityTitle:NSLocalizedString(@"Decrease Font Size", @"Keyboard shortcut title")]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"0"
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(resetFontSize:)
                      discoverabilityTitle:NSLocalizedString(@"Reset Font Size", @"Keyboard shortcut title")]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@","
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(showAbout:)
                      discoverabilityTitle:NSLocalizedString(@"Settings", @"Keyboard shortcut title")]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"f"
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(showFindBar:)
                      discoverabilityTitle:NSLocalizedString(@"Find in Scrollback", @"Keyboard shortcut title")]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"b"
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(showFileBrowser:)
                      discoverabilityTitle:NSLocalizedString(@"Browse Files", @"Keyboard shortcut title")]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"j"
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(showSnippets:)
                      discoverabilityTitle:NSLocalizedString(@"Snippets", @"Keyboard shortcut title")]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"g"
                             modifierFlags:UIKeyModifierCommand
                                    action:@selector(findNext:)
                      discoverabilityTitle:NSLocalizedString(@"Find Next", @"Keyboard shortcut title")]];
        [commands addObject:
         [UIKeyCommand keyCommandWithInput:@"g"
                             modifierFlags:UIKeyModifierCommand|UIKeyModifierShift
                                    action:@selector(findPrevious:)
                      discoverabilityTitle:NSLocalizedString(@"Find Previous", @"Keyboard shortcut title")]];
    }
    if (!self.findBarVisible)
        return commands;
    // Esc closes the find bar, but only while it is open. Registering it
    // unconditionally would make it ambiguous with the terminal's own Esc key
    // (TerminalView registers that, and TerminalView is ahead of this view
    // controller in the responder chain whenever the terminal has focus).
    return [commands arrayByAddingObject:
            [UIKeyCommand keyCommandWithInput:UIKeyInputEscape
                                modifierFlags:0
                                       action:@selector(hideFindBar:)]];
}

- (void)setTerminal:(Terminal *)terminal {
    [ISHDiagnosticsStore recordBreadcrumb:@"terminalVC.setTerminal"
                                  details:@{@"terminalUUID": terminal.uuid.UUIDString ?: @"",
                                            @"type": terminal != nil ? @(terminal.type) : @(-1),
                                            @"number": terminal != nil ? @(terminal.number) : @(-1)}];
    // Results belong to the outgoing terminal's scrollback, and its highlight
    // overlay lives in a webview we're about to swap out. Close before switching
    // or the new terminal inherits a stale count over an empty screen.
    [self hideFindBar:nil];
    _terminal = terminal;
    [self _applyCurrentTerminalToViewIfPossible];
    BOOL installedElsewhere = [self _isTerminalInstalledElsewhere:_terminal];
    if (installedElsewhere) {
        [self _showTerminalStartupFailureOverlayWithText:NSLocalizedString(@"Terminal already open in another window.", @"Terminal overlay")];
    } else if (_terminal != nil && _terminal.loaded) {
        [self _hideTerminalStartupOverlay];
    } else if (_terminal != nil) {
        [self _showTerminalStartupOverlayWithText:NSLocalizedString(@"Loading terminal UI...", @"Terminal startup overlay")];
    } else {
        [self _showTerminalStartupOverlayWithText:NSLocalizedString(@"Starting terminal...", @"Terminal startup overlay")];
    }
}

- (void)setSessionTerminal:(Terminal *)sessionTerminal {
    if (_terminal == _sessionTerminal)
        self.terminal = sessionTerminal;
    _sessionTerminal = sessionTerminal;
}

@end

@interface BarView : UIInputView
@property (weak) IBOutlet TerminalViewController *terminalViewController;
@property (nonatomic) IBInspectable BOOL allowsSelfSizing;
@end
@implementation BarView
@dynamic allowsSelfSizing;

- (void)layoutSubviews {
    // Set the size-class-dependent constraint constants BEFORE super runs, so the pass
    // that follows lays the keys out against the right metrics.
    [self.terminalViewController resizeBar];
    // This override historically never called super -- but super is what applies this
    // view's Auto Layout constraints to its subviews (the key stack is pinned to the
    // input view's safe-area guide). Skipping it left the keys' frames stale whenever
    // UIKit invalidated the bar's layout after the fact (safe-area propagation into the
    // keyboard scene, trait changes), which could leave the bar visually drifted until
    // some unrelated layout pass happened to fix it up.
    [super layoutSubviews];
}

@end
