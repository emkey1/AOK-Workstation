//
//  TerminalViewController+Sessions.m
//  AOK-Workstation
//
//  Starting the login shell for this window and noticing when it exits:
//  the launch command and its fallbacks, the quick-exit guard, and the
//  messages shown when a session cannot start.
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

static BOOL ISHCommandIsDefaultLogin(NSArray<NSString *> *command) {
    return command.count == 3 &&
            [command[0] isEqualToString:@"/bin/login"] &&
            [command[1] isEqualToString:@"-f"] &&
            [command[2] isEqualToString:@"root"];
}

// "Open everything as the UID 1000 (default) user account": only swaps a command that resolved
// to exactly the standard root login -- never a raw fallback shell (which can't switch users
// anyway) and never a launch command the user customized to something else, since a customized
// command means they've already taken explicit control of who they log in as. No account is
// provisioned for this -- [AppDelegate defaultUserAccountName] looks up whatever's actually at
// UID 1000 on this rootfs; keeps the root login unchanged if there isn't one.
static NSArray<NSString *> *ISHCommandWithDefaultUserSubstitution(NSArray<NSString *> *command) {
    if (!UserPreferences.shared.shouldLoginAsDefaultUser || !ISHCommandIsDefaultLogin(command))
        return command;
    NSString *accountName = [AppDelegate defaultUserAccountName];
    if (accountName.length == 0)
        return command;
    return @[command[0], command[1], accountName];
}

static NSArray<NSString *> *ISHCommandDescriptions(NSArray<NSArray<NSString *> *> *commands) {
    NSMutableArray<NSString *> *descriptions = [NSMutableArray arrayWithCapacity:commands.count];
    for (NSArray<NSString *> *command in commands) {
        [descriptions addObject:[command componentsJoinedByString:@" "]];
    }
    return descriptions;
}

static NSArray<NSString *> *ISHSessionCommandWithFallback(NSArray<NSString *> *command,
                                                          NSString **failureTitleOut,
                                                          NSString **failureMessageOut,
                                                          NSString **failureOverlayOut) {
    if (!ISHCommandIsDefaultLogin(command))
        return command;

    intptr_t configuredErr = 0;
    if (ISHGuestExecutableExists(command[0], &configuredErr))
        return command;

    NSArray<NSArray<NSString *> *> *candidates = @[
        @[@"/usr/bin/login", @"-f", @"root"],
        @[@"/bin/sh", @"-l"],
        @[@"/usr/bin/sh", @"-l"],
        @[@"/bin/ash", @"-l"],
        @[@"/usr/bin/ash", @"-l"],
        @[@"/bin/bash", @"-l"],
        @[@"/usr/bin/bash", @"-l"],
        @[@"/bin/busybox", @"sh"],
        @[@"/usr/bin/busybox", @"sh"],
        // Last, the shells that are part of the app rather than of the root:
        // a root whose login and shells are all broken -- or a native-mode
        // root whose /bin/sh link was removed -- still gives a root prompt
        // to repair it from (docs/native_mode_plan.md 4b).
        @[@"/AOK/native/zsh", @"-l"],
        @[@"/AOK/native/sh", @"-l"],
    ];
    NSMutableArray<NSDictionary<NSString *, id> *> *attempts = [NSMutableArray arrayWithCapacity:candidates.count + 1];
    [attempts addObject:@{@"command": [command componentsJoinedByString:@" "],
                          @"path": command[0],
                          @"error": @(configuredErr),
                          @"errorDescription": [AppDelegate descriptionForISHErrno:configuredErr]}];

    for (NSArray<NSString *> *candidate in candidates) {
        NSString *path = candidate.firstObject;
        intptr_t err = 0;
        if (ISHGuestExecutableExists(path, &err)) {
            [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.fallback.selected"
                                          details:@{@"configuredCommand": [command componentsJoinedByString:@" "],
                                                    @"fallbackCommand": [candidate componentsJoinedByString:@" "],
                                                    @"fallbackPath": path ?: @"",
                                                    @"missingLoginError": @(configuredErr),
                                                    @"missingLoginErrorDescription": [AppDelegate descriptionForISHErrno:configuredErr],
                                                    @"candidates": ISHCommandDescriptions(candidates),
                                                    @"attempts": attempts}];
            return candidate;
        }
        [attempts addObject:@{@"command": [candidate componentsJoinedByString:@" "],
                              @"path": path ?: @"",
                              @"error": @(err),
                              @"errorDescription": [AppDelegate descriptionForISHErrno:err]}];
    }

    NSString *configuredCommand = [command componentsJoinedByString:@" "];
    if (failureTitleOut != NULL)
        *failureTitleOut = NSLocalizedString(@"No usable login shell found", @"Session start failure alert title");
    if (failureMessageOut != NULL) {
        *failureMessageOut = [NSString stringWithFormat:
                              NSLocalizedString(@"The root filesystem does not contain the default session command, and no fallback shell was found.\n\nCommand: %@\nError: %@\nFallbacks checked: %@\n\nInstall login or a shell such as /bin/sh, or change Settings -> Launch Command.", @"Session start failure alert message; command, error, then the shells tried"),
                              configuredCommand,
                              [AppDelegate descriptionForISHErrno:configuredErr],
                              [ISHCommandDescriptions(candidates) componentsJoinedByString:@", "]];
    }
    if (failureOverlayOut != NULL)
        *failureOverlayOut = NSLocalizedString(@"No usable login shell found.", @"Terminal overlay when no shell can start");
    [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.fallback.none"
                                  details:@{@"configuredCommand": configuredCommand ?: @"",
                                            @"missingLoginError": @(configuredErr),
                                            @"missingLoginErrorDescription": [AppDelegate descriptionForISHErrno:configuredErr],
                                            @"candidates": ISHCommandDescriptions(candidates),
                                            @"attempts": attempts}];
    return command;
}

@implementation TerminalViewController (Sessions)

- (intptr_t)startSession {
	    NSArray<NSString *> *command = UserPreferences.shared.launchCommand;
	    NSString *commandString = [command componentsJoinedByString:@" "];
	    self.sessionFailureTitle = nil;
	    self.sessionFailureMessage = nil;
	    self.sessionFailureOverlayText = nil;

	    intptr_t err = [AppDelegate ensureBooted];
	    if (err < 0) {
	        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.failed"
	                                      details:@{@"stage": @"ensureBooted",
	                                                @"error": @(err),
	                                                @"command": commandString ?: @""}];
	        return err;
	    }
	    // ---- a session that came back from suspend to disk ----------------
	    //
	    // Its processes are already running, on a pseudo-terminal the restore
	    // made for them; all this has to do is show it. Before the console
	    // fallback below, because a restored session is a real session whichever
	    // way this launch would otherwise have booted -- and before anything
	    // that would create a second shell, which is what the user saw when this
	    // was missing: a fresh prompt in the window, and the session they
	    // suspended alive and unreachable on the console.
	    // Ask for THIS window's session, not merely the next one in the queue.
	    // In Workspace mode several windows resume at once, and two terminals
	    // coming back swapped reads as a failure even though both are alive --
	    // one of them may be the Session Shell (the admin surface) and the
	    // other an ordinary login. desiredRestoredSessionPid is set by the
	    // workspace host from the pid it recorded in the saved layout; 0 (the
	    // full-screen terminal) means "any", which is the old behaviour.
	    self.sessionWasRestored = NO;
	    // Which way this window went, by name. A window that comes back empty
	    // looks the same whether it claimed a restored session whose shell is
	    // gone or started a fresh one that never printed a prompt, and those
	    // are opposite bugs. See the decline note on the property.
	    os_log(ISHSuspendLog(),
	           "terminal session start: wantPid=%{public}d declines=%{public}d",
	           self.desiredRestoredSessionPid, self.declinesRestoredSession ? 1 : 0);
	    struct checkpoint_restored_session restored;
	    if (!self.declinesRestoredSession &&
	            checkpoint_take_restored_session_for_pid(self.desiredRestoredSessionPid, &restored)) {
	        Terminal *terminal = (__bridge Terminal *) restored.terminal;
	        if (terminal != nil) {
	            self.sessionTerminal = terminal;
	            self.sessionPid = restored.leader_pid;
	            self.sessionStartedAt = CFAbsoluteTimeGetCurrent();
	            self.sessionWasRestored = YES;
	            os_log(ISHSuspendLog(),
                   "terminal session start: CLAIMED a restored session pid=%{public}d pts=%{public}d",
                   restored.leader_pid, restored.tty_num);
            [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.resumed"
	                                          details:@{@"pid": @(restored.leader_pid),
	                                                    @"pts": @(restored.tty_num)}];
	            return 0;
	        }
	    }
	    if ([AppDelegate bootUsesConsoleSessionFallback]) {
	        os_log(ISHSuspendLog(),
	               "terminal session start: console fallback, no shell started");
	        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.consoleFallback"
	                                      details:@{@"reason": @"boot-init-fallback",
	                                                @"command": commandString ?: @""}];
	        return 0;
	    }
	    NSString *sessionFailureTitle = nil;
	    NSString *sessionFailureMessage = nil;
	    NSString *sessionFailureOverlayText = nil;
	    command = ISHSessionCommandWithFallback(command,
	                                            &sessionFailureTitle,
	                                            &sessionFailureMessage,
	                                            &sessionFailureOverlayText);
	    // The Session Shell always opens as root: the main terminal's session (the
	    // "Session Shell (pts/1)" surface) and workspace Session Shell windows are
	    // the admin surface, so only workspace terminals opened outside that role
	    // get the default-user substitution.
	    if (self.embeddedInWorkspaceWindow && !self.alwaysLoginAsRoot)
	        command = ISHCommandWithDefaultUserSubstitution(command);
	    commandString = [command componentsJoinedByString:@" "];
	    if (sessionFailureMessage.length != 0) {
	        self.sessionFailureTitle = sessionFailureTitle;
	        self.sessionFailureMessage = sessionFailureMessage;
	        self.sessionFailureOverlayText = sessionFailureOverlayText;
	        os_log_error(ISHSuspendLog(),
	                     "terminal session start: FAILED at launchCommandFallback (%{public}d)",
	                     _ENOENT);
	        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.failed"
	                                      details:@{@"stage": @"launchCommandFallback",
	                                                @"error": @(_ENOENT),
	                                                @"command": commandString ?: @""}];
	        return _ENOENT;
	    }
	    err = become_new_init_child();
	    if (err < 0) {
	        os_log_error(ISHSuspendLog(),
	                     "terminal session start: FAILED at become_new_init_child (%{public}d)",
	                     (int) err);
	        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.failed"
                                      details:@{@"stage": @"become_new_init_child",
                                                @"error": @(err),
                                                @"command": commandString ?: @""}];
        return err;
    }
    struct tty *tty;
    self.sessionTerminal = nil;
    Terminal *terminal = [Terminal createPseudoTerminal:&tty];
    if (terminal == nil) {
        NSAssert(IS_ERR(tty), @"tty should be error");
        os_log_error(ISHSuspendLog(),
                     "terminal session start: FAILED at createPseudoTerminal (%{public}d)",
                     (int) PTR_ERR(tty));
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.failed"
                                      details:@{@"stage": @"createPseudoTerminal",
                                                @"error": @((int) PTR_ERR(tty)),
                                                @"command": commandString ?: @""}];
        return (int) PTR_ERR(tty);
    }
    self.sessionTerminal = terminal;
    NSString *stdioFile = [NSString stringWithFormat:@"/dev/pts/%d", tty->num];
    err = create_stdio(stdioFile.fileSystemRepresentation, TTY_PSEUDO_SLAVE_MAJOR, tty->num);
    if (err < 0) {
        os_log_error(ISHSuspendLog(),
                     "terminal session start: FAILED at create_stdio (%{public}d)",
                     (int) err);
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.failed"
                                      details:@{@"stage": @"create_stdio",
                                                @"error": @(err),
                                                @"command": commandString ?: @"",
                                                @"stdio": stdioFile ?: @""}];
        return err;
    }
    tty_release(tty);

    char argv[4096];
    [Terminal convertCommand:command toArgs:argv limitSize:sizeof(argv)];
    // LANG as in BootEnvironmentForCommand: a launch command that is a shell
    // rather than login would otherwise start without a UTF-8 locale.
    const char *envp = "TERM=screen-256color\0LANG=C.UTF-8\0";
	    err = do_execve(command[0].UTF8String, command.count, argv, envp);
	    if (err < 0) {
	        NSString *failureTitle = NSLocalizedString(@"Could not start session command", @"Session start failure alert title");
	        NSString *failureMessage = [NSString stringWithFormat:
	                                    NSLocalizedString(@"The root filesystem was mounted, but the session command could not be executed.\n\nCommand: %@\nPath: %@\nError: %@\n\nInstall the missing program, choose a root filesystem with a shell, or change Settings -> Launch Command.", @"Session start failure alert message; command, path, then error"),
	                                    commandString ?: @"",
	                                    command.firstObject ?: @"",
	                                    [AppDelegate descriptionForISHErrno:err]];
	        self.sessionFailureTitle = failureTitle;
	        self.sessionFailureMessage = failureMessage;
	        self.sessionFailureOverlayText = NSLocalizedString(@"Could not start session command.", @"Terminal overlay on session start failure");
	        os_log_error(ISHSuspendLog(),
	                     "terminal session start: FAILED at do_execve (%{public}d)",
	                     (int) err);
	        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.failed"
	                                      details:@{@"stage": @"do_execve",
	                                                @"error": @(err),
	                                                @"errorDescription": [AppDelegate descriptionForISHErrno:err],
	                                                @"command": commandString ?: @"",
	                                                @"path": command.firstObject ?: @""}];
	        return err;
    }
    self.sessionPid = current->pid;
    self.sessionStartedAt = CFAbsoluteTimeGetCurrent();
    os_log(ISHSuspendLog(),
           "terminal session start: execed pid=%{public}d cmd=%{public}@",
           self.sessionPid, commandString ?: @"");
    [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.execed"
                                  details:@{@"pid": @(self.sessionPid),
                                            @"command": commandString ?: @"",
                                            @"path": command.firstObject ?: @""}];
    if (task_start(current) < 0) {
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.start.thread-failed"
                                      details:@{@"pid": @(self.sessionPid)}];
        struct task *failed = current;
        current = NULL;
        self.sessionPid = 0;
        task_never_ran_destroy(failed);
        return _EAGAIN;
    }
    // `current` is deliberately LEFT pointing at the session here, and that is
    // not hygiene, it is a load-bearing wart: a lot of app code calls into the
    // kernel from this thread without borrowing a task first -- CurrentRoot,
    // AudioLibrary and MotePadDocumentStore all resolve AT_PWD through
    // current->fs -- and clearing it crashed them. Clearing it once, correctly,
    // took out Settings -> Appearance within a day (pty_slave_init_inode read
    // current->euid). The right fix is to give every one of those callers
    // AppDelegate's pushUsableInitTaskAsCurrent, which is a job of its own; see
    // docs/TODO.md. Nothing in the kernel may ASSUME this pointer: an external
    // caller that must not be mistaken for a task clears it for its own
    // duration instead (checkpoint_save_external).
    return 0;
}

// If the launch command (e.g. "/bin/login -f root") exits this fast, treat it as a crash rather
// than a normal short-lived command, for the purposes of loop detection below.
static const NSTimeInterval kQuickSessionExitThreshold = 2.0;
// Stop auto-restarting after this many consecutive crash-fast exits, so an incompatible root
// filesystem (e.g. a login binary that a distro's PAM stack refuses on our pty) can't wedge the
// app in a tight respawn loop that burns CPU until iOS's watchdog kills it.
static const NSInteger kMaxConsecutiveQuickSessionExits = 3;

- (void)processExited:(NSNotification *)notif {
    int pid = [notif.userInfo[@"pid"] intValue];
    if (pid != self.sessionPid)
        return;

    Terminal *exitedTerminal = self.sessionTerminal;
    // A workspace-embedded terminal closes its window when its shell exits; only the main
    // full-screen terminal relaunches the login shell.
    dispatch_block_t didEndHandler = self.workspaceSessionDidEndHandler;
    NSTimeInterval elapsed = CFAbsoluteTimeGetCurrent() - self.sessionStartedAt;
    if (elapsed < kQuickSessionExitThreshold) {
        self.consecutiveQuickSessionExits++;
    } else {
        self.consecutiveQuickSessionExits = 0;
    }
    BOOL crashLooping = didEndHandler == nil && self.consecutiveQuickSessionExits >= kMaxConsecutiveQuickSessionExits;
    [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.processExited"
                                  details:@{@"pid": @(pid),
                                            @"sceneSession": self.sceneSession.persistentIdentifier ?: @"",
                                            @"restarting": @(didEndHandler == nil && !crashLooping && !ISHGuestHalted()),
                                            @"elapsed": @(elapsed),
                                            @"consecutiveQuickExits": @(self.consecutiveQuickSessionExits)}];
    self.sessionTerminal = nil;
    self.sessionPid = 0;
    [exitedTerminal setPendingDestroyReason:@"session-process-exited"];
    [exitedTerminal destroy];
    current = NULL; // it's been freed
    if (didEndHandler != nil) {
        // Defer to the next runloop turn: the handler tears down this view controller (removing
        // it from its parent can release the last reference), so don't run it while we're still
        // executing one of its instance methods.
        dispatch_async(dispatch_get_main_queue(), didEndHandler);
        return;
    }
    if (ISHGuestHalted()) {
        // reboot/poweroff/halt: init has exited, so a new shell has nowhere to
        // run (become_new_init_child refuses). Say so instead of retrying.
        self.consecutiveQuickSessionExits = 0;
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.notRestarted.guestHalted"];
        [self _showTerminalStartupFailureOverlayWithText:NSLocalizedString(@"System halted. Quit and reopen AOK-Workstation to boot it again.", @"Terminal overlay after the guest halts")];
        return;
    }
    if (crashLooping) {
        self.consecutiveQuickSessionExits = 0;
        NSArray<NSString *> *command = UserPreferences.shared.launchCommand;
        NSString *commandString = [command componentsJoinedByString:@" "];
        [ISHDiagnosticsStore recordBreadcrumb:@"terminal.session.crashLoop.stopped"
                                      details:@{@"command": commandString ?: @""}];
        [self _showTerminalStartupFailureOverlayWithText:NSLocalizedString(@"Session command keeps exiting immediately.", @"Terminal overlay when the session command crash-loops")];
        [self showMessage:NSLocalizedString(@"Session command keeps exiting immediately", @"Alert title when the session command crash-loops")
                  subtitle:[NSString stringWithFormat:
                            NSLocalizedString(@"\"%@\" exited right away several times in a row, so AOK-Workstation stopped auto-restarting it to avoid a restart loop.\n\nThis usually means the root filesystem's login program isn't compatible with AOK-Workstation (for example, it refuses root login on this pseudo-terminal). Try changing Settings -> Launch Command to something like \"/bin/sh\", or use a different root filesystem.", @"Crash-loop alert message; %@ is the command"),
                            commandString ?: @""]];
        return;
    }
    [self startNewSession];
}


- (void)showMessage:(NSString *)message subtitle:(NSString *)subtitle {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.presentedViewController != nil)
            return;
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:message message:subtitle preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"Alert button")
                                                  style:UIAlertActionStyleDefault
                                                handler:nil]];
        [self presentViewController:alert animated:YES completion:nil];
    });
}

// Put the terminal's geometry back where the layout says it should be, and make
// hterm agree. Cheap and idempotent: the inset work short-circuits when nothing
// changed, and a resync that finds the same size is a no-op beyond one tty update.
- (void)_reestablishTerminalGeometry {
    [self _updateSafeAreaCompensation];
    [self.view layoutIfNeeded];
    [self _applyScreenPadding];
    [self _keepClearOfExtraKeys];
    [self.terminal resyncSize];
}

@end
