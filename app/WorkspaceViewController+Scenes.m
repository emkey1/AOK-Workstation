//
//  WorkspaceViewController+Scenes.m
//  AOK-Workstation
//
//  The Workspace's scenes: the app's other windows (terminals, Wayland,
//  Workspaces), finding, focusing, opening and closing them.
//

#import "DisplayViewController.h"
#import "SceneDelegate.h"
#import "WorkspaceInternal.h"

NSString *ISHWorkspaceSceneRoleDescription(UISceneSession *session) {
    NSString *activityType = session.stateRestorationActivity.activityType;
    if ([activityType isEqualToString:ISHSceneActivityTypeWorkspace])
        return @"Workspace";
    if ([activityType isEqualToString:ISHSceneActivityTypeTerminal] ||
        [activityType isEqualToString:@"app.ish.scene"]) {
        return @"Terminal";
    }
    return @"Unknown";
}

UIViewController *ISHWorkspaceRootViewControllerForScene(UIScene *scene) {
    if (![scene isKindOfClass:UIWindowScene.class])
        return nil;
    for (UIWindow *window in ((UIWindowScene *) scene).windows) {
        if (window.rootViewController != nil)
            return window.rootViewController;
    }
    return nil;
}

UIViewController *ISHWorkspaceTopViewController(UIViewController *viewController) {
    if ([viewController isKindOfClass:UINavigationController.class])
        return ((UINavigationController *) viewController).topViewController;
    return viewController;
}

static NSString *ISHWorkspaceOrdinalName(NSUInteger index) {
    static NSArray<NSString *> *names;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        names = @[@"One", @"Two", @"Three", @"Four", @"Five", @"Six", @"Seven", @"Eight", @"Nine", @"Ten"];
    });
    if (index < names.count)
        return names[index];
    return [NSString stringWithFormat:@"%lu", (unsigned long) index + 1];
}

NSArray<UISceneSession *> *ISHWorkspaceSortedSceneSessions(void) {
    NSMutableDictionary<NSString *, UISceneSession *> *sessionsByIdentifier = [NSMutableDictionary dictionary];
    for (UISceneSession *session in UIApplication.sharedApplication.openSessions) {
        NSString *identifier = session.persistentIdentifier ?: @"";
        if (identifier.length > 0)
            sessionsByIdentifier[identifier] = session;
    }
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        UISceneSession *session = scene.session;
        NSString *identifier = session.persistentIdentifier ?: @"";
        if (identifier.length > 0)
            sessionsByIdentifier[identifier] = session;
    }
    return [sessionsByIdentifier.allValues sortedArrayUsingComparator:^NSComparisonResult(UISceneSession *left, UISceneSession *right) {
        NSString *leftIdentifier = left.persistentIdentifier ?: @"";
        NSString *rightIdentifier = right.persistentIdentifier ?: @"";
        return [leftIdentifier compare:rightIdentifier];
    }];
}

static UISceneSession *ISHWorkspaceSceneSessionWithPersistentIdentifier(NSString *identifier) API_AVAILABLE(ios(13.0));
static UISceneSession *ISHWorkspaceSceneSessionWithPersistentIdentifier(NSString *identifier) {
    if (identifier.length == 0)
        return nil;
    for (UISceneSession *session in ISHWorkspaceSortedSceneSessions()) {
        if ([session.persistentIdentifier isEqualToString:identifier])
            return session;
    }
    return nil;
}

NSString *ISHWorkspaceNameForSession(UISceneSession *session) {
    NSArray<UISceneSession *> *sessions = ISHWorkspaceSortedSceneSessions();
    NSUInteger index = [sessions indexOfObject:session];
    if (index == NSNotFound)
        index = 0;
    return ISHWorkspaceOrdinalName(index);
}

UIScene *ISHWorkspaceConnectedSceneForSession(UISceneSession *session) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (scene.session == session)
            return scene;
    }
    return nil;
}

static NSMutableSet<NSString *> *ISHWorkspaceForgottenHiddenSessionIdentifiers(void) {
    NSArray<NSString *> *stored = [NSUserDefaults.standardUserDefaults arrayForKey:ISHWorkspaceForgottenHiddenSessionsDefaultsKey];
    return stored != nil ? [NSMutableSet setWithArray:stored] : [NSMutableSet set];
}

BOOL ISHWorkspaceHiddenSessionIsForgotten(UISceneSession *session) {
    NSString *identifier = session.persistentIdentifier;
    return identifier.length > 0 && [ISHWorkspaceForgottenHiddenSessionIdentifiers() containsObject:identifier];
}

static void ISHWorkspaceForgetHiddenSession(UISceneSession *session) API_AVAILABLE(ios(13.0));
static void ISHWorkspaceForgetHiddenSession(UISceneSession *session) {
    NSString *identifier = session.persistentIdentifier;
    if (identifier.length == 0)
        return;
    NSMutableSet<NSString *> *identifiers = ISHWorkspaceForgottenHiddenSessionIdentifiers();
    [identifiers addObject:identifier];
    [NSUserDefaults.standardUserDefaults setObject:identifiers.allObjects forKey:ISHWorkspaceForgottenHiddenSessionsDefaultsKey];
}

@implementation WorkspaceViewController (Scenes)

- (UISceneSession *)sceneSessionHostingTerminalUUID:(NSUUID *)terminalUUID {
    NSString *terminalUUIDString = terminalUUID.UUIDString;
    if (terminalUUIDString.length == 0)
        return nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        // Prefer the scene's live root/top view controller: stateRestorationActivity
        // is only populated lazily (e.g. on backgrounding), so a scene that has been
        // foreground the whole time -- such as one opened directly in terminal mode --
        // can have a stale or nil restoration activity even while it's actively hosting
        // the terminal we're looking for.
        UIViewController *rootViewController = ISHWorkspaceRootViewControllerForScene(scene);
        UIViewController *topViewController = ISHWorkspaceTopViewController(rootViewController);
        TerminalViewController *terminalViewController = nil;
        if ([topViewController isKindOfClass:TerminalViewController.class]) {
            terminalViewController = (TerminalViewController *) topViewController;
        } else if ([rootViewController isKindOfClass:TerminalViewController.class]) {
            terminalViewController = (TerminalViewController *) rootViewController;
        }
        if ([terminalViewController.sessionTerminalUUID isEqual:terminalUUID])
            return scene.session;

        NSString *sceneTerminalUUID = scene.session.stateRestorationActivity.userInfo[ISHSceneTerminalUUIDUserInfoKey];
        if ([sceneTerminalUUID isEqualToString:terminalUUIDString])
            return scene.session;
    }
    return nil;
}

- (BOOL)focusSceneSession:(UISceneSession *)sceneSession title:(NSString *)title {
    if (sceneSession == nil)
        return NO;
    [self.view.window endEditing:YES];
    [UIApplication.sharedApplication requestSceneSessionActivation:sceneSession
                                                     userActivity:nil
                                                          options:nil
                                                     errorHandler:^(NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentSceneActivationError:error title:title];
        });
    }];
    return YES;
}

- (void)focusSceneWithPersistentIdentifier:(NSString *)identifier {
    if (@available(iOS 13.0, *)) {
        [self.view.window endEditing:YES];
        if (identifier.length == 0) {
            [self presentSceneActivationError:nil title:NSLocalizedString(@"Unable to focus window", @"error alert title")];
            return;
        }
        UISceneSession *targetSession = ISHWorkspaceSceneSessionWithPersistentIdentifier(identifier);
        if (targetSession == nil) {
            [self presentSceneActivationError:nil title:NSLocalizedString(@"Unable to focus window", @"error alert title")];
            return;
        }
        [UIApplication.sharedApplication requestSceneSessionActivation:targetSession
                                                         userActivity:nil
                                                              options:nil
                                                         errorHandler:^(NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self presentSceneActivationError:error title:NSLocalizedString(@"Unable to focus window", @"error alert title")];
            });
        }];
    } else {
        return;
    }
}

- (void)closeSceneWithPersistentIdentifier:(NSString *)identifier title:(NSString *)title {
    if (@available(iOS 13.0, *)) {
        UISceneSession *targetSession = ISHWorkspaceSceneSessionWithPersistentIdentifier(identifier);
        if (targetSession == nil) {
            [self presentSceneActivationError:nil title:NSLocalizedString(@"Unable to close workspace", @"error alert title")];
            return;
        }
        if (ISHWorkspaceConnectedSceneForSession(targetSession) == nil) {
            ISHWorkspaceForgetHiddenSession(targetSession);
            return;
        }
        [UIApplication.sharedApplication requestSceneSessionDestruction:targetSession
                                                                options:nil
                                                           errorHandler:^(NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self presentSceneActivationError:error title:title ?: NSLocalizedString(@"Unable to close workspace", @"error alert title")];
            });
        }];
    } else {
        [self presentSceneActivationError:nil title:NSLocalizedString(@"Unable to close workspace", @"error alert title")];
        return;
    }
}

- (NSArray<UISceneSession *> *)hiddenWorkspaceSceneSessions {
    if (@available(iOS 13.0, *)) {
        NSMutableArray<UISceneSession *> *sessions = [NSMutableArray array];
        for (UISceneSession *session in UIApplication.sharedApplication.openSessions) {
            if (![ISHWorkspaceSceneRoleDescription(session) isEqualToString:@"Workspace"])
                continue;
            if (ISHWorkspaceConnectedSceneForSession(session) != nil)
                continue;
            if (ISHWorkspaceHiddenSessionIsForgotten(session))
                continue;
            [sessions addObject:session];
        }
        return sessions;
    } else {
        return @[];
    }
}

// The Wayland windows hand their session over (parked, not ended) and close;
// the full-screen display takes the session over, or starts one. This
// Workspace stays alive, to come back to -- and so does the Wayland Desktop,
// which takes the session back when the Workspace is shown again.
- (void)showWaylandFullScreen {
    for (UIView *view in [self.desktopWindows copy]) {
        if (![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
            continue;
        ISHWorkspaceContainedWindowView *windowView = (ISHWorkspaceContainedWindowView *) view;
        UIViewController *content = [self contentViewControllerForDesktopWindow:windowView];
        if (![content isKindOfClass:DisplayViewController.class])
            continue;
        [(DisplayViewController *) content parkSession];
        if (windowView.fillsDesktop)
            continue;
        if (windowView.closeHandler != nil)
            windowView.closeHandler();
    }
    ISHWindowShowWaylandDisplay(self.view.window);
}

- (void)closeHiddenWorkspaceWindows:(id)sender {
    (void) sender;
    if (@available(iOS 13.0, *)) {
        NSArray<UISceneSession *> *sessions = [self hiddenWorkspaceSceneSessions];
        if (sessions.count == 0) {
            [self presentSceneActivationError:nil title:NSLocalizedString(@"No hidden workspace windows", @"error alert title")];
            return;
        }
        for (UISceneSession *session in sessions) {
            ISHWorkspaceForgetHiddenSession(session);
            [UIApplication.sharedApplication requestSceneSessionDestruction:session
                                                                    options:nil
                                                               errorHandler:^(__unused NSError *error) {
            }];
        }
    } else {
        [self presentSceneActivationError:nil title:NSLocalizedString(@"Unable to close workspace", @"error alert title")];
    }
}

- (void)focusExistingSceneFromButton:(UIButton *)sender {
    if (@available(iOS 13.0, *)) {
        [self focusSceneWithPersistentIdentifier:sender.accessibilityIdentifier];
    } else {
        [self presentSceneActivationError:nil title:NSLocalizedString(@"Unable to focus window", @"error alert title")];
    }
}

- (void)openExistingTerminalHereWithUUID:(NSUUID *)terminalUUID {
    Terminal *terminal = [Terminal terminalWithUUID:terminalUUID];
    if (terminal == nil) {
        [self presentSceneActivationError:nil];
        return;
    }
    if (@available(iOS 13.0, *)) {
        UISceneSession *existingSession = [self sceneSessionHostingTerminalUUID:terminalUUID];
        UISceneSession *currentSession = self.view.window.windowScene.session;
        if (existingSession != nil && existingSession != currentSession) {
            [self focusSceneSession:existingSession title:NSLocalizedString(@"Unable to focus terminal window", @"error alert title")];
            return;
        }
    }
    ISHWorkspaceContainedWindowView *containedWindow = [self desktopWindowHostingTerminalUUID:terminalUUID];
    if (containedWindow != nil) {
        [self focusDesktopWindow:containedWindow];
        return;
    }
    if (terminal.webView.superview != nil) {
        [self presentSceneActivationError:nil title:NSLocalizedString(@"Terminal already open in another window", @"error alert title")];
        return;
    }

    TerminalViewController *terminalViewController = [self createDesktopTerminalViewController];
    if (terminalViewController == nil) {
        [self presentSceneActivationError:nil];
        return;
    }
    [self openDesktopTerminalWindowWithTitle:ISHWorkspaceTerminalDisplayName(terminal)
                      terminalViewController:terminalViewController];
    [terminalViewController reconnectSessionFromTerminalUUID:terminalUUID];
    [self refreshDockButtons];
}

- (void)openNewWorkspaceWindow:(id)sender {
    if (!ISHWorkspaceSupportsSceneWindows()) {
        [self presentSceneActivationError:nil title:NSLocalizedString(@"Workspace windows are unavailable on this device", @"error alert title")];
        return;
    }
    [self requestSceneWithActivityType:ISHSceneActivityTypeWorkspace
                               title:NSLocalizedString(@"Unable to open workspace", @"error alert title")
                            userInfo:nil];
}

- (void)requestSceneWithActivityType:(NSString *)activityType
                               title:(NSString *)title
                            userInfo:(NSDictionary<NSString *, id> *)userInfo {
    if (@available(iOS 13.0, *)) {
        [self.view.window endEditing:YES];
        NSUserActivity *activity = [[NSUserActivity alloc] initWithActivityType:activityType];
        if (userInfo.count > 0)
            activity.userInfo = userInfo;
        [UIApplication.sharedApplication requestSceneSessionActivation:nil
                                                         userActivity:activity
                                                              options:nil
                                                         errorHandler:^(NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self presentSceneActivationError:error title:title];
            });
        }];
        return;
    }

    [self presentSceneActivationError:nil title:title];
}

- (void)presentSceneActivationError:(NSError *)error {
    [self presentSceneActivationError:error title:NSLocalizedString(@"Unable to open terminal", @"error alert title")];
}

- (void)presentSceneActivationError:(NSError *)error title:(NSString *)title {
    NSString *message = NSLocalizedString(@"This device cannot open a separate terminal scene right now.", @"error alert message");
    if (error.localizedDescription.length > 0) {
        message = error.localizedDescription;
    }
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:title
                                            message:message
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
