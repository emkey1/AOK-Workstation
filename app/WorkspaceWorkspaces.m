//
//  WorkspaceWorkspaces.m
//  AOK-Workstation
//
//  The Workspaces applet: every Workspace window and hidden session, and the Desktops.
//

#import "AppDelegate.h"
#import "SceneDelegate.h"
#import "UIApplication+OpenURL.h"
#import "UIViewController+Extras.h"
#import "UserPreferences.h"
#include "kernel/checkpoint.h"
#import "WorkspaceInternal.h"

static NSString *ISHWorkspaceSceneRoleDescriptionForScene(UISceneSession *session, UIScene *scene) API_AVAILABLE(ios(13.0));
static NSString *ISHWorkspaceSceneRoleDescriptionForScene(UISceneSession *session, UIScene *scene) {
    NSString *role = ISHWorkspaceSceneRoleDescription(session);
    if (![role isEqualToString:@"Unknown"] || scene == nil)
        return role;

    UIViewController *rootViewController = ISHWorkspaceRootViewControllerForScene(scene);
    UIViewController *topViewController = ISHWorkspaceTopViewController(rootViewController);
    if ([topViewController isKindOfClass:WorkspaceViewController.class])
        return @"Workspace";
    if ([rootViewController isKindOfClass:TerminalViewController.class] ||
            [topViewController isKindOfClass:TerminalViewController.class])
        return @"Terminal";
    return role;
}

static NSString *ISHWorkspaceSceneActivationDescription(UIScene *scene) API_AVAILABLE(ios(13.0));
static NSString *ISHWorkspaceSceneActivationDescription(UIScene *scene) {
    switch (scene.activationState) {
        case UISceneActivationStateForegroundActive:
            return NSLocalizedString(@"Foreground active", @"scene activation state");
        case UISceneActivationStateForegroundInactive:
            return NSLocalizedString(@"Foreground inactive", @"scene activation state");
        case UISceneActivationStateBackground:
            return NSLocalizedString(@"Background", @"scene activation state");
        case UISceneActivationStateUnattached:
            return NSLocalizedString(@"Unattached", @"scene activation state");
    }
}

static NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceSceneDescriptors(UIWindowScene *currentWindowScene) API_AVAILABLE(ios(13.0));
static NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceSceneDescriptors(UIWindowScene *currentWindowScene) {
    NSArray<UISceneSession *> *sessions = ISHWorkspaceSortedSceneSessions();

    NSMutableArray<NSDictionary<NSString *, id> *> *descriptors = [NSMutableArray array];
    for (UISceneSession *session in sessions) {
        UIScene *scene = ISHWorkspaceConnectedSceneForSession(session);
        if (scene == nil && ISHWorkspaceHiddenSessionIsForgotten(session))
            continue;
        NSString *role = ISHWorkspaceSceneRoleDescriptionForScene(session, scene);
        NSString *state = scene != nil ? ISHWorkspaceSceneActivationDescription(scene) : NSLocalizedString(@"Hidden", @"scene state for a hidden workspace");
        NSString *identifier = session.persistentIdentifier ?: @"";
        NSString *terminalUUID = session.stateRestorationActivity.userInfo[ISHSceneTerminalUUIDUserInfoKey];
        Terminal *terminal = terminalUUID.length > 0
            ? [Terminal terminalWithUUID:[[NSUUID alloc] initWithUUIDString:terminalUUID]]
            : nil;
        NSString *title = [NSString stringWithFormat:@"Workspace %@", ISHWorkspaceNameForSession(session)];
        NSString *detail = terminal != nil
            ? [NSString stringWithFormat:@"%@: %@", role, ISHWorkspaceTerminalDisplayName(terminal)]
            : [NSString stringWithFormat:@"%@: %@", role, state];
        [descriptors addObject:@{
            @"identifier": identifier,
            @"title": title,
            @"detail": detail ?: NSLocalizedString(@"Unknown", @"workspace scene detail fallback"),
            @"role": role ?: @"Unknown",
            @"state": state ?: NSLocalizedString(@"Unknown", @"workspace scene state fallback"),
            @"isCurrent": @(session == currentWindowScene.session),
            @"isHidden": @(scene == nil),
        }];
    }
    return descriptors;
}

@implementation WorkspaceWorkspacesToolViewController {
    UIButton *_sessionButton;
    UIButton *_saveDesktopsButton;   // tinted to say whether this arrangement is saved
    UIScrollView *_scrollView;
    UIStackView *_contentStack;
    UIStackView *_rowsStack;
    UIButton *_newWorkspaceButton;
    UIButton *_closeHiddenButton;
    NSMutableArray<UIButton *> *_trackedButtons;
    NSMutableDictionary<NSString *, UIImageView *> *_previewImageViewsByIdentifier;
    NSArray<NSDictionary<NSString *, id> *> *_sceneDescriptors;
}

- (NSDictionary<NSString *, id> *)sceneDescriptorWithIdentifier:(NSString *)identifier {
    for (NSDictionary<NSString *, id> *descriptor in _sceneDescriptors) {
        if ([descriptor[@"identifier"] isEqualToString:identifier])
            return descriptor;
    }
    return nil;
}

- (UIButton *)workspacesActionButtonWithTitle:(NSString *)title action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.contentHorizontalAlignment = UIControlContentHorizontalAlignmentCenter;
    button.titleLabel.font = [UIFont systemFontOfSize:(ISHWorkspaceUsesPhoneLayout() ? 14.0 : 16.0) weight:UIFontWeightSemibold];
    button.titleLabel.adjustsFontSizeToFitWidth = YES;
    button.titleLabel.minimumScaleFactor = 0.7;
    button.layer.cornerRadius = ISHWorkspaceUsesPhoneLayout() ? 9.0 : 12.0;
    button.layer.borderWidth = 1;
    [button setTitle:title forState:UIControlStateNormal];
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    [button.heightAnchor constraintEqualToConstant:ISHWorkspaceUsesPhoneLayout() ? 30.0 : 40.0].active = YES;
    return button;
}

- (UIButton *)workspacesIconButtonWithSymbol:(NSString *)symbol fallback:(NSString *)fallback action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    if (@available(iOS 13.0, *)) {
        [button setImage:[UIImage systemImageNamed:symbol] forState:UIControlStateNormal];
    } else {
        [button setTitle:fallback forState:UIControlStateNormal];
    }
    button.accessibilityLabel = fallback;
    button.layer.cornerRadius = 12;
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    [button.heightAnchor constraintEqualToConstant:ISHWorkspaceUsesPhoneLayout() ? 36.0 : 40.0].active = YES;
    return button;
}

- (void)saveLayoutFromApplet:(id)sender {
    (void) sender;
    [(id)self.workspaceHostViewController saveWorkspaceDesktops];
    [self refreshSaveDesktopsIndicator];
}

- (void)restoreLayoutFromApplet:(id)sender {
    (void) sender;
    [(id)self.workspaceHostViewController restoreWorkspaceDesktops];
    [self refreshSaveDesktopsIndicator];
}

// Green means "what is on screen is what is saved".
//
// Asked for because a Save that works looks exactly like a Save that does
// nothing -- which it was. The comparison is structural (how many Desktops,
// which applet on which), so moving a window does not flip it; adding a Desktop,
// opening an applet, or dragging one to another Desktop does.
- (void)refreshSaveDesktopsIndicator {
    if (_saveDesktopsButton == nil)
        return;
    BOOL saved = [(id)self.workspaceHostViewController workspaceDesktopsArrangementIsSaved];
    if (@available(iOS 13.0, *)) {
        _saveDesktopsButton.tintColor = saved ? UIColor.systemGreenColor : nil;
    }
    _saveDesktopsButton.accessibilityLabel = saved ? NSLocalizedString(@"Desktops saved", @"accessibility label for save desktops button") : NSLocalizedString(@"Save Desktops", @"accessibility label for save desktops button");
}

// Suspend/checkpoint, reachable from Workspace mode.
//
// The same menu the terminal's bar button offers on a long press, but it does
// NOT go through TerminalViewController: the session is the whole machine, not
// one window, and Workspace mode may have no terminal window open at all.
// Everything here is the public C surface in AppDelegate.h plus
// checkpoint_get_status, so this works whatever is (or is not) on screen.
- (void)sessionActionsFromApplet:(id)sender {
    UIView *sourceView = [sender isKindOfClass:UIView.class] ? (UIView *) sender : _sessionButton;
    UIViewController *presenter = (UIViewController *) self.workspaceHostViewController ?: self;
    if (presenter.presentedViewController != nil)
        return;

    struct checkpoint_status ck;
    checkpoint_get_status(&ck);
    BOOL enabled = UserPreferences.shared.shouldSuspendToDisk;

    NSString *subtitle;
    if (!enabled) {
        subtitle = NSLocalizedString(@"Suspend to Disk is off, so nothing is being saved.", @"session sheet message");
    } else if (ck.last_refusal[0] != '\0') {
        subtitle = NSLocalizedString(@"The last attempt was refused.", @"session sheet message");
    } else if (ck.saves > 0 && ck.natives_restarted != 0) {
        subtitle = [NSString stringWithFormat:
                    NSLocalizedString(@"%lu saved so far; %lu process(es) will start again rather than resume.", @"session sheet message: save count, restarted process count"),
                    ck.saves, ck.natives_restarted];
    } else if (ck.saves > 0) {
        subtitle = [NSString stringWithFormat:NSLocalizedString(@"%lu saved so far; the last held %lu processes.", @"session sheet message: save count, process count"),
                    ck.saves, ck.tasks];
    } else {
        subtitle = NSLocalizedString(@"Nothing saved yet this run.", @"session sheet message");
    }

    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Session", @"session action sheet title")
                                                         message:subtitle];

    if (enabled) {
        [sheet addActionWithTitle:NSLocalizedString(@"Save Session Now", @"session sheet action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            // The Wayland desktop and GPU programs cannot be saved: ask first.
            ISHSuspendSessionConfirmGPUThen(self, @"Save", ^(BOOL leaveOutGPU) {
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    int err = ISHSuspendSessionSaveNow(leaveOutGPU);
                    struct checkpoint_status after;
                    checkpoint_get_status(&after);
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (err == 0)
                            return;   // the confirmation is the absence of a complaint
                        UIAlertController *alert =
                            [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Session not saved", @"alert title")
                                                                message:after.last_refusal[0] != '\0'
                                                                        ? @(after.last_refusal)
                                                                        : NSLocalizedString(@"AOK-Workstation could not write the session.", @"alert message when saving the session failed")
                                                         preferredStyle:UIAlertControllerStyleAlert];
                        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button")
                                                                  style:UIAlertActionStyleCancel
                                                                handler:nil]];
                        if (presenter.presentedViewController == nil)
                            [presenter presentViewController:alert animated:YES completion:nil];
                    });
                });
            });
        }];
    } else {
        [sheet addActionWithTitle:NSLocalizedString(@"Turn On Suspend to Disk…", @"session sheet action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            [UIApplication openURL:UIApplicationOpenSettingsURLString];
        }];
    }

    // Only when there is one -- an empty "why it refused" implies something
    // went wrong when nothing did.
    if (ck.last_refusal[0] != '\0') {
        NSString *why = @(ck.last_refusal);
        [sheet addActionWithTitle:NSLocalizedString(@"Why It Was Not Saved", @"session sheet action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            UIAlertController *alert =
                [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Session not saved", @"alert title")
                                                    message:why
                                             preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button")
                                                      style:UIAlertActionStyleCancel
                                                    handler:nil]];
            if (presenter.presentedViewController == nil)
                [presenter presentViewController:alert animated:YES completion:nil];
        }];
    }

    // Confirmed rather than immediate: this one quits the app, and it sits
    // next to one that does not.
    if (enabled) {
        [sheet addActionWithTitle:NSLocalizedString(@"Suspend and Exit", @"session sheet action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            UIAlertController *confirm = [UIAlertController
                alertControllerWithTitle:NSLocalizedString(@"Suspend and exit?", @"alert title")
                                 message:NSLocalizedString(@"AOK-Workstation writes this session to disk and stops. You close it, and the next launch picks it up where you left it.", @"suspend and exit confirmation message")
                          preferredStyle:UIAlertControllerStyleAlert];
            [confirm addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Suspend and Exit", @"alert button")
                                                        style:UIAlertActionStyleDefault
                                                      handler:^(__unused UIAlertAction *go) {
                // The Wayland desktop and GPU programs cannot be saved: ask first.
                ISHSuspendSessionConfirmGPUThen(self, @"Suspend", ^(BOOL leaveOutGPU) {
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                        // Returns on success now too (566 and earlier exited
                        // here instead), so the failure alert below must be
                        // reached only when it actually failed.
                        int err = ISHSuspendSessionSuspendAndStop(leaveOutGPU);
                        if (err >= 0)
                            return;
                        struct checkpoint_status after;
                        checkpoint_get_status(&after);
                        dispatch_async(dispatch_get_main_queue(), ^{
                            UIAlertController *alert =
                                [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Session not suspended", @"alert title")
                                                                    message:after.last_refusal[0] != '\0'
                                                                            ? @(after.last_refusal)
                                                                            : NSLocalizedString(@"AOK-Workstation could not write the session.", @"alert message when suspending the session failed")
                                                             preferredStyle:UIAlertControllerStyleAlert];
                            [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button")
                                                                      style:UIAlertActionStyleCancel
                                                                    handler:nil]];
                            if (presenter.presentedViewController == nil)
                                [presenter presentViewController:alert animated:YES completion:nil];
                        });
                    });
                });
            }]];
            [confirm addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button")
                                                        style:UIAlertActionStyleCancel
                                                      handler:nil]];
            if (presenter.presentedViewController == nil)
                [presenter presentViewController:confirm animated:YES completion:nil];
        }];
    }

    [sheet addActionWithTitle:NSLocalizedString(@"What Would Be Saved", @"session sheet action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *a) {
        struct checkpoint_status now;
        checkpoint_get_status(&now);
        NSMutableString *body = [NSMutableString string];
        [body appendFormat:NSLocalizedString(@"Saves this run: %lu\n", @"session details line"), now.saves];
        if (now.saves > 0) {
            [body appendFormat:NSLocalizedString(@"Last image: %lu processes, %lu descriptors, %lu pages\n", @"session details line"),
                               now.tasks, now.fds, now.pages];
        }
        if (now.natives_restarted != 0)
            [body appendFormat:NSLocalizedString(@"Started again rather than resumed: %s\n", @"session details line"), now.natives_note];
        [body appendFormat:NSLocalizedString(@"This launch resumed a saved session: %@", @"session details line; %@ is yes or no"), now.restored ? NSLocalizedString(@"yes", @"session details value") : NSLocalizedString(@"no", @"session details value")];
        UIAlertController *alert =
            [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Session", @"alert title")
                                                message:body
                                         preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button")
                                                  style:UIAlertActionStyleCancel
                                                handler:nil]];
        if (presenter.presentedViewController == nil)
            [presenter presentViewController:alert animated:YES completion:nil];
    }];

    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button")
                        style:UIAlertActionStyleCancel
                      handler:nil];

    // An action sheet on iPad is a popover and needs somewhere to point.
    [sheet presentFromViewController:presenter sourceView:sourceView sourceRect:sourceView.bounds];
}

- (UIImage *)scenePreviewImageForDescriptor:(NSDictionary<NSString *, id> *)descriptor size:(CGSize)size {
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    UIColor *backgroundTop = [theme[@"backgroundTop"] colorWithAlphaComponent:0.94];
    UIColor *backgroundBottom = [theme[@"backgroundBottom"] colorWithAlphaComponent:0.98];
    UIColor *frameColor = [theme[@"card"] colorWithAlphaComponent:0.96];
    UIColor *titleBarColor = [theme[@"cardAlt"] colorWithAlphaComponent:0.98];
    UIColor *accentColor = theme[@"accent"];
    UIColor *accentAlt = theme[@"accentAlt"];
    BOOL current = [descriptor[@"isCurrent"] boolValue];
    NSString *role = descriptor[@"role"] ?: @"Unknown";

    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:size];
    return [renderer imageWithActions:^(UIGraphicsImageRendererContext *rendererContext) {
        CGContextRef context = rendererContext.CGContext;
        CGRect rect = CGRectMake(0, 0, size.width, size.height);
        ISHWorkspaceThemeDrawLinearGradient(context, rect, backgroundTop, backgroundBottom);

        CGRect mainFrame = CGRectInset(rect, 4, 4);
        UIBezierPath *outerPath = [UIBezierPath bezierPathWithRoundedRect:mainFrame cornerRadius:9];
        [frameColor setFill];
        [outerPath fill];

        CGRect titleBar = CGRectMake(CGRectGetMinX(mainFrame),
                                     CGRectGetMinY(mainFrame),
                                     CGRectGetWidth(mainFrame),
                                     12);
        UIBezierPath *titlePath = [UIBezierPath bezierPathWithRoundedRect:titleBar cornerRadius:9];
        [titleBarColor setFill];
        [titlePath fill];

        CGRect dotRect = CGRectMake(CGRectGetMinX(titleBar) + 5, CGRectGetMidY(titleBar) - 1.75, 3.5, 3.5);
        UIBezierPath *dotPath = [UIBezierPath bezierPathWithOvalInRect:dotRect];
        [(current ? accentColor : accentAlt) setFill];
        [dotPath fill];

        if ([role isEqualToString:@"Workspace"]) {
            NSArray<NSValue *> *cards = @[
                [NSValue valueWithCGRect:CGRectMake(CGRectGetMinX(mainFrame) + 6, CGRectGetMinY(mainFrame) + 18, 18, 11)],
                [NSValue valueWithCGRect:CGRectMake(CGRectGetMinX(mainFrame) + 9, CGRectGetMinY(mainFrame) + 33, 23, 14)],
                [NSValue valueWithCGRect:CGRectMake(CGRectGetMinX(mainFrame) + 28, CGRectGetMinY(mainFrame) + 22, 20, 17)],
            ];
            for (NSUInteger index = 0; index < cards.count; index++) {
                UIColor *fill = index == 1
                    ? [accentColor colorWithAlphaComponent:0.24]
                    : [accentAlt colorWithAlphaComponent:0.18];
                UIBezierPath *path = [UIBezierPath bezierPathWithRoundedRect:cards[index].CGRectValue cornerRadius:4];
                [fill setFill];
                [path fill];
            }
        } else {
            CGRect terminalRect = CGRectMake(CGRectGetMinX(mainFrame) + 6,
                                             CGRectGetMinY(mainFrame) + 18,
                                             CGRectGetWidth(mainFrame) - 12,
                                             CGRectGetHeight(mainFrame) - 24);
            UIBezierPath *terminalPath = [UIBezierPath bezierPathWithRoundedRect:terminalRect cornerRadius:5];
            [[UIColor colorWithWhite:0.08 alpha:0.9] setFill];
            [terminalPath fill];
            NSDictionary<NSAttributedStringKey, id> *attributes = @{
                NSFontAttributeName: [UIFont monospacedSystemFontOfSize:5.5 weight:UIFontWeightMedium],
                NSForegroundColorAttributeName: [accentColor colorWithAlphaComponent:0.82],
            };
            [@"$" drawAtPoint:CGPointMake(CGRectGetMinX(terminalRect) + 4, CGRectGetMinY(terminalRect) + 4) withAttributes:attributes];
            [@">" drawAtPoint:CGPointMake(CGRectGetMinX(terminalRect) + 12, CGRectGetMinY(terminalRect) + 10) withAttributes:attributes];
            [@"_" drawAtPoint:CGPointMake(CGRectGetMinX(terminalRect) + 8, CGRectGetMaxY(terminalRect) - 10) withAttributes:attributes];
        }
    }];
}

- (UIButton *)workspaceSceneButtonWithDescriptor:(NSDictionary<NSString *, id> *)descriptor {
    NSString *identifier = descriptor[@"identifier"] ?: NSUUID.UUID.UUIDString;
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.accessibilityIdentifier = identifier;
    button.accessibilityLabel = descriptor[@"title"];
    button.accessibilityValue = descriptor[@"detail"];
    button.contentHorizontalAlignment = UIControlContentHorizontalAlignmentFill;
    button.contentVerticalAlignment = UIControlContentVerticalAlignmentFill;
    button.layer.cornerRadius = 12;
    button.layer.borderWidth = 1;
    [button.heightAnchor constraintEqualToConstant:(ISHWorkspaceUsesPhoneLayout() ? 54.0 : 62.0)].active = YES;
    [button addTarget:self action:@selector(focusWorkspaceSceneButton:) forControlEvents:UIControlEventTouchUpInside];
    button.accessibilityHint = NSLocalizedString(@"Touch and hold for workspace options.", @"accessibility hint for a workspace scene button");
    UILongPressGestureRecognizer *longPressRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleWorkspaceSceneButtonLongPress:)];
    longPressRecognizer.minimumPressDuration = 0.35;
    longPressRecognizer.cancelsTouchesInView = YES;
    [button addGestureRecognizer:longPressRecognizer];

    UIImageView *previewView = [UIImageView new];
    previewView.translatesAutoresizingMaskIntoConstraints = NO;
    previewView.contentMode = UIViewContentModeScaleAspectFill;
    previewView.clipsToBounds = YES;
    previewView.layer.cornerRadius = 9;
    previewView.layer.borderWidth = 1;
    previewView.userInteractionEnabled = NO;
    [button addSubview:previewView];

    [NSLayoutConstraint activateConstraints:@[
        [previewView.topAnchor constraintEqualToAnchor:button.topAnchor constant:6],
        [previewView.leadingAnchor constraintEqualToAnchor:button.leadingAnchor constant:6],
        [previewView.trailingAnchor constraintEqualToAnchor:button.trailingAnchor constant:-6],
        [previewView.bottomAnchor constraintEqualToAnchor:button.bottomAnchor constant:-6],
    ]];

    _previewImageViewsByIdentifier[identifier] = previewView;
    [_trackedButtons addObject:button];
    return button;
}

// Renders the Desktop list: one row per Desktop (active one highlighted, tap to jump, remove
// when there's more than one), then a "New Desktop" button. Refreshed on every Desktop change.
- (void)rebuildSceneButtons {
    NSArray<UIView *> *existingRows = _rowsStack.arrangedSubviews.copy;
    for (UIView *view in existingRows) {
        [_rowsStack removeArrangedSubview:view];
        [view removeFromSuperview];
    }
    [_trackedButtons removeAllObjects];
    [_previewImageViewsByIdentifier removeAllObjects];

    WorkspaceViewController *host = self.workspaceHostViewController;
    NSInteger count = MAX((NSInteger)1, host.desktopCount);
    NSInteger active = host.activeDesktopIndex;
    for (NSInteger i = 0; i < count; i++) {
        [_rowsStack addArrangedSubview:[self desktopRowForIndex:i active:(i == active) removable:(count > 1)]];
    }
    [_rowsStack addArrangedSubview:[self workspacesActionButtonWithTitle:NSLocalizedString(@"New Desktop", @"Desktops tool button") action:@selector(addDesktopFromApplet:)]];

    // Size the window to the Desktop count. Deferred so it runs after the host's initial
    // placement, which would otherwise restore a stale frame.
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        [(id)weakSelf.workspaceHostViewController autosizeWorkspacesWindow];
    });
}

- (UIView *)desktopRowForIndex:(NSInteger)index active:(BOOL)active removable:(BOOL)removable {
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    UIColor *accent = theme[@"accent"] ?: UIColor.systemBlueColor;
    UIColor *muted = [(theme[@"primary"] ?: UIColor.grayColor) colorWithAlphaComponent:0.5];
    BOOL locked = [self.workspaceHostViewController isDesktopLockedAtIndex:index];
    NSString *name = [self.workspaceHostViewController nameForDesktopAtIndex:index];

    UIStackView *row = [UIStackView new];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 6;
    row.alignment = UIStackViewAlignmentFill;

    // Lock / unlock toggle, left of the card. A locked Desktop can't be removed.
    UIButton *lock = [UIButton buttonWithType:UIButtonTypeSystem];
    lock.translatesAutoresizingMaskIntoConstraints = NO;
    lock.tag = index;
    if (@available(iOS 13.0, *)) {
        UIImageSymbolConfiguration *config =
            [UIImageSymbolConfiguration configurationWithPointSize:13.0 weight:UIImageSymbolWeightSemibold];
        [lock setImage:[UIImage systemImageNamed:(locked ? @"lock.fill" : @"lock.open")
                               withConfiguration:config]
              forState:UIControlStateNormal];
    } else {
        [lock setTitle:(locked ? @"🔒" : @"🔓") forState:UIControlStateNormal];
    }
    lock.tintColor = locked ? accent : muted;
    // The first Desktop is permanently protected, so its lock shows closed and isn't toggleable.
    lock.enabled = (index != 0);
    lock.accessibilityLabel = (index == 0)
        ? [NSString stringWithFormat:NSLocalizedString(@"%@ is protected", @"accessibility label for the lock of the first desktop; %@ is the desktop name"), name]
        : [NSString stringWithFormat:locked ? NSLocalizedString(@"Unlock %@", @"accessibility label to unlock a desktop; %@ is the desktop name")
                                            : NSLocalizedString(@"Lock %@", @"accessibility label to lock a desktop; %@ is the desktop name"), name];
    [lock setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [lock.widthAnchor constraintEqualToConstant:28.0].active = YES;
    [lock addTarget:self action:@selector(toggleLockFromApplet:) forControlEvents:UIControlEventTouchUpInside];
    [row addArrangedSubview:lock];

    UIButton *jump = [UIButton buttonWithType:UIButtonTypeSystem];
    jump.translatesAutoresizingMaskIntoConstraints = NO;
    jump.tag = index;
    jump.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    jump.contentEdgeInsets = UIEdgeInsetsMake(4, 12, 4, 12);
    jump.titleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceThemeFontSize(UIFontTextStyleSubheadline)
                                             weight:active ? UIFontWeightSemibold : UIFontWeightRegular];
    jump.layer.cornerRadius = 10;
    jump.layer.borderWidth = 1;
    // The active Desktop reads by its accent BORDER and its fill; its label is
    // measured against that fill. Drawing the label in the accent over a paler
    // wash of the same accent was 3.69:1 on Aurora -- the same hue twice, which
    // is the one pairing that cannot work whatever the palette.
    UIColor *activeFill = ISHWorkspaceThemeWashOverColor(accent, 0.22,
                                                         theme[@"card"] ?: UIColor.whiteColor);
    jump.layer.borderColor = (active ? accent
                                     : (theme[@"stroke"] ?: [UIColor colorWithWhite:0.5 alpha:0.35])).CGColor;
    jump.backgroundColor = active ? activeFill : nil;
    [jump setTitle:name forState:UIControlStateNormal];
    jump.titleLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [jump setTitleColor:(active ? ISHWorkspaceThemeOnSurfaceColor(activeFill, 4.5)
                                : (theme[@"primary"] ?: UIColor.darkTextColor))
               forState:UIControlStateNormal];
    if (active) {
        jump.accessibilityTraits |= UIAccessibilityTraitSelected;
    } else {
        jump.accessibilityTraits &= ~UIAccessibilityTraitSelected;
    }
    [jump.heightAnchor constraintEqualToConstant:ISHWorkspaceUsesPhoneLayout() ? 30.0 : 38.0].active = YES;
    [jump addTarget:self action:@selector(jumpToDesktopFromApplet:) forControlEvents:UIControlEventTouchUpInside];
    // Touch and hold (click and hold on a Mac) to rename it. The press only begins
    // the gesture; a plain tap still jumps.
    [jump addGestureRecognizer:[[UILongPressGestureRecognizer alloc] initWithTarget:self
                                                                            action:@selector(renameDesktopFromApplet:)]];
    __weak typeof(self) weakSelf = self;
    jump.accessibilityCustomActions = @[
        [[UIAccessibilityCustomAction alloc] initWithName:NSLocalizedString(@"Rename", @"accessibility action to rename a desktop")
                                            actionHandler:^BOOL(__unused UIAccessibilityCustomAction *action) {
            [weakSelf presentRenameForDesktopAtIndex:index];
            return YES;
        }]];
    [row addArrangedSubview:jump];

    // The delete x is hidden entirely while the Desktop is locked; unlock to remove it.
    if (removable && !locked) {
        UIButton *remove = [UIButton buttonWithType:UIButtonTypeSystem];
        remove.translatesAutoresizingMaskIntoConstraints = NO;
        remove.tag = index;
        if (@available(iOS 13.0, *)) {
            UIImageSymbolConfiguration *config =
                [UIImageSymbolConfiguration configurationWithPointSize:11.0 weight:UIImageSymbolWeightSemibold];
            [remove setImage:[UIImage systemImageNamed:@"xmark" withConfiguration:config]
                    forState:UIControlStateNormal];
        } else {
            [remove setTitle:@"x" forState:UIControlStateNormal];
        }
        remove.tintColor = UIColor.systemRedColor;
        remove.accessibilityLabel = [NSString stringWithFormat:NSLocalizedString(@"Remove %@", @"accessibility label for removing a desktop; %@ is the desktop name"), name];
        [remove setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [remove.widthAnchor constraintEqualToConstant:28.0].active = YES;
        [remove addTarget:self action:@selector(removeDesktopFromApplet:) forControlEvents:UIControlEventTouchUpInside];
        [row addArrangedSubview:remove];
    }
    return row;
}

- (void)jumpToDesktopFromApplet:(UIButton *)sender {
    [self.workspaceHostViewController switchToDesktopIndex:sender.tag];
}

- (void)renameDesktopFromApplet:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    [self presentRenameForDesktopAtIndex:recognizer.view.tag];
}

- (void)presentRenameForDesktopAtIndex:(NSInteger)index {
    WorkspaceViewController *host = self.workspaceHostViewController;
    if (host == nil || index < 0 || index >= host.desktopCount)
        return;
    NSString *positional = [NSString stringWithFormat:NSLocalizedString(@"Desktop %ld", @"default desktop name with number"), (long)(index + 1)];
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Rename Desktop", @"alert title")
                                            message:[NSString stringWithFormat:NSLocalizedString(@"Leave it empty to go back to \"%@\".", @"rename desktop alert message; %@ is the default desktop name"), positional]
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.text = [host customNameForDesktopAtIndex:index];
        textField.placeholder = positional;
        textField.autocapitalizationType = UITextAutocapitalizationTypeWords;
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
        textField.returnKeyType = UIReturnKeyDone;
    }];
    __weak UIAlertController *weakAlert = alert;
    UIAlertAction *save = [UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button")
                                                   style:UIAlertActionStyleDefault
                                                 handler:^(__unused UIAlertAction *action) {
        [host setName:weakAlert.textFields.firstObject.text ?: @"" forDesktopAtIndex:index];
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:save];
    alert.preferredAction = save;
    [host presentViewController:alert animated:YES completion:nil];
}

- (void)addDesktopFromApplet:(id)sender {
    (void) sender;
    [self.workspaceHostViewController createNewDesktop];
}

- (void)removeDesktopFromApplet:(UIButton *)sender {
    [self.workspaceHostViewController removeDesktopAtIndex:sender.tag];
}

- (void)toggleLockFromApplet:(UIButton *)sender {
    [self.workspaceHostViewController toggleDesktopLockAtIndex:sender.tag];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Desktops", @"Desktops tool title");
    _trackedButtons = [NSMutableArray array];
    _previewImageViewsByIdentifier = [NSMutableDictionary dictionary];

    _scrollView = [UIScrollView new];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _scrollView.alwaysBounceVertical = YES;
    [self.toolContentView addSubview:_scrollView];

    _contentStack = [UIStackView new];
    _contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    _contentStack.axis = UILayoutConstraintAxisVertical;
    _contentStack.spacing = 0;
    [_scrollView addSubview:_contentStack];

    UIView *listCard = [self workspaceThemeCardView];
    _rowsStack = [UIStackView new];
    _rowsStack.translatesAutoresizingMaskIntoConstraints = NO;
    _rowsStack.axis = UILayoutConstraintAxisVertical;
    _rowsStack.spacing = 6;
    [listCard addSubview:_rowsStack];

    if (!ISHWorkspaceUsesModernStyle()) {
        _newWorkspaceButton = [self workspacesActionButtonWithTitle:NSLocalizedString(@"New Workspace", @"Desktops tool button") action:@selector(openNewWorkspaceFromApplet:)];
        _newWorkspaceButton.accessibilityHint = NSLocalizedString(@"Opens another Workspace window.", @"Accessibility hint for the Desktops tool's New Workspace button");
        [_contentStack addArrangedSubview:_newWorkspaceButton];
        _closeHiddenButton = [self workspacesActionButtonWithTitle:NSLocalizedString(@"Close Hidden Windows", @"Desktops tool button") action:@selector(confirmCloseHiddenWindows:)];
        _closeHiddenButton.accessibilityHint = NSLocalizedString(@"Closes the Workspace windows iPadOS is keeping in the background.", @"Accessibility hint for the Desktops tool's Close Hidden Windows button");
        [_contentStack addArrangedSubview:_closeHiddenButton];
        _sessionButton = [self workspacesIconButtonWithSymbol:@"arrow.down.doc"
                                                     fallback:NSLocalizedString(@"Session", @"Desktops tool session button label")
                                                       action:@selector(sessionActionsFromApplet:)];
        _sessionButton.accessibilityHint = NSLocalizedString(@"Saves the session now, or suspends AOK-Workstation and exits.", @"Accessibility hint for the Desktops tool's Session button");
        [_contentStack addArrangedSubview:_sessionButton];
    } else {
        // Modern folds the Layout Manager into this applet as two icons.
        UIStackView *layoutRow = [UIStackView new];
        layoutRow.axis = UILayoutConstraintAxisHorizontal;
        layoutRow.distribution = UIStackViewDistributionFillEqually;
        layoutRow.spacing = 6;
        _saveDesktopsButton = [self workspacesIconButtonWithSymbol:@"square.and.arrow.down"
                                                          fallback:NSLocalizedString(@"Save", @"Desktops tool save button label")
                                                            action:@selector(saveLayoutFromApplet:)];
        _saveDesktopsButton.accessibilityHint = NSLocalizedString(@"Saves the current workspace layout.", @"Accessibility hint for save workspace layout button");
        [layoutRow addArrangedSubview:_saveDesktopsButton];
        UIButton *restoreButton = [self workspacesIconButtonWithSymbol:@"arrow.clockwise" fallback:NSLocalizedString(@"Restore", @"Desktops tool restore button label") action:@selector(restoreLayoutFromApplet:)];
        restoreButton.accessibilityHint = NSLocalizedString(@"Restores the saved workspace layout.", @"Accessibility hint for restore workspace layout button");
        [layoutRow addArrangedSubview:restoreButton];
        // In the row, as asked. The SAME symbol the shell-mode terminal uses for
        // its session control (arrow.down.doc, TerminalViewController's save
        // button), so the two modes say "session" the same way.
        //
        // I had kept it on its own row on the argument that this row's "Save"
        // means the window arrangement while this one writes the running machine
        // to disk, and that sitting them together would blur it. Overruled: the
        // three are what you reach for in the same breath, and a control you
        // have to hunt for is worse than one you might misread once.
        _sessionButton = [self workspacesIconButtonWithSymbol:@"arrow.down.doc"
                                                     fallback:NSLocalizedString(@"Session", @"Desktops tool session button label")
                                                       action:@selector(sessionActionsFromApplet:)];
        _sessionButton.accessibilityHint = NSLocalizedString(@"Saves the session now, or suspends AOK-Workstation and exits.", @"Accessibility hint for the Desktops tool's Session button");
        [layoutRow addArrangedSubview:_sessionButton];
        [_contentStack addArrangedSubview:layoutRow];
    }
    CGFloat listInset = ISHWorkspaceUsesPhoneLayout() ? 6.0 : 8.0;
    [NSLayoutConstraint activateConstraints:@[
        [_rowsStack.topAnchor constraintEqualToAnchor:listCard.topAnchor constant:listInset],
        [_rowsStack.leadingAnchor constraintEqualToAnchor:listCard.leadingAnchor constant:listInset],
        [_rowsStack.trailingAnchor constraintEqualToAnchor:listCard.trailingAnchor constant:-listInset],
        [_rowsStack.bottomAnchor constraintEqualToAnchor:listCard.bottomAnchor constant:-listInset],
    ]];

    [_contentStack addArrangedSubview:listCard];
    [NSLayoutConstraint activateConstraints:@[
        [_scrollView.topAnchor constraintEqualToAnchor:self.toolContentView.topAnchor],
        [_scrollView.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor],
        [_scrollView.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor],
        [_scrollView.bottomAnchor constraintEqualToAnchor:self.toolContentView.bottomAnchor],

        [_contentStack.topAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.topAnchor constant:6],
        [_contentStack.leadingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.leadingAnchor constant:6],
        [_contentStack.trailingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.trailingAnchor constant:-6],
        [_contentStack.bottomAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.bottomAnchor constant:-6],
        [_contentStack.widthAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.widthAnchor constant:-12],
    ]];

    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(refreshWorkspaceScenesNotification:)
                                               name:UIApplicationDidBecomeActiveNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(refreshWorkspaceScenesNotification:)
                                               name:TerminalRegistryDidChangeNotification
                                             object:nil];
    if (@available(iOS 13.0, *)) {
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(refreshWorkspaceScenesNotification:)
                                                   name:UISceneDidActivateNotification
                                                 object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(refreshWorkspaceScenesNotification:)
                                                   name:UISceneDidDisconnectNotification
                                                 object:nil];
    }
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(desktopsDidChangeNotification:)
                                               name:ISHWorkspaceDesktopsDidChangeNotification
                                             object:nil];

    [self refreshWorkspaceScenes];
    [self refreshSaveDesktopsIndicator];
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshWorkspaceScenes];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _rowsStack.spacing = ISHWorkspaceDensityValue(4, 6);
}

- (void)desktopsDidChangeNotification:(__unused NSNotification *)notification {
    [self rebuildSceneButtons];
    [self refreshSaveDesktopsIndicator];
}

- (void)refreshWorkspaceScenesNotification:(__unused NSNotification *)notification {
    [self refreshWorkspaceScenes];
}

- (void)refreshWorkspaceScenes {
    if (@available(iOS 13.0, *)) {
        _sceneDescriptors = ISHWorkspaceSceneDescriptors(self.workspaceHostViewController.view.window.windowScene);
    } else {
        _sceneDescriptors = @[];
    }
    [self rebuildSceneButtons];
    [self workspaceApplyTheme];
}

- (void)focusWorkspaceSceneButton:(UIButton *)sender {
    if (@available(iOS 13.0, *)) {
    } else {
        return;
    }
    [self.workspaceHostViewController focusSceneWithPersistentIdentifier:sender.accessibilityIdentifier];
}

- (void)handleWorkspaceSceneButtonLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan || ![recognizer.view isKindOfClass:UIButton.class])
        return;
    [self presentWorkspaceSceneMenuForButton:(UIButton *) recognizer.view];
}

- (void)presentWorkspaceSceneMenuForButton:(UIButton *)sender {
    if (@available(iOS 13.0, *)) {
    } else {
        return;
    }
    NSDictionary<NSString *, id> *descriptor = [self sceneDescriptorWithIdentifier:sender.accessibilityIdentifier];
    NSString *title = descriptor[@"title"] ?: NSLocalizedString(@"Workspace", @"workspace scene sheet title fallback");
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:title
                                                                   message:descriptor[@"detail"]
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Focus Workspace", @"workspace scene sheet action") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        [self.workspaceHostViewController focusSceneWithPersistentIdentifier:sender.accessibilityIdentifier];
    }]];
    UIAlertAction *closeAction = [UIAlertAction actionWithTitle:NSLocalizedString(@"Close Workspace", @"workspace scene sheet action") style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
            [self confirmCloseWorkspaceWithIdentifier:sender.accessibilityIdentifier title:title];
    }];
    closeAction.enabled = ![title isEqualToString:@"Workspace One"];
    [sheet addAction:closeAction];
    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil]];
    UIPopoverPresentationController *popover = sheet.popoverPresentationController;
    if (popover != nil) {
        popover.sourceView = sender;
        popover.sourceRect = sender.bounds;
    }
    [self presentViewController:sheet animated:YES completion:nil];
}

- (void)openNewWorkspaceFromApplet:(id)sender {
    (void) sender;
    [self.workspaceHostViewController openNewWorkspaceWindow:nil];
}

- (void)confirmCloseHiddenWindows:(id)sender {
    (void) sender;
    if (@available(iOS 13.0, *)) {
        NSArray<UISceneSession *> *sessions = [self.workspaceHostViewController hiddenWorkspaceSceneSessions];
        if (sessions.count == 0) {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"No Hidden Windows", @"alert title")
                                                                           message:NSLocalizedString(@"There are no hidden Workspace windows to close.", @"alert message")
                                                                    preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
            [self presentViewController:alert animated:YES completion:nil];
            return;
        }
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Close Hidden Windows?", @"alert title")
                                                                       message:[NSString stringWithFormat:sessions.count == 1 ? NSLocalizedString(@"This will close %lu hidden Workspace window.", @"close hidden windows message, one window") : NSLocalizedString(@"This will close %lu hidden Workspace windows.", @"close hidden windows message, window count"), (unsigned long) sessions.count]
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Close Hidden", @"alert button") style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
            [self.workspaceHostViewController closeHiddenWorkspaceWindows:nil];
            [self refreshWorkspaceScenes];
        }]];
        [self presentViewController:alert animated:YES completion:nil];
        return;
    }
}

- (void)confirmCloseWorkspaceWithIdentifier:(NSString *)identifier title:(NSString *)title {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:NSLocalizedString(@"Close %@?", @"alert title; %@ is a workspace name"), title ?: NSLocalizedString(@"Workspace", @"workspace name fallback")]
                                                                   message:NSLocalizedString(@"This closes that Workspace window. Running terminals in that Workspace may be detached or closed with the scene.", @"close workspace alert message")
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Close Workspace", @"alert button") style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
        [self.workspaceHostViewController closeSceneWithPersistentIdentifier:identifier title:NSLocalizedString(@"Unable to close workspace", @"error alert title")];
        [self refreshWorkspaceScenes];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    _newWorkspaceButton.backgroundColor = [theme[@"cardAlt"] colorWithAlphaComponent:0.94];
    _newWorkspaceButton.layer.borderColor = theme[@"stroke"].CGColor;
    [_newWorkspaceButton setTitleColor:theme[@"primary"] forState:UIControlStateNormal];
    _closeHiddenButton.backgroundColor = [theme[@"cardAlt"] colorWithAlphaComponent:0.94];
    _closeHiddenButton.layer.borderColor = theme[@"stroke"].CGColor;
    [_closeHiddenButton setTitleColor:theme[@"primary"] forState:UIControlStateNormal];
    for (NSDictionary<NSString *, id> *descriptor in _sceneDescriptors) {
        NSString *identifier = descriptor[@"identifier"];
        UIButton *button = nil;
        for (UIButton *candidate in _trackedButtons) {
            if ([candidate.accessibilityIdentifier isEqualToString:identifier]) {
                button = candidate;
                break;
            }
        }
        if (button == nil)
            continue;
        BOOL current = [descriptor[@"isCurrent"] boolValue];
        if (current) {
            button.accessibilityTraits |= UIAccessibilityTraitSelected;
        } else {
            button.accessibilityTraits &= ~UIAccessibilityTraitSelected;
        }
        button.backgroundColor = current
            ? [theme[@"accent"] colorWithAlphaComponent:0.16]
            : [theme[@"cardAlt"] colorWithAlphaComponent:0.94];
        button.layer.borderColor = (current ? theme[@"accentAlt"] : theme[@"stroke"]).CGColor;
        UIImageView *previewView = _previewImageViewsByIdentifier[identifier];
        CGSize previewSize = previewView.bounds.size;
        if (previewSize.width < 24 || previewSize.height < 24)
            previewSize = ISHWorkspaceUsesPhoneLayout() ? CGSizeMake(92, 42) : CGSizeMake(106, 50);
        previewView.image =
            [self scenePreviewImageForDescriptor:descriptor size:previewSize];
        previewView.layer.borderColor =
            (current ? theme[@"accentAlt"] : theme[@"stroke"]).CGColor;
    }
}

@end
