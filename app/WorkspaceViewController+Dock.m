//
//  WorkspaceViewController+Dock.m
//  AOK-Workstation
//
//  The dock and the utility windows: the dock's tiles and menus, opening and
//  focusing tools from it, and where the dock, the Launcher and the Workspaces
//  window are placed and remembered.
//

#import "AboutViewController.h"
#import "ISHButtonInsets.h"
#import "Roots.h"
#import "UIViewController+Extras.h"
#import "UserPreferences.h"
#import "WorkspaceInternal.h"

@implementation WorkspaceViewController (Dock)

- (UILabel *)workspaceLabelWithTextStyle:(UIFontTextStyle)textStyle monospaced:(BOOL)monospaced {
    UILabel *label = [UILabel new];
    label.numberOfLines = 0;
    UIFont *preferredFont = [UIFont preferredFontForTextStyle:textStyle];
    if (@available(iOS 13.0, *)) {
        label.textColor = UIColor.labelColor;
        if (monospaced) {
            label.font = [UIFont monospacedDigitSystemFontOfSize:preferredFont.pointSize
                                                           weight:UIFontWeightSemibold];
        } else {
            label.font = preferredFont;
        }
    } else {
        label.textColor = UIColor.blackColor;
        label.font = preferredFont;
    }
    return label;
}

- (UILabel *)workspaceSectionTitle:(NSString *)title {
    UILabel *label = [self workspaceLabelWithTextStyle:UIFontTextStyleHeadline monospaced:NO];
    label.text = title;
    return label;
}

- (UIButton *)workspaceActionButtonWithTitle:(NSString *)title selector:(SEL)selector {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    button.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    [button setTitle:title forState:UIControlStateNormal];
    [button addTarget:self action:selector forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (UIButton *)workspaceDockTileButtonWithTitle:(NSString *)title
                                      selector:(SEL)selector
                                    identifier:(NSString *)identifier {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.accessibilityIdentifier = identifier;
    if (ISHWorkspaceUsesPhoneLayout()) {
        ISHButtonSetContentInsets(button, UIEdgeInsetsMake(1, 4, 1, 4));
        button.layer.cornerRadius = 8;
        [button.heightAnchor constraintGreaterThanOrEqualToConstant:18].active = YES;
    } else {
        ISHButtonSetContentInsets(button, UIEdgeInsetsMake(1, 5, 1, 5));
        button.layer.cornerRadius = 10;
        [button.heightAnchor constraintGreaterThanOrEqualToConstant:20].active = YES;
    }
    button.contentHorizontalAlignment = UIControlContentHorizontalAlignmentCenter;
    button.contentVerticalAlignment = UIControlContentVerticalAlignmentCenter;
    button.titleLabel.numberOfLines = 2;
    button.titleLabel.textAlignment = NSTextAlignmentCenter;
    button.titleLabel.adjustsFontForContentSizeCategory = YES;
    button.layer.borderWidth = 1;
    [button addTarget:self action:selector forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (void)configureDockTileButton:(UIButton *)button
                          title:(NSString *)title
                          state:(NSString *)state
                         active:(BOOL)active
                      frontmost:(BOOL)frontmost {
    if (button == nil)
        return;

    CGFloat dockFontSize = ISHWorkspaceUsesPhoneLayout() ? 9.0 : 10.0;
    UIFont *titleFont = [UIFont systemFontOfSize:dockFontSize weight:UIFontWeightSemibold];
    UIFont *stateFont = [UIFont systemFontOfSize:dockFontSize weight:UIFontWeightMedium];
    NSMutableParagraphStyle *paragraphStyle = [NSMutableParagraphStyle new];
    paragraphStyle.alignment = NSTextAlignmentCenter;

    UIColor *fillColor = nil;
    UIColor *borderColor = nil;
    UIColor *titleColor = nil;
    UIColor *stateColor = nil;
    if (@available(iOS 13.0, *)) {
        if (frontmost) {
            fillColor = [UIColor.systemBlueColor colorWithAlphaComponent:0.18];
            borderColor = [UIColor.systemBlueColor colorWithAlphaComponent:0.45];
            titleColor = UIColor.labelColor;
            stateColor = UIColor.systemBlueColor;
        } else if (active) {
            fillColor = [UIColor.secondarySystemFillColor colorWithAlphaComponent:0.72];
            borderColor = [UIColor.separatorColor colorWithAlphaComponent:0.75];
            titleColor = UIColor.labelColor;
            stateColor = UIColor.secondaryLabelColor;
        } else {
            fillColor = [UIColor.tertiarySystemBackgroundColor colorWithAlphaComponent:0.92];
            borderColor = [UIColor.separatorColor colorWithAlphaComponent:0.65];
            titleColor = UIColor.secondaryLabelColor;
            stateColor = UIColor.systemBlueColor;
        }
    } else {
        if (frontmost) {
            fillColor = [UIColor colorWithRed:0.84 green:0.90 blue:1.0 alpha:1.0];
            borderColor = [UIColor colorWithRed:0.26 green:0.46 blue:0.92 alpha:1.0];
            titleColor = UIColor.blackColor;
            stateColor = [UIColor colorWithRed:0.13 green:0.31 blue:0.82 alpha:1.0];
        } else if (active) {
            fillColor = [UIColor colorWithWhite:0.92 alpha:1.0];
            borderColor = [UIColor colorWithWhite:0.75 alpha:1.0];
            titleColor = UIColor.blackColor;
            stateColor = UIColor.darkGrayColor;
        } else {
            fillColor = [UIColor colorWithWhite:0.96 alpha:1.0];
            borderColor = [UIColor colorWithWhite:0.78 alpha:1.0];
            titleColor = UIColor.darkGrayColor;
            stateColor = [UIColor colorWithRed:0.13 green:0.31 blue:0.82 alpha:1.0];
        }
    }

    NSDictionary<NSAttributedStringKey, id> *titleAttributes = @{
        NSFontAttributeName: titleFont,
        NSForegroundColorAttributeName: titleColor,
        NSParagraphStyleAttributeName: paragraphStyle,
    };
    NSDictionary<NSAttributedStringKey, id> *stateAttributes = @{
        NSFontAttributeName: stateFont,
        NSForegroundColorAttributeName: stateColor,
        NSParagraphStyleAttributeName: paragraphStyle,
    };
    NSMutableAttributedString *attributedTitle =
        [[NSMutableAttributedString alloc] initWithString:title attributes:titleAttributes];
    [attributedTitle appendAttributedString:[[NSAttributedString alloc] initWithString:@"\n" attributes:stateAttributes]];
    [attributedTitle appendAttributedString:[[NSAttributedString alloc] initWithString:state attributes:stateAttributes]];
    [button setAttributedTitle:attributedTitle forState:UIControlStateNormal];
    button.backgroundColor = fillColor;
    button.layer.borderColor = borderColor.CGColor;
    button.accessibilityValue = state;
    if (frontmost) {
        button.accessibilityTraits |= UIAccessibilityTraitSelected;
    } else {
        button.accessibilityTraits &= ~UIAccessibilityTraitSelected;
    }
}

- (UIView *)workspaceCardWithContentStack:(UIStackView **)contentStackOut {
    UIView *card = [UIView new];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    CGFloat cornerRadius = ISHWorkspaceUsesPhoneLayout() ? 14.0 : 18.0;
    CGFloat contentInset = ISHWorkspaceUsesPhoneLayout() ? 14.0 : 18.0;
    CGFloat contentSpacing = ISHWorkspaceUsesPhoneLayout() ? 10.0 : 14.0;
    CGFloat shadowRadius = ISHWorkspaceUsesPhoneLayout() ? 12.0 : 18.0;
    CGFloat shadowOffset = ISHWorkspaceUsesPhoneLayout() ? 6.0 : 8.0;
    card.layer.cornerRadius = cornerRadius;
    card.layer.masksToBounds = NO;
    card.layer.shadowColor = UIColor.blackColor.CGColor;
    card.layer.shadowOpacity = 0.08;
    card.layer.shadowRadius = shadowRadius;
    card.layer.shadowOffset = CGSizeMake(0, shadowOffset);
    if (@available(iOS 13.0, *)) {
        card.backgroundColor = UIColor.secondarySystemBackgroundColor;
    } else {
        card.backgroundColor = [UIColor colorWithWhite:0.96 alpha:1.0];
    }

    UIStackView *contentStack = [UIStackView new];
    contentStack.axis = UILayoutConstraintAxisVertical;
    contentStack.spacing = contentSpacing;
    contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:contentStack];

    [NSLayoutConstraint activateConstraints:@[
        [contentStack.topAnchor constraintEqualToAnchor:card.topAnchor constant:contentInset],
        [contentStack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:contentInset],
        [contentStack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-contentInset],
        [contentStack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-contentInset],
    ]];

    if (contentStackOut != NULL)
        *contentStackOut = contentStack;
    return card;
}

- (ISHWorkspaceContainedWindowView *)createDockWindow {
    CGSize preferredSize = ISHWorkspacePreferredDockContentSize();
    CGFloat stackInsetY = ISHWorkspaceUsesPhoneLayout() ? 2.0 : 3.0;
    CGFloat stackInsetX = ISHWorkspaceUsesPhoneLayout() ? 4.0 : 6.0;
    CGFloat tileSpacing = ISHWorkspaceUsesPhoneLayout() ? 3.0 : 4.0;
    ISHWorkspaceContainedWindowView *windowView =
        [self createDesktopWindowWithTitle:NSLocalizedString(@"Dock", @"dock window title")
                             preferredSize:preferredSize
                          showsCloseButton:NO
                    appliesInitialPlacement:NO];
    self.dockWindow = windowView;
    windowView.draggable = YES;
    windowView.resizable = YES;
    windowView.resizeHandleAtTopRight = YES;
    windowView.minimumSize = ISHWorkspaceMinimumDockContentSize();
    windowView.maximumSize = ISHWorkspaceMaximumDockContentSize();
    windowView.pinnedToBottomCenter = YES;
    __weak typeof(self) weakSelf = self;
    windowView.frameDidChangeHandler = ^{
        [weakSelf persistDockWindowFrame];
    };

    UIStackView *stack = [UIStackView new];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 0;
    [windowView.contentContainerView addSubview:stack];

    UIStackView *appsRow = [UIStackView new];
    appsRow.axis = UILayoutConstraintAxisHorizontal;
    appsRow.spacing = tileSpacing;
    appsRow.distribution = UIStackViewDistributionFillEqually;
    self.dockUtilsButton = [self workspaceDockTileButtonWithTitle:NSLocalizedString(@"Utils", @"dock button title for utilities")
                                                         selector:@selector(toggleClockFromDock:)
                                                       identifier:@"utils"];
    self.dockUtilsButton.accessibilityHint = NSLocalizedString(@"Touch and hold to show utilities menu.", @"accessibility hint for dock Utils button");
    UILongPressGestureRecognizer *utilsLongPressRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleUtilsDockLongPress:)];
    utilsLongPressRecognizer.minimumPressDuration = 0.25;
    [self.dockUtilsButton addGestureRecognizer:utilsLongPressRecognizer];
    self.dockTerminalButton = [self workspaceDockTileButtonWithTitle:NSLocalizedString(@"Terminal", @"dock button title")
                                                            selector:@selector(openOrFocusTerminalFromDock:)
                                                          identifier:ISHWorkspaceTerminalRoleSessionShell];
    self.dockTerminalButton.accessibilityHint = NSLocalizedString(@"Touch and hold to show terminal options.", @"accessibility hint for dock Terminal button");
    UILongPressGestureRecognizer *terminalLongPressRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleTerminalDockLongPress:)];
    terminalLongPressRecognizer.minimumPressDuration = 0.25;
    [self.dockTerminalButton addGestureRecognizer:terminalLongPressRecognizer];

    [appsRow addArrangedSubview:self.dockUtilsButton];
    [appsRow addArrangedSubview:self.dockTerminalButton];

    [stack addArrangedSubview:appsRow];

    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:windowView.contentContainerView.topAnchor constant:stackInsetY],
        [stack.leadingAnchor constraintEqualToAnchor:windowView.contentContainerView.leadingAnchor constant:stackInsetX],
        [stack.trailingAnchor constraintEqualToAnchor:windowView.contentContainerView.trailingAnchor constant:-stackInsetX],
        [stack.bottomAnchor constraintEqualToAnchor:windowView.contentContainerView.bottomAnchor constant:-stackInsetY],
    ]];

    [self applyInitialPlacementToDockWindow:windowView];
    [self refreshDockButtons];
    return windowView;
}

- (void)refreshWorkspaceStatus {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self refreshWorkspaceStatus];
        });
        return;
    }

    self.layoutManagerWorkspaceLabel.text = [NSString stringWithFormat:NSLocalizedString(@"%@ layout. Save and restore only affects this workspace.", @"layout manager label; %@ is the workspace name"), [self currentWorkspaceDisplayName]];
    [self refreshDockButtons];
}

- (void)refreshDockButtons {
    ISHWorkspaceContainedWindowView *frontmostWindow = [self frontmostDesktopWindowExcludingDock];

    ISHWorkspaceContainedWindowView *clockWindow = [self desktopWindowForToolIdentifier:ISHWorkspaceToolClockIdentifier];
    ISHWorkspaceContainedWindowView *workspacesWindow = [self desktopWindowForToolIdentifier:ISHWorkspaceToolWorkspacesIdentifier];
    BOOL utilsFrontmost = frontmostWindow == clockWindow || frontmostWindow == workspacesWindow;
    BOOL utilsActive = clockWindow != nil || workspacesWindow != nil;
    NSString *utilsState = clockWindow != nil ? NSLocalizedString(@"Clock", @"dock Utils tile state") : (workspacesWindow != nil ? NSLocalizedString(@"Scenes", @"dock Utils tile state") : NSLocalizedString(@"Menu", @"dock Utils tile state"));
    [self configureDockTileButton:self.dockUtilsButton
                            title:NSLocalizedString(@"Utils", @"dock tile title for utilities")
                            state:utilsState
                           active:utilsActive
                        frontmost:utilsFrontmost];

    ISHWorkspaceContainedWindowView *shellWindow = [self desktopWindowForTerminalRole:ISHWorkspaceTerminalRoleSessionShell];
    ISHWorkspaceContainedWindowView *frontmostTerminalWindow = [self frontmostDesktopTerminalWindow];
    BOOL hasTerminalWindow = frontmostTerminalWindow != nil;
    BOOL frontmostIsTerminal = frontmostTerminalWindow != nil && frontmostWindow == frontmostTerminalWindow;
    NSString *terminalState = NSLocalizedString(@"Shell", @"dock Terminal tile state");
    if (shellWindow != nil || hasTerminalWindow)
        terminalState = NSLocalizedString(@"Active", @"dock Terminal tile state");
    [self configureDockTileButton:self.dockTerminalButton
                            title:NSLocalizedString(@"Terminal", @"dock tile title")
                            state:terminalState
                           active:hasTerminalWindow
                        frontmost:frontmostIsTerminal];

    NSDictionary<NSString *, UIColor *> *theme = ISHWorkspaceThemeDescriptor();
    for (ISHWorkspaceContainedWindowView *windowView in self.desktopWindows.copy) {
        if (![windowView isKindOfClass:ISHWorkspaceContainedWindowView.class] || windowView.hidden)
            continue;
        BOOL activeWindow = windowView == self.desktopSurfaceView.subviews.lastObject;
        [windowView applyWorkspaceChromeTheme:theme active:activeWindow];
        if (ISHWorkspaceUsesModernStyle()) {
            // In Modern, the window's upper-right utility button becomes the ☰ menu —
            // a per-window way to summon the root menu (the dock replacement).
            __weak typeof(self) weakSelf = self;
            __weak typeof(windowView) weakWindow = windowView;
            [windowView setUtilityButtonTitle:@"☰" handler:^{
                [weakSelf presentDesktopRootMenuFromView:weakWindow.utilityButton
                                              sourceRect:weakWindow.utilityButton.bounds];
            }];
        } else {
            [windowView setUtilityButtonTitle:nil handler:nil];
        }
    }
}

- (void)applyCompactSizingToOpenWorkspaceToolWindows {
    for (ISHWorkspaceContainedWindowView *windowView in self.desktopWindows.copy) {
        NSString *toolIdentifier = windowView.workspaceToolIdentifier;
        if (toolIdentifier.length == 0)
            continue;
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolWorkspacesIdentifier])
            continue;
        if (!ISHWorkspaceUsesPhoneLayout() && [toolIdentifier isEqualToString:ISHWorkspaceToolThemesIdentifier])
            continue;

        // At the window's text size: this runs after a restore has applied the saved scale, and on
        // every theme and density change, and shrinking an Info or Monitor that grew for its text
        // back to the 1.0 size shrank the text back with it.
        UIViewController *contentViewController = [self contentViewControllerForDesktopWindow:windowView];
        CGFloat textScale = [contentViewController conformsToProtocol:@protocol(WorkspaceTextScalable)]
            ? ((id<WorkspaceTextScalable>) contentViewController).workspaceTextScale : 1.0;
        CGSize targetSize = ISHWorkspacePreferredToolContentSizeForTextScale(toolIdentifier, textScale);
        // The Launcher's preferred size is its root level at text size 1.0.
        // This pass runs on every theme change, resume and appearance, and the
        // Launcher only autosizes when its list changes, so shrinking to that
        // size left a scaled or drilled-into list cut off until the next edit.
        if ([toolIdentifier isEqualToString:ISHWorkspaceToolLauncherIdentifier] &&
                [contentViewController isKindOfClass:WorkspaceLauncherToolViewController.class])
            targetSize = [(WorkspaceLauncherToolViewController *) contentViewController launcherContentSizeForDisplayedLevel];
        CGRect currentFrame = windowView.frame;
        BOOL shouldShrinkWidth = CGRectGetWidth(currentFrame) > targetSize.width + 24.0;
        BOOL shouldShrinkHeight = CGRectGetHeight(currentFrame) > targetSize.height + 24.0;
        if (!shouldShrinkWidth && !shouldShrinkHeight)
            continue;

        CGSize resized = CGSizeMake(shouldShrinkWidth ? targetSize.width : CGRectGetWidth(currentFrame),
                                    shouldShrinkHeight ? targetSize.height : CGRectGetHeight(currentFrame));
        [self resizeDesktopWindow:windowView toSize:resized animated:NO];
    }
}

- (void)ensureDefaultWorkspaceUtilitiesOpen {
    // In-app Desktops are no longer scene-window-only, so the Desktops applet auto-opens on every
    // device now, including iPhone. This was previously gated off here by the iPad-only scene
    // check (ISHWorkspaceSupportsSceneWindows), which is exactly why the applet never appeared on
    // iPhone.
    if ([self desktopWindowForToolIdentifier:ISHWorkspaceToolWorkspacesIdentifier] != nil)
        return;
    [self openWorkspaceToolWithIdentifier:ISHWorkspaceToolWorkspacesIdentifier];
}

// When the LLM client is enabled, open the chat as a desktop window by default so
// it's a first-class workspace tile rather than something you must summon from the
// dock menu each time. Skipped if it's already on the desktop (e.g. restored from a
// saved layout), and the user can still close it for the session.
- (void)ensureDefaultLLMChatWindowOpenIfNeeded {
    if (!ISHLLMClientEnabled())
        return;
    if ([self desktopWindowForToolIdentifier:ISHWorkspaceToolLLMIdentifier] != nil)
        return;
    [self openWorkspaceToolWithIdentifier:ISHWorkspaceToolLLMIdentifier];
    // Bring it to the front so it isn't hidden behind the default Workspaces
    // window that was just opened above.
    ISHWorkspaceContainedWindowView *window =
        [self desktopWindowForToolIdentifier:ISHWorkspaceToolLLMIdentifier];
    if (window != nil)
        [self focusDesktopWindow:window];
}

- (void)persistDefaultWorkspaceUtilityFrames {
    ISHWorkspaceContainedWindowView *workspacesWindow = [self desktopWindowForToolIdentifier:ISHWorkspaceToolWorkspacesIdentifier];
    if (workspacesWindow == nil || workspacesWindow.hidden)
        return;
    NSDictionary<NSString *, NSNumber *> *frameDescriptor = [self absoluteFrameDescriptorForFrame:workspacesWindow.frame];
    if (frameDescriptor != nil) {
        [NSUserDefaults.standardUserDefaults setObject:frameDescriptor
                                                forKey:[self persistentWorkspacesWindowFrameDefaultsKey]];
        [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceWorkspacesFrameDidChangeNotification
                                                          object:self];
    }
}

- (NSString *)persistentWorkspacesWindowFrameDefaultsKey {
    return ISHWorkspacePersistentWorkspacesWindowFrameDefaultsKey;
}

- (void)persistLauncherWindowFrame {
    ISHWorkspaceContainedWindowView *launcherWindow = [self desktopWindowForToolIdentifier:ISHWorkspaceToolLauncherIdentifier];
    if (launcherWindow == nil || launcherWindow.hidden)
        return;
    NSDictionary<NSString *, NSNumber *> *frameDescriptor = [self absoluteFrameDescriptorForFrame:launcherWindow.frame];
    if (frameDescriptor != nil)
        [NSUserDefaults.standardUserDefaults setObject:frameDescriptor
                                                forKey:ISHWorkspacePersistentLauncherWindowFrameDefaultsKey];
}

- (void)applyInitialPlacementToLauncherWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView == nil)
        return;
    NSDictionary<NSString *, id> *frameDescriptor =
        [NSUserDefaults.standardUserDefaults dictionaryForKey:ISHWorkspacePersistentLauncherWindowFrameDefaultsKey];
    if ([frameDescriptor isKindOfClass:NSDictionary.class])
        [self applyAbsoluteFrameDescriptor:frameDescriptor toWindow:windowView];
}

- (void)restoreLauncherWindowPlacement {
    ISHWorkspaceContainedWindowView *launcherWindow = [self desktopWindowForToolIdentifier:ISHWorkspaceToolLauncherIdentifier];
    if (launcherWindow != nil)
        [self applyInitialPlacementToLauncherWindow:launcherWindow];
}

- (void)persistDockWindowFrame {
    if (self.dockWindow == nil || self.dockWindow.hidden)
        return;
    NSDictionary<NSString *, NSNumber *> *frameDescriptor = [self absoluteFrameDescriptorForFrame:self.dockWindow.frame];
    if (frameDescriptor == nil)
        return;
    NSDictionary<NSString *, id> *descriptor = @{
        @"frame": frameDescriptor,
        @"pinned": @(self.dockWindow.pinnedToBottomCenter),
    };
    [NSUserDefaults.standardUserDefaults setObject:descriptor
                                            forKey:[self persistentDockWindowDescriptorDefaultsKey]];
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceDockFrameDidChangeNotification
                                                      object:self];
}

- (NSString *)persistentDockWindowDescriptorDefaultsKey {
    return ISHWorkspacePersistentDockWindowDescriptorDefaultsKey;
}

- (void)applyInitialPlacementToDockWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView == nil)
        return;
    NSDictionary<NSString *, id> *descriptor =
        [NSUserDefaults.standardUserDefaults dictionaryForKey:[self persistentDockWindowDescriptorDefaultsKey]];
    NSDictionary<NSString *, id> *frameDescriptor =
        [descriptor isKindOfClass:NSDictionary.class] ? descriptor[@"frame"] : nil;
    BOOL pinned = ![descriptor isKindOfClass:NSDictionary.class] || [descriptor[@"pinned"] boolValue];
    if ([frameDescriptor isKindOfClass:NSDictionary.class] &&
        frameDescriptor[@"originX"] != nil &&
        frameDescriptor[@"originY"] != nil &&
        frameDescriptor[@"height"] != nil) {
        windowView.pinnedToBottomCenter = pinned;
        [self applyAbsoluteFrameDescriptor:frameDescriptor toWindow:windowView];
        if (windowView.pinnedToBottomCenter)
            [self pinDesktopWindowToBottomCenter:windowView];
        return;
    }
    windowView.pinnedToBottomCenter = YES;
    [self pinDesktopWindowToBottomCenter:windowView];
}

- (void)applyInitialPlacementToWorkspacesWindow:(ISHWorkspaceContainedWindowView *)windowView {
    if (windowView == nil)
        return;
    NSDictionary<NSString *, id> *frameDescriptor =
        [NSUserDefaults.standardUserDefaults dictionaryForKey:[self persistentWorkspacesWindowFrameDefaultsKey]];
    if ([frameDescriptor isKindOfClass:NSDictionary.class] &&
        frameDescriptor[@"originX"] != nil &&
        frameDescriptor[@"originY"] != nil &&
        frameDescriptor[@"height"] != nil) {
        [self applyAbsoluteFrameDescriptor:frameDescriptor toWindow:windowView];
        return;
    }
    if (![frameDescriptor isKindOfClass:NSDictionary.class]) {
        if (@available(iOS 13.0, *)) {
            NSString *sceneIdentifier = self.view.window.windowScene.session.persistentIdentifier;
            if (sceneIdentifier.length > 0) {
                NSString *legacyKey =
                    [NSString stringWithFormat:@"%@.%@", ISHWorkspaceLegacyPersistentWorkspacesWindowFrameDefaultsKeyPrefix, sceneIdentifier];
                frameDescriptor = [NSUserDefaults.standardUserDefaults dictionaryForKey:legacyKey];
                if ([frameDescriptor isKindOfClass:NSDictionary.class]) {
                    [NSUserDefaults.standardUserDefaults setObject:frameDescriptor
                                                            forKey:[self persistentWorkspacesWindowFrameDefaultsKey]];
                }
            }
        }
    }
    if ([frameDescriptor isKindOfClass:NSDictionary.class]) {
        [self applySavedFrameDescriptor:frameDescriptor
                               toWindow:windowView
                           fallbackSize:ISHWorkspacePreferredToolContentSize(ISHWorkspaceToolWorkspacesIdentifier)];
    } else {
        [self positionDesktopWindowAtTopRight:windowView];
    }
}

// Resize the open Desktops applet to match the Desktop count (keeps its restored origin).
- (void)autosizeWorkspacesWindow {
    ISHWorkspaceContainedWindowView *window = [self desktopWindowForToolIdentifier:ISHWorkspaceToolWorkspacesIdentifier];
    if (window == nil)
        return;
    [self resizeDesktopWindow:window
                       toSize:ISHWorkspaceWorkspacesContentSize((NSUInteger)MAX((NSInteger)1, self.desktopCount))
                     animated:NO];
}

- (void)openDiagnostics:(id)sender {
    [self openWorkspaceToolWithIdentifier:ISHWorkspaceToolDiagnosticsIdentifier];
}

- (void)toggleClockFromDock:(id)sender {
    ISHWorkspaceContainedWindowView *clockWindow = [self desktopWindowForToolIdentifier:ISHWorkspaceToolClockIdentifier];
    if (clockWindow != nil) {
        if (clockWindow.closeHandler != nil)
            clockWindow.closeHandler();
        return;
    }
    [self openWorkspaceToolWithIdentifier:ISHWorkspaceToolClockIdentifier];
}

- (void)openOrFocusWorkspaceToolFromDock:(UIButton *)sender {
    NSString *toolIdentifier = sender.accessibilityIdentifier;
    if (toolIdentifier.length == 0)
        return;

    [self openOrFocusWorkspaceToolIdentifier:toolIdentifier];
}

- (void)openOrFocusTerminalFromDock:(UIButton *)sender {
    (void) sender;
    [self openDesktopTerminalHerePreferringConsole:NO
                                     reuseExisting:NO
                                   trackPrimaryRole:NO];
}

- (NSArray<NSDictionary<NSString *, id> *> *)dockUtilityGroupDescriptors {
    NSMutableArray<NSDictionary<NSString *, id> *> *workspaceItems = [NSMutableArray arrayWithObject:@{@"title": NSLocalizedString(@"Layout Manager", @"utility menu item"), @"identifier": @"dashboard"}];
    // Desktops are in-app (not iOS scenes), so the applet is available on every device.
    [workspaceItems addObject:@{@"title": NSLocalizedString(@"Desktops", @"utility menu item"), @"identifier": ISHWorkspaceToolWorkspacesIdentifier}];
    [workspaceItems addObjectsFromArray:@[
        @{@"title": NSLocalizedString(@"Launcher", @"utility menu item"), @"identifier": ISHWorkspaceToolLauncherIdentifier},
        @{@"title": NSLocalizedString(@"Quick Actions", @"utility menu item"), @"identifier": ISHWorkspaceToolShortcutsIdentifier},
        @{@"title": NSLocalizedString(@"Browser", @"utility menu item"), @"identifier": ISHWorkspaceToolBrowserIdentifier},
        @{@"title": NSLocalizedString(@"Music", @"utility menu item"), @"identifier": ISHWorkspaceToolAudioIdentifier},
        @{@"title": NSLocalizedString(@"Equalizer", @"utility menu item"), @"identifier": ISHWorkspaceToolEqualizerIdentifier},
        @{@"title": @"MotePad", @"identifier": ISHWorkspaceToolMotePadIdentifier},
        @{@"title": NSLocalizedString(@"File Manager", @"utility menu item"), @"identifier": ISHWorkspaceToolFileManagerIdentifier},
        @{@"title": NSLocalizedString(@"Sessions", @"utility menu item"), @"identifier": ISHWorkspaceToolSessionsIdentifier},
        @{@"title": NSLocalizedString(@"Themes", @"utility menu item"), @"identifier": ISHWorkspaceToolThemesIdentifier},
    ]];
    if (ISHLLMClientEnabled())
        [workspaceItems addObject:@{@"title": NSLocalizedString(@"LLM Chat", @"utility menu item"), @"identifier": ISHWorkspaceToolLLMIdentifier}];
    return @[
        @{
            @"title": NSLocalizedString(@"Workspace", @"utility group title"),
            @"message": NSLocalizedString(@"Launchers and workspace-wide controls.", @"utility group description"),
            @"items": workspaceItems,
        },
        @{
            @"title": NSLocalizedString(@"Media", @"utility group title"),
            @"message": NSLocalizedString(@"Document and image viewers.", @"utility group description"),
            @"items": @[
                @{@"title": @"Markdown", @"identifier": ISHWorkspaceToolMarkdownViewerIdentifier},
                @{@"title": NSLocalizedString(@"Image Viewer", @"utility menu item"), @"identifier": ISHWorkspaceToolImageViewerIdentifier},
                @{@"title": NSLocalizedString(@"Video Player", @"utility menu item"), @"identifier": ISHWorkspaceToolVideoPlayerIdentifier},
                @{@"title": NSLocalizedString(@"Media Converter", @"Window title, menu item and tool name of the media converter applet"), @"identifier": ISHWorkspaceToolTranscodeIdentifier},
                @{@"title": @"Wayland", @"identifier": ISHWorkspaceToolDisplayIdentifier},
            ],
        },
        @{
            @"title": NSLocalizedString(@"Status", @"utility group title"),
            @"message": NSLocalizedString(@"Live clocks, runtime summaries, and process views.", @"utility group description"),
            @"items": @[
                @{@"title": NSLocalizedString(@"Clock", @"utility menu item"), @"identifier": ISHWorkspaceToolClockIdentifier},
                @{@"title": NSLocalizedString(@"Monitor", @"utility menu item"), @"identifier": ISHWorkspaceToolMonitorIdentifier},
                @{@"title": NSLocalizedString(@"Networks", @"utility menu item"), @"identifier": ISHWorkspaceToolNetworksIdentifier},
                @{@"title": NSLocalizedString(@"Sound", @"utility menu item"), @"identifier": ISHWorkspaceToolSoundIdentifier},
                @{@"title": NSLocalizedString(@"Notifications", @"utility menu item"), @"identifier": ISHWorkspaceToolNotificationsIdentifier},
                @{@"title": NSLocalizedString(@"Logs", @"utility menu item"), @"identifier": ISHWorkspaceToolStatusIdentifier},
            ],
        },
        @{
            @"title": NSLocalizedString(@"Storage", @"utility group title"),
            @"message": NSLocalizedString(@"Roots, filesystem summaries, and storage detail.", @"utility group description"),
            @"items": @[
                @{@"title": NSLocalizedString(@"Storage", @"utility menu item"), @"identifier": ISHWorkspaceToolStorageIdentifier},
                @{@"title": NSLocalizedString(@"Boot Images", @"utility menu item"), @"identifier": ISHWorkspaceToolFilesystemsIdentifier},
            ],
        },
        @{
            @"title": NSLocalizedString(@"Support", @"utility group title"),
            @"message": NSLocalizedString(@"Settings and diagnostics tools.", @"utility group description"),
            @"items": @[
                @{@"title": NSLocalizedString(@"Settings", @"utility menu item"), @"identifier": ISHWorkspaceToolSettingsIdentifier},
                @{@"title": NSLocalizedString(@"Diagnostics", @"utility menu item"), @"identifier": ISHWorkspaceToolDiagnosticsIdentifier},
            ],
        },
    ];
}

- (void)handleUtilsDockLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    [self presentUtilsDockActionsFromView:recognizer.view];
}

- (void)presentUtilityGroup:(NSDictionary<NSString *, id> *)groupDescriptor fromView:(UIView *)sourceView {
    NSString *groupTitle = groupDescriptor[@"title"] ?: NSLocalizedString(@"Utils", @"utilities sheet title fallback");
    NSString *groupMessage = groupDescriptor[@"message"];
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:groupTitle
                                                         message:groupMessage];

    for (NSDictionary<NSString *, NSString *> *descriptor in groupDescriptor[@"items"]) {
        NSString *toolIdentifier = descriptor[@"identifier"];
        NSString *title = descriptor[@"title"];
        BOOL isDashboardDescriptor = [toolIdentifier isEqualToString:@"dashboard"];
        ISHWorkspaceContainedWindowView *existingWindow = isDashboardDescriptor
            ? (self.dashboardWindow.hidden ? nil : self.dashboardWindow)
            : [self desktopWindowForToolIdentifier:toolIdentifier];
        NSString *actionTitle = existingWindow != nil
            ? [NSString stringWithFormat:NSLocalizedString(@"Focus %@", @"action to focus an open utility window"), title]
            : [NSString stringWithFormat:NSLocalizedString(@"Open %@", @"action to open a utility window"), title];
        [sheet addActionWithTitle:actionTitle
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            if (existingWindow != nil) {
                [self focusDesktopWindow:existingWindow];
            } else if (isDashboardDescriptor) {
                [self openDashboardWindow:nil];
            } else {
                [self openWorkspaceToolWithIdentifier:toolIdentifier];
            }
        }];
    }

    [sheet addActionWithTitle:NSLocalizedString(@"Back", @"action sheet back button")
                        style:UIAlertActionStyleCancel
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentUtilsDockActionsFromView:sourceView];
        });
    }];

    UIView *anchor = sourceView ?: self.dockUtilsButton;
    [sheet presentFromViewController:self sourceView:anchor sourceRect:anchor.bounds];
}

- (void)presentUtilsDockActionsFromView:(UIView *)sourceView {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Utils", @"utilities action sheet title")
                                                         message:NSLocalizedString(@"Choose a utility group.", @"utilities action sheet message")];

    for (NSDictionary<NSString *, id> *groupDescriptor in [self dockUtilityGroupDescriptors]) {
        NSString *title = groupDescriptor[@"title"] ?: NSLocalizedString(@"Group", @"utility group title fallback");
        NSArray *items = groupDescriptor[@"items"];
        NSString *actionTitle = items.count > 0
            ? [NSString stringWithFormat:@"%@ (%lu)", title, (unsigned long) items.count]
            : title;
        [sheet addActionWithTitle:actionTitle
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self presentUtilityGroup:groupDescriptor fromView:sourceView];
            });
        }];
    }

    NSString *workspaceStyleTitle = ISHWorkspaceUsesModernStyle() ? NSLocalizedString(@"Modern", @"workspace style name") : NSLocalizedString(@"Classic", @"workspace style name");
    [sheet addActionWithTitle:[NSString stringWithFormat:NSLocalizedString(@"Workspace Style: %@", @"utilities menu item; %@ is Classic or Modern"), workspaceStyleTitle]
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentWorkspaceStyleChooserFromView:sourceView];
        });
    }];

    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button")
                        style:UIAlertActionStyleCancel
                      handler:nil];

    UIView *anchor = sourceView ?: self.dockUtilsButton;
    [sheet presentFromViewController:self sourceView:anchor sourceRect:anchor.bounds];
}

- (void)presentWorkspaceStyleChooserFromView:(UIView *)sourceView {
    UserPreferences *preferences = UserPreferences.shared;
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Workspace Style", @"action sheet title")
                                                         message:NSLocalizedString(@"Pick the Classic or Modern workspace experience. Both stay available; this only changes how the desktop and its windows look and behave.", @"workspace style sheet message")];

    NSArray<NSNumber *> *styles = @[@(WorkspaceStyleClassic), @(WorkspaceStyleModern)];
    NSDictionary<NSNumber *, NSString *> *styleTitles = @{
        @(WorkspaceStyleClassic): NSLocalizedString(@"Classic", @"workspace style name"),
        @(WorkspaceStyleModern): NSLocalizedString(@"Modern", @"workspace style name"),
    };
    for (NSNumber *style in styles) {
        BOOL selected = preferences.workspaceStyle == (WorkspaceStyle) style.integerValue;
        NSString *actionTitle = selected
            ? [NSString stringWithFormat:@"✓ %@", styleTitles[style]]
            : styleTitles[style];
        [sheet addActionWithTitle:actionTitle
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            preferences.workspaceStyle = (WorkspaceStyle) style.integerValue;
            // Re-skin every open window immediately. Modern currently mirrors Classic, so
            // this is a no-op visual change until the Modern skin rung lands.
            [self refreshDockButtons];
        }];
    }

    [sheet addActionWithTitle:NSLocalizedString(@"Back", @"action sheet back button")
                        style:UIAlertActionStyleCancel
                      handler:^(__unused UIAlertAction *action) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self presentUtilsDockActionsFromView:sourceView];
        });
    }];

    UIView *anchor = sourceView ?: self.dockUtilsButton;
    [sheet presentFromViewController:self sourceView:anchor sourceRect:anchor.bounds];
}

- (void)handleTerminalDockLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    [self presentTerminalDockActionsFromView:recognizer.view];
}

- (void)presentTerminalDockActionsFromView:(UIView *)sourceView {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Terminal", @"terminal action sheet title")
                                                         message:NSLocalizedString(@"Open or focus shell, console, or another active terminal.", @"terminal action sheet message")];

    ISHWorkspaceContainedWindowView *primaryShellWindow = [self desktopWindowForTerminalRole:ISHWorkspaceTerminalRoleSessionShell];
    NSString *primaryActionTitle = primaryShellWindow != nil ? NSLocalizedString(@"Focus Session Shell", @"terminal sheet action") : NSLocalizedString(@"Open Session Shell", @"terminal sheet action");
    [sheet addActionWithTitle:primaryActionTitle
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self openTerminalHerePreferringConsole:NO];
    }];

    ISHWorkspaceContainedWindowView *primaryConsoleWindow = [self desktopWindowForTerminalRole:ISHWorkspaceTerminalRoleSystemConsole];
    NSString *consoleActionTitle = primaryConsoleWindow != nil ? NSLocalizedString(@"Focus System Console", @"terminal sheet action") : NSLocalizedString(@"Open System Console", @"terminal sheet action");
    [sheet addActionWithTitle:consoleActionTitle
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self openTerminalHerePreferringConsole:YES];
    }];

    [sheet addActionWithTitle:NSLocalizedString(@"Open Another Shell Window", @"terminal sheet action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *action) {
        [self openDesktopTerminalHerePreferringConsole:NO
                                         reuseExisting:NO
                                       trackPrimaryRole:NO];
    }];

    NSUUID *primaryTerminalUUID = primaryShellWindow.hostedTerminalViewController.terminal.uuid;
    for (Terminal *terminal in [Terminal activeTerminals]) {
        if (primaryTerminalUUID != nil && [terminal.uuid isEqual:primaryTerminalUUID])
            continue;
        NSString *title = [NSString stringWithFormat:NSLocalizedString(@"Focus %@", @"terminal sheet action; %@ is a terminal name"), ISHWorkspaceTerminalDisplayName(terminal)];
        [sheet addActionWithTitle:title
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            [self openExistingTerminalHereWithUUID:terminal.uuid];
        }];
    }

    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button")
                        style:UIAlertActionStyleCancel
                      handler:nil];

    UIView *anchor = sourceView ?: self.dockTerminalButton;
    [sheet presentFromViewController:self sourceView:anchor sourceRect:anchor.bounds];
}

@end
