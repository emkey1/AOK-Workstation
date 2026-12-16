//
//  WorkspaceSessions.m
//  AOK-Workstation
//
//  The Sessions applet: the running terminals, and suspending and saving the session.
//

#import "AppDelegate.h"
#import "Roots.h"
#import "UIApplication+OpenURL.h"
#import "UserPreferences.h"
#include "kernel/checkpoint.h"
#import "WorkspaceInternal.h"

// Terminal names, the summary, the suspend status and the button captions all
// follow Cmd+= / Cmd+- / Cmd+0; there is no chrome here beyond the cards.
@interface WorkspaceSessionsToolViewController () <WorkspaceTextScalable>
@end

@implementation WorkspaceSessionsToolViewController {
    UIScrollView *_scrollView;
    UIStackView *_contentStack;
    UILabel *_summaryLabel;
    UIStackView *_quickActionsStack;
    UIStackView *_sessionButtonsStack;
    // Its first four are the quick actions, but only by the trim in
    // -refreshSessions, which also drops the suspend button. The text scale
    // keeps its own list of the quick actions rather than lean on that.
    NSMutableArray<UIButton *> *_trackedButtons;
    NSArray<UIButton *> *_quickActionButtons;
    UILabel *_summaryEyebrowLabel;
    UILabel *_sessionsTitleLabel;
    UILabel *_suspendEyebrowLabel;
    // Suspend to disk (kernel/checkpoint.c). The automatic half needs no UI --
    // it happens on backgrounding -- so what is here is the state of it and
    // the one thing a user cannot do any other way from a GUI: take one NOW.
    UILabel *_suspendLabel;
    UIButton *_suspendButton;
    BOOL _suspendInProgress;
}

// The two-line title these buttons wear, split out because the suspend button
// changes both halves as its state changes ("Save Session Now" / "Open
// Settings" / "Saving...").
//
// Every button's fonts are decided here, at the window's text scale, so a
// terminal row rebuilt by -refreshSessions comes out at the current size.
- (void)restyleSessionButton:(UIButton *)button title:(NSString *)title subtitle:(NSString *)subtitle {
    NSMutableParagraphStyle *style = [NSMutableParagraphStyle new];
    style.alignment = NSTextAlignmentLeft;
    CGFloat titleSize = ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleSubheadline));
    CGFloat subtitleSize = ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleCaption1));
    NSMutableAttributedString *titleString =
        [[NSMutableAttributedString alloc] initWithString:title
                                               attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:titleSize
                                               weight:UIFontWeightSemibold],
        NSParagraphStyleAttributeName: style,
    }];
    [titleString appendAttributedString:[[NSAttributedString alloc] initWithString:@"\n"
                                                                        attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:subtitleSize
                                               weight:UIFontWeightMedium],
        NSParagraphStyleAttributeName: style,
    }]];
    [titleString appendAttributedString:[[NSAttributedString alloc] initWithString:subtitle
                                                                        attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:subtitleSize
                                               weight:UIFontWeightMedium],
        NSParagraphStyleAttributeName: style,
    }]];
    [button setAttributedTitle:titleString forState:UIControlStateNormal];
}

- (UIButton *)sessionButtonWithTitle:(NSString *)title subtitle:(NSString *)subtitle selector:(SEL)selector {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.contentEdgeInsets = UIEdgeInsetsMake(7, 10, 7, 10);
    button.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    button.titleLabel.numberOfLines = 0;
    button.layer.cornerRadius = 12;
    button.layer.borderWidth = 1;
    [self restyleSessionButton:button title:title subtitle:subtitle];
    [button addTarget:self action:selector forControlEvents:UIControlEventTouchUpInside];
    [_trackedButtons addObject:button];
    return button;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Sessions", @"Sessions tool title");
    _trackedButtons = [NSMutableArray array];

    _scrollView = [UIScrollView new];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _scrollView.alwaysBounceVertical = YES;
    [self.toolContentView addSubview:_scrollView];

    _contentStack = [UIStackView new];
    _contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    _contentStack.axis = UILayoutConstraintAxisVertical;
    _contentStack.spacing = 8;
    [_scrollView addSubview:_contentStack];

    UIView *summaryCard = [self workspaceThemeCardView];
    UIStackView *summaryStack = [UIStackView new];
    summaryStack.translatesAutoresizingMaskIntoConstraints = NO;
    summaryStack.axis = UILayoutConstraintAxisVertical;
    summaryStack.spacing = 6;
    [summaryCard addSubview:summaryStack];
    UILabel *summaryTitle = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    summaryTitle.text = NSLocalizedString(@"ACTIVE SESSIONS", @"Sessions tool section eyebrow");
    summaryTitle.font = [UIFont systemFontOfSize:9 weight:UIFontWeightSemibold];
    _summaryEyebrowLabel = summaryTitle;
    _summaryLabel = [self workspaceThemeAccentLabelWithTextStyle:UIFontTextStyleHeadline monospaced:NO];
    _summaryLabel.numberOfLines = 0;
    [summaryStack addArrangedSubview:summaryTitle];
    [summaryStack addArrangedSubview:_summaryLabel];
    [NSLayoutConstraint activateConstraints:@[
        [summaryStack.topAnchor constraintEqualToAnchor:summaryCard.topAnchor constant:12],
        [summaryStack.leadingAnchor constraintEqualToAnchor:summaryCard.leadingAnchor constant:12],
        [summaryStack.trailingAnchor constraintEqualToAnchor:summaryCard.trailingAnchor constant:-12],
        [summaryStack.bottomAnchor constraintEqualToAnchor:summaryCard.bottomAnchor constant:-12],
    ]];

    UIView *quickActionsCard = [self workspaceThemeCardView];
    _quickActionsStack = [UIStackView new];
    _quickActionsStack.translatesAutoresizingMaskIntoConstraints = NO;
    _quickActionsStack.axis = UILayoutConstraintAxisVertical;
    _quickActionsStack.spacing = 6;
    [quickActionsCard addSubview:_quickActionsStack];

    UIStackView *rowOne = [UIStackView new];
    rowOne.axis = UILayoutConstraintAxisHorizontal;
    rowOne.spacing = 6;
    rowOne.distribution = UIStackViewDistributionFillEqually;
    UIButton *shellButton = [self sessionButtonWithTitle:NSLocalizedString(@"Session Shell", @"Sessions tool button")
                                                subtitle:NSLocalizedString(@"Open or focus the primary shell", @"Sessions tool button subtitle")
                                                selector:@selector(openShellShortcut:)];
    UIButton *consoleButton = [self sessionButtonWithTitle:NSLocalizedString(@"System Console", @"Sessions tool button")
                                                  subtitle:NSLocalizedString(@"Open or focus the console", @"Sessions tool button subtitle")
                                                  selector:@selector(openConsoleShortcut:)];
    [rowOne addArrangedSubview:shellButton];
    [rowOne addArrangedSubview:consoleButton];

    UIStackView *rowTwo = [UIStackView new];
    rowTwo.axis = UILayoutConstraintAxisHorizontal;
    rowTwo.spacing = 6;
    rowTwo.distribution = UIStackViewDistributionFillEqually;
    UIButton *dashboardButton = [self sessionButtonWithTitle:NSLocalizedString(@"Layout Manager", @"Sessions tool button")
                                                    subtitle:NSLocalizedString(@"Save or restore this workspace", @"Sessions tool button subtitle")
                                                    selector:@selector(openDashboardShortcut:)];
    [rowTwo addArrangedSubview:dashboardButton];
    if (ISHWorkspaceSupportsSceneWindows()) {
        UIButton *workspaceButton = [self sessionButtonWithTitle:NSLocalizedString(@"New Workspace", @"Sessions tool button")
                                                        subtitle:NSLocalizedString(@"Open another workspace window", @"Sessions tool button subtitle")
                                                        selector:@selector(openWorkspaceShortcut:)];
        [rowTwo addArrangedSubview:workspaceButton];
    } else {
        UIButton *themesButton = [self sessionButtonWithTitle:NSLocalizedString(@"Themes", @"Sessions tool button")
                                                     subtitle:NSLocalizedString(@"Adjust colors and density", @"Sessions tool button subtitle")
                                                     selector:@selector(openThemesShortcut:)];
        [rowTwo addArrangedSubview:themesButton];
    }
    [_quickActionsStack addArrangedSubview:rowOne];
    [_quickActionsStack addArrangedSubview:rowTwo];
    _quickActionButtons = (NSArray<UIButton *> *) [rowOne.arrangedSubviews arrayByAddingObjectsFromArray:rowTwo.arrangedSubviews];
    [NSLayoutConstraint activateConstraints:@[
        [_quickActionsStack.topAnchor constraintEqualToAnchor:quickActionsCard.topAnchor constant:8],
        [_quickActionsStack.leadingAnchor constraintEqualToAnchor:quickActionsCard.leadingAnchor constant:8],
        [_quickActionsStack.trailingAnchor constraintEqualToAnchor:quickActionsCard.trailingAnchor constant:-8],
        [_quickActionsStack.bottomAnchor constraintEqualToAnchor:quickActionsCard.bottomAnchor constant:-8],
    ]];

    UIView *sessionsCard = [self workspaceThemeCardView];
    UIStackView *sessionsStack = [UIStackView new];
    sessionsStack.translatesAutoresizingMaskIntoConstraints = NO;
    sessionsStack.axis = UILayoutConstraintAxisVertical;
    sessionsStack.spacing = 6;
    [sessionsCard addSubview:sessionsStack];
    UILabel *sessionsTitle = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    sessionsTitle.text = NSLocalizedString(@"Live terminals", @"Sessions tool section title");
    _sessionsTitleLabel = sessionsTitle;
    _sessionButtonsStack = [UIStackView new];
    _sessionButtonsStack.axis = UILayoutConstraintAxisVertical;
    _sessionButtonsStack.spacing = 6;
    [sessionsStack addArrangedSubview:sessionsTitle];
    [sessionsStack addArrangedSubview:_sessionButtonsStack];
    [NSLayoutConstraint activateConstraints:@[
        [sessionsStack.topAnchor constraintEqualToAnchor:sessionsCard.topAnchor constant:10],
        [sessionsStack.leadingAnchor constraintEqualToAnchor:sessionsCard.leadingAnchor constant:10],
        [sessionsStack.trailingAnchor constraintEqualToAnchor:sessionsCard.trailingAnchor constant:-10],
        [sessionsStack.bottomAnchor constraintEqualToAnchor:sessionsCard.bottomAnchor constant:-10],
    ]];

    // ---- suspend to disk --------------------------------------------------
    UIView *suspendCard = [self workspaceThemeCardView];
    UIStackView *suspendStack = [UIStackView new];
    suspendStack.translatesAutoresizingMaskIntoConstraints = NO;
    suspendStack.axis = UILayoutConstraintAxisVertical;
    suspendStack.spacing = 6;
    [suspendCard addSubview:suspendStack];
    UILabel *suspendTitle = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    suspendTitle.text = NSLocalizedString(@"SESSION SUSPEND", @"Sessions tool section eyebrow");
    suspendTitle.font = [UIFont systemFontOfSize:9 weight:UIFontWeightSemibold];
    _suspendEyebrowLabel = suspendTitle;
    _suspendLabel = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    _suspendLabel.numberOfLines = 0;
    _suspendButton = [self sessionButtonWithTitle:NSLocalizedString(@"Save Session Now", @"Sessions tool button")
                                         subtitle:NSLocalizedString(@"Write this session to disk", @"Sessions tool button subtitle")
                                         selector:@selector(suspendSessionShortcut:)];
    [suspendStack addArrangedSubview:suspendTitle];
    [suspendStack addArrangedSubview:_suspendLabel];
    [suspendStack addArrangedSubview:_suspendButton];
    [NSLayoutConstraint activateConstraints:@[
        [suspendStack.topAnchor constraintEqualToAnchor:suspendCard.topAnchor constant:10],
        [suspendStack.leadingAnchor constraintEqualToAnchor:suspendCard.leadingAnchor constant:10],
        [suspendStack.trailingAnchor constraintEqualToAnchor:suspendCard.trailingAnchor constant:-10],
        [suspendStack.bottomAnchor constraintEqualToAnchor:suspendCard.bottomAnchor constant:-10],
    ]];

    [_contentStack addArrangedSubview:summaryCard];
    [_contentStack addArrangedSubview:quickActionsCard];
    [_contentStack addArrangedSubview:suspendCard];
    [_contentStack addArrangedSubview:sessionsCard];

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
                                           selector:@selector(refreshSessionsNotification:)
                                               name:TerminalRegistryDidChangeNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(refreshSessionsNotification:)
                                               name:TerminalDidLoadNotification
                                             object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(refreshSessionsNotification:)
                                               name:TerminalLoadFailedNotification
                                             object:nil];
    [self refreshSessions];
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self
                                                  name:TerminalRegistryDidChangeNotification
                                                object:nil];
    [NSNotificationCenter.defaultCenter removeObserver:self
                                                  name:TerminalDidLoadNotification
                                                object:nil];
    [NSNotificationCenter.defaultCenter removeObserver:self
                                                  name:TerminalLoadFailedNotification
                                                object:nil];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshSessions];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _contentStack.spacing = ISHWorkspaceDensityValue(4, 8);
    _quickActionsStack.spacing = ISHWorkspaceDensityValue(4, 6);
    _sessionButtonsStack.spacing = ISHWorkspaceDensityValue(4, 6);
}

- (void)refreshSessionsNotification:(__unused NSNotification *)notification {
    [self refreshSessions];
}

// What the card says, which is the state of the feature rather than a label.
//
// Four things a user can act on: whether it is on at all, what the last
// attempt did, why it refused if it did, and how big the session is. The
// refusal is the one worth showing verbatim -- it names the process, and the
// answer ("quit that program, or use zsh rather than native dash") is only
// obvious once you know which one it is.
- (void)refreshSuspendCard {
    struct checkpoint_status ck;
    checkpoint_get_status(&ck);
    BOOL on = UserPreferences.shared.shouldSuspendToDisk;

    NSString *text;
    if (_suspendInProgress) {
        text = NSLocalizedString(@"Saving…", @"session suspend status while saving");
    } else if (!on) {
        text = NSLocalizedString(@"Off. Turn on Suspend to Disk in Settings to keep this session when AOK-Workstation is closed or ends.", @"session suspend status when off");
    } else if (ck.last_refusal[0] != '\0') {
        text = [NSString stringWithFormat:NSLocalizedString(@"On. The last attempt was refused: %s", @"session suspend status; %s is the reason"),
                ck.last_refusal];
    } else if (ck.saves > 0) {
        text = [NSString stringWithFormat:
                ck.tasks == 1
                    ? NSLocalizedString(@"On. Last saved %lu process, %.1f MB. Saved again whenever AOK-Workstation goes to the background.", @"session suspend status: one process, size in MB")
                    : NSLocalizedString(@"On. Last saved %lu processes, %.1f MB. Saved again whenever AOK-Workstation goes to the background.", @"session suspend status: process count, size in MB"),
                ck.tasks,
                (double) ck.bytes / (1024.0 * 1024.0)];
    } else {
        text = NSLocalizedString(@"On. This session is saved whenever AOK-Workstation goes to the background, and comes back on the next launch.", @"session suspend status when on and nothing saved yet");
    }
    _suspendLabel.text = text;

    // The button turns into the way to switch it on, because a "Save Session
    // Now" that quietly does nothing is worse than no button.
    NSString *title = on ? NSLocalizedString(@"Save Session Now", @"Sessions tool button") : NSLocalizedString(@"Open Settings", @"Sessions tool button");
    NSString *subtitle = on ? NSLocalizedString(@"Write this session to disk", @"Sessions tool button subtitle")
                            : NSLocalizedString(@"Turn on Suspend to Disk", @"Sessions tool button subtitle");
    if (_suspendInProgress) {
        title = NSLocalizedString(@"Saving…", @"Sessions tool button while saving");
        subtitle = NSLocalizedString(@"Every process is stopped while this is written", @"Sessions tool button subtitle while saving");
    }
    [self restyleSessionButton:_suspendButton title:title subtitle:subtitle];
    _suspendButton.enabled = !_suspendInProgress;
    _suspendButton.alpha = _suspendInProgress ? 0.5 : 1.0;
}

- (void)suspendSessionShortcut:(__unused id)sender {
    if (!UserPreferences.shared.shouldSuspendToDisk) {
        [UIApplication openURL:UIApplicationOpenSettingsURLString];
        return;
    }
    if (_suspendInProgress)
        return;
    // The Wayland desktop and GPU programs cannot be saved: ask first.
    ISHSuspendSessionConfirmGPUThen(self, @"Save", ^(BOOL leaveOutGPU) {
        _suspendInProgress = YES;
        [self refreshSuspendCard];

        // OFF the main thread: the save freezes every guest task, writes the image
        // and thaws before it returns, and on a large session that is long enough
        // to be a visible stall. The guest is stopped for that time either way --
        // it is the UI that must not be.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int err = ISHSuspendSessionSaveNow(leaveOutGPU);
            dispatch_async(dispatch_get_main_queue(), ^{
                self->_suspendInProgress = NO;
                [self refreshSuspendCard];
                if (err != 0) {
                    struct checkpoint_status ck;
                    checkpoint_get_status(&ck);
                    UIAlertController *alert = [UIAlertController
                        alertControllerWithTitle:NSLocalizedString(@"Session not saved", @"alert title")
                                         message:ck.last_refusal[0] != '\0'
                                                 ? @(ck.last_refusal)
                                                 : NSLocalizedString(@"AOK-Workstation could not write the session.", @"alert message when saving the session failed")
                                  preferredStyle:UIAlertControllerStyleAlert];
                    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button")
                                                              style:UIAlertActionStyleDefault
                                                            handler:nil]];
                    [self presentViewController:alert animated:YES completion:nil];
                }
            });
        });
    });
}

- (void)refreshSessions {
    [self refreshSuspendCard];
    NSUInteger sceneCount = 0;
    if (@available(iOS 13.0, *)) {
        sceneCount = UIApplication.sharedApplication.connectedScenes.count;
    }
    _summaryLabel.text = [NSString stringWithFormat:NSLocalizedString(@"%lu terminals  •  %lu roots  •  %lu scenes", @"Sessions tool summary counts"),
                          (unsigned long) Terminal.activeTerminals.count,
                          (unsigned long) Roots.instance.roots.count,
                          (unsigned long) sceneCount];

    NSArray<UIView *> *existingRows = _sessionButtonsStack.arrangedSubviews.copy;
    for (UIView *view in existingRows) {
        [_sessionButtonsStack removeArrangedSubview:view];
        [view removeFromSuperview];
    }
    if (_trackedButtons.count > 4) {
        [_trackedButtons removeObjectsInRange:NSMakeRange(4, _trackedButtons.count - 4)];
    }

    if (Terminal.activeTerminals.count == 0) {
        UILabel *emptyLabel = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleFootnote monospaced:NO];
        emptyLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleFootnote))];
        emptyLabel.text = NSLocalizedString(@"No active terminals. Use the quick actions above to start a shell or console.", @"Sessions tool empty state");
        [_sessionButtonsStack addArrangedSubview:emptyLabel];
        return;
    }

    for (Terminal *terminal in Terminal.activeTerminals) {
        NSString *uuidString = terminal.uuid.UUIDString ?: @"";
        ISHWorkspaceContainedWindowView *existingWindow = [self.workspaceHostViewController desktopWindowHostingTerminalUUID:terminal.uuid];
        NSString *subtitle = existingWindow != nil
            ? NSLocalizedString(@"Focus current workspace window", @"Sessions tool terminal button subtitle")
            : (terminal.webView.superview != nil ? NSLocalizedString(@"Focus another window", @"Sessions tool terminal button subtitle") : NSLocalizedString(@"Reconnect in this workspace", @"Sessions tool terminal button subtitle"));
        UIButton *button = [self sessionButtonWithTitle:ISHWorkspaceTerminalDisplayName(terminal)
                                               subtitle:subtitle
                                               selector:@selector(openSessionTerminal:)];
        button.accessibilityIdentifier = uuidString;
        [_sessionButtonsStack addArrangedSubview:button];
    }
    [self workspaceApplyTheme];
}

#pragma mark WorkspaceTextScalable

// Each size is rebuilt from its unscaled value: the labels from the sizes
// -viewDidLoad gave them, the buttons through -restyleSessionButton:.
- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    if (_contentStack == nil)
        return;
    UIFont *eyebrowFont = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, 9) weight:UIFontWeightSemibold];
    _summaryEyebrowLabel.font = eyebrowFont;
    _suspendEyebrowLabel.font = eyebrowFont;
    _summaryLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleHeadline))];
    _sessionsTitleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleSubheadline))];
    _suspendLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleCaption1))];
    // The quick actions are built once, and their title and subtitle are not
    // kept; they are read back out of the "Title\nSubtitle" the button wears.
    for (UIButton *button in _quickActionButtons) {
        NSString *text = [button attributedTitleForState:UIControlStateNormal].string;
        NSRange newline = [text rangeOfString:@"\n"];
        if (newline.location == NSNotFound)
            continue;
        [self restyleSessionButton:button
                             title:[text substringToIndex:newline.location]
                          subtitle:[text substringFromIndex:NSMaxRange(newline)]];
    }
    // Rebuilds the terminal rows and the suspend button at the new size.
    [self refreshSessions];
    // A restyled title has lost its colours, and -refreshSessions only puts
    // them back when there is a terminal to list.
    [self workspaceApplyTheme];
}

- (void)openShellShortcut:(id)sender {
    (void) sender;
    [self.workspaceHostViewController openTerminalHerePreferringConsole:NO];
}

- (void)openConsoleShortcut:(id)sender {
    (void) sender;
    [self.workspaceHostViewController openTerminalHerePreferringConsole:YES];
}

- (void)openDashboardShortcut:(id)sender {
    (void) sender;
    [self.workspaceHostViewController openDashboardWindow:nil];
}

- (void)openWorkspaceShortcut:(id)sender {
    (void) sender;
    [self.workspaceHostViewController openNewWorkspaceWindow:nil];
}

- (void)openThemesShortcut:(id)sender {
    (void) sender;
    [self.workspaceHostViewController openOrFocusWorkspaceToolIdentifier:ISHWorkspaceToolThemesIdentifier];
}

- (void)openSessionTerminal:(UIButton *)sender {
    NSString *uuidString = sender.accessibilityIdentifier;
    if (uuidString.length == 0)
        return;
    [self.workspaceHostViewController openExistingTerminalHereWithUUID:[[NSUUID alloc] initWithUUIDString:uuidString]];
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    _summaryLabel.textColor = theme[@"accentAlt"];
    for (UIButton *button in _trackedButtons) {
        button.backgroundColor = [theme[@"cardAlt"] colorWithAlphaComponent:0.94];
        button.layer.borderColor = theme[@"stroke"].CGColor;
        NSMutableAttributedString *title =
            [[NSMutableAttributedString alloc] initWithAttributedString:[button attributedTitleForState:UIControlStateNormal]];
        [title addAttributes:@{
            NSForegroundColorAttributeName: theme[@"primary"],
        } range:NSMakeRange(0, title.length)];
        if (title.length > 0) {
            NSRange newlineRange = [[title string] rangeOfString:@"\n"];
            if (newlineRange.location != NSNotFound) {
                NSUInteger subtitleLocation = newlineRange.location + newlineRange.length;
                if (subtitleLocation < title.length) {
                    [title addAttributes:@{
                        NSForegroundColorAttributeName: theme[@"secondary"],
                    } range:NSMakeRange(subtitleLocation, title.length - subtitleLocation)];
                }
            }
        }
        [button setAttributedTitle:title forState:UIControlStateNormal];
    }
}

@end
