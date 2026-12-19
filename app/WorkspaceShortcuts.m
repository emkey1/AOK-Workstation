//
//  WorkspaceShortcuts.m
//  AOK-Workstation
//
//  The Quick Actions applet (the "shortcuts" tool): buttons for the common
//  tools and terminal actions.
//

#import "WorkspaceInternal.h"
#import "ISHButtonInsets.h"

// The header, its description and every button's two-line caption follow
// Cmd+= / Cmd+- / Cmd+0.
@interface WorkspaceShortcutsToolViewController () <WorkspaceTextScalable>
@end

@implementation WorkspaceShortcutsToolViewController {
    UIScrollView *_scrollView;
    UIStackView *_contentStack;
    NSMutableArray<UIButton *> *_shortcutButtons;
    // One per button, in the same order: the height a button keeps even when its
    // caption is short, which grows and shrinks with the caption's text.
    NSMutableArray<NSLayoutConstraint *> *_shortcutMinimumHeightConstraints;
    UILabel *_headerLabel;
    UILabel *_detailLabel;
}

- (CGFloat)shortcutButtonMinimumHeight {
    return ceil((ISHWorkspaceUsesPhoneLayout() ? 52.0 : 58.0) * self.workspaceTextScale);
}

// The caption's fonts at the window's text scale. Colours are left to
// -workspaceApplyTheme, which adds them to whatever title this sets.
- (void)styleShortcutButton:(UIButton *)button title:(NSString *)title subtitle:(NSString *)subtitle {
    NSMutableParagraphStyle *style = [NSMutableParagraphStyle new];
    style.alignment = NSTextAlignmentLeft;
    CGFloat titleSize = ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleSubheadline));
    CGFloat subtitleSize = ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleCaption1));
    NSMutableAttributedString *label =
        [[NSMutableAttributedString alloc] initWithString:title
                                               attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:titleSize
                                               weight:UIFontWeightSemibold],
        NSParagraphStyleAttributeName: style,
    }];
    [label appendAttributedString:[[NSAttributedString alloc] initWithString:@"\n"
                                                                  attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:subtitleSize
                                               weight:UIFontWeightMedium],
        NSParagraphStyleAttributeName: style,
    }]];
    [label appendAttributedString:[[NSAttributedString alloc] initWithString:subtitle
                                                                  attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:subtitleSize
                                               weight:UIFontWeightMedium],
        NSParagraphStyleAttributeName: style,
    }]];
    [button setAttributedTitle:label forState:UIControlStateNormal];
}

- (UIButton *)shortcutButtonWithTitle:(NSString *)title subtitle:(NSString *)subtitle identifier:(NSString *)identifier {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.accessibilityIdentifier = identifier;
    ISHButtonSetContentInsets(button, UIEdgeInsetsMake(8, 10, 8, 10));
    button.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    button.titleLabel.numberOfLines = 0;
    button.layer.cornerRadius = 12;
    button.layer.borderWidth = 1;
    [button setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisVertical];
    [button setContentHuggingPriority:UILayoutPriorityDefaultHigh forAxis:UILayoutConstraintAxisVertical];
    NSLayoutConstraint *minimumHeight = [button.heightAnchor constraintGreaterThanOrEqualToConstant:[self shortcutButtonMinimumHeight]];
    minimumHeight.active = YES;
    [_shortcutMinimumHeightConstraints addObject:minimumHeight];

    [self styleShortcutButton:button title:title subtitle:subtitle];
    [button addTarget:self action:@selector(runShortcut:) forControlEvents:UIControlEventTouchUpInside];
    [_shortcutButtons addObject:button];
    return button;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Quick Actions", @"Quick Actions tool title");
    _shortcutButtons = [NSMutableArray array];
    _shortcutMinimumHeightConstraints = [NSMutableArray array];

    _scrollView = [UIScrollView new];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.toolContentView addSubview:_scrollView];

    _contentStack = [UIStackView new];
    _contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    _contentStack.axis = UILayoutConstraintAxisVertical;
    _contentStack.spacing = 6;
    [_scrollView addSubview:_contentStack];

    UILabel *header = [self workspaceThemeAccentLabelWithTextStyle:UIFontTextStyleHeadline monospaced:NO];
    header.text = NSLocalizedString(@"Quick workspace actions", @"Quick Actions tool header");
    UILabel *detail = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleFootnote monospaced:NO];
    detail.text = NSLocalizedString(@"Open the most common tools and terminal actions without leaving the workspace.", @"Quick Actions tool description");
    _headerLabel = header;
    _detailLabel = detail;
    [_contentStack addArrangedSubview:header];
    [_contentStack addArrangedSubview:detail];

    // Desktops (row 1) are in-app and available on every device, incl. iPhone. "New Workspace"
    // opens a real iOS scene window, so it's offered only on scene-capable devices (iPad
    // multi-window); elsewhere the last row is just the Clock quick action.
    NSMutableArray<NSArray<NSDictionary<NSString *, NSString *> *> *> *rows = [NSMutableArray arrayWithArray:@[
        @[
            @{@"title": NSLocalizedString(@"Layout Manager", @"quick action title"), @"subtitle": NSLocalizedString(@"Save or restore this workspace", @"quick action subtitle"), @"identifier": @"dashboard"},
            @{@"title": NSLocalizedString(@"Desktops", @"quick action title"), @"subtitle": NSLocalizedString(@"Manage in-app Desktops", @"quick action subtitle"), @"identifier": ISHWorkspaceToolWorkspacesIdentifier},
        ],
        @[
            @{@"title": NSLocalizedString(@"Session Shell", @"quick action title"), @"subtitle": NSLocalizedString(@"Open or focus the shell", @"quick action subtitle"), @"identifier": @"shell"},
            @{@"title": NSLocalizedString(@"System Console", @"quick action title"), @"subtitle": NSLocalizedString(@"Open or focus the console", @"quick action subtitle"), @"identifier": @"console"},
        ],
        @[
            @{@"title": NSLocalizedString(@"Sessions", @"quick action title"), @"subtitle": NSLocalizedString(@"Inspect live terminals", @"quick action subtitle"), @"identifier": ISHWorkspaceToolSessionsIdentifier},
            @{@"title": NSLocalizedString(@"Storage", @"quick action title"), @"subtitle": NSLocalizedString(@"Root and container usage", @"quick action subtitle"), @"identifier": ISHWorkspaceToolStorageIdentifier},
        ],
        @[
            @{@"title": NSLocalizedString(@"Themes", @"quick action title"), @"subtitle": NSLocalizedString(@"Colors, density, wallpaper", @"quick action subtitle"), @"identifier": ISHWorkspaceToolThemesIdentifier},
            @{@"title": NSLocalizedString(@"Boot Images", @"quick action title"), @"subtitle": NSLocalizedString(@"Manage installed roots", @"quick action subtitle"), @"identifier": ISHWorkspaceToolFilesystemsIdentifier},
        ],
    ]];
    if (ISHWorkspaceSupportsSceneWindows()) {
        [rows addObject:@[
            @{@"title": NSLocalizedString(@"New Workspace", @"quick action title"), @"subtitle": NSLocalizedString(@"Open another workspace window", @"quick action subtitle"), @"identifier": @"new-workspace"},
            @{@"title": NSLocalizedString(@"Clock", @"quick action title"), @"subtitle": NSLocalizedString(@"Quick local time", @"quick action subtitle"), @"identifier": ISHWorkspaceToolClockIdentifier},
        ]];
    } else {
        [rows addObject:@[
            @{@"title": NSLocalizedString(@"Clock", @"quick action title"), @"subtitle": NSLocalizedString(@"Quick local time", @"quick action subtitle"), @"identifier": ISHWorkspaceToolClockIdentifier},
        ]];
    }

    for (NSArray<NSDictionary<NSString *, NSString *> *> *rowDescriptors in rows) {
        UIStackView *row = [UIStackView new];
        row.axis = UILayoutConstraintAxisHorizontal;
        row.spacing = 6;
        row.distribution = UIStackViewDistributionFillEqually;
        [row setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisVertical];
        [row setContentHuggingPriority:UILayoutPriorityDefaultHigh forAxis:UILayoutConstraintAxisVertical];
        for (NSDictionary<NSString *, NSString *> *descriptor in rowDescriptors) {
            [row addArrangedSubview:[self shortcutButtonWithTitle:descriptor[@"title"]
                                                         subtitle:descriptor[@"subtitle"]
                                                       identifier:descriptor[@"identifier"]]];
        }
        [_contentStack addArrangedSubview:row];
    }

    [NSLayoutConstraint activateConstraints:@[
        [_scrollView.topAnchor constraintEqualToAnchor:self.toolContentView.topAnchor],
        [_scrollView.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor],
        [_scrollView.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor],
        [_scrollView.bottomAnchor constraintEqualToAnchor:self.toolContentView.bottomAnchor],

        [_contentStack.topAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.topAnchor constant:8],
        [_contentStack.leadingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.leadingAnchor constant:8],
        [_contentStack.trailingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.trailingAnchor constant:-8],
        [_contentStack.bottomAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.bottomAnchor constant:-8],
        [_contentStack.widthAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.widthAnchor constant:-16],
    ]];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _contentStack.spacing = ISHWorkspaceDensityValue(4, 6);
}

#pragma mark WorkspaceTextScalable

- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    if (_contentStack == nil)
        return;
    _headerLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleHeadline))];
    _detailLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleFootnote))];
    // The captions are rebuilt, not re-fonted: a font set over the whole string
    // would flatten the title and subtitle to one size. Their text is not kept
    // anywhere else, so it is read back out of the "Title\nSubtitle" itself.
    for (NSUInteger index = 0; index < _shortcutButtons.count; index++) {
        UIButton *button = _shortcutButtons[index];
        NSString *text = [button attributedTitleForState:UIControlStateNormal].string;
        NSRange newline = [text rangeOfString:@"\n"];
        if (newline.location != NSNotFound)
            [self styleShortcutButton:button
                                title:[text substringToIndex:newline.location]
                             subtitle:[text substringFromIndex:NSMaxRange(newline)]];
        if (index < _shortcutMinimumHeightConstraints.count)
            _shortcutMinimumHeightConstraints[index].constant = [self shortcutButtonMinimumHeight];
    }
    // The rebuilt captions have no colours yet.
    [self workspaceApplyTheme];
}

- (void)runShortcut:(UIButton *)sender {
    NSString *identifier = sender.accessibilityIdentifier;
    if (identifier.length == 0)
        return;
    if ([identifier isEqualToString:@"dashboard"]) {
        [self.workspaceHostViewController openDashboardWindow:nil];
    } else if ([identifier isEqualToString:@"shell"]) {
        [self.workspaceHostViewController openTerminalHerePreferringConsole:NO];
    } else if ([identifier isEqualToString:@"console"]) {
        [self.workspaceHostViewController openTerminalHerePreferringConsole:YES];
    } else if ([identifier isEqualToString:@"new-workspace"]) {
        [self.workspaceHostViewController openNewWorkspaceWindow:nil];
    } else {
        [self.workspaceHostViewController openOrFocusWorkspaceToolIdentifier:identifier];
    }
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    for (UIButton *button in _shortcutButtons) {
        button.backgroundColor = [theme[@"cardAlt"] colorWithAlphaComponent:0.94];
        button.layer.borderColor = theme[@"stroke"].CGColor;
        NSMutableAttributedString *title =
            [[NSMutableAttributedString alloc] initWithAttributedString:[button attributedTitleForState:UIControlStateNormal]];
        [title addAttributes:@{NSForegroundColorAttributeName: theme[@"primary"]} range:NSMakeRange(0, title.length)];
        NSRange newlineRange = [[title string] rangeOfString:@"\n"];
        if (newlineRange.location != NSNotFound) {
            NSUInteger subtitleLocation = newlineRange.location + newlineRange.length;
            if (subtitleLocation < title.length) {
                [title addAttributes:@{NSForegroundColorAttributeName: theme[@"secondary"]}
                               range:NSMakeRange(subtitleLocation, title.length - subtitleLocation)];
            }
        }
        [button setAttributedTitle:title forState:UIControlStateNormal];
    }
}

@end
