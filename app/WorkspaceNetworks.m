//
//  WorkspaceNetworks.m
//  AOK-Workstation
//
//  The Networks applet: the device's interfaces and addresses.
//

#import "WorkspaceInternal.h"

// Cmd+= / Cmd+- / Cmd+0 (WorkspaceTextScalable). The interface lines are a
// -workspaceThemeTextView, which the base class re-fonts, and the summary line above them is a
// reading too. The CONNECTIVITY heading stays, as the card's title.
@interface WorkspaceNetworksToolViewController () <WorkspaceTextScalable>
@end

@implementation WorkspaceNetworksToolViewController {
    UIScrollView *_scrollView;
    UIStackView *_contentStack;
    UILabel *_summaryLabel;
    UITextView *_textView;
    NSLayoutConstraint *_detailsMinimumHeightConstraint;
    NSTimer *_timer;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Networks", @"Networks tool title");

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
    summaryTitle.text = NSLocalizedString(@"CONNECTIVITY", @"Networks tool section eyebrow");
    summaryTitle.font = [UIFont systemFontOfSize:9 weight:UIFontWeightSemibold];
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

    UIView *detailsCard = [self workspaceThemeCardView];
    _textView = [self workspaceThemeTextView];
    [detailsCard addSubview:_textView];
    _detailsMinimumHeightConstraint = [detailsCard.heightAnchor constraintGreaterThanOrEqualToConstant:[self networksDetailsMinimumHeight]];
    [NSLayoutConstraint activateConstraints:@[
        _detailsMinimumHeightConstraint,
        [_textView.topAnchor constraintEqualToAnchor:detailsCard.topAnchor constant:8],
        [_textView.leadingAnchor constraintEqualToAnchor:detailsCard.leadingAnchor constant:8],
        [_textView.trailingAnchor constraintEqualToAnchor:detailsCard.trailingAnchor constant:-8],
        [_textView.bottomAnchor constraintEqualToAnchor:detailsCard.bottomAnchor constant:-8],
    ]];

    [_contentStack addArrangedSubview:summaryCard];
    [_contentStack addArrangedSubview:detailsCard];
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

    [self refreshNetworks:nil];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [_timer invalidate];
    _timer = [NSTimer scheduledTimerWithTimeInterval:2.0
                                              target:self
                                            selector:@selector(refreshNetworks:)
                                            userInfo:nil
                                             repeats:YES];
    [self refreshNetworks:nil];
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    [_timer invalidate];
    _timer = nil;
}

- (void)refreshNetworks:(id)sender {
    NSString *summary = ISHWorkspaceNetworkSummaryText();
    NSArray<NSString *> *lines = [summary componentsSeparatedByString:@"\n"];
    _summaryLabel.text = lines.firstObject ?: NSLocalizedString(@"Network unavailable", @"Networks tool summary fallback");
    if (lines.count > 1) {
        _textView.text = [[lines subarrayWithRange:NSMakeRange(1, lines.count - 1)] componentsJoinedByString:@"\n"];
    } else {
        _textView.text = NSLocalizedString(@"No active interfaces to display.", @"Networks tool empty state");
    }
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    _summaryLabel.textColor = self.workspaceTheme[@"accentAlt"];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _contentStack.spacing = ISHWorkspaceDensityValue(4, 8);
}

// As Storage's details card (-storageDetailsMinimumHeight): the scrolling text view gives the card
// no height, so the minimum is its height, and it follows the text size from 1.0 up.
- (CGFloat)networksDetailsMinimumHeight {
    return (ISHWorkspaceUsesPhoneLayout() ? 92.0 : 110.0) * MAX(1.0, self.workspaceTextScale);
}

- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    [self workspaceScaleLabel:_summaryLabel];
    _detailsMinimumHeightConstraint.constant = [self networksDetailsMinimumHeight];
}

@end
