//
//  WorkspaceInfo.m
//  AOK-Workstation
//
//  The Info applet: what the device, the app and the guest are.
//

#import "Roots.h"
#import "WorkspaceInternal.h"

// Info's and Monitor's window follows the text size only while it still has a size the applet
// gave it -- its size at the previous scale, or its 1.0 size. A window someone has resized keeps
// their frame, and so does a restored one: the Workspace applies the saved frame before the saved
// scale, and that frame already has the size it had at that scale. The scroll view shows whatever
// no longer fits. The 1.0 size counts because it is the size the window opens at, and the one a
// window from before its text grew was saved at; a window found there grows on the next step.
// `autosizedSize` is the frame the last resize produced, because the Desktop clamps a size larger
// than its room and the clamped frame then matches none of the computed sizes.
static BOOL ISHWorkspaceSizesMatch(CGSize a, CGSize b) {
    return fabs(a.width - b.width) < 1.0 && fabs(a.height - b.height) < 1.0;
}

void ISHWorkspaceResizeWindowForTextScale(WorkspaceThemedToolViewController *viewController, CGSize defaultSize,
                                          CGSize previousSize, CGSize size, CGSize *autosizedSize) {
    ISHWorkspaceContainedWindowView *windowView = ISHWorkspaceWindowContainingResponder(viewController);
    if (windowView == nil)
        return;
    CGSize current = windowView.frame.size;
    if (!ISHWorkspaceSizesMatch(current, previousSize) && !ISHWorkspaceSizesMatch(current, *autosizedSize) &&
        !ISHWorkspaceSizesMatch(current, defaultSize))
        return;
    [(id) viewController.workspaceHostViewController resizeDesktopWindow:windowView toSize:size animated:YES];
    *autosizedSize = windowView.frame.size;
}

@interface WorkspaceInfoToolViewController () <WorkspaceTextScalable>
@end

@implementation WorkspaceInfoToolViewController {
    UIScrollView *_scrollView;
    UIStackView *_contentStack;
    UIStackView *_topRow;
    UIStackView *_bottomRow;
    WorkspaceGaugeView *_batteryGauge;
    UILabel *_batterySubtitle;
    WorkspaceGaugeView *_storageGauge;
    UILabel *_storageSubtitle;
    UILabel *_rootValueLabel;
    UILabel *_startupValueLabel;
    NSTimer *_timer;
    CGFloat _appliedTextScale;      // the scale the labels and window were last sized for; 0 is 1.0
    CGSize _autosizedWindowSize;
}

- (UIView *)infoMetricCardWithTitle:(NSString *)title valueLabel:(UILabel * __strong *)valueLabel {
    UIView *card = [self workspaceThemeCardView];
    CGFloat stackInset = ISHWorkspaceUsesPhoneLayout() ? 6.0 : 7.0;
    CGFloat minimumHeight = ISHWorkspaceUsesPhoneLayout() ? 50.0 : 58.0;

    UIStackView *stack = [UIStackView new];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 6;
    [card addSubview:stack];

    UILabel *titleLabel = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    titleLabel.text = [title uppercaseString];
    titleLabel.font = [UIFont systemFontOfSize:8 weight:UIFontWeightSemibold];
    titleLabel.textAlignment = NSTextAlignmentCenter;

    UILabel *label = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleTitle3 monospaced:NO];
    label.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    label.textAlignment = NSTextAlignmentCenter;
    label.numberOfLines = 2;
    label.adjustsFontSizeToFitWidth = YES;
    label.minimumScaleFactor = 0.55;

    [stack addArrangedSubview:titleLabel];
    [stack addArrangedSubview:label];

    [NSLayoutConstraint activateConstraints:@[
        [card.heightAnchor constraintGreaterThanOrEqualToConstant:minimumHeight],
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:stackInset],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:stackInset],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-stackInset],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-stackInset],
    ]];

    if (valueLabel != NULL)
        *valueLabel = label;
    return card;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Info", @"Info tool title");

    _scrollView = [UIScrollView new];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _scrollView.alwaysBounceVertical = YES;
    [self.toolContentView addSubview:_scrollView];

    _contentStack = [UIStackView new];
    _contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    _contentStack.axis = UILayoutConstraintAxisVertical;
    _contentStack.spacing = 6;
    [_scrollView addSubview:_contentStack];

    _topRow = [UIStackView new];
    _topRow.axis = UILayoutConstraintAxisHorizontal;
    _topRow.spacing = 6;
    _topRow.distribution = UIStackViewDistributionFillEqually;
    [_topRow addArrangedSubview:[self workspaceGaugeTileWithIcon:@"battery.100" caption:NSLocalizedString(@"Battery", @"Info tool tile caption") subtitleLabel:&_batterySubtitle gauge:&_batteryGauge]];
    [_topRow addArrangedSubview:[self workspaceGaugeTileWithIcon:@"internaldrive" caption:NSLocalizedString(@"Storage", @"Info tool tile caption") subtitleLabel:&_storageSubtitle gauge:&_storageGauge]];

    _bottomRow = [UIStackView new];
    _bottomRow.axis = UILayoutConstraintAxisHorizontal;
    _bottomRow.spacing = 6;
    _bottomRow.distribution = UIStackViewDistributionFillEqually;
    [_bottomRow addArrangedSubview:[self workspaceStatTileWithIcon:@"folder" caption:NSLocalizedString(@"Root", @"Info tool tile caption") valueLabel:&_rootValueLabel]];
    [_bottomRow addArrangedSubview:[self workspaceStatTileWithIcon:@"bolt" caption:NSLocalizedString(@"Startup", @"Info tool tile caption") valueLabel:&_startupValueLabel]];

    [_contentStack addArrangedSubview:_topRow];
    [_contentStack addArrangedSubview:_bottomRow];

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

    [self refreshInfo:nil];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    BOOL compactWidth = CGRectGetWidth(self.toolContentView.bounds) < 240;
    _topRow.axis = compactWidth ? UILayoutConstraintAxisVertical : UILayoutConstraintAxisHorizontal;
    _bottomRow.axis = compactWidth ? UILayoutConstraintAxisVertical : UILayoutConstraintAxisHorizontal;
    _topRow.distribution = compactWidth ? UIStackViewDistributionFill : UIStackViewDistributionFillEqually;
    _bottomRow.distribution = compactWidth ? UIStackViewDistributionFill : UIStackViewDistributionFillEqually;
    CGFloat spacing = ISHWorkspaceDensityValue(4, 8);
    _contentStack.spacing = spacing;
    _topRow.spacing = spacing;
    _bottomRow.spacing = spacing;
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    UIDevice.currentDevice.batteryMonitoringEnabled = YES;
    [_timer invalidate];
    _timer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                              target:self
                                            selector:@selector(refreshInfo:)
                                            userInfo:nil
                                             repeats:YES];
    [self refreshInfo:nil];
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    [_timer invalidate];
    _timer = nil;
    // Battery monitoring stays on. It is one process-wide switch, and the
    // kernel turned it on at launch for /proc/ish/BAT0 and
    // /sys/class/power_supply (kernel/BatteryStatus.m): turning it off here
    // took the battery away from every guest as soon as this applet closed.
}

- (void)refreshInfo:(id)sender {
    if (UIDevice.currentDevice.batteryState == UIDeviceBatteryStateUnknown || UIDevice.currentDevice.batteryLevel < 0) {
        _batteryGauge.progress = 0.0;
        _batteryGauge.valueText = @"--";
        _batterySubtitle.text = NSLocalizedString(@"Unavailable", @"battery status unavailable");
    } else {
        NSString *stateDescription = NSLocalizedString(@"On battery", @"battery state");
        switch (UIDevice.currentDevice.batteryState) {
            case UIDeviceBatteryStateCharging: stateDescription = NSLocalizedString(@"Charging", @"battery state"); break;
            case UIDeviceBatteryStateFull: stateDescription = NSLocalizedString(@"Full", @"battery state"); break;
            case UIDeviceBatteryStateUnplugged: stateDescription = NSLocalizedString(@"On battery", @"battery state"); break;
            case UIDeviceBatteryStateUnknown: break;
        }
        double level = MAX(0.0, MIN(1.0, (double) UIDevice.currentDevice.batteryLevel));
        _batteryGauge.progress = level;
        _batteryGauge.valueText = [NSString stringWithFormat:@"%ld%%", (long) llround(level * 100.0)];
        _batterySubtitle.text = stateDescription;
    }

    NSString *currentRoot = Roots.instance.bootedRoot ?: Roots.instance.rootToBoot;
    _rootValueLabel.text = currentRoot.length > 0 ? currentRoot : NSLocalizedString(@"Unavailable", @"no current root");

    NSDictionary<NSFileAttributeKey, id> *attributes =
        [NSFileManager.defaultManager attributesOfFileSystemForPath:NSHomeDirectory() error:nil];
    NSNumber *freeSize = attributes[NSFileSystemFreeSize];
    NSNumber *totalSize = attributes[NSFileSystemSize];
    if (freeSize != nil && totalSize != nil && totalSize.longLongValue > 0) {
        double used = (double) (totalSize.longLongValue - freeSize.longLongValue) / (double) totalSize.longLongValue;
        _storageGauge.progress = MAX(0.0, MIN(1.0, used));
        _storageGauge.valueText = [NSString stringWithFormat:@"%ld%%", (long) llround(used * 100.0)];
        _storageSubtitle.text = [NSString stringWithFormat:NSLocalizedString(@"%@ free", @"free storage; %@ is a size"),
                                 [NSByteCountFormatter stringFromByteCount:freeSize.longLongValue countStyle:NSByteCountFormatterCountStyleFile]];
    } else {
        _storageGauge.progress = 0.0;
        _storageGauge.valueText = @"--";
        _storageSubtitle.text = NSLocalizedString(@"Unavailable", @"storage status unavailable");
    }

    _startupValueLabel.text = ISHInitialWindowTitle();
}

// WorkspaceTextScalable. The readings scale: the Battery and Storage subtitles and the Root and
// Startup values. The tile captions and icons stay, and so do the gauges: WorkspaceGaugeView draws
// its percentage to fit the ring, and the ring's height is the tile's. The window grows with the
// text while it still has the size Info gave it (ISHWorkspaceResizeWindowForTextScale).
- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    [self workspaceScaleLabel:_batterySubtitle];
    [self workspaceScaleLabel:_storageSubtitle];
    [self workspaceScaleLabel:_rootValueLabel];
    [self workspaceScaleLabel:_startupValueLabel];
    CGFloat previousScale = _appliedTextScale > 0 ? _appliedTextScale : 1.0;
    _appliedTextScale = self.workspaceTextScale;
    if (fabs(_appliedTextScale - previousScale) < 0.001)
        return;
    ISHWorkspaceResizeWindowForTextScale(self, ISHWorkspacePreferredToolContentSize(ISHWorkspaceToolInfoIdentifier),
                                         ISHWorkspaceInfoContentSizeForTextScale(previousScale),
                                         ISHWorkspaceInfoContentSizeForTextScale(_appliedTextScale),
                                         &_autosizedWindowSize);
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    _storageGauge.fillColor = self.workspaceTheme[@"accentAlt"];
}

@end
