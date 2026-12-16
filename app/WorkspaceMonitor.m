//
//  WorkspaceMonitor.m
//  AOK-Workstation
//
//  The Monitor applet: the app's memory, the device's uptime and network, as gauges.
//

#import <mach/mach.h>
#import <mach/task_info.h>
#import "Roots.h"
#import "WorkspaceInternal.h"

static NSString *ISHWorkspacePrimaryNetworkLine(void) {
    NSArray<NSString *> *lines = [ISHWorkspaceNetworkSummaryText() componentsSeparatedByString:@"\n"];
    if (lines.count >= 2)
        return lines[1];
    return lines.firstObject ?: NSLocalizedString(@"Network: unavailable", @"network summary");
}

static NSString *ISHWorkspaceDurationString(NSTimeInterval interval) {
    NSInteger totalSeconds = MAX(0, (NSInteger) llround(interval));
    NSInteger days = totalSeconds / 86400;
    NSInteger hours = (totalSeconds % 86400) / 3600;
    NSInteger minutes = (totalSeconds % 3600) / 60;
    NSInteger seconds = totalSeconds % 60;
    if (days > 0)
        return [NSString stringWithFormat:NSLocalizedString(@"%ldd %02ldh %02ldm", @"uptime: days, hours, minutes"), (long) days, (long) hours, (long) minutes];
    if (hours > 0)
        return [NSString stringWithFormat:NSLocalizedString(@"%ldh %02ldm %02lds", @"uptime: hours, minutes, seconds"), (long) hours, (long) minutes, (long) seconds];
    return [NSString stringWithFormat:NSLocalizedString(@"%ldm %02lds", @"uptime: minutes, seconds"), (long) minutes, (long) seconds];
}

static BOOL ISHWorkspaceMemoryUsage(uint64_t *footprint, uint64_t *resident, uint64_t *physical) {
    if (footprint != NULL)
        *footprint = 0;
    if (resident != NULL)
        *resident = 0;
    if (physical != NULL)
        *physical = NSProcessInfo.processInfo.physicalMemory;

    task_vm_info_data_t vmInfo;
    mach_msg_type_number_t vmInfoCount = TASK_VM_INFO_COUNT;
    kern_return_t result = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t) &vmInfo, &vmInfoCount);
    if (result == KERN_SUCCESS) {
        if (footprint != NULL)
            *footprint = vmInfo.phys_footprint;
        if (resident != NULL)
            *resident = vmInfo.resident_size;
        return YES;
    }

    task_basic_info_data_t basicInfo;
    mach_msg_type_number_t basicInfoCount = TASK_BASIC_INFO_COUNT;
    result = task_info(mach_task_self(), TASK_BASIC_INFO, (task_info_t) &basicInfo, &basicInfoCount);
    if (result == KERN_SUCCESS) {
        if (footprint != NULL)
            *footprint = basicInfo.resident_size;
        if (resident != NULL)
            *resident = basicInfo.resident_size;
        return YES;
    }
    return NO;
}

@interface WorkspaceMonitorToolViewController () <WorkspaceTextScalable>
@end

@implementation WorkspaceMonitorToolViewController {
    UIScrollView *_scrollView;
    UIStackView *_contentStack;
    UIStackView *_gaugeRow;
    UIStackView *_gaugeRow2;
    WorkspaceGaugeView *_cpuGauge;
    UILabel *_cpuSubtitle;
    WorkspaceGaugeView *_memoryGauge;
    UILabel *_memorySubtitle;
    WorkspaceGaugeView *_batteryGauge;
    UILabel *_batterySubtitle;
    WorkspaceGaugeView *_storageGauge;
    UILabel *_storageSubtitle;
    UILabel *_uptimeValueLabel;
    UILabel *_rootValueLabel;
    UILabel *_networkValueLabel;
    UILabel *_startupValueLabel;
    UILabel *_liveValueLabel;
    NSMutableArray<UILabel *> *_detailRowLabels;   // title and value of each detail row
    NSTimer *_timer;
    natural_t _previousCPUTicks[CPU_STATE_MAX];
    BOOL _hasPreviousCPUSample;
    CGFloat _appliedTextScale;      // the scale the labels and window were last sized for; 0 is 1.0
    CGSize _autosizedWindowSize;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Monitor", @"Monitor tool title");

    _scrollView = [UIScrollView new];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _scrollView.alwaysBounceVertical = YES;
    [self.toolContentView addSubview:_scrollView];

    _contentStack = [UIStackView new];
    _contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    _contentStack.axis = UILayoutConstraintAxisVertical;
    _contentStack.spacing = 8;
    [_scrollView addSubview:_contentStack];

    _gaugeRow = [UIStackView new];
    _gaugeRow.axis = UILayoutConstraintAxisHorizontal;
    _gaugeRow.spacing = 8;
    _gaugeRow.distribution = UIStackViewDistributionFillEqually;
    [_gaugeRow addArrangedSubview:[self workspaceGaugeTileWithIcon:@"cpu" caption:NSLocalizedString(@"CPU", @"Monitor tool gauge caption") subtitleLabel:&_cpuSubtitle gauge:&_cpuGauge]];
    [_gaugeRow addArrangedSubview:[self workspaceGaugeTileWithIcon:@"memorychip" caption:NSLocalizedString(@"Memory", @"Monitor tool gauge caption") subtitleLabel:&_memorySubtitle gauge:&_memoryGauge]];
    [_contentStack addArrangedSubview:_gaugeRow];

    _gaugeRow2 = [UIStackView new];
    _gaugeRow2.axis = UILayoutConstraintAxisHorizontal;
    _gaugeRow2.spacing = 8;
    _gaugeRow2.distribution = UIStackViewDistributionFillEqually;
    [_gaugeRow2 addArrangedSubview:[self workspaceGaugeTileWithIcon:@"battery.100" caption:NSLocalizedString(@"Battery", @"Monitor tool gauge caption") subtitleLabel:&_batterySubtitle gauge:&_batteryGauge]];
    [_gaugeRow2 addArrangedSubview:[self workspaceGaugeTileWithIcon:@"internaldrive" caption:NSLocalizedString(@"Storage", @"Monitor tool gauge caption") subtitleLabel:&_storageSubtitle gauge:&_storageGauge]];
    [_contentStack addArrangedSubview:_gaugeRow2];

    NSArray<UIView *> *detailRows = @[
        [self workspaceIconRowWithIcon:@"clock" title:NSLocalizedString(@"Uptime", @"Monitor tool row title") valueLabel:&_uptimeValueLabel],
        [self workspaceIconRowWithIcon:@"folder" title:NSLocalizedString(@"Root", @"Monitor tool row title") valueLabel:&_rootValueLabel],
        [self workspaceIconRowWithIcon:@"network" title:NSLocalizedString(@"Network", @"Monitor tool row title") valueLabel:&_networkValueLabel],
        [self workspaceIconRowWithIcon:@"bolt" title:NSLocalizedString(@"Startup", @"Monitor tool row title") valueLabel:&_startupValueLabel],
        [self workspaceIconRowWithIcon:@"square.grid.2x2" title:NSLocalizedString(@"Live", @"Monitor tool row title (live scenes and terminals)") valueLabel:&_liveValueLabel],
    ];
    [_contentStack addArrangedSubview:[self workspaceRowsCardWithRows:detailRows]];
    // The text scale needs each row's title as well as its value, and the row helper hands back
    // only the value.
    _detailRowLabels = [NSMutableArray array];
    for (UIView *row in detailRows) {
        if (![row isKindOfClass:UIStackView.class])
            continue;
        for (UIView *view in ((UIStackView *) row).arrangedSubviews) {
            if ([view isKindOfClass:UILabel.class])
                [_detailRowLabels addObject:(UILabel *) view];
        }
    }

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

    [self refreshMonitor:nil];

    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(monitorGaugeStyleDidChange)
                                               name:ISHWorkspaceGaugeStyleDidChangeNotification
                                             object:nil];
}

- (void)monitorGaugeStyleDidChange {
    // Ring vs bar gauges differ in height, so resize the window to the new style (deferred so the
    // gauges re-lay-out first) — keeps both gauge rows visible instead of clipping or floating.
    // At the window's text size, or a larger detail card is clipped. And this Monitor's own window:
    // looking one up by tool identifier found the frontmost Monitor, whichever that was.
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        WorkspaceMonitorToolViewController *strongSelf = weakSelf;
        ISHWorkspaceContainedWindowView *windowView = ISHWorkspaceWindowContainingResponder(strongSelf);
        if (windowView == nil)
            return;
        [(id) strongSelf.workspaceHostViewController resizeDesktopWindow:windowView
                                                                   toSize:ISHWorkspaceMonitorContentSizeForTextScale(strongSelf.workspaceTextScale)
                                                                 animated:YES];
        strongSelf->_autosizedWindowSize = windowView.frame.size;
    });
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    UIDevice.currentDevice.batteryMonitoringEnabled = YES;
    [_timer invalidate];
    _timer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                              target:self
                                            selector:@selector(refreshMonitor:)
                                            userInfo:nil
                                             repeats:YES];
    [self refreshMonitor:nil];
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

- (UILabel *)monitorValueLabelWithMonospaced:(BOOL)monospaced {
    UILabel *label = monospaced
        ? [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:YES]
        : [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    label.numberOfLines = 1;
    UIFont *font = nil;
    if (monospaced) {
        if (@available(iOS 13.0, *)) {
            font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
        } else {
            font = [UIFont fontWithName:@"Menlo-Regular" size:12] ?: [UIFont systemFontOfSize:12];
        }
    } else {
        font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    }
    label.font = font;
    return label;
}

- (UIView *)monitorCardWithContent:(UIView *)contentView {
    UIView *card = [self workspaceThemeCardView];

    contentView.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:contentView];
    [NSLayoutConstraint activateConstraints:@[
        [contentView.topAnchor constraintEqualToAnchor:card.topAnchor constant:6],
        [contentView.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:6],
        [contentView.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-6],
        [contentView.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-6],
    ]];
    return card;
}

- (UIView *)monitorBarCardWithTitle:(NSString *)title
                         titleLabel:(UILabel * __strong *)titleLabel
                       progressView:(UIProgressView * __strong *)progressView
                        detailLabel:(UILabel * __strong *)detailLabel {
    UIStackView *stack = [UIStackView new];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 4;

    UILabel *headingLabel = [self monitorValueLabelWithMonospaced:NO];
    headingLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    headingLabel.text = title;
    [stack addArrangedSubview:headingLabel];

    UIProgressView *bar = [self workspaceThemeProgressView];
    [stack addArrangedSubview:bar];

    if (titleLabel != NULL)
        *titleLabel = headingLabel;
    if (progressView != NULL)
        *progressView = bar;
    if (detailLabel != NULL)
        *detailLabel = nil;
    return [self monitorCardWithContent:stack];
}

- (UIView *)monitorKeyValueRowWithTitle:(NSString *)title valueLabel:(UILabel * __strong *)valueLabel {
    UIStackView *row = [UIStackView new];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 4;
    row.alignment = UIStackViewAlignmentFirstBaseline;

    UILabel *titleLabel = [self monitorValueLabelWithMonospaced:NO];
    titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
    titleLabel.text = title;
    titleLabel.textColor = self.workspaceTheme[@"secondary"];

    UILabel *detail = [self monitorValueLabelWithMonospaced:YES];
    detail.textAlignment = NSTextAlignmentRight;

    [row addArrangedSubview:titleLabel];
    [row addArrangedSubview:detail];
    [titleLabel setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [detail setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];

    if (valueLabel != NULL)
        *valueLabel = detail;
    return row;
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    BOOL compactWidth = CGRectGetWidth(self.toolContentView.bounds) < 240;
    UILayoutConstraintAxis gaugeAxis = compactWidth ? UILayoutConstraintAxisVertical : UILayoutConstraintAxisHorizontal;
    UIStackViewDistribution gaugeDist = compactWidth ? UIStackViewDistributionFill : UIStackViewDistributionFillEqually;
    _gaugeRow.axis = gaugeAxis;
    _gaugeRow.distribution = gaugeDist;
    _gaugeRow2.axis = gaugeAxis;
    _gaugeRow2.distribution = gaugeDist;
    _contentStack.spacing = ISHWorkspaceDensityValue(4, 8);
}

- (double)sampleSystemCPURatio {
    host_cpu_load_info_data_t cpuInfo;
    mach_msg_type_number_t cpuInfoCount = HOST_CPU_LOAD_INFO_COUNT;
    mach_port_t hostPort = mach_host_self();
    kern_return_t result = host_statistics(hostPort, HOST_CPU_LOAD_INFO, (host_info_t) &cpuInfo, &cpuInfoCount);
    mach_port_deallocate(mach_task_self(), hostPort);
    if (result != KERN_SUCCESS)
        return -1.0;

    uint64_t totalTicks = 0;
    uint64_t activeTicks = 0;
    for (NSUInteger index = 0; index < CPU_STATE_MAX; index++) {
        natural_t currentTicks = cpuInfo.cpu_ticks[index];
        natural_t previousTicks = _hasPreviousCPUSample ? _previousCPUTicks[index] : 0;
        uint64_t delta = _hasPreviousCPUSample ? (uint64_t) (currentTicks - previousTicks) : (uint64_t) currentTicks;
        totalTicks += delta;
        if (index != CPU_STATE_IDLE)
            activeTicks += delta;
        _previousCPUTicks[index] = currentTicks;
    }
    _hasPreviousCPUSample = YES;
    if (totalTicks == 0)
        return 0.0;
    return (double) activeTicks / (double) totalTicks;
}

- (void)refreshMonitor:(id)sender {
    double cpuRatio = [self sampleSystemCPURatio];
    if (cpuRatio >= 0.0) {
        _cpuGauge.progress = cpuRatio;
        _cpuGauge.valueText = [NSString stringWithFormat:@"%ld%%", (long) llround(cpuRatio * 100.0)];
        _cpuSubtitle.text = NSLocalizedString(@"load", @"Monitor CPU gauge subtitle");
    } else {
        _cpuGauge.progress = 0.0;
        _cpuGauge.valueText = @"--";
        _cpuSubtitle.text = NSLocalizedString(@"n/a", @"Monitor gauge subtitle when unavailable");
    }

    uint64_t footprint = 0;
    uint64_t physical = 0;
    BOOL hasMemory = ISHWorkspaceMemoryUsage(&footprint, NULL, &physical);
    if (hasMemory && physical > 0) {
        double memoryRatio = (double) footprint / (double) physical;
        _memoryGauge.progress = memoryRatio;
        _memoryGauge.valueText = [NSString stringWithFormat:@"%ld%%", (long) llround(memoryRatio * 100.0)];
        _memorySubtitle.text = NSLocalizedString(@"in use", @"Monitor memory gauge subtitle");
    } else {
        _memoryGauge.progress = 0.0;
        _memoryGauge.valueText = @"--";
        _memorySubtitle.text = NSLocalizedString(@"n/a", @"Monitor gauge subtitle when unavailable");
    }

    if (UIDevice.currentDevice.batteryState == UIDeviceBatteryStateUnknown || UIDevice.currentDevice.batteryLevel < 0) {
        _batteryGauge.progress = 0.0;
        _batteryGauge.valueText = @"--";
        _batterySubtitle.text = NSLocalizedString(@"n/a", @"Monitor gauge subtitle when unavailable");
    } else {
        NSString *batteryState = NSLocalizedString(@"on battery", @"Monitor battery state");
        switch (UIDevice.currentDevice.batteryState) {
            case UIDeviceBatteryStateCharging: batteryState = NSLocalizedString(@"charging", @"Monitor battery state"); break;
            case UIDeviceBatteryStateFull: batteryState = NSLocalizedString(@"full", @"Monitor battery state"); break;
            case UIDeviceBatteryStateUnplugged: batteryState = NSLocalizedString(@"on battery", @"Monitor battery state"); break;
            case UIDeviceBatteryStateUnknown: break;
        }
        double level = MAX(0.0, MIN(1.0, (double) UIDevice.currentDevice.batteryLevel));
        _batteryGauge.progress = level;
        _batteryGauge.valueText = [NSString stringWithFormat:@"%ld%%", (long) llround(level * 100.0)];
        _batterySubtitle.text = batteryState;
    }

    NSDictionary<NSFileAttributeKey, id> *fsAttributes =
        [NSFileManager.defaultManager attributesOfFileSystemForPath:NSHomeDirectory() error:nil];
    NSNumber *freeSize = fsAttributes[NSFileSystemFreeSize];
    NSNumber *totalSize = fsAttributes[NSFileSystemSize];
    if (freeSize != nil && totalSize != nil && totalSize.longLongValue > 0) {
        double used = (double) (totalSize.longLongValue - freeSize.longLongValue) / (double) totalSize.longLongValue;
        _storageGauge.progress = MAX(0.0, MIN(1.0, used));
        _storageGauge.valueText = [NSString stringWithFormat:@"%ld%%", (long) llround(used * 100.0)];
        _storageSubtitle.text = [NSString stringWithFormat:NSLocalizedString(@"%@ free", @"free storage; %@ is a size"),
                                 [NSByteCountFormatter stringFromByteCount:freeSize.longLongValue countStyle:NSByteCountFormatterCountStyleFile]];
    } else {
        _storageGauge.progress = 0.0;
        _storageGauge.valueText = @"--";
        _storageSubtitle.text = NSLocalizedString(@"n/a", @"Monitor gauge subtitle when unavailable");
    }

    NSUInteger sceneCount = 0;
    if (@available(iOS 13.0, *)) {
        sceneCount = UIApplication.sharedApplication.connectedScenes.count;
    }
    NSString *currentRoot = Roots.instance.bootedRoot ?: Roots.instance.rootToBoot;
    _uptimeValueLabel.text = ISHWorkspaceDurationString(NSProcessInfo.processInfo.systemUptime);
    _rootValueLabel.text = currentRoot.length > 0 ? currentRoot : NSLocalizedString(@"unavailable", @"Monitor: no current root");
    _networkValueLabel.text = ISHWorkspacePrimaryNetworkLine();
    _startupValueLabel.text = ISHInitialWindowTitle();
    _liveValueLabel.text = [NSString stringWithFormat:NSLocalizedString(@"%lu scenes · %lu terminals", @"Monitor live counts"),
                            (unsigned long) sceneCount,
                            (unsigned long) [Terminal activeTerminals].count];
}

// WorkspaceTextScalable. The readings scale: the four tile subtitles and both columns of the
// detail rows. The tile captions, icons and gauges stay, as in Info. The window grows with the
// text while it still has the size Monitor gave it; a gauge style change sizes it for the text
// either way (-monitorGaugeStyleDidChange).
- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    [self workspaceScaleLabel:_cpuSubtitle];
    [self workspaceScaleLabel:_memorySubtitle];
    [self workspaceScaleLabel:_batterySubtitle];
    [self workspaceScaleLabel:_storageSubtitle];
    for (UILabel *label in _detailRowLabels)
        [self workspaceScaleLabel:label];
    CGFloat previousScale = _appliedTextScale > 0 ? _appliedTextScale : 1.0;
    _appliedTextScale = self.workspaceTextScale;
    if (fabs(_appliedTextScale - previousScale) < 0.001)
        return;
    ISHWorkspaceResizeWindowForTextScale(self, ISHWorkspacePreferredToolContentSize(ISHWorkspaceToolMonitorIdentifier),
                                         ISHWorkspaceMonitorContentSizeForTextScale(previousScale),
                                         ISHWorkspaceMonitorContentSizeForTextScale(_appliedTextScale),
                                         &_autosizedWindowSize);
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    _memoryGauge.fillColor = self.workspaceTheme[@"accentAlt"];
    _storageGauge.fillColor = self.workspaceTheme[@"accentAlt"];
}

@end
