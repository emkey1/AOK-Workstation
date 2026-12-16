//
//  WorkspaceClock.m
//  AOK-Workstation
//
//  The Clock applet: the time, the date and the time zone.
//

#import "WorkspaceInternal.h"

@implementation WorkspaceClockToolViewController {
    UIView *_heroCard;
    UILabel *_timeLabel;
    UILabel *_dateLabel;
    UILabel *_zoneLabel;
    UIStackView *_stackView;
    NSTimer *_timer;
    NSDateFormatter *_timeFormatter;
    NSDateFormatter *_dateFormatter;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Clock", @"Clock tool title");

    _timeFormatter = [NSDateFormatter new];
    _timeFormatter.timeStyle = NSDateFormatterMediumStyle;
    _timeFormatter.dateStyle = NSDateFormatterNoStyle;
    _dateFormatter = [NSDateFormatter new];
    _dateFormatter.dateStyle = NSDateFormatterFullStyle;
    _dateFormatter.timeStyle = NSDateFormatterNoStyle;

    _heroCard = [self workspaceThemeCardView];
    [self.toolContentView addSubview:_heroCard];

    _stackView = [UIStackView new];
    _stackView.axis = UILayoutConstraintAxisVertical;
    _stackView.spacing = 8;
    _stackView.translatesAutoresizingMaskIntoConstraints = NO;
    _stackView.alignment = UIStackViewAlignmentCenter;
    [_heroCard addSubview:_stackView];

    _timeLabel = [self workspaceThemeAccentLabelWithTextStyle:UIFontTextStyleLargeTitle monospaced:YES];
    _timeLabel.numberOfLines = 1;
    _timeLabel.adjustsFontSizeToFitWidth = YES;
    _timeLabel.minimumScaleFactor = 0.5;

    _dateLabel = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleTitle3 monospaced:NO];
    _dateLabel.numberOfLines = 0;
    _dateLabel.textAlignment = NSTextAlignmentCenter;
    _zoneLabel = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleFootnote monospaced:NO];
    _zoneLabel.textAlignment = NSTextAlignmentCenter;

    [_stackView addArrangedSubview:_timeLabel];
    [_stackView addArrangedSubview:_dateLabel];
    [_stackView addArrangedSubview:_zoneLabel];

    [NSLayoutConstraint activateConstraints:@[
        [_heroCard.centerXAnchor constraintEqualToAnchor:self.toolContentView.centerXAnchor],
        [_heroCard.centerYAnchor constraintEqualToAnchor:self.toolContentView.centerYAnchor],
        [_heroCard.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.toolContentView.leadingAnchor constant:10],
        [_heroCard.trailingAnchor constraintLessThanOrEqualToAnchor:self.toolContentView.trailingAnchor constant:-10],
        [_heroCard.widthAnchor constraintLessThanOrEqualToConstant:280],

        [_stackView.topAnchor constraintEqualToAnchor:_heroCard.topAnchor constant:8],
        [_stackView.leadingAnchor constraintEqualToAnchor:_heroCard.leadingAnchor constant:10],
        [_stackView.trailingAnchor constraintEqualToAnchor:_heroCard.trailingAnchor constant:-10],
        [_stackView.bottomAnchor constraintEqualToAnchor:_heroCard.bottomAnchor constant:-8],
    ]];

    // super's viewDidLoad already ran workspaceApplyTheme, but that was before these labels
    // existed, and nothing re-themes them until a theme-change notification fires. Apply the
    // theme now that the labels are built so they pick up the theme colors immediately instead
    // of keeping UILabel's default color (which is invisible against dark theme cards).
    [self workspaceApplyTheme];
    [self refreshClock:nil];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];

    CGFloat insetY = ISHWorkspaceDensityValue(4, 12);
    CGFloat insetX = ISHWorkspaceDensityValue(6, 16);
    CGRect bounds = UIEdgeInsetsInsetRect(self.toolContentView.bounds, UIEdgeInsetsMake(insetY, insetX, insetY, insetX));
    CGFloat width = MAX(1, CGRectGetWidth(bounds));
    CGFloat height = MAX(1, CGRectGetHeight(bounds));
    CGFloat timeFontSize = MIN(width * 0.22, height * 0.42);
    timeFontSize = MIN(MAX(timeFontSize, 18), 42);
    CGFloat dateFontSize = MIN(width * 0.055, height * 0.14);
    dateFontSize = MIN(MAX(dateFontSize, 9), 14);

    _timeLabel.font = [UIFont monospacedDigitSystemFontOfSize:timeFontSize weight:UIFontWeightBold];
    _dateLabel.font = [UIFont systemFontOfSize:dateFontSize weight:UIFontWeightSemibold];
    _zoneLabel.font = [UIFont systemFontOfSize:MAX(9, round(dateFontSize * 0.76)) weight:UIFontWeightMedium];
    _stackView.spacing = MAX(2, round(timeFontSize * 0.08));
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [_timer invalidate];
    _timer = [NSTimer scheduledTimerWithTimeInterval:1
                                              target:self
                                            selector:@selector(refreshClock:)
                                            userInfo:nil
                                             repeats:YES];
    [self refreshClock:nil];
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    [_timer invalidate];
    _timer = nil;
}

- (void)refreshClock:(id)sender {
    NSDate *now = NSDate.date;
    _timeLabel.text = [_timeFormatter stringFromDate:now];
    _dateLabel.text = [_dateFormatter stringFromDate:now];
    NSString *abbreviation = NSTimeZone.localTimeZone.abbreviation ?: NSLocalizedString(@"Local", @"time zone abbreviation fallback");
    _zoneLabel.text = [NSString stringWithFormat:@"%@  •  %@", abbreviation, NSTimeZone.localTimeZone.name ?: NSLocalizedString(@"Time Zone", @"time zone name fallback")];
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    UIColor *cardColor = theme[@"card"];
    // Render the hero card effectively opaque. At 0.88 the background gradient bled through the
    // card and dragged the readout's contrast below the descriptor's guarantee on darker themes;
    // the rest of the workspace's surfaces sit at ~0.95-0.98, so the clock was the odd one out.
    _heroCard.backgroundColor = [cardColor colorWithAlphaComponent:0.98];
    // The time is the focal readout and auto-shrinks in small windows, so hold it to a firmer
    // contrast floor than the shared 4.8 accent default. Re-correcting against the actual card
    // (not the averaged tool surface) keeps the date/zone legible on every theme too.
    _timeLabel.textColor = ISHWorkspaceThemeColorAdjustedForContrast(theme[@"accent"], cardColor, 5.5);
    _dateLabel.textColor = ISHWorkspaceThemeColorAdjustedForContrast(theme[@"primary"], cardColor, 7.0);
    _zoneLabel.textColor = ISHWorkspaceThemeColorAdjustedForContrast(theme[@"accentAlt"], cardColor, 4.6);
}

@end
