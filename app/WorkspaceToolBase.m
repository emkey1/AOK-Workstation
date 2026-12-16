//
//  WorkspaceToolBase.m
//  AOK-Workstation
//
//  What the Workspace's tools are built on: WorkspaceThemedToolViewController,
//  the gauge view and the tools' scaled font size.
//

#import "WorkspaceInternal.h"

@implementation WorkspaceGaugeView

- (instancetype)initWithFrame:(CGRect)frame {
    if (self = [super initWithFrame:frame]) {
        self.backgroundColor = UIColor.clearColor;
        self.contentMode = UIViewContentModeRedraw;
        _progress = 0.0;
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(gaugeStyleDidChange)
                                                   name:ISHWorkspaceGaugeStyleDidChangeNotification
                                                 object:nil];
    }
    return self;
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self name:ISHWorkspaceGaugeStyleDidChangeNotification object:nil];
}

- (void)gaugeStyleDidChange {
    [self invalidateIntrinsicContentSize];
    [self setNeedsDisplay];
}

- (void)setProgress:(double)progress { _progress = MAX(0.0, MIN(1.0, progress)); [self setNeedsDisplay]; }
- (void)setValueText:(NSString *)valueText { _valueText = [valueText copy]; [self setNeedsDisplay]; }
- (void)setFillColor:(UIColor *)fillColor { _fillColor = fillColor; [self setNeedsDisplay]; }
- (void)setTrackColor:(UIColor *)trackColor { _trackColor = trackColor; [self setNeedsDisplay]; }
- (void)setValueColor:(UIColor *)valueColor { _valueColor = valueColor; [self setNeedsDisplay]; }
- (void)setCompact:(BOOL)compact {
    if (_compact == compact) return;
    _compact = compact;
    [self invalidateIntrinsicContentSize];
    [self setNeedsDisplay];
}

- (CGSize)intrinsicContentSize {
    if (ISHWorkspaceUsesRingGauges()) {
        CGFloat dim = _compact ? 32.0 : (ISHWorkspaceUsesPhoneLayout() ? 42.0 : 54.0);
        return CGSizeMake(UIViewNoIntrinsicMetric, dim);
    }
    return CGSizeMake(UIViewNoIntrinsicMetric, _compact ? 20.0 : 28.0);
}

- (void)drawRect:(CGRect)rect {
    (void) rect;
    UIColor *fill = self.fillColor ?: UIColor.systemTealColor;
    UIColor *track = self.trackColor ?: [UIColor colorWithWhite:0.5 alpha:0.25];
    UIColor *valueColor = self.valueColor ?: fill;
    NSString *text = self.valueText ?: @"";
    CGRect b = self.bounds;
    double clamped = MAX(0.0, MIN(1.0, self.progress));

    if (ISHWorkspaceUsesRingGauges()) {
        CGFloat dim = MIN(CGRectGetWidth(b), CGRectGetHeight(b));
        CGFloat lineWidth = MAX(6.0, dim * 0.11);
        CGFloat radius = (dim - lineWidth) / 2.0 - 1.0;
        if (radius <= 1.0)
            return;
        CGPoint center = CGPointMake(CGRectGetMidX(b), CGRectGetMidY(b));
        UIBezierPath *trackPath = [UIBezierPath bezierPathWithArcCenter:center radius:radius startAngle:0 endAngle:(2 * M_PI) clockwise:YES];
        trackPath.lineWidth = lineWidth;
        [track setStroke];
        [trackPath stroke];
        if (clamped > 0.0) {
            CGFloat start = -M_PI_2;
            UIBezierPath *progressPath = [UIBezierPath bezierPathWithArcCenter:center radius:radius startAngle:start endAngle:(start + (2 * M_PI * clamped)) clockwise:YES];
            progressPath.lineWidth = lineWidth;
            progressPath.lineCapStyle = kCGLineCapRound;
            [fill setStroke];
            [progressPath stroke];
        }
        if (text.length > 0) {
            UIFont *font = [UIFont systemFontOfSize:MAX(8.5, radius * 0.66) weight:UIFontWeightBold];
            NSMutableParagraphStyle *para = [NSMutableParagraphStyle new];
            para.alignment = NSTextAlignmentCenter;
            NSDictionary *attrs = @{NSFontAttributeName: font, NSForegroundColorAttributeName: valueColor, NSParagraphStyleAttributeName: para};
            CGSize ts = [text sizeWithAttributes:attrs];
            [text drawInRect:CGRectMake(CGRectGetMinX(b), center.y - (ts.height / 2.0), CGRectGetWidth(b), ts.height) withAttributes:attrs];
        }
        return;
    }

    CGFloat barHeight = _compact ? 5.0 : 7.0;
    CGFloat barY = CGRectGetMaxY(b) - barHeight;
    if (text.length > 0) {
        UIFont *font = [UIFont systemFontOfSize:(_compact ? 11.0 : 14.0) weight:UIFontWeightBold];
        NSDictionary *attrs = @{NSFontAttributeName: font, NSForegroundColorAttributeName: valueColor};
        [text drawAtPoint:CGPointMake(CGRectGetMinX(b), CGRectGetMinY(b)) withAttributes:attrs];
    }
    UIBezierPath *barTrack = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(CGRectGetMinX(b), barY, CGRectGetWidth(b), barHeight) cornerRadius:(barHeight / 2.0)];
    [track setFill];
    [barTrack fill];
    CGFloat fillWidth = CGRectGetWidth(b) * clamped;
    if (fillWidth > 0.5) {
        UIBezierPath *barFill = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(CGRectGetMinX(b), barY, MAX(barHeight, fillWidth), barHeight) cornerRadius:(barHeight / 2.0)];
        [fill setFill];
        [barFill fill];
    }
}

@end

@implementation WorkspaceThemedToolViewController {
    CAGradientLayer *_backgroundGradientLayer;
    UIView *_toolContentView;
    NSMutableArray<UIImageView *> *_trackedAccentIconViews;
    NSMutableArray<WorkspaceGaugeView *> *_trackedGaugeViews;
    NSMutableArray<UIView *> *_trackedCardViews;
    NSMutableArray<UILabel *> *_trackedPrimaryLabels;
    NSMutableArray<UILabel *> *_trackedSecondaryLabels;
    NSMutableArray<UILabel *> *_trackedAccentLabels;
    NSMutableArray<UITextView *> *_trackedTextViews;
    NSMutableArray<UIProgressView *> *_trackedProgressViews;
    CGFloat _workspaceTextScale;   // 0 until set, which reads as 1.0
    // -workspaceScaleLabel: bookkeeping: the unscaled font each label was given,
    // and the font this class last set, to notice when the applet sets another.
    NSMapTable<UILabel *, UIFont *> *_textScaleBaseFonts;
    NSMapTable<UILabel *, UIFont *> *_textScaleAppliedFonts;
}

- (void)viewDidLoad {
    [super viewDidLoad];

    _trackedCardViews = [NSMutableArray array];
    _trackedPrimaryLabels = [NSMutableArray array];
    _trackedSecondaryLabels = [NSMutableArray array];
    _trackedAccentLabels = [NSMutableArray array];
    _trackedTextViews = [NSMutableArray array];
    _trackedProgressViews = [NSMutableArray array];
    _trackedAccentIconViews = [NSMutableArray array];
    _trackedGaugeViews = [NSMutableArray array];

    self.view.clipsToBounds = YES;
    self.view.backgroundColor = UIColor.blackColor;

    _backgroundGradientLayer = [CAGradientLayer layer];
    _backgroundGradientLayer.startPoint = CGPointMake(0.12, 0.0);
    _backgroundGradientLayer.endPoint = CGPointMake(0.88, 1.0);
    [self.view.layer insertSublayer:_backgroundGradientLayer atIndex:0];

    _toolContentView = [UIView new];
    _toolContentView.translatesAutoresizingMaskIntoConstraints = NO;
    _toolContentView.backgroundColor = UIColor.clearColor;
    [self.view addSubview:_toolContentView];

    [NSLayoutConstraint activateConstraints:@[
        [_toolContentView.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [_toolContentView.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [_toolContentView.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
        [_toolContentView.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor],
    ]];

    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(workspaceThemeDidChange:)
                                               name:ISHWorkspaceToolThemeDidChangeNotification
                                             object:nil];
    [self workspaceApplyTheme];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    // Subclasses build their views after [super viewDidLoad] has already run workspaceApplyTheme,
    // so re-apply it here, once every subclass view exists. Without this a tool's labels keep
    // UILabel's default color until a theme-change notification happens to fire (the bug that
    // left the Clock readout invisible on dark themes).
    [self workspaceApplyTheme];
    // The same for a text size set before the subclass had built its views --
    // a restore can set it that early.
    if (fabs(self.workspaceTextScale - 1.0) > 0.001)
        [self workspaceApplyTextScale];
}

- (CGFloat)workspaceTextScale {
    return _workspaceTextScale > 0 ? _workspaceTextScale : 1.0;
}

- (void)setWorkspaceTextScale:(CGFloat)workspaceTextScale {
    CGFloat clamped = ISHWorkspaceClampedTextScale(workspaceTextScale);
    if (fabs(clamped - self.workspaceTextScale) < 0.001)
        return;
    _workspaceTextScale = clamped;
    if (self.isViewLoaded)
        [self workspaceApplyTextScale];
}

- (CGFloat)workspaceScaledFontSize:(CGFloat)size {
    return round(size * self.workspaceTextScale * 2.0) / 2.0;
}

- (void)workspaceApplyTextScale {
    [self workspaceApplyTrackedTextViewFonts];
}

- (void)workspaceScaleLabel:(UILabel *)label {
    if (label.font == nil)
        return;
    if (_textScaleBaseFonts == nil) {
        _textScaleBaseFonts = [NSMapTable weakToStrongObjectsMapTable];
        _textScaleAppliedFonts = [NSMapTable weakToStrongObjectsMapTable];
    }
    UIFont *base = [_textScaleBaseFonts objectForKey:label];
    UIFont *applied = [_textScaleAppliedFonts objectForKey:label];
    if (base == nil || applied == nil || ![label.font isEqual:applied])
        base = label.font;
    UIFont *scaled = [base fontWithSize:[self workspaceScaledFontSize:base.pointSize]];
    label.font = scaled;
    [_textScaleBaseFonts setObject:base forKey:label];
    [_textScaleAppliedFonts setObject:scaled forKey:label];
}

// The monospaced text views -workspaceThemeTextView makes. One place for their
// size, shared by the factory, the theme and the text scale -- the theme used
// to reset it without the scale (and without the factory's phone sizes).
- (void)workspaceApplyTrackedTextViewFonts {
    CGFloat pointSize = [self workspaceScaledFontSize:ISHWorkspaceThemeTextViewFontSize()];
    for (UITextView *textView in _trackedTextViews) {
        if (@available(iOS 13.0, *)) {
            textView.font = [UIFont monospacedSystemFontOfSize:pointSize weight:UIFontWeightRegular];
        } else {
            textView.font = [UIFont fontWithName:@"Menlo-Regular" size:pointSize] ?: [UIFont systemFontOfSize:pointSize];
        }
    }
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self
                                                  name:ISHWorkspaceToolThemeDidChangeNotification
                                                object:nil];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _backgroundGradientLayer.frame = self.view.bounds;
    CGFloat width = CGRectGetWidth(_toolContentView.bounds);
    BOOL compact = (width > 0.0 && width < 330.0);
    for (WorkspaceGaugeView *gaugeView in _trackedGaugeViews) {
        gaugeView.compact = compact;
    }
}

- (UIView *)toolContentView {
    return _toolContentView;
}

- (NSDictionary<NSString *, UIColor *> *)workspaceTheme {
    return ISHWorkspaceThemeDescriptor();
}

- (UILabel *)workspaceThemeLabelWithTextStyle:(UIFontTextStyle)textStyle
                                   monospaced:(BOOL)monospaced
                                      tracker:(NSMutableArray<UILabel *> *)tracker {
    UILabel *label = [UILabel new];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.numberOfLines = 0;
    CGFloat pointSize = ISHWorkspaceThemeFontSize(textStyle);
    UIFont *font = [UIFont systemFontOfSize:pointSize];
    if (monospaced) {
        if (@available(iOS 13.0, *)) {
            font = [UIFont monospacedSystemFontOfSize:pointSize weight:UIFontWeightMedium];
        } else {
            font = [UIFont fontWithName:@"Menlo-Regular" size:pointSize] ?: font;
        }
    }
    label.font = font;
    [tracker addObject:label];
    return label;
}

- (UILabel *)workspaceThemePrimaryLabelWithTextStyle:(UIFontTextStyle)textStyle monospaced:(BOOL)monospaced {
    return [self workspaceThemeLabelWithTextStyle:textStyle monospaced:monospaced tracker:_trackedPrimaryLabels];
}

- (UILabel *)workspaceThemeSecondaryLabelWithTextStyle:(UIFontTextStyle)textStyle monospaced:(BOOL)monospaced {
    return [self workspaceThemeLabelWithTextStyle:textStyle monospaced:monospaced tracker:_trackedSecondaryLabels];
}

- (UILabel *)workspaceThemeAccentLabelWithTextStyle:(UIFontTextStyle)textStyle monospaced:(BOOL)monospaced {
    return [self workspaceThemeLabelWithTextStyle:textStyle monospaced:monospaced tracker:_trackedAccentLabels];
}

- (UIView *)workspaceThemeCardView {
    UIView *card = [UIView new];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    CGFloat compactCornerRadius = ISHWorkspaceUsesPhoneLayout() ? 10.0 : 14.0;
    CGFloat roomyCornerRadius = ISHWorkspaceUsesPhoneLayout() ? 16.0 : 22.0;
    card.layer.cornerRadius = ISHWorkspaceDensityValue(compactCornerRadius, roomyCornerRadius);
    card.layer.borderWidth = 1;
    card.layer.shadowColor = UIColor.blackColor.CGColor;
    card.layer.shadowOpacity = 0.16;
    card.layer.shadowRadius = ISHWorkspaceDensityValue(ISHWorkspaceUsesPhoneLayout() ? 7.0 : 10.0,
                                                       ISHWorkspaceUsesPhoneLayout() ? 12.0 : 18.0);
    card.layer.shadowOffset = CGSizeMake(0, ISHWorkspaceDensityValue(ISHWorkspaceUsesPhoneLayout() ? 4.0 : 6.0,
                                                                     ISHWorkspaceUsesPhoneLayout() ? 7.0 : 10.0));
    [_trackedCardViews addObject:card];
    return card;
}

- (UITextView *)workspaceThemeTextView {
    UITextView *textView = [UITextView new];
    textView.translatesAutoresizingMaskIntoConstraints = NO;
    textView.editable = NO;
    textView.alwaysBounceVertical = YES;
    textView.backgroundColor = UIColor.clearColor;
    [_trackedTextViews addObject:textView];
    [self workspaceApplyTrackedTextViewFonts];
    return textView;
}

- (UIProgressView *)workspaceThemeProgressView {
    UIProgressView *progressView = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    progressView.translatesAutoresizingMaskIntoConstraints = NO;
    progressView.transform = CGAffineTransformMakeScale(1.0,
                                                        ISHWorkspaceDensityValue(ISHWorkspaceUsesPhoneLayout() ? 0.98 : 1.04,
                                                                                 ISHWorkspaceUsesPhoneLayout() ? 1.16 : 1.28));
    [_trackedProgressViews addObject:progressView];
    return progressView;
}

- (UIImageView *)workspaceThemeAccentIconNamed:(NSString *)symbolName pointSize:(CGFloat)pointSize {
    UIImageView *iconView = [UIImageView new];
    iconView.translatesAutoresizingMaskIntoConstraints = NO;
    iconView.contentMode = UIViewContentModeScaleAspectFit;
    iconView.tintColor = self.workspaceTheme[@"accent"];
    if (@available(iOS 13.0, *)) {
        UIImageSymbolConfiguration *config = [UIImageSymbolConfiguration configurationWithPointSize:pointSize weight:UIImageSymbolWeightSemibold];
        UIImage *image = [UIImage systemImageNamed:symbolName withConfiguration:config];
        iconView.image = [image imageWithRenderingMode:UIImageRenderingModeAlwaysTemplate];
    }
    [iconView setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [iconView setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [_trackedAccentIconViews addObject:iconView];
    return iconView;
}

- (UIStackView *)workspaceTileHeaderRowWithIcon:(NSString *)symbolName caption:(NSString *)caption trailingLabel:(UILabel * __strong *)trailingLabel {
    UIStackView *header = [UIStackView new];
    header.axis = UILayoutConstraintAxisHorizontal;
    header.spacing = 6;
    header.alignment = UIStackViewAlignmentCenter;
    UIImageView *icon = [self workspaceThemeAccentIconNamed:symbolName pointSize:13];
    [icon.widthAnchor constraintEqualToConstant:16].active = YES;
    [icon.heightAnchor constraintEqualToConstant:16].active = YES;
    UILabel *captionLabel = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    captionLabel.text = caption;
    captionLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    [header addArrangedSubview:icon];
    [header addArrangedSubview:captionLabel];
    if (trailingLabel != NULL) {
        UILabel *trailing = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
        trailing.font = [UIFont systemFontOfSize:12 weight:UIFontWeightRegular];
        trailing.textAlignment = NSTextAlignmentRight;
        [captionLabel setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
        [header addArrangedSubview:trailing];
        *trailingLabel = trailing;
    }
    return header;
}

- (UIView *)workspaceStatTileWithIcon:(NSString *)symbolName caption:(NSString *)caption valueLabel:(UILabel * __strong *)valueLabel {
    UIView *card = [self workspaceThemeCardView];
    UIStackView *outer = [UIStackView new];
    outer.translatesAutoresizingMaskIntoConstraints = NO;
    outer.axis = UILayoutConstraintAxisVertical;
    outer.spacing = 6;
    outer.alignment = UIStackViewAlignmentLeading;
    [card addSubview:outer];

    UILabel *value = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleTitle2 monospaced:NO];
    value.font = [UIFont systemFontOfSize:(ISHWorkspaceUsesPhoneLayout() ? 15.0 : 17.0) weight:UIFontWeightSemibold];
    value.numberOfLines = 1;
    value.adjustsFontSizeToFitWidth = YES;
    value.minimumScaleFactor = 0.5;

    [outer addArrangedSubview:[self workspaceTileHeaderRowWithIcon:symbolName caption:caption trailingLabel:NULL]];
    [outer addArrangedSubview:value];

    CGFloat statInsetY = ISHWorkspaceUsesPhoneLayout() ? 5.0 : 7.0;
    [NSLayoutConstraint activateConstraints:@[
        [card.heightAnchor constraintGreaterThanOrEqualToConstant:(ISHWorkspaceUsesPhoneLayout() ? 40.0 : 52.0)],
        [outer.topAnchor constraintEqualToAnchor:card.topAnchor constant:statInsetY],
        [outer.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:12],
        [outer.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
        [outer.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-statInsetY],
    ]];
    if (valueLabel != NULL)
        *valueLabel = value;
    return card;
}

- (UIView *)workspaceGaugeTileWithIcon:(NSString *)symbolName caption:(NSString *)caption subtitleLabel:(UILabel * __strong *)subtitleLabel gauge:(WorkspaceGaugeView * __strong *)gauge {
    UIView *card = [self workspaceThemeCardView];
    UIStackView *outer = [UIStackView new];
    outer.translatesAutoresizingMaskIntoConstraints = NO;
    outer.axis = UILayoutConstraintAxisVertical;
    outer.spacing = 5;
    [card addSubview:outer];

    UILabel *subtitle = nil;
    UIStackView *header = [self workspaceTileHeaderRowWithIcon:symbolName caption:caption trailingLabel:&subtitle];

    WorkspaceGaugeView *gaugeView = [[WorkspaceGaugeView alloc] initWithFrame:CGRectZero];
    gaugeView.translatesAutoresizingMaskIntoConstraints = NO;
    [_trackedGaugeViews addObject:gaugeView];

    [outer addArrangedSubview:header];
    [outer addArrangedSubview:gaugeView];

    CGFloat gaugeInsetY = ISHWorkspaceUsesPhoneLayout() ? 5.0 : 7.0;
    [NSLayoutConstraint activateConstraints:@[
        [card.heightAnchor constraintGreaterThanOrEqualToConstant:(ISHWorkspaceUsesPhoneLayout() ? 50.0 : 64.0)],
        [outer.topAnchor constraintEqualToAnchor:card.topAnchor constant:gaugeInsetY],
        [outer.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:12],
        [outer.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
        [outer.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-gaugeInsetY],
    ]];
    if (subtitleLabel != NULL)
        *subtitleLabel = subtitle;
    if (gauge != NULL)
        *gauge = gaugeView;
    return card;
}

- (UIView *)workspaceIconRowWithIcon:(NSString *)symbolName title:(NSString *)title valueLabel:(UILabel * __strong *)valueLabel {
    UIStackView *row = [UIStackView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 10;
    row.alignment = UIStackViewAlignmentCenter;

    UIImageView *icon = [self workspaceThemeAccentIconNamed:symbolName pointSize:12];
    [icon.widthAnchor constraintEqualToConstant:18].active = YES;
    [icon.heightAnchor constraintEqualToConstant:16].active = YES;

    UILabel *titleLabel = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    titleLabel.text = title;
    titleLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightRegular];

    UILabel *value = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    value.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
    value.textAlignment = NSTextAlignmentRight;
    value.numberOfLines = 1;
    value.adjustsFontSizeToFitWidth = YES;
    value.minimumScaleFactor = 0.6;

    [row addArrangedSubview:icon];
    [row addArrangedSubview:titleLabel];
    [row addArrangedSubview:value];
    [titleLabel setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    [titleLabel setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [value setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];

    if (valueLabel != NULL)
        *valueLabel = value;
    return row;
}

- (UIView *)workspaceRowsCardWithRows:(NSArray<UIView *> *)rows {
    UIView *card = [self workspaceThemeCardView];
    UIStackView *stack = [UIStackView new];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 2;
    for (UIView *row in rows)
        [stack addArrangedSubview:row];
    [card addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:8],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:12],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-8],
    ]];
    return card;
}

- (void)workspaceThemeDidChange:(__unused NSNotification *)notification {
    [self workspaceApplyTheme];
}

- (void)workspaceApplyTheme {
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    _backgroundGradientLayer.colors = @[
        (id) theme[@"backgroundTop"].CGColor,
        (id) theme[@"backgroundBottom"].CGColor,
    ];

    for (UIView *card in _trackedCardViews) {
        card.layer.cornerRadius = ISHWorkspaceDensityValue(14, 22);
        card.layer.shadowRadius = ISHWorkspaceDensityValue(10, 18);
        card.layer.shadowOffset = CGSizeMake(0, ISHWorkspaceDensityValue(6, 10));
        card.backgroundColor = [theme[@"card"] colorWithAlphaComponent:0.95];
        card.layer.borderColor = theme[@"stroke"].CGColor;
    }
    for (UILabel *label in _trackedPrimaryLabels) {
        label.textColor = theme[@"primary"];
    }
    for (UILabel *label in _trackedSecondaryLabels) {
        label.textColor = theme[@"secondary"];
    }
    for (UILabel *label in _trackedAccentLabels) {
        label.textColor = theme[@"accent"];
    }
    [self workspaceApplyTrackedTextViewFonts];
    for (UITextView *textView in _trackedTextViews) {
        textView.textColor = theme[@"primary"];
        textView.tintColor = theme[@"accent"];
    }
    for (NSUInteger index = 0; index < _trackedProgressViews.count; index++) {
        UIProgressView *progressView = _trackedProgressViews[index];
        progressView.trackTintColor = [theme[@"accentAlt"] colorWithAlphaComponent:0.18];
        progressView.progressTintColor = index % 2 == 0 ? theme[@"accent"] : theme[@"accentAlt"];
    }
    for (UIImageView *iconView in _trackedAccentIconViews) {
        iconView.tintColor = theme[@"accent"];
    }
    UIColor *gaugeTrack = [theme[@"secondary"] colorWithAlphaComponent:0.22];
    for (WorkspaceGaugeView *gaugeView in _trackedGaugeViews) {
        gaugeView.fillColor = theme[@"accent"];
        gaugeView.trackColor = gaugeTrack;
        gaugeView.valueColor = theme[@"primary"];
    }
}

@end

// A font size at a tool window's text scale (WorkspaceTextScalable), for the
// applets below whose sizes come from ISHWorkspaceThemeFontSize. At 1.0 the size
// comes back untouched: -workspaceScaledFontSize: rounds to half a point, and the
// density and phone factors give sizes in between (11 * 0.92 on a phone), so the
// rounding alone would move text nobody had scaled -- or had scaled and put back.
CGFloat ISHWorkspaceToolScaledFontSize(WorkspaceThemedToolViewController *tool, CGFloat size) {
    if (fabs(tool.workspaceTextScale - 1.0) < 0.001)
        return size;
    return [tool workspaceScaledFontSize:size];
}
