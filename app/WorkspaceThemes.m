//
//  WorkspaceThemes.m
//  AOK-Workstation
//
//  The Themes applet: choosing, editing and saving themes, the text density and the gauge style.
//

#import "WorkspaceInternal.h"
#import "ISHButtonInsets.h"

// A softer companion to ISHWorkspaceThemeOnSurfaceColor's ink, for secondary
// text on the same fill -- but only as soft as that fill allows. Aurora's
// selected row clears 10.75:1, so
// fading to 82% still leaves 7.47; Graphite's clears 5.33:1 and the same fade
// drops it to 4.19, under the bar. There the secondary text stays at full
// strength and the hierarchy comes from size and weight instead, which is the
// right trade: a dimmer label that cannot be read is not a hierarchy.
static UIColor *ISHWorkspaceThemeMutedOnSurfaceColor(UIColor *ink, UIColor *fill,
                                                     CGFloat minimumContrast) {
    if (ink == nil || fill == nil)
        return ink;
    UIColor *muted = ISHWorkspaceThemeBlendColors([ink colorWithAlphaComponent:0.82], fill);
    return ISHWorkspaceThemeContrastRatio(muted, fill) >= minimumContrast ? muted : ink;
}

static NSArray<NSString *> *ISHWorkspaceThemeEditableColorKeys(void) {
    return @[@"backgroundTop", @"backgroundBottom", @"card", @"primary", @"secondary", @"accent", @"accentAlt"];
}

static NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceThemeChoices(void) {
    NSMutableArray<NSDictionary<NSString *, id> *> *choices = [NSMutableArray array];
    for (NSDictionary<NSString *, NSString *> *choice in ISHWorkspaceBuiltInThemeChoices()) {
        [choices addObject:@{
            @"identifier": choice[@"identifier"],
            @"title": choice[@"title"],
            @"palette": ISHWorkspaceBuiltInThemePalette(choice[@"identifier"]),
            @"builtIn": @YES,
        }];
    }
    [choices addObjectsFromArray:ISHWorkspaceCustomThemeRecords()];
    return choices;
}

static NSString *ISHWorkspaceCurrentThemeTitle(void) {
    NSDictionary<NSString *, id> *record = ISHWorkspaceThemeRecordForIdentifier(ISHWorkspaceCurrentThemeIdentifier());
    return record[@"title"] ?: NSLocalizedString(@"Graphite", @"built-in theme name");
}

static void ISHWorkspaceSetUsesRingGauges(BOOL usesRings) {
    [NSUserDefaults.standardUserDefaults setObject:(usesRings ? @"ring" : @"bar")
                                            forKey:ISHWorkspaceGaugeStylePreferenceKey];
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceGaugeStyleDidChangeNotification object:nil];
}

static void ISHWorkspaceSetCurrentDensity(CGFloat density) {
    CGFloat clamped = MAX(0.0, MIN(1.0, density));
    [NSUserDefaults.standardUserDefaults setDouble:clamped forKey:ISHWorkspaceToolDensityPreferenceKey];
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceToolThemeDidChangeNotification object:nil];
}

static NSString *ISHWorkspaceCurrentDensityTitle(void) {
    CGFloat density = ISHWorkspaceCurrentDensity();
    if (density < 0.18)
        return NSLocalizedString(@"Ultra Compact", @"tool density setting value");
    if (density < 0.42)
        return NSLocalizedString(@"Compact", @"tool density setting value");
    if (density < 0.72)
        return NSLocalizedString(@"Balanced", @"tool density setting value");
    return NSLocalizedString(@"Comfortable", @"tool density setting value");
}

static void ISHWorkspaceSetCurrentThemeIdentifier(NSString *identifier) {
    if (!ISHWorkspaceThemeIdentifierIsValid(identifier))
        return;
    NSString *currentIdentifier = ISHWorkspaceCurrentThemeIdentifier();
    if ([currentIdentifier isEqualToString:identifier])
        return;
    [NSUserDefaults.standardUserDefaults setObject:identifier forKey:ISHWorkspaceToolThemePreferenceKey];
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceToolThemeDidChangeNotification object:nil];
}

static NSString *ISHWorkspaceCreateCustomThemeIdentifier(void) {
    return [NSString stringWithFormat:@"custom-%@", NSUUID.UUID.UUIDString.lowercaseString];
}

static void ISHWorkspaceSaveCustomThemeRecord(NSString *identifier,
                                              NSString *title,
                                              NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette) {
    if (identifier.length == 0 || title.length == 0 || ![palette isKindOfClass:NSDictionary.class])
        return;

    NSMutableArray<NSDictionary<NSString *, id> *> *records = [ISHWorkspaceCustomThemeRecords() mutableCopy];
    NSMutableDictionary<NSString *, id> *record = [@{
        @"identifier": identifier,
        @"title": title,
        @"palette": palette,
        @"builtIn": @NO,
    } mutableCopy];
    BOOL replaced = NO;
    for (NSUInteger index = 0; index < records.count; index++) {
        if ([records[index][@"identifier"] isEqualToString:identifier]) {
            records[index] = record;
            replaced = YES;
            break;
        }
    }
    if (!replaced)
        [records addObject:record];
    [NSUserDefaults.standardUserDefaults setObject:records forKey:ISHWorkspaceCustomThemesDefaultsKey];
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceToolThemeDidChangeNotification object:nil];
}

static void ISHWorkspaceDeleteCustomThemeRecord(NSString *identifier) {
    if (identifier.length == 0)
        return;
    NSMutableArray<NSDictionary<NSString *, id> *> *records = [ISHWorkspaceCustomThemeRecords() mutableCopy];
    NSIndexSet *indexes = [records indexesOfObjectsPassingTest:^BOOL(NSDictionary<NSString *, id> *record, NSUInteger idx, BOOL *stop) {
        return [record[@"identifier"] isEqualToString:identifier];
    }];
    if (indexes.count == 0)
        return;
    [records removeObjectsAtIndexes:indexes];
    [NSUserDefaults.standardUserDefaults setObject:records forKey:ISHWorkspaceCustomThemesDefaultsKey];
    if ([[NSUserDefaults.standardUserDefaults stringForKey:ISHWorkspaceToolThemePreferenceKey] isEqualToString:identifier]) {
        [NSUserDefaults.standardUserDefaults setObject:ISHWorkspaceToolThemeDefaultIdentifier
                                                forKey:ISHWorkspaceToolThemePreferenceKey];
    }
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceToolThemeDidChangeNotification object:nil];
}

static BOOL ISHWorkspaceThemeIdentifierIsBuiltIn(NSString *identifier) {
    for (NSDictionary<NSString *, NSString *> *choice in ISHWorkspaceBuiltInThemeChoices()) {
        if ([choice[@"identifier"] isEqualToString:identifier])
            return YES;
    }
    return NO;
}

// Theme names, their descriptions, the panel's prose (the preview card's sample
// text included), the colour names with their R/G/B readouts and the editor's
// buttons follow Cmd+= / Cmd+- / Cmd+0. The theme thumbnails, the wallpaper
// image, the swatches, the sliders and the Rings/Bars control are pictures and
// controls, and stay as they are.
//
// This applet posts ISHWorkspaceToolThemeDidChangeNotification, which every
// applet observes. The text scale is this window's alone, so nothing here goes
// near that notification: the scale is re-applied to this view controller only.
@interface WorkspaceThemesToolViewController () <WorkspaceTextScalable>
@end

@implementation WorkspaceThemesToolViewController {
    UIScrollView *_scrollView;
    UIStackView *_contentStack;
    UIStackView *_themeListStack;
    UILabel *_activeThemeLabel;
    UILabel *_editorThemeLabel;
    UIView *_previewSurfaceView;
    CAGradientLayer *_previewGradientLayer;
    UILabel *_previewTitleLabel;
    UILabel *_previewBodyLabel;
    UIProgressView *_previewProgressView;
    UIImageView *_backgroundPreviewImageView;
    UILabel *_densityValueLabel;
    UISlider *_densitySlider;
    UISegmentedControl *_gaugeStyleControl;
    NSMutableDictionary<NSString *, UIView *> *_swatchViewsByKey;
    NSMutableDictionary<NSString *, NSMutableDictionary<NSString *, UISlider *> *> *_channelSlidersByKey;
    NSMutableDictionary<NSString *, NSMutableDictionary<NSString *, UILabel *> *> *_channelValueLabelsByKey;
    NSMutableDictionary<NSString *, UIImageView *> *_themePreviewImageViewsByIdentifier;
    NSMutableDictionary<NSString *, UILabel *> *_themeTitleLabelsByIdentifier;
    NSMutableDictionary<NSString *, UILabel *> *_themeDetailLabelsByIdentifier;
    NSMutableArray<UIButton *> *_themeSelectionButtons;
    NSMutableArray<UIButton *> *_editorActionButtons;
    NSString *_editingThemeIdentifier;
    // The labels built once, each with the font it was finally given (the
    // factory's size, or the literal that replaced it), and the fixed widths of
    // the slider rows' R/G/B and value columns. Every re-apply starts from these.
    NSMapTable<UILabel *, UIFont *> *_unscaledLabelFonts;
    NSMapTable<NSLayoutConstraint *, NSNumber *> *_unscaledColumnWidths;
}

#pragma mark WorkspaceTextScalable

- (void)recordUnscaledLabel:(UILabel *)label {
    if (label.font != nil)
        [_unscaledLabelFonts setObject:label.font forKey:label];
}

- (void)recordUnscaledColumnWidth:(NSLayoutConstraint *)constraint {
    [_unscaledColumnWidths setObject:@(constraint.constant) forKey:constraint];
}

- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    if (_contentStack == nil)
        return;
    for (UILabel *label in _unscaledLabelFonts) {
        UIFont *unscaled = [_unscaledLabelFonts objectForKey:label];
        CGFloat size = ISHWorkspaceToolScaledFontSize(self, unscaled.pointSize);
        label.font = size == unscaled.pointSize ? unscaled : [unscaled fontWithSize:size];
    }
    // The columns line the sliders up across the cards; they widen with their
    // digits so "255" is not clipped.
    for (NSLayoutConstraint *constraint in _unscaledColumnWidths)
        constraint.constant = ceil([_unscaledColumnWidths objectForKey:constraint].doubleValue * self.workspaceTextScale);
    for (UIButton *button in _editorActionButtons)
        button.titleLabel.font = [self themeUtilityButtonFont];
    // The library is rebuilt rather than re-fonted: its rows build their fonts at
    // the current scale, and this is the same rebuild a theme change runs.
    [self refreshThemeSelectionButtons];
}

- (UIFont *)themeUtilityButtonFont {
    return [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleCaption1))
                             weight:UIFontWeightSemibold];
}

- (NSString *)themeEditorTitleForKey:(NSString *)key {
    if ([key isEqualToString:@"backgroundTop"])
        return NSLocalizedString(@"Background Top", @"theme palette colour name");
    if ([key isEqualToString:@"backgroundBottom"])
        return NSLocalizedString(@"Background Bottom", @"theme palette colour name");
    if ([key isEqualToString:@"card"])
        return NSLocalizedString(@"Card Surface", @"theme palette colour name");
    if ([key isEqualToString:@"primary"])
        return NSLocalizedString(@"Primary Text", @"theme palette colour name");
    if ([key isEqualToString:@"secondary"])
        return NSLocalizedString(@"Secondary Text", @"theme palette colour name");
    if ([key isEqualToString:@"accent"])
        return NSLocalizedString(@"Accent", @"theme palette colour name");
    if ([key isEqualToString:@"accentAlt"])
        return NSLocalizedString(@"Accent Alt", @"theme palette colour name");
    return key;
}

- (NSMutableDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *)mutablePaletteForIdentifier:(NSString *)identifier {
    NSMutableDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette =
        [[ISHWorkspaceThemeEditablePaletteForIdentifier(identifier) mutableCopy] ?: @{}.mutableCopy mutableCopy];
    for (NSString *key in ISHWorkspaceThemeEditableColorKeys()) {
        NSDictionary<NSString *, NSNumber *> *descriptor = palette[key];
        if (![descriptor isKindOfClass:NSDictionary.class]) {
            descriptor = ISHWorkspaceBuiltInThemePalette(ISHWorkspaceToolThemeDefaultIdentifier)[key];
        }
        if (descriptor != nil)
            palette[key] = [descriptor copy];
    }
    return palette;
}

- (NSMutableDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *)draftPalette {
    NSMutableDictionary *palette = [NSMutableDictionary dictionary];
    for (NSString *key in ISHWorkspaceThemeEditableColorKeys()) {
        NSMutableDictionary<NSString *, UISlider *> *channels = _channelSlidersByKey[key];
        if (channels == nil)
            continue;
        palette[key] = @{
            @"red": @((NSInteger) lround(channels[@"red"].value)),
            @"green": @((NSInteger) lround(channels[@"green"].value)),
            @"blue": @((NSInteger) lround(channels[@"blue"].value)),
        };
    }
    return palette;
}

- (UIButton *)themeUtilityButtonWithTitle:(NSString *)title selector:(SEL)selector {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.layer.cornerRadius = 10;
    button.layer.borderWidth = 1;
    ISHButtonSetContentInsets(button, UIEdgeInsetsMake(7, 10, 7, 10));
    button.titleLabel.font = [self themeUtilityButtonFont];
    [button setTitle:title forState:UIControlStateNormal];
    [button addTarget:self action:selector forControlEvents:UIControlEventTouchUpInside];
    [_editorActionButtons addObject:button];
    return button;
}

- (UIButton *)themeSelectionButtonWithTitle:(NSString *)title identifier:(NSString *)identifier {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeCustom];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.layer.cornerRadius = 12;
    button.layer.borderWidth = 1;
    button.clipsToBounds = NO;
    [button.heightAnchor constraintGreaterThanOrEqualToConstant:68].active = YES;
    button.accessibilityIdentifier = identifier;
    // A custom button has no title for VoiceOver to read, and the labels drawn
    // inside it are not its own: without this the row was announced as
    // "button" and nothing else. -refreshThemeSelectionButtons gives it the
    // row's second line as its value.
    button.accessibilityLabel = title;
    [button addTarget:self action:@selector(selectThemeFromButton:) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *contentRow = [UIStackView new];
    contentRow.translatesAutoresizingMaskIntoConstraints = NO;
    contentRow.axis = UILayoutConstraintAxisHorizontal;
    contentRow.spacing = 8;
    contentRow.alignment = UIStackViewAlignmentCenter;
    contentRow.userInteractionEnabled = NO;
    [button addSubview:contentRow];

    UIImageView *previewView = [[UIImageView alloc] initWithImage:
        ISHWorkspaceThemeArtworkImage(identifier,
                                      ISHWorkspaceThemeEditablePaletteForIdentifier(identifier),
                                      CGSizeMake(92, 52),
                                      NO)];
    previewView.translatesAutoresizingMaskIntoConstraints = NO;
    previewView.contentMode = UIViewContentModeScaleAspectFill;
    previewView.clipsToBounds = YES;
    previewView.layer.cornerRadius = 8;
    previewView.layer.borderWidth = 1;
    [previewView.widthAnchor constraintEqualToConstant:92].active = YES;
    [previewView.heightAnchor constraintEqualToConstant:52].active = YES;
    [contentRow addArrangedSubview:previewView];

    UIStackView *textStack = [UIStackView new];
    textStack.axis = UILayoutConstraintAxisVertical;
    textStack.spacing = 2;
    textStack.alignment = UIStackViewAlignmentLeading;
    textStack.userInteractionEnabled = NO;
    UILabel *titleLabel = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleBody monospaced:NO];
    // Built at the window's text scale: -refreshThemeSelectionButtons rebuilds
    // these rows, so this is where their size is decided every time.
    titleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleSubheadline))
                                        weight:UIFontWeightSemibold];
    titleLabel.numberOfLines = 1;
    titleLabel.text = title;
    UILabel *detailLabel = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleFootnote monospaced:NO];
    detailLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleFootnote))];
    detailLabel.numberOfLines = 2;
    [textStack addArrangedSubview:titleLabel];
    [textStack addArrangedSubview:detailLabel];
    [contentRow addArrangedSubview:textStack];

    [NSLayoutConstraint activateConstraints:@[
        [contentRow.topAnchor constraintEqualToAnchor:button.topAnchor constant:7],
        [contentRow.leadingAnchor constraintEqualToAnchor:button.leadingAnchor constant:8],
        [contentRow.trailingAnchor constraintEqualToAnchor:button.trailingAnchor constant:-8],
        [contentRow.bottomAnchor constraintEqualToAnchor:button.bottomAnchor constant:-7],
    ]];

    _themePreviewImageViewsByIdentifier[identifier] = previewView;
    _themeTitleLabelsByIdentifier[identifier] = titleLabel;
    _themeDetailLabelsByIdentifier[identifier] = detailLabel;
    [_themeSelectionButtons addObject:button];
    return button;
}

- (UIView *)sliderRowWithTitle:(NSString *)title
                         key:(NSString *)key {
    UIView *card = [self workspaceThemeCardView];

    UIStackView *stack = [UIStackView new];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 3;
    [card addSubview:stack];

    UIStackView *headerRow = [UIStackView new];
    headerRow.axis = UILayoutConstraintAxisHorizontal;
    headerRow.spacing = 8;
    headerRow.alignment = UIStackViewAlignmentCenter;

    UILabel *titleLabel = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    titleLabel.text = title;
    [self recordUnscaledLabel:titleLabel];
    UIView *swatch = [UIView new];
    swatch.translatesAutoresizingMaskIntoConstraints = NO;
    swatch.layer.cornerRadius = 8;
    swatch.layer.borderWidth = 1;
    [_swatchViewsByKey setObject:swatch forKey:key];
    [swatch.widthAnchor constraintEqualToConstant:34].active = YES;
    [swatch.heightAnchor constraintEqualToConstant:18].active = YES;
    [headerRow addArrangedSubview:titleLabel];
    [headerRow addArrangedSubview:swatch];
    [titleLabel setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    [swatch setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

    [stack addArrangedSubview:headerRow];

    NSMutableDictionary<NSString *, UISlider *> *channels = [NSMutableDictionary dictionary];
    NSArray<NSDictionary<NSString *, NSString *> *> *channelDescriptors = @[
        @{@"name": @"R", @"key": @"red"},
        @{@"name": @"G", @"key": @"green"},
        @{@"name": @"B", @"key": @"blue"},
    ];
    for (NSDictionary<NSString *, NSString *> *channelDescriptor in channelDescriptors) {
        UIStackView *row = [UIStackView new];
        row.axis = UILayoutConstraintAxisHorizontal;
        row.spacing = 6;
        row.alignment = UIStackViewAlignmentCenter;

        UILabel *channelLabel = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:YES];
        channelLabel.text = channelDescriptor[@"name"];
        channelLabel.textAlignment = NSTextAlignmentCenter;
        NSLayoutConstraint *channelWidth = [channelLabel.widthAnchor constraintEqualToConstant:16];
        channelWidth.active = YES;
        [self recordUnscaledLabel:channelLabel];
        [self recordUnscaledColumnWidth:channelWidth];

        UISlider *slider = [UISlider new];
        slider.minimumValue = 0.0f;
        slider.maximumValue = 255.0f;
        slider.accessibilityIdentifier = [NSString stringWithFormat:@"%@:%@", key, channelDescriptor[@"key"]];
        [slider addTarget:self action:@selector(themeSliderChanged:) forControlEvents:UIControlEventValueChanged];

        UILabel *valueLabel = [self workspaceThemeAccentLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:YES];
        valueLabel.textAlignment = NSTextAlignmentRight;
        NSLayoutConstraint *valueWidth = [valueLabel.widthAnchor constraintEqualToConstant:28];
        valueWidth.active = YES;
        [self recordUnscaledLabel:valueLabel];
        [self recordUnscaledColumnWidth:valueWidth];

        [row addArrangedSubview:channelLabel];
        [row addArrangedSubview:slider];
        [row addArrangedSubview:valueLabel];
        [channelLabel setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [valueLabel setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [stack addArrangedSubview:row];
        channels[channelDescriptor[@"key"]] = slider;
        if (_channelValueLabelsByKey[key] == nil)
            _channelValueLabelsByKey[key] = [NSMutableDictionary dictionary];
        _channelValueLabelsByKey[key][channelDescriptor[@"key"]] = valueLabel;
    }
    _channelSlidersByKey[key] = channels;

    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:10],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:10],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-10],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-10],
    ]];
    return card;
}

- (void)updateSliderValueLabels {
    for (NSString *key in ISHWorkspaceThemeEditableColorKeys()) {
        NSDictionary<NSString *, UISlider *> *channels = _channelSlidersByKey[key];
        for (NSString *channel in channels) {
            UILabel *label = _channelValueLabelsByKey[key][channel];
            label.text = [NSString stringWithFormat:@"%ld", (long) lround(channels[channel].value)];
        }
    }
}

- (void)clearArrangedSubviewsFromStack:(UIStackView *)stackView {
    NSArray<UIView *> *arrangedSubviews = stackView.arrangedSubviews.copy;
    for (UIView *view in arrangedSubviews) {
        [stackView removeArrangedSubview:view];
        [view removeFromSuperview];
    }
}

- (void)loadThemeIntoEditorWithIdentifier:(NSString *)identifier {
    _editingThemeIdentifier = identifier;
    NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette = [self mutablePaletteForIdentifier:identifier];
    for (NSString *key in ISHWorkspaceThemeEditableColorKeys()) {
        NSDictionary<NSString *, NSNumber *> *descriptor = palette[key];
        NSDictionary<NSString *, UISlider *> *channels = _channelSlidersByKey[key];
        channels[@"red"].value = [descriptor[@"red"] floatValue];
        channels[@"green"].value = [descriptor[@"green"] floatValue];
        channels[@"blue"].value = [descriptor[@"blue"] floatValue];
    }
    [self updateSliderValueLabels];
    [self updateDraftPreview];
    [self refreshThemeSelectionButtons];
}

- (void)refreshThemeSelectionButtons {
    [self clearArrangedSubviewsFromStack:_themeListStack];
    [_themeSelectionButtons removeAllObjects];
    [_themePreviewImageViewsByIdentifier removeAllObjects];
    [_themeTitleLabelsByIdentifier removeAllObjects];
    [_themeDetailLabelsByIdentifier removeAllObjects];

    NSString *currentIdentifier = ISHWorkspaceCurrentThemeIdentifier();
    for (NSDictionary<NSString *, id> *choice in ISHWorkspaceThemeChoices()) {
        NSString *identifier = choice[@"identifier"];
        NSString *title = choice[@"title"];
        NSString *detail = [choice[@"builtIn"] boolValue] ? NSLocalizedString(@"Built-in theme", @"theme library row detail") : NSLocalizedString(@"Saved custom theme", @"theme library row detail");
        UIButton *button = [self themeSelectionButtonWithTitle:title identifier:identifier];
        UILabel *detailLabel = _themeDetailLabelsByIdentifier[identifier];
        detailLabel.text = [identifier isEqualToString:currentIdentifier]
            ? [NSString stringWithFormat:NSLocalizedString(@"Applied • %@", @"theme library row detail for the applied theme; %@ is Built-in theme or Saved custom theme"), detail]
            : detail;
        // What the row shows, said: the kind of theme, and whether it is the
        // one applied (as the selected trait, which VoiceOver announces).
        button.accessibilityValue = detail;
        if ([identifier isEqualToString:currentIdentifier])
            button.accessibilityTraits |= UIAccessibilityTraitSelected;
        else
            button.accessibilityTraits &= ~UIAccessibilityTraitSelected;
        [_themeListStack addArrangedSubview:button];
    }
    [self workspaceApplyTheme];
}

- (void)updateDraftPreview {
    NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette = [self draftPalette];
    NSDictionary<NSString *, UIColor *> *previewTheme = ISHWorkspaceThemeDescriptorFromEditablePalette(palette);
    _previewGradientLayer.colors = @[
        (id) previewTheme[@"backgroundTop"].CGColor,
        (id) previewTheme[@"backgroundBottom"].CGColor,
    ];
    _previewSurfaceView.backgroundColor = [previewTheme[@"card"] colorWithAlphaComponent:0.96];
    _previewSurfaceView.layer.borderColor = previewTheme[@"stroke"].CGColor;
    _previewTitleLabel.textColor = previewTheme[@"accent"];
    _previewBodyLabel.textColor = previewTheme[@"primary"];
    _previewProgressView.trackTintColor = [previewTheme[@"accentAlt"] colorWithAlphaComponent:0.18];
    _previewProgressView.progressTintColor = previewTheme[@"accentAlt"];
    _previewProgressView.progress = 0.72f;
    _backgroundPreviewImageView.image = ISHWorkspaceThemeArtworkImage(_editingThemeIdentifier,
                                                                      palette,
                                                                      CGSizeMake(1200, 675),
                                                                      YES);
    _backgroundPreviewImageView.layer.borderColor = previewTheme[@"stroke"].CGColor;
    _densityValueLabel.text = ISHWorkspaceCurrentDensityTitle();

    for (NSString *key in ISHWorkspaceThemeEditableColorKeys()) {
        UIView *swatch = _swatchViewsByKey[key];
        UIColor *color = ISHWorkspaceThemeColorFromDescriptor(palette[key]);
        swatch.backgroundColor = color;
        swatch.layer.borderColor = [previewTheme[@"stroke"] colorWithAlphaComponent:0.9].CGColor;
    }

    NSDictionary<NSString *, id> *record = ISHWorkspaceThemeRecordForIdentifier(_editingThemeIdentifier);
    NSString *title = record[@"title"];
    if (title.length == 0)
        title = NSLocalizedString(@"Draft Theme", @"theme editor name for an unsaved theme");
    _editorThemeLabel.text = [NSString stringWithFormat:NSLocalizedString(@"Editing: %@", @"theme editor label; %@ is a theme name"), title];
}

- (void)themeSliderChanged:(UISlider *)sender {
    sender.value = roundf(sender.value);
    [self updateSliderValueLabels];
    [self updateDraftPreview];
}

- (void)selectThemeFromButton:(UIButton *)sender {
    NSString *identifier = sender.accessibilityIdentifier;
    if (identifier.length == 0)
        return;
    ISHWorkspaceSetCurrentThemeIdentifier(identifier);
    [self loadThemeIntoEditorWithIdentifier:identifier];
}

- (void)saveThemeAsNew:(id)sender {
    (void) sender;
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Save Theme", @"alert title")
                                            message:NSLocalizedString(@"Save the current editor palette as a custom Workspace theme.", @"save theme alert message")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = NSLocalizedString(@"Theme name", @"theme name placeholder");
        textField.text = NSLocalizedString(@"Custom Theme", @"default name for a new custom theme");
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button")
                                              style:UIAlertActionStyleCancel
                                            handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button")
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *action) {
        NSString *title = alert.textFields.firstObject.text ?: @"";
        title = [title stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (title.length == 0)
            title = NSLocalizedString(@"Custom Theme", @"default name for a new custom theme");
        NSString *identifier = ISHWorkspaceCreateCustomThemeIdentifier();
        ISHWorkspaceSaveCustomThemeRecord(identifier, title, [self draftPalette]);
        ISHWorkspaceSetCurrentThemeIdentifier(identifier);
        [self loadThemeIntoEditorWithIdentifier:identifier];
        [self refreshThemeSelectionButtons];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)updateSelectedCustomTheme:(id)sender {
    (void) sender;
    if (ISHWorkspaceThemeIdentifierIsBuiltIn(_editingThemeIdentifier))
        return;
    NSDictionary<NSString *, id> *record = ISHWorkspaceThemeRecordForIdentifier(_editingThemeIdentifier);
    NSString *title = record[@"title"] ?: NSLocalizedString(@"Custom Theme", @"default name for a custom theme");
    ISHWorkspaceSaveCustomThemeRecord(_editingThemeIdentifier, title, [self draftPalette]);
    ISHWorkspaceSetCurrentThemeIdentifier(_editingThemeIdentifier);
    [self refreshThemeSelectionButtons];
    [self loadThemeIntoEditorWithIdentifier:_editingThemeIdentifier];
}

- (void)deleteSelectedCustomTheme:(id)sender {
    (void) sender;
    if (ISHWorkspaceThemeIdentifierIsBuiltIn(_editingThemeIdentifier))
        return;
    NSDictionary<NSString *, id> *record = ISHWorkspaceThemeRecordForIdentifier(_editingThemeIdentifier);
    NSString *title = record[@"title"] ?: NSLocalizedString(@"this theme", @"stands in for a theme name in the delete theme message");
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Delete Theme?", @"alert title")
                                            message:[NSString stringWithFormat:NSLocalizedString(@"Remove %@ from saved custom themes.", @"delete theme alert message; %@ is a theme name"), title]
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button")
                                              style:UIAlertActionStyleCancel
                                            handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Delete", @"alert button")
                                              style:UIAlertActionStyleDestructive
                                            handler:^(__unused UIAlertAction *action) {
        ISHWorkspaceDeleteCustomThemeRecord(self->_editingThemeIdentifier);
        ISHWorkspaceSetCurrentThemeIdentifier(ISHWorkspaceToolThemeDefaultIdentifier);
        [self loadThemeIntoEditorWithIdentifier:ISHWorkspaceCurrentThemeIdentifier()];
        [self refreshThemeSelectionButtons];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)densitySliderChanged:(UISlider *)sender {
    sender.value = roundf(sender.value * 100.0f) / 100.0f;
    ISHWorkspaceSetCurrentDensity(sender.value);
    _densityValueLabel.text = ISHWorkspaceCurrentDensityTitle();
}

- (void)gaugeStyleControlChanged:(UISegmentedControl *)sender {
    ISHWorkspaceSetUsesRingGauges(sender.selectedSegmentIndex == 0);
}

- (void)generateThemeBackgroundImage:(id)sender {
    (void) sender;
    WorkspaceViewController *workspaceViewController = self.workspaceHostViewController;
    if (workspaceViewController == nil)
        return;
    CGSize targetSize = workspaceViewController.desktopSurfaceView.bounds.size;
    if (targetSize.width <= 1 || targetSize.height <= 1)
        targetSize = UIScreen.mainScreen.bounds.size;
    CGFloat scale = MAX(UIScreen.mainScreen.scale, 2.0);
    CGSize imageSize = CGSizeMake(MAX(1.0, targetSize.width * scale), MAX(1.0, targetSize.height * scale));
    UIImage *image = ISHWorkspaceThemeArtworkImage(_editingThemeIdentifier,
                                                   [self draftPalette],
                                                   imageSize,
                                                   YES);
    if (image == nil)
        return;
    [workspaceViewController applyWorkspaceWallpaperImage:image];
    _backgroundPreviewImageView.image = image;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Themes", @"Themes tool title");

    _swatchViewsByKey = [NSMutableDictionary dictionary];
    _channelSlidersByKey = [NSMutableDictionary dictionary];
    _channelValueLabelsByKey = [NSMutableDictionary dictionary];
    _themePreviewImageViewsByIdentifier = [NSMutableDictionary dictionary];
    _themeTitleLabelsByIdentifier = [NSMutableDictionary dictionary];
    _themeDetailLabelsByIdentifier = [NSMutableDictionary dictionary];
    _themeSelectionButtons = [NSMutableArray array];
    _editorActionButtons = [NSMutableArray array];
    _unscaledLabelFonts = [NSMapTable weakToStrongObjectsMapTable];
    _unscaledColumnWidths = [NSMapTable strongToStrongObjectsMapTable];

    _scrollView = [UIScrollView new];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _scrollView.alwaysBounceVertical = YES;
    [self.toolContentView addSubview:_scrollView];

    _contentStack = [UIStackView new];
    _contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    _contentStack.axis = UILayoutConstraintAxisVertical;
    _contentStack.spacing = 12;
    [_scrollView addSubview:_contentStack];

    UIView *headerCard = [self workspaceThemeCardView];
    UIStackView *headerStack = [UIStackView new];
    headerStack.translatesAutoresizingMaskIntoConstraints = NO;
    headerStack.axis = UILayoutConstraintAxisVertical;
    headerStack.spacing = 6;
    [headerCard addSubview:headerStack];
    UILabel *headerEyebrow = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    headerEyebrow.text = NSLocalizedString(@"WORKSPACE THEMES", @"Themes tool header eyebrow");
    headerEyebrow.font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    _activeThemeLabel = [self workspaceThemeAccentLabelWithTextStyle:UIFontTextStyleTitle2 monospaced:NO];
    _activeThemeLabel.numberOfLines = 0;
    UILabel *headerBody = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleBody monospaced:NO];
    headerBody.text = NSLocalizedString(@"Change themes from one native utility, then fine-tune and save custom palettes for every Workspace app.", @"Themes tool header text");
    [headerStack addArrangedSubview:headerEyebrow];
    [headerStack addArrangedSubview:_activeThemeLabel];
    [headerStack addArrangedSubview:headerBody];
    [NSLayoutConstraint activateConstraints:@[
        [headerStack.topAnchor constraintEqualToAnchor:headerCard.topAnchor constant:14],
        [headerStack.leadingAnchor constraintEqualToAnchor:headerCard.leadingAnchor constant:14],
        [headerStack.trailingAnchor constraintEqualToAnchor:headerCard.trailingAnchor constant:-14],
        [headerStack.bottomAnchor constraintEqualToAnchor:headerCard.bottomAnchor constant:-14],
    ]];

    UIView *libraryCard = [self workspaceThemeCardView];
    UIStackView *libraryStack = [UIStackView new];
    libraryStack.translatesAutoresizingMaskIntoConstraints = NO;
    libraryStack.axis = UILayoutConstraintAxisVertical;
    libraryStack.spacing = 8;
    [libraryCard addSubview:libraryStack];
    UILabel *libraryTitle = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleHeadline monospaced:NO];
    libraryTitle.text = NSLocalizedString(@"Theme Library", @"Themes tool section title");
    UILabel *librarySubtitle = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleFootnote monospaced:NO];
    librarySubtitle.text = NSLocalizedString(@"Tap any theme to apply it everywhere and load it into the editor below.", @"Themes tool section subtitle");
    _themeListStack = [UIStackView new];
    _themeListStack.axis = UILayoutConstraintAxisVertical;
    _themeListStack.spacing = 6;
    [libraryStack addArrangedSubview:libraryTitle];
    [libraryStack addArrangedSubview:librarySubtitle];
    [libraryStack addArrangedSubview:_themeListStack];
    [NSLayoutConstraint activateConstraints:@[
        [libraryStack.topAnchor constraintEqualToAnchor:libraryCard.topAnchor constant:14],
        [libraryStack.leadingAnchor constraintEqualToAnchor:libraryCard.leadingAnchor constant:14],
        [libraryStack.trailingAnchor constraintEqualToAnchor:libraryCard.trailingAnchor constant:-14],
        [libraryStack.bottomAnchor constraintEqualToAnchor:libraryCard.bottomAnchor constant:-14],
    ]];

    UIView *editorCard = [self workspaceThemeCardView];
    UIStackView *editorStack = [UIStackView new];
    editorStack.translatesAutoresizingMaskIntoConstraints = NO;
    editorStack.axis = UILayoutConstraintAxisVertical;
    editorStack.spacing = 10;
    [editorCard addSubview:editorStack];
    UILabel *editorTitle = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleHeadline monospaced:NO];
    editorTitle.text = NSLocalizedString(@"Palette Editor", @"Themes tool section title");
    _editorThemeLabel = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleFootnote monospaced:NO];

    _previewSurfaceView = [UIView new];
    _previewSurfaceView.translatesAutoresizingMaskIntoConstraints = NO;
    _previewSurfaceView.layer.cornerRadius = 18;
    _previewSurfaceView.layer.borderWidth = 1;
    _previewSurfaceView.layer.masksToBounds = YES;
    _previewGradientLayer = [CAGradientLayer layer];
    _previewGradientLayer.startPoint = CGPointMake(0.1, 0.0);
    _previewGradientLayer.endPoint = CGPointMake(0.9, 1.0);
    [_previewSurfaceView.layer insertSublayer:_previewGradientLayer atIndex:0];

    UIStackView *previewStack = [UIStackView new];
    previewStack.translatesAutoresizingMaskIntoConstraints = NO;
    previewStack.axis = UILayoutConstraintAxisVertical;
    previewStack.spacing = 6;
    [_previewSurfaceView addSubview:previewStack];
    _previewTitleLabel = [UILabel new];
    _previewTitleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleTitle3];
    _previewTitleLabel.text = NSLocalizedString(@"Preview", @"Themes tool preview title");
    _previewBodyLabel = [UILabel new];
    _previewBodyLabel.numberOfLines = 0;
    _previewBodyLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    _previewBodyLabel.text = NSLocalizedString(@"Buttons, cards, text, and monitor bars will all update when you apply this theme.", @"Themes tool preview text");
    _previewProgressView = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    _previewProgressView.translatesAutoresizingMaskIntoConstraints = NO;
    _previewProgressView.transform = CGAffineTransformMakeScale(1.0, 1.4);
    [previewStack addArrangedSubview:_previewTitleLabel];
    [previewStack addArrangedSubview:_previewBodyLabel];
    [previewStack addArrangedSubview:_previewProgressView];
    [NSLayoutConstraint activateConstraints:@[
        [_previewSurfaceView.heightAnchor constraintGreaterThanOrEqualToConstant:126],
        [previewStack.topAnchor constraintEqualToAnchor:_previewSurfaceView.topAnchor constant:14],
        [previewStack.leadingAnchor constraintEqualToAnchor:_previewSurfaceView.leadingAnchor constant:14],
        [previewStack.trailingAnchor constraintEqualToAnchor:_previewSurfaceView.trailingAnchor constant:-14],
        [previewStack.bottomAnchor constraintEqualToAnchor:_previewSurfaceView.bottomAnchor constant:-14],
    ]];

    UIView *backgroundCard = [self workspaceThemeCardView];
    UIStackView *backgroundStack = [UIStackView new];
    backgroundStack.translatesAutoresizingMaskIntoConstraints = NO;
    backgroundStack.axis = UILayoutConstraintAxisVertical;
    backgroundStack.spacing = 6;
    [backgroundCard addSubview:backgroundStack];
    UILabel *backgroundTitle = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    backgroundTitle.text = NSLocalizedString(@"Wallpaper Preview", @"Themes tool section title");
    UILabel *backgroundSubtitle = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    backgroundSubtitle.text = NSLocalizedString(@"Generated from the current palette and sized for the current screen.", @"Themes tool section subtitle");
    _backgroundPreviewImageView = [UIImageView new];
    _backgroundPreviewImageView.translatesAutoresizingMaskIntoConstraints = NO;
    _backgroundPreviewImageView.contentMode = UIViewContentModeScaleAspectFill;
    _backgroundPreviewImageView.clipsToBounds = YES;
    _backgroundPreviewImageView.layer.cornerRadius = 12;
    _backgroundPreviewImageView.layer.borderWidth = 1;
    [backgroundStack addArrangedSubview:backgroundTitle];
    [backgroundStack addArrangedSubview:backgroundSubtitle];
    [backgroundStack addArrangedSubview:_backgroundPreviewImageView];
    [NSLayoutConstraint activateConstraints:@[
        [_backgroundPreviewImageView.heightAnchor constraintEqualToConstant:124],
        [backgroundStack.topAnchor constraintEqualToAnchor:backgroundCard.topAnchor constant:14],
        [backgroundStack.leadingAnchor constraintEqualToAnchor:backgroundCard.leadingAnchor constant:14],
        [backgroundStack.trailingAnchor constraintEqualToAnchor:backgroundCard.trailingAnchor constant:-14],
        [backgroundStack.bottomAnchor constraintEqualToAnchor:backgroundCard.bottomAnchor constant:-14],
    ]];

    UIView *densityCard = [self workspaceThemeCardView];
    UIStackView *densityStack = [UIStackView new];
    densityStack.translatesAutoresizingMaskIntoConstraints = NO;
    densityStack.axis = UILayoutConstraintAxisVertical;
    densityStack.spacing = 6;
    [densityCard addSubview:densityStack];
    UILabel *densityTitle = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    densityTitle.text = NSLocalizedString(@"Utility Density", @"Themes tool section title");
    _densityValueLabel = [self workspaceThemeAccentLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    _densitySlider = [UISlider new];
    _densitySlider.minimumValue = 0.0f;
    _densitySlider.maximumValue = 1.0f;
    _densitySlider.value = (float) ISHWorkspaceCurrentDensity();
    [_densitySlider addTarget:self action:@selector(densitySliderChanged:) forControlEvents:UIControlEventValueChanged];
    UILabel *densitySubtitle = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    densitySubtitle.text = NSLocalizedString(@"Lower values pack the utility cards tighter for smaller screens.", @"Themes tool section subtitle");
    [densityStack addArrangedSubview:densityTitle];
    [densityStack addArrangedSubview:_densityValueLabel];
    [densityStack addArrangedSubview:_densitySlider];
    [densityStack addArrangedSubview:densitySubtitle];
    [NSLayoutConstraint activateConstraints:@[
        [densityStack.topAnchor constraintEqualToAnchor:densityCard.topAnchor constant:14],
        [densityStack.leadingAnchor constraintEqualToAnchor:densityCard.leadingAnchor constant:14],
        [densityStack.trailingAnchor constraintEqualToAnchor:densityCard.trailingAnchor constant:-14],
        [densityStack.bottomAnchor constraintEqualToAnchor:densityCard.bottomAnchor constant:-14],
    ]];

    UIView *gaugeCard = [self workspaceThemeCardView];
    UIStackView *gaugeStack = [UIStackView new];
    gaugeStack.translatesAutoresizingMaskIntoConstraints = NO;
    gaugeStack.axis = UILayoutConstraintAxisVertical;
    gaugeStack.spacing = 6;
    [gaugeCard addSubview:gaugeStack];
    UILabel *gaugeTitle = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    gaugeTitle.text = NSLocalizedString(@"Gauge Style", @"Themes tool section title");
    _gaugeStyleControl = [[UISegmentedControl alloc] initWithItems:@[NSLocalizedString(@"Rings", @"gauge style option"), NSLocalizedString(@"Bars", @"gauge style option")]];
    _gaugeStyleControl.selectedSegmentIndex = ISHWorkspaceUsesRingGauges() ? 0 : 1;
    [_gaugeStyleControl addTarget:self action:@selector(gaugeStyleControlChanged:) forControlEvents:UIControlEventValueChanged];
    UILabel *gaugeSubtitle = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption1 monospaced:NO];
    gaugeSubtitle.text = NSLocalizedString(@"How the status applets draw CPU, memory, battery, and storage.", @"Themes tool section subtitle");
    [gaugeStack addArrangedSubview:gaugeTitle];
    [gaugeStack addArrangedSubview:_gaugeStyleControl];
    [gaugeStack addArrangedSubview:gaugeSubtitle];
    [NSLayoutConstraint activateConstraints:@[
        [gaugeStack.topAnchor constraintEqualToAnchor:gaugeCard.topAnchor constant:14],
        [gaugeStack.leadingAnchor constraintEqualToAnchor:gaugeCard.leadingAnchor constant:14],
        [gaugeStack.trailingAnchor constraintEqualToAnchor:gaugeCard.trailingAnchor constant:-14],
        [gaugeStack.bottomAnchor constraintEqualToAnchor:gaugeCard.bottomAnchor constant:-14],
    ]];

    UIStackView *actionStack = [UIStackView new];
    actionStack.axis = UILayoutConstraintAxisVertical;
    actionStack.spacing = 8;

    UIStackView *actionRowTop = [UIStackView new];
    actionRowTop.axis = UILayoutConstraintAxisHorizontal;
    actionRowTop.spacing = 8;
    actionRowTop.distribution = UIStackViewDistributionFillEqually;
    [actionRowTop addArrangedSubview:[self themeUtilityButtonWithTitle:NSLocalizedString(@"Save As New", @"Themes tool button")
                                                              selector:@selector(saveThemeAsNew:)]];
    [actionRowTop addArrangedSubview:[self themeUtilityButtonWithTitle:NSLocalizedString(@"Update Selected", @"Themes tool button")
                                                              selector:@selector(updateSelectedCustomTheme:)]];

    UIStackView *actionRowBottom = [UIStackView new];
    actionRowBottom.axis = UILayoutConstraintAxisHorizontal;
    actionRowBottom.spacing = 8;
    actionRowBottom.distribution = UIStackViewDistributionFillEqually;
    [actionRowBottom addArrangedSubview:[self themeUtilityButtonWithTitle:NSLocalizedString(@"Delete Selected", @"Themes tool button")
                                                                 selector:@selector(deleteSelectedCustomTheme:)]];
    [actionRowBottom addArrangedSubview:[self themeUtilityButtonWithTitle:NSLocalizedString(@"Apply Wallpaper", @"Themes tool button")
                                                                 selector:@selector(generateThemeBackgroundImage:)]];

    [actionStack addArrangedSubview:actionRowTop];
    [actionStack addArrangedSubview:actionRowBottom];

    [editorStack addArrangedSubview:editorTitle];
    [editorStack addArrangedSubview:_editorThemeLabel];
    [editorStack addArrangedSubview:_previewSurfaceView];
    [editorStack addArrangedSubview:densityCard];
    [editorStack addArrangedSubview:gaugeCard];
    [editorStack addArrangedSubview:actionStack];
    for (NSString *key in ISHWorkspaceThemeEditableColorKeys()) {
        [editorStack addArrangedSubview:[self sliderRowWithTitle:[self themeEditorTitleForKey:key] key:key]];
    }
    [NSLayoutConstraint activateConstraints:@[
        [editorStack.topAnchor constraintEqualToAnchor:editorCard.topAnchor constant:14],
        [editorStack.leadingAnchor constraintEqualToAnchor:editorCard.leadingAnchor constant:14],
        [editorStack.trailingAnchor constraintEqualToAnchor:editorCard.trailingAnchor constant:-14],
        [editorStack.bottomAnchor constraintEqualToAnchor:editorCard.bottomAnchor constant:-14],
    ]];

    [_contentStack addArrangedSubview:headerCard];
    [_contentStack addArrangedSubview:backgroundCard];
    [_contentStack addArrangedSubview:libraryCard];
    [_contentStack addArrangedSubview:editorCard];

    [NSLayoutConstraint activateConstraints:@[
        [_scrollView.topAnchor constraintEqualToAnchor:self.toolContentView.topAnchor],
        [_scrollView.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor],
        [_scrollView.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor],
        [_scrollView.bottomAnchor constraintEqualToAnchor:self.toolContentView.bottomAnchor],

        [_contentStack.topAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.topAnchor constant:14],
        [_contentStack.leadingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.leadingAnchor constant:14],
        [_contentStack.trailingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.trailingAnchor constant:-14],
        [_contentStack.bottomAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.bottomAnchor constant:-14],
        [_contentStack.widthAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.widthAnchor constant:-28],
    ]];

    // Recorded here, after every literal that replaced a factory font (the
    // eyebrow's 11pt) has run, so the text scale multiplies the font each label
    // really has.
    for (UILabel *label in @[headerEyebrow, _activeThemeLabel, headerBody,
                             libraryTitle, librarySubtitle,
                             editorTitle, _editorThemeLabel, _previewTitleLabel, _previewBodyLabel,
                             backgroundTitle, backgroundSubtitle,
                             densityTitle, _densityValueLabel, densitySubtitle,
                             gaugeTitle, gaugeSubtitle])
        [self recordUnscaledLabel:label];

    [self refreshThemeSelectionButtons];
    [self loadThemeIntoEditorWithIdentifier:ISHWorkspaceCurrentThemeIdentifier()];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _previewGradientLayer.frame = _previewSurfaceView.bounds;
}

- (void)workspaceThemeDidChange:(NSNotification *)notification {
    [super workspaceThemeDidChange:notification];
    _activeThemeLabel.text = [NSString stringWithFormat:NSLocalizedString(@"Active Theme: %@", @"Themes tool label; %@ is a theme name"), ISHWorkspaceCurrentThemeTitle()];
    [self refreshThemeSelectionButtons];
    if (_editingThemeIdentifier.length == 0 || ISHWorkspaceThemeRecordForIdentifier(_editingThemeIdentifier) == nil) {
        [self loadThemeIntoEditorWithIdentifier:ISHWorkspaceCurrentThemeIdentifier()];
    }
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    _activeThemeLabel.text = [NSString stringWithFormat:NSLocalizedString(@"Active Theme: %@", @"Themes tool label; %@ is a theme name"), ISHWorkspaceCurrentThemeTitle()];

    for (UIButton *button in _themeSelectionButtons) {
        NSString *identifier = button.accessibilityIdentifier;
        BOOL selected = [identifier isEqualToString:ISHWorkspaceCurrentThemeIdentifier()];
        if (selected) {
            button.accessibilityTraits |= UIAccessibilityTraitSelected;
        } else {
            button.accessibilityTraits &= ~UIAccessibilityTraitSelected;
        }
        button.backgroundColor = selected
            ? [theme[@"accent"] colorWithAlphaComponent:0.34]
            : [theme[@"cardAlt"] colorWithAlphaComponent:0.92];
        button.layer.borderWidth = selected ? 2.0 : 1.0;
        button.layer.borderColor = (selected ? theme[@"accentAlt"] : theme[@"stroke"]).CGColor;
        button.layer.shadowColor = selected ? theme[@"accent"].CGColor : UIColor.clearColor.CGColor;
        button.layer.shadowOpacity = selected ? 0.35 : 0.0;
        button.layer.shadowRadius = selected ? 10.0 : 0.0;
        button.layer.shadowOffset = CGSizeMake(0, 0);
        _themePreviewImageViewsByIdentifier[identifier].layer.borderColor =
            (selected ? theme[@"accentAlt"] : theme[@"stroke"]).CGColor;
        // The selected row is an accent wash over the card, so its text is measured
        // against that composite. Using the card colour as the text assumed the
        // wash was darker than the card, which is true for no built-in theme.
        UIColor *selectedFill = ISHWorkspaceThemeWashOverColor(theme[@"accent"], 0.34, theme[@"card"]);
        UIColor *selectedInk = ISHWorkspaceThemeOnSurfaceColor(selectedFill, 4.5);
        _themeTitleLabelsByIdentifier[identifier].textColor = selected ? selectedInk : theme[@"primary"];
        _themeDetailLabelsByIdentifier[identifier].textColor =
            selected ? ISHWorkspaceThemeMutedOnSurfaceColor(selectedInk, selectedFill, 4.5)
                     : theme[@"secondary"];
    }
    BOOL editingCustom = !ISHWorkspaceThemeIdentifierIsBuiltIn(_editingThemeIdentifier);
    for (UIButton *button in _editorActionButtons) {
        button.backgroundColor = [theme[@"cardAlt"] colorWithAlphaComponent:0.92];
        button.layer.borderColor = theme[@"stroke"].CGColor;
        [button setTitleColor:theme[@"accent"] forState:UIControlStateNormal];
    }
    _backgroundPreviewImageView.layer.borderColor = theme[@"stroke"].CGColor;
    _densitySlider.minimumTrackTintColor = theme[@"accent"];
    _densitySlider.maximumTrackTintColor = [theme[@"accentAlt"] colorWithAlphaComponent:0.24];
    _densityValueLabel.text = ISHWorkspaceCurrentDensityTitle();
    if (@available(iOS 13.0, *)) {
        _gaugeStyleControl.selectedSegmentTintColor = theme[@"accent"];
    } else {
        _gaugeStyleControl.tintColor = theme[@"accent"];
    }
    [_gaugeStyleControl setTitleTextAttributes:@{NSForegroundColorAttributeName: theme[@"secondary"]} forState:UIControlStateNormal];
    [_gaugeStyleControl setTitleTextAttributes:@{NSForegroundColorAttributeName: theme[@"card"]} forState:UIControlStateSelected];
    if (_editorActionButtons.count >= 3) {
        _editorActionButtons[1].enabled = editingCustom;
        _editorActionButtons[1].alpha = editingCustom ? 1.0 : 0.45;
        _editorActionButtons[2].enabled = editingCustom;
        _editorActionButtons[2].alpha = editingCustom ? 1.0 : 0.45;
    }
}

@end
