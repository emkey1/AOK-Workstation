//
//  WorkspaceTheme.m
//  AOK-Workstation
//
//  The Workspace's theme engine: palettes, built-in and custom themes, colour
//  contrast, density, fonts and theme artwork.
//

#import "WorkspaceInternal.h"

static NSString *const ISHWorkspaceToolThemeAuroraIdentifier = @"aurora";
static NSString *const ISHWorkspaceToolThemeSolsticeIdentifier = @"solstice";

static UIColor *ISHWorkspaceThemeColor(CGFloat red, CGFloat green, CGFloat blue, CGFloat alpha) {
    return [UIColor colorWithRed:red / 255.0
                           green:green / 255.0
                            blue:blue / 255.0
                           alpha:alpha];
}

static NSDictionary<NSString *, NSNumber *> *ISHWorkspaceThemeColorDescriptor(CGFloat red, CGFloat green, CGFloat blue) {
    return @{
        @"red": @(red),
        @"green": @(green),
        @"blue": @(blue),
    };
}

UIColor *ISHWorkspaceThemeColorFromDescriptor(NSDictionary<NSString *, NSNumber *> *descriptor) {
    if (![descriptor isKindOfClass:NSDictionary.class])
        return UIColor.blackColor;
    return ISHWorkspaceThemeColor([descriptor[@"red"] doubleValue],
                                  [descriptor[@"green"] doubleValue],
                                  [descriptor[@"blue"] doubleValue],
                                  1.0);
}

static BOOL ISHWorkspaceThemeRGBAComponents(UIColor *color,
                                            CGFloat *red,
                                            CGFloat *green,
                                            CGFloat *blue,
                                            CGFloat *alpha) {
    CGFloat localRed = 0;
    CGFloat localGreen = 0;
    CGFloat localBlue = 0;
    CGFloat localAlpha = 0;
    if ([color getRed:&localRed green:&localGreen blue:&localBlue alpha:&localAlpha]) {
        if (red != NULL)
            *red = localRed;
        if (green != NULL)
            *green = localGreen;
        if (blue != NULL)
            *blue = localBlue;
        if (alpha != NULL)
            *alpha = localAlpha;
        return YES;
    }

    CGFloat white = 0;
    if ([color getWhite:&white alpha:&localAlpha]) {
        if (red != NULL)
            *red = white;
        if (green != NULL)
            *green = white;
        if (blue != NULL)
            *blue = white;
        if (alpha != NULL)
            *alpha = localAlpha;
        return YES;
    }
    return NO;
}

static CGFloat ISHWorkspaceThemeLinearizedComponent(CGFloat component) {
    if (component <= 0.04045)
        return component / 12.92;
    return pow((component + 0.055) / 1.055, 2.4);
}

CGFloat ISHWorkspaceThemeRelativeLuminance(UIColor *color) {
    CGFloat red = 0;
    CGFloat green = 0;
    CGFloat blue = 0;
    if (!ISHWorkspaceThemeRGBAComponents(color, &red, &green, &blue, NULL))
        return 0;
    return (0.2126 * ISHWorkspaceThemeLinearizedComponent(red)) +
           (0.7152 * ISHWorkspaceThemeLinearizedComponent(green)) +
           (0.0722 * ISHWorkspaceThemeLinearizedComponent(blue));
}

CGFloat ISHWorkspaceThemeContrastRatio(UIColor *first, UIColor *second) {
    CGFloat luminanceA = ISHWorkspaceThemeRelativeLuminance(first);
    CGFloat luminanceB = ISHWorkspaceThemeRelativeLuminance(second);
    CGFloat lighter = MAX(luminanceA, luminanceB);
    CGFloat darker = MIN(luminanceA, luminanceB);
    return (lighter + 0.05) / (darker + 0.05);
}

UIColor *ISHWorkspaceThemeBlendColors(UIColor *foreground, UIColor *background) {
    CGFloat foreRed = 0;
    CGFloat foreGreen = 0;
    CGFloat foreBlue = 0;
    CGFloat foreAlpha = 0;
    CGFloat backRed = 0;
    CGFloat backGreen = 0;
    CGFloat backBlue = 0;
    CGFloat backAlpha = 0;
    if (!ISHWorkspaceThemeRGBAComponents(foreground, &foreRed, &foreGreen, &foreBlue, &foreAlpha))
        return foreground ?: background ?: UIColor.blackColor;
    if (!ISHWorkspaceThemeRGBAComponents(background, &backRed, &backGreen, &backBlue, &backAlpha))
        return foreground;

    CGFloat outputAlpha = foreAlpha + (backAlpha * (1.0 - foreAlpha));
    if (outputAlpha <= 0.0001)
        return UIColor.clearColor;
    CGFloat red = ((foreRed * foreAlpha) + (backRed * backAlpha * (1.0 - foreAlpha))) / outputAlpha;
    CGFloat green = ((foreGreen * foreAlpha) + (backGreen * backAlpha * (1.0 - foreAlpha))) / outputAlpha;
    CGFloat blue = ((foreBlue * foreAlpha) + (backBlue * backAlpha * (1.0 - foreAlpha))) / outputAlpha;
    return [UIColor colorWithRed:red green:green blue:blue alpha:1.0];
}

static UIColor *ISHWorkspaceThemeAverageColor(UIColor *first, UIColor *second) {
    CGFloat firstRed = 0;
    CGFloat firstGreen = 0;
    CGFloat firstBlue = 0;
    CGFloat secondRed = 0;
    CGFloat secondGreen = 0;
    CGFloat secondBlue = 0;
    if (!ISHWorkspaceThemeRGBAComponents(first, &firstRed, &firstGreen, &firstBlue, NULL))
        return second ?: UIColor.blackColor;
    if (!ISHWorkspaceThemeRGBAComponents(second, &secondRed, &secondGreen, &secondBlue, NULL))
        return first;
    return [UIColor colorWithRed:((firstRed + secondRed) * 0.5)
                           green:((firstGreen + secondGreen) * 0.5)
                            blue:((firstBlue + secondBlue) * 0.5)
                           alpha:1.0];
}

UIColor *ISHWorkspaceThemeColorAdjustedForContrast(UIColor *color, UIColor *background, CGFloat minimumContrast) {
    if (ISHWorkspaceThemeContrastRatio(color, background) >= minimumContrast)
        return color;

    UIColor *darkCandidate = UIColor.blackColor;
    UIColor *lightCandidate = UIColor.whiteColor;
    UIColor *target = ISHWorkspaceThemeContrastRatio(darkCandidate, background) >=
                      ISHWorkspaceThemeContrastRatio(lightCandidate, background)
        ? darkCandidate
        : lightCandidate;

    CGFloat colorRed = 0;
    CGFloat colorGreen = 0;
    CGFloat colorBlue = 0;
    CGFloat targetRed = 0;
    CGFloat targetGreen = 0;
    CGFloat targetBlue = 0;
    if (!ISHWorkspaceThemeRGBAComponents(color, &colorRed, &colorGreen, &colorBlue, NULL) ||
        !ISHWorkspaceThemeRGBAComponents(target, &targetRed, &targetGreen, &targetBlue, NULL)) {
        return target;
    }

    UIColor *best = target;
    for (NSInteger step = 1; step <= 24; step++) {
        CGFloat amount = (CGFloat) step / 24.0;
        UIColor *candidate = [UIColor colorWithRed:(colorRed + ((targetRed - colorRed) * amount))
                                             green:(colorGreen + ((targetGreen - colorGreen) * amount))
                                              blue:(colorBlue + ((targetBlue - colorBlue) * amount))
                                             alpha:1.0];
        if (ISHWorkspaceThemeContrastRatio(candidate, background) >= minimumContrast) {
            best = candidate;
            break;
        }
    }
    return best;
}

// The focus ring (active-window border / resize handle) is drawn on the workspace
// background gradient, not on a card, so it must contrast with the background — reusing
// the card-tuned accent makes it vanish on same-hue backgrounds (e.g. teal accent on a
// teal gradient). Bias the adjustment toward white on dark backgrounds and black on light
// ones so a focused window reads as a deliberate glow/outline. Uses the WCAG 1.4.11
// minimum (3:1) for UI-component boundaries. Keeps any accent that already passes, so
// well-chosen themes (and custom ones from the editor) are left untouched.
static UIColor *ISHWorkspaceThemeFocusRingColor(UIColor *accent, UIColor *background) {
    static const CGFloat minimumContrast = 3.0;
    if (ISHWorkspaceThemeContrastRatio(accent, background) >= minimumContrast)
        return accent;

    UIColor *target = ISHWorkspaceThemeRelativeLuminance(background) < 0.45
        ? UIColor.whiteColor
        : UIColor.blackColor;
    if (ISHWorkspaceThemeContrastRatio(target, background) < minimumContrast) {
        // Mid-tone background: neither pole clears the bar comfortably, so take the better one.
        target = ISHWorkspaceThemeContrastRatio(UIColor.blackColor, background) >=
                 ISHWorkspaceThemeContrastRatio(UIColor.whiteColor, background)
            ? UIColor.blackColor
            : UIColor.whiteColor;
    }

    CGFloat accentRed = 0;
    CGFloat accentGreen = 0;
    CGFloat accentBlue = 0;
    CGFloat targetRed = 0;
    CGFloat targetGreen = 0;
    CGFloat targetBlue = 0;
    if (!ISHWorkspaceThemeRGBAComponents(accent, &accentRed, &accentGreen, &accentBlue, NULL) ||
        !ISHWorkspaceThemeRGBAComponents(target, &targetRed, &targetGreen, &targetBlue, NULL)) {
        return target;
    }

    UIColor *best = target;
    for (NSInteger step = 1; step <= 24; step++) {
        CGFloat amount = (CGFloat) step / 24.0;
        UIColor *candidate = [UIColor colorWithRed:(accentRed + ((targetRed - accentRed) * amount))
                                             green:(accentGreen + ((targetGreen - accentGreen) * amount))
                                              blue:(accentBlue + ((targetBlue - accentBlue) * amount))
                                             alpha:1.0];
        if (ISHWorkspaceThemeContrastRatio(candidate, background) >= minimumContrast) {
            best = candidate;
            break;
        }
    }
    return best;
}

// The colour to draw ON a filled surface -- a focused title bar, a selected row,
// a chip. Measured against the fill, not assumed from the palette.
//
// Three places used to assume one, and each assumption held for some palettes
// and failed for others. Measured: white glyphs are 5.16:1 on Aurora's teal
// title bar and 1.49:1 on Graphite's mint one; the card colour as text on a
// selected accent wash is 1.60:1 on Aurora, 1.67:1 on Solstice and 2.27:1 on
// Graphite; the accent as text on a paler wash of itself is 4.77:1 on Graphite
// and 3.69:1 on Aurora. Every one of those is a palette that is FINE -- Aurora's
// primary on its card is 15:1 -- paired with a foreground nobody checked.
//
// And the palette editor lets anyone build a fourth palette that breaks a
// different one, so measuring is the only answer that keeps working.
//
// Prefers the light pole where it clears the bar, so a deep accent keeps the
// white-on-accent look it was drawn for; the dark pole is near-black rather than
// black so it reads as ink and not as a hole.
UIColor *ISHWorkspaceThemeOnSurfaceColor(UIColor *fill, CGFloat minimumContrast) {
    UIColor *light = UIColor.whiteColor;
    UIColor *dark = [UIColor colorWithRed:0.05 green:0.06 blue:0.09 alpha:1.0];
    CGFloat lightRatio = ISHWorkspaceThemeContrastRatio(light, fill);
    if (lightRatio >= minimumContrast)
        return light;
    CGFloat darkRatio = ISHWorkspaceThemeContrastRatio(dark, fill);
    if (darkRatio >= minimumContrast)
        return dark;
    return lightRatio >= darkRatio ? light : dark;
}

// What a translucent wash actually paints over `base`. That composite is what
// text on it has to contrast with -- neither the wash colour nor the base alone,
// which is how a 34% accent over a near-white card came to be treated as though
// it were the accent.
UIColor *ISHWorkspaceThemeWashOverColor(UIColor *wash, CGFloat alpha, UIColor *base) {
    if (wash == nil || base == nil)
        return base ?: wash;
    return ISHWorkspaceThemeBlendColors([wash colorWithAlphaComponent:alpha], base);
}

NSArray<NSDictionary<NSString *, NSString *> *> *ISHWorkspaceBuiltInThemeChoices(void) {
    // The default first, which is the order a picker should offer them in.
    return @[
        @{@"identifier": ISHWorkspaceToolThemeGraphiteIdentifier, @"title": NSLocalizedString(@"Graphite", @"built-in theme name")},
        @{@"identifier": ISHWorkspaceToolThemeAuroraIdentifier, @"title": NSLocalizedString(@"Aurora", @"built-in theme name")},
        @{@"identifier": ISHWorkspaceToolThemeSolsticeIdentifier, @"title": NSLocalizedString(@"Solstice", @"built-in theme name")},
    ];
}

NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *ISHWorkspaceBuiltInThemePalette(NSString *identifier) {
    if ([identifier isEqualToString:ISHWorkspaceToolThemeSolsticeIdentifier]) {
        return @{
            @"backgroundTop": ISHWorkspaceThemeColorDescriptor(255, 240, 218),
            @"backgroundBottom": ISHWorkspaceThemeColorDescriptor(255, 174, 111),
            @"card": ISHWorkspaceThemeColorDescriptor(255, 250, 242),
            @"primary": ISHWorkspaceThemeColorDescriptor(71, 39, 24),
            @"secondary": ISHWorkspaceThemeColorDescriptor(108, 73, 49),
            @"accent": ISHWorkspaceThemeColorDescriptor(170, 70, 30),
            @"accentAlt": ISHWorkspaceThemeColorDescriptor(128, 87, 16),
        };
    }
    if ([identifier isEqualToString:ISHWorkspaceToolThemeGraphiteIdentifier]) {
        return @{
            @"backgroundTop": ISHWorkspaceThemeColorDescriptor(15, 20, 32),
            @"backgroundBottom": ISHWorkspaceThemeColorDescriptor(26, 34, 50),
            @"card": ISHWorkspaceThemeColorDescriptor(44, 55, 76),
            @"primary": ISHWorkspaceThemeColorDescriptor(240, 244, 255),
            @"secondary": ISHWorkspaceThemeColorDescriptor(182, 194, 218),
            @"accent": ISHWorkspaceThemeColorDescriptor(112, 232, 204),
            @"accentAlt": ISHWorkspaceThemeColorDescriptor(138, 176, 255),
        };
    }
    return @{
        @"backgroundTop": ISHWorkspaceThemeColorDescriptor(10, 26, 58),
        @"backgroundBottom": ISHWorkspaceThemeColorDescriptor(22, 74, 104),
        @"card": ISHWorkspaceThemeColorDescriptor(240, 251, 255),
        @"primary": ISHWorkspaceThemeColorDescriptor(13, 38, 62),
        @"secondary": ISHWorkspaceThemeColorDescriptor(52, 80, 110),
        @"accent": ISHWorkspaceThemeColorDescriptor(0, 118, 156),
        @"accentAlt": ISHWorkspaceThemeColorDescriptor(20, 128, 120),
    };
}

NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceCustomThemeRecords(void) {
    NSArray *records = [NSUserDefaults.standardUserDefaults arrayForKey:ISHWorkspaceCustomThemesDefaultsKey];
    return [records isKindOfClass:NSArray.class] ? records : @[];
}

NSDictionary<NSString *, id> *ISHWorkspaceThemeRecordForIdentifier(NSString *identifier) {
    for (NSDictionary<NSString *, NSString *> *choice in ISHWorkspaceBuiltInThemeChoices()) {
        if ([choice[@"identifier"] isEqualToString:identifier])
            return @{
                @"identifier": choice[@"identifier"],
                @"title": choice[@"title"],
                @"palette": ISHWorkspaceBuiltInThemePalette(identifier),
                @"builtIn": @YES,
            };
    }
    for (NSDictionary<NSString *, id> *record in ISHWorkspaceCustomThemeRecords()) {
        if ([record[@"identifier"] isEqualToString:identifier])
            return record;
    }
    return nil;
}

BOOL ISHWorkspaceThemeIdentifierIsValid(NSString *identifier) {
    return ISHWorkspaceThemeRecordForIdentifier(identifier) != nil;
}

NSString *ISHWorkspaceCurrentThemeIdentifier(void) {
    NSString *identifier = [NSUserDefaults.standardUserDefaults stringForKey:ISHWorkspaceToolThemePreferenceKey];
    if (!ISHWorkspaceThemeIdentifierIsValid(identifier))
        return ISHWorkspaceToolThemeDefaultIdentifier;
    return identifier;
}

NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *ISHWorkspaceThemeEditablePaletteForIdentifier(NSString *identifier) {
    NSDictionary<NSString *, id> *record = ISHWorkspaceThemeRecordForIdentifier(identifier);
    NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette = record[@"palette"];
    if (![palette isKindOfClass:NSDictionary.class])
        return ISHWorkspaceBuiltInThemePalette(ISHWorkspaceToolThemeDefaultIdentifier);
    return palette;
}

NSDictionary<NSString *, UIColor *> *ISHWorkspaceThemeDescriptorFromEditablePalette(NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette) {
    UIColor *backgroundTop = ISHWorkspaceThemeColorFromDescriptor(palette[@"backgroundTop"]);
    UIColor *backgroundBottom = ISHWorkspaceThemeColorFromDescriptor(palette[@"backgroundBottom"]);
    UIColor *cardBase = ISHWorkspaceThemeColorFromDescriptor(palette[@"card"]);
    UIColor *surfaceBackdrop = ISHWorkspaceThemeAverageColor(backgroundTop, backgroundBottom);
    UIColor *card = ISHWorkspaceThemeBlendColors([cardBase colorWithAlphaComponent:0.97], surfaceBackdrop);
    UIColor *cardAlt = ISHWorkspaceThemeBlendColors([cardBase colorWithAlphaComponent:0.94], surfaceBackdrop);
    UIColor *contrastSurface = ISHWorkspaceThemeAverageColor(card, cardAlt);
    UIColor *primary = ISHWorkspaceThemeColorAdjustedForContrast(
        ISHWorkspaceThemeColorFromDescriptor(palette[@"primary"]), contrastSurface, 7.0);
    UIColor *secondary = ISHWorkspaceThemeColorAdjustedForContrast(
        ISHWorkspaceThemeColorFromDescriptor(palette[@"secondary"]), contrastSurface, 4.9);
    UIColor *accent = ISHWorkspaceThemeColorAdjustedForContrast(
        ISHWorkspaceThemeColorFromDescriptor(palette[@"accent"]), contrastSurface, 4.8);
    UIColor *accentAlt = ISHWorkspaceThemeColorAdjustedForContrast(
        ISHWorkspaceThemeColorFromDescriptor(palette[@"accentAlt"]), contrastSurface, 4.8);
    // Focus ring is anchored to the background (where it's actually drawn), not the card.
    UIColor *focusRing = ISHWorkspaceThemeFocusRingColor(
        ISHWorkspaceThemeColorFromDescriptor(palette[@"accent"]), backgroundBottom);
    return @{
        @"backgroundTop": backgroundTop,
        @"backgroundBottom": backgroundBottom,
        @"card": card,
        @"cardAlt": cardAlt,
        @"primary": primary,
        @"secondary": secondary,
        @"accent": accent,
        @"accentAlt": accentAlt,
        @"focusRing": focusRing,
        @"stroke": [focusRing colorWithAlphaComponent:0.28],
    };
}

NSDictionary<NSString *, UIColor *> *ISHWorkspaceThemeDescriptor(void) {
    return ISHWorkspaceThemeDescriptorFromEditablePalette(
        ISHWorkspaceThemeEditablePaletteForIdentifier(ISHWorkspaceCurrentThemeIdentifier()));
}

CGFloat ISHWorkspaceCurrentDensity(void) {
    id value = [NSUserDefaults.standardUserDefaults objectForKey:ISHWorkspaceToolDensityPreferenceKey];
    if (![value isKindOfClass:NSNumber.class])
        return 0.0;
    return MAX(0.0, MIN(1.0, [value doubleValue]));
}

// Workspace-wide gauge style for the status applets. Defaults to ring gauges.
BOOL ISHWorkspaceUsesRingGauges(void) {
    id value = [NSUserDefaults.standardUserDefaults objectForKey:ISHWorkspaceGaugeStylePreferenceKey];
    if (![value isKindOfClass:NSString.class])
        return YES;
    return ![value isEqualToString:@"bar"];
}

CGFloat ISHWorkspaceThemeFontSize(UIFontTextStyle textStyle) {
    CGFloat size = 0;
    if ([textStyle isEqualToString:UIFontTextStyleCaption2])
        size = ISHWorkspaceDensityValue(8, 11);
    else if ([textStyle isEqualToString:UIFontTextStyleCaption1])
        size = ISHWorkspaceDensityValue(9, 12);
    else if ([textStyle isEqualToString:UIFontTextStyleFootnote])
        size = ISHWorkspaceDensityValue(10, 13);
    else if ([textStyle isEqualToString:UIFontTextStyleSubheadline])
        size = ISHWorkspaceDensityValue(11, 15);
    else if ([textStyle isEqualToString:UIFontTextStyleHeadline])
        size = ISHWorkspaceDensityValue(12, 17);
    else if ([textStyle isEqualToString:UIFontTextStyleBody])
        size = ISHWorkspaceDensityValue(12, 16);
    else if ([textStyle isEqualToString:UIFontTextStyleTitle3])
        size = ISHWorkspaceDensityValue(15, 21);
    else if ([textStyle isEqualToString:UIFontTextStyleTitle2])
        size = ISHWorkspaceDensityValue(17, 25);
    else if ([textStyle isEqualToString:UIFontTextStyleLargeTitle])
        size = ISHWorkspaceDensityValue(24, 34);
    else
        size = ISHWorkspaceDensityValue(12, 16);

    if (ISHWorkspaceUsesPhoneLayout())
        size *= 0.92;
    return size;
}

void ISHWorkspaceThemeDrawLinearGradient(CGContextRef context,
                                         CGRect rect,
                                         UIColor *startColor,
                                         UIColor *endColor) {
    CGColorSpaceRef colorSpace = CGColorSpaceCreateDeviceRGB();
    NSArray *colors = @[(id) startColor.CGColor, (id) endColor.CGColor];
    CGGradientRef gradient = CGGradientCreateWithColors(colorSpace, (__bridge CFArrayRef) colors, NULL);
    CGPoint startPoint = CGPointMake(CGRectGetMidX(rect), CGRectGetMinY(rect));
    CGPoint endPoint = CGPointMake(CGRectGetMidX(rect), CGRectGetMaxY(rect));
    CGContextDrawLinearGradient(context, gradient, startPoint, endPoint, 0);
    CGGradientRelease(gradient);
    CGColorSpaceRelease(colorSpace);
}

UIImage *ISHWorkspaceThemeArtworkImage(NSString *identifier,
                                       NSDictionary<NSString *, NSDictionary<NSString *, NSNumber *> *> *palette,
                                       CGSize size,
                                       BOOL wallpaper) {
    if (size.width < 1 || size.height < 1)
        return nil;

    NSDictionary<NSString *, UIColor *> *theme = ISHWorkspaceThemeDescriptorFromEditablePalette(palette);
    UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat defaultFormat];
    format.opaque = YES;
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:size format:format];
    return [renderer imageWithActions:^(UIGraphicsImageRendererContext *rendererContext) {
        CGContextRef context = rendererContext.CGContext;
        CGRect rect = CGRectMake(0, 0, size.width, size.height);
        CGFloat width = CGRectGetWidth(rect);
        CGFloat height = CGRectGetHeight(rect);

        UIColor *backgroundTop = theme[@"backgroundTop"];
        UIColor *backgroundBottom = theme[@"backgroundBottom"];
        UIColor *card = [theme[@"card"] colorWithAlphaComponent:wallpaper ? 0.26 : 0.18];
        UIColor *accent = [theme[@"accent"] colorWithAlphaComponent:wallpaper ? 0.46 : 0.28];
        UIColor *accentAlt = [theme[@"accentAlt"] colorWithAlphaComponent:wallpaper ? 0.34 : 0.24];
        UIColor *secondary = [theme[@"secondary"] colorWithAlphaComponent:wallpaper ? 0.22 : 0.18];

        ISHWorkspaceThemeDrawLinearGradient(context, rect, backgroundTop, backgroundBottom);

        UIBezierPath *glowOrb = [UIBezierPath bezierPathWithOvalInRect:CGRectMake(width * 0.58, -height * 0.1,
                                                                                   width * 0.44, height * 0.46)];
        [accent setFill];
        [glowOrb fill];

        UIBezierPath *secondaryOrb = [UIBezierPath bezierPathWithOvalInRect:CGRectMake(-width * 0.16, height * 0.52,
                                                                                        width * 0.46, height * 0.38)];
        [accentAlt setFill];
        [secondaryOrb fill];

        if ([identifier isEqualToString:ISHWorkspaceToolThemeSolsticeIdentifier]) {
            UIBezierPath *sun = [UIBezierPath bezierPathWithOvalInRect:CGRectMake(width * 0.62, height * 0.12,
                                                                                  width * 0.18, width * 0.18)];
            [[theme[@"card"] colorWithAlphaComponent:wallpaper ? 0.82 : 0.9] setFill];
            [sun fill];

            NSArray<NSNumber *> *bandOrigins = @[@0.58, @0.68, @0.79];
            NSArray<UIColor *> *bandColors = @[
                [theme[@"accent"] colorWithAlphaComponent:0.34],
                [theme[@"accentAlt"] colorWithAlphaComponent:0.28],
                [theme[@"card"] colorWithAlphaComponent:0.22],
            ];
            for (NSUInteger index = 0; index < bandOrigins.count; index++) {
                CGFloat origin = bandOrigins[index].doubleValue * height;
                UIBezierPath *band = [UIBezierPath bezierPath];
                [band moveToPoint:CGPointMake(-width * 0.1, origin)];
                [band addCurveToPoint:CGPointMake(width * 1.1, origin - height * 0.04)
                        controlPoint1:CGPointMake(width * 0.26, origin - height * 0.08)
                        controlPoint2:CGPointMake(width * 0.72, origin + height * 0.02)];
                [band addLineToPoint:CGPointMake(width * 1.1, height * 1.1)];
                [band addLineToPoint:CGPointMake(-width * 0.1, height * 1.1)];
                [band closePath];
                [bandColors[index] setFill];
                [band fill];
            }
        } else if ([identifier isEqualToString:ISHWorkspaceToolThemeGraphiteIdentifier]) {
            CGContextSaveGState(context);
            CGContextSetLineWidth(context, MAX(1.0, MIN(width, height) * 0.006));
            CGContextSetStrokeColorWithColor(context, [secondary colorWithAlphaComponent:0.55].CGColor);
            CGFloat step = MAX(26.0, MIN(width, height) * 0.12);
            for (CGFloat x = -height; x <= width + height; x += step) {
                CGContextMoveToPoint(context, x, 0);
                CGContextAddLineToPoint(context, x + height * 0.4, height);
            }
            CGContextStrokePath(context);
            CGContextRestoreGState(context);

            UIBezierPath *panel = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(width * 0.1, height * 0.16,
                                                                                     width * 0.48, height * 0.26)
                                                             cornerRadius:MIN(width, height) * 0.06];
            [[theme[@"card"] colorWithAlphaComponent:wallpaper ? 0.18 : 0.28] setFill];
            [panel fill];
        } else {
            UIBezierPath *ribbonA = [UIBezierPath bezierPath];
            [ribbonA moveToPoint:CGPointMake(-width * 0.1, height * 0.28)];
            [ribbonA addCurveToPoint:CGPointMake(width * 1.05, height * 0.12)
                       controlPoint1:CGPointMake(width * 0.22, height * 0.54)
                       controlPoint2:CGPointMake(width * 0.7, -height * 0.02)];
            [ribbonA addLineToPoint:CGPointMake(width * 1.05, height * 0.3)];
            [ribbonA addCurveToPoint:CGPointMake(-width * 0.1, height * 0.46)
                       controlPoint1:CGPointMake(width * 0.74, height * 0.5)
                       controlPoint2:CGPointMake(width * 0.2, height * 0.18)];
            [ribbonA closePath];
            [accent setFill];
            [ribbonA fill];

            UIBezierPath *ribbonB = [UIBezierPath bezierPath];
            [ribbonB moveToPoint:CGPointMake(-width * 0.1, height * 0.5)];
            [ribbonB addCurveToPoint:CGPointMake(width * 1.05, height * 0.38)
                       controlPoint1:CGPointMake(width * 0.28, height * 0.68)
                       controlPoint2:CGPointMake(width * 0.76, height * 0.18)];
            [ribbonB addLineToPoint:CGPointMake(width * 1.05, height * 0.55)];
            [ribbonB addCurveToPoint:CGPointMake(-width * 0.1, height * 0.66)
                       controlPoint1:CGPointMake(width * 0.76, height * 0.72)
                       controlPoint2:CGPointMake(width * 0.28, height * 0.42)];
            [ribbonB closePath];
            [accentAlt setFill];
            [ribbonB fill];
        }

        NSArray<NSValue *> *cards = @[
            [NSValue valueWithCGRect:CGRectMake(width * 0.08, height * 0.12, width * 0.18, height * 0.11)],
            [NSValue valueWithCGRect:CGRectMake(width * 0.32, height * 0.22, width * 0.22, height * 0.12)],
            [NSValue valueWithCGRect:CGRectMake(width * 0.62, height * 0.62, width * 0.22, height * 0.12)],
        ];
        for (NSValue *value in cards) {
            UIBezierPath *cardPath = [UIBezierPath bezierPathWithRoundedRect:value.CGRectValue
                                                                cornerRadius:MIN(width, height) * 0.05];
            [card setFill];
            [cardPath fill];
        }
    }];
}
