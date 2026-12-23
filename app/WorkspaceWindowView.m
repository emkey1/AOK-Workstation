//
//  WorkspaceWindowView.m
//  AOK-Workstation
//
//  ISHWorkspaceContainedWindowView: a window on the Workspace desktop, with
//  its title bar and buttons, dragging, resizing and zoom.
//

#import "UIViewController+Extras.h"
#import "UserPreferences.h"
#import "WorkspaceInternal.h"

static const CGFloat ISHWorkspaceWindowCornerRadius = 22.0;
static const CGFloat ISHWorkspaceWindowButtonSize = 18.0;
static const CGFloat ISHWorkspaceWindowButtonInset = 8.0;
static const CGFloat ISHWorkspaceWindowTitleSideInset = 34.0;

@implementation ISHWorkspaceContainedWindowView

- (instancetype)initWithTitle:(NSString *)title showsCloseButton:(BOOL)showsCloseButton {
    self = [super initWithFrame:CGRectZero];
    if (self == nil)
        return nil;

    self.autoresizingMask = UIViewAutoresizingNone;
    self.backgroundColor = UIColor.clearColor;
    self.layer.cornerRadius = ISHWorkspaceWindowCornerRadius;
    self.layer.masksToBounds = NO;
    self.layer.shadowColor = UIColor.blackColor.CGColor;
    self.layer.shadowOpacity = 0.18;
    self.layer.shadowRadius = 28;
    self.layer.shadowOffset = CGSizeMake(0, 16);
    self.draggable = YES;
    self.resizable = NO;
    self.pinnedToBottomCenter = NO;
    self.resizeHandleAtTopRight = NO;
    self.minimumSize = CGSizeMake(280, 180);
    self.maximumSize = CGSizeZero;
    self.frameBeforeBoundsClamp = CGRectNull;
    // Main thread only, like every other UIView init, so a plain counter.
    static NSUInteger ISHWorkspaceNextWindowSerial = 1;
    _workspaceWindowSerial = ISHWorkspaceNextWindowSerial++;
    _workspaceOpenedAt = CACurrentMediaTime();

    self.panelView = [UIView new];
    self.panelView.translatesAutoresizingMaskIntoConstraints = NO;
    self.panelView.layer.cornerRadius = ISHWorkspaceWindowCornerRadius;
    self.panelView.layer.masksToBounds = YES;
    self.panelView.layer.borderWidth = 1;
    if (@available(iOS 13.0, *)) {
        self.panelView.backgroundColor = UIColor.secondarySystemBackgroundColor;
    } else {
        self.panelView.backgroundColor = UIColor.whiteColor;
    }
    [self addSubview:self.panelView];

    self.titleBarView = [UIView new];
    self.titleBarView.translatesAutoresizingMaskIntoConstraints = NO;
    if (@available(iOS 13.0, *)) {
        self.titleBarView.backgroundColor = [UIColor.secondarySystemBackgroundColor colorWithAlphaComponent:0.96];
    } else {
        self.titleBarView.backgroundColor = [UIColor colorWithWhite:0.94 alpha:1.0];
    }
    [self.panelView addSubview:self.titleBarView];

    self.titleLabel = [UILabel new];
    self.titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    self.titleLabel.textAlignment = NSTextAlignmentCenter;
    self.titleLabel.text = title;
    if (@available(iOS 13.0, *)) {
        self.titleLabel.textColor = UIColor.labelColor;
    } else {
        self.titleLabel.textColor = UIColor.blackColor;
    }
    [self.titleBarView addSubview:self.titleLabel];

    self.closeButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.closeButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.closeButton setTitle:@"×" forState:UIControlStateNormal];
    self.closeButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    self.closeButton.hidden = !showsCloseButton;
    self.closeButton.alpha = showsCloseButton ? 1.0 : 0.0;
    self.closeButton.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.82];
    self.closeButton.layer.cornerRadius = ISHWorkspaceWindowButtonSize * 0.5;
    self.closeButton.accessibilityLabel = NSLocalizedString(@"Close Window", @"accessibility label for window close button");
    self.closeButton.accessibilityHint = NSLocalizedString(@"Closes the current workspace window.", @"accessibility hint for window close button");
    [self.closeButton addTarget:self action:@selector(closePressed:) forControlEvents:UIControlEventTouchUpInside];
    [self.titleBarView addSubview:self.closeButton];

    self.utilityButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.utilityButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.utilityButton.hidden = YES;
    self.utilityButton.alpha = 0.0;
    self.utilityButton.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.82];
    self.utilityButton.layer.cornerRadius = ISHWorkspaceWindowButtonSize * 0.5;
    self.utilityButton.titleLabel.font = [UIFont systemFontOfSize:10 weight:UIFontWeightSemibold];
    [self.utilityButton addTarget:self action:@selector(utilityPressed:) forControlEvents:UIControlEventTouchUpInside];
    [self.titleBarView addSubview:self.utilityButton];

    self.contentContainerView = [UIView new];
    self.contentContainerView.translatesAutoresizingMaskIntoConstraints = NO;
    if (@available(iOS 13.0, *)) {
        self.contentContainerView.backgroundColor = UIColor.systemBackgroundColor;
    } else {
        self.contentContainerView.backgroundColor = UIColor.whiteColor;
    }
    [self.panelView addSubview:self.contentContainerView];

    self.resizeHandleView = [UIView new];
    self.resizeHandleView.translatesAutoresizingMaskIntoConstraints = NO;
    self.resizeHandleView.hidden = YES;
    self.resizeHandleView.alpha = 0.0;
    self.resizeHandleView.layer.cornerRadius = 10;
    if (@available(iOS 13.0, *)) {
        self.resizeHandleView.backgroundColor = [UIColor.tertiaryLabelColor colorWithAlphaComponent:0.9];
    } else {
        self.resizeHandleView.backgroundColor = [UIColor colorWithWhite:0.65 alpha:0.9];
    }
    [self.panelView addSubview:self.resizeHandleView];

    self.resizeHandleLeadingConstraint =
        [self.resizeHandleView.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.panelView.leadingAnchor constant:12];
    self.resizeHandleTrailingConstraint =
        [self.resizeHandleView.trailingAnchor constraintEqualToAnchor:self.panelView.trailingAnchor constant:-12];
    self.resizeHandleTopConstraint =
        [self.resizeHandleView.topAnchor constraintEqualToAnchor:self.panelView.topAnchor constant:12];
    self.resizeHandleBottomConstraint =
        [self.resizeHandleView.bottomAnchor constraintEqualToAnchor:self.panelView.bottomAnchor constant:-12];

    self.titleBarHeightConstraint =
        [self.titleBarView.heightAnchor constraintEqualToConstant:ISHWorkspaceWindowTitleBarHeight];

    [NSLayoutConstraint activateConstraints:@[
        [self.panelView.topAnchor constraintEqualToAnchor:self.topAnchor],
        [self.panelView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
        [self.panelView.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
        [self.panelView.bottomAnchor constraintEqualToAnchor:self.bottomAnchor],

        [self.titleBarView.topAnchor constraintEqualToAnchor:self.panelView.topAnchor],
        [self.titleBarView.leadingAnchor constraintEqualToAnchor:self.panelView.leadingAnchor],
        [self.titleBarView.trailingAnchor constraintEqualToAnchor:self.panelView.trailingAnchor],
        self.titleBarHeightConstraint,

        [self.closeButton.leadingAnchor constraintEqualToAnchor:self.titleBarView.leadingAnchor constant:ISHWorkspaceWindowButtonInset],
        [self.closeButton.centerYAnchor constraintEqualToAnchor:self.titleBarView.centerYAnchor],
        [self.closeButton.widthAnchor constraintEqualToConstant:ISHWorkspaceWindowButtonSize],
        [self.closeButton.heightAnchor constraintEqualToConstant:ISHWorkspaceWindowButtonSize],

        [self.utilityButton.trailingAnchor constraintEqualToAnchor:self.titleBarView.trailingAnchor constant:-ISHWorkspaceWindowButtonInset],
        [self.utilityButton.centerYAnchor constraintEqualToAnchor:self.titleBarView.centerYAnchor],
        [self.utilityButton.widthAnchor constraintEqualToConstant:34],
        [self.utilityButton.heightAnchor constraintEqualToConstant:ISHWorkspaceWindowButtonSize],

        [self.titleLabel.leadingAnchor constraintEqualToAnchor:self.titleBarView.leadingAnchor constant:ISHWorkspaceWindowTitleSideInset],
        [self.titleLabel.trailingAnchor constraintEqualToAnchor:self.titleBarView.trailingAnchor constant:-ISHWorkspaceWindowTitleSideInset],
        [self.titleLabel.centerYAnchor constraintEqualToAnchor:self.titleBarView.centerYAnchor],

        [self.contentContainerView.topAnchor constraintEqualToAnchor:self.titleBarView.bottomAnchor],
        [self.contentContainerView.leadingAnchor constraintEqualToAnchor:self.panelView.leadingAnchor],
        [self.contentContainerView.trailingAnchor constraintEqualToAnchor:self.panelView.trailingAnchor],
        [self.contentContainerView.bottomAnchor constraintEqualToAnchor:self.panelView.bottomAnchor],

        [self.resizeHandleView.widthAnchor constraintEqualToConstant:20],
        [self.resizeHandleView.heightAnchor constraintEqualToConstant:20],
        self.resizeHandleLeadingConstraint,
        self.resizeHandleTrailingConstraint,
        self.resizeHandleBottomConstraint,
    ]];

    UIPanGestureRecognizer *panGestureRecognizer = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    panGestureRecognizer.delegate = self;
    [self.titleBarView addGestureRecognizer:panGestureRecognizer];

    UITapGestureRecognizer *titleBarDoubleTapGestureRecognizer =
        [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleTitleBarDoubleTap:)];
    titleBarDoubleTapGestureRecognizer.numberOfTapsRequired = 2;
    titleBarDoubleTapGestureRecognizer.cancelsTouchesInView = NO;
    titleBarDoubleTapGestureRecognizer.delegate = self;
    [self.titleBarView addGestureRecognizer:titleBarDoubleTapGestureRecognizer];

    UIPanGestureRecognizer *resizeGestureRecognizer = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleResizePan:)];
    [self.resizeHandleView addGestureRecognizer:resizeGestureRecognizer];

    UITapGestureRecognizer *tapGestureRecognizer = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(bringWindowToFront)];
    tapGestureRecognizer.cancelsTouchesInView = NO;
    tapGestureRecognizer.delegate = self;
    [tapGestureRecognizer requireGestureRecognizerToFail:titleBarDoubleTapGestureRecognizer];
    [self addGestureRecognizer:tapGestureRecognizer];

    return self;
}

- (void)applyWorkspaceChromeTheme:(NSDictionary<NSString *, UIColor *> *)theme active:(BOOL)active {
    if (![theme isKindOfClass:NSDictionary.class])
        return;

    if (ISHWorkspaceUsesModernStyle()) {
        [self applyModernWorkspaceChromeTheme:theme active:active];
        return;
    }

    UIColor *strokeColor = active
        ? [(theme[@"focusRing"] ?: theme[@"accent"]) colorWithAlphaComponent:0.95]
        : [theme[@"stroke"] colorWithAlphaComponent:0.98];
    self.panelView.layer.borderWidth = active ? 1.6 : 1.0;
    self.panelView.layer.borderColor = strokeColor.CGColor;
    self.panelView.backgroundColor = [theme[@"card"] colorWithAlphaComponent:0.98];
    self.titleBarView.backgroundColor = [theme[@"cardAlt"] colorWithAlphaComponent:0.98];
    self.contentContainerView.backgroundColor = [theme[@"card"] colorWithAlphaComponent:0.98];
    self.titleLabel.textColor = theme[@"primary"];

    UIColor *buttonBackground = [theme[@"backgroundTop"] colorWithAlphaComponent:0.14];
    UIColor *buttonBorder = [theme[@"accentAlt"] colorWithAlphaComponent:0.34];
    self.closeButton.backgroundColor = buttonBackground;
    self.closeButton.layer.borderWidth = 1;
    self.closeButton.layer.borderColor = buttonBorder.CGColor;
    [self.closeButton setTitleColor:theme[@"accent"] forState:UIControlStateNormal];

    self.utilityButton.backgroundColor = buttonBackground;
    self.utilityButton.layer.borderWidth = 1;
    self.utilityButton.layer.borderColor = buttonBorder.CGColor;
    [self.utilityButton setTitleColor:theme[@"accent"] forState:UIControlStateNormal];

    self.resizeHandleView.backgroundColor = active
        ? [(theme[@"focusRing"] ?: theme[@"accent"]) colorWithAlphaComponent:0.92]
        : [(theme[@"focusRing"] ?: theme[@"accentAlt"]) colorWithAlphaComponent:0.55];
    self.layer.shadowColor = [theme[@"backgroundTop"] colorWithAlphaComponent:0.55].CGColor;
    if (self.fillsDesktop)
        self.panelView.layer.borderWidth = 0.0;
}

- (void)applyModernWorkspaceChromeTheme:(NSDictionary<NSString *, UIColor *> *)theme active:(BOOL)active {
    BOOL dark = UserPreferences.shared.requestingDarkAppearance;
    UIColor *accent = theme[@"accent"];
    UIColor *focusRing = theme[@"focusRing"] ?: accent;

    // Modern uses neutral light/dark surfaces (the chrome theme only supplies the
    // accent), so the windows stay coherent with the flat desktop in both appearances.
    UIColor *card = dark ? [UIColor colorWithRed:0.13 green:0.14 blue:0.17 alpha:1.0]
                         : UIColor.whiteColor;
    UIColor *titleText = dark ? [UIColor colorWithWhite:0.92 alpha:1.0]
                              : [UIColor colorWithRed:0.11 green:0.13 blue:0.18 alpha:1.0];
    UIColor *hairline = dark ? [UIColor colorWithWhite:1.0 alpha:0.14]
                             : [UIColor colorWithWhite:0.0 alpha:0.10];
    UIColor *mutedGlyph = dark ? [UIColor colorWithWhite:0.62 alpha:1.0]
                               : [UIColor colorWithWhite:0.42 alpha:1.0];

    self.panelView.backgroundColor = card;
    self.contentContainerView.backgroundColor = card;
    // Focused window: solid accent title bar, with the text and glyphs measured
    // against that accent rather than assumed white -- white is 5.16:1 on a teal
    // accent and 1.49:1 on a mint one, and the palette editor can produce worse.
    UIColor *titleBarInk = ISHWorkspaceThemeOnSurfaceColor(accent, 4.5);
    self.titleBarView.backgroundColor = active ? accent : card;
    self.titleLabel.textColor = active ? titleBarInk : titleText;

    // Hairline border in repose; a crisp accent ring marks focus.
    self.panelView.layer.borderWidth = active ? 1.5 : 1.0;
    self.panelView.layer.borderColor = (active ? focusRing : hairline).CGColor;

    // Quiet, flat window controls: tinted glyphs, no filled chips or borders.
    self.closeButton.backgroundColor = UIColor.clearColor;
    self.closeButton.layer.borderWidth = 0.0;
    [self.closeButton setTitleColor:(active ? titleBarInk : mutedGlyph) forState:UIControlStateNormal];
    self.utilityButton.backgroundColor = UIColor.clearColor;
    self.utilityButton.layer.borderWidth = 0.0;
    [self.utilityButton setTitleColor:(active ? titleBarInk : mutedGlyph) forState:UIControlStateNormal];

    self.resizeHandleView.backgroundColor = active ? [focusRing colorWithAlphaComponent:0.9] : hairline;

    // Neutral flat elevation in both appearances.
    self.layer.shadowColor = UIColor.blackColor.CGColor;
    if (self.fillsDesktop)
        self.panelView.layer.borderWidth = 0.0;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    UIBezierPath *shadowPath = [UIBezierPath bezierPathWithRoundedRect:self.bounds cornerRadius:ISHWorkspaceWindowCornerRadius];
    self.layer.shadowPath = shadowPath.CGPath;
}

- (void)bringWindowToFront {
    [self.superview bringSubviewToFront:self];
    if (self.didBecomeFrontmostHandler != nil)
        self.didBecomeFrontmostHandler();
}

- (void)closePressed:(id)sender {
    if (self.closeHandler != nil)
        self.closeHandler();
}

- (void)utilityPressed:(id)sender {
    if (self.utilityHandler != nil)
        self.utilityHandler();
}

// Keep the window's drag / bring-to-front / double-tap-zoom gestures from intercepting touches
// that land on a control (the close "×" and utility buttons). The title-bar pan recognizer's
// cancelsTouchesInView defaults to YES, so without this the slightest finger movement on the
// small × cancels the button's touch and touchUpInside never fires — the window looks
// unclosable. Letting the buttons own their own touches makes them respond immediately.
- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer shouldReceiveTouch:(UITouch *)touch {
    for (UIView *view = touch.view; view != nil && view != self; view = view.superview) {
        if ([view isKindOfClass:UIControl.class])
            return NO;
    }
    return YES;
}

- (void)setUtilityButtonTitle:(NSString *)title handler:(dispatch_block_t)handler {
    self.utilityHandler = handler;
    BOOL visible = title.length > 0 && handler != nil;
    [self.utilityButton setTitle:title forState:UIControlStateNormal];
    self.utilityButton.accessibilityLabel = title;
    self.utilityButton.accessibilityHint = NSLocalizedString(@"Opens the utility menu for this window.", @"accessibility hint for window utility button");
    self.utilityButton.hidden = !visible;
    self.utilityButton.alpha = visible ? 1.0 : 0.0;
}

- (void)setResizable:(BOOL)resizable {
    _resizable = resizable;
    self.resizeHandleView.hidden = !resizable;
    self.resizeHandleView.alpha = resizable ? 1.0 : 0.0;
}

- (void)setFillsDesktop:(BOOL)fillsDesktop {
    _fillsDesktop = fillsDesktop;
    CGFloat cornerRadius = fillsDesktop ? 0.0 : ISHWorkspaceWindowCornerRadius;
    self.layer.cornerRadius = cornerRadius;
    self.panelView.layer.cornerRadius = cornerRadius;
    self.panelView.layer.borderWidth = fillsDesktop ? 0.0 : 1.0;
    self.layer.shadowOpacity = fillsDesktop ? 0.0 : 0.18;
    self.titleBarView.hidden = fillsDesktop;
    self.titleBarHeightConstraint.constant = fillsDesktop ? 0.0 : ISHWorkspaceWindowTitleBarHeight;
    self.draggable = !fillsDesktop;
    if (fillsDesktop) {
        self.resizable = NO;
        self.minimumSize = CGSizeZero;
    }
}

- (void)setResizeHandleAtTopRight:(BOOL)resizeHandleAtTopRight {
    if (_resizeHandleAtTopRight == resizeHandleAtTopRight)
        return;
    _resizeHandleAtTopRight = resizeHandleAtTopRight;
    self.resizeHandleTopConstraint.active = resizeHandleAtTopRight;
    self.resizeHandleBottomConstraint.active = !resizeHandleAtTopRight;
}

- (void)handlePan:(UIPanGestureRecognizer *)recognizer {
    if (!self.draggable || self.superview == nil || self.zoomedToFullscreen)
        return;

    if (recognizer.state == UIGestureRecognizerStateBegan) {
        self.pinnedToBottomCenter = NO;
        [self bringWindowToFront];
    }

    CGPoint translation = [recognizer translationInView:self.superview];
    CGRect frame = self.frame;
    frame.origin.x += translation.x;
    frame.origin.y += translation.y;
    CGFloat visibleWidth = MIN(CGRectGetWidth(frame), 140.0);
    CGFloat minX = -(CGRectGetWidth(frame) - visibleWidth);
    CGFloat maxX = CGRectGetWidth(self.superview.bounds) - visibleWidth;
    CGFloat visibleHeight = MIN(CGRectGetHeight(frame), ISHWorkspaceWindowTitleBarHeight);
    CGFloat minY = 0;
    CGFloat maxY = CGRectGetHeight(self.superview.bounds) - visibleHeight;
    if (maxX < minX)
        maxX = minX;
    if (maxY < minY)
        maxY = minY;
    frame.origin.x = MIN(MAX(frame.origin.x, minX), maxX);
    frame.origin.y = MIN(MAX(frame.origin.y, minY), maxY);
    self.frame = ISHWorkspaceRectWithRoundedOriginPreservingSize(frame);
    // The user chose this spot; forget any pre-clamp frame a smaller surface stashed,
    // or the next layout pass would yank the window back out from under them.
    self.frameBeforeBoundsClamp = CGRectNull;
    if (self.frameDidChangeHandler != nil)
        self.frameDidChangeHandler();
    [recognizer setTranslation:CGPointZero inView:self.superview];
}

- (void)setPreferredSize:(CGSize)preferredSize {
    _preferredSize = preferredSize;
    // Every deliberate size change flows through here (resize pan, zoom restore,
    // programmatic placement); a stale pre-clamp stash must not override it later.
    _frameBeforeBoundsClamp = CGRectNull;
}

- (void)handleResizePan:(UIPanGestureRecognizer *)recognizer {
    if (!self.resizable || self.superview == nil || self.zoomedToFullscreen)
        return;

    if (recognizer.state == UIGestureRecognizerStateBegan) {
        [self bringWindowToFront];
    }

    CGPoint translation = [recognizer translationInView:self.superview];
    CGRect frame = self.frame;
    CGFloat maxWidth = self.pinnedToBottomCenter ? CGRectGetWidth(self.superview.bounds)
                                                 : CGRectGetWidth(self.superview.bounds) - CGRectGetMinX(frame);
    CGFloat maxHeight = self.pinnedToBottomCenter ? CGRectGetMaxY(frame)
                                                  : CGRectGetHeight(self.superview.bounds) - CGRectGetMinY(frame);
    CGSize minimumSize = self.minimumSize;
    CGFloat targetWidth = MAX(minimumSize.width, CGRectGetWidth(frame) + translation.x);
    CGFloat targetHeight = MAX(minimumSize.height,
                               CGRectGetHeight(frame) + (self.resizeHandleAtTopRight ? -translation.y : translation.y));
    if (self.maximumSize.width > 0) {
        targetWidth = MIN(targetWidth, self.maximumSize.width);
    }
    if (self.maximumSize.height > 0) {
        targetHeight = MIN(targetHeight, self.maximumSize.height);
    }
    frame.size.width = MIN(targetWidth, maxWidth);
    frame.size.height = MIN(targetHeight, maxHeight);
    if (self.pinnedToBottomCenter) {
        frame.origin.x = (CGRectGetWidth(self.superview.bounds) - CGRectGetWidth(frame)) * 0.5;
        frame.origin.y = CGRectGetHeight(self.superview.bounds) - CGRectGetHeight(frame);
    }
    self.frame = CGRectIntegral(frame);
    self.preferredSize = frame.size;
    if (self.frameDidChangeHandler != nil)
        self.frameDidChangeHandler();
    [recognizer setTranslation:CGPointZero inView:self.superview];
}

- (void)handleTitleBarDoubleTap:(UITapGestureRecognizer *)recognizer {
    if (!self.titleBarDoubleTapZoomEnabled || self.superview == nil || recognizer.state != UIGestureRecognizerStateRecognized)
        return;

    UIView *touchedView = [self.titleBarView hitTest:[recognizer locationInView:self.titleBarView] withEvent:nil];
    for (UIView *view = touchedView; view != nil; view = view.superview) {
        if ([view isKindOfClass:UIControl.class])
            return;
        if (view == self.titleBarView)
            break;
    }

    [self bringWindowToFront];
    BOOL didRestore;
    if (self.zoomedToFullscreen) {
        CGRect restoreFrame = self.restoreFrameBeforeZoom;
        if (CGRectIsEmpty(restoreFrame) || CGRectIsNull(restoreFrame))
            return;
        self.zoomedToFullscreen = NO;
        restoreFrame = ISHWorkspaceRectWithRoundedOriginPreservingSize(CGRectIntegral(restoreFrame));
        self.frame = restoreFrame;
        self.preferredSize = restoreFrame.size;
        didRestore = YES;
    } else {
        self.restoreFrameBeforeZoom = ISHWorkspaceRectWithRoundedOriginPreservingSize(CGRectIntegral(self.frame));
        self.zoomedToFullscreen = YES;
        CGRect fullscreenFrame = self.superview.bounds;
        // In an iPadOS 26 window the system's window controls sit over the top-leading
        // corner, exactly where this window's close button lands when it fills the
        // desktop (#580). Start below them there. They only reach lower than the safe
        // area in a window, so full screen still zooms to the whole desktop.
        CGFloat controlsTop = ISHWindowingControlsTopInset(self.superview);
        if (controlsTop > self.superview.safeAreaInsets.top) {
            fullscreenFrame.origin.y += controlsTop;
            fullscreenFrame.size.height -= controlsTop;
        }
        self.frame = ISHWorkspaceRectWithRoundedOriginPreservingSize(CGRectIntegral(fullscreenFrame));
        didRestore = NO;
    }

    // Only persist on the way back down. A window with a frameDidChangeHandler
    // that autosaves position on every change (the pinned Launcher/Desktops
    // utilities) would otherwise have its fullscreen frame saved as the new
    // "normal" spot the instant it's zoomed, so relaunching would restore it
    // maximized instead of wherever the user actually left it. Restoring is
    // safe to persist -- it's exactly the frame that's already saved.
    if (didRestore && self.frameDidChangeHandler != nil)
        self.frameDidChangeHandler();
}

@end
