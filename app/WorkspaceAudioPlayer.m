//
//  WorkspaceAudioPlayer.m
//  AOK-Workstation
//
//  The Music applet: the player, its playlists and its equalizer display.
//

#import "AudioLibrary.h"
#import "AudioPlayerEngine.h"
#import "UIViewController+Extras.h"
#import "WorkspaceInternal.h"

#pragma mark - Audio Player applet

static UIColor *ISHAudioHexColor(uint32_t hex) {
    return [UIColor colorWithRed:((hex >> 16) & 0xFF) / 255.0
                           green:((hex >> 8) & 0xFF) / 255.0
                            blue:(hex & 0xFF) / 255.0
                           alpha:1.0];
}

// Animated rainbow equalizer for the Music player's "device screen". Cheap: a
// low-rate timer nudges bar heights, and the player only runs it while playing
// and on-screen.
@interface WorkspaceAudioEQView : UIView
- (void)setActive:(BOOL)active;
@end

@implementation WorkspaceAudioEQView {
    NSArray<NSLayoutConstraint *> *_heights;
    NSTimer *_timer;
}

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        NSArray<UIColor *> *colors = @[
            ISHAudioHexColor(0xFF4D4D), ISHAudioHexColor(0xFF8A3C), ISHAudioHexColor(0xFFD23C),
            ISHAudioHexColor(0xB6E83C), ISHAudioHexColor(0x4FE06A), ISHAudioHexColor(0x36D6A0),
            ISHAudioHexColor(0x33C9D6), ISHAudioHexColor(0x3AA0FF), ISHAudioHexColor(0x6B7BFF),
            ISHAudioHexColor(0xA86BFF), ISHAudioHexColor(0xE25BFF), ISHAudioHexColor(0xFF5BBF),
            ISHAudioHexColor(0xFF4D7A),
        ];
        UIStackView *row = [UIStackView new];
        row.translatesAutoresizingMaskIntoConstraints = NO;
        row.axis = UILayoutConstraintAxisHorizontal;
        row.alignment = UIStackViewAlignmentBottom;
        row.distribution = UIStackViewDistributionFillEqually;
        row.spacing = 3;
        [self addSubview:row];
        [NSLayoutConstraint activateConstraints:@[
            [row.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
            [row.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
            [row.topAnchor constraintEqualToAnchor:self.topAnchor],
            [row.bottomAnchor constraintEqualToAnchor:self.bottomAnchor],
        ]];
        NSMutableArray<NSLayoutConstraint *> *heights = [NSMutableArray array];
        for (UIColor *color in colors) {
            UIView *bar = [UIView new];
            bar.translatesAutoresizingMaskIntoConstraints = NO;
            bar.backgroundColor = color;
            bar.layer.cornerRadius = 1.0;
            [row addArrangedSubview:bar];
            NSLayoutConstraint *height = [bar.heightAnchor constraintEqualToConstant:5];
            height.active = YES;
            [heights addObject:height];
        }
        _heights = heights;
    }
    return self;
}

- (void)setActive:(BOOL)active {
    [_timer invalidate];
    _timer = nil;
    if (active) {
        _timer = [NSTimer scheduledTimerWithTimeInterval:0.13 target:self selector:@selector(ish_tick) userInfo:nil repeats:YES];
        [self ish_tick];
    } else {
        for (NSLayoutConstraint *height in _heights) height.constant = 5;
        [UIView animateWithDuration:0.2 animations:^{ [self layoutIfNeeded]; }];
    }
}

- (void)ish_tick {
    CGFloat maxHeight = MAX(CGRectGetHeight(self.bounds), 10);
    for (NSLayoutConstraint *height in _heights)
        height.constant = 4 + (CGFloat)arc4random_uniform((uint32_t)(maxHeight - 4));
    [UIView animateWithDuration:0.11 delay:0
                        options:UIViewAnimationOptionBeginFromCurrentState | UIViewAnimationOptionCurveEaseOut
                     animations:^{ [self layoutIfNeeded]; } completion:nil];
}

- (void)dealloc { [_timer invalidate]; }

@end

@interface WorkspaceAudioPlayerToolViewController () <UITableViewDataSource, UITableViewDelegate, WorkspaceFileOpenable, WorkspaceTextScalable>
@end

@implementation WorkspaceAudioPlayerToolViewController {
    UIView *_deviceBody;
    UIView *_wheelView;
    UILabel *_counterLabel;
    WorkspaceAudioEQView *_eqView;
    UILabel *_titleLabel;
    UISlider *_progressSlider;
    UILabel *_elapsedLabel;
    UILabel *_durationLabel;
    UIButton *_shuffleButton;
    UIButton *_repeatButton;
    UIButton *_mButton;
    UIButton *_prevButton;
    UIButton *_playButton;
    UIButton *_nextButton;
    UIButton *_volButton;
    UIImageView *_speakerView;
    UISlider *_volumeSlider;
    float _volumeBeforeMute;
    UITableView *_tableView;
    NSTimer *_progressTimer;
    BOOL _scrubbing;
}

- (ISHAudioPlayerEngine *)engine { return ISHAudioPlayerEngine.sharedEngine; }

// WorkspaceFileOpenable: "open" replaces the queue with just this track and
// plays it (Finder/double-click semantics), rather than appending -- that's
// what "Add Folder to Music" in the File Manager's directory context menu is
// for. setQueue:startIndex: resolves the guest path and decodes on the
// engine's own background queue; nothing here needs its own VFS threading.
- (void)workspaceOpenFileAtGuestPath:(NSString *)guestPath {
    ISHAudioTrack *track = [[ISHAudioTrack alloc] initWithGuestPath:guestPath];
    [self.engine setQueue:@[track] startIndex:0];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Music", @"Music tool title");

    CGFloat bodyMaxWidth = ISHWorkspaceAudioDeviceWidth();

    // --- Device body (color comes from applyDeviceColors / the workspace theme) ---
    _deviceBody = [UIView new];
    _deviceBody.translatesAutoresizingMaskIntoConstraints = NO;
    _deviceBody.layer.cornerRadius = 18;
    [self.toolContentView addSubview:_deviceBody];

    // --- Screen (always a dark display, regardless of theme) ---
    UIView *screen = [UIView new];
    screen.translatesAutoresizingMaskIntoConstraints = NO;
    screen.backgroundColor = ISHAudioHexColor(0x10141B);
    screen.layer.cornerRadius = 10;
    screen.clipsToBounds = YES;
    [_deviceBody addSubview:screen];

    _shuffleButton = [self deviceSymbolButton:@"shuffle" fallback:@"S" pointSize:12 tint:UIColor.grayColor action:@selector(toggleShuffle)];
    _repeatButton = [self deviceSymbolButton:@"repeat" fallback:@"R" pointSize:12 tint:UIColor.grayColor action:@selector(cycleRepeat)];
    [_shuffleButton setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [_repeatButton setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    _counterLabel = [UILabel new];
    _counterLabel.font = [UIFont monospacedDigitSystemFontOfSize:10 weight:UIFontWeightRegular];
    _counterLabel.textColor = ISHAudioHexColor(0xE8EEF6);
    _counterLabel.textAlignment = NSTextAlignmentCenter;
    _counterLabel.text = @"0 / 0";
    UIStackView *topRow = [[UIStackView alloc] initWithArrangedSubviews:@[_shuffleButton, _counterLabel, _repeatButton]];
    topRow.axis = UILayoutConstraintAxisHorizontal;
    topRow.alignment = UIStackViewAlignmentCenter;

    _eqView = [[WorkspaceAudioEQView alloc] initWithFrame:CGRectZero];
    _eqView.translatesAutoresizingMaskIntoConstraints = NO;
    [_eqView.heightAnchor constraintEqualToConstant:20].active = YES;

    _titleLabel = [UILabel new];
    _titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightMedium];
    _titleLabel.textColor = UIColor.whiteColor;
    _titleLabel.textAlignment = NSTextAlignmentCenter;
    _titleLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    _titleLabel.text = NSLocalizedString(@"Nothing playing", @"Music tool title when idle");

    _progressSlider = [UISlider new];
    _progressSlider.continuous = YES;
    _progressSlider.maximumTrackTintColor = ISHAudioHexColor(0x3A3F49);
    [_progressSlider addTarget:self action:@selector(scrubStarted) forControlEvents:UIControlEventTouchDown];
    [_progressSlider addTarget:self action:@selector(scrubChanged) forControlEvents:UIControlEventValueChanged];
    [_progressSlider addTarget:self action:@selector(scrubEnded) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel];

    _elapsedLabel = [self screenTimeLabelWithAlignment:NSTextAlignmentLeft];
    _durationLabel = [self screenTimeLabelWithAlignment:NSTextAlignmentRight];
    UIStackView *timeRow = [[UIStackView alloc] initWithArrangedSubviews:@[_elapsedLabel, _durationLabel]];
    timeRow.axis = UILayoutConstraintAxisHorizontal;
    timeRow.distribution = UIStackViewDistributionFillEqually;

    UIStackView *screenStack = [[UIStackView alloc] initWithArrangedSubviews:@[topRow, _eqView, _titleLabel, _progressSlider, timeRow]];
    screenStack.axis = UILayoutConstraintAxisVertical;
    screenStack.spacing = 4;
    screenStack.translatesAutoresizingMaskIntoConstraints = NO;
    [screen addSubview:screenStack];
    [NSLayoutConstraint activateConstraints:@[
        [screenStack.topAnchor constraintEqualToAnchor:screen.topAnchor constant:7],
        [screenStack.leadingAnchor constraintEqualToAnchor:screen.leadingAnchor constant:9],
        [screenStack.trailingAnchor constraintEqualToAnchor:screen.trailingAnchor constant:-9],
        [screenStack.bottomAnchor constraintEqualToAnchor:screen.bottomAnchor constant:-7],
    ]];

    // --- Click wheel ---
    _wheelView = [UIView new];
    _wheelView.translatesAutoresizingMaskIntoConstraints = NO;
    _wheelView.layer.borderWidth = 1;
    [_deviceBody addSubview:_wheelView];

    _mButton = [self deviceSymbolButton:nil fallback:@"M" pointSize:11 tint:UIColor.grayColor action:@selector(menuTapped)];
    _prevButton = [self deviceSymbolButton:@"backward.fill" fallback:@"|<" pointSize:11 tint:UIColor.grayColor action:@selector(prevTapped)];
    _nextButton = [self deviceSymbolButton:@"forward.fill" fallback:@">|" pointSize:11 tint:UIColor.grayColor action:@selector(nextTapped)];
    _volButton = [self deviceSymbolButton:nil fallback:@"VOL" pointSize:9 tint:UIColor.grayColor action:@selector(volTapped)];
    _volButton.titleLabel.font = [UIFont systemFontOfSize:9 weight:UIFontWeightMedium];
    _playButton = [self deviceSymbolButton:@"play.fill" fallback:@">" pointSize:16 tint:UIColor.grayColor action:@selector(playPauseTapped)];
    _playButton.layer.cornerRadius = 23;
    _playButton.layer.borderWidth = 1;
    for (UIView *control in @[_mButton, _prevButton, _nextButton, _volButton, _playButton])
        [_wheelView addSubview:control];
    [NSLayoutConstraint activateConstraints:@[
        [_mButton.centerXAnchor constraintEqualToAnchor:_wheelView.centerXAnchor],
        [_mButton.topAnchor constraintEqualToAnchor:_wheelView.topAnchor constant:7],
        [_prevButton.centerYAnchor constraintEqualToAnchor:_wheelView.centerYAnchor],
        [_prevButton.leadingAnchor constraintEqualToAnchor:_wheelView.leadingAnchor constant:9],
        [_nextButton.centerYAnchor constraintEqualToAnchor:_wheelView.centerYAnchor],
        [_nextButton.trailingAnchor constraintEqualToAnchor:_wheelView.trailingAnchor constant:-9],
        [_volButton.centerXAnchor constraintEqualToAnchor:_wheelView.centerXAnchor],
        [_volButton.bottomAnchor constraintEqualToAnchor:_wheelView.bottomAnchor constant:-8],
        [_playButton.centerXAnchor constraintEqualToAnchor:_wheelView.centerXAnchor],
        [_playButton.centerYAnchor constraintEqualToAnchor:_wheelView.centerYAnchor],
        [_playButton.widthAnchor constraintEqualToConstant:46],
        [_playButton.heightAnchor constraintEqualToConstant:46],
    ]];

    // --- Volume slider (below the wheel) ---
    _speakerView = [UIImageView new];
    _speakerView.translatesAutoresizingMaskIntoConstraints = NO;
    _speakerView.contentMode = UIViewContentModeScaleAspectFit;
    if (@available(iOS 13.0, *)) _speakerView.image = [UIImage systemImageNamed:@"speaker.fill"];
    [_speakerView setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [_speakerView.widthAnchor constraintEqualToConstant:13].active = YES;
    _volumeSlider = [UISlider new];
    _volumeSlider.minimumValue = 0;
    _volumeSlider.maximumValue = 1;
    _volumeSlider.value = self.engine.volume;
    [_volumeSlider addTarget:self action:@selector(volumeChanged) forControlEvents:UIControlEventValueChanged];
    UIStackView *volumeRow = [[UIStackView alloc] initWithArrangedSubviews:@[_speakerView, _volumeSlider]];
    volumeRow.axis = UILayoutConstraintAxisHorizontal;
    volumeRow.alignment = UIStackViewAlignmentCenter;
    volumeRow.spacing = 6;
    volumeRow.translatesAutoresizingMaskIntoConstraints = NO;
    [_deviceBody addSubview:volumeRow];

    // --- Device body internal layout ---
    CGFloat pad = 11;
    [NSLayoutConstraint activateConstraints:@[
        [screen.topAnchor constraintEqualToAnchor:_deviceBody.topAnchor constant:pad],
        [screen.leadingAnchor constraintEqualToAnchor:_deviceBody.leadingAnchor constant:pad],
        [screen.trailingAnchor constraintEqualToAnchor:_deviceBody.trailingAnchor constant:-pad],
        [_wheelView.topAnchor constraintEqualToAnchor:screen.bottomAnchor constant:11],
        [_wheelView.centerXAnchor constraintEqualToAnchor:_deviceBody.centerXAnchor],
        [_wheelView.widthAnchor constraintEqualToAnchor:_deviceBody.widthAnchor multiplier:0.6],
        [_wheelView.heightAnchor constraintEqualToAnchor:_wheelView.widthAnchor],
        [volumeRow.topAnchor constraintEqualToAnchor:_wheelView.bottomAnchor constant:8],
        [volumeRow.leadingAnchor constraintEqualToAnchor:_deviceBody.leadingAnchor constant:pad],
        [volumeRow.trailingAnchor constraintEqualToAnchor:_deviceBody.trailingAnchor constant:-pad],
        [volumeRow.bottomAnchor constraintEqualToAnchor:_deviceBody.bottomAnchor constant:-pad],
    ]];

    // --- Place the device in the window: fill width, capped + centered ---
    CGFloat inset = 6.0;
    NSLayoutConstraint *bodyWidthFill = [_deviceBody.widthAnchor constraintEqualToAnchor:self.toolContentView.widthAnchor constant:-2 * inset];
    bodyWidthFill.priority = UILayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[
        [_deviceBody.topAnchor constraintEqualToAnchor:self.toolContentView.topAnchor constant:inset],
        [_deviceBody.centerXAnchor constraintEqualToAnchor:self.toolContentView.centerXAnchor],
        [_deviceBody.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.toolContentView.leadingAnchor constant:inset],
        [_deviceBody.widthAnchor constraintLessThanOrEqualToConstant:bodyMaxWidth],
        bodyWidthFill,
    ]];

    // --- Song list below the device ---
    _tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    _tableView.translatesAutoresizingMaskIntoConstraints = NO;
    _tableView.dataSource = self;
    _tableView.delegate = self;
    _tableView.backgroundColor = UIColor.clearColor;
    _tableView.rowHeight = [self trackRowHeight];
    _tableView.alwaysBounceVertical = YES;
    _tableView.showsVerticalScrollIndicator = YES;
    [self.toolContentView addSubview:_tableView];
    // The device body is tall; if the window is shorter than it, let this yield
    // (the list compresses) rather than hard-conflicting.
    NSLayoutConstraint *tableTop = [_tableView.topAnchor constraintEqualToAnchor:_deviceBody.bottomAnchor constant:8];
    tableTop.priority = UILayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[
        tableTop,
        [_tableView.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor],
        [_tableView.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor],
        [_tableView.bottomAnchor constraintEqualToAnchor:self.toolContentView.bottomAnchor],
    ]];

    for (NSString *name in @[ISHAudioPlayerStateDidChangeNotification,
                             ISHAudioPlayerTrackDidChangeNotification,
                             ISHAudioPlayerQueueDidChangeNotification]) {
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(engineDidChange:)
                                                   name:name object:nil];
    }
    [self applyDeviceColors];
    [self refreshNowPlaying];
    [self refreshTransport];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _wheelView.layer.cornerRadius = CGRectGetWidth(_wheelView.bounds) / 2.0;
}

- (void)dealloc {
    [_progressTimer invalidate];
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [_progressTimer invalidate];
    _progressTimer = [NSTimer scheduledTimerWithTimeInterval:0.4 target:self
                                                    selector:@selector(progressTick) userInfo:nil repeats:YES];
    [_tableView reloadData];
    [self refreshNowPlaying];
    [self refreshTransport];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [_progressTimer invalidate];
    _progressTimer = nil;  // playback keeps running; we just stop polling the UI
    [_eqView setActive:NO];
}

#pragma mark Button builders

- (UIButton *)deviceSymbolButton:(NSString *)symbol fallback:(NSString *)text pointSize:(CGFloat)pointSize tint:(UIColor *)tint action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.tintColor = tint;

    NSString *accessibilityLabel = text;
    if ([text isEqualToString:@"M"]) {
        accessibilityLabel = NSLocalizedString(@"Menu", @"accessibility label for Music menu button");
    } else if ([text isEqualToString:@"|<"]) {
        accessibilityLabel = NSLocalizedString(@"Previous Track", @"accessibility label for Music button");
    } else if ([text isEqualToString:@">|"]) {
        accessibilityLabel = NSLocalizedString(@"Next Track", @"accessibility label for Music button");
    } else if ([text isEqualToString:@"VOL"]) {
        accessibilityLabel = NSLocalizedString(@"Volume", @"accessibility label for Music button");
    } else if ([text isEqualToString:@">"]) {
        accessibilityLabel = NSLocalizedString(@"Play/Pause", @"accessibility label for Music button");
    } else if ([text isEqualToString:@"S"]) {
        accessibilityLabel = NSLocalizedString(@"Shuffle", @"accessibility label for Music button");
    } else if ([text isEqualToString:@"R"]) {
        accessibilityLabel = NSLocalizedString(@"Repeat", @"accessibility label for Music button");
    }
    button.accessibilityLabel = accessibilityLabel;

    BOOL haveSymbol = NO;
    if (symbol != nil) {
        if (@available(iOS 13.0, *)) {
            UIImageSymbolConfiguration *config = [UIImageSymbolConfiguration configurationWithPointSize:pointSize weight:UIImageSymbolWeightSemibold];
            UIImage *image = [UIImage systemImageNamed:symbol withConfiguration:config];
            if (image) { [button setImage:image forState:UIControlStateNormal]; haveSymbol = YES; }
        }
    }
    if (!haveSymbol) {
        [button setTitle:text forState:UIControlStateNormal];
        [button setTitleColor:tint forState:UIControlStateNormal];
        button.titleLabel.font = [UIFont systemFontOfSize:pointSize weight:UIFontWeightSemibold];
    }
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (UILabel *)screenTimeLabelWithAlignment:(NSTextAlignment)alignment {
    UILabel *label = [UILabel new];
    label.font = [UIFont monospacedDigitSystemFontOfSize:9 weight:UIFontWeightRegular];
    label.textColor = ISHAudioHexColor(0xAEB6C2);
    label.textAlignment = alignment;
    label.text = @"0:00";
    return label;
}

#pragma mark UI refresh

- (void)engineDidChange:(NSNotification *)note {
    [self refreshNowPlaying];
    [self refreshTransport];
    [_tableView reloadData];
}

- (void)refreshNowPlaying {
    ISHAudioTrack *track = self.engine.currentTrack;
    NSInteger total = (NSInteger)self.engine.queue.count;
    NSInteger index = self.engine.currentIndex;
    _counterLabel.text = (total > 0 && index >= 0)
        ? [NSString stringWithFormat:@"%ld / %ld", (long)(index + 1), (long)total]
        : [NSString stringWithFormat:@"0 / %ld", (long)total];
    if (track == nil) {
        _titleLabel.text = NSLocalizedString(@"Nothing playing", @"Music tool title when idle");
    } else {
        NSString *title = track.title.length ? track.title : track.guestPath.lastPathComponent;
        _titleLabel.text = track.artist.length ? [NSString stringWithFormat:@"%@ — %@", title, track.artist] : title;
    }
    NSTimeInterval duration = self.engine.duration;
    _durationLabel.text = [self stringForTime:duration];
    _progressSlider.maximumValue = duration > 0 ? duration : 1;
    _progressSlider.enabled = duration > 0;
}

- (void)refreshTransport {
    BOOL playing = (self.engine.state == ISHAudioPlaybackStatePlaying);
    [self setSymbol:(playing ? @"pause.fill" : @"play.fill") text:(playing ? @"||" : @">")
           onButton:_playButton pointSize:26];

    UIColor *activeTint = self.workspaceTheme[@"accent"] ?: UIColor.systemBlueColor;
    UIColor *inactiveTint = ISHAudioHexColor(0x5A6472);
    UIColor *shuffleTint = self.engine.shuffleEnabled ? activeTint : inactiveTint;
    _shuffleButton.tintColor = shuffleTint;
    [_shuffleButton setTitleColor:shuffleTint forState:UIControlStateNormal];
    UIColor *repeatTint = (self.engine.repeatMode == ISHAudioRepeatModeOff) ? inactiveTint : activeTint;
    _repeatButton.tintColor = repeatTint;
    [_repeatButton setTitleColor:repeatTint forState:UIControlStateNormal];
    switch (self.engine.repeatMode) {
        case ISHAudioRepeatModeOff:
            [self setSymbol:@"repeat" text:@"R" onButton:_repeatButton pointSize:15];
            break;
        case ISHAudioRepeatModeAll:
            [self setSymbol:@"repeat" text:@"R*" onButton:_repeatButton pointSize:15];
            break;
        case ISHAudioRepeatModeOne:
            [self setSymbol:@"repeat.1" text:@"R1" onButton:_repeatButton pointSize:15];
            break;
    }
    _volumeSlider.value = self.engine.volume;
    [_eqView setActive:(playing && _progressTimer != nil)];
}

// Paint the device from the workspace theme. The screen stays a dark display and
// the equalizer stays rainbow; everything else follows the theme so the player
// matches the rest of the workspace, live (this is also the workspaceApplyTheme hook).
- (void)applyDeviceColors {
    if (_deviceBody == nil) return;  // the base may invoke the theme hook before our views exist
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    UIColor *accent = theme[@"accent"] ?: UIColor.systemBlueColor;
    UIColor *card = theme[@"card"] ?: UIColor.whiteColor;
    UIColor *cardAlt = theme[@"cardAlt"] ?: card;
    UIColor *primary = theme[@"primary"] ?: UIColor.darkTextColor;
    UIColor *stroke = theme[@"stroke"] ?: [UIColor colorWithWhite:0.0 alpha:0.15];

    _deviceBody.backgroundColor = accent;
    _wheelView.backgroundColor = card;
    _wheelView.layer.borderColor = stroke.CGColor;
    _playButton.backgroundColor = cardAlt;
    _playButton.layer.borderColor = stroke.CGColor;
    _playButton.tintColor = primary;
    [_playButton setTitleColor:primary forState:UIControlStateNormal];
    for (UIButton *button in @[_mButton, _prevButton, _nextButton, _volButton]) {
        button.tintColor = primary;
        [button setTitleColor:primary forState:UIControlStateNormal];
    }
    _speakerView.tintColor = primary;
    _volumeSlider.minimumTrackTintColor = primary;
    _volumeSlider.maximumTrackTintColor = stroke;
    _progressSlider.minimumTrackTintColor = accent;
    [self refreshTransport];  // shuffle/repeat active tint follows the accent too
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    [self applyDeviceColors];
}

// VOL on the wheel toggles mute (the slider below it is fine-grained control).
- (void)volTapped {
    if (self.engine.volume > 0.001f) {
        _volumeBeforeMute = self.engine.volume;
        self.engine.volume = 0;
    } else {
        self.engine.volume = (_volumeBeforeMute > 0.001f) ? _volumeBeforeMute : 1.0f;
    }
    _volumeSlider.value = self.engine.volume;
}

- (void)menuTapped {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Music", @"Music menu title") message:nil];
    [sheet addActionWithTitle:NSLocalizedString(@"Add Music…", @"Music menu item") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *a) { dispatch_async(dispatch_get_main_queue(), ^{ [self addMusicTapped:self->_mButton]; }); }];
    [sheet addActionWithTitle:NSLocalizedString(@"Playlists…", @"Music menu item") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *a) { dispatch_async(dispatch_get_main_queue(), ^{ [self playlistsTapped:self->_mButton]; }); }];
    [sheet addActionWithTitle:NSLocalizedString(@"Equalizer…", @"Music menu item") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *a) {
        [self.workspaceHostViewController openOrFocusWorkspaceToolIdentifier:ISHWorkspaceToolEqualizerIdentifier];
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];
    [self presentSheet:sheet fromView:_mButton];
}

- (void)setSymbol:(NSString *)symbol text:(NSString *)text onButton:(UIButton *)button pointSize:(CGFloat)pointSize {
    if (@available(iOS 13.0, *)) {
        UIImageSymbolConfiguration *config = [UIImageSymbolConfiguration configurationWithPointSize:pointSize weight:UIImageSymbolWeightSemibold];
        UIImage *image = [UIImage systemImageNamed:symbol withConfiguration:config];
        if (image) { [button setImage:image forState:UIControlStateNormal]; return; }
    }
    [button setTitle:text forState:UIControlStateNormal];
}

- (void)progressTick {
    if (_scrubbing) return;
    NSTimeInterval t = self.engine.currentTime;
    if (self.engine.duration > 0) _progressSlider.value = t;
    _elapsedLabel.text = [self stringForTime:t];
}

- (NSString *)stringForTime:(NSTimeInterval)time {
    if (time < 0 || !isfinite(time)) time = 0;
    int total = (int)llround(time);
    return [NSString stringWithFormat:@"%d:%02d", total / 60, total % 60];
}

#pragma mark Transport actions

- (void)playPauseTapped { [self.engine togglePlayPause]; }
- (void)prevTapped { [self.engine previous]; }
- (void)nextTapped { [self.engine next]; }
- (void)toggleShuffle { self.engine.shuffleEnabled = !self.engine.shuffleEnabled; [self refreshTransport]; }

- (void)cycleRepeat {
    switch (self.engine.repeatMode) {
        case ISHAudioRepeatModeOff: self.engine.repeatMode = ISHAudioRepeatModeAll; break;
        case ISHAudioRepeatModeAll: self.engine.repeatMode = ISHAudioRepeatModeOne; break;
        case ISHAudioRepeatModeOne: self.engine.repeatMode = ISHAudioRepeatModeOff; break;
    }
    [self refreshTransport];
}

- (void)scrubStarted { _scrubbing = YES; }
- (void)scrubChanged { _elapsedLabel.text = [self stringForTime:_progressSlider.value]; }
- (void)scrubEnded {
    if (!_scrubbing) return;
    _scrubbing = NO;
    if (self.engine.duration > 0) [self.engine seekToTime:_progressSlider.value];
}

- (void)volumeChanged { self.engine.volume = _volumeSlider.value; }

#pragma mark Add Music / Playlists

- (void)addMusicTapped:(UIButton *)sender {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Add Music", @"action sheet title")
        message:NSLocalizedString(@"Music lives in /AOK/persist/music by default, or add tracks from any path in the guest.", @"add music sheet message")];
    [sheet addActionWithTitle:NSLocalizedString(@"Play Music Folder", @"add music action") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *a) { [self loadDefaultFolderReplacing:YES]; }];
    [sheet addActionWithTitle:NSLocalizedString(@"Add Music Folder to Queue", @"add music action") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *a) { [self loadDefaultFolderReplacing:NO]; }];
    [sheet addActionWithTitle:NSLocalizedString(@"Add from Path…", @"add music action") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *a) { [self promptAddFromPath]; }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];
    [self presentSheet:sheet fromView:sender];
}

- (void)loadDefaultFolderReplacing:(BOOL)replace {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSArray<ISHAudioTrack *> *tracks = [ISHAudioLibrary.sharedLibrary scanDefaultMusicDirectory];
        dispatch_async(dispatch_get_main_queue(), ^{ [self applyScannedTracks:tracks replace:replace emptyMessage:NSLocalizedString(@"No audio files in /AOK/persist/music.", @"Music message when the music folder is empty")]; });
    });
}

- (void)promptAddFromPath {
    [self promptForTextWithTitle:NSLocalizedString(@"Add from Path", @"alert title") message:NSLocalizedString(@"A guest folder or audio file path.", @"add from path alert message")
                     placeholder:@"/root/music" initial:nil handler:^(NSString *path) {
        NSString *trimmed = [path stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (trimmed.length == 0) return;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSArray<ISHAudioTrack *> *tracks;
            if ([ISHAudioLibrary isSupportedAudioFileName:trimmed])
                tracks = @[[[ISHAudioTrack alloc] initWithGuestPath:trimmed]];
            else
                tracks = [ISHAudioLibrary.sharedLibrary scanGuestDirectoryAtPath:trimmed];
            dispatch_async(dispatch_get_main_queue(), ^{ [self applyScannedTracks:tracks replace:NO emptyMessage:NSLocalizedString(@"No audio files found at that path.", @"Music message when a path has no audio")]; });
        });
    }];
}

- (void)applyScannedTracks:(NSArray<ISHAudioTrack *> *)tracks replace:(BOOL)replace emptyMessage:(NSString *)emptyMessage {
    if (tracks.count == 0) { [self showMessage:emptyMessage]; return; }
    if (replace || self.engine.queue.count == 0)
        [self.engine setQueue:tracks startIndex:0];
    else
        [self.engine enqueueTracks:tracks];
    [_tableView reloadData];
}

- (void)playlistsTapped:(UIButton *)sender {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Playlists", @"action sheet title") message:nil];
    [sheet addActionWithTitle:NSLocalizedString(@"Save Queue as Playlist…", @"playlists action") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *a) { [self promptSavePlaylist]; }];
    NSArray<NSString *> *names = [ISHAudioLibrary.sharedLibrary playlistNames];
    for (NSString *name in names) {
        [sheet addActionWithTitle:[NSString stringWithFormat:NSLocalizedString(@"Play “%@”", @"playlists action; %@ is a playlist name"), name]
            style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *a) { [self loadPlaylistNamed:name]; }];
    }
    if (names.count > 0) {
        [sheet addActionWithTitle:NSLocalizedString(@"Delete Playlist…", @"playlists action") style:UIAlertActionStyleDestructive
            handler:^(__unused UIAlertAction *a) { [self promptDeletePlaylistFromView:sender]; }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];
    [self presentSheet:sheet fromView:sender];
}

- (void)promptSavePlaylist {
    if (self.engine.queue.count == 0) { [self showMessage:NSLocalizedString(@"The queue is empty.", @"Music message")]; return; }
    [self promptForTextWithTitle:NSLocalizedString(@"Save Playlist", @"alert title") message:nil placeholder:NSLocalizedString(@"Playlist name", @"playlist name placeholder") initial:nil
                         handler:^(NSString *name) {
        NSString *trimmed = [name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (trimmed.length == 0) return;
        [ISHAudioLibrary.sharedLibrary savePlaylistNamed:trimmed tracks:self.engine.queue];
    }];
}

- (void)loadPlaylistNamed:(NSString *)name {
    NSArray<ISHAudioTrack *> *tracks = [ISHAudioLibrary.sharedLibrary tracksForPlaylistNamed:name];
    [self applyScannedTracks:tracks replace:YES emptyMessage:NSLocalizedString(@"That playlist is empty.", @"Music message")];
}

- (void)promptDeletePlaylistFromView:(UIView *)sender {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Delete Playlist", @"action sheet title") message:nil];
    for (NSString *name in [ISHAudioLibrary.sharedLibrary playlistNames]) {
        [sheet addActionWithTitle:name style:UIAlertActionStyleDestructive
            handler:^(__unused UIAlertAction *a) { [ISHAudioLibrary.sharedLibrary deletePlaylistNamed:name]; }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];
    [self presentSheet:sheet fromView:sender];
}

#pragma mark Alert helpers

- (void)promptForTextWithTitle:(NSString *)title message:(NSString *)message
                   placeholder:(NSString *)placeholder initial:(NSString *)initial
                       handler:(void (^)(NSString *))handler {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message
                                                           preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.placeholder = placeholder;
        field.text = initial;
        field.autocorrectionType = UITextAutocorrectionTypeNo;
        field.autocapitalizationType = UITextAutocapitalizationTypeNone;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *a) { handler(alert.textFields.firstObject.text ?: @""); }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)showMessage:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:nil message:message
                                                           preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)presentSheet:(ISHActionSheet *)sheet fromView:(UIView *)sourceView {
    UIView *anchor = sourceView ?: self.toolContentView;
    [sheet presentFromViewController:self sourceView:anchor sourceRect:anchor.bounds];
}

#pragma mark WorkspaceTextScalable

// Cmd+= / Cmd+- / Cmd+0 scale the queue list: track titles and artists are what
// a person reads here. The device (its screen's title, counter and times, the
// wheel) is a drawing of a player in fixed-size boxes, and stays as it is.
// cellForRow derives both fonts from the theme sizes each time, so a reload is
// the whole re-apply and cell reuse cannot compound them.
- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    if (_tableView == nil)
        return;
    _tableView.rowHeight = [self trackRowHeight];
    [_tableView reloadData];
}

// 38pt at scale 1.0. The rows are a fixed height, so the height has to grow
// with the fonts or a two-line row clips; rounded up so it is never a fraction
// short.
- (CGFloat)trackRowHeight {
    return ceil(38.0 * self.workspaceTextScale);
}

// Not -workspaceScaledFontSize:, which rounds to half a point. The theme sizes
// follow the density slider (and shrink on a phone), so they are rarely on one,
// and rounding would change the list at scale 1.0.
- (CGFloat)trackListFontSize:(UIFontTextStyle)textStyle {
    return ISHWorkspaceThemeFontSize(textStyle) * self.workspaceTextScale;
}

#pragma mark Table

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return self.engine.queue.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *const reuseID = @"AudioTrackCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:reuseID];
    if (cell == nil)
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:reuseID];
    NSArray<ISHAudioTrack *> *queue = self.engine.queue;
    if ((NSUInteger)indexPath.row >= queue.count) return cell;
    ISHAudioTrack *track = queue[indexPath.row];
    cell.backgroundColor = UIColor.clearColor;
    cell.textLabel.text = track.title.length ? track.title : track.guestPath.lastPathComponent;
    cell.detailTextLabel.text = track.artist.length ? track.artist : nil;
    BOOL isCurrent = (indexPath.row == self.engine.currentIndex);
    UIColor *accent = self.workspaceTheme[@"accent"] ?: UIColor.systemBlueColor;
    UIColor *primary = self.workspaceTheme[@"primary"] ?: UIColor.labelColor;
    cell.textLabel.textColor = isCurrent ? accent : primary;
    cell.textLabel.font = [UIFont systemFontOfSize:[self trackListFontSize:UIFontTextStyleSubheadline]
                                            weight:isCurrent ? UIFontWeightSemibold : UIFontWeightRegular];
    cell.detailTextLabel.textColor = self.workspaceTheme[@"secondary"] ?: UIColor.secondaryLabelColor;
    cell.detailTextLabel.font = [UIFont systemFontOfSize:[self trackListFontSize:UIFontTextStyleCaption2]];
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    [self.engine playTrackAtIndex:indexPath.row];
}

- (UITableViewCellEditingStyle)tableView:(UITableView *)tableView editingStyleForRowAtIndexPath:(NSIndexPath *)indexPath {
    return UITableViewCellEditingStyleDelete;
}

- (void)tableView:(UITableView *)tableView commitEditingStyle:(UITableViewCellEditingStyle)editingStyle
forRowAtIndexPath:(NSIndexPath *)indexPath {
    if (editingStyle == UITableViewCellEditingStyleDelete)
        [self.engine removeTrackAtIndex:indexPath.row];
}

@end
