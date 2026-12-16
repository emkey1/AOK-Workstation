//
//  WorkspaceEqualizer.m
//  AOK-Workstation
//
//  The Equalizer applet: the Music player's ten bands.
//

#import "AudioPlayerEngine.h"
#import "UIViewController+Extras.h"
#import "WorkspaceInternal.h"

// The Music player's 10-band equalizer (ISHAudioEqualizer): an on switch, a
// preset menu and a vertical slider per band, +/-12 dB. Changes apply as the
// sliders move.
@implementation WorkspaceEqualizerToolViewController {
    UISwitch *_enabledSwitch;
    UIButton *_presetButton;
    NSMutableArray<UISlider *> *_sliders;
    NSMutableArray<UILabel *> *_gainLabels;
}

static NSString *ISHEqualizerFrequencyTitle(float hz) {
    return hz >= 1000 ? [NSString stringWithFormat:@"%gk", hz / 1000] : [NSString stringWithFormat:@"%g", hz];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Equalizer", @"Equalizer tool title");
    ISHAudioEqualizer *eq = ISHAudioEqualizer.shared;

    UIView *card = [self workspaceThemeCardView];
    [self.toolContentView addSubview:card];

    UILabel *onLabel = [self workspaceThemePrimaryLabelWithTextStyle:UIFontTextStyleSubheadline monospaced:NO];
    onLabel.text = NSLocalizedString(@"Equalizer", @"Equalizer on/off label");
    _enabledSwitch = [UISwitch new];
    [_enabledSwitch addTarget:self action:@selector(enabledChanged) forControlEvents:UIControlEventValueChanged];
    _presetButton = [UIButton buttonWithType:UIButtonTypeSystem];
    _presetButton.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    [_presetButton addTarget:self action:@selector(presetTapped) forControlEvents:UIControlEventTouchUpInside];
    UIView *spacer = [UIView new];
    UIStackView *topRow = [[UIStackView alloc] initWithArrangedSubviews:@[onLabel, _enabledSwitch, spacer, _presetButton]];
    topRow.axis = UILayoutConstraintAxisHorizontal;
    topRow.spacing = 10;
    topRow.alignment = UIStackViewAlignmentCenter;

    UIStackView *bands = [UIStackView new];
    bands.axis = UILayoutConstraintAxisHorizontal;
    bands.distribution = UIStackViewDistributionFillEqually;
    bands.spacing = 2;
    _sliders = [NSMutableArray array];
    _gainLabels = [NSMutableArray array];
    NSArray<NSNumber *> *frequencies = eq.frequencies;
    for (NSUInteger i = 0; i < frequencies.count; i++) {
        UILabel *gain = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption2 monospaced:YES];
        gain.textAlignment = NSTextAlignmentCenter;
        UILabel *freq = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleCaption2 monospaced:NO];
        freq.textAlignment = NSTextAlignmentCenter;
        freq.text = ISHEqualizerFrequencyTitle(frequencies[i].floatValue);
        // A slider turned upright: laid out across its container's height.
        UIView *track = [UIView new];
        UISlider *slider = [UISlider new];
        slider.minimumValue = -12;
        slider.maximumValue = 12;
        slider.tag = (NSInteger) i;
        slider.translatesAutoresizingMaskIntoConstraints = NO;
        slider.transform = CGAffineTransformMakeRotation(-M_PI_2);
        [slider addTarget:self action:@selector(sliderChanged:) forControlEvents:UIControlEventValueChanged];
        [track addSubview:slider];
        [NSLayoutConstraint activateConstraints:@[
            [slider.centerXAnchor constraintEqualToAnchor:track.centerXAnchor],
            [slider.centerYAnchor constraintEqualToAnchor:track.centerYAnchor],
            [slider.widthAnchor constraintEqualToAnchor:track.heightAnchor],
        ]];
        UIStackView *column = [[UIStackView alloc] initWithArrangedSubviews:@[gain, track, freq]];
        column.axis = UILayoutConstraintAxisVertical;
        column.spacing = 4;
        [bands addArrangedSubview:column];
        [_sliders addObject:slider];
        [_gainLabels addObject:gain];
    }

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[topRow, bands]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 10;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    card.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [card.topAnchor constraintEqualToAnchor:self.toolContentView.topAnchor constant:8],
        [card.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor constant:8],
        [card.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor constant:-8],
        [card.bottomAnchor constraintEqualToAnchor:self.toolContentView.bottomAnchor constant:-8],
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:10],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:12],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-10],
    ]];

    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refresh)
                                               name:ISHAudioEqualizerDidChangeNotification object:nil];
    [self workspaceApplyTheme];
    [self refresh];
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)refresh {
    ISHAudioEqualizer *eq = ISHAudioEqualizer.shared;
    _enabledSwitch.on = eq.enabled;
    [_presetButton setTitle:[eq.currentPresetName stringByAppendingString:@" \u25BE"] forState:UIControlStateNormal];
    for (NSUInteger i = 0; i < _sliders.count; i++) {
        float gain = [eq gainForBand:i];
        if (!_sliders[i].isTracking)
            _sliders[i].value = gain;
        _gainLabels[i].text = [NSString stringWithFormat:@"%+.0f", gain];
        _sliders[i].enabled = eq.enabled;
    }
}

- (void)enabledChanged {
    ISHAudioEqualizer.shared.enabled = _enabledSwitch.on;
}

- (void)sliderChanged:(UISlider *)slider {
    // Whole decibels: finer than a listener can place by thumb, and the labels
    // stay honest.
    [ISHAudioEqualizer.shared setGain:roundf(slider.value) forBand:(NSUInteger) slider.tag];
}

- (void)presetTapped {
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Preset", @"equalizer preset sheet title") message:nil];
    for (NSString *name in ISHAudioEqualizer.shared.presetNames) {
        [sheet addActionWithTitle:name style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
            [ISHAudioEqualizer.shared applyPreset:name];
            if (!ISHAudioEqualizer.shared.enabled)
                ISHAudioEqualizer.shared.enabled = YES;
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:_presetButton sourceRect:_presetButton.bounds];
}

@end
