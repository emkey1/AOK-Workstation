//
//  TerminalViewController+ToolbarKeys.m
//  AOK-Workstation
//
//  The accessory bar's keys: the centre keys, the custom keys from the
//  toolbar preference, the bar's sizing and what each key sends.
//

#import "TerminalViewControllerInternal.h"
#import <os/log.h>
#import "AppDelegate.h"
#import "UIApplication+OpenURL.h"
#import "TerminalView.h"
#import "BarButton.h"
#import "ArrowBarButton.h"
#import "UserPreferences.h"
#import "AboutViewController.h"
#import "CurrentRoot.h"
#import "Diagnostics.h"
#import "ExternalDisplaySceneDelegate.h"
#import "Roots.h"
#import "NSObject+SaneKVO.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "ShellFileBrowser.h"
#import "Snippets.h"
#import "SceneDelegate.h"
#import <GameController/GameController.h>
#import <objc/runtime.h>
#include "kernel/init.h"
#include "kernel/task.h"
#include "kernel/calls.h"
#include "kernel/checkpoint.h"
#include "kernel/fs.h"
#include "fs/devices.h"
#include "fs/path.h"

@implementation TerminalViewController (ToolbarKeys)

- (BarButton *)_makeCenterKeyWithTitle:(NSString *)title action:(SEL)action {
    BarButton *button = [BarButton buttonWithType:UIButtonTypeCustom];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    [button setTitle:title forState:UIControlStateNormal];
    button.titleLabel.font = [UIFont systemFontOfSize:20];
    // Replicate BarButton's -awakeFromNib, which only runs for storyboard instances.
    button.layer.cornerRadius = 5;
    button.layer.shadowOffset = CGSizeMake(0, 1);
    button.layer.shadowOpacity = 0.4;
    button.layer.shadowRadius = 0;
    button.accessibilityTraits |= UIAccessibilityTraitKeyboardKey;
    button.keyAppearance = UIKeyboardAppearanceLight; // setter applies background/tint/title color
    [button addTarget:self action:action forControlEvents:UIControlEventPrimaryActionTriggered];
    return button;
}

// Finds a bar button by what it DOES. The storyboard wires these actions
// straight to the terminal view, so there is no outlet to hold, and matching on
// a title or an accessibility label would break the first time either is
// localised.
static UIButton *ISHBarButtonWithAction(UIView *root, SEL action) {
    NSString *name = NSStringFromSelector(action);
    for (UIView *view in root.subviews) {
        if ([view isKindOfClass:UIButton.class]) {
            UIButton *button = (UIButton *)view;
            NSMutableSet *targets = [button.allTargets mutableCopy];
            [targets addObject:NSNull.null];   // covers a nil-targeted action
            for (id target in targets) {
                id resolved = target == NSNull.null ? nil : target;
                NSArray<NSString *> *actions =
                    [button actionsForTarget:resolved forControlEvent:UIControlEventPrimaryActionTriggered];
                if ([actions containsObject:name])
                    return button;
            }
        }
        UIButton *nested = ISHBarButtonWithAction(view, action);
        if (nested != nil)
            return nested;
    }
    return nil;
}

// Snippets hang off the Paste key instead of taking a bar button of their own.
// The bar is already full -- eight controls plus up to six centre keys, two of
// which vanish on an iPhone in portrait for want of room -- and a snippet IS a
// saved paste, so the key that pastes is where somebody would go looking. Cmd-J
// is the same thing for a hardware keyboard.
- (void)_installSnippetsGesture {
    UIButton *pasteKey = ISHBarButtonWithAction(self.barView ?: self.bar, @selector(paste:));
    if (pasteKey == nil)
        return;
    UILongPressGestureRecognizer *longPress =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(_pasteKeyLongPressed:)];
    [pasteKey addGestureRecognizer:longPress];
    pasteKey.accessibilityHint = NSLocalizedString(@"Double tap and hold for snippets", @"Accessibility hint for the Paste key");
}

- (void)_pasteKeyLongPressed:(UILongPressGestureRecognizer *)gesture {
    if (gesture.state == UIGestureRecognizerStateBegan)
        [self showSnippets:gesture];
}

// The keys on the accessory bar (#609): an ordered list the user arranges in
// Settings -> Keyboard Toolbar, in two places. The LEFT keys run from the bar's
// left edge; the CENTRE keys sit between two equal flexible spaces, so they are
// centred whatever else is on the bar. The app's own controls keep the
// right-hand end and are not part of the list. Nobody who never opens the
// screen sees a change: the default list is the bar as it always was -- Tab,
// Control, Escape and the arrows at the left, and - . / : ! | in the centre,
// characters a shell user reaches for constantly (./  ../  flags  host:path
// !! pipelines), of which only . and / fit an iPhone held upright.
//
// The storyboard's four keys are taken out of the stack once and kept here:
// their outlets are weak, and the Control key's state is read by the terminal
// view whether or not it is on the bar. The bar's one absolute key width lived
// on the Tab key, with every other key and control tied to it through the
// Settings button; it moves to the Settings button, which never leaves, so any
// key can. Keys are tied to that width just below required, so a key hidden on
// a narrow bar collapses without a conflict.
- (void)_installCenterKeys {
    // The storyboard bar has a single flexible spacer (a plain, childless UIView)
    // between the left keys and the right controls; it becomes the left spacer,
    // and a matching one goes to the right of the centre keys.
    UIView *leftSpacer = nil;
    for (UIView *view in self.bar.arrangedSubviews) {
        if ([view isMemberOfClass:UIView.class] && view.subviews.count == 0) {
            leftSpacer = view;
            break;
        }
    }
    if (leftSpacer == nil || self.infoButton == nil)
        return;

    self.dashKey = [self _makeCenterKeyWithTitle:@"-" action:@selector(pressDash:)];
    self.dashKey.accessibilityLabel = NSLocalizedString(@"Hyphen", @"Accessibility label for a keyboard bar key");
    self.dashKey.accessibilityHint = NSLocalizedString(@"Sends a hyphen.", @"Accessibility hint for a keyboard bar key");
    self.dotKey = [self _makeCenterKeyWithTitle:@"." action:@selector(pressPeriod:)];
    self.dotKey.accessibilityLabel = NSLocalizedString(@"Period", @"Accessibility label for a keyboard bar key");
    self.dotKey.accessibilityHint = NSLocalizedString(@"Sends a period.", @"Accessibility hint for a keyboard bar key");
    self.slashKey = [self _makeCenterKeyWithTitle:@"/" action:@selector(pressSlash:)];
    self.slashKey.accessibilityLabel = NSLocalizedString(@"Slash", @"Accessibility label for a keyboard bar key");
    self.slashKey.accessibilityHint = NSLocalizedString(@"Sends a forward slash.", @"Accessibility hint for a keyboard bar key");
    self.colonKey = [self _makeCenterKeyWithTitle:@":" action:@selector(pressColon:)];
    self.colonKey.accessibilityLabel = NSLocalizedString(@"Colon", @"Accessibility label for a keyboard bar key");
    self.colonKey.accessibilityHint = NSLocalizedString(@"Sends a colon.", @"Accessibility hint for a keyboard bar key");
    self.bangKey = [self _makeCenterKeyWithTitle:@"!" action:@selector(pressBang:)];
    self.bangKey.accessibilityLabel = NSLocalizedString(@"Exclamation mark", @"Accessibility label for a keyboard bar key");
    self.bangKey.accessibilityHint = NSLocalizedString(@"Sends an exclamation mark.", @"Accessibility hint for a keyboard bar key");
    self.pipeKey = [self _makeCenterKeyWithTitle:@"|" action:@selector(pressPipe:)];
    self.pipeKey.accessibilityLabel = NSLocalizedString(@"Vertical bar", @"Accessibility label for a keyboard bar key");
    self.pipeKey.accessibilityHint = NSLocalizedString(@"Sends a vertical bar.", @"Accessibility hint for a keyboard bar key");

    NSMutableDictionary<NSString *, UIView *> *builtins = [NSMutableDictionary dictionary];
    if (self.tabKey != nil) builtins[@"tab"] = self.tabKey;
    if (self.controlKey != nil) builtins[@"ctrl"] = self.controlKey;
    if (self.escapeKey != nil) builtins[@"esc"] = self.escapeKey;
    if (self.arrowKey != nil) builtins[@"arrows"] = self.arrowKey;
    builtins[@"dash"] = self.dashKey;
    builtins[@"dot"] = self.dotKey;
    builtins[@"slash"] = self.slashKey;
    builtins[@"colon"] = self.colonKey;
    builtins[@"bang"] = self.bangKey;
    builtins[@"pipe"] = self.pipeKey;
    self.toolbarBuiltinKeys = builtins;

    // The absolute width, off the Tab key and onto the Settings button.
    // -resizeBar keeps it to what fits, so it never has to give.
    if (self.barButtonWidth != nil) {
        NSLayoutConstraint *width =
            [self.infoButton.widthAnchor constraintEqualToConstant:self.barButtonWidth.constant];
        self.barButtonWidth.active = NO;
        width.active = YES;
        self.barButtonWidth = width;
    }
    // Out of the stack, and so out of their storyboard width constraints.
    for (UIView *key in builtins.allValues) {
        if (key.superview == self.bar)
            [self.bar removeArrangedSubview:key];
        [key removeFromSuperview];
    }

    UIView *rightSpacer = [[UIView alloc] init];
    rightSpacer.translatesAutoresizingMaskIntoConstraints = NO;
    NSUInteger spacerIndex = [self.bar.arrangedSubviews indexOfObject:leftSpacer];
    [self.bar insertArrangedSubview:rightSpacer atIndex:spacerIndex + 1];
    self.toolbarLeftSpacer = leftSpacer;
    self.toolbarRightSpacer = rightSpacer;

    // Both spacers yield their width freely so the keys can reach the center; the
    // >= 0 floor keeps a very narrow bar from forcing them (and the keys) to overlap.
    for (UIView *spacer in @[leftSpacer, rightSpacer]) {
        [spacer setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
        [spacer setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
        [spacer.widthAnchor constraintGreaterThanOrEqualToConstant:0].active = YES;
    }

    // Center the whole key cluster by making the flexible space on each side equal, so
    // the gap to the left controls matches the gap to the right controls no matter how
    // many keys are shown (and when they collapse on iPhone portrait). Pinning one
    // interior gap to the bar center instead left the cluster visibly lopsided once more
    // keys sat to its right than to its left. Just-breakable so a very narrow bar still
    // degrades gracefully.
    NSLayoutConstraint *center = [leftSpacer.widthAnchor constraintEqualToAnchor:rightSpacer.widthAnchor];
    center.priority = UILayoutPriorityRequired - 1;
    center.active = YES;

    [self _applyToolbarKeys];
    [UserPreferences.shared observe:@[@"toolbarKeys"] options:0 owner:self usingBlock:^(typeof(self) self) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _applyToolbarKeys];
        });
    }];
}

static const void *ISHToolbarCustomKeySendsKey = &ISHToolbarCustomKeySendsKey;

- (BarButton *)_makeCustomToolbarKey:(NSDictionary *)item {
    NSString *title = item[ISHToolbarKeyTitle];
    BarButton *button = [self _makeCenterKeyWithTitle:title action:@selector(pressCustomKey:)];
    if (title.length > 2)
        button.titleLabel.font = [UIFont systemFontOfSize:14];
    button.titleLabel.adjustsFontSizeToFitWidth = YES;
    button.titleLabel.minimumScaleFactor = 0.5;
    button.keyAppearance = UserPreferences.shared.keyboardAppearance;
    button.accessibilityLabel = title;
    button.accessibilityHint = NSLocalizedString(@"A custom key. Types the text set for it in Keyboard Toolbar settings.", @"Accessibility hint for a custom keyboard bar key");
    objc_setAssociatedObject(button, ISHToolbarCustomKeySendsKey,
                             ISHToolbarKeyDecodeSends(item[ISHToolbarKeySends]),
                             OBJC_ASSOCIATION_COPY_NONATOMIC);
    return button;
}

- (IBAction)pressCustomKey:(UIButton *)sender {
    NSString *text = objc_getAssociatedObject(sender, ISHToolbarCustomKeySendsKey);
    if (text.length > 0)
        [self pressKey:text];
}

// Lays the keys out as the saved list says: every key off the bar, then each
// group's in order, left keys ahead of the left spacer and centre keys between
// the spacers. The controls after the right spacer are not touched.
- (void)_applyToolbarKeys {
    if (self.toolbarLeftSpacer == nil || self.toolbarRightSpacer == nil)
        return;
    for (UIView *key in self.toolbarPlacedKeys) {
        if ([key.superview isKindOfClass:UIStackView.class])
            [(UIStackView *) key.superview removeArrangedSubview:key];
        [key removeFromSuperview];
    }
    NSDictionary<NSString *, NSArray *> *layout = ISHToolbarKeysCurrentLayout();
    NSMutableArray<UIView *> *placed = [NSMutableArray array];
    NSMutableArray<NSNumber *> *narrow = [NSMutableArray array];
    NSMutableArray<BarButton *> *custom = [NSMutableArray array];
    for (NSString *group in @[ISHToolbarKeyGroupLeft, ISHToolbarKeyGroupCenter]) {
        BOOL left = [group isEqualToString:ISHToolbarKeyGroupLeft];
        // On the small keyboard the centre keys are a line of their own.
        UIStackView *line = !left && self.keyRowInTwoLines ? self.centerKeyLine : self.bar;
        NSUInteger index = left || line != self.bar ? 0
            : [self.bar.arrangedSubviews indexOfObject:self.toolbarLeftSpacer] + 1;
        for (NSDictionary *item in layout[group]) {
            UIView *key;
            NSString *builtin = item[ISHToolbarKeyBuiltin];
            if (builtin != nil) {
                key = self.toolbarBuiltinKeys[builtin];
            } else {
                key = [self _makeCustomToolbarKey:item];
                [custom addObject:(BarButton *) key];
            }
            if (key == nil)
                continue;
            key.hidden = NO;
            [line insertArrangedSubview:key atIndex:index++];
            NSLayoutConstraint *width = [key.widthAnchor constraintEqualToAnchor:self.infoButton.widthAnchor];
            width.priority = UILayoutPriorityRequired - 1;
            width.active = YES;
            [placed addObject:key];
            [narrow addObject:@([item[ISHToolbarKeyNarrow] boolValue])];
        }
    }
    self.toolbarPlacedKeys = placed;
    self.toolbarPlacedKeyShownWhenNarrow = narrow;
    self.toolbarCustomKeys = custom;
    [self _updateCenterKeyVisibility];
    [self.barView setNeedsLayout];   // the key width follows the count (-resizeBar)
}

// The bar as it is on iPadOS's small floating keyboard (-_updateSelfHostedKeyRow):
// the centre keys on a line of their own above the rest, as all of them on one line
// would be 15 points wide.
- (void)_setKeyRowInTwoLines:(BOOL)twoLines {
    if (self.keyRowInTwoLines == twoLines || self.toolbarLeftSpacer == nil)
        return;
    self.keyRowInTwoLines = twoLines;
    if (self.centerKeyLine == nil) {
        UIStackView *line = [[UIStackView alloc] init];
        line.translatesAutoresizingMaskIntoConstraints = NO;
        line.spacing = kSmallKeyRowSpacing;
        [self.barView addSubview:line];
        [NSLayoutConstraint activateConstraints:@[
            [line.centerXAnchor constraintEqualToAnchor:self.barView.centerXAnchor],
            [line.topAnchor constraintEqualToAnchor:self.barView.topAnchor constant:kSmallKeyRowPadding],
            [line.heightAnchor constraintEqualToConstant:kSmallKeyRowKeyHeight],
        ]];
        self.centerKeyLine = line;
        self.ordinaryBarHeight = self.barHeight.constant;
        self.ordinaryBarSpacing = self.bar.spacing;
        self.ordinaryBarBottom = self.barBottom; // the outlet is weak
    }
    self.centerKeyLine.hidden = !twoLines;
    self.barHeight.constant = twoLines ? kSmallKeyRowKeyHeight : self.ordinaryBarHeight;
    // A row UIKit has just let go of can keep the safe area it had at the bottom of the
    // screen, which would squash this line; the panel's height is fixed, so let it hang.
    self.ordinaryBarBottom.active = !twoLines;
    self.bar.spacing = twoLines ? kSmallKeyRowSpacing : self.ordinaryBarSpacing;
    [self _applyToolbarKeys];
}

// A key the list marks as not shown on a narrow bar -- an iPhone held upright,
// regular height and compact width -- is hidden there; a hidden stack view
// member collapses, so the centre keys stay centred either way.
- (void)_updateCenterKeyVisibility {
    BOOL phonePortrait = UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPhone &&
        self.traitCollection.verticalSizeClass == UIUserInterfaceSizeClassRegular;
    [self.toolbarPlacedKeys enumerateObjectsUsingBlock:^(UIView *key, NSUInteger i, BOOL *stop) {
        key.hidden = phonePortrait && ![self.toolbarPlacedKeyShownWhenNarrow[i] boolValue];
    }];
    [self.barView setNeedsLayout];
}

- (void)_installTerminalSwitcherGestureOnView:(UIView *)view {
    UILongPressGestureRecognizer *recognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self
                                                      action:@selector(showTerminalSwitcher:)];
    recognizer.minimumPressDuration = 0.5;
    [view addGestureRecognizer:recognizer];

    // Advertise the gesture on the view that actually has it, rather than
    // hardcoding the clause at each call site -- infoButton carried it for
    // years without ever being handed the recognizer.
    NSString *hint = NSLocalizedString(@"Touch and hold to switch terminals.", @"Accessibility hint appended to buttons with the terminal switcher gesture");
    NSString *existing = view.accessibilityHint;
    if (existing.length == 0)
        view.accessibilityHint = hint;
    else if (![existing containsString:hint])
        view.accessibilityHint = [NSString stringWithFormat:@"%@ %@", existing, hint];
}

- (void)resizeBar {
    CGSize bar = self.barView.bounds.size;
    // set sizing parameters on bar
    // numbers stolen from iVim and modified somewhat
    if (self.keyRowInTwoLines) {
        [self setBarHorizontalPadding:8 verticalPadding:kSmallKeyRowPadding buttonWidth:36];
    } else if (UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPhone) {
        // phone
        [self setBarHorizontalPadding:6 verticalPadding:6 buttonWidth:32];
    } else if (bar.width >= 450) {
        // wide ipad
        [self setBarHorizontalPadding:15 verticalPadding:8 buttonWidth:43];
    } else {
        // narrow ipad (slide over)
        [self setBarHorizontalPadding:10 verticalPadding:8 buttonWidth:36];
    }
    // No layoutIfNeeded here: this is called from BarView's layoutSubviews, right before
    // [super layoutSubviews] applies the constraints -- forcing layout mid-pass was at
    // best redundant and at worst reentrant.
}

// The width every key and control can have and still fit: an iPhone asks for 32
// points, and the bar as it comes -- eleven buttons and thirteen gaps -- does not
// fit a 402-point iPhone at that. It used to come out right only because the
// layout was over-constrained and UIKit happened to break the one absolute width,
// narrowing everything together; with the keys a list the user can lengthen
// (#609), that is asked for directly instead. Spacers count as gaps, not buttons.
- (CGFloat)_barButtonWidthFitting:(CGFloat)wanted horizontalPadding:(CGFloat)horizontal {
    CGFloat available = self.barView.bounds.size.width - 2 * horizontal;
    NSUInteger buttons = 0, visible = 0;
    for (UIView *view in self.bar.arrangedSubviews) {
        if (view.hidden)
            continue;
        visible++;
        if (view != self.toolbarLeftSpacer && view != self.toolbarRightSpacer)
            buttons++;
    }
    if (buttons == 0 || available <= 0)
        return wanted;
    CGFloat fit = floor((available - self.bar.spacing * (visible - 1)) / buttons);
    NSUInteger center = self.keyRowInTwoLines ? self.centerKeyLine.arrangedSubviews.count : 0;
    if (center > 0)
        fit = MIN(fit, floor((available - self.centerKeyLine.spacing * (center - 1)) / center));
    return MAX(MIN(wanted, fit), 1);
}

- (void)setBarHorizontalPadding:(CGFloat)horizontal verticalPadding:(CGFloat)vertical buttonWidth:(CGFloat)buttonWidth {
    // Only touch constants that actually change: this runs from inside the bar's
    // layoutSubviews, and an unconditional write re-dirties layout every pass.
    if (self.barLeading.constant != horizontal)
        self.barLeading.constant = horizontal;
    if (self.barTrailing.constant != horizontal)
        self.barTrailing.constant = horizontal;
    CGFloat top = self.keyRowInTwoLines ? 2 * vertical + kSmallKeyRowKeyHeight : vertical;
    if (self.barTop.constant != top)
        self.barTop.constant = top;
    if (self.barBottom.constant != vertical)
        self.barBottom.constant = vertical;
    buttonWidth = [self _barButtonWidthFitting:buttonWidth horizontalPadding:horizontal];
    if (self.barButtonWidth.constant != buttonWidth)
        self.barButtonWidth.constant = buttonWidth;
}

- (IBAction)pressEscape:(id)sender {
    [self pressKey:@"\x1b"];
}
- (IBAction)pressTab:(id)sender {
    [self pressKey:@"\t"];
}
- (IBAction)pressPeriod:(id)sender {
    [self pressKey:@"."];
}
- (IBAction)pressSlash:(id)sender {
    [self pressKey:@"/"];
}
- (IBAction)pressDash:(id)sender {
    [self pressKey:@"-"];
}
- (IBAction)pressColon:(id)sender {
    [self pressKey:@":"];
}
- (IBAction)pressBang:(id)sender {
    [self pressKey:@"!"];
}
- (IBAction)pressPipe:(id)sender {
    [self pressKey:@"|"];
}
- (void)pressKey:(NSString *)key {
    [self.termView insertText:key];
}

- (IBAction)pressControl:(id)sender {
    self.controlKey.selected = !self.controlKey.selected;
}
    
- (IBAction)pressArrow:(ArrowBarButton *)sender {
    switch (sender.direction) {
        case ArrowUp: [self pressKey:[self.terminal arrow:'A']]; break;
        case ArrowDown: [self pressKey:[self.terminal arrow:'B']]; break;
        case ArrowLeft: [self pressKey:[self.terminal arrow:'D']]; break;
        case ArrowRight: [self pressKey:[self.terminal arrow:'C']]; break;
        case ArrowNone: break;
    }
}

@end
