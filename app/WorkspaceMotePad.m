//
//  WorkspaceMotePad.m
//  AOK-Workstation
//
//  MotePad, the Workspace's text editor applet, with its file browser and menus.
//

#import "MotePadDocumentStore.h"
#import "WorkspaceInternal.h"

#pragma mark - MotePad text editor applet

// A minimal guest-filesystem browser used for Open and Save As. It walks the guest
// VFS through MotePadDocumentStore (directories first, then files) and either returns
// a chosen file (Open) or a chosen directory + typed filename (Save). Presented inside
// a UINavigationController; descending into a directory pushes a fresh instance.
typedef NS_ENUM(NSInteger, MotePadBrowserMode) {
    MotePadBrowserModeOpen,
    MotePadBrowserModeSave,
};

@interface MotePadFileBrowserViewController : UITableViewController
- (instancetype)initWithMode:(MotePadBrowserMode)mode
                   directory:(NSString *)directory
               suggestedName:(NSString *)suggestedName
                  completion:(void (^)(NSString *selectedGuestPath))completion;
@end

@implementation MotePadFileBrowserViewController {
    MotePadBrowserMode _mode;
    NSString *_directory;
    NSString *_suggestedName;
    void (^_completion)(NSString *);
    NSArray<MotePadDirectoryEntry *> *_entries;
    BOOL _showsParent;
    BOOL _loading;
    NSInteger _loadGeneration;  // discards stale async listings
}

- (instancetype)initWithMode:(MotePadBrowserMode)mode
                   directory:(NSString *)directory
               suggestedName:(NSString *)suggestedName
                  completion:(void (^)(NSString *))completion {
    self = [super initWithStyle:UITableViewStylePlain];
    if (self) {
        _mode = mode;
        _directory = directory.length ? directory : @"/";
        _suggestedName = suggestedName;
        _completion = [completion copy];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = _directory.lastPathComponent.length ? _directory.lastPathComponent : @"/";
    self.navigationItem.prompt = _directory;
    self.navigationItem.leftBarButtonItem =
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemCancel
                                                      target:self action:@selector(cancel)];
    self.navigationItem.leftBarButtonItem.accessibilityHint = NSLocalizedString(@"Dismisses the file browser.", @"Accessibility hint for the Cancel button");
    if (_mode == MotePadBrowserModeSave) {
        self.navigationItem.rightBarButtonItem =
            [[UIBarButtonItem alloc] initWithTitle:NSLocalizedString(@"Save Here", @"MotePad file browser save button") style:UIBarButtonItemStyleDone
                                            target:self action:@selector(saveHere)];
    }
    [self reload];
}

// Guest-VFS listings block on emulator locks, so they run on the document store's
// serial I/O queue; while one is in flight the table shows a spinner and rejects
// taps so a half-loaded directory can't be interacted with.
- (void)reload {
    _showsParent = ![_directory isEqualToString:@"/"];
    NSInteger generation = ++_loadGeneration;
    [self setLoading:YES];
    __weak typeof(self) weakSelf = self;
    [[MotePadDocumentStore sharedStore] listDirectoryAtGuestPath:_directory
                                                      completion:^(NSArray<MotePadDirectoryEntry *> *entries) {
        typeof(self) strongSelf = weakSelf;
        if (strongSelf == nil || strongSelf->_loadGeneration != generation)
            return;
        strongSelf->_entries = entries ?: @[];
        [strongSelf setLoading:NO];
        [strongSelf.tableView reloadData];
    }];
}

- (void)setLoading:(BOOL)loading {
    _loading = loading;
    if (loading) {
        UIActivityIndicatorView *spinner =
            [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
        [spinner startAnimating];
        self.tableView.backgroundView = spinner;
    } else {
        self.tableView.backgroundView = nil;
    }
    // Cancel (left bar button) stays live so the user can always bail out.
    self.tableView.userInteractionEnabled = !loading;
    self.navigationItem.rightBarButtonItem.enabled = !loading;
}

// Dismiss first, then run the completion from the dismissal completion block: the
// completion may present an alert (Couldn't Open / Couldn't Save), and presenting
// while this browser is still being dismissed silently fails ("already presenting"),
// swallowing the error — a failed Save As would look like it succeeded.
- (void)cancel {
    [self finishWithPath:nil];
}

- (void)finishWithPath:(NSString *)path {
    void (^completion)(NSString *) = _completion;
    _completion = nil;
    [self dismissViewControllerAnimated:YES completion:^{
        if (completion) completion(path);
    }];
}

- (NSString *)parentDirectory {
    NSString *parent = _directory.stringByDeletingLastPathComponent;
    return parent.length ? parent : @"/";
}

- (void)pushDirectory:(NSString *)directory {
    MotePadFileBrowserViewController *child =
        [[MotePadFileBrowserViewController alloc] initWithMode:_mode directory:directory
                                                 suggestedName:_suggestedName completion:_completion];
    [self.navigationController pushViewController:child animated:YES];
}

- (void)saveHere {
    [self promptForFilename:_suggestedName];
}

- (void)promptForFilename:(NSString *)initialName {
    [self promptForFilename:initialName message:nil];
}

- (void)promptForFilename:(NSString *)initialName message:(NSString *)message {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Save As", @"MotePad save alert title")
                                            message:message.length ? message : _directory
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = @"filename.txt";
        textField.text = initialName;
        textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
        textField.autocorrectionType = UITextAutocorrectionTypeNo;
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button") style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *action) {
        typeof(self) strongSelf = weakSelf;
        if (strongSelf == nil) return;
        NSString *name = [alert.textFields.firstObject.text
                          stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (name.length == 0 || [name containsString:@"/"] ||
            [name isEqualToString:@"."] || [name isEqualToString:@".."]) {
            // Bad name: don't silently swallow the save — re-present the prompt with an
            // inline explanation once the alert's own dismissal has finished.
            dispatch_async(dispatch_get_main_queue(), ^{
                [strongSelf promptForFilename:name
                                      message:NSLocalizedString(@"Enter a file name without “/” (and not “.” or “..”).", @"MotePad save alert message for an invalid name")];
            });
            return;
        }
        // Let the alert finish dismissing before finishWithPath dismisses the browser;
        // overlapping dismissals at two levels of the hierarchy can cancel each other.
        NSString *path = [strongSelf->_directory stringByAppendingPathComponent:name];
        dispatch_async(dispatch_get_main_queue(), ^{
            [strongSelf finishWithPath:path];
        });
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return (NSInteger)_entries.count + (_showsParent ? 1 : 0);
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"motepad.browser"];
    if (cell == nil)
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:@"motepad.browser"];

    if (_showsParent && indexPath.row == 0) {
        cell.textLabel.text = @"..";
        cell.imageView.image = [UIImage systemImageNamed:@"arrow.turn.left.up"];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.textLabel.textColor = UIColor.labelColor;
        return cell;
    }

    MotePadDirectoryEntry *entry = _entries[(NSUInteger)indexPath.row - (_showsParent ? 1 : 0)];
    cell.textLabel.text = entry.name;
    if (entry.type == MotePadEntryTypeDirectory) {
        cell.imageView.image = [UIImage systemImageNamed:@"folder"];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.textLabel.textColor = UIColor.labelColor;
    } else {
        cell.imageView.image = [UIImage systemImageNamed:@"doc.text"];
        cell.accessoryType = UITableViewCellAccessoryNone;
        BOOL selectable = (entry.type == MotePadEntryTypeFile);
        cell.textLabel.textColor = selectable ? UIColor.labelColor : UIColor.secondaryLabelColor;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];

    if (_showsParent && indexPath.row == 0) {
        [self pushDirectory:[self parentDirectory]];
        return;
    }

    MotePadDirectoryEntry *entry = _entries[(NSUInteger)indexPath.row - (_showsParent ? 1 : 0)];
    if (entry.type == MotePadEntryTypeDirectory) {
        [self pushDirectory:entry.guestPath];
        return;
    }
    if (entry.type != MotePadEntryTypeFile)
        return;  // sockets/fifos/etc. aren't openable as text

    if (_mode == MotePadBrowserModeOpen) {
        [self finishWithPath:entry.guestPath];
    } else {
        // Save mode: tapping an existing file pre-fills its name for an overwrite.
        [self promptForFilename:entry.name];
    }
}

@end


// Left-margin line-number gutter for the MotePad editor. iOS has no NSRulerView, so this
// is a plain view driven by the editor's TextKit layout manager: it draws one number per
// logical line (paragraph), aligned to that line's first laid-out fragment, and the editor
// asks it to redraw on scroll/edit/wrap/font changes. Word-wrapped continuation fragments
// get no number, matching a desktop editor.
// The editor's size at text scale 1.0 (WorkspaceTextScalable).
static const CGFloat kMotePadDefaultFontSize = 14.0;

@interface MotePadLineNumberGutterView : UIView
@property (nonatomic, weak) UITextView *textView;
@property (nonatomic, strong) UIColor *numberColor;
@property (nonatomic, strong) UIColor *separatorColor;
@end

@implementation MotePadLineNumberGutterView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.contentMode = UIViewContentModeRedraw;  // redraw when bounds change
        self.userInteractionEnabled = NO;
    }
    return self;
}

- (UIFont *)gutterFont {
    UIFont *base = self.textView.font ?: [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    return [UIFont monospacedDigitSystemFontOfSize:MAX(9.0, base.pointSize - 1.0) weight:UIFontWeightRegular];
}

- (NSUInteger)newlineCountIn:(NSString *)text upTo:(NSUInteger)index {
    NSUInteger count = 0;
    NSUInteger limit = MIN(index, text.length);
    for (NSUInteger i = 0; i < limit; i++)
        if ([text characterAtIndex:i] == '\n') count++;
    return count;
}

- (void)drawNumber:(NSUInteger)number atY:(CGFloat)y font:(UIFont *)font {
    NSDictionary *attrs = @{ NSFontAttributeName: font,
                            NSForegroundColorAttributeName: self.numberColor ?: UIColor.secondaryLabelColor };
    NSString *s = [NSString stringWithFormat:@"%lu", (unsigned long)number];
    CGSize size = [s sizeWithAttributes:attrs];
    [s drawAtPoint:CGPointMake(self.bounds.size.width - size.width - 6.0, y) withAttributes:attrs];
}

- (void)drawRect:(__unused CGRect)rect {
    UITextView *tv = self.textView;
    if (tv == nil) return;

    // Right-edge hairline separator.
    CGFloat hair = 1.0 / MAX(1.0, UIScreen.mainScreen.scale);
    [(self.separatorColor ?: [UIColor colorWithWhite:0.5 alpha:0.35]) setFill];
    UIRectFill(CGRectMake(self.bounds.size.width - hair, 0, hair, self.bounds.size.height));

    UIFont *font = [self gutterFont];
    CGFloat insetTop = tv.textContainerInset.top;
    CGFloat offsetY = tv.contentOffset.y;
    NSString *text = tv.text;
    if (text.length == 0) {  // empty document still shows "1"
        [self drawNumber:1 atY:insetTop - offsetY font:font];
        return;
    }

    NSLayoutManager *lm = tv.layoutManager;
    NSTextContainer *tc = tv.textContainer;
    CGRect visibleContainerRect = CGRectMake(0, offsetY - insetTop, tc.size.width, tv.bounds.size.height);
    NSRange visibleGlyphRange = [lm glyphRangeForBoundingRect:visibleContainerRect inTextContainer:tc];
    if (visibleGlyphRange.length == 0) return;

    NSUInteger firstChar = [lm characterIndexForGlyphAtIndex:visibleGlyphRange.location];
    __block NSUInteger paragraph = 1 + [self newlineCountIn:text upTo:firstChar];
    __block BOOL first = YES;
    [lm enumerateLineFragmentsForGlyphRange:visibleGlyphRange
                                 usingBlock:^(CGRect fragRect, __unused CGRect usedRect,
                                              __unused NSTextContainer *container,
                                              NSRange lineGlyphRange, __unused BOOL *stop) {
        NSUInteger charIndex = [lm characterIndexForGlyphAtIndex:lineGlyphRange.location];
        BOOL startsParagraph = (charIndex == 0) || ([text characterAtIndex:charIndex - 1] == '\n');
        if (startsParagraph) {
            if (!first) paragraph++;  // fragments are in document order; advance past the last paragraph
            [self drawNumber:paragraph atY:CGRectGetMinY(fragRect) + insetTop - offsetY font:font];
        }
        first = NO;
    }];
}

@end


#pragma mark - MotePad custom compact menu

// A native pull-down UIMenu has a ~250pt minimum width on iPad, which leaves short
// menus (File, Help, …) mostly empty. These lightweight classes render a themed popover
// menu sized to exactly fit its widest row instead.
@interface MotePadMenuRow : NSObject
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy, nullable) NSString *shortcut;
@property (nonatomic) BOOL checkable;
@property (nonatomic) BOOL checked;
@property (nonatomic, copy) void (^action)(void);
@end

@implementation MotePadMenuRow
@end

@interface MotePadMenuRowControl : UIControl
@property (nonatomic, strong) UIColor *highlightColor;
@end

@implementation MotePadMenuRowControl
- (void)setHighlighted:(BOOL)highlighted {
    [super setHighlighted:highlighted];
    self.backgroundColor = highlighted ? self.highlightColor : UIColor.clearColor;
}
@end

@interface MotePadPopupMenuController : UIViewController <UIPopoverPresentationControllerDelegate>
- (instancetype)initWithSections:(NSArray<NSArray<MotePadMenuRow *> *> *)sections
                           theme:(NSDictionary<NSString *, UIColor *> *)theme;
@end

@implementation MotePadPopupMenuController {
    NSArray<NSArray<MotePadMenuRow *> *> *_sections;
    NSDictionary<NSString *, UIColor *> *_theme;
    NSMutableArray<void (^)(void)> *_actions;
}

- (instancetype)initWithSections:(NSArray<NSArray<MotePadMenuRow *> *> *)sections
                           theme:(NSDictionary<NSString *, UIColor *> *)theme {
    self = [super init];
    if (self) {
        _sections = sections;
        _theme = theme;
        _actions = [NSMutableArray array];
    }
    return self;
}

- (UIColor *)color:(NSString *)key fallback:(UIColor *)fallback {
    return _theme[key] ?: fallback;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    UIColor *card = [self color:@"card" fallback:UIColor.secondarySystemBackgroundColor];
    UIColor *primary = [self color:@"primary" fallback:UIColor.labelColor];
    UIColor *secondary = [self color:@"secondary" fallback:UIColor.secondaryLabelColor];
    UIColor *accent = [self color:@"accent" fallback:UIColor.systemBlueColor];
    UIColor *stroke = [self color:@"stroke" fallback:[UIColor colorWithWhite:0.5 alpha:0.35]];
    UIColor *highlight = [accent colorWithAlphaComponent:0.22];
    self.view.backgroundColor = card;

    UIFont *titleFont = [UIFont systemFontOfSize:16];
    UIFont *shortcutFont = [UIFont systemFontOfSize:15];

    // Measure the columns so shortcuts right-align and the popover is exactly as wide
    // as its content needs.
    CGFloat maxTitle = 0, maxShortcut = 0;
    BOOL anyCheckable = NO;
    for (NSArray<MotePadMenuRow *> *section in _sections) {
        for (MotePadMenuRow *row in section) {
            maxTitle = MAX(maxTitle, [row.title sizeWithAttributes:@{NSFontAttributeName: titleFont}].width);
            if (row.shortcut.length)
                maxShortcut = MAX(maxShortcut, [row.shortcut sizeWithAttributes:@{NSFontAttributeName: shortcutFont}].width);
            if (row.checkable) anyCheckable = YES;
        }
    }
    CGFloat inset = 14, gap = (maxShortcut > 0) ? 28 : 0;
    CGFloat checkWidth = anyCheckable ? 18 : 0, checkGap = anyCheckable ? 8 : 0;
    CGFloat rowHeight = 34, sepHeight = 9, pad = 6;
    CGFloat contentWidth = inset + ceil(maxTitle) + gap + ceil(maxShortcut) + checkGap + checkWidth + inset;
    contentWidth = MAX(150, MIN(contentWidth, 320));

    UIStackView *stack = [UIStackView new];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 0;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];
    // Center the rows vertically (with a minimum pad each side). The popover often makes
    // its content view a bit taller than preferredContentSize (arrow allowance); centering
    // splits that surplus evenly so the top and bottom padding always match, instead of it
    // all pooling at the bottom.
    [NSLayoutConstraint activateConstraints:@[
        [stack.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [stack.topAnchor constraintGreaterThanOrEqualToAnchor:self.view.topAnchor constant:pad],
        [stack.bottomAnchor constraintLessThanOrEqualToAnchor:self.view.bottomAnchor constant:-pad],
        [stack.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [stack.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    ]];

    NSUInteger totalRows = 0;
    for (NSUInteger s = 0; s < _sections.count; s++) {
        if (s > 0) {
            UIView *sep = [UIView new];
            sep.translatesAutoresizingMaskIntoConstraints = NO;
            [sep.heightAnchor constraintEqualToConstant:sepHeight].active = YES;
            UIView *hair = [UIView new];
            hair.translatesAutoresizingMaskIntoConstraints = NO;
            hair.backgroundColor = stroke;
            [sep addSubview:hair];
            [NSLayoutConstraint activateConstraints:@[
                [hair.leadingAnchor constraintEqualToAnchor:sep.leadingAnchor constant:inset],
                [hair.trailingAnchor constraintEqualToAnchor:sep.trailingAnchor constant:-inset],
                [hair.centerYAnchor constraintEqualToAnchor:sep.centerYAnchor],
                [hair.heightAnchor constraintEqualToConstant:1.0 / MAX(1.0, UIScreen.mainScreen.scale)],
            ]];
            [stack addArrangedSubview:sep];
        }
        for (MotePadMenuRow *row in _sections[s]) {
            MotePadMenuRowControl *rowView = [MotePadMenuRowControl new];
            rowView.translatesAutoresizingMaskIntoConstraints = NO;
            rowView.highlightColor = highlight;
            rowView.tag = (NSInteger)_actions.count;
            [rowView.heightAnchor constraintEqualToConstant:rowHeight].active = YES;
            [rowView addTarget:self action:@selector(rowTapped:) forControlEvents:UIControlEventTouchUpInside];
            [_actions addObject:(row.action ?: ^{})];

            UILabel *titleLabel = [UILabel new];
            titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
            titleLabel.text = row.title;
            titleLabel.font = titleFont;
            titleLabel.textColor = primary;
            [rowView addSubview:titleLabel];
            [NSLayoutConstraint activateConstraints:@[
                [titleLabel.leadingAnchor constraintEqualToAnchor:rowView.leadingAnchor constant:inset],
                [titleLabel.centerYAnchor constraintEqualToAnchor:rowView.centerYAnchor],
            ]];

            UIImageView *check = nil;
            if (anyCheckable) {
                check = [UIImageView new];
                check.translatesAutoresizingMaskIntoConstraints = NO;
                check.contentMode = UIViewContentModeScaleAspectFit;
                check.tintColor = accent;
                if (@available(iOS 13.0, *))
                    check.image = [UIImage systemImageNamed:@"checkmark"];
                check.hidden = !(row.checkable && row.checked);
                [rowView addSubview:check];
                [NSLayoutConstraint activateConstraints:@[
                    [check.trailingAnchor constraintEqualToAnchor:rowView.trailingAnchor constant:-inset],
                    [check.centerYAnchor constraintEqualToAnchor:rowView.centerYAnchor],
                    [check.widthAnchor constraintEqualToConstant:checkWidth],
                    [check.heightAnchor constraintEqualToConstant:checkWidth],
                ]];
            }

            if (row.shortcut.length) {
                UILabel *sc = [UILabel new];
                sc.translatesAutoresizingMaskIntoConstraints = NO;
                sc.text = row.shortcut;
                sc.font = shortcutFont;
                sc.textColor = secondary;
                sc.textAlignment = NSTextAlignmentRight;
                [rowView addSubview:sc];
                NSLayoutConstraint *scTrailing = check
                    ? [sc.trailingAnchor constraintEqualToAnchor:check.leadingAnchor constant:-checkGap]
                    : [sc.trailingAnchor constraintEqualToAnchor:rowView.trailingAnchor constant:-inset];
                [NSLayoutConstraint activateConstraints:@[
                    scTrailing,
                    [sc.centerYAnchor constraintEqualToAnchor:rowView.centerYAnchor],
                    [sc.leadingAnchor constraintGreaterThanOrEqualToAnchor:titleLabel.trailingAnchor constant:12],
                ]];
            }

            [stack addArrangedSubview:rowView];
            totalRows++;
        }
    }

    CGFloat totalHeight = totalRows * rowHeight
        + (_sections.count > 1 ? (_sections.count - 1) * sepHeight : 0) + pad * 2;
    self.preferredContentSize = CGSizeMake(contentWidth, totalHeight);
}

- (void)rowTapped:(UIControl *)sender {
    void (^action)(void) = ((NSUInteger)sender.tag < _actions.count) ? _actions[(NSUInteger)sender.tag] : nil;
    // Run the action after the menu finishes dismissing, so actions that present their
    // own UI (Open, Save As, alerts) don't collide with the in-flight dismissal.
    [self dismissViewControllerAnimated:YES completion:^{ if (action) action(); }];
}

- (UIModalPresentationStyle)adaptivePresentationStyleForPresentationController:(__unused UIPresentationController *)controller
                                                              traitCollection:(__unused UITraitCollection *)traitCollection {
    return UIModalPresentationNone;  // stay a popover even at compact width (iPhone)
}

@end


@interface WorkspaceMotePadToolViewController () <UITextViewDelegate, UIFontPickerViewControllerDelegate, WorkspaceFileOpenable, WorkspaceFocusable, WorkspaceStatefulTool, WorkspaceTextScalable>
@end

@implementation WorkspaceMotePadToolViewController {
    UIView *_menuBar;
    UIView *_menuBarSeparator;
    NSMutableArray<UIButton *> *_menuButtons;
    UILabel *_docTitleLabel;
    UITextView *_textView;
    UIView *_statusBar;
    UILabel *_statusLabel;
    NSLayoutConstraint *_statusBarHeight;
    MotePadLineNumberGutterView *_gutter;
    NSLayoutConstraint *_gutterWidth;
    CGFloat _gutterContentWidth;

    NSString *_currentGuestPath;  // nil == an untitled document
    BOOL _dirty;
    BOOL _wordWrap;
    BOOL _statusBarVisible;
    BOOL _lineNumbersVisible;
    NSString *_lastSearch;  // last Find term, so Find Next (⌘G) can repeat it

    NSInteger _busyCount;      // >0 while a queued file operation is in flight (editor locked)
    NSString *_draftSlotName;  // this window's autosave draft file name (claimed in viewDidLoad)
    BOOL _grabbedInitialFocus; // becomeFirstResponder on first viewDidAppear only
    NSTimer *_draftTimer;      // debounce timer for keystroke-driven autosave
}

// Give the editor the keyboard as soon as the applet opens: without this a
// fresh MotePad window showed no text cursor and ignored typing until the
// user tapped inside it.
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (!_grabbedInitialFocus) {
        _grabbedInitialFocus = YES;
        [_textView becomeFirstResponder];
    }
}

// WorkspaceFocusable: called whenever this window becomes frontmost again
// after the first time -- a tap, Ctrl+Tab window cycling, or Cmd+Arrow
// Desktop switching. Without this, cycling back to a MotePad window left no
// first responder at all: no cursor, no typing, until the user tapped
// inside it again (viewDidAppear's initial grab only fires once).
- (void)workspaceToolDidBecomeFrontmost {
    [_textView becomeFirstResponder];
}

// WorkspaceTextScalable: Cmd+= / Cmd+- / Cmd+0 and the View menu's
// Bigger / Smaller / Actual Size. Only the document text scales; the menu bar,
// title and status bar are chrome. -fontWithSize: keeps the face, so a font
// picked with Show Fonts survives, and the picker in turn keeps the size.
- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    if (_textView == nil)
        return;
    CGFloat size = [self workspaceScaledFontSize:kMotePadDefaultFontSize];
    UIFont *font = _textView.font ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightRegular];
    // Setting the font is not an edit: no dirty flag, no draft, no undo.
    _textView.font = [font fontWithSize:size];
    [self updateGutterWidth];
    [_gutter setNeedsDisplay];
    [_textView scrollRangeToVisible:_textView.selectedRange];
}

- (void)mpBiggerText {
    [self.workspaceHostViewController adjustTextSizeForToolViewController:self step:1];
}

- (void)mpSmallerText {
    [self.workspaceHostViewController adjustTextSizeForToolViewController:self step:-1];
}

- (void)mpActualSizeText {
    [self.workspaceHostViewController adjustTextSizeForToolViewController:self step:0];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"MotePad";
    _wordWrap = YES;
    _statusBarVisible = YES;
    _lineNumbersVisible = NO;
    _menuButtons = [NSMutableArray array];

    UIView *content = self.toolContentView;

    // --- Menu bar (native UIMenu dropdowns) --------------------------------------
    _menuBar = [UIView new];
    _menuBar.translatesAutoresizingMaskIntoConstraints = NO;
    [content addSubview:_menuBar];

    UIStackView *menuStack = [UIStackView new];
    menuStack.translatesAutoresizingMaskIntoConstraints = NO;
    menuStack.axis = UILayoutConstraintAxisHorizontal;
    menuStack.spacing = ISHWorkspaceUsesPhoneLayout() ? 2 : 6;
    menuStack.alignment = UIStackViewAlignmentCenter;
    [_menuBar addSubview:menuStack];

    for (NSString *name in @[@"File", @"Edit", @"Format", @"View", @"Help"]) {
        UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
        button.translatesAutoresizingMaskIntoConstraints = NO;
        [button setTitle:name forState:UIControlStateNormal];
        button.titleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceUsesPhoneLayout() ? 13 : 14 weight:UIFontWeightMedium];
        button.contentEdgeInsets = UIEdgeInsetsMake(4, ISHWorkspaceUsesPhoneLayout() ? 6 : 8, 4, ISHWorkspaceUsesPhoneLayout() ? 6 : 8);
        [button addTarget:self action:@selector(menuButtonTapped:) forControlEvents:UIControlEventTouchUpInside];
        [_menuButtons addObject:button];
        [menuStack addArrangedSubview:button];
    }

    _docTitleLabel = [UILabel new];
    _docTitleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _docTitleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceUsesPhoneLayout() ? 11 : 12 weight:UIFontWeightSemibold];
    _docTitleLabel.textAlignment = NSTextAlignmentRight;
    _docTitleLabel.adjustsFontSizeToFitWidth = YES;
    _docTitleLabel.minimumScaleFactor = 0.7;
    [_docTitleLabel setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    [_docTitleLabel setContentCompressionResistancePriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    [_menuBar addSubview:_docTitleLabel];

    _menuBarSeparator = [UIView new];
    _menuBarSeparator.translatesAutoresizingMaskIntoConstraints = NO;
    [_menuBar addSubview:_menuBarSeparator];

    // --- Editor ------------------------------------------------------------------
    _textView = [UITextView new];
    _textView.translatesAutoresizingMaskIntoConstraints = NO;
    _textView.delegate = self;
    _textView.editable = YES;
    _textView.font = [UIFont fontWithName:@"Courier" size:kMotePadDefaultFontSize]
        ?: [UIFont monospacedSystemFontOfSize:kMotePadDefaultFontSize weight:UIFontWeightRegular];
    _textView.autocapitalizationType = UITextAutocapitalizationTypeNone;
    _textView.autocorrectionType = UITextAutocorrectionTypeNo;
    _textView.smartQuotesType = UITextSmartQuotesTypeNo;
    _textView.smartDashesType = UITextSmartDashesTypeNo;
    _textView.spellCheckingType = UITextSpellCheckingTypeNo;
    _textView.keyboardType = UIKeyboardTypeASCIICapable;
    _textView.alwaysBounceVertical = YES;
    _textView.textContainerInset = UIEdgeInsetsMake(8, 6, 8, 6);
    [content addSubview:_textView];

    // --- Line-number gutter (hidden until toggled in the View menu) --------------
    _gutter = [MotePadLineNumberGutterView new];
    _gutter.translatesAutoresizingMaskIntoConstraints = NO;
    _gutter.textView = _textView;
    [content addSubview:_gutter];

    // --- Status bar --------------------------------------------------------------
    _statusBar = [UIView new];
    _statusBar.translatesAutoresizingMaskIntoConstraints = NO;
    [content addSubview:_statusBar];

    _statusLabel = [UILabel new];
    _statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _statusLabel.font = [UIFont monospacedDigitSystemFontOfSize:11 weight:UIFontWeightRegular];
    [_statusBar addSubview:_statusLabel];

    CGFloat barHeight = ISHWorkspaceUsesPhoneLayout() ? 32 : 34;
    _statusBarHeight = [_statusBar.heightAnchor constraintEqualToConstant:22];
    _gutterWidth = [_gutter.widthAnchor constraintEqualToConstant:0];
    [NSLayoutConstraint activateConstraints:@[
        [_menuBar.topAnchor constraintEqualToAnchor:content.topAnchor],
        [_menuBar.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [_menuBar.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [_menuBar.heightAnchor constraintEqualToConstant:barHeight],

        [menuStack.leadingAnchor constraintEqualToAnchor:_menuBar.leadingAnchor constant:4],
        [menuStack.centerYAnchor constraintEqualToAnchor:_menuBar.centerYAnchor],

        [_docTitleLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:menuStack.trailingAnchor constant:6],
        [_docTitleLabel.trailingAnchor constraintEqualToAnchor:_menuBar.trailingAnchor constant:-8],
        [_docTitleLabel.centerYAnchor constraintEqualToAnchor:_menuBar.centerYAnchor],

        [_menuBarSeparator.leadingAnchor constraintEqualToAnchor:_menuBar.leadingAnchor],
        [_menuBarSeparator.trailingAnchor constraintEqualToAnchor:_menuBar.trailingAnchor],
        [_menuBarSeparator.bottomAnchor constraintEqualToAnchor:_menuBar.bottomAnchor],
        [_menuBarSeparator.heightAnchor constraintEqualToConstant:1.0 / MAX(1.0, UIScreen.mainScreen.scale)],

        [_gutter.topAnchor constraintEqualToAnchor:_menuBar.bottomAnchor],
        [_gutter.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [_gutter.bottomAnchor constraintEqualToAnchor:_statusBar.topAnchor],
        _gutterWidth,

        [_textView.topAnchor constraintEqualToAnchor:_menuBar.bottomAnchor],
        [_textView.leadingAnchor constraintEqualToAnchor:_gutter.trailingAnchor],
        [_textView.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [_textView.bottomAnchor constraintEqualToAnchor:_statusBar.topAnchor],

        [_statusBar.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [_statusBar.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [_statusBar.bottomAnchor constraintEqualToAnchor:content.bottomAnchor],
        _statusBarHeight,

        [_statusLabel.leadingAnchor constraintEqualToAnchor:_statusBar.leadingAnchor constant:10],
        [_statusLabel.trailingAnchor constraintEqualToAnchor:_statusBar.trailingAnchor constant:-10],
        [_statusLabel.centerYAnchor constraintEqualToAnchor:_statusBar.centerYAnchor],
    ]];

    [self applyWordWrap];
    [self updateDocTitle];
    [self updateStatusBar];
    [self applyStatusBarVisibility];
    [self updateGutterWidth];
    [self applyLineNumbersVisibility];
    [self workspaceApplyTheme];

    // --- Draft autosave (survives a jetsam kill) ----------------------------------
    [self claimDraftSlot];
    [self restoreDraftIfNewer];
    // Flush the draft the moment the app heads to the background: a background kill
    // is routine for this app, and the debounce timer won't fire once suspended.
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(motePadFlushDraftForBackground:)
                                               name:UIApplicationDidEnterBackgroundNotification
                                             object:nil];
    if (@available(iOS 13.0, *)) {
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(motePadFlushDraftForBackground:)
                                                   name:UISceneDidEnterBackgroundNotification
                                                 object:nil];
    }
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
    [_draftTimer invalidate];
    [WorkspaceMotePadToolViewController releaseDraftSlotNamed:_draftSlotName];
}

#pragma mark Theming

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    if (_textView == nil)  // base runs this once before our subviews exist
        return;
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    UIColor *primary = theme[@"primary"] ?: UIColor.labelColor;
    UIColor *secondary = theme[@"secondary"] ?: UIColor.secondaryLabelColor;
    UIColor *accent = theme[@"accent"] ?: UIColor.systemBlueColor;
    UIColor *card = theme[@"card"] ?: UIColor.secondarySystemBackgroundColor;
    UIColor *stroke = theme[@"stroke"] ?: [UIColor colorWithWhite:0.5 alpha:0.35];

    _menuBar.backgroundColor = [card colorWithAlphaComponent:0.96];
    _menuBarSeparator.backgroundColor = stroke;
    for (UIButton *button in _menuButtons)
        [button setTitleColor:primary forState:UIControlStateNormal];
    _docTitleLabel.textColor = secondary;

    _textView.backgroundColor = [card colorWithAlphaComponent:0.6];
    _textView.textColor = primary;
    _textView.tintColor = accent;
    _statusBar.backgroundColor = [card colorWithAlphaComponent:0.96];
    _statusLabel.textColor = secondary;

    _gutter.backgroundColor = [card colorWithAlphaComponent:0.6];
    _gutter.numberColor = secondary;
    _gutter.separatorColor = stroke;
    [_gutter setNeedsDisplay];
}

#pragma mark Menus

- (MotePadMenuRow *)row:(NSString *)title shortcut:(NSString *)shortcut handler:(void (^)(void))handler {
    MotePadMenuRow *row = [MotePadMenuRow new];
    row.title = title;
    row.shortcut = shortcut;
    row.action = handler;
    return row;
}

- (MotePadMenuRow *)toggle:(NSString *)title shortcut:(NSString *)shortcut checked:(BOOL)checked handler:(void (^)(void))handler {
    MotePadMenuRow *row = [self row:title shortcut:shortcut handler:handler];
    row.checkable = YES;
    row.checked = checked;
    return row;
}

- (NSArray<NSArray<MotePadMenuRow *> *> *)fileMenuSections {
    __weak typeof(self) ws = self;
    return @[
        @[ [self row:NSLocalizedString(@"New", @"MotePad File menu item") shortcut:@"⌘N" handler:^{ [ws mpNew]; }],
           [self row:NSLocalizedString(@"Open…", @"MotePad File menu item") shortcut:@"⌘O" handler:^{ [ws mpOpen]; }],
           [self row:NSLocalizedString(@"Save", @"MotePad File menu item") shortcut:@"⌘S" handler:^{ [ws mpSave]; }],
           [self row:NSLocalizedString(@"Save As…", @"MotePad File menu item") shortcut:@"⇧⌘S" handler:^{ [ws mpSaveAs]; }] ],
        @[ [self row:NSLocalizedString(@"Page Setup…", @"MotePad File menu item") shortcut:@"⇧⌘P" handler:^{ [ws mpPageSetup]; }],
           [self row:NSLocalizedString(@"Print…", @"MotePad File menu item") shortcut:@"⌘P" handler:^{ [ws mpPrint]; }] ],
        @[ [self row:NSLocalizedString(@"Close", @"MotePad File menu item") shortcut:@"⌘W" handler:^{ [ws mpClose]; }],
           [self row:NSLocalizedString(@"Quit MotePad", @"MotePad File menu item") shortcut:@"⌘Q" handler:^{ [ws mpQuit]; }] ],
    ];
}

- (NSArray<NSArray<MotePadMenuRow *> *> *)editMenuSections {
    __weak typeof(self) ws = self;
    return @[
        @[ [self row:NSLocalizedString(@"Undo", @"MotePad Edit menu item") shortcut:@"⌘Z" handler:^{ [ws editUndo]; }],
           [self row:NSLocalizedString(@"Redo", @"MotePad Edit menu item") shortcut:@"⇧⌘Z" handler:^{ [ws editRedo]; }] ],
        @[ [self row:NSLocalizedString(@"Cut", @"MotePad Edit menu item") shortcut:@"⌘X" handler:^{ [ws editCut]; }],
           [self row:NSLocalizedString(@"Copy", @"MotePad Edit menu item") shortcut:@"⌘C" handler:^{ [ws editCopy]; }],
           [self row:NSLocalizedString(@"Paste", @"MotePad Edit menu item") shortcut:@"⌘V" handler:^{ [ws editPaste]; }],
           [self row:NSLocalizedString(@"Delete", @"MotePad Edit menu item") shortcut:nil handler:^{ [ws editDelete]; }],
           [self row:NSLocalizedString(@"Select All", @"MotePad Edit menu item") shortcut:@"⌘A" handler:^{ [ws editSelectAll]; }] ],
        @[ [self row:NSLocalizedString(@"Find…", @"MotePad Edit menu item") shortcut:@"⌘F" handler:^{ [ws mpFind]; }],
           [self row:NSLocalizedString(@"Find Next", @"MotePad Edit menu item") shortcut:@"⌘G" handler:^{ [ws mpFindNext]; }],
           [self row:NSLocalizedString(@"Replace…", @"MotePad Edit menu item") shortcut:@"⇧⌘F" handler:^{ [ws mpReplace]; }],
           [self row:NSLocalizedString(@"Go to Line…", @"MotePad Edit menu item") shortcut:@"⌘L" handler:^{ [ws mpGoToLine]; }],
           [self row:NSLocalizedString(@"Insert Date and Time", @"MotePad Edit menu item") shortcut:@"⌘D" handler:^{ [ws mpInsertDateTime]; }] ],
    ];
}

- (NSArray<NSArray<MotePadMenuRow *> *> *)formatMenuSections {
    __weak typeof(self) ws = self;
    return @[ @[
        [self toggle:NSLocalizedString(@"Word Wrap", @"MotePad Format menu item") shortcut:@"⌥⌘W" checked:_wordWrap handler:^{ [ws mpToggleWordWrap]; }],
        [self row:NSLocalizedString(@"Show Fonts", @"MotePad Format menu item") shortcut:@"⌘T" handler:^{ [ws mpShowFonts]; }],
    ] ];
}

- (NSArray<NSArray<MotePadMenuRow *> *> *)viewMenuSections {
    __weak typeof(self) ws = self;
    return @[ @[
        [self toggle:NSLocalizedString(@"Status Bar", @"MotePad View menu item") shortcut:@"⌥⌘S" checked:_statusBarVisible handler:^{ [ws mpToggleStatusBar]; }],
        [self toggle:NSLocalizedString(@"Line Numbers", @"MotePad View menu item") shortcut:@"⌥⌘L" checked:_lineNumbersVisible handler:^{ [ws mpToggleLineNumbers]; }],
    ], @[
        [self row:NSLocalizedString(@"Bigger", @"MotePad View menu item (text size)") shortcut:@"⌘+" handler:^{ [ws mpBiggerText]; }],
        [self row:NSLocalizedString(@"Smaller", @"MotePad View menu item (text size)") shortcut:@"⌘−" handler:^{ [ws mpSmallerText]; }],
        [self row:NSLocalizedString(@"Actual Size", @"MotePad View menu item (text size)") shortcut:@"⌘0" handler:^{ [ws mpActualSizeText]; }],
    ] ];
}

- (NSArray<NSArray<MotePadMenuRow *> *> *)helpMenuSections {
    __weak typeof(self) ws = self;
    return @[ @[ [self row:NSLocalizedString(@"MotePad Help", @"MotePad Help menu item") shortcut:@"⌘?" handler:^{ [ws mpAbout]; }] ] ];
}

- (NSArray<NSArray<MotePadMenuRow *> *> *)menuSectionsForTitle:(NSString *)title {
    if ([title isEqualToString:@"File"]) return [self fileMenuSections];
    if ([title isEqualToString:@"Edit"]) return [self editMenuSections];
    if ([title isEqualToString:@"Format"]) return [self formatMenuSections];
    if ([title isEqualToString:@"View"]) return [self viewMenuSections];
    if ([title isEqualToString:@"Help"]) return [self helpMenuSections];
    return @[];
}

- (void)menuButtonTapped:(UIButton *)button {
    [self openMenuForButton:button];
}

- (void)openMenuForButton:(UIButton *)button {
    NSArray<NSArray<MotePadMenuRow *> *> *sections = [self menuSectionsForTitle:[button titleForState:UIControlStateNormal]];
    if (sections.count == 0)
        return;
    MotePadPopupMenuController *menu = [[MotePadPopupMenuController alloc] initWithSections:sections theme:self.workspaceTheme];
    menu.modalPresentationStyle = UIModalPresentationPopover;
    UIPopoverPresentationController *popover = menu.popoverPresentationController;
    popover.sourceView = button;
    popover.sourceRect = button.bounds;
    popover.permittedArrowDirections = UIPopoverArrowDirectionUp;
    popover.delegate = menu;
    popover.backgroundColor = self.workspaceTheme[@"card"] ?: UIColor.secondarySystemBackgroundColor;
    [self presentViewController:menu animated:YES completion:nil];
}

#pragma mark Hardware-keyboard shortcuts

- (UIKeyCommand *)key:(NSString *)input flags:(UIKeyModifierFlags)flags action:(SEL)action title:(NSString *)title {
    UIKeyCommand *command = [UIKeyCommand keyCommandWithInput:input modifierFlags:flags action:action];
    command.discoverabilityTitle = title;  // shown in the iPad ⌘-hold shortcut HUD
    return command;
}

// Open a named in-window menu from the keyboard (the custom popover works on iOS 15+).
- (void)openMenuForButtonTitled:(NSString *)title {
    for (UIButton *button in _menuButtons) {
        if ([[button titleForState:UIControlStateNormal] isEqualToString:title]) {
            [self openMenuForButton:button];
            return;
        }
    }
}

- (void)openFileMenu { [self openMenuForButtonTitled:@"File"]; }
- (void)openEditMenu { [self openMenuForButtonTitled:@"Edit"]; }
- (void)openFormatMenu { [self openMenuForButtonTitled:@"Format"]; }
- (void)openViewMenu { [self openMenuForButtonTitled:@"View"]; }
- (void)openHelpMenu { [self openMenuForButtonTitled:@"Help"]; }

- (NSArray<UIKeyCommand *> *)keyCommands {
    UIKeyModifierFlags cmd = UIKeyModifierCommand;
    UIKeyModifierFlags shiftCmd = UIKeyModifierCommand | UIKeyModifierShift;
    UIKeyModifierFlags optCmd = UIKeyModifierCommand | UIKeyModifierAlternate;
    NSMutableArray<UIKeyCommand *> *commands = [@[
        // File
        [self key:@"n" flags:cmd action:@selector(mpNew) title:NSLocalizedString(@"New", @"MotePad keyboard shortcut title")],
        [self key:@"o" flags:cmd action:@selector(mpOpen) title:NSLocalizedString(@"Open…", @"MotePad keyboard shortcut title")],
        [self key:@"s" flags:cmd action:@selector(mpSave) title:NSLocalizedString(@"Save", @"MotePad keyboard shortcut title")],
        [self key:@"s" flags:shiftCmd action:@selector(mpSaveAs) title:NSLocalizedString(@"Save As…", @"MotePad keyboard shortcut title")],
        [self key:@"p" flags:cmd action:@selector(mpPrint) title:NSLocalizedString(@"Print…", @"MotePad keyboard shortcut title")],
        [self key:@"p" flags:shiftCmd action:@selector(mpPageSetup) title:NSLocalizedString(@"Page Setup…", @"MotePad keyboard shortcut title")],
        [self key:@"w" flags:cmd action:@selector(mpClose) title:NSLocalizedString(@"Close", @"MotePad keyboard shortcut title")],
        [self key:@"q" flags:cmd action:@selector(mpQuit) title:NSLocalizedString(@"Quit MotePad", @"MotePad keyboard shortcut title")],
        // Edit — Undo/Redo/Cut/Copy/Paste/Select All are provided natively by UITextView.
        [self key:@"f" flags:cmd action:@selector(mpFind) title:NSLocalizedString(@"Find…", @"MotePad keyboard shortcut title")],
        [self key:@"g" flags:cmd action:@selector(mpFindNext) title:NSLocalizedString(@"Find Next", @"MotePad keyboard shortcut title")],
        [self key:@"f" flags:shiftCmd action:@selector(mpReplace) title:NSLocalizedString(@"Replace…", @"MotePad keyboard shortcut title")],
        [self key:@"l" flags:cmd action:@selector(mpGoToLine) title:NSLocalizedString(@"Go to Line…", @"MotePad keyboard shortcut title")],
        [self key:@"d" flags:cmd action:@selector(mpInsertDateTime) title:NSLocalizedString(@"Insert Date and Time", @"MotePad keyboard shortcut title")],
        // Format
        [self key:@"w" flags:optCmd action:@selector(mpToggleWordWrap) title:NSLocalizedString(@"Word Wrap", @"MotePad keyboard shortcut title")],
        [self key:@"t" flags:cmd action:@selector(mpShowFonts) title:NSLocalizedString(@"Show Fonts", @"MotePad keyboard shortcut title")],
        // View
        [self key:@"s" flags:optCmd action:@selector(mpToggleStatusBar) title:NSLocalizedString(@"Status Bar", @"MotePad keyboard shortcut title")],
        [self key:@"l" flags:optCmd action:@selector(mpToggleLineNumbers) title:NSLocalizedString(@"Line Numbers", @"MotePad keyboard shortcut title")],
        // Help
        [self key:@"?" flags:cmd action:@selector(mpAbout) title:NSLocalizedString(@"MotePad Help", @"MotePad keyboard shortcut title")],
    ] mutableCopy];
    // Open each in-window menu from the keyboard (Control-Option-letter).
    UIKeyModifierFlags ctrlOpt = UIKeyModifierControl | UIKeyModifierAlternate;
    [commands addObjectsFromArray:@[
        [self key:@"f" flags:ctrlOpt action:@selector(openFileMenu) title:NSLocalizedString(@"File Menu", @"MotePad keyboard shortcut title")],
        [self key:@"e" flags:ctrlOpt action:@selector(openEditMenu) title:NSLocalizedString(@"Edit Menu", @"MotePad keyboard shortcut title")],
        [self key:@"o" flags:ctrlOpt action:@selector(openFormatMenu) title:NSLocalizedString(@"Format Menu", @"MotePad keyboard shortcut title")],
        [self key:@"v" flags:ctrlOpt action:@selector(openViewMenu) title:NSLocalizedString(@"View Menu", @"MotePad keyboard shortcut title")],
        [self key:@"h" flags:ctrlOpt action:@selector(openHelpMenu) title:NSLocalizedString(@"Help Menu", @"MotePad keyboard shortcut title")],
    ]];
    return commands;
}

#pragma mark Document state

- (NSString *)documentDisplayName {
    return _currentGuestPath.lastPathComponent.length ? _currentGuestPath.lastPathComponent : NSLocalizedString(@"Untitled", @"MotePad name for an unsaved document");
}

- (void)updateDocTitle {
    NSString *name = [self documentDisplayName];
    _docTitleLabel.text = _dirty ? [@"● " stringByAppendingString:name] : name;
}

- (void)setDirty:(BOOL)dirty {
    if (_dirty == dirty) return;
    _dirty = dirty;
    [self updateDocTitle];
}

- (void)loadText:(NSString *)text guestPath:(NSString *)guestPath {
    _textView.text = text ?: @"";
    _currentGuestPath = guestPath;
    [_textView.undoManager removeAllActions];
    [self setDirty:NO];
    [self updateDocTitle];  // setDirty: no-ops when already clean; refresh the filename explicitly
    [self updateStatusBar];
    if (_lineNumbersVisible) { [self updateGutterWidth]; [_gutter setNeedsDisplay]; }
    [self autosaveDraftNow];  // document is clean now — this clears any stale draft
}

#pragma mark Draft autosave

// Unsaved text used to live only in _textView.text, so a background (jetsam) kill —
// routine for this app — silently discarded the document. Every MotePad window now
// mirrors its dirty text to a small host-side plist under Application Support (never
// inside the guest FS), debounced ~2s after the last keystroke and flushed
// immediately when the app backgrounds. On window (re)creation the draft is restored
// if it is newer than the underlying file's last save. A corrupt/unreadable draft is
// ignored (dictionaryWithContentsOfURL just returns nil) — never a launch crash.
//
// The workspace can host several MotePad windows (it is not a "global" singleton
// tool), so each window claims a numbered draft slot in creation order; a restored
// layout recreates windows in the saved order, so the slots line back up.

static NSURL *MotePadDraftDirectoryURL(void) {
    NSURL *base = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory
                                                       inDomains:NSUserDomainMask].firstObject;
    if (base == nil)
        return nil;
    NSURL *dir = [base URLByAppendingPathComponent:@"MotePadDrafts" isDirectory:YES];
    [NSFileManager.defaultManager createDirectoryAtURL:dir withIntermediateDirectories:YES
                                            attributes:nil error:NULL];
    return dir;
}

// Main-thread only (claim/release both run on main).
static NSMutableSet<NSString *> *MotePadClaimedDraftSlots(void) {
    static NSMutableSet<NSString *> *slots;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ slots = [NSMutableSet set]; });
    return slots;
}

+ (void)releaseDraftSlotNamed:(NSString *)name {
    if (name.length == 0)
        return;
    if (NSThread.isMainThread)
        [MotePadClaimedDraftSlots() removeObject:name];
    else
        dispatch_async(dispatch_get_main_queue(), ^{ [MotePadClaimedDraftSlots() removeObject:name]; });
}

#pragma mark WorkspaceStatefulTool

// What this editor needs in order to come back as itself.
//
// The draft machinery above already survives a jetsam kill: text is mirrored to
// a numbered slot, debounced ~2s, and reclaimed on window creation "in creation
// order, so the slots line back up". A checkpoint breaks both halves of that.
//
// The debounce loses outright. Suspend and Exit ends in exit(0) -- no
// background notification, and autosaveDraftNow's write is queued on the IO
// queue, so a process that exits immediately never performs it. Text typed
// seconds before a suspend was simply gone, which is what was reported.
// So this writes the draft HERE, synchronously, before returning.
//
// And creation order is not a safe key across a restore: it holds only if the
// layout recreates every MotePad in the same order with nothing else opening
// one in between. The slot NAME is recorded instead, so a window reclaims the
// draft it actually wrote.
- (nullable NSDictionary<NSString *, id> *)workspaceToolStateForSaving {
    NSMutableDictionary<NSString *, id> *state = [NSMutableDictionary dictionary];
    NSURL *url = [self draftFileURL];
    if (url != nil) {
        if (_dirty) {
            // Synchronous on purpose -- see above. The snapshot is taken on the
            // main thread either way; only the write moves.
            [_draftTimer invalidate];
            _draftTimer = nil;
            [[self draftDataSnapshot] writeToURL:url options:NSDataWritingAtomic error:NULL];
        }
        state[@"draftSlot"] = _draftSlotName;
    }
    if (_currentGuestPath.length > 0)
        state[@"path"] = _currentGuestPath;
    state[@"dirty"] = @(_dirty);
    return state;
}

- (void)workspaceRestoreToolState:(NSDictionary<NSString *, id> *)state {
    if (![state isKindOfClass:NSDictionary.class])
        return;
    NSString *slot = state[@"draftSlot"];
    if ([slot isKindOfClass:NSString.class] && slot.length > 0 &&
            ![slot isEqualToString:_draftSlotName]) {
        // viewDidLoad has already claimed a slot by number. Swap to the one
        // this window actually wrote, if nothing else holds it -- and give the
        // guessed one back so the next window can have it.
        NSMutableSet<NSString *> *claimed = MotePadClaimedDraftSlots();
        if (![claimed containsObject:slot]) {
            [WorkspaceMotePadToolViewController releaseDraftSlotNamed:_draftSlotName];
            [claimed addObject:slot];
            _draftSlotName = slot;
        }
    }
    // Re-run the normal restore against the slot we now hold. It refuses to
    // stomp a window the user has already typed into, and it compares the
    // draft's date against the file's, so a document saved since is not
    // overwritten by a stale draft.
    [self restoreDraftIfNewer];
}

- (void)claimDraftSlot {
    NSMutableSet<NSString *> *claimed = MotePadClaimedDraftSlots();
    for (NSUInteger slot = 0; slot < 64; slot++) {
        NSString *name = [NSString stringWithFormat:@"draft-%lu.plist", (unsigned long)slot];
        if (![claimed containsObject:name]) {
            [claimed addObject:name];
            _draftSlotName = name;
            return;
        }
    }
    _draftSlotName = nil;  // implausibly many windows: skip autosave rather than share a slot
}

- (NSURL *)draftFileURL {
    if (_draftSlotName.length == 0)
        return nil;
    return [MotePadDraftDirectoryURL() URLByAppendingPathComponent:_draftSlotName isDirectory:NO];
}

- (void)scheduleDraftAutosave {
    [_draftTimer invalidate];
    __weak typeof(self) ws = self;  // block-based timer: a target-based one would retain self
    _draftTimer = [NSTimer scheduledTimerWithTimeInterval:2.0 repeats:NO block:^(__unused NSTimer *t) {
        [ws autosaveDraftNow];
    }];
}

- (NSData *)draftDataSnapshot {
    NSMutableDictionary *draft = [NSMutableDictionary dictionary];
    draft[@"text"] = _textView.text ?: @"";
    draft[@"dirty"] = @YES;
    draft[@"date"] = [NSDate date];
    if (_currentGuestPath != nil)
        draft[@"path"] = _currentGuestPath;
    return [NSPropertyListSerialization dataWithPropertyList:draft
                                                      format:NSPropertyListBinaryFormat_v1_0
                                                     options:0 error:NULL];
}

- (void)autosaveDraftNow {
    [_draftTimer invalidate];
    _draftTimer = nil;
    NSURL *url = [self draftFileURL];
    if (url == nil)
        return;
    if (!_dirty) {
        [self clearDraft];
        return;
    }
    NSData *data = [self draftDataSnapshot];  // snapshot on main; write off it
    dispatch_async(MotePadDocumentStore.ioQueue, ^{
        [data writeToURL:url options:NSDataWritingAtomic error:NULL];
    });
}

// Synchronous flush: the debounce timer won't fire once the app is suspended, and a
// queued async write might sit behind a slow VFS operation, so write inline here.
- (void)motePadFlushDraftForBackground:(__unused NSNotification *)notification {
    [_draftTimer invalidate];
    _draftTimer = nil;
    NSURL *url = [self draftFileURL];
    if (url == nil)
        return;
    if (!_dirty) {
        [NSFileManager.defaultManager removeItemAtURL:url error:NULL];
        return;
    }
    [[self draftDataSnapshot] writeToURL:url options:NSDataWritingAtomic error:NULL];
}

- (void)clearDraft {
    NSURL *url = [self draftFileURL];
    if (url == nil)
        return;
    dispatch_async(MotePadDocumentStore.ioQueue, ^{
        [NSFileManager.defaultManager removeItemAtURL:url error:NULL];
    });
}

- (void)restoreDraftIfNewer {
    NSURL *url = [self draftFileURL];
    if (url == nil)
        return;
    NSDictionary *draft = [NSDictionary dictionaryWithContentsOfURL:url];
    NSString *text = draft[@"text"];
    if (![text isKindOfClass:NSString.class])
        return;  // missing or corrupt draft: start clean
    if (![draft[@"dirty"] isKindOfClass:NSNumber.class] || ![draft[@"dirty"] boolValue])
        return;  // clean drafts are never restored (and shouldn't exist)
    NSString *path = [draft[@"path"] isKindOfClass:NSString.class] ? draft[@"path"] : nil;
    NSDate *draftDate = [draft[@"date"] isKindOfClass:NSDate.class] ? draft[@"date"] : nil;

    __weak typeof(self) ws = self;
    void (^apply)(void) = ^{
        typeof(self) ss = ws;
        if (ss == nil || ss->_dirty || ss->_textView.text.length > 0)
            return;  // the user already started typing; don't stomp their work
        ss->_textView.text = text;
        ss->_currentGuestPath = path;
        [ss->_textView.undoManager removeAllActions];
        [ss setDirty:YES];  // restored text is unsaved — show the ● indicator
        [ss updateStatusBar];
        if (ss->_lineNumbersVisible) { [ss updateGutterWidth]; [ss->_gutter setNeedsDisplay]; }
    };

    if (path == nil) {
        apply();  // untitled draft: nothing on disk to compare against
        return;
    }
    // Only restore when the draft is newer than the document's last save; if the file
    // was saved more recently (e.g. edited from the guest), the draft is stale.
    [[MotePadDocumentStore sharedStore] modificationDateAtGuestPath:path completion:^(NSDate *fileDate) {
        if (fileDate != nil && draftDate != nil && [fileDate compare:draftDate] != NSOrderedAscending) {
            [ws clearDraft];
            return;
        }
        apply();
    }];
}

#pragma mark File actions

- (void)mpNew {
    __weak typeof(self) ws = self;
    [self promptToSaveIfDirtyThen:^{ [ws loadText:@"" guestPath:nil]; }];
}

// Editor lock while a queued file operation is in flight: the guest-VFS work runs on
// the store's serial background queue (it blocks on emulator locks and must never run
// on the main thread), and until it completes the buffer must not change underneath
// the pending read/write. Counted so overlapping operations can't re-enable early.
- (void)beginFileOperation:(NSString *)statusText {
    _busyCount++;
    _textView.editable = NO;
    _statusLabel.text = statusText;
}

- (void)endFileOperation {
    if (_busyCount > 0)
        _busyCount--;
    if (_busyCount == 0) {
        _textView.editable = YES;
        [self updateStatusBar];
    }
}

- (void)mpOpen {
    __weak typeof(self) ws = self;
    [self promptToSaveIfDirtyThen:^{
        [ws presentBrowserWithMode:MotePadBrowserModeOpen suggestedName:nil completion:^(NSString *path) {
            if (path == nil) return;
            typeof(self) ss = ws;
            if (ss == nil) return;
            [ss beginFileOperation:NSLocalizedString(@"Opening…", @"MotePad status while opening a file")];
            [[MotePadDocumentStore sharedStore] readTextFileAtGuestPath:path
                                                             completion:^(NSString *text, NSError *error) {
                typeof(self) s2 = ws;
                if (s2 == nil) return;
                [s2 endFileOperation];
                if (text == nil) {
                    [s2 presentError:error title:NSLocalizedString(@"Couldn’t Open", @"MotePad error alert title")];
                    return;
                }
                [s2 loadText:text guestPath:path];
            }];
        }];
    }];
}

// WorkspaceFileOpenable: same read/load pipeline as mpOpen's browser-selection
// completion, just entered with an already-known path (from the File Manager)
// instead of from MotePad's own file browser.
- (void)workspaceOpenFileAtGuestPath:(NSString *)guestPath {
    __weak typeof(self) ws = self;
    [self promptToSaveIfDirtyThen:^{
        typeof(self) ss = ws;
        if (ss == nil) return;
        [ss beginFileOperation:NSLocalizedString(@"Opening…", @"MotePad status while opening a file")];
        [[MotePadDocumentStore sharedStore] readTextFileAtGuestPath:guestPath
                                                         completion:^(NSString *text, NSError *error) {
            typeof(self) s2 = ws;
            if (s2 == nil) return;
            [s2 endFileOperation];
            if (text == nil) {
                [s2 presentError:error title:NSLocalizedString(@"Couldn’t Open", @"MotePad error alert title")];
                return;
            }
            [s2 loadText:text guestPath:guestPath];
        }];
    }];
}

- (void)mpSave {
    if (_currentGuestPath == nil) {
        [self mpSaveAs];
        return;
    }
    [self writeToGuestPath:_currentGuestPath completion:nil];
}

- (void)mpSaveAs {
    __weak typeof(self) ws = self;
    [self presentBrowserWithMode:MotePadBrowserModeSave suggestedName:[self documentDisplayName]
                      completion:^(NSString *path) {
        if (path == nil) return;
        [ws writeToGuestPath:path completion:nil];
    }];
}

- (void)mpPrint {
    UIPrintInteractionController *controller = [UIPrintInteractionController sharedPrintController];
    if (controller == nil) return;  // device can't print
    UIPrintInfo *info = [UIPrintInfo printInfo];
    info.outputType = UIPrintInfoOutputGeneral;
    info.jobName = [self documentDisplayName];
    controller.printInfo = info;
    UISimpleTextPrintFormatter *formatter = [[UISimpleTextPrintFormatter alloc] initWithText:_textView.text ?: @""];
    formatter.font = _textView.font;
    controller.printFormatter = formatter;
    // Anchor on the File menu button — presentFromRect:inView: is valid on both idioms
    // (iPad requires a source; iPhone presents modally regardless).
    UIView *anchor = _menuButtons.firstObject ?: self.view;
    [controller presentFromRect:anchor.bounds inView:anchor animated:YES completionHandler:nil];
}

- (void)mpPageSetup {
    // iOS folds paper size/orientation into the print sheet, so Page Setup opens the same UI.
    [self mpPrint];
}

- (void)mpClose {
    __weak typeof(self) ws = self;
    [self promptToSaveIfDirtyThen:^{
        // Deliberate close (the user saved or chose Don't Save): drop the autosaved
        // draft so discarded text isn't resurrected in the next MotePad window. The
        // chrome × path skips this on purpose — it never prompts, so its draft is
        // the only thing protecting unsaved text.
        [ws clearDraft];
        [ws closeHostWindow];
    }];
}

- (void)mpQuit {
    // iOS has no app-level quit; the applet's Quit just closes its window, like Close.
    [self mpClose];
}

// Walk up to the containing Workspace window and fire its close handler (the same path
// the window's × button uses, so the host's bookkeeping/layout save runs).
- (void)closeHostWindow {
    UIView *view = self.view;
    while (view != nil && ![view isKindOfClass:ISHWorkspaceContainedWindowView.class])
        view = view.superview;
    ISHWorkspaceContainedWindowView *window = (ISHWorkspaceContainedWindowView *)view;
    if (window.closeHandler != nil)
        window.closeHandler();
}

// Queued save: the write happens on the store's serial background queue, the editor
// is locked while it's in flight, and the completion (main thread) reports success.
- (void)writeToGuestPath:(NSString *)path completion:(void (^)(BOOL ok))completion {
    __weak typeof(self) ws = self;
    [self beginFileOperation:NSLocalizedString(@"Saving…", @"MotePad status while saving a file")];
    [[MotePadDocumentStore sharedStore] writeText:_textView.text toGuestPath:path
                                       completion:^(BOOL ok, NSError *error) {
        typeof(self) ss = ws;
        if (ss == nil) {
            if (completion) completion(NO);
            return;
        }
        [ss endFileOperation];
        if (!ok) {
            [ss presentError:error title:NSLocalizedString(@"Couldn’t Save", @"MotePad error alert title")];
        } else {
            ss->_currentGuestPath = path;
            [ss setDirty:NO];
            [ss updateDocTitle];  // reflect the (possibly new) filename even if it was already clean
            [ss clearDraft];      // the document is safely on disk; the draft is obsolete
        }
        if (completion) completion(ok);
    }];
}

// Present the guest file browser rooted at the current document's directory (or the
// store's default writable directory for an untitled document — resolved on the I/O
// queue, since checking /AOK/persist may touch the guest VFS).
- (void)presentBrowserWithMode:(MotePadBrowserMode)mode
                 suggestedName:(NSString *)suggestedName
                    completion:(void (^)(NSString *))completion {
    if (_currentGuestPath.length) {
        [self presentBrowserWithMode:mode directory:_currentGuestPath.stringByDeletingLastPathComponent
                       suggestedName:suggestedName completion:completion];
        return;
    }
    __weak typeof(self) ws = self;
    [[MotePadDocumentStore sharedStore] defaultDirectoryGuestPathWithCompletion:^(NSString *directory) {
        [ws presentBrowserWithMode:mode directory:directory
                     suggestedName:suggestedName completion:completion];
    }];
}

- (void)presentBrowserWithMode:(MotePadBrowserMode)mode
                     directory:(NSString *)directory
                 suggestedName:(NSString *)suggestedName
                    completion:(void (^)(NSString *))completion {
    MotePadFileBrowserViewController *browser =
        [[MotePadFileBrowserViewController alloc] initWithMode:mode directory:directory
                                                 suggestedName:suggestedName completion:completion];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:browser];
    nav.modalPresentationStyle = UIModalPresentationFormSheet;
    [self presentViewController:nav animated:YES completion:nil];
}

- (void)promptToSaveIfDirtyThen:(void (^)(void))proceed {
    if (!_dirty) {
        if (proceed) proceed();
        return;
    }
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Unsaved Changes", @"MotePad alert title")
                                            message:[NSString stringWithFormat:NSLocalizedString(@"Save changes to %@?", @"MotePad unsaved changes message; %@ is the document name"), [self documentDisplayName]]
                                     preferredStyle:UIAlertControllerStyleAlert];
    __weak typeof(self) ws = self;
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button") style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *a) {
        typeof(self) ss = ws;
        if (ss == nil) return;
        void (^proceedIfSaved)(BOOL) = ^(BOOL ok) {
            if (ok && proceed) proceed();
        };
        if (ss->_currentGuestPath == nil) {
            // No path yet: run Save As, and only proceed if the write actually happened.
            [ss presentBrowserWithMode:MotePadBrowserModeSave suggestedName:[ss documentDisplayName]
                            completion:^(NSString *path) {
                typeof(self) s2 = ws;
                if (path != nil && s2 != nil)
                    [s2 writeToGuestPath:path completion:proceedIfSaved];
            }];
        } else {
            [ss writeToGuestPath:ss->_currentGuestPath completion:proceedIfSaved];
        }
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Don’t Save", @"alert button") style:UIAlertActionStyleDestructive
                                            handler:^(__unused UIAlertAction *a) { if (proceed) proceed(); }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

#pragma mark Edit actions

// Standard editing routed through the text view. Kept as methods (not ivar access
// through the menu's weak `self`) — messaging a possibly-nil weak pointer is a safe
// no-op, whereas dereferencing `ws->_textView` is disallowed under ARC.
- (void)editUndo { [_textView.undoManager undo]; }
- (void)editRedo { [_textView.undoManager redo]; }
- (void)editCut { [_textView cut:nil]; }
- (void)editCopy { [_textView copy:nil]; }
- (void)editPaste { [_textView paste:nil]; }
- (void)editSelectAll { [_textView selectAll:nil]; }
- (void)editDelete {
    // Remove the current selection; with an empty selection there's nothing to delete
    // (the hardware Delete/Backspace key handles single-character deletion natively).
    if (_textView.selectedRange.length > 0)
        [_textView deleteBackward];
}

- (void)mpFind {
    if (@available(iOS 16.0, *)) {
        _textView.findInteractionEnabled = YES;
        [_textView.findInteraction presentFindNavigatorShowingReplace:NO];
        return;
    }
    // Pre-iOS 16 fallback: a one-shot forward find from the caret.
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Find", @"MotePad find alert title") message:nil
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = NSLocalizedString(@"Search", @"MotePad find field placeholder");
        tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    }];
    __weak typeof(self) ws = self;
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Find Next", @"MotePad find alert button") style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *a) {
        [ws findNext:alert.textFields.firstObject.text];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)mpFindNext {
    if (_lastSearch.length > 0) { [self findNext:_lastSearch]; return; }
    [self mpFind];
}

- (void)mpReplace {
    if (@available(iOS 16.0, *)) {
        _textView.findInteractionEnabled = YES;
        [_textView.findInteraction presentFindNavigatorShowingReplace:YES];
        return;
    }
    [self mpFind];  // pre-iOS 16 has no system replace UI
}

- (void)findNext:(NSString *)needle {
    if (needle.length == 0) return;
    _lastSearch = [needle copy];  // remember for Find Next (⌘G)
    NSString *haystack = _textView.text;
    NSUInteger from = NSMaxRange(_textView.selectedRange);
    if (from > haystack.length) from = 0;
    NSRange search = NSMakeRange(from, haystack.length - from);
    NSRange found = [haystack rangeOfString:needle options:0 range:search];
    if (found.location == NSNotFound)  // wrap to the top
        found = [haystack rangeOfString:needle options:0 range:NSMakeRange(0, haystack.length)];
    if (found.location == NSNotFound)
        return;
    _textView.selectedRange = found;
    [_textView scrollRangeToVisible:found];
    [_textView becomeFirstResponder];
}

- (void)mpGoToLine {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Go to Line", @"MotePad alert title") message:nil
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = NSLocalizedString(@"Line number", @"MotePad go to line placeholder");
        tf.keyboardType = UIKeyboardTypeNumberPad;
    }];
    __weak typeof(self) ws = self;
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Go", @"MotePad go to line button") style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *a) {
        [ws goToLine:alert.textFields.firstObject.text.integerValue];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)goToLine:(NSInteger)line {
    if (line < 1) line = 1;
    NSString *text = _textView.text;
    NSUInteger index = 0;
    NSInteger current = 1;
    while (current < line && index < text.length) {
        NSRange nl = [text rangeOfString:@"\n" options:0 range:NSMakeRange(index, text.length - index)];
        if (nl.location == NSNotFound) { index = text.length; break; }
        index = NSMaxRange(nl);
        current++;
    }
    NSRange target = NSMakeRange(index, 0);
    _textView.selectedRange = target;
    [_textView scrollRangeToVisible:target];
    [_textView becomeFirstResponder];
    [self updateStatusBar];
}

- (void)mpInsertDateTime {
    NSDateFormatter *formatter = [NSDateFormatter new];
    formatter.dateStyle = NSDateFormatterMediumStyle;
    formatter.timeStyle = NSDateFormatterShortStyle;
    NSString *stamp = [formatter stringFromDate:[NSDate date]];
    if (!_textView.isFirstResponder)
        [_textView becomeFirstResponder];
    [_textView insertText:stamp];  // routes through UITextView so undo + dirty tracking fire
}

#pragma mark Format / View actions

- (void)mpToggleWordWrap {
    _wordWrap = !_wordWrap;
    [self applyWordWrap];
}

- (void)applyWordWrap {
    if (_wordWrap) {
        _textView.textContainer.widthTracksTextView = YES;
        _textView.textContainer.size = CGSizeMake(0, CGFLOAT_MAX);
    } else {
        // Let long lines run off to the right; UITextView (a UIScrollView) then scrolls
        // horizontally to reach them.
        _textView.textContainer.widthTracksTextView = NO;
        _textView.textContainer.size = CGSizeMake(1.0e7, CGFLOAT_MAX);
    }
    [_gutter setNeedsDisplay];
}

- (void)mpToggleStatusBar {
    _statusBarVisible = !_statusBarVisible;
    [self applyStatusBarVisibility];
}

- (void)applyStatusBarVisibility {
    _statusBar.hidden = !_statusBarVisible;
    _statusBarHeight.constant = _statusBarVisible ? 22 : 0;
}

- (void)mpToggleLineNumbers {
    _lineNumbersVisible = !_lineNumbersVisible;
    [self updateGutterWidth];
    [self applyLineNumbersVisibility];
}

- (void)applyLineNumbersVisibility {
    _gutter.hidden = !_lineNumbersVisible;
    _gutterWidth.constant = _lineNumbersVisible ? _gutterContentWidth : 0;
    [_gutter setNeedsDisplay];
}

// Size the gutter to the widest line number the document currently needs.
- (void)updateGutterWidth {
    NSString *text = _textView.text;
    NSUInteger lines = 1;
    for (NSUInteger i = 0; i < text.length; i++)
        if ([text characterAtIndex:i] == '\n') lines++;
    NSUInteger digits = 1;
    for (NSUInteger n = lines; n >= 10; n /= 10) digits++;
    if (digits < 2) digits = 2;  // reserve room for 2 digits so short files don't reflow on the 10th line
    UIFont *font = [UIFont monospacedDigitSystemFontOfSize:MAX(9.0, (_textView.font.pointSize > 0 ? _textView.font.pointSize : 13) - 1.0)
                                                    weight:UIFontWeightRegular];
    CGFloat digitWidth = [@"0" sizeWithAttributes:@{NSFontAttributeName: font}].width;
    _gutterContentWidth = ceil(digitWidth * digits) + 12.0;  // ~6pt padding each side
    if (_lineNumbersVisible)
        _gutterWidth.constant = _gutterContentWidth;
}

- (void)mpShowFonts {
    UIFontPickerViewControllerConfiguration *config = [UIFontPickerViewControllerConfiguration new];
    config.includeFaces = YES;
    UIFontPickerViewController *picker = [[UIFontPickerViewController alloc] initWithConfiguration:config];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)fontPickerViewControllerDidPickFont:(UIFontPickerViewController *)viewController {
    UIFontDescriptor *descriptor = viewController.selectedFontDescriptor;
    if (descriptor != nil) {
        CGFloat size = _textView.font.pointSize > 0 ? _textView.font.pointSize : 14;
        _textView.font = [UIFont fontWithDescriptor:descriptor size:size];
    }
    if (_lineNumbersVisible) { [self updateGutterWidth]; [_gutter setNeedsDisplay]; }
    [viewController dismissViewControllerAnimated:YES completion:nil];
}

#pragma mark Help

- (void)mpAbout {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:@"MotePad"
                                            message:NSLocalizedString(@"A Notepad-style text editor for the AOK-Workstation Workspace.\n\nInspired by MotePad / TinyRetroPad — reads and writes files on the guest filesystem.", @"MotePad about message")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

#pragma mark Errors

- (void)presentError:(NSError *)error title:(NSString *)title {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:title
                                            message:error.localizedDescription ?: NSLocalizedString(@"Unknown error", @"error alert message fallback")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

#pragma mark Status bar (Ln/Col)

- (void)updateStatusBar {
    NSString *text = _textView.text;
    NSUInteger caret = MIN(_textView.selectedRange.location, text.length);
    NSUInteger line = 1;
    NSUInteger lineStart = 0;
    for (NSUInteger i = 0; i < caret; i++) {
        if ([text characterAtIndex:i] == '\n') { line++; lineStart = i + 1; }
    }
    NSUInteger column = caret - lineStart + 1;
    _statusLabel.text = [NSString stringWithFormat:NSLocalizedString(@"Ln %lu, Col %lu", @"MotePad status bar: line, column"), (unsigned long)line, (unsigned long)column];
}

#pragma mark UITextViewDelegate

- (void)textViewDidChange:(__unused UITextView *)textView {
    [self setDirty:YES];
    [self updateStatusBar];
    if (_lineNumbersVisible) { [self updateGutterWidth]; [_gutter setNeedsDisplay]; }
    [self scheduleDraftAutosave];
}

- (void)textViewDidChangeSelection:(__unused UITextView *)textView {
    [self updateStatusBar];
}

- (void)scrollViewDidScroll:(__unused UIScrollView *)scrollView {
    if (_lineNumbersVisible) [_gutter setNeedsDisplay];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    if (_lineNumbersVisible) [_gutter setNeedsDisplay];
}

@end
