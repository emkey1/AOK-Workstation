//
//  WorkspaceTerminalTabs.m
//  AOK-Workstation
//
//  ISHWorkspaceTerminalTabsViewController: a Workspace Terminal window's terminals, as tabs.
//

#import "WorkspaceInternal.h"

@implementation ISHWorkspaceTerminalTabsViewController {
    NSMutableArray<TerminalViewController *> *_tabs;
    NSMutableArray<NSString *> *_roles;     // per tab; tab 0's is ignored (the window's)
    NSInteger _selectedIndex;
    UIStackView *_strip;
    UIView *_content;
    NSLayoutConstraint *_stripHeight;
    NSString *_firstTabTitle;               // the window's title while tab 0 is not showing
}

static const CGFloat ISHTerminalTabStripHeight = 30.0;

- (instancetype)init {
    self = [super initWithNibName:nil bundle:nil];
    if (self != nil) {
        _tabs = [NSMutableArray array];
        _roles = [NSMutableArray array];
    }
    return self;
}

- (NSArray<TerminalViewController *> *)tabs {
    return [_tabs copy];
}

- (NSInteger)selectedIndex {
    return _selectedIndex;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    _strip = [UIStackView new];
    _strip.axis = UILayoutConstraintAxisHorizontal;
    _strip.spacing = 6;
    _strip.alignment = UIStackViewAlignmentCenter;
    _strip.translatesAutoresizingMaskIntoConstraints = NO;
    _strip.layoutMargins = UIEdgeInsetsMake(0, 8, 0, 8);
    _strip.layoutMarginsRelativeArrangement = YES;
    _strip.clipsToBounds = YES;
    _content = [UIView new];
    _content.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:_strip];
    [self.view addSubview:_content];
    _stripHeight = [_strip.heightAnchor constraintEqualToConstant:0];
    [NSLayoutConstraint activateConstraints:@[
        [_strip.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [_strip.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_strip.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        _stripHeight,
        [_content.topAnchor constraintEqualToAnchor:_strip.bottomAnchor],
        [_content.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_content.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [_content.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];
}

- (void)addTab:(TerminalViewController *)tab role:(NSString *)role select:(BOOL)select {
    [self loadViewIfNeeded];
    [_tabs addObject:tab];
    [_roles addObject:role ?: ISHWorkspaceTerminalRoleGeneric];
    [self addChildViewController:tab];
    tab.view.translatesAutoresizingMaskIntoConstraints = NO;
    [_content addSubview:tab.view];
    [NSLayoutConstraint activateConstraints:@[
        [tab.view.topAnchor constraintEqualToAnchor:_content.topAnchor],
        [tab.view.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor],
        [tab.view.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor],
        [tab.view.bottomAnchor constraintEqualToAnchor:_content.bottomAnchor],
    ]];
    [tab didMoveToParentViewController:self];
    // A shell that exits closes its tab, and the window with the last one.
    __weak typeof(self) weakSelf = self;
    __weak typeof(tab) weakTab = tab;
    tab.workspaceSessionDidEndHandler = ^{
        TerminalViewController *strongTab = weakTab;
        if (strongTab != nil)
            [weakSelf closeTab:strongTab];
    };
    if (select || _tabs.count == 1)
        [self selectTabAtIndex:(NSInteger) _tabs.count - 1];
    else
        [self refreshStrip];
}

static NSString *ISHTerminalTabTitleForRole(NSString *role, Terminal *terminal) {
    if (role.length == 0 || [role isEqualToString:ISHWorkspaceTerminalRoleGeneric])
        return NSLocalizedString(@"Terminal", @"terminal tab title");
    return ISHWorkspaceTitleForTerminalRole(role, terminal);
}

// Tab 0's title is whatever the window was given (a Launcher shortcut's name,
// "Session Shell", ...), kept aside while another tab shows; nil while tab 0
// shows, as the window's title is then the one to keep.
- (NSString *)titleForTabAtIndex:(NSInteger)index {
    TerminalViewController *tab = _tabs[(NSUInteger) index];
    if (index == 0)
        return _selectedIndex == 0 ? self.windowView.titleLabel.text : _firstTabTitle;
    return ISHTerminalTabTitleForRole(_roles[(NSUInteger) index], tab.terminal);
}

- (void)selectTabAtIndex:(NSInteger)index {
    if (index < 0 || index >= (NSInteger) _tabs.count)
        return;
    // The window's title is tab 0's while tab 0 shows; kept aside while not.
    if (_selectedIndex == 0 && index != 0 && _tabs.count > 1 && self.windowView.titleLabel.text.length > 0)
        _firstTabTitle = self.windowView.titleLabel.text;
    _selectedIndex = index;
    for (NSUInteger i = 0; i < _tabs.count; i++)
        _tabs[i].view.hidden = (NSInteger) i != index;
    TerminalViewController *tab = _tabs[(NSUInteger) index];
    self.windowView.hostedTerminalViewController = tab;
    if (index != 0)
        self.windowView.titleLabel.text = [self titleForTabAtIndex:index];
    else if (_firstTabTitle != nil)
        self.windowView.titleLabel.text = _firstTabTitle;
    [self refreshStrip];
    [tab focusTerminal];
    // A connected display shows the selected tab of the frontmost window, so a
    // different tab takes it over.
    [NSNotificationCenter.defaultCenter postNotificationName:ISHExternalDisplayContentDidBecomeAvailableNotification
                                                      object:self.windowView];
}

- (void)closeTab:(TerminalViewController *)tab {
    NSUInteger index = [_tabs indexOfObject:tab];
    if (index == NSNotFound)
        return;
    if (_tabs.count == 1) {
        // The last tab: the window goes, as it did before tabs.
        if (self.windowView.closeHandler != nil)
            self.windowView.closeHandler();
        return;
    }
    if (index == 0) {
        // The next tab becomes the first, and the window takes its role and title.
        self.windowView.workspaceTerminalRole = _roles[1];
        _firstTabTitle = ISHTerminalTabTitleForRole(_roles[1], _tabs[1].terminal);
    }
    [tab disposeSessionForWorkspaceClose];
    [tab willMoveToParentViewController:nil];
    [tab.view removeFromSuperview];
    [tab removeFromParentViewController];
    [_tabs removeObjectAtIndex:index];
    [_roles removeObjectAtIndex:index];
    NSInteger next = _selectedIndex;
    if ((NSInteger) index < _selectedIndex || _selectedIndex >= (NSInteger) _tabs.count)
        next = _selectedIndex - 1;
    _selectedIndex = -1;
    [self selectTabAtIndex:MAX(0, next)];
}

- (void)disposeAllSessions {
    for (TerminalViewController *tab in [_tabs copy])
        [tab disposeSessionForWorkspaceClose];
}

- (NSString *)roleForTab:(TerminalViewController *)tab {
    NSUInteger index = [_tabs indexOfObject:tab];
    if (index == NSNotFound)
        return nil;
    if (index == 0)
        return self.windowView.workspaceTerminalRole;
    return _roles[index];
}

- (void)arrangeTabs:(NSArray<TerminalViewController *> *)tabs roles:(NSArray<NSString *> *)roles selectedIndex:(NSInteger)selectedIndex {
    if (tabs.count != _tabs.count || roles.count != tabs.count)
        return;
    [_tabs setArray:tabs];
    [_roles setArray:roles];
    self.windowView.workspaceTerminalRole = roles.firstObject;
    _firstTabTitle = ISHWorkspaceTitleForTerminalRole(roles.firstObject, tabs.firstObject.terminal);
    _selectedIndex = -1;
    [self selectTabAtIndex:MAX(0, MIN(selectedIndex, (NSInteger) tabs.count - 1))];
}

- (BOOL)selectTabShowingTerminalUUID:(NSUUID *)terminalUUID orSessionUUID:(BOOL)orSession {
    for (NSUInteger i = 0; i < _tabs.count; i++) {
        TerminalViewController *tab = _tabs[i];
        if ([tab.terminal.uuid isEqual:terminalUUID] || (orSession && [tab.sessionTerminalUUID isEqual:terminalUUID])) {
            if ((NSInteger) i != _selectedIndex)
                [self selectTabAtIndex:(NSInteger) i];
            return YES;
        }
    }
    return NO;
}

- (void)refreshStrip {
    if (_strip == nil)
        return;
    for (UIView *view in _strip.arrangedSubviews.copy) {
        [_strip removeArrangedSubview:view];
        [view removeFromSuperview];
    }
    BOOL show = _tabs.count >= 2;
    _stripHeight.constant = show ? ISHTerminalTabStripHeight : 0;
    _strip.hidden = !show;
    if (!show)
        return;
    for (NSUInteger i = 0; i < _tabs.count; i++) {
        UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
        [button setTitle:[NSString stringWithFormat:@"%lu", (unsigned long) i + 1] forState:UIControlStateNormal];
        button.titleLabel.font = [UIFont monospacedDigitSystemFontOfSize:13 weight:(NSInteger) i == _selectedIndex ? UIFontWeightBold : UIFontWeightRegular];
        button.tag = (NSInteger) i;
        button.layer.cornerRadius = 6;
        button.layer.borderWidth = 1;
        button.layer.borderColor = [button.tintColor colorWithAlphaComponent:(NSInteger) i == _selectedIndex ? 0.9 : 0.3].CGColor;
        button.backgroundColor = (NSInteger) i == _selectedIndex ? [button.tintColor colorWithAlphaComponent:0.18] : UIColor.clearColor;
        button.accessibilityLabel = [NSString stringWithFormat:NSLocalizedString(@"Tab %lu, %@", @"accessibility label for a terminal tab: number, title"), (unsigned long) i + 1, [self titleForTabAtIndex:(NSInteger) i]];
        [button addTarget:self action:@selector(tabButtonTapped:) forControlEvents:UIControlEventTouchUpInside];
        __weak typeof(self) weakSelf = self;
        TerminalViewController *tab = _tabs[i];
        __weak typeof(tab) weakTab = tab;
        button.menu = [UIMenu menuWithChildren:@[
            [UIAction actionWithTitle:NSLocalizedString(@"Close Tab", @"terminal tab context menu action") image:[UIImage systemImageNamed:@"xmark"] identifier:nil
                              handler:^(__unused UIAction *action) {
                TerminalViewController *strongTab = weakTab;
                if (strongTab != nil)
                    [weakSelf closeTab:strongTab];
            }],
        ]];
        [button.widthAnchor constraintGreaterThanOrEqualToConstant:34].active = YES;
        [button.heightAnchor constraintEqualToConstant:22].active = YES;
        [_strip addArrangedSubview:button];
    }
    UIButton *add = [UIButton buttonWithType:UIButtonTypeSystem];
    [add setImage:[UIImage systemImageNamed:@"plus"] forState:UIControlStateNormal];
    add.accessibilityLabel = NSLocalizedString(@"New Tab", @"accessibility label for new terminal tab button");
    add.accessibilityHint = NSLocalizedString(@"Opens a new terminal tab.", @"accessibility hint for new terminal tab button");
    [add addTarget:self action:@selector(newTab) forControlEvents:UIControlEventTouchUpInside];
    [add.widthAnchor constraintEqualToConstant:30].active = YES;
    [_strip addArrangedSubview:add];
    [_strip addArrangedSubview:[UIView new]]; // pushes the buttons to the left
}

- (void)tabButtonTapped:(UIButton *)button {
    [self selectTabAtIndex:button.tag];
}

- (void)newTab {
    if (self.newTabHandler != nil)
        self.newTabHandler();
}

// Cmd+T new tab, Cmd+W close tab, Cmd+Shift+[ and ] previous/next, Cmd+1-9
// that tab. The terminal is the first responder and this its parent, so these
// reach here after the terminal's own.
- (NSArray<UIKeyCommand *> *)keyCommands {
    NSMutableArray<UIKeyCommand *> *commands = [NSMutableArray array];
    void (^add)(NSString *, UIKeyModifierFlags, SEL, NSString *) =
        ^(NSString *input, UIKeyModifierFlags flags, SEL action, NSString *title) {
        UIKeyCommand *command = [UIKeyCommand keyCommandWithInput:input modifierFlags:flags action:action];
        if (title.length > 0)
            command.discoverabilityTitle = title;
        if (@available(iOS 15, *))
            command.wantsPriorityOverSystemBehavior = YES;
        [commands addObject:command];
    };
    add(@"t", UIKeyModifierCommand, @selector(newTab), NSLocalizedString(@"New Tab", @"keyboard shortcut title"));
    add(@"w", UIKeyModifierCommand, @selector(closeSelectedTab), NSLocalizedString(@"Close Tab", @"keyboard shortcut title"));
    add(@"]", UIKeyModifierCommand | UIKeyModifierShift, @selector(nextTab), _tabs.count > 1 ? NSLocalizedString(@"Next Tab", @"keyboard shortcut title") : @"");
    add(@"[", UIKeyModifierCommand | UIKeyModifierShift, @selector(previousTab), _tabs.count > 1 ? NSLocalizedString(@"Previous Tab", @"keyboard shortcut title") : @"");
    add(@"}", UIKeyModifierCommand, @selector(nextTab), @"");
    add(@"{", UIKeyModifierCommand, @selector(previousTab), @"");
    for (NSInteger n = 1; n <= 9; n++)
        add([NSString stringWithFormat:@"%ld", (long) n], UIKeyModifierCommand, @selector(selectTabFromKey:), @"");
    return commands;
}

- (void)closeSelectedTab {
    if (_selectedIndex >= 0 && _selectedIndex < (NSInteger) _tabs.count)
        [self closeTab:_tabs[(NSUInteger) _selectedIndex]];
}

- (void)nextTab {
    if (_tabs.count > 1)
        [self selectTabAtIndex:(_selectedIndex + 1) % (NSInteger) _tabs.count];
}

- (void)previousTab {
    if (_tabs.count > 1)
        [self selectTabAtIndex:(_selectedIndex + (NSInteger) _tabs.count - 1) % (NSInteger) _tabs.count];
}

- (void)selectTabFromKey:(UIKeyCommand *)command {
    [self selectTabAtIndex:command.input.integerValue - 1];
}

@end
