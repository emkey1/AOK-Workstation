//
//  WorkspaceLauncher.m
//  AOK-Workstation
//
//  The Launcher applet: the user's shortcut tree, with folders and drag to
//  reorder, and the tree's storage.
//

#import "WorkspaceInternal.h"

// User-defined launcher shortcuts: each is @{@"name", @"command"} (a leaf that runs a command
// in a fresh terminal) or @{@"name", @"children"} (a group whose "children" is itself an array
// of shortcuts, recursively — lets a shortcut like "Remote Login" hold multiple hosts). Stored
// as a single tree in NSUserDefaults.
static NSString *const ISHWorkspaceLauncherShortcutsKey = @"ISHWorkspaceLauncherShortcuts";

NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherShortcuts(void) {
    NSArray *stored = [NSUserDefaults.standardUserDefaults arrayForKey:ISHWorkspaceLauncherShortcutsKey];
    return [stored isKindOfClass:NSArray.class] ? stored : @[];
}

static void ISHWorkspaceSetLauncherShortcuts(NSArray<NSDictionary<NSString *, id> *> *shortcuts) {
    [NSUserDefaults.standardUserDefaults setObject:shortcuts forKey:ISHWorkspaceLauncherShortcutsKey];
    // Live-update any open Launcher applet (and the menu next time it's built).
    [NSNotificationCenter.defaultCenter postNotificationName:ISHWorkspaceLauncherShortcutsDidChangeNotification object:nil];
}

BOOL ISHWorkspaceShortcutIsGroup(NSDictionary<NSString *, id> *shortcut) {
    return [shortcut[@"children"] isKindOfClass:NSArray.class];
}

NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceShortcutChildren(NSDictionary<NSString *, id> *shortcut) {
    NSArray *children = shortcut[@"children"];
    return [children isKindOfClass:NSArray.class] ? children : @[];
}

// Resolves the shortcut array living at `path` (a chain of child indices from the root),
// e.g. an empty path is the root list; @[@1] is the children of the group at root index 1.
// Returns an empty array for a path that no longer resolves (deleted out from under a stale view).
NSArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherArrayAtPath(NSArray<NSNumber *> *path) {
    NSArray<NSDictionary<NSString *, id> *> *current = ISHWorkspaceLauncherShortcuts();
    for (NSNumber *indexNumber in path) {
        NSUInteger index = indexNumber.unsignedIntegerValue;
        if (index >= current.count)
            return @[];
        current = ISHWorkspaceShortcutChildren(current[index]);
    }
    return current;
}

// Deep-copies a shortcut tree into nested NSMutableArrays (dictionaries stay immutable leaves;
// only the arrays need to be mutable since edits replace/insert/remove/move whole dictionaries).
static NSMutableArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherDeepMutableCopy(NSArray<NSDictionary<NSString *, id> *> *array) {
    NSMutableArray<NSDictionary<NSString *, id> *> *copy = [NSMutableArray arrayWithCapacity:array.count];
    for (NSDictionary<NSString *, id> *item in array) {
        if (ISHWorkspaceShortcutIsGroup(item)) {
            NSMutableDictionary<NSString *, id> *mutableItem = [item mutableCopy];
            mutableItem[@"children"] = ISHWorkspaceLauncherDeepMutableCopy(ISHWorkspaceShortcutChildren(item));
            [copy addObject:mutableItem];
        } else {
            [copy addObject:item];
        }
    }
    return copy;
}

// Walks a deep-mutable-copied tree (as produced by ISHWorkspaceLauncherDeepMutableCopy) down to
// `path`, materializing an empty mutable "children" array for any group along the way that
// doesn't have one yet, and returns the mutable array living at that path. Returns nil on a
// stale/invalid path (an index that no longer exists). Shared by both -MutateAtPath: (a single
// level) and -MoveShortcut:::: (moving an item between two levels of the same tree).
static NSMutableArray<NSDictionary<NSString *, id> *> *ISHWorkspaceLauncherWalkToMutableLevel(
    NSMutableArray<NSDictionary<NSString *, id> *> *root, NSArray<NSNumber *> *path) {
    NSMutableArray<NSDictionary<NSString *, id> *> *level = root;
    for (NSNumber *indexNumber in path) {
        NSUInteger index = indexNumber.unsignedIntegerValue;
        if (index >= level.count)
            return nil;
        NSMutableDictionary<NSString *, id> *item = [level[index] mutableCopy];
        NSMutableArray<NSDictionary<NSString *, id> *> *children = ISHWorkspaceShortcutIsGroup(item)
            ? item[@"children"] : [NSMutableArray new];
        item[@"children"] = children;
        level[index] = item;
        level = children;
    }
    return level;
}

// Mutates the shortcut array living at `path` and persists the whole tree back. Hands the
// mutable array at that level to `block` (add/remove/replace/move as needed), then saves.
// Silently no-ops on a stale/invalid path.
void ISHWorkspaceLauncherMutateAtPath(NSArray<NSNumber *> *path, ISHWorkspaceLauncherMutationBlock block) {
    NSMutableArray<NSDictionary<NSString *, id> *> *root = ISHWorkspaceLauncherDeepMutableCopy(ISHWorkspaceLauncherShortcuts());
    NSMutableArray<NSDictionary<NSString *, id> *> *level = ISHWorkspaceLauncherWalkToMutableLevel(root, path);
    if (level == nil)
        return;
    block(level);
    ISHWorkspaceSetLauncherShortcuts(root);
}

// Relocates a single shortcut from one level of the tree to another (e.g. dragging it into a
// group, or out to that group's parent via the "‹ Back" row) — both within the same persisted
// write, so the tree never transiently loses the item. Silently no-ops on a stale path/index.
void ISHWorkspaceLauncherMoveShortcut(NSArray<NSNumber *> *sourcePath, NSUInteger sourceIndex,
                                       NSArray<NSNumber *> *destinationPath, NSUInteger destinationIndex) {
    NSMutableArray<NSDictionary<NSString *, id> *> *root = ISHWorkspaceLauncherDeepMutableCopy(ISHWorkspaceLauncherShortcuts());
    NSMutableArray<NSDictionary<NSString *, id> *> *sourceLevel = ISHWorkspaceLauncherWalkToMutableLevel(root, sourcePath);
    if (sourceLevel == nil || sourceIndex >= sourceLevel.count)
        return;
    // Resolve the destination level BEFORE removing the source item. destinationPath's indices
    // describe the tree's state right now — e.g. "the group currently at index 2" — which can be
    // the very same array sourceIndex is being removed from (dropping onto a sibling group).
    // Removing first would shift every index after sourceIndex down by one, so looking up the
    // destination afterward could land on the wrong item (or past the end) whenever the
    // destination sits later in that shared array — which read as the shortcut just vanishing.
    NSMutableArray<NSDictionary<NSString *, id> *> *destinationLevel = ISHWorkspaceLauncherWalkToMutableLevel(root, destinationPath);
    if (destinationLevel == nil)
        return;

    NSDictionary<NSString *, id> *moved = sourceLevel[sourceIndex];
    [sourceLevel removeObjectAtIndex:sourceIndex];
    [destinationLevel insertObject:moved atIndex:MIN(destinationIndex, destinationLevel.count)];
    ISHWorkspaceSetLauncherShortcuts(root);
}

// The shortcut names (written by the user), the "‹ Back" row and the empty-list
// text follow Cmd+= / Cmd+- / Cmd+0. The + Add and Edit pills are the list's
// controls, deliberately muted beside it, and stay as they are; so do the
// folder and reorder glyphs.
@interface WorkspaceLauncherToolViewController () <WorkspaceTextScalable>
@end

@implementation WorkspaceLauncherToolViewController {
    // Outer scroll + vertical stack, matching every other applet in this file (see e.g. the
    // Monitor/Sessions/Storage tool view controllers): proven to position header/list/footer
    // controls correctly, unlike UITableView's tableHeaderView/tableFooterView self-sizing,
    // which placed the footer controls at the top instead of the bottom. The table view itself
    // is just one fixed-height arranged subview in that stack, sized to its own content — the
    // outer scroll view is what actually scrolls if the window can't show everything.
    UIScrollView *_scrollView;
    UIStackView *_contentStack;
    UITableView *_tableView;
    NSLayoutConstraint *_tableViewHeightConstraint;
    // Indices from the root shortcut list down to the group currently being displayed; empty
    // at the top level. Lets the applet drill into a group ("Remote Login") and show its
    // nested shortcuts in place, with a "‹ Back" row to return.
    NSMutableArray<NSNumber *> *_currentPath;
    // Whether the list is in native table-view editing mode (toggled by the pill button at the
    // bottom, not a separate sheet — see launcherEditToggleButton). Reordering and delete both
    // use UIKit's own table-view editing machinery rather than custom gesture code: three
    // attempts at a hand-rolled drag (UIStackView + transform, then + a floating snapshot, then
    // + gesture-recognizer tuning) all had reliability problems that were hard to diagnose
    // without being able to drive the touch interaction directly. UITableView's reordering is
    // Apple-maintained and used everywhere in iOS, so it sidesteps that whole bug class.
    BOOL _isEditing;
    // The current level's shortcuts, kept as the table's live data source; committed to
    // NSUserDefaults on every edit (see -deleteRowAtIndex:indexPath: and -moveRowAtIndexPath:).
    NSMutableArray<NSDictionary<NSString *, id> *> *_rowShortcuts;
    // Set right before a self-inflicted persist (delete/move) so the resulting shortcuts-changed
    // notification doesn't immediately undo the table's own animation with a redundant reload —
    // other open Launcher windows still react to the notification normally.
    BOOL _suppressNextReload;
}

static NSString *const ISHWorkspaceLauncherRowReuseIdentifier = @"launcher.row";

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Launcher", @"Launcher tool title");
    _currentPath = [NSMutableArray new];

    _scrollView = [UIScrollView new];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.toolContentView addSubview:_scrollView];

    _contentStack = [UIStackView new];
    _contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    _contentStack.axis = UILayoutConstraintAxisVertical;
    _contentStack.spacing = 8;
    [_scrollView addSubview:_contentStack];

    CGFloat inset = ISHWorkspaceUsesPhoneLayout() ? 12.0 : 16.0;
    [NSLayoutConstraint activateConstraints:@[
        [_scrollView.topAnchor constraintEqualToAnchor:self.toolContentView.topAnchor],
        [_scrollView.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor],
        [_scrollView.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor],
        [_scrollView.bottomAnchor constraintEqualToAnchor:self.toolContentView.bottomAnchor],
        [_contentStack.topAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.topAnchor constant:inset],
        [_contentStack.leadingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.leadingAnchor constant:inset],
        [_contentStack.trailingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.trailingAnchor constant:-inset],
        [_contentStack.bottomAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.bottomAnchor constant:-inset],
        [_contentStack.widthAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.widthAnchor constant:-(inset * 2.0)],
    ]];

    _tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    _tableView.translatesAutoresizingMaskIntoConstraints = NO;
    _tableView.dataSource = self;
    _tableView.delegate = self;
    _tableView.dragDelegate = self;
    _tableView.dropDelegate = self;
    // Modern drag & drop, not the classic canMoveRowAtIndexPath/moveRowAtIndexPath reorder: the
    // classic API can only reorder within one flat array, but dropping a row onto a group (to
    // nest it inside) or onto the "‹ Back" row (to move it out to the parent level) both need to
    // relocate an item between two different levels of the tree, which drag & drop's
    // per-drop-target delegate callbacks support and the classic API has no concept of.
    _tableView.dragInteractionEnabled = YES;
    _tableView.allowsSelectionDuringEditing = YES;
    _tableView.backgroundColor = UIColor.clearColor;
    _tableView.separatorInset = UIEdgeInsetsZero;
    // The outer _scrollView is the one that actually scrolls (matching every other applet in
    // this file); the table is sized to fit its own content exactly (see -updateTableViewHeight),
    // so it never needs to scroll on its own — this also avoids a repeat of the earlier bug
    // where an ancestor scroll view's pan gesture competed with a drag inside this list.
    _tableView.scrollEnabled = NO;
    _tableView.rowHeight = ISHWorkspaceLauncherRowHeight(self.workspaceTextScale);
    _tableView.separatorColor = [self launcherColorForKey:@"stroke" fallback:[UIColor colorWithWhite:0.5 alpha:0.35]];
    [_tableView registerClass:UITableViewCell.class forCellReuseIdentifier:ISHWorkspaceLauncherRowReuseIdentifier];
    _tableViewHeightConstraint = [_tableView.heightAnchor constraintEqualToConstant:_tableView.rowHeight];
    _tableViewHeightConstraint.active = YES;

    [self rebuildLauncherList];
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(launcherShortcutsDidChange)
                                               name:ISHWorkspaceLauncherShortcutsDidChangeNotification
                                             object:nil];
    // Re-assert the Launcher's placement when the app returns to the foreground. The Launcher is
    // otherwise the one window the activation transition can leave displaced; the Desktops applet
    // already self-corrects the same way via its own foreground observers.
    [NSNotificationCenter.defaultCenter addObserver:self
                                           selector:@selector(reassertLauncherPlacement)
                                               name:UIApplicationDidBecomeActiveNotification
                                             object:nil];
    if (@available(iOS 13.0, *)) {
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(reassertLauncherPlacement)
                                                   name:UISceneDidActivateNotification
                                                 object:nil];
    }
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)launcherShortcutsDidChange {
    if (_suppressNextReload) {
        _suppressNextReload = NO;
        return;
    }
    // A path can be invalidated by an edit made elsewhere (e.g. the group we're inside of was
    // just deleted from the root-menu Launcher popup) — clamp back to the nearest valid level.
    [self clampCurrentPathToValidLevel];
    [self rebuildLauncherList];
}

- (void)clampCurrentPathToValidLevel {
    while (_currentPath.count > 0) {
        NSArray<NSNumber *> *parentPath = [_currentPath subarrayWithRange:NSMakeRange(0, _currentPath.count - 1)];
        NSArray<NSDictionary<NSString *, id> *> *parentLevel = ISHWorkspaceLauncherArrayAtPath(parentPath);
        NSUInteger index = _currentPath.lastObject.unsignedIntegerValue;
        if (index < parentLevel.count && ISHWorkspaceShortcutIsGroup(parentLevel[index]))
            return;
        [_currentPath removeLastObject];
    }
}

- (void)reassertLauncherPlacement {
    // Deferred so it runs after the foreground layout pass settles, then restores the Launcher to
    // its persisted frame (like the dock) so it returns to exactly where the user left it.
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        typeof(self) strongSelf = weakSelf;
        [(id)strongSelf.workspaceHostViewController restoreLauncherWindowPlacement];
        // The persisted frame is saved only when the user moves or resizes the
        // window, so its size is from before any text-size change. Size the
        // window to the scaled rows again, keeping the place just restored.
        if (strongSelf != nil && fabs(strongSelf.workspaceTextScale - 1.0) > 0.001)
            [(id)strongSelf.workspaceHostViewController autosizeLauncherWindowForItemCount:strongSelf->_rowShortcuts.count
                                                                              showsBackRow:strongSelf->_currentPath.count > 0];
    });
}

// The size the window is autosized to for the level on screen, at the list's own
// text size. The Workspace's compaction pass shrinks the Launcher to this rather
// than to its preferred size, so the two cannot disagree.
- (CGSize)launcherContentSizeForDisplayedLevel {
    // No list has been built before -viewDidLoad; when it is, it opens at the root.
    if (_rowShortcuts == nil)
        return ISHWorkspaceLauncherContentSizeAtTextScale(ISHWorkspaceLauncherShortcuts().count, NO, self.workspaceTextScale);
    return ISHWorkspaceLauncherContentSizeAtTextScale(_rowShortcuts.count, _currentPath.count > 0, self.workspaceTextScale);
}

#pragma mark WorkspaceTextScalable

// The row height, the cells' font and the Back row are all decided where the
// list is built, so a rebuild is the whole of it -- and the rebuild autosizes
// the window, which is what keeps the last row on screen.
- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    if (_tableView == nil)
        return;
    _tableView.rowHeight = ISHWorkspaceLauncherRowHeight(self.workspaceTextScale);
    [self rebuildLauncherList];
}

- (UIColor *)launcherColorForKey:(NSString *)key fallback:(UIColor *)fallback {
    UIColor *color = self.workspaceTheme[key];
    return color != nil ? color : fallback;
}

#pragma mark WorkspaceStatefulTool

// Which group the list was drilled into. Cheap to carry and jarring to lose:
// a resumed Launcher that jumps back to the top level looks like it forgot
// where you were, because it has.
- (nullable NSDictionary<NSString *, id> *)workspaceToolStateForSaving {
    return _currentPath.count > 0 ? @{@"path": [_currentPath copy]} : nil;
}

- (void)workspaceRestoreToolState:(NSDictionary<NSString *, id> *)state {
    NSArray *path = [state[@"path"] isKindOfClass:NSArray.class] ? state[@"path"] : nil;
    if (path == nil)
        return;
    [_currentPath removeAllObjects];
    for (id index in path) {
        if ([index isKindOfClass:NSNumber.class])
            [_currentPath addObject:index];
    }
    // The shortcut list is editable and may have changed since the suspend, so
    // the saved indices are not assumed to still point anywhere -- this is the
    // same clamp the applet already uses when a group is deleted underneath it.
    [self clampCurrentPathToValidLevel];
    [self rebuildLauncherList];
}

- (void)rebuildLauncherList {
    for (UIView *view in [_contentStack.arrangedSubviews copy]) {
        [_contentStack removeArrangedSubview:view];
        [view removeFromSuperview];
    }

    if (_currentPath.count > 0)
        [_contentStack addArrangedSubview:[self launcherBackButton]];

    NSArray<NSDictionary<NSString *, id> *> *shortcuts = ISHWorkspaceLauncherArrayAtPath(_currentPath);
    _rowShortcuts = [shortcuts mutableCopy];

    if (shortcuts.count == 0) {
        UILabel *empty = [self workspaceThemeSecondaryLabelWithTextStyle:UIFontTextStyleFootnote monospaced:NO];
        empty.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleFootnote))];
        empty.numberOfLines = 0;
        empty.text = _currentPath.count > 0 ? NSLocalizedString(@"No shortcuts in this group yet.", @"Launcher empty state inside a group") : NSLocalizedString(@"No shortcuts yet.", @"Launcher empty state");
        [_contentStack addArrangedSubview:empty];
    } else {
        [_contentStack addArrangedSubview:_tableView];
    }
    [self updateTableViewHeight];

    [_tableView setEditing:_isEditing animated:NO];
    [_tableView reloadData];

    [_contentStack addArrangedSubview:[self launcherBottomControlsRow]];

    // Grow/shrink the window to match the currently displayed content.
    [(id)self.workspaceHostViewController autosizeLauncherWindowForItemCount:shortcuts.count showsBackRow:_currentPath.count > 0];
}

// The table has no natural intrinsic size, so its height in the stack is driven explicitly —
// exactly rowHeight * count, since it never scrolls internally (see -viewDidLoad).
- (void)updateTableViewHeight {
    _tableViewHeightConstraint.constant = _tableView.rowHeight * MAX(_rowShortcuts.count, (NSUInteger)1);
}

#pragma mark - UITableViewDataSource / UITableViewDelegate

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return (NSInteger)_rowShortcuts.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:ISHWorkspaceLauncherRowReuseIdentifier forIndexPath:indexPath];
    NSUInteger index = (NSUInteger)indexPath.row;
    NSDictionary<NSString *, id> *shortcut = index < _rowShortcuts.count ? _rowShortcuts[index] : nil;
    BOOL isGroup = ISHWorkspaceShortcutIsGroup(shortcut);
    NSString *command = shortcut[@"command"];
    NSString *shortcutName = shortcut[@"name"];
    NSString *name = shortcutName.length > 0 ? shortcutName : (command.length > 0 ? command : NSLocalizedString(@"Terminal", @"launcher shortcut name fallback"));

    cell.backgroundColor = UIColor.clearColor;
    cell.textLabel.text = name;
    // Set on every dequeue, from the unscaled size: a reused cell carries the
    // font of whatever row it last showed, at whatever scale that was.
    cell.textLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleSubheadline))
                                            weight:UIFontWeightMedium];
    cell.textLabel.textColor = [self launcherColorForKey:@"primary" fallback:UIColor.darkTextColor];
    cell.accessoryType = (isGroup && !_isEditing) ? UITableViewCellAccessoryDisclosureIndicator : UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    // A folder icon marks groups regardless of editing state — the trailing disclosure chevron
    // above is a group-only cue too, but it's replaced by the reorder handle while editing
    // (exactly when you're most likely dragging something and need to see which rows are valid
    // "drop into" targets), so groups need a cue that survives into edit mode.
    cell.imageView.image = isGroup
        ? [[UIImage systemImageNamed:@"folder.fill"] imageByApplyingSymbolConfiguration:[UIImageSymbolConfiguration configurationWithPointSize:15 weight:UIImageSymbolWeightMedium]]
        : nil;
    cell.imageView.tintColor = [self launcherColorForKey:@"accent" fallback:UIColor.systemBlueColor];
    // A visible "grab here to move" cue: drag-and-drop (unlike the classic reorder control) has
    // no dedicated handle of its own — any part of the row is draggable — so without this, edit
    // mode gives no hint that rows can be reordered at all.
    cell.editingAccessoryView = _isEditing ? [self launcherReorderHintView] : nil;
    return cell;
}

- (UIView *)launcherReorderHintView {
    UIImageView *icon = [[UIImageView alloc] initWithImage:[[UIImage systemImageNamed:@"line.3.horizontal"]
        imageByApplyingSymbolConfiguration:[UIImageSymbolConfiguration configurationWithPointSize:15 weight:UIImageSymbolWeightSemibold]]];
    icon.tintColor = [self launcherColorForKey:@"secondary" fallback:UIColor.secondaryLabelColor];
    icon.contentMode = UIViewContentModeCenter;
    icon.frame = CGRectMake(0, 0, 28, 28);
    return icon;
}

// A short tap always drills into a group — in edit mode too, since that's the only way to reach
// (and drag things into/out of) what's inside it. Renaming/deleting a group now lives behind a
// long-press context menu instead (see -tableView:contextMenuConfigurationForRowAtIndexPath:).
// A leaf row keeps the old split: short tap edits while editing, runs otherwise.
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSUInteger index = (NSUInteger)indexPath.row;
    if (index >= _rowShortcuts.count)
        return;
    NSDictionary<NSString *, id> *shortcut = _rowShortcuts[index];
    if (ISHWorkspaceShortcutIsGroup(shortcut)) {
        // Drilling in leaves editing state exactly as it was — forcing it on turned out to be
        // more surprising than helpful: it's not obvious you're now in edit mode.
        [_currentPath addObject:@(index)];
        [self rebuildLauncherList];
        return;
    }
    if (_isEditing) {
        [(id)self.workspaceHostViewController presentEditLauncherShortcutAtPath:_currentPath index:index];
        return;
    }
    [(id)self.workspaceHostViewController runLauncherShortcutWithCommand:shortcut[@"command"] title:shortcut[@"name"]];
}

// Long-press (while editing) reveals the rename/delete dialog via a native context menu — this
// coexists cleanly with the table's own drag interaction on the same rows (UIKit disambiguates
// hold-still-for-a-menu vs. hold-then-move-to-drag internally), unlike a second custom gesture
// recognizer would, which is exactly the class of bug the reorder feature went through earlier.
- (UIContextMenuConfiguration *)tableView:(UITableView *)tableView contextMenuConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath point:(CGPoint)point {
    if (!_isEditing)
        return nil;
    NSUInteger index = (NSUInteger)indexPath.row;
    if (index >= _rowShortcuts.count)
        return nil;
    BOOL isGroup = ISHWorkspaceShortcutIsGroup(_rowShortcuts[index]);
    NSArray<NSNumber *> *path = [_currentPath copy];
    __weak typeof(self) weakSelf = self;
    return [UIContextMenuConfiguration configurationWithIdentifier:nil
                                                    previewProvider:nil
                                                     actionProvider:^UIMenu *(NSArray<UIMenuElement *> *suggestedActions) {
        UIAction *editAction = [UIAction actionWithTitle:isGroup ? NSLocalizedString(@"Edit Group…", @"launcher context menu action") : NSLocalizedString(@"Edit Shortcut…", @"launcher context menu action")
                                                    image:[UIImage systemImageNamed:@"pencil"]
                                               identifier:nil
                                                  handler:^(__unused UIAction *action) {
            [(id)weakSelf.workspaceHostViewController presentEditLauncherShortcutAtPath:path index:index];
        }];
        if (!isGroup)
            return [UIMenu menuWithTitle:@"" children:@[editAction]];
        // A group can be added to without drilling into it first — the destination path is the
        // group's own path (path + its index), not the level it's sitting at.
        NSArray<NSNumber *> *groupPath = [path arrayByAddingObject:@(index)];
        UIAction *addAction = [UIAction actionWithTitle:NSLocalizedString(@"Add…", @"launcher context menu action")
                                                   image:[UIImage systemImageNamed:@"plus"]
                                              identifier:nil
                                                 handler:^(__unused UIAction *action) {
            [(id)weakSelf.workspaceHostViewController presentAddLauncherOptionsFromView:weakSelf.view path:groupPath];
        }];
        return [UIMenu menuWithTitle:@"" children:@[addAction, editAction]];
    }];
}

- (BOOL)tableView:(UITableView *)tableView canEditRowAtIndexPath:(NSIndexPath *)indexPath {
    return YES;
}

- (UITableViewCellEditingStyle)tableView:(UITableView *)tableView editingStyleForRowAtIndexPath:(NSIndexPath *)indexPath {
    return UITableViewCellEditingStyleDelete;
}

- (void)tableView:(UITableView *)tableView commitEditingStyle:(UITableViewCellEditingStyle)editingStyle forRowAtIndexPath:(NSIndexPath *)indexPath {
    if (editingStyle != UITableViewCellEditingStyleDelete)
        return;
    NSUInteger index = (NSUInteger)indexPath.row;
    if (index >= _rowShortcuts.count)
        return;
    NSDictionary<NSString *, id> *shortcut = _rowShortcuts[index];
    NSArray<NSDictionary<NSString *, id> *> *children = ISHWorkspaceShortcutChildren(shortcut);
    if (children.count == 0) {
        [self deleteRowAtIndex:index indexPath:indexPath];
        return;
    }
    UIAlertController *confirm =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Delete Group?", @"alert title")
                                            message:[NSString stringWithFormat:children.count == 1
                                                         ? NSLocalizedString(@"This deletes \"%@\" and %lu item inside it.", @"delete launcher group message: group name, one item")
                                                         : NSLocalizedString(@"This deletes \"%@\" and %lu items inside it.", @"delete launcher group message: group name, item count"),
                                                     shortcut[@"name"], (unsigned long)children.count]
                                     preferredStyle:UIAlertControllerStyleAlert];
    [confirm addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Delete", @"alert button")
                                                style:UIAlertActionStyleDestructive
                                              handler:^(__unused UIAlertAction *action) {
        [self deleteRowAtIndex:index indexPath:indexPath];
    }]];
    [confirm addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:confirm animated:YES completion:nil];
}

- (void)deleteRowAtIndex:(NSUInteger)index indexPath:(NSIndexPath *)indexPath {
    if (index >= _rowShortcuts.count)
        return;
    [_rowShortcuts removeObjectAtIndex:index];

    _suppressNextReload = YES;
    NSArray<NSNumber *> *path = [_currentPath copy];
    ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
        if (index < level.count)
            [level removeObjectAtIndex:index];
    });

    if (_rowShortcuts.count == 0) {
        // Nothing left to show in the table — swap it for the empty-state label via a full
        // rebuild rather than animating a delete down to zero rows.
        [self rebuildLauncherList];
        return;
    }
    [_tableView deleteRowsAtIndexPaths:@[indexPath] withRowAnimation:UITableViewRowAnimationFade];
    [self updateTableViewHeight];
    [UIView animateWithDuration:0.25 animations:^{
        [self.view layoutIfNeeded];
    }];
    [(id)self.workspaceHostViewController autosizeLauncherWindowForItemCount:_rowShortcuts.count showsBackRow:_currentPath.count > 0];
}

#pragma mark - UITableViewDragDelegate / UITableViewDropDelegate

// Drag is a local, in-process reorder/move — the item provider's content never leaves the app
// (or even gets read back out via pasteboard), so an empty placeholder is enough; the real
// payload is `localObject`, resolved synchronously against _rowShortcuts at drop time.
- (NSArray<UIDragItem *> *)tableView:(UITableView *)tableView itemsForBeginningDragSession:(id<UIDragSession>)session atIndexPath:(NSIndexPath *)indexPath {
    if (!_isEditing)
        return @[];
    NSUInteger index = (NSUInteger)indexPath.row;
    if (index >= _rowShortcuts.count)
        return @[];
    UIDragItem *item = [[UIDragItem alloc] initWithItemProvider:[NSItemProvider new]];
    item.localObject = @(index);
    return @[item];
}

- (BOOL)tableView:(UITableView *)tableView canHandleDropSession:(id<UIDropSession>)session {
    return _isEditing && session.localDragSession != nil;
}

// Dropping exactly onto a group row nests the dragged item inside it; dropping between rows
// (including between two groups) is a plain reorder — matching how Files treats dropping onto
// vs. between folder icons.
- (UITableViewDropProposal *)tableView:(UITableView *)tableView dropSessionDidUpdate:(id<UIDropSession>)session
                   withDestinationIndexPath:(NSIndexPath *)destinationIndexPath {
    if (destinationIndexPath == nil || (NSUInteger)destinationIndexPath.row >= _rowShortcuts.count)
        return [[UITableViewDropProposal alloc] initWithDropOperation:UIDropOperationMove intent:UITableViewDropIntentInsertAtDestinationIndexPath];
    BOOL destinationIsGroup = ISHWorkspaceShortcutIsGroup(_rowShortcuts[(NSUInteger)destinationIndexPath.row]);
    UITableViewDropIntent intent = destinationIsGroup ? UITableViewDropIntentInsertIntoDestinationIndexPath
                                                       : UITableViewDropIntentInsertAtDestinationIndexPath;
    return [[UITableViewDropProposal alloc] initWithDropOperation:UIDropOperationMove intent:intent];
}

- (void)tableView:(UITableView *)tableView performDropWithCoordinator:(id<UITableViewDropCoordinator>)coordinator {
    id<UITableViewDropItem> item = coordinator.items.firstObject;
    NSIndexPath *sourceIndexPath = item.sourceIndexPath;
    NSNumber *sourceIndexNumber = [item.dragItem.localObject isKindOfClass:NSNumber.class] ? item.dragItem.localObject : nil;
    if (sourceIndexPath == nil || sourceIndexNumber == nil)
        return;
    NSUInteger from = sourceIndexNumber.unsignedIntegerValue;
    if (from >= _rowShortcuts.count)
        return;

    // No destination is a drop past the last row: the move goes to the end,
    // and the row move below needs that end as an index path of its own.
    NSIndexPath *destinationIndexPath = coordinator.destinationIndexPath;
    NSUInteger to = destinationIndexPath != nil ? (NSUInteger)destinationIndexPath.row : _rowShortcuts.count - 1;
    BOOL droppedPastTheEnd = destinationIndexPath == nil;
    if (droppedPastTheEnd)
        destinationIndexPath = [NSIndexPath indexPathForRow:(NSInteger)to inSection:sourceIndexPath.section];
    // Past the end is never "into" the last row, even when that row is a group.
    BOOL destinationIsGroup = !droppedPastTheEnd && to != from && to < _rowShortcuts.count
        && ISHWorkspaceShortcutIsGroup(_rowShortcuts[to]);

    if (destinationIsGroup) {
        [self moveShortcutAtIndex:from intoGroupAtIndex:to];
    } else if (to != from) {
        [self reorderShortcutFromIndex:from toIndex:to];
        [tableView moveRowAtIndexPath:sourceIndexPath toIndexPath:destinationIndexPath];
    }
    [coordinator dropItem:item.dragItem toRowAtIndexPath:destinationIndexPath];
}

- (void)reorderShortcutFromIndex:(NSUInteger)from toIndex:(NSUInteger)to {
    NSDictionary<NSString *, id> *moved = _rowShortcuts[from];
    [_rowShortcuts removeObjectAtIndex:from];
    [_rowShortcuts insertObject:moved atIndex:to];

    _suppressNextReload = YES;
    NSArray<NSNumber *> *path = [_currentPath copy];
    NSArray<NSDictionary<NSString *, id> *> *newOrder = [_rowShortcuts copy];
    ISHWorkspaceLauncherMutateAtPath(path, ^(NSMutableArray<NSDictionary<NSString *, id> *> *level) {
        [level removeAllObjects];
        [level addObjectsFromArray:newOrder];
    });
}

// Nests the shortcut at `sourceIndex` into the group at `groupIndex`, both at the current level.
// Removed from the visible table immediately (with a full local-array-driven rebuild, since the
// destination group's own row count isn't visible from here — it's a sibling, not expanded).
- (void)moveShortcutAtIndex:(NSUInteger)sourceIndex intoGroupAtIndex:(NSUInteger)groupIndex {
    NSArray<NSNumber *> *path = [_currentPath copy];
    NSArray<NSNumber *> *groupPath = [path arrayByAddingObject:@(groupIndex)];
    _suppressNextReload = YES;
    ISHWorkspaceLauncherMoveShortcut(path, sourceIndex, groupPath, NSUIntegerMax);
    [_rowShortcuts removeObjectAtIndex:sourceIndex];
    [self rebuildLauncherList];
}

#pragma mark - Header / footer controls

- (UIButton *)launcherBackButton {
    UIButton *back = [UIButton buttonWithType:UIButtonTypeSystem];
    back.translatesAutoresizingMaskIntoConstraints = NO;
    UIColor *primary = [self launcherColorForKey:@"primary" fallback:UIColor.darkTextColor];
    [back setTitle:NSLocalizedString(@"‹ Back", @"Launcher back button") forState:UIControlStateNormal];
    [back setTitleColor:primary forState:UIControlStateNormal];
    back.titleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceToolScaledFontSize(self, ISHWorkspaceThemeFontSize(UIFontTextStyleSubheadline))
                                             weight:UIFontWeightSemibold];
    back.contentHorizontalAlignment = UIControlContentHorizontalAlignmentCenter;
    CGFloat minHeight = ISHWorkspaceLauncherBackRowHeight(self.workspaceTextScale);
    [back.heightAnchor constraintGreaterThanOrEqualToConstant:minHeight].active = YES;
    [back addTarget:self action:@selector(backButtonTapped:) forControlEvents:UIControlEventTouchUpInside];
    if (_isEditing) {
        // While editing, the Back row doubles as a drop target: dragging an item onto it moves
        // that item out to the parent level. This is the only way to "un-nest" something, since
        // a group's parent level isn't itself visible while drilled into the group — the row
        // list only ever shows one level of the tree at a time.
        back.layer.borderWidth = 1;
        back.layer.cornerRadius = 12;
        back.layer.borderColor = [self launcherColorForKey:@"stroke" fallback:[UIColor colorWithWhite:0.5 alpha:0.35]].CGColor;
        [back addInteraction:[[UIDropInteraction alloc] initWithDelegate:self]];
    }
    return back;
}

#pragma mark - UIDropInteractionDelegate (the "‹ Back" row, as a drop-to-un-nest target)

- (BOOL)dropInteraction:(UIDropInteraction *)interaction canHandleSession:(id<UIDropSession>)session {
    return _isEditing && _currentPath.count > 0 && session.localDragSession != nil;
}

- (UIDropProposal *)dropInteraction:(UIDropInteraction *)interaction sessionDidUpdate:(id<UIDropSession>)session {
    return [[UIDropProposal alloc] initWithDropOperation:UIDropOperationMove];
}

- (void)dropInteraction:(UIDropInteraction *)interaction sessionDidEnter:(id<UIDropSession>)session {
    interaction.view.backgroundColor = [[self launcherColorForKey:@"accent" fallback:UIColor.systemBlueColor] colorWithAlphaComponent:0.2];
}

- (void)dropInteraction:(UIDropInteraction *)interaction sessionDidExit:(id<UIDropSession>)session {
    interaction.view.backgroundColor = UIColor.clearColor;
}

- (void)dropInteraction:(UIDropInteraction *)interaction performDrop:(id<UIDropSession>)session {
    interaction.view.backgroundColor = UIColor.clearColor;
    if (_currentPath.count == 0)
        return;
    UIDragItem *dragItem = session.items.firstObject;
    NSNumber *sourceIndexNumber = [dragItem.localObject isKindOfClass:NSNumber.class] ? dragItem.localObject : nil;
    if (sourceIndexNumber == nil)
        return;
    NSUInteger sourceIndex = sourceIndexNumber.unsignedIntegerValue;
    if (sourceIndex >= _rowShortcuts.count)
        return;

    NSArray<NSNumber *> *sourcePath = [_currentPath copy];
    NSArray<NSNumber *> *parentPath = [_currentPath subarrayWithRange:NSMakeRange(0, _currentPath.count - 1)];
    NSUInteger groupIndexInParent = _currentPath.lastObject.unsignedIntegerValue;

    _suppressNextReload = YES;
    // Insert right after the group we're currently inside of, at the parent level — keeps the
    // moved item spatially close to where it came from rather than appending far away.
    ISHWorkspaceLauncherMoveShortcut(sourcePath, sourceIndex, parentPath, groupIndexInParent + 1);
    [_rowShortcuts removeObjectAtIndex:sourceIndex];
    [self rebuildLauncherList];
}

// Footer row: an Add ("+") button alongside the Edit/Done toggle, both unbordered/muted (vs.
// the accessory-styled shortcut rows above) so they read as controls, not launchable items.
- (UIView *)launcherBottomControlsRow {
    UIStackView *row = [UIStackView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 8;
    row.layoutMarginsRelativeArrangement = YES;
    row.layoutMargins = UIEdgeInsetsMake(4, 8, 4, 8);
    row.distribution = UIStackViewDistributionFillEqually;
    [row addArrangedSubview:[self launcherAddButton]];
    [row addArrangedSubview:[self launcherEditToggleButton]];
    return row;
}

// Opens the same Add Shortcut/Group/Built-in sheet the popup-menu "Edit Shortcuts…" flow uses,
// scoped to whatever level (root or a drilled-into group) is currently displayed.
- (UIButton *)launcherAddButton {
    UIButton *add = [UIButton buttonWithType:UIButtonTypeSystem];
    add.translatesAutoresizingMaskIntoConstraints = NO;
    UIColor *secondary = [self launcherColorForKey:@"secondary" fallback:UIColor.secondaryLabelColor];
    [add setTitle:NSLocalizedString(@"+ Add", @"Launcher add button") forState:UIControlStateNormal];
    [add setTitleColor:secondary forState:UIControlStateNormal];
    add.titleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceThemeFontSize(UIFontTextStyleFootnote) weight:UIFontWeightMedium];
    add.backgroundColor = [[self launcherColorForKey:@"cardAlt" fallback:[UIColor colorWithWhite:0.5 alpha:0.12]] colorWithAlphaComponent:0.25];
    add.layer.cornerRadius = 10;
    CGFloat height = ISHWorkspaceUsesPhoneLayout() ? 26.0 : 28.0;
    [add.heightAnchor constraintEqualToConstant:height].active = YES;
    [add addTarget:self action:@selector(addButtonTapped:) forControlEvents:UIControlEventTouchUpInside];
    return add;
}

- (void)addButtonTapped:(UIButton *)sender {
    [(id)self.workspaceHostViewController presentAddLauncherOptionsFromView:sender path:_currentPath];
}

// The Edit/Done pill: deliberately unbordered and muted (vs. the shortcut rows above it) so it
// reads as a mode toggle, not another launchable item. This is the sole entry point into
// editing — no separate "Edit Shortcuts" sheet in the applet anymore.
- (UIButton *)launcherEditToggleButton {
    UIButton *toggle = [UIButton buttonWithType:UIButtonTypeSystem];
    toggle.translatesAutoresizingMaskIntoConstraints = NO;
    UIColor *secondary = [self launcherColorForKey:@"secondary" fallback:UIColor.secondaryLabelColor];
    [toggle setTitle:_isEditing ? NSLocalizedString(@"Done", @"Launcher edit toggle button") : NSLocalizedString(@"Edit", @"Launcher edit toggle button") forState:UIControlStateNormal];
    [toggle setTitleColor:secondary forState:UIControlStateNormal];
    toggle.titleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceThemeFontSize(UIFontTextStyleFootnote) weight:UIFontWeightMedium];
    toggle.backgroundColor = [[self launcherColorForKey:@"cardAlt" fallback:[UIColor colorWithWhite:0.5 alpha:0.12]] colorWithAlphaComponent:0.25];
    toggle.layer.cornerRadius = 10;
    CGFloat height = ISHWorkspaceUsesPhoneLayout() ? 26.0 : 28.0;
    [toggle.heightAnchor constraintEqualToConstant:height].active = YES;
    [toggle addTarget:self action:@selector(editToggleTapped:) forControlEvents:UIControlEventTouchUpInside];
    return toggle;
}

- (void)editToggleTapped:(UIButton *)sender {
    _isEditing = !_isEditing;
    [self rebuildLauncherList];
}

- (void)backButtonTapped:(UIButton *)sender {
    if (_currentPath.count == 0)
        return;
    [_currentPath removeLastObject];
    [self rebuildLauncherList];
}

@end
