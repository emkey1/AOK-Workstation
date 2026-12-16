//
//  MotePadFileBrowser.m
//  AOK-Workstation
//
//  MotePad's Open and Save As browser.
//

#import "MotePadFileBrowser.h"
#import "MotePadDocumentStore.h"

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
