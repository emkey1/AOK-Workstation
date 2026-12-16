//
//  ToolbarKeysViewController.m
//  AOK-Workstation
//
//  Settings > Keyboard Toolbar (#609): the accessory bar's keys, arranged
//  by hand.
//

#import "AboutViewController.h"
#import "AppDelegate.h"
#import "CurrentRoot.h"
#import "AppGroup.h"
#import "Diagnostics.h"
#import "UserPreferences.h"
#import "iOSFS.h"
#import "UIApplication+OpenURL.h"
#import "NSObject+SaneKVO.h"
#import "SceneDelegate.h"
#import "Terminal.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "MarkdownRenderer.h"
#import "LLMChatInternal.h"
#import "LicencesViewController.h"
#import "TipJarViewController.h"
#if __has_include("libiSH_AOKApp-Swift.h")
#import "libiSH_AOKApp-Swift.h" // AOKFoundationModelsBridge (Swift, iOS 26+ FoundationModels wrapper)
#endif
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <copyfile.h>
#include <fts.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <errno.h>
#include "kernel/init.h" // run_guest_command_capture (guest-shell tool)
#import "AboutPages.h"

#pragma mark - Keyboard Toolbar (#609)

// The extra-keys bar's keys, arranged by hand. One section per place on the bar
// (ISHToolbarKeyGroupLeft, ISHToolbarKeyGroupCenter), always in editing mode so a
// key drags within and between them and deletes with the usual control; a third
// section holds Add Key and Reset. Every change is saved at once, and the bar
// follows it live (-[TerminalViewController _applyToolbarKeys]).
@implementation ISHToolbarKeysViewController {
    NSMutableArray<NSMutableArray<NSDictionary *> *> *_groups;   // left, center
}

static const NSInteger ISHToolbarKeysActionsSection = 2;

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self != nil)
        self.title = NSLocalizedString(@"Keyboard Toolbar", @"Keyboard toolbar settings title");
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    ISHSizeTableSectionTitlesOnMac(self.tableView);
    [self _load];
    self.tableView.allowsSelectionDuringEditing = YES;
    [self setEditing:YES animated:NO];
}

- (void)_load {
    NSDictionary<NSString *, NSArray *> *layout = ISHToolbarKeysCurrentLayout();
    _groups = [NSMutableArray array];
    for (NSString *group in @[ISHToolbarKeyGroupLeft, ISHToolbarKeyGroupCenter])
        [_groups addObject:[layout[group] mutableCopy] ?: [NSMutableArray array]];
}

- (void)_save {
    UserPreferences.shared.toolbarKeys = @{
        ISHToolbarKeyGroupLeft: [_groups[0] copy],
        ISHToolbarKeyGroupCenter: [_groups[1] copy],
    };
}

- (BOOL)_isKeySection:(NSInteger)section {
    return section == 0 || section == 1;
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 3;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return [self _isKeySection:section] ? (NSInteger) _groups[section].count : 2;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == 0)
        return NSLocalizedString(@"Left", @"Keyboard toolbar settings section header");
    if (section == 1)
        return NSLocalizedString(@"Center", @"Keyboard toolbar settings section header");
    return nil;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 0)
        return NSLocalizedString(@"From the bar's left edge.", @"Keyboard toolbar Left section footer");
    if (section == 1)
        return NSLocalizedString(@"Centered on the bar. On an iPhone held upright, a key set to hide on a narrow bar is left off.", @"Keyboard toolbar Center section footer");
    return NSLocalizedString(@"A custom key types its text as written. \\e is Escape, \\t Tab, \\n Return, and \\xHH any "
           @"character up to 7F -- \\x03 is Control-C. \\\\ is a backslash. With Control on, a key of one "
           @"character sends that character's control code.\n\n"
           @"Settings, Files, Paste and the other buttons at the bar's right end stay where they are.", @"Keyboard toolbar settings footer; keep the escape sequences unchanged");
}

- (NSString *)_symbolForItem:(NSDictionary *)item {
    NSString *builtin = item[ISHToolbarKeyBuiltin];
    return builtin != nil ? ISHToolbarBuiltinKeySymbol(builtin) : item[ISHToolbarKeyTitle];
}

- (NSString *)_nameForItem:(NSDictionary *)item {
    NSString *builtin = item[ISHToolbarKeyBuiltin];
    return builtin != nil ? ISHToolbarBuiltinKeyName(builtin)
                          : [NSString stringWithFormat:NSLocalizedString(@"Types %@", @"Keyboard toolbar custom key description; %@ is the text it sends"), item[ISHToolbarKeySends]];
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell;
    if ([self _isKeySection:indexPath.section]) {
        NSDictionary *item = _groups[indexPath.section][indexPath.row];
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
        cell.textLabel.text = [NSString stringWithFormat:@"%@    %@", [self _symbolForItem:item],
                               item[ISHToolbarKeyBuiltin] != nil ? [self _nameForItem:item] : @""];
        BOOL narrow = [item[ISHToolbarKeyNarrow] boolValue];
        NSMutableArray<NSString *> *detail = [NSMutableArray array];
        if (item[ISHToolbarKeyBuiltin] == nil)
            [detail addObject:[self _nameForItem:item]];
        if (!narrow)
            [detail addObject:NSLocalizedString(@"Hidden on a narrow bar", @"Keyboard toolbar key detail")];
        cell.detailTextLabel.text = [detail componentsJoinedByString:@" \u00b7 "];
        cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
        cell.editingAccessoryType = UITableViewCellAccessoryDetailButton;
        NSString *spokenName = item[ISHToolbarKeyBuiltin] != nil ? [self _nameForItem:item]
                                              : [NSString stringWithFormat:@"%@, %@", item[ISHToolbarKeyTitle],
                                                 [self _nameForItem:item]];
        cell.accessibilityLabel = narrow ? spokenName
            : [NSString stringWithFormat:NSLocalizedString(@"%@, hidden on a narrow bar", @"Keyboard toolbar key accessibility label; %@ is the key name"), spokenName];
    } else {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
        if (indexPath.row == 0) {
            cell.textLabel.text = NSLocalizedString(@"Add Key\u2026", @"Keyboard toolbar settings row");
            cell.textLabel.textColor = self.view.tintColor;
        } else {
            cell.textLabel.text = NSLocalizedString(@"Reset to Default", @"Keyboard toolbar settings row");
            cell.textLabel.textColor = UIColor.systemRedColor;
        }
        cell.accessibilityTraits |= UIAccessibilityTraitButton;
    }
    ISHWorkspaceScaleTableViewCell(cell, ISHWorkspaceTextScaleForViewController(self));
    return cell;
}

- (void)workspaceTextScaleDidChange {
    ISHWorkspaceRescaleTableView(self.tableView, ISHWorkspaceTextScaleForViewController(self));
}

- (BOOL)tableView:(UITableView *)tableView canEditRowAtIndexPath:(NSIndexPath *)indexPath {
    return [self _isKeySection:indexPath.section];
}

- (BOOL)tableView:(UITableView *)tableView canMoveRowAtIndexPath:(NSIndexPath *)indexPath {
    return [self _isKeySection:indexPath.section];
}

- (UITableViewCellEditingStyle)tableView:(UITableView *)tableView editingStyleForRowAtIndexPath:(NSIndexPath *)indexPath {
    return [self _isKeySection:indexPath.section] ? UITableViewCellEditingStyleDelete : UITableViewCellEditingStyleNone;
}

- (BOOL)tableView:(UITableView *)tableView shouldIndentWhileEditingRowAtIndexPath:(NSIndexPath *)indexPath {
    return [self _isKeySection:indexPath.section];
}

// A key goes anywhere in Left or Center, and never among the action rows.
- (NSIndexPath *)tableView:(UITableView *)tableView
    targetIndexPathForMoveFromRowAtIndexPath:(NSIndexPath *)source
                         toProposedIndexPath:(NSIndexPath *)proposed {
    if ([self _isKeySection:proposed.section])
        return proposed;
    NSInteger last = (NSInteger) _groups[1].count - (source.section == 1 ? 1 : 0);
    return [NSIndexPath indexPathForRow:MAX(last, 0) inSection:1];
}

- (void)tableView:(UITableView *)tableView moveRowAtIndexPath:(NSIndexPath *)source toIndexPath:(NSIndexPath *)destination {
    NSDictionary *item = _groups[source.section][source.row];
    [_groups[source.section] removeObjectAtIndex:source.row];
    [_groups[destination.section] insertObject:item atIndex:destination.row];
    [self _save];
}

- (void)tableView:(UITableView *)tableView commitEditingStyle:(UITableViewCellEditingStyle)editingStyle forRowAtIndexPath:(NSIndexPath *)indexPath {
    if (editingStyle != UITableViewCellEditingStyleDelete || ![self _isKeySection:indexPath.section])
        return;
    [_groups[indexPath.section] removeObjectAtIndex:indexPath.row];
    [self _save];
    [tableView deleteRowsAtIndexPaths:@[indexPath] withRowAnimation:UITableViewRowAnimationAutomatic];
}

- (void)tableView:(UITableView *)tableView accessoryButtonTappedForRowWithIndexPath:(NSIndexPath *)indexPath {
    [self tableView:tableView didSelectRowAtIndexPath:indexPath];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView cellForRowAtIndexPath:indexPath];
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == ISHToolbarKeysActionsSection) {
        if (indexPath.row == 0)
            [self _showAddKeyMenuFrom:cell];
        else
            [self _confirmResetFrom:cell];
        return;
    }
    [self _showOptionsForKeyAt:indexPath from:cell];
}

- (void)_showOptionsForKeyAt:(NSIndexPath *)indexPath from:(UIView *)source {
    NSDictionary *item = _groups[indexPath.section][indexPath.row];
    BOOL narrow = [item[ISHToolbarKeyNarrow] boolValue];
    UIAlertController *sheet =
        [UIAlertController alertControllerWithTitle:[self _symbolForItem:item]
                                            message:[self _nameForItem:item]
                                     preferredStyle:UIAlertControllerStyleActionSheet];
    if (item[ISHToolbarKeyBuiltin] == nil) {
        [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Edit\u2026", @"Keyboard toolbar key action") style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            [self _editCustomKey:item completion:^(NSDictionary *edited) {
                self->_groups[indexPath.section][indexPath.row] = edited;
                [self _save];
                [self.tableView reloadRowsAtIndexPaths:@[indexPath] withRowAnimation:UITableViewRowAnimationNone];
            }];
        }]];
    }
    NSString *toggle = narrow ? NSLocalizedString(@"Hide on a Narrow Bar", @"Keyboard toolbar key action") : NSLocalizedString(@"Show on a Narrow Bar", @"Keyboard toolbar key action");
    [sheet addAction:[UIAlertAction actionWithTitle:toggle style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        NSMutableDictionary *changed = [item mutableCopy];
        changed[ISHToolbarKeyNarrow] = @(!narrow);
        self->_groups[indexPath.section][indexPath.row] = changed;
        [self _save];
        [self.tableView reloadRowsAtIndexPaths:@[indexPath] withRowAnimation:UITableViewRowAnimationNone];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button") style:UIAlertActionStyleCancel handler:nil]];
    [self anchorPopoverForAlertController:sheet toSource:source];
    [self presentViewController:sheet animated:YES completion:nil];
}

// Built-in keys not on the bar, then a custom one. A key comes back to the place
// it had by default: the left for Tab, Control, Escape and the arrows, the centre
// for the rest and for custom keys.
- (void)_showAddKeyMenuFrom:(UIView *)source {
    NSMutableSet<NSString *> *present = [NSMutableSet set];
    for (NSArray *group in _groups)
        for (NSDictionary *item in group)
            if (item[ISHToolbarKeyBuiltin] != nil)
                [present addObject:item[ISHToolbarKeyBuiltin]];
    NSSet *leftKeys = [NSSet setWithArray:@[@"tab", @"ctrl", @"esc", @"arrows"]];
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Add Key", @"Keyboard toolbar Add Key sheet title")
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    for (NSString *key in ISHToolbarBuiltinKeyIDs()) {
        if ([present containsObject:key])
            continue;
        NSString *title = [NSString stringWithFormat:@"%@  %@", ISHToolbarBuiltinKeySymbol(key), ISHToolbarBuiltinKeyName(key)];
        [sheet addAction:[UIAlertAction actionWithTitle:title style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            NSInteger section = [leftKeys containsObject:key] ? 0 : 1;
            [self _appendItem:@{ISHToolbarKeyBuiltin: key, ISHToolbarKeyNarrow: @YES} toSection:section];
        }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Custom Key\u2026", @"Keyboard toolbar Add Key option") style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        [self _editCustomKey:nil completion:^(NSDictionary *created) {
            [self _appendItem:created toSection:1];
        }];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Action sheet button") style:UIAlertActionStyleCancel handler:nil]];
    [self anchorPopoverForAlertController:sheet toSource:source];
    [self presentViewController:sheet animated:YES completion:nil];
}

- (void)_appendItem:(NSDictionary *)item toSection:(NSInteger)section {
    [_groups[section] addObject:item];
    [self _save];
    NSIndexPath *path = [NSIndexPath indexPathForRow:(NSInteger) _groups[section].count - 1 inSection:section];
    [self.tableView insertRowsAtIndexPaths:@[path] withRowAnimation:UITableViewRowAnimationAutomatic];
}

- (void)_editCustomKey:(NSDictionary *)item completion:(void (^)(NSDictionary *))completion {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:item == nil ? NSLocalizedString(@"Custom Key", @"Custom key editor title") : NSLocalizedString(@"Edit Key", @"Custom key editor title")
                                            message:NSLocalizedString(@"What the key shows, and the text it types. "
                                                    @"\\e Escape, \\t Tab, \\n Return, \\xHH a character.", @"Custom key editor message; keep the escape sequences unchanged")
                                     preferredStyle:UIAlertControllerStyleAlert];
    for (int i = 0; i < 2; i++) {
        [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
            field.autocapitalizationType = UITextAutocapitalizationTypeNone;
            field.autocorrectionType = UITextAutocorrectionTypeNo;
            field.spellCheckingType = UITextSpellCheckingTypeNo;
            field.smartQuotesType = UITextSmartQuotesTypeNo;
            field.smartDashesType = UITextSmartDashesTypeNo;
            field.clearButtonMode = UITextFieldViewModeWhileEditing;
            if (i == 0) {
                field.placeholder = NSLocalizedString(@"Shows, e.g. ~", @"Custom key editor: label field placeholder");
                field.text = item[ISHToolbarKeyTitle];
                field.accessibilityLabel = NSLocalizedString(@"What the key shows", @"Custom key editor: label field");
            } else {
                field.placeholder = NSLocalizedString(@"Types, e.g. ls -la\\n", @"Custom key editor: text field placeholder");
                field.text = item[ISHToolbarKeySends];
                field.accessibilityLabel = NSLocalizedString(@"What the key types", @"Custom key editor: text field");
            }
        }];
    }
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"Alert button") style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        NSString *title = [alert.textFields[0].text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSString *sends = alert.textFields[1].text ?: @"";
        if (title.length == 0 || sends.length == 0)
            return;   // nothing to show or nothing to type: not a key
        completion(@{ISHToolbarKeyTitle: title, ISHToolbarKeySends: sends,
                     ISHToolbarKeyNarrow: item[ISHToolbarKeyNarrow] ?: @YES});
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)_confirmResetFrom:(UIView *)source {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Reset the Toolbar?", @"Reset keyboard toolbar alert title")
                                            message:NSLocalizedString(@"Tab, Control, Escape and the arrows at the left, and - . / : ! | "
                                                    @"in the center, as the toolbar came. Custom keys are removed.", @"Reset keyboard toolbar alert message")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Reset", @"Reset keyboard toolbar alert button") style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        UserPreferences.shared.toolbarKeys = nil;
        [self _load];
        [self.tableView reloadData];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
