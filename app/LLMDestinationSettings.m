//
//  LLMDestinationSettings.m
//  AOK-Workstation
//
//  Where the LLM client sends its requests: the list of saved destinations,
//  the editor for one, and the searchable model picker.
//

#import "AboutViewController.h"
#import "AppDelegate.h"
#import "CurrentRoot.h"
#import "AppGroup.h"
#import "UserPreferences.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "MarkdownRenderer.h"
#import "LLMChatInternal.h"
#import "LLMChatMCP.h"
#import "LLMChatAgent.h"
#import "LLMChatSkills.h"
#if __has_include("libiSH_AOKApp-Swift.h")
#import "libiSH_AOKApp-Swift.h" // AOKFoundationModelsBridge (Swift, iOS 26+ FoundationModels wrapper)
#endif
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include "kernel/init.h" // run_guest_command_capture (guest-shell tool)

#pragma mark - Choose Model

// Every model the server lists, with a search field (each word must appear in
// the model's id or the server's name for it) and, when the server marks any
// as free, as OpenRouter does, an All/Free switch. It replaced an action sheet
// that stopped at 80 of OpenRouter's 460-odd and could not be searched.
// The switch is in the title and again as the search bar's scope buttons: a
// search in progress hides the navigation bar, title and all, and the switch
// has to stay in view or a search under Free finds nothing for no visible
// reason.
@interface LLMModelPickerViewController : UITableViewController <UISearchResultsUpdating, UISearchBarDelegate, UISearchControllerDelegate>
- (instancetype)initWithModels:(NSArray<NSDictionary<NSString *, id> *> *)models
                       current:(NSString *)current
                      endpoint:(NSString *)endpoint
                        chosen:(void (^)(NSString *model))chosen;
@end

@implementation LLMModelPickerViewController {
    NSArray<NSDictionary<NSString *, id> *> *_models;
    NSArray<NSDictionary<NSString *, id> *> *_shown;
    NSString *_current;
    NSString *_endpoint;
    void (^_chosen)(NSString *);
    UISearchController *_search;
    UISegmentedControl *_scope; // nil when the server marks nothing free
    NSUInteger _freeCount;
    BOOL _scrolledToCurrent;
    BOOL _leaveWhenSearchCloses;
}

- (instancetype)initWithModels:(NSArray<NSDictionary<NSString *, id> *> *)models
                       current:(NSString *)current
                      endpoint:(NSString *)endpoint
                        chosen:(void (^)(NSString *model))chosen {
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        _models = [models copy];
        _shown = _models;
        _current = [current copy] ?: @"";
        _endpoint = [endpoint copy] ?: @"";
        _chosen = [chosen copy];
        _freeCount = ISHLLMCountFreeModelEntries(_models);
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Choose Model", @"action sheet title");
    _search = [[UISearchController alloc] initWithSearchResultsController:nil];
    _search.searchResultsUpdater = self;
    _search.delegate = self;
    _search.obscuresBackgroundDuringPresentation = NO;
    _search.searchBar.placeholder = NSLocalizedString(@"Search Models", @"Choose Model: the search field's placeholder");
    _search.searchBar.autocapitalizationType = UITextAutocapitalizationTypeNone;
    _search.searchBar.autocorrectionType = UITextAutocorrectionTypeNo;
    _search.searchBar.spellCheckingType = UITextSpellCheckingTypeNo;
    self.navigationItem.searchController = _search;
    self.navigationItem.hidesSearchBarWhenScrolling = NO;
    self.definesPresentationContext = YES;
    if (_freeCount > 0) {
        NSArray<NSString *> *titles = @[
            [NSString stringWithFormat:NSLocalizedString(@"All (%lu)", @"Choose Model: shows every model; %lu is how many"), (unsigned long) _models.count],
            [NSString stringWithFormat:NSLocalizedString(@"Free (%lu)", @"Choose Model: shows only the models the server says are free; %lu is how many"), (unsigned long) _freeCount],
        ];
        _scope = [[UISegmentedControl alloc] initWithItems:titles];
        _scope.selectedSegmentIndex = 0;
        [_scope addTarget:self action:@selector(scopeSwitched) forControlEvents:UIControlEventValueChanged];
        self.navigationItem.titleView = _scope;
        _search.searchBar.scopeButtonTitles = titles;
        _search.searchBar.selectedScopeButtonIndex = 0;
        _search.searchBar.delegate = self;
    }
}

- (void)scopeSwitched {
    _search.searchBar.selectedScopeButtonIndex = _scope.selectedSegmentIndex;
    [self refilter];
}

- (void)searchBar:(__unused UISearchBar *)searchBar selectedScopeButtonIndexDidChange:(NSInteger)selectedScope {
    _scope.selectedSegmentIndex = selectedScope;
    [self refilter];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (_scrolledToCurrent)
        return;
    _scrolledToCurrent = YES;
    NSUInteger row = [_shown indexOfObjectPassingTest:^BOOL(NSDictionary<NSString *, id> *entry, __unused NSUInteger index, __unused BOOL *stop) {
        return [entry[kISHLLMModelEntryID] isEqualToString:self->_current];
    }];
    if (row != NSNotFound) {
        [self.tableView layoutIfNeeded];
        [self.tableView scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:(NSInteger) row inSection:0]
                              atScrollPosition:UITableViewScrollPositionMiddle
                                      animated:NO];
    }
}

- (void)refilter {
    NSArray<NSDictionary<NSString *, id> *> *shown = ISHLLMFilterModelEntries(_models, _search.searchBar.text, _scope != nil && _scope.selectedSegmentIndex == 1);
    if ([shown isEqualToArray:_shown])
        return;
    _shown = shown;
    [self.tableView reloadData];
    // A new set of matches starts at the top, where the count is.
    [self.tableView setContentOffset:CGPointMake(0, -self.tableView.adjustedContentInset.top) animated:NO];
}

- (void)updateSearchResultsForSearchController:(__unused UISearchController *)searchController {
    [self refilter];
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(__unused NSInteger)section {
    return (NSInteger) _shown.count;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(__unused NSInteger)section {
    if (_shown.count == _models.count)
        return [NSString stringWithFormat:NSLocalizedString(@"%lu models returned by %@", @"choose model message; %@ is the server endpoint"), (unsigned long) _models.count, _endpoint];
    return [NSString stringWithFormat:NSLocalizedString(@"%lu of %lu models", @"Choose Model: how many models match the search, of how many the server lists"), (unsigned long) _shown.count, (unsigned long) _models.count];
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"Model"];
    if (cell == nil) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"Model"];
        cell.textLabel.numberOfLines = 0;
        cell.detailTextLabel.numberOfLines = 0;
        cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
    }
    NSDictionary<NSString *, id> *entry = _shown[(NSUInteger) indexPath.row];
    NSString *identifier = entry[kISHLLMModelEntryID];
    NSString *name = entry[kISHLLMModelEntryName];
    NSString *detail = name;
    // Marked free unless the id or the name already says so, as OpenRouter's
    // ":free" ids and "(free)" names do.
    if ([entry[kISHLLMModelEntryFree] boolValue] &&
        [identifier rangeOfString:@"free" options:NSCaseInsensitiveSearch].location == NSNotFound &&
        [name ?: @"" rangeOfString:@"free" options:NSCaseInsensitiveSearch].location == NSNotFound) {
        NSString *free = NSLocalizedString(@"Free", @"Choose Model: marks a model the server says is free");
        detail = name.length > 0 ? [NSString stringWithFormat:@"%@ · %@", name, free] : free;
    }
    cell.textLabel.text = identifier;
    cell.detailTextLabel.text = detail;
    BOOL current = [identifier isEqualToString:_current];
    cell.accessoryType = current ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
    cell.accessibilityTraits = current ? UIAccessibilityTraitSelected : UIAccessibilityTraitNone;
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSString *model = _shown[(NSUInteger) indexPath.row][kISHLLMModelEntryID];
    if (_chosen != nil)
        _chosen(model);
    // Going back while the search is still closing does nothing: the model was
    // chosen, but the list stayed on screen. So close the search first, and
    // leave once it has gone.
    if (_search.isActive) {
        _leaveWhenSearchCloses = YES;
        _search.active = NO;
        return;
    }
    [self leave];
}

- (void)didDismissSearchController:(__unused UISearchController *)searchController {
    if (!_leaveWhenSearchCloses)
        return;
    _leaveWhenSearchCloses = NO;
    [self leave];
}

- (void)leave {
    UINavigationController *navigation = self.navigationController;
    if (navigation.viewControllers.firstObject == self)
        [navigation.presentingViewController dismissViewControllerAnimated:YES completion:nil];
    else
        [navigation popViewControllerAnimated:YES];
}

@end

#pragma mark - Destination list and editor

// Edits ONE saved destination, active or not. Writes go through
// ISHLLMSaveDestination, which re-activates the entry if it is the selected
// one, so editing the destination you are chatting with takes effect at once.
typedef NS_ENUM(NSInteger, ISHLLMDestinationEditorRow) {
    ISHLLMDestinationEditorRowName,
    ISHLLMDestinationEditorRowPreset,
    ISHLLMDestinationEditorRowServerURL,
    ISHLLMDestinationEditorRowModel,
    ISHLLMDestinationEditorRowAPIKey,
    ISHLLMDestinationEditorRowCount,
};

@implementation LLMDestinationEditorViewController

- (instancetype)init {
    return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Destination", @"destination editor screen title");
}

// Section 1: what can be asked of the server itself.
typedef NS_ENUM(NSInteger, ISHLLMDestinationActionRow) {
    ISHLLMDestinationActionRowChooseModel,
    ISHLLMDestinationActionRowTest,
    ISHLLMDestinationActionRowCount,
};

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void) tableView;
    return 2;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void) tableView;
    return section == 0 ? (NSInteger) ISHLLMDestinationEditorRowCount : (NSInteger) ISHLLMDestinationActionRowCount;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void) tableView;
    if (section == 0)
        return NSLocalizedString(@"A preset fills in the provider, server URL and model; each stays editable. The API key is kept in the Keychain.", @"destination editor footer");
    return NSLocalizedString(@"Choose Model lists the models the server offers. Test Connection sends it a one-line request.", @"destination editor footer");
}

// At the text size of the Workspace window this page is in; see
// WorkspaceTextScaledPage. Anywhere else the rows are left as they are.
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [self unscaledTableView:tableView cellForRowAtIndexPath:indexPath];
    ISHWorkspaceScaleTableViewCell(cell, ISHWorkspaceTextScaleForViewController(self));
    return cell;
}

- (void)workspaceTextScaleDidChange {
    ISHWorkspaceRescaleTableView(self.tableView, ISHWorkspaceTextScaleForViewController(self));
}

- (UITableViewCell *)unscaledTableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    if (indexPath.section == 1) {
        cell.textLabel.text = indexPath.row == ISHLLMDestinationActionRowChooseModel ? NSLocalizedString(@"Choose Model…", @"destination editor row") : NSLocalizedString(@"Test Connection", @"destination editor row");
        cell.textLabel.textColor = self.view.tintColor;
        cell.accessoryType = UITableViewCellAccessoryNone;
        return cell;
    }
    switch ((ISHLLMDestinationEditorRow) indexPath.row) {
        case ISHLLMDestinationEditorRowName:
            cell.textLabel.text = NSLocalizedString(@"Name", @"destination editor row");
            cell.detailTextLabel.text = ISHLLMDestinationDisplayName(self.destination);
            break;
        case ISHLLMDestinationEditorRowPreset:
            cell.textLabel.text = NSLocalizedString(@"Provider", @"destination editor row");
            cell.detailTextLabel.text = ISHLLMStringValue(self.destination, kISHLLMDestinationProvider);
            break;
        case ISHLLMDestinationEditorRowServerURL:
            cell.textLabel.text = NSLocalizedString(@"Server URL", @"destination editor row");
            cell.detailTextLabel.text = ISHLLMStringValue(self.destination, kISHLLMDestinationURL);
            break;
        case ISHLLMDestinationEditorRowModel:
            cell.textLabel.text = NSLocalizedString(@"Model", @"destination editor row");
            cell.detailTextLabel.text = ISHLLMStringValue(self.destination, kISHLLMDestinationModel);
            break;
        case ISHLLMDestinationEditorRowAPIKey:
            cell.textLabel.text = NSLocalizedString(@"API Key", @"destination editor row");
            cell.detailTextLabel.text = ISHLLMStringValue(self.destination, kISHLLMDestinationAPIKey).length > 0 ? NSLocalizedString(@"Set", @"destination editor API key state") : NSLocalizedString(@"Not set", @"destination editor API key state");
            break;
        case ISHLLMDestinationEditorRowCount:
            break;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == 1) {
        if (indexPath.row == ISHLLMDestinationActionRowChooseModel)
            [self chooseModel];
        else
            [self testConnection];
        return;
    }
    if (indexPath.row == ISHLLMDestinationEditorRowPreset) {
        [self pickPresetFromView:[tableView cellForRowAtIndexPath:indexPath]];
        return;
    }
    NSString *field = nil;
    NSString *title = nil;
    switch ((ISHLLMDestinationEditorRow) indexPath.row) {
        case ISHLLMDestinationEditorRowName: field = kISHLLMDestinationName; title = NSLocalizedString(@"Name", @"alert title, edit destination name"); break;
        case ISHLLMDestinationEditorRowServerURL: field = kISHLLMDestinationURL; title = NSLocalizedString(@"Server URL", @"alert title, edit server URL"); break;
        case ISHLLMDestinationEditorRowModel: field = kISHLLMDestinationModel; title = NSLocalizedString(@"Model", @"alert title, edit model"); break;
        case ISHLLMDestinationEditorRowAPIKey: field = kISHLLMDestinationAPIKey; title = NSLocalizedString(@"API Key", @"alert title, edit API key"); break;
        default: return;
    }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:nil preferredStyle:UIAlertControllerStyleAlert];
    NSString *current = ISHLLMStringValue(self.destination, field);
    BOOL secure = [field isEqualToString:kISHLLMDestinationAPIKey];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.text = current;
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
        textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
        textField.autocorrectionType = UITextAutocorrectionTypeNo;
        textField.spellCheckingType = UITextSpellCheckingTypeNo;
        textField.secureTextEntry = secure;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        NSMutableDictionary<NSString *, NSString *> *updated = [self.destination mutableCopy];
        updated[field] = alert.textFields.firstObject.text ?: @"";
        [self commitDestination:updated];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)pickPresetFromView:(UIView *)sourceView {
    ISHActionSheet *alert = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Provider", @"action sheet title") message:NSLocalizedString(@"Fills in the server URL and a default model.", @"provider preset action sheet message")];
    for (NSDictionary<NSString *, NSString *> *preset in ISHLLMProviderPresets()) {
        [alert addActionWithTitle:preset[@"name"] style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
            NSMutableDictionary<NSString *, NSString *> *updated = [self.destination mutableCopy];
            NSString *previousProvider = ISHLLMStringValue(updated, kISHLLMDestinationProvider);
            updated[kISHLLMDestinationProvider] = preset[@"name"] ?: @"Custom";
            updated[kISHLLMDestinationURL] = preset[@"url"] ?: @"";
            if (preset[@"model"].length > 0)
                updated[kISHLLMDestinationModel] = preset[@"model"];
            // A destination still carrying its provider as its name follows the
            // new provider; a name the user chose is kept.
            NSString *name = ISHLLMStringValue(updated, kISHLLMDestinationName);
            if (name.length == 0 || [name isEqualToString:previousProvider])
                updated[kISHLLMDestinationName] = updated[kISHLLMDestinationProvider];
            [self commitDestination:updated];
        }];
    }
    [alert addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [alert presentFromViewController:self source:sourceView];
}

- (void)commitDestination:(NSDictionary<NSString *, NSString *> *)destination {
    self.destination = destination;
    ISHLLMSaveDestination(destination);
    [self.tableView reloadData];
    if (self.destinationSaved != nil)
        self.destinationSaved();
}

// Both requests go to this destination, not the one selected elsewhere:
// built inside its scope, and sent from a background thread in it too.
- (void)inDestination:(dispatch_block_t)block {
    ISHLLMRunWithDestination(self.destination, block);
}

- (void)inBackgroundDestination:(dispatch_block_t)block {
    NSDictionary<NSString *, NSString *> *destination = self.destination;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        ISHLLMRunWithDestination(destination, block);
    });
}

- (void)showResult:(NSString *)message title:(NSString *)title {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)chooseModel {
    [self inDestination:^{
        if (ISHLLMCurrentBackend() == AOKLLMBackendAppleFoundationModels) {
            [self showResult:[NSString stringWithFormat:NSLocalizedString(@"The on-device model is the system's own.\n%@", @"alert message; %@ is an availability message"), ISHLLMAppleFoundationModelsUnavailableMessage()] title:@"Apple Foundation Models"];
            return;
        }
        NSURL *url = [NSURL URLWithString:ISHLLMModelsEndpoint()];
        if (url == nil) {
            [self showResult:NSLocalizedString(@"Invalid models URL.", @"alert message") title:NSLocalizedString(@"Model Query Failed", @"alert title")];
            return;
        }
        NSString *apiKey = ISHLLMCurrentAPIKey();
        NSString *endpoint = ISHLLMModelsEndpoint();
        void (^present)(NSData *, NSInteger, NSError *) = ^(NSData *data, NSInteger statusCode, NSError *error) {
            __block NSArray<NSDictionary<NSString *, id> *> *models = nil;
            [self inDestination:^{
                models = ISHLLMModelEntriesFromResponseData(data);
            }];
            [self presentModelPicker:models statusCode:statusCode error:error endpoint:endpoint];
        };
        if ([url.scheme.lowercaseString isEqualToString:@"http"]) {
            [self inBackgroundDestination:^{
                NSInteger statusCode = 0;
                NSError *error = nil;
                NSData *data = ISHLLMDirectHTTPGet(url, apiKey, &statusCode, &error);
                dispatch_async(dispatch_get_main_queue(), ^{
                    present(data, statusCode, error);
                });
            }];
            return;
        }
        NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
        ISHLLMApplyAuthHeaders(request, apiKey);
        [[NSURLSession.sharedSession dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            NSHTTPURLResponse *http = [response isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *) response : nil;
            dispatch_async(dispatch_get_main_queue(), ^{
                present(data, http.statusCode, error);
            });
        }] resume];
    }];
}

- (void)presentModelPicker:(NSArray<NSDictionary<NSString *, id> *> *)models statusCode:(NSInteger)statusCode error:(NSError *)error
                  endpoint:(NSString *)endpoint {
    if (error != nil) {
        [self showResult:error.localizedDescription title:NSLocalizedString(@"Model Query Failed", @"alert title")];
        return;
    }
    if (models.count == 0) {
        [self showResult:statusCode > 0 ? [NSString stringWithFormat:NSLocalizedString(@"No models found. HTTP %ld", @"alert message"), (long) statusCode] : NSLocalizedString(@"No models found.", @"alert message") title:NSLocalizedString(@"Model Query Failed", @"alert title")];
        return;
    }
    NSString *current = ISHLLMStringValue(self.destination, kISHLLMDestinationModel);
    LLMModelPickerViewController *picker = [[LLMModelPickerViewController alloc] initWithModels:models current:current endpoint:endpoint chosen:^(NSString *model) {
        NSMutableDictionary<NSString *, NSString *> *updated = [self.destination mutableCopy];
        updated[kISHLLMDestinationModel] = model;
        [self commitDestination:updated];
    }];
    if (self.navigationController != nil) {
        [self.navigationController pushViewController:picker animated:YES];
        return;
    }
    UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:picker];
    ISHConfigureLLMSettingsNavigationController(navigation);
    [self presentViewController:navigation animated:YES completion:nil];
}

- (void)testConnection {
    [self inDestination:^{
        if (ISHLLMCurrentBackend() == AOKLLMBackendAppleFoundationModels) {
            [self showResult:ISHLLMAppleFoundationModelsUnavailableMessage() title:@"Apple Foundation Models"];
            return;
        }
        NSString *model = [ISHLLMCurrentModel() stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSURL *url = ISHLLMProbeURL();
        if (model.length == 0 || url == nil) {
            [self showResult:NSLocalizedString(@"Set a valid server URL and model first.", @"alert message") title:NSLocalizedString(@"Test Failed", @"alert title")];
            return;
        }
        NSString *apiKey = ISHLLMCurrentAPIKey();
        if (ISHLLMProviderRequiresAPIKey() && apiKey.length == 0) {
            [self showResult:ISHLLMMissingAPIKeyMessage() title:NSLocalizedString(@"Test Failed", @"alert title")];
            return;
        }
        NSData *bodyData = [NSJSONSerialization dataWithJSONObject:ISHLLMProbeBody(model, @"Reply with exactly: ok", 8) options:0 error:nil];
        void (^report)(NSData *, NSInteger, NSError *) = ^(NSData *data, NSInteger statusCode, NSError *error) {
            if (error != nil) {
                [self showResult:error.localizedDescription title:NSLocalizedString(@"Test Failed", @"alert title")];
                return;
            }
            NSString *raw = data.length > 0 ? ([[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"") : @"";
            [self showResult:[NSString stringWithFormat:@"HTTP %ld\n%@", (long) statusCode, raw.length > 240 ? [raw substringToIndex:240] : raw]
                       title:statusCode >= 200 && statusCode < 300 ? NSLocalizedString(@"Connection OK", @"alert title") : NSLocalizedString(@"Test Failed", @"alert title")];
        };
        if ([url.scheme.lowercaseString isEqualToString:@"http"]) {
            [self inBackgroundDestination:^{
                NSInteger statusCode = 0;
                NSError *error = nil;
                NSData *data = ISHLLMDirectHTTPPost(url, bodyData, apiKey, &statusCode, &error);
                dispatch_async(dispatch_get_main_queue(), ^{
                    report(data, statusCode, error);
                });
            }];
            return;
        }
        NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
        request.HTTPMethod = @"POST";
        [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        ISHLLMApplyAuthHeaders(request, apiKey);
        request.HTTPBody = bodyData;
        [[NSURLSession.sharedSession dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            NSHTTPURLResponse *http = [response isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *) response : nil;
            dispatch_async(dispatch_get_main_queue(), ^{
                report(data, http.statusCode, error);
            });
        }] resume];
    }];
}

@end

@implementation LLMDestinationListViewController {
    NSArray<NSDictionary<NSString *, NSString *> *> *_destinations;
}

- (instancetype)init {
    return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Destinations", @"destination list screen title");
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemAdd
                                                                                           target:self
                                                                                           action:@selector(addDestination:)];
    self.navigationItem.rightBarButtonItem.accessibilityLabel = NSLocalizedString(@"Add Destination", @"Accessibility label for the add button");
    self.navigationItem.rightBarButtonItem.accessibilityHint = NSLocalizedString(@"Adds a new chat destination.", @"Accessibility hint for the add button");
    [self reload];
}

// Presented modally from the chat and pushed from LLM Settings; only the
// modal presentation needs its own dismiss control.
- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (self.navigationController.viewControllers.firstObject == self && self.navigationItem.leftBarButtonItem == nil) {
        self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                                                              target:self
                                                                                              action:@selector(done:)];
        self.navigationItem.leftBarButtonItem.accessibilityHint = NSLocalizedString(@"Dismisses the destinations list.", @"Accessibility hint for the Done button");
    }
    [self reload];
}

- (void)reload {
    _destinations = ISHLLMDestinations();
    [self.tableView reloadData];
}

- (void)done:(id)sender {
    (void) sender;
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)notifyChanged {
    if (self.destinationsChanged != nil)
        self.destinationsChanged();
}

- (void)addDestination:(id)sender {
    ISHActionSheet *alert = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Add Destination", @"action sheet title") message:NSLocalizedString(@"Start from a provider preset.", @"add destination action sheet message")];
    for (NSDictionary<NSString *, NSString *> *preset in ISHLLMProviderPresets()) {
        [alert addActionWithTitle:preset[@"name"] style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
            NSDictionary<NSString *, NSString *> *destination = @{
                kISHLLMDestinationID: NSUUID.UUID.UUIDString,
                kISHLLMDestinationName: preset[@"name"] ?: @"Destination",
                kISHLLMDestinationProvider: preset[@"name"] ?: @"Custom",
                kISHLLMDestinationURL: preset[@"url"] ?: @"",
                kISHLLMDestinationModel: preset[@"model"] ?: @"",
                kISHLLMDestinationAPIKey: @"",
            };
            ISHLLMSaveDestination(destination);
            [self reload];
            [self notifyChanged];
            [self editDestination:destination]; // straight into the editor for the key
        }];
    }
    [alert addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet button") style:UIAlertActionStyleCancel handler:nil];
    [alert presentFromViewController:self source:sender];
}

- (void)editDestination:(NSDictionary<NSString *, NSString *> *)destination {
    LLMDestinationEditorViewController *editor = [LLMDestinationEditorViewController new];
    editor.destination = destination;
    __weak typeof(self) weakSelf = self;
    editor.destinationSaved = ^{
        typeof(self) self = weakSelf;
        if (self == nil)
            return;
        [self reload];
        [self notifyChanged];
    };
    [self.navigationController pushViewController:editor animated:YES];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void) tableView;
    (void) section;
    return _destinations.count;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void) tableView;
    (void) section;
    return NSLocalizedString(@"Tap a destination to chat with it; tap the arrow to edit it. The selected destination is what the chat, Test Connection and Query Models all use. Swipe to duplicate or delete.", @"destination list footer");
}

// At the text size of the Workspace window this page is in; see
// WorkspaceTextScaledPage. Anywhere else the rows are left as they are.
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [self unscaledTableView:tableView cellForRowAtIndexPath:indexPath];
    ISHWorkspaceScaleTableViewCell(cell, ISHWorkspaceTextScaleForViewController(self));
    return cell;
}

- (void)workspaceTextScaleDidChange {
    ISHWorkspaceRescaleTableView(self.tableView, ISHWorkspaceTextScaleForViewController(self));
}

- (UITableViewCell *)unscaledTableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    NSDictionary<NSString *, NSString *> *destination = _destinations[indexPath.row];
    cell.textLabel.text = ISHLLMDestinationDisplayName(destination);
    cell.detailTextLabel.text = ISHLLMDestinationSubtitle(destination);
    if (@available(iOS 13.0, *))
        cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
    BOOL isActive = [ISHLLMStringValue(destination, kISHLLMDestinationID) isEqualToString:ISHLLMStringValue(ISHLLMActiveDestination(), kISHLLMDestinationID)];
    cell.accessoryType = UITableViewCellAccessoryDetailDisclosureButton;
    if (isActive) {
        cell.imageView.image = [UIImage systemImageNamed:@"checkmark.circle.fill"];
    } else {
        // Keeps the titles aligned whether or not the row is the selected one.
        cell.imageView.image = [UIImage systemImageNamed:@"circle"];
        if (@available(iOS 13.0, *))
            cell.imageView.tintColor = UIColor.tertiaryLabelColor;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    ISHLLMActivateDestination(_destinations[indexPath.row]);
    [self reload];
    [self notifyChanged];
}

- (void)tableView:(UITableView *)tableView accessoryButtonTappedForRowWithIndexPath:(NSIndexPath *)indexPath {
    (void) tableView;
    [self editDestination:_destinations[indexPath.row]];
}

- (UISwipeActionsConfiguration *)tableView:(UITableView *)tableView trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    (void) tableView;
    NSDictionary<NSString *, NSString *> *destination = _destinations[indexPath.row];
    NSString *destinationID = ISHLLMStringValue(destination, kISHLLMDestinationID);
    UIContextualAction *deleteAction = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive
                                                                              title:NSLocalizedString(@"Delete", @"swipe action, delete destination")
                                                                            handler:^(__unused UIContextualAction *action, __unused UIView *sourceView, void (^completion)(BOOL)) {
        BOOL deleted = ISHLLMDeleteDestinationWithID(destinationID);
        completion(deleted);
        if (!deleted) {
            [self presentMessage:NSLocalizedString(@"The last destination can't be deleted. Edit it, or add another one first.", @"alert message")];
            return;
        }
        [self reload];
        [self notifyChanged];
    }];
    // Duplicating is the cheap way to have the same server twice with two
    // models, which is the common multi-destination setup for a local server.
    UIContextualAction *duplicateAction = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleNormal
                                                                                 title:NSLocalizedString(@"Duplicate", @"swipe action, duplicate destination")
                                                                               handler:^(__unused UIContextualAction *action, __unused UIView *sourceView, void (^completion)(BOOL)) {
        NSMutableDictionary<NSString *, NSString *> *copy = [destination mutableCopy];
        copy[kISHLLMDestinationID] = NSUUID.UUID.UUIDString;
        copy[kISHLLMDestinationName] = [ISHLLMDestinationDisplayName(destination) stringByAppendingString:@" copy"];
        ISHLLMSaveDestination(copy);
        completion(YES);
        [self reload];
        [self notifyChanged];
    }];
    return [UISwipeActionsConfiguration configurationWithActions:@[deleteAction, duplicateAction]];
}

- (void)presentMessage:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:nil message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
