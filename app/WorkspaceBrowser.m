//
//  WorkspaceBrowser.m
//  AOK-Workstation
//
//  The Browser applet: tabs, bookmarks, pinned tabs, and the guest's files over aokfile:.
//

#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import "GuestFileBridge.h"
#import "UIApplication+OpenURL.h"
#import "UIViewController+Extras.h"
#import "WorkspaceInternal.h"

// Doubled for 557 (4 / 6 / 10 / 18 tabs at under 4 / 4 / 8 / 16 GB, from
// 2 / 3 / 5 / 9): the maintainer's testing found the browser far lighter on
// RAM than this limit had assumed.
static NSUInteger ISHWorkspaceBrowserMaximumTabCount(void) {
    NSUInteger marketedGB = ISHWorkspacePhysicalMemoryMarketedGB();
    if (marketedGB < 4)
        return 4;
    return 2 * (3 + ((marketedGB - 4) / 2));
}

static NSString *const ISHWorkspaceBrowserHomePreferenceKey = @"ISHWorkspaceBrowserHome";
static NSString *const ISHWorkspaceBrowserBookmarksDefaultsKey = @"ISHWorkspaceBrowserBookmarks";

static const uint64_t ISHWorkspaceOneGB = 1000ull * 1000ull * 1000ull;

static NSString *ISHWorkspaceBrowserDefaultAddress(void) {
    return @"https://duckduckgo.com/";
}

static NSString *ISHWorkspaceBrowserHomeAddress(void) {
    NSString *stored = [NSUserDefaults.standardUserDefaults stringForKey:ISHWorkspaceBrowserHomePreferenceKey];
    NSString *trimmed = [stored stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    return trimmed.length > 0 ? trimmed : ISHWorkspaceBrowserDefaultAddress();
}

static void ISHWorkspaceSetBrowserHomeAddress(NSString *address) {
    NSString *trimmed = [[address ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] copy];
    if (trimmed.length == 0 || [trimmed isEqualToString:ISHWorkspaceBrowserDefaultAddress()]) {
        [NSUserDefaults.standardUserDefaults removeObjectForKey:ISHWorkspaceBrowserHomePreferenceKey];
        return;
    }
    [NSUserDefaults.standardUserDefaults setObject:trimmed forKey:ISHWorkspaceBrowserHomePreferenceKey];
}

static NSArray<NSDictionary<NSString *, NSString *> *> *ISHWorkspaceBrowserBookmarkRecords(void) {
    NSArray *records = [NSUserDefaults.standardUserDefaults arrayForKey:ISHWorkspaceBrowserBookmarksDefaultsKey];
    return [records isKindOfClass:NSArray.class] ? records : @[];
}

static void ISHWorkspaceSetBrowserBookmarkRecords(NSArray<NSDictionary<NSString *, NSString *> *> *records) {
    [NSUserDefaults.standardUserDefaults setObject:records forKey:ISHWorkspaceBrowserBookmarksDefaultsKey];
}

static NSInteger ISHWorkspaceBrowserBookmarkIndexForURL(NSString *urlString) {
    NSArray<NSDictionary<NSString *, NSString *> *> *records = ISHWorkspaceBrowserBookmarkRecords();
    for (NSUInteger index = 0; index < records.count; index++) {
        if ([records[index][@"url"] isEqualToString:urlString])
            return (NSInteger)index;
    }
    return NSNotFound;
}

static BOOL ISHWorkspaceBrowserIsBookmarked(NSString *urlString) {
    return urlString.length > 0 && ISHWorkspaceBrowserBookmarkIndexForURL(urlString) != NSNotFound;
}

static void ISHWorkspaceAddBrowserBookmark(NSString *title, NSString *urlString) {
    if (urlString.length == 0 || ISHWorkspaceBrowserIsBookmarked(urlString))
        return;
    NSMutableArray<NSDictionary<NSString *, NSString *> *> *records = [ISHWorkspaceBrowserBookmarkRecords() mutableCopy];
    [records addObject:@{@"title": title.length > 0 ? title : urlString, @"url": urlString}];
    ISHWorkspaceSetBrowserBookmarkRecords(records);
}

static void ISHWorkspaceRemoveBrowserBookmarkForURL(NSString *urlString) {
    NSInteger index = ISHWorkspaceBrowserBookmarkIndexForURL(urlString);
    if (index == NSNotFound)
        return;
    NSMutableArray<NSDictionary<NSString *, NSString *> *> *records = [ISHWorkspaceBrowserBookmarkRecords() mutableCopy];
    [records removeObjectAtIndex:(NSUInteger)index];
    ISHWorkspaceSetBrowserBookmarkRecords(records);
}

// Pinned tabs are keyed by tab *position* (stringified index), not by URL: pinning tab 3 to
// Gmail means "whenever a new tab lands in slot 3, load Gmail" — it does not retroactively touch
// a tab already open in that slot, and unpinning just removes the record so new tabs there fall
// back to the normal home address.
static NSString *const ISHWorkspaceBrowserPinnedTabsDefaultsKey = @"ISHWorkspaceBrowserPinnedTabs";

static NSDictionary<NSString *, NSDictionary<NSString *, NSString *> *> *ISHWorkspaceBrowserPinnedTabRecords(void) {
    NSDictionary *records = [NSUserDefaults.standardUserDefaults dictionaryForKey:ISHWorkspaceBrowserPinnedTabsDefaultsKey];
    return [records isKindOfClass:NSDictionary.class] ? records : @{};
}

static void ISHWorkspaceSetBrowserPinnedTabRecords(NSDictionary<NSString *, NSDictionary<NSString *, NSString *> *> *records) {
    [NSUserDefaults.standardUserDefaults setObject:records forKey:ISHWorkspaceBrowserPinnedTabsDefaultsKey];
}

static NSDictionary<NSString *, NSString *> *ISHWorkspaceBrowserPinnedTabRecordForIndex(NSInteger index) {
    NSDictionary *record = ISHWorkspaceBrowserPinnedTabRecords()[[NSString stringWithFormat:@"%ld", (long) index]];
    return [record isKindOfClass:NSDictionary.class] ? record : nil;
}

static NSString *ISHWorkspaceBrowserPinnedURLForTabIndex(NSInteger index) {
    return ISHWorkspaceBrowserPinnedTabRecordForIndex(index)[@"url"];
}

static NSString *ISHWorkspaceBrowserPinnedTitleForTabIndex(NSInteger index) {
    return ISHWorkspaceBrowserPinnedTabRecordForIndex(index)[@"title"];
}

static BOOL ISHWorkspaceBrowserTabIndexIsPinned(NSInteger index) {
    return ISHWorkspaceBrowserPinnedURLForTabIndex(index).length > 0;
}

static void ISHWorkspaceSetBrowserPinnedTabForIndex(NSInteger index, NSString *title, NSString *urlString) {
    if (urlString.length == 0)
        return;
    NSMutableDictionary<NSString *, NSDictionary<NSString *, NSString *> *> *records = [ISHWorkspaceBrowserPinnedTabRecords() mutableCopy];
    records[[NSString stringWithFormat:@"%ld", (long) index]] = @{@"title": title.length > 0 ? title : urlString, @"url": urlString};
    ISHWorkspaceSetBrowserPinnedTabRecords(records);
}

static void ISHWorkspaceRemoveBrowserPinnedTabForIndex(NSInteger index) {
    NSMutableDictionary<NSString *, NSDictionary<NSString *, NSString *> *> *records = [ISHWorkspaceBrowserPinnedTabRecords() mutableCopy];
    [records removeObjectForKey:[NSString stringWithFormat:@"%ld", (long) index]];
    ISHWorkspaceSetBrowserPinnedTabRecords(records);
}

static NSURL *ISHWorkspaceBrowserURLFromInput(NSString *input) {
    NSString *trimmed = [[input ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] copy];
    if (trimmed.length == 0)
        trimmed = ISHWorkspaceBrowserDefaultAddress();

    NSURLComponents *components = [NSURLComponents componentsWithString:trimmed];
    if (components.scheme.length > 0 && components.URL != nil)
        return components.URL;

    if ([trimmed rangeOfCharacterFromSet:NSCharacterSet.whitespaceCharacterSet].location != NSNotFound) {
        NSString *query = [trimmed stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet];
        return [NSURL URLWithString:[NSString stringWithFormat:@"https://duckduckgo.com/?q=%@", query ?: @""]];
    }

    BOOL localHost = [trimmed hasPrefix:@"localhost"] ||
        [trimmed hasPrefix:@"127."] ||
        [trimmed hasPrefix:@"10."] ||
        [trimmed hasPrefix:@"192.168."] ||
        [trimmed hasPrefix:@"172.16."] ||
        [trimmed hasPrefix:@"172.17."] ||
        [trimmed hasPrefix:@"172.18."] ||
        [trimmed hasPrefix:@"172.19."] ||
        [trimmed hasPrefix:@"172.2"] ||
        [trimmed hasPrefix:@"172.30."] ||
        [trimmed hasPrefix:@"172.31."];
    NSString *scheme = localHost ? @"http" : @"https";
    return [NSURL URLWithString:[NSString stringWithFormat:@"%@://%@", scheme, trimmed]];
}

// Serves aokfile:///<guest path> to the Browser from the guest's filesystem.
@interface ISHBrowserGuestFileSchemeHandler : NSObject <WKURLSchemeHandler>
+ (instancetype)shared;
@end

@implementation ISHBrowserGuestFileSchemeHandler {
    NSHashTable *_stoppedTasks; // main thread
}

+ (instancetype)shared {
    static ISHBrowserGuestFileSchemeHandler *shared;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        shared = [ISHBrowserGuestFileSchemeHandler new];
    });
    return shared;
}

- (instancetype)init {
    self = [super init];
    if (self != nil)
        _stoppedTasks = [NSHashTable weakObjectsHashTable];
    return self;
}

static NSString *ISHBrowserMIMETypeForPath(NSString *path) {
    NSString *ext = path.pathExtension.lowercaseString;
    if ([ext isEqualToString:@"html"] || [ext isEqualToString:@"htm"])
        return @"text/html";
    if (@available(iOS 14.0, *)) {
        UTType *type = ext.length > 0 ? [UTType typeWithFilenameExtension:ext] : nil;
        if (type.preferredMIMEType != nil)
            return type.preferredMIMEType;
    }
    return @"application/octet-stream";
}

- (void)webView:(WKWebView *)webView startURLSchemeTask:(id<WKURLSchemeTask>)task {
    NSURL *url = task.request.URL;
    NSString *path = url.path.length > 0 ? url.path : @"/";
    [ISHGuestFileBridge.sharedBridge readFileAtGuestPath:path maxBytes:64u << 20
                                              completion:^(NSData *data, NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if ([self->_stoppedTasks containsObject:task])
                return;
            if (data == nil) {
                [task didFailWithError:error ?: [NSError errorWithDomain:NSURLErrorDomain
                                                                    code:NSURLErrorFileDoesNotExist userInfo:nil]];
                return;
            }
            NSString *mime = ISHBrowserMIMETypeForPath(path);
            NSURLResponse *response = [[NSURLResponse alloc] initWithURL:url MIMEType:mime
                                                   expectedContentLength:(NSInteger) data.length
                                                        textEncodingName:[mime hasPrefix:@"text/"] ? @"utf-8" : nil];
            [task didReceiveResponse:response];
            [task didReceiveData:data];
            [task didFinish];
        });
    }];
}

- (void)webView:(WKWebView *)webView stopURLSchemeTask:(id<WKURLSchemeTask>)task {
    [_stoppedTasks addObject:task];
}

@end

@implementation WorkspaceBrowserToolViewController {
    UIView *_toolbarCard;
    UIView *_browserCard;
    UIView *_addressContainerView;
    UIScrollView *_tabsScrollView;
    UIStackView *_tabsStack;
    UITextField *_addressField;
    UIButton *_backButton;
    UIButton *_forwardButton;
    UIButton *_reloadButton;
    UIButton *_homeButton;
    UIButton *_bookmarkButton;
    UIButton *_goButton;
    UIButton *_addTabButton;
    UIButton *_closeTabButton;
    NSMutableArray<UIButton *> *_actionButtons;
    NSMutableArray<UIButton *> *_tabButtons;
    UIProgressView *_progressView;
    NSMutableArray<WKWebView *> *_tabWebViews;
    WKWebView *_webView;
    NSInteger _selectedTabIndex;
    NSUInteger _maximumTabCount;
}

- (UIButton *)browserButtonWithTitle:(NSString *)title action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.layer.cornerRadius = 10.0;
    button.layer.borderWidth = 1.0;
    button.titleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceThemeFontSize(UIFontTextStyleFootnote)
                                               weight:UIFontWeightSemibold];
    [button setTitle:title forState:UIControlStateNormal];
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    CGFloat width = ISHWorkspaceUsesPhoneLayout() ? 30.0 : 34.0;
    if ([title isEqualToString:@"Go"]) {
        width = ISHWorkspaceUsesPhoneLayout() ? 42.0 : 48.0;
    } else if ([title isEqualToString:@"Home"]) {
        width = ISHWorkspaceUsesPhoneLayout() ? 52.0 : 60.0;
    } else if ([title isEqualToString:@"Tabs"]) {
        width = ISHWorkspaceUsesPhoneLayout() ? 44.0 : 50.0;
    }
    [NSLayoutConstraint activateConstraints:@[
        [button.widthAnchor constraintEqualToConstant:width],
        [button.heightAnchor constraintEqualToConstant:ISHWorkspaceUsesPhoneLayout() ? 30.0 : 34.0],
    ]];
    return button;
}

- (UIButton *)browserTabButtonWithIndex:(NSInteger)index {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.tag = index;
    button.layer.cornerRadius = 10.0;
    button.layer.borderWidth = 1.0;
    button.titleLabel.font = [UIFont systemFontOfSize:ISHWorkspaceThemeFontSize(UIFontTextStyleFootnote)
                                               weight:UIFontWeightSemibold];
    button.titleLabel.adjustsFontSizeToFitWidth = YES;
    button.titleLabel.minimumScaleFactor = 0.6;
    [button addTarget:self action:@selector(selectTabFromButton:) forControlEvents:UIControlEventTouchUpInside];
    // Tap selects the tab; touch-and-hold offers pin/unpin — the same tap-vs-hold split used by
    // Home, Reload, and Bookmark elsewhere in this toolbar.
    UILongPressGestureRecognizer *pinLongPressRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleTabButtonLongPress:)];
    pinLongPressRecognizer.minimumPressDuration = 0.35;
    [button addGestureRecognizer:pinLongPressRecognizer];
    [NSLayoutConstraint activateConstraints:@[
        [button.widthAnchor constraintEqualToConstant:ISHWorkspaceUsesPhoneLayout() ? 30.0 : 34.0],
        [button.heightAnchor constraintEqualToConstant:ISHWorkspaceUsesPhoneLayout() ? 26.0 : 30.0],
    ]];
    [self updateTitleAndAccessibilityForTabButton:button atIndex:index];
    return button;
}

- (void)updateTitleAndAccessibilityForTabButton:(UIButton *)button atIndex:(NSInteger)index {
    BOOL pinned = ISHWorkspaceBrowserTabIndexIsPinned(index);
    [button setTitle:[NSString stringWithFormat:pinned ? @"%ld📌" : @"%ld", (long) (index + 1)]
             forState:UIControlStateNormal];
    if (pinned) {
        NSString *pinnedTitle = ISHWorkspaceBrowserPinnedTitleForTabIndex(index);
        button.accessibilityLabel = [NSString stringWithFormat:NSLocalizedString(@"Tab %ld, pinned to %@", @"accessibility label for a pinned browser tab: number, page"), (long) (index + 1), pinnedTitle];
        button.accessibilityHint = NSLocalizedString(@"Touch and hold to unpin.", @"accessibility hint for a pinned browser tab");
    } else {
        button.accessibilityLabel = [NSString stringWithFormat:NSLocalizedString(@"Tab %ld", @"accessibility label for a browser tab"), (long) (index + 1)];
        button.accessibilityHint = NSLocalizedString(@"Touch and hold to pin this tab's current page.", @"accessibility hint for a browser tab");
    }
}

- (void)refreshTabButtonPinIndicators {
    for (UIButton *button in _tabButtons) {
        [self updateTitleAndAccessibilityForTabButton:button atIndex:button.tag];
    }
}

- (WKWebView *)buildBrowserWebView {
    WKWebViewConfiguration *configuration = [WKWebViewConfiguration new];
    // aokfile:///path reads the guest's files, so a local page's relative
    // links (its CSS, images, other pages) resolve to guest files too.
    [configuration setURLSchemeHandler:ISHBrowserGuestFileSchemeHandler.shared forURLScheme:@"aokfile"];
    WKWebView *webView = [[WKWebView alloc] initWithFrame:CGRectZero configuration:configuration];
    webView.translatesAutoresizingMaskIntoConstraints = NO;
    webView.navigationDelegate = self;
    webView.UIDelegate = self;
    webView.allowsBackForwardNavigationGestures = YES;
    webView.layer.cornerRadius = ISHWorkspaceUsesPhoneLayout() ? 12.0 : 16.0;
    webView.layer.masksToBounds = YES;
    webView.scrollView.keyboardDismissMode = UIScrollViewKeyboardDismissModeInteractive;
    // A tab opened after Cmd+= starts at its window's size, not at 100%.
    webView.pageZoom = self.workspaceTextScale;
    [webView addObserver:self forKeyPath:@"estimatedProgress" options:NSKeyValueObservingOptionNew context:nil];
    return webView;
}

- (WKWebView *)currentBrowserWebView {
    if (_selectedTabIndex < 0 || _selectedTabIndex >= (NSInteger) _tabWebViews.count)
        return nil;
    return _tabWebViews[_selectedTabIndex];
}

#pragma mark WorkspaceTextScalable

// Cmd+= / Cmd+- / Cmd+0 zoom the pages, as Safari's do. pageZoom rather than
// re-fonting: a page sets its own sizes in CSS, and pageZoom reflows it like the
// CSS zoom property, where pinch zoom only magnifies. Every tab follows, so
// switching tabs does not change the size. The address field and the toolbar
// and tab buttons are chrome in fixed-size boxes, and stay as they are.
- (void)workspaceApplyTextScale {
    [super workspaceApplyTextScale];
    for (WKWebView *webView in _tabWebViews)
        webView.pageZoom = self.workspaceTextScale;
}

#pragma mark WorkspaceStatefulTool

// The pages that were open.
//
// Every tab's address is recorded, but only the SELECTED one is reopened: the
// applet builds its tabs through its own creation path and re-driving that from
// a restore is a separate piece of work. Saving them all now means the rest can
// be brought back later without a second format change, and costs a few strings
// in the meantime.
- (nullable NSDictionary<NSString *, id> *)workspaceToolStateForSaving {
    NSMutableArray<NSString *> *addresses = [NSMutableArray array];
    for (WKWebView *tab in _tabWebViews) {
        NSString *address = tab.URL.absoluteString;
        [addresses addObject:address.length > 0 ? address : @""];
    }
    if (addresses.count == 0)
        return nil;
    return @{@"tabs": addresses, @"selected": @(_selectedTabIndex)};
}

- (void)workspaceRestoreToolState:(NSDictionary<NSString *, id> *)state {
    NSArray *tabs = [state[@"tabs"] isKindOfClass:NSArray.class] ? state[@"tabs"] : nil;
    if (tabs.count == 0)
        return;
    NSInteger selected = [state[@"selected"] isKindOfClass:NSNumber.class]
            ? [state[@"selected"] integerValue] : 0;
    if (selected < 0 || selected >= (NSInteger) tabs.count)
        selected = 0;
    NSString *address = tabs[(NSUInteger) selected];
    if (![address isKindOfClass:NSString.class] || address.length == 0)
        return;
    [self loadAddressString:address inWebView:[self currentBrowserWebView]];
}

- (void)loadAddressString:(NSString *)addressString inWebView:(WKWebView *)webView {
    NSURL *URL = ISHWorkspaceBrowserURLFromInput(addressString);
    if (URL == nil || webView == nil)
        return;
    [webView loadRequest:[NSURLRequest requestWithURL:URL]];
}

- (void)attachCurrentBrowserWebView {
    WKWebView *currentWebView = [self currentBrowserWebView];
    if (currentWebView == nil)
        return;
    if (_webView != nil && _webView != currentWebView) {
        [_webView removeFromSuperview];
    }
    _webView = currentWebView;
    if (_webView.superview != _browserCard) {
        [_webView removeFromSuperview];
        [_browserCard addSubview:_webView];
        CGFloat inset = ISHWorkspaceUsesPhoneLayout() ? 6.0 : 8.0;
        [NSLayoutConstraint activateConstraints:@[
            [_webView.topAnchor constraintEqualToAnchor:_browserCard.topAnchor constant:inset],
            [_webView.leadingAnchor constraintEqualToAnchor:_browserCard.leadingAnchor constant:inset],
            [_webView.trailingAnchor constraintEqualToAnchor:_browserCard.trailingAnchor constant:-inset],
            [_webView.bottomAnchor constraintEqualToAnchor:_browserCard.bottomAnchor constant:-inset],
        ]];
    }
}

- (void)rebuildTabButtons {
    NSArray<UIView *> *arrangedSubviews = _tabsStack.arrangedSubviews.copy;
    for (UIView *view in arrangedSubviews) {
        [_tabsStack removeArrangedSubview:view];
        [view removeFromSuperview];
    }
    [_tabButtons removeAllObjects];

    for (NSInteger index = 0; index < (NSInteger) _tabWebViews.count; index++) {
        UIButton *button = [self browserTabButtonWithIndex:index];
        [_tabsStack addArrangedSubview:button];
        [_tabButtons addObject:button];
    }
}

- (void)selectBrowserTabAtIndex:(NSInteger)index {
    if (index < 0 || index >= (NSInteger) _tabWebViews.count)
        return;
    _selectedTabIndex = index;
    [self attachCurrentBrowserWebView];
    [self refreshBrowserChrome];
}

// A file from the File Manager, or a path or web address from ws-browser: in a
// new tab while the RAM-based tab limit leaves room, else in the current tab.
// A Browser that has only its first tab, never navigated, uses that one.
- (void)workspaceOpenFileAtGuestPath:(NSString *)guestPath {
    [self loadViewIfNeeded];
    NSString *address = guestPath;
    if ([guestPath hasPrefix:@"/"]) {
        NSURLComponents *components = [NSURLComponents new];
        components.scheme = @"aokfile";
        components.host = @"";
        components.path = guestPath;
        address = components.URL.absoluteString ?: guestPath;
    }
    WKWebView *current = [self currentBrowserWebView];
    BOOL currentUnused = _tabWebViews.count == 1 && current.backForwardList.backList.count == 0;
    if (!currentUnused && _tabWebViews.count < _maximumTabCount) {
        [self addBrowserTabLoadingAddress:address activate:YES];
        // A pinned address for the new tab's slot must not win over this one.
        if (ISHWorkspaceBrowserPinnedURLForTabIndex((NSInteger) _tabWebViews.count - 1).length > 0)
            [self loadAddressString:address inWebView:_tabWebViews.lastObject];
        return;
    }
    [self loadAddressString:address inWebView:current];
}

- (void)addBrowserTabLoadingAddress:(NSString *)addressString activate:(BOOL)activate {
    if (_tabWebViews.count >= _maximumTabCount)
        return;
    WKWebView *webView = [self buildBrowserWebView];
    [_tabWebViews addObject:webView];
    [self rebuildTabButtons];
    NSInteger newIndex = _tabWebViews.count - 1;
    NSString *pinnedURL = ISHWorkspaceBrowserPinnedURLForTabIndex(newIndex);
    [self loadAddressString:(pinnedURL.length > 0 ? pinnedURL : addressString) inWebView:webView];
    if (activate || _tabWebViews.count == 1) {
        [self selectBrowserTabAtIndex:newIndex];
    } else {
        [self refreshBrowserChrome];
    }
}

- (void)presentTabLimitAlert {
    _maximumTabCount = ISHWorkspaceBrowserMaximumTabCount();
    NSString *message;
    if (ISHWorkspaceDeviceHasLowMemoryForWorkspace()) {
        message = [NSString stringWithFormat:NSLocalizedString(@"This device is limited to %lu browser tabs in Workspace because it has less than 4 GB of RAM.", @"browser tab limit alert message"),
                   (unsigned long) _maximumTabCount];
    } else {
        CGFloat ramGB = (CGFloat) ISHWorkspacePhysicalMemoryBytes() / (CGFloat) ISHWorkspaceOneGB;
        message = [NSString stringWithFormat:NSLocalizedString(@"This device is limited to %lu browser tabs in Workspace based on its available RAM (%.0f GB).", @"browser tab limit alert message"),
                   (unsigned long) _maximumTabCount,
                   floor(ramGB)];
    }
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Tab Limit Reached", @"alert title")
                                            message:message
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button") style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Browser", @"Browser tool title");
    _selectedTabIndex = NSNotFound;
    _maximumTabCount = ISHWorkspaceBrowserMaximumTabCount();
    _actionButtons = [NSMutableArray array];
    _tabButtons = [NSMutableArray array];
    _tabWebViews = [NSMutableArray array];

    _toolbarCard = [self workspaceThemeCardView];
    _browserCard = [self workspaceThemeCardView];
    [self.toolContentView addSubview:_toolbarCard];
    [self.toolContentView addSubview:_browserCard];

    UIView *controlsRow = [UIView new];
    controlsRow.translatesAutoresizingMaskIntoConstraints = NO;
    [_toolbarCard addSubview:controlsRow];

    _backButton = [self browserButtonWithTitle:@"<" action:@selector(goBack:)];
    _backButton.accessibilityLabel = NSLocalizedString(@"Back", @"accessibility label for browser back button");
    _backButton.accessibilityHint = NSLocalizedString(@"Navigates back to the previous page.", @"accessibility hint for browser back button");
    _forwardButton = [self browserButtonWithTitle:@">" action:@selector(goForward:)];
    _forwardButton.accessibilityLabel = NSLocalizedString(@"Forward", @"accessibility label for browser forward button");
    _forwardButton.accessibilityHint = NSLocalizedString(@"Navigates forward to the next page.", @"accessibility hint for browser forward button");
    _reloadButton = [self browserButtonWithTitle:@"R" action:@selector(reloadOrStop:)];
    _reloadButton.accessibilityLabel = NSLocalizedString(@"Reload", @"accessibility label for browser reload button");
    _reloadButton.accessibilityHint = NSLocalizedString(@"Touch and hold to open the current page in Safari.", @"accessibility hint for browser reload button");
    _homeButton = [self browserButtonWithTitle:@"Home" action:@selector(goHome:)];
    _homeButton.accessibilityLabel = NSLocalizedString(@"Home", @"accessibility label for browser home button");
    _homeButton.accessibilityHint = NSLocalizedString(@"Touch and hold to set the home page.", @"accessibility hint for browser home button");
    _bookmarkButton = [self browserButtonWithTitle:@"☆" action:@selector(toggleBookmark:)];
    _bookmarkButton.accessibilityLabel = NSLocalizedString(@"Bookmark", @"accessibility label for browser bookmark button");
    _bookmarkButton.accessibilityHint = NSLocalizedString(@"Toggles a bookmark for the current page. Touch and hold to view bookmarks.", @"accessibility hint for browser bookmark button");
    _goButton = [self browserButtonWithTitle:@"Go" action:@selector(commitAddress:)];
    _goButton.accessibilityLabel = NSLocalizedString(@"Go", @"accessibility label for browser go button");
    _goButton.accessibilityHint = NSLocalizedString(@"Loads the entered address.", @"accessibility hint for browser go button");
    _addTabButton = [self browserButtonWithTitle:@"+" action:@selector(addTab:)];
    _addTabButton.accessibilityLabel = NSLocalizedString(@"Add Tab", @"accessibility label for browser add tab button");
    _addTabButton.accessibilityHint = NSLocalizedString(@"Opens a new browser tab.", @"accessibility hint for browser add tab button");
    _closeTabButton = [self browserButtonWithTitle:@"×" action:@selector(closeCurrentTab:)];
    _closeTabButton.accessibilityLabel = NSLocalizedString(@"Close Tab", @"accessibility label for browser close tab button");
    _closeTabButton.accessibilityHint = NSLocalizedString(@"Closes the current browser tab.", @"accessibility hint for browser close tab button");
    UILongPressGestureRecognizer *homeLongPressRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleHomeButtonLongPress:)];
    homeLongPressRecognizer.minimumPressDuration = 0.35;
    [_homeButton addGestureRecognizer:homeLongPressRecognizer];
    // Some sites (e.g. Gmail/Google sign-in) deliberately reject embedded WKWebViews regardless
    // of actual capability — the fix is handing the page to real Safari, not spoofing anything.
    UILongPressGestureRecognizer *reloadLongPressRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleReloadButtonLongPress:)];
    reloadLongPressRecognizer.minimumPressDuration = 0.35;
    [_reloadButton addGestureRecognizer:reloadLongPressRecognizer];
    UILongPressGestureRecognizer *bookmarkLongPressRecognizer =
        [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleBookmarkButtonLongPress:)];
    bookmarkLongPressRecognizer.minimumPressDuration = 0.35;
    [_bookmarkButton addGestureRecognizer:bookmarkLongPressRecognizer];
    [_actionButtons addObjectsFromArray:@[_backButton, _forwardButton, _reloadButton, _homeButton, _bookmarkButton, _goButton, _addTabButton, _closeTabButton]];
    for (UIButton *button in _actionButtons) {
        if (button == _homeButton || button == _addTabButton || button == _closeTabButton)
            continue;
        [controlsRow addSubview:button];
    }

    _addressContainerView = [UIView new];
    _addressContainerView.translatesAutoresizingMaskIntoConstraints = NO;
    _addressContainerView.layer.cornerRadius = 10.0;
    _addressContainerView.layer.borderWidth = 1.0;
    [controlsRow addSubview:_addressContainerView];

    _addressField = [UITextField new];
    _addressField.translatesAutoresizingMaskIntoConstraints = NO;
    _addressField.accessibilityLabel = NSLocalizedString(@"Address bar", @"accessibility label for browser address field");
    _addressField.delegate = self;
    _addressField.clearButtonMode = UITextFieldViewModeWhileEditing;
    _addressField.returnKeyType = UIReturnKeyGo;
    _addressField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    _addressField.autocorrectionType = UITextAutocorrectionTypeNo;
    _addressField.spellCheckingType = UITextSpellCheckingTypeNo;
    if (@available(iOS 11.0, *)) {
        _addressField.smartDashesType = UITextSmartDashesTypeNo;
        _addressField.smartQuotesType = UITextSmartQuotesTypeNo;
        _addressField.smartInsertDeleteType = UITextSmartInsertDeleteTypeNo;
    }
    [_addressContainerView addSubview:_addressField];

    _progressView = [self workspaceThemeProgressView];
    [_toolbarCard addSubview:_progressView];

    UIView *tabsRow = [UIView new];
    tabsRow.translatesAutoresizingMaskIntoConstraints = NO;
    [_toolbarCard addSubview:tabsRow];

    _tabsScrollView = [UIScrollView new];
    _tabsScrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _tabsScrollView.showsHorizontalScrollIndicator = NO;
    [tabsRow addSubview:_tabsScrollView];

    _tabsStack = [UIStackView new];
    _tabsStack.translatesAutoresizingMaskIntoConstraints = NO;
    _tabsStack.axis = UILayoutConstraintAxisHorizontal;
    _tabsStack.alignment = UIStackViewAlignmentCenter;
    _tabsStack.spacing = 6.0;
    [_tabsScrollView addSubview:_tabsStack];
    [tabsRow addSubview:_homeButton];
    [tabsRow addSubview:_addTabButton];
    [tabsRow addSubview:_closeTabButton];

    CGFloat inset = ISHWorkspaceUsesPhoneLayout() ? 6.0 : 8.0;
    [NSLayoutConstraint activateConstraints:@[
        [_toolbarCard.topAnchor constraintEqualToAnchor:self.toolContentView.topAnchor constant:inset],
        [_toolbarCard.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor constant:inset],
        [_toolbarCard.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor constant:-inset],

        [_browserCard.topAnchor constraintEqualToAnchor:_toolbarCard.bottomAnchor constant:inset],
        [_browserCard.leadingAnchor constraintEqualToAnchor:self.toolContentView.leadingAnchor constant:inset],
        [_browserCard.trailingAnchor constraintEqualToAnchor:self.toolContentView.trailingAnchor constant:-inset],
        [_browserCard.bottomAnchor constraintEqualToAnchor:self.toolContentView.bottomAnchor constant:-inset],

        [controlsRow.topAnchor constraintEqualToAnchor:_toolbarCard.topAnchor constant:inset],
        [controlsRow.leadingAnchor constraintEqualToAnchor:_toolbarCard.leadingAnchor constant:inset],
        [controlsRow.trailingAnchor constraintEqualToAnchor:_toolbarCard.trailingAnchor constant:-inset],

        [_backButton.leadingAnchor constraintEqualToAnchor:controlsRow.leadingAnchor],
        [_backButton.centerYAnchor constraintEqualToAnchor:_addressContainerView.centerYAnchor],
        [_forwardButton.leadingAnchor constraintEqualToAnchor:_backButton.trailingAnchor constant:6.0],
        [_forwardButton.centerYAnchor constraintEqualToAnchor:_addressContainerView.centerYAnchor],
        [_reloadButton.leadingAnchor constraintEqualToAnchor:_forwardButton.trailingAnchor constant:6.0],
        [_reloadButton.centerYAnchor constraintEqualToAnchor:_addressContainerView.centerYAnchor],
        [_bookmarkButton.leadingAnchor constraintEqualToAnchor:_reloadButton.trailingAnchor constant:6.0],
        [_bookmarkButton.centerYAnchor constraintEqualToAnchor:_addressContainerView.centerYAnchor],

        [_goButton.trailingAnchor constraintEqualToAnchor:controlsRow.trailingAnchor],
        [_goButton.centerYAnchor constraintEqualToAnchor:_addressContainerView.centerYAnchor],

        [_addressContainerView.leadingAnchor constraintEqualToAnchor:_bookmarkButton.trailingAnchor constant:6.0],
        [_addressContainerView.trailingAnchor constraintEqualToAnchor:_goButton.leadingAnchor constant:-6.0],
        [_addressContainerView.topAnchor constraintEqualToAnchor:controlsRow.topAnchor],
        [_addressContainerView.bottomAnchor constraintEqualToAnchor:controlsRow.bottomAnchor],
        [_addressContainerView.heightAnchor constraintEqualToConstant:ISHWorkspaceUsesPhoneLayout() ? 30.0 : 34.0],

        [_addressField.topAnchor constraintEqualToAnchor:_addressContainerView.topAnchor],
        [_addressField.leadingAnchor constraintEqualToAnchor:_addressContainerView.leadingAnchor constant:8.0],
        [_addressField.trailingAnchor constraintEqualToAnchor:_addressContainerView.trailingAnchor constant:-8.0],
        [_addressField.bottomAnchor constraintEqualToAnchor:_addressContainerView.bottomAnchor],

        [_progressView.topAnchor constraintEqualToAnchor:controlsRow.bottomAnchor constant:6.0],
        [_progressView.leadingAnchor constraintEqualToAnchor:_toolbarCard.leadingAnchor constant:inset],
        [_progressView.trailingAnchor constraintEqualToAnchor:_toolbarCard.trailingAnchor constant:-inset],
        [_progressView.heightAnchor constraintEqualToConstant:2.0],

        [tabsRow.topAnchor constraintEqualToAnchor:_progressView.bottomAnchor constant:6.0],
        [tabsRow.leadingAnchor constraintEqualToAnchor:_toolbarCard.leadingAnchor constant:inset],
        [tabsRow.trailingAnchor constraintEqualToAnchor:_toolbarCard.trailingAnchor constant:-inset],
        [tabsRow.bottomAnchor constraintEqualToAnchor:_toolbarCard.bottomAnchor constant:-inset],
        [tabsRow.heightAnchor constraintEqualToConstant:ISHWorkspaceUsesPhoneLayout() ? 30.0 : 34.0],

        [_homeButton.leadingAnchor constraintEqualToAnchor:tabsRow.leadingAnchor],
        [_homeButton.topAnchor constraintEqualToAnchor:tabsRow.topAnchor],
        [_homeButton.bottomAnchor constraintEqualToAnchor:tabsRow.bottomAnchor],

        [_tabsScrollView.leadingAnchor constraintEqualToAnchor:_homeButton.trailingAnchor constant:6.0],
        [_tabsScrollView.topAnchor constraintEqualToAnchor:tabsRow.topAnchor],
        [_tabsScrollView.bottomAnchor constraintEqualToAnchor:tabsRow.bottomAnchor],
        [_tabsScrollView.trailingAnchor constraintEqualToAnchor:_addTabButton.leadingAnchor constant:-6.0],

        [_tabsStack.topAnchor constraintEqualToAnchor:_tabsScrollView.contentLayoutGuide.topAnchor],
        [_tabsStack.leadingAnchor constraintEqualToAnchor:_tabsScrollView.contentLayoutGuide.leadingAnchor],
        [_tabsStack.trailingAnchor constraintEqualToAnchor:_tabsScrollView.contentLayoutGuide.trailingAnchor],
        [_tabsStack.bottomAnchor constraintEqualToAnchor:_tabsScrollView.contentLayoutGuide.bottomAnchor],
        [_tabsStack.heightAnchor constraintEqualToAnchor:_tabsScrollView.frameLayoutGuide.heightAnchor],

        [_addTabButton.topAnchor constraintEqualToAnchor:tabsRow.topAnchor],
        [_addTabButton.bottomAnchor constraintEqualToAnchor:tabsRow.bottomAnchor],
        [_closeTabButton.topAnchor constraintEqualToAnchor:tabsRow.topAnchor],
        [_closeTabButton.bottomAnchor constraintEqualToAnchor:tabsRow.bottomAnchor],
        [_closeTabButton.trailingAnchor constraintEqualToAnchor:tabsRow.trailingAnchor],
        [_addTabButton.trailingAnchor constraintEqualToAnchor:_closeTabButton.leadingAnchor constant:-6.0],
    ]];

    [self addBrowserTabLoadingAddress:ISHWorkspaceBrowserHomeAddress() activate:YES];
}

- (void)dealloc {
    for (WKWebView *webView in _tabWebViews.copy) {
        [webView removeObserver:self forKeyPath:@"estimatedProgress"];
        webView.navigationDelegate = nil;
        webView.UIDelegate = nil;
    }
}

- (void)refreshBrowserChrome {
    _maximumTabCount = ISHWorkspaceBrowserMaximumTabCount();
    WKWebView *currentWebView = [self currentBrowserWebView];
    _backButton.enabled = currentWebView.canGoBack;
    _forwardButton.enabled = currentWebView.canGoForward;
    _backButton.alpha = _backButton.enabled ? 1.0 : 0.42;
    _forwardButton.alpha = _forwardButton.enabled ? 1.0 : 0.42;
    _reloadButton.alpha = 1.0;
    _homeButton.alpha = 1.0;
    [self updateBookmarkButtonState];
    [self refreshTabButtonPinIndicators];
    _goButton.alpha = 1.0;
    _addTabButton.enabled = _tabWebViews.count < _maximumTabCount;
    _addTabButton.alpha = _addTabButton.enabled ? 1.0 : 0.42;
    _closeTabButton.enabled = _tabWebViews.count > 1;
    _closeTabButton.alpha = _closeTabButton.enabled ? 1.0 : 0.42;
    [_reloadButton setTitle:(currentWebView.loading ? @"X" : @"R") forState:UIControlStateNormal];
    NSString *reloadLabel = currentWebView.loading ? NSLocalizedString(@"Stop loading", @"accessibility label for browser stop button") : NSLocalizedString(@"Reload", @"accessibility label for browser reload button");
    _reloadButton.accessibilityLabel = reloadLabel;
    _progressView.hidden = !currentWebView.loading && currentWebView.estimatedProgress >= 0.999;
    _progressView.alpha = _progressView.hidden ? 0.0 : 1.0;
    if (!_addressField.isFirstResponder) {
        NSString *address = currentWebView.URL.absoluteString;
        _addressField.text = address.length > 0 ? address : ISHWorkspaceBrowserDefaultAddress();
    }
    [self workspaceApplyTheme];
}

- (void)goBack:(id)sender {
    (void) sender;
    WKWebView *currentWebView = [self currentBrowserWebView];
    if (currentWebView.canGoBack)
        [currentWebView goBack];
}

- (void)goForward:(id)sender {
    (void) sender;
    WKWebView *currentWebView = [self currentBrowserWebView];
    if (currentWebView.canGoForward)
        [currentWebView goForward];
}

- (void)goHome:(id)sender {
    (void) sender;
    [self loadAddressString:ISHWorkspaceBrowserHomeAddress() inWebView:[self currentBrowserWebView]];
}

- (void)handleHomeButtonLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    [self presentHomePagePrompt];
}

- (void)presentHomePagePrompt {
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:NSLocalizedString(@"Browser Home", @"alert title")
                                            message:NSLocalizedString(@"Set the page opened by the Home button.", @"browser home alert message")
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.text = ISHWorkspaceBrowserHomeAddress();
        textField.placeholder = ISHWorkspaceBrowserDefaultAddress();
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
        textField.autocapitalizationType = UITextAutocapitalizationTypeNone;
        textField.autocorrectionType = UITextAutocorrectionTypeNo;
        textField.spellCheckingType = UITextSpellCheckingTypeNo;
        if (@available(iOS 11.0, *)) {
            textField.smartDashesType = UITextSmartDashesTypeNo;
            textField.smartQuotesType = UITextSmartQuotesTypeNo;
            textField.smartInsertDeleteType = UITextSmartInsertDeleteTypeNo;
        }
    }];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"alert button") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Use Default", @"alert button") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        ISHWorkspaceSetBrowserHomeAddress(nil);
        [weakSelf goHome:nil];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Save", @"alert button") style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        UITextField *textField = alert.textFields.firstObject;
        ISHWorkspaceSetBrowserHomeAddress(textField.text);
        [weakSelf goHome:nil];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)handleReloadButtonLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    [self presentOpenInSafariPromptFromView:_reloadButton];
}

- (void)presentOpenInSafariPromptFromView:(UIView *)sourceView {
    NSURL *url = [self currentBrowserWebView].URL;
    if (url == nil)
        return;
    UIAlertController *sheet =
        [UIAlertController alertControllerWithTitle:nil
                                            message:url.absoluteString
                                     preferredStyle:UIAlertControllerStyleActionSheet];
    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Open in Safari", @"browser action")
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *action) {
        [UIApplication openURL:url.absoluteString];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil]];
    UIPopoverPresentationController *popover = sheet.popoverPresentationController;
    if (popover != nil) {
        popover.sourceView = sourceView;
        popover.sourceRect = sourceView.bounds;
        popover.permittedArrowDirections = UIPopoverArrowDirectionAny;
    }
    [self presentViewController:sheet animated:YES completion:nil];
}

// Tap toggles a bookmark for the current page; touch-and-hold browses/manages the list — the
// same tap-vs-hold split as Home (go/configure) and Reload (reload/open-in-Safari) elsewhere in
// this toolbar.
- (void)toggleBookmark:(id)sender {
    (void) sender;
    NSString *url = [self currentBrowserWebView].URL.absoluteString;
    if (url.length == 0)
        return;
    if (ISHWorkspaceBrowserIsBookmarked(url)) {
        ISHWorkspaceRemoveBrowserBookmarkForURL(url);
    } else {
        ISHWorkspaceAddBrowserBookmark([self currentBrowserWebView].title, url);
    }
    [self updateBookmarkButtonState];
}

- (void)updateBookmarkButtonState {
    NSString *url = [self currentBrowserWebView].URL.absoluteString;
    BOOL isBookmarked = ISHWorkspaceBrowserIsBookmarked(url);
    [_bookmarkButton setTitle:isBookmarked ? @"★" : @"☆" forState:UIControlStateNormal];
    // accessibilityLabel is "Bookmark", which overrides the star title, so
    // VoiceOver never speaks the glyph and the state has to be carried some
    // other way. It reads label, value, traits, hint. UIAccessibilityTraitSelected
    // announces "Selected" when set and says nothing at all when it is not, so
    // the two states need different treatment: the trait covers bookmarked on
    // its own (a value there would just repeat it), while not-bookmarked has no
    // announcement unless the value supplies one.
    if (isBookmarked) {
        _bookmarkButton.accessibilityTraits |= UIAccessibilityTraitSelected;
        _bookmarkButton.accessibilityValue = nil;
    } else {
        _bookmarkButton.accessibilityTraits &= ~UIAccessibilityTraitSelected;
        _bookmarkButton.accessibilityValue = NSLocalizedString(@"Not bookmarked", @"accessibility value for browser bookmark button");
    }
}

- (void)handleBookmarkButtonLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    [self presentBookmarksListFromView:_bookmarkButton editing:NO];
}

- (void)presentBookmarksListFromView:(UIView *)sourceView editing:(BOOL)editing {
    NSArray<NSDictionary<NSString *, NSString *> *> *bookmarks = ISHWorkspaceBrowserBookmarkRecords();
    NSString *message = bookmarks.count == 0
        ? NSLocalizedString(@"No bookmarks yet. Tap the star to bookmark the current page.", @"bookmarks sheet message")
        : (editing ? NSLocalizedString(@"Tap a bookmark to remove it.", @"bookmarks sheet message while editing") : nil);
    ISHActionSheet *sheet = [ISHActionSheet actionSheetWithTitle:NSLocalizedString(@"Bookmarks", @"bookmarks sheet title")
                                                         message:message];
    __weak typeof(self) weakSelf = self;
    for (NSDictionary<NSString *, NSString *> *bookmark in bookmarks) {
        NSString *title = bookmark[@"title"];
        NSString *url = bookmark[@"url"];
        [sheet addActionWithTitle:title.length > 0 ? title : url
                            style:editing ? UIAlertActionStyleDestructive : UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            if (editing) {
                ISHWorkspaceRemoveBrowserBookmarkForURL(url);
                [weakSelf updateBookmarkButtonState];
                // Re-presenting from inside this handler races the sheet's own dismissal (same
                // reason presentDesktopRootMenuFromView:sourceRect:'s nested items defer) — drop
                // to the next runloop turn so it doesn't silently no-op.
                dispatch_async(dispatch_get_main_queue(), ^{
                    [weakSelf presentBookmarksListFromView:sourceView editing:YES];
                });
            } else {
                [weakSelf loadAddressString:url inWebView:[weakSelf currentBrowserWebView]];
            }
        }];
    }
    if (bookmarks.count > 0) {
        [sheet addActionWithTitle:editing ? NSLocalizedString(@"Done", @"bookmarks sheet action") : NSLocalizedString(@"Edit Bookmarks…", @"bookmarks sheet action")
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *action) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [weakSelf presentBookmarksListFromView:sourceView editing:!editing];
            });
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil];
    [sheet presentFromViewController:self sourceView:sourceView sourceRect:sourceView.bounds];
}

- (void)handleTabButtonLongPress:(UILongPressGestureRecognizer *)recognizer {
    if (recognizer.state != UIGestureRecognizerStateBegan)
        return;
    UIButton *button = (UIButton *) recognizer.view;
    [self presentPinOptionsForTabAtIndex:button.tag fromView:button];
}

- (void)presentPinOptionsForTabAtIndex:(NSInteger)index fromView:(UIView *)sourceView {
    if (index < 0 || index >= (NSInteger) _tabWebViews.count)
        return;
    NSString *currentURL = _tabWebViews[index].URL.absoluteString;
    NSString *pinnedURL = ISHWorkspaceBrowserPinnedURLForTabIndex(index);
    NSString *title = [NSString stringWithFormat:NSLocalizedString(@"Tab %ld", @"browser tab sheet title"), (long) (index + 1)];
    NSString *message = pinnedURL.length > 0
        ? [NSString stringWithFormat:NSLocalizedString(@"Pinned to %@. New tabs opened in this slot load that page instead of Home.", @"browser tab pin message; %@ is a URL"), pinnedURL]
        : NSLocalizedString(@"Pin this tab so new tabs opened in this slot load its current page instead of Home.", @"browser tab pin message");
    UIAlertController *sheet =
        [UIAlertController alertControllerWithTitle:title
                                            message:message
                                     preferredStyle:UIAlertControllerStyleActionSheet];
    __weak typeof(self) weakSelf = self;
    if (pinnedURL.length > 0) {
        [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Unpin Tab", @"browser tab action")
                                                  style:UIAlertActionStyleDestructive
                                                handler:^(__unused UIAlertAction *action) {
            ISHWorkspaceRemoveBrowserPinnedTabForIndex(index);
            [weakSelf refreshTabButtonPinIndicators];
        }]];
    } else if (currentURL.length > 0) {
        NSString *currentTitle = _tabWebViews[index].title;
        [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Pin Tab to Current Page", @"browser tab action")
                                                  style:UIAlertActionStyleDefault
                                                handler:^(__unused UIAlertAction *action) {
            ISHWorkspaceSetBrowserPinnedTabForIndex(index, currentTitle, currentURL);
            [weakSelf refreshTabButtonPinIndicators];
        }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"action sheet cancel button") style:UIAlertActionStyleCancel handler:nil]];
    UIPopoverPresentationController *popover = sheet.popoverPresentationController;
    if (popover != nil) {
        popover.sourceView = sourceView;
        popover.sourceRect = sourceView.bounds;
        popover.permittedArrowDirections = UIPopoverArrowDirectionAny;
    }
    [self presentViewController:sheet animated:YES completion:nil];
}

- (void)addTab:(id)sender {
    (void) sender;
    _maximumTabCount = ISHWorkspaceBrowserMaximumTabCount();
    if (_tabWebViews.count >= _maximumTabCount) {
        [self presentTabLimitAlert];
        return;
    }
    [self addBrowserTabLoadingAddress:ISHWorkspaceBrowserHomeAddress() activate:YES];
}

- (void)closeCurrentTab:(id)sender {
    (void) sender;
    if (_tabWebViews.count <= 1 || _selectedTabIndex == NSNotFound)
        return;
    WKWebView *webView = [self currentBrowserWebView];
    [webView removeObserver:self forKeyPath:@"estimatedProgress"];
    webView.navigationDelegate = nil;
    webView.UIDelegate = nil;
    [webView removeFromSuperview];
    [_tabWebViews removeObjectAtIndex:_selectedTabIndex];
    NSInteger nextIndex = MIN(_selectedTabIndex, (NSInteger) _tabWebViews.count - 1);
    [self rebuildTabButtons];
    [self selectBrowserTabAtIndex:nextIndex];
}

- (void)selectTabFromButton:(UIButton *)sender {
    [self selectBrowserTabAtIndex:sender.tag];
}

- (void)reloadOrStop:(id)sender {
    (void) sender;
    WKWebView *currentWebView = [self currentBrowserWebView];
    if (currentWebView.loading) {
        [currentWebView stopLoading];
    } else {
        [currentWebView reload];
    }
    [self refreshBrowserChrome];
}

- (void)commitAddress:(id)sender {
    (void) sender;
    [self loadAddressString:_addressField.text inWebView:[self currentBrowserWebView]];
    [_addressField resignFirstResponder];
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [self loadAddressString:textField.text inWebView:[self currentBrowserWebView]];
    [textField resignFirstResponder];
    return YES;
}

- (void)webView:(WKWebView *)webView didStartProvisionalNavigation:(WKNavigation *)navigation {
    (void) webView;
    (void) navigation;
    if (webView == [self currentBrowserWebView])
        [self refreshBrowserChrome];
}

// The zoom belongs to the web view, and WebKit carries it from page to page.
// Setting it again as each page commits is a guard rather than the mechanism:
// a page in any tab, background ones included, shows at its window's size even
// if some navigation path brings it up at the default.
- (void)webView:(WKWebView *)webView didCommitNavigation:(WKNavigation *)navigation {
    (void) navigation;
    webView.pageZoom = self.workspaceTextScale;
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    (void) webView;
    (void) navigation;
    if (webView == [self currentBrowserWebView])
        [self refreshBrowserChrome];
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    (void) webView;
    (void) navigation;
    if (error.code != NSURLErrorCancelled && webView == [self currentBrowserWebView])
        [self refreshBrowserChrome];
}

- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    (void) webView;
    (void) navigation;
    if (error.code != NSURLErrorCancelled && webView == [self currentBrowserWebView])
        [self refreshBrowserChrome];
}

- (nullable WKWebView *)webView:(WKWebView *)webView
    createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
               forNavigationAction:(WKNavigationAction *)navigationAction
                    windowFeatures:(WKWindowFeatures *)windowFeatures {
    (void) webView;
    (void) configuration;
    (void) windowFeatures;
    if (!navigationAction.targetFrame.isMainFrame && navigationAction.request.URL != nil) {
        [[self currentBrowserWebView] loadRequest:navigationAction.request];
    }
    return nil;
}

- (void)observeValueForKeyPath:(NSString *)keyPath
                      ofObject:(id)object
                        change:(NSDictionary<NSKeyValueChangeKey, id> *)change
                       context:(void *)context {
    (void) change;
    (void) context;
    if ([keyPath isEqualToString:@"estimatedProgress"]) {
        if (object == [self currentBrowserWebView]) {
            [_progressView setProgress:(float) [self currentBrowserWebView].estimatedProgress animated:YES];
            [self refreshBrowserChrome];
        }
        return;
    }
    [super observeValueForKeyPath:keyPath ofObject:object change:change context:context];
}

- (void)workspaceApplyTheme {
    [super workspaceApplyTheme];
    NSDictionary<NSString *, UIColor *> *theme = self.workspaceTheme;
    UIColor *buttonBackground = [theme[@"cardAlt"] colorWithAlphaComponent:0.92];
    UIColor *buttonBorder = theme[@"stroke"];
    for (UIButton *button in _actionButtons) {
        button.backgroundColor = buttonBackground;
        button.layer.borderColor = buttonBorder.CGColor;
        [button setTitleColor:(button.enabled ? theme[@"primary"] : theme[@"secondary"]) forState:UIControlStateNormal];
    }
    for (UIButton *button in _tabButtons) {
        BOOL selected = button.tag == _selectedTabIndex;
        if (selected) {
            button.accessibilityTraits |= UIAccessibilityTraitSelected;
        } else {
            button.accessibilityTraits &= ~UIAccessibilityTraitSelected;
        }
        button.backgroundColor = selected
            ? [theme[@"accent"] colorWithAlphaComponent:0.18]
            : [theme[@"cardAlt"] colorWithAlphaComponent:0.92];
        button.layer.borderColor = (selected ? theme[@"accentAlt"] : theme[@"stroke"]).CGColor;
        [button setTitleColor:(selected ? theme[@"accent"] : theme[@"primary"]) forState:UIControlStateNormal];
    }
    _addressContainerView.backgroundColor = [theme[@"backgroundTop"] colorWithAlphaComponent:0.18];
    _addressContainerView.layer.borderColor = theme[@"stroke"].CGColor;
    _tabsScrollView.indicatorStyle = ISHWorkspaceThemeRelativeLuminance(theme[@"card"]) > 0.5
        ? UIScrollViewIndicatorStyleBlack
        : UIScrollViewIndicatorStyleWhite;
    _addressField.textColor = theme[@"primary"];
    _addressField.tintColor = theme[@"accent"];
    _addressField.attributedPlaceholder =
        [[NSAttributedString alloc] initWithString:NSLocalizedString(@"Enter URL or search", @"browser address field placeholder")
                                        attributes:@{NSForegroundColorAttributeName: theme[@"secondary"]}];
    _progressView.trackTintColor = [theme[@"backgroundTop"] colorWithAlphaComponent:0.24];
    _progressView.progressTintColor = theme[@"accent"];
}

@end
