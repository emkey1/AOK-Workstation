//
//  LegalViewController.m
//  AOK-Workstation
//
//  The Legal page: the licence notice and the GPL written offer.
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

#pragma mark - Legal

// The GPL's written offer has to ACCOMPANY the binaries it covers, which a
// page on a website does not do -- so it lives here, in the app, where anyone
// who has the object code also has the offer. docs/gpl-source-offer.md is the
// working document behind it; this is the part addressed to the user.
//
// Deliberately not a web view: an offer that needs the network to be read is
// not accompanying anything.
static NSString *ISHLegalNoticeText(void) {
    NSString *version = NSBundle.mainBundle.infoDictionary[(__bridge NSString *) kCFBundleVersionKey] ?: @"";
    return [NSString stringWithFormat:NSLocalizedString(
        @"SOURCE CODE FOR THE GNU/LINUX SOFTWARE INCLUDED WITH AOK-Workstation\n"
        @"\n"
        @"AOK-Workstation includes Linux filesystem images containing software licensed "
        @"under the GNU General Public License, versions 2 and 3, among other "
        @"licences. In the Devuan image this includes GNU bash, coreutils, grep, "
        @"findutils, diffutils, gzip, dpkg and apt; in the Alpine image it "
        @"includes busybox, apk-tools and scanelf. AOK-Workstation also includes code "
        @"from the ish-arm64 project under the GPL version 3, components "
        @"under the Mozilla Public License 2.0, and libgit2, which is under "
        @"the GPL version 2 with a linking exception and is linked "
        @"unmodified.\n"
        @"\n"
        @"For any version of AOK-Workstation, for at least three years after that "
        @"version was distributed, we will give any third party the complete "
        @"corresponding source code for the GPL-licensed software in it, for no "
        @"more than our cost of physically performing the distribution.\n"
        @"\n"
        @"To request it, open an issue at\n"
        @"https://github.com/emkey1/AOK-Workstation/issues\n"
        @"and say which build number you have. This build is %@.\n"
        @"\n"
        @"Programs you install yourself, with apt or apk or by any other means, "
        @"are not distributed by us: they travel from their own projects' "
        @"servers to your device, and their source is available from those "
        @"projects on their own terms.\n"
        @"\n"
        @"NOTICES\n"
        @"\n"
        @"The built-in commands come from SmallCLUE, copyright 2025-2026 Mike "
        @"Miller, under the Apache License 2.0. SmallCLUE was under the MIT "
        @"License until 4 November 2026, and versions from before that date "
        @"remain available on those terms. It includes compat/sys/queue.h, "
        @"copyright 1991, 1993 The Regents of the University of California, "
        @"under the BSD 3-Clause License, and the submodules in its "
        @"third-party directory \u2014 dvtm, libgit2, nextvi, openrsync and "
        @"openssh \u2014 each under the licence in its own directory.\n"
        @"\n"
        @"AOK-Workstation is itself open source, a fork of the iSH project, and is "
        @"developed at https://github.com/emkey1/AOK-Workstation where its own source "
        @"and licence can be read in full.",
        @"The legal notice and GPL written offer shown on the Legal screen; %@ is the build number"), version];
}

// Its own string, so adding it did not cost the notice above its nine
// translations.
static NSString *ISHLegalLicencesPointer(void) {
    return NSLocalizedString(
        @"LICENCES\n"
        @"\n"
        @"The licences and notices of AOK-Workstation and of every component built into "
        @"it are shown in full on the Licences screen: tap Licences at the top "
        @"of this screen, or choose Licences in Settings.",
        @"The last paragraph of the Legal screen, pointing at the Licences screen; \"Licences\" is that screen's title and button, \"Settings\" the settings screen's title");
}

@interface ISHLegalViewController : UIViewController
@end

@implementation ISHLegalViewController {
    UITextView *_textView;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = NSLocalizedString(@"Legal", @"Legal screen title");
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:NSLocalizedString(@"Licences", @"Title of the Licences screen, the Settings row that opens it, and the Legal screen's button that opens it")
                style:UIBarButtonItemStylePlain target:self action:@selector(showLicences)];

    _textView = [[UITextView alloc] initWithFrame:CGRectZero];
    _textView.editable = NO;
    _textView.selectable = YES;
    _textView.alwaysBounceVertical = YES;
    _textView.backgroundColor = UIColor.clearColor;
    _textView.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
    _textView.adjustsFontForContentSizeCategory = YES;
    _textView.textContainerInset = UIEdgeInsetsMake(16, 16, 32, 16);
    _textView.dataDetectorTypes = UIDataDetectorTypeLink;
    _textView.translatesAutoresizingMaskIntoConstraints = NO;
    _textView.text = [NSString stringWithFormat:@"%@\n\n%@", ISHLegalNoticeText(), ISHLegalLicencesPointer()];
    [self.view addSubview:_textView];
    [NSLayoutConstraint activateConstraints:@[
        [_textView.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [_textView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [_textView.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [_textView.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
    ]];
}

- (void)showLicences {
    [self.navigationController pushViewController:ISHCreateLicencesViewController() animated:YES];
}

@end

UIViewController *ISHCreateLegalViewController(void) {
    return [ISHLegalViewController new];
}
