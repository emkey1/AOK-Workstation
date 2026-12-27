//
//  AppDelegate+GuestAccounts.m
//  AOK-Workstation
//
//  A native root's accounts and sshd: the first-start prompt for the everyday
//  account and Settings' Add User, the guest sshd and its password login, and
//  which account the default-user and headless-command surfaces run as.
//

#import "AppDelegateInternal.h"
#import "AppGroup.h"
#import "NativeUserForm.h"
#import "Roots.h"
#import "SceneDelegate.h"
#import "UserPreferences.h"
#include "kernel/fs.h"
#include "kernel/guest_sshd.h"
#include "kernel/init.h"
#include "kernel/native_root.h"

// ---- native mode: the everyday account -------------------------------------
//
// A native-mode root starts with root alone. The first time it boots, the app
// asks for the name of the account at ISHDefaultUserAccountUID -- the one "Open
// Everything as Default User" switches Workspace terminals to -- or for Skip,
// which leaves root only. Asked at boot, not at install, because a root can be
// installed headlessly (manage-roots.sh); asked again at the next launch if it
// was dismissed unanswered. Nothing waits for it: init and /etc/rc are already
// running, and the Session Shell is root's whatever the answer.

static BOOL ISHNativeRootGuestCall(void (^call)(void)) {
    struct task *previous = NULL;
    BOOL borrowed = [AppDelegate pushUsableInitTaskAsCurrent:&previous];
    if (borrowed)
        call();
    [AppDelegate popCurrentTask:previous];
    return borrowed;
}

static BOOL ISHNativeRootNeedsUserPrompt(void) {
    __block BOOL needs = NO;
    ISHNativeRootGuestCall(^{
        needs = !native_root_has_default_user() && !native_root_default_user_skipped();
    });
    return needs;
}

// The name and two password fields both forms ask for (NativeUserForm.h).
static void ISHConfigureNativeUserFields(NSArray<UITextField *> *fields) {
    UITextField *name = fields[0];
    name.placeholder = NSLocalizedString(@"user name", @"Create Your Account field placeholder");
    name.autocapitalizationType = UITextAutocapitalizationTypeNone;
    name.autocorrectionType = UITextAutocorrectionTypeNo;
    name.spellCheckingType = UITextSpellCheckingTypeNo;
    name.textContentType = UITextContentTypeUsername;
    UITextField *password = fields[1];
    password.placeholder = NSLocalizedString(@"password (optional)", @"Create Your Account field placeholder");
    password.secureTextEntry = YES;
    password.textContentType = UITextContentTypeNewPassword;
    UITextField *again = fields[2];
    again.placeholder = NSLocalizedString(@"password again", @"Create Your Account field placeholder");
    again.secureTextEntry = YES;
    again.textContentType = UITextContentTypeNewPassword;
}

// A ~/.ssh another root saved for this login name (/AOK/tools/ssh-stash.sh),
// put into the account just made: the same person is usually a different uid
// in each root, so the stash goes by name. Nothing to do, and nothing said,
// when there is no stash. NAME has passed native_root_user_name_valid, so it
// is [a-z_][a-z0-9_-]* and safe inside single quotes.
static void ISHRestoreStashedSsh(NSString *name) {
    NSString *command = [NSString stringWithFormat:
        @"[ -d '/AOK/fakefs/ssh/%@' ] && [ -f /AOK/tools/ssh-stash.sh ] && "
        @"sh /AOK/tools/ssh-stash.sh restore '%@' 2>&1", name, name];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        ISHRunHoldingBackgroundAssertion(@"native-user-ssh-restore", ^{
            struct guest_command_result result = {0};
            int rc = run_guest_command_capture(command.UTF8String, NULL, 30000, 4096, &result);
            NSString *output = result.output != NULL
                ? [[NSString alloc] initWithBytes:result.output length:result.output_len
                                         encoding:NSUTF8StringEncoding] ?: @""
                : @"";
            [ISHDiagnosticsStore recordBreadcrumb:@"native.user.ssh-restore"
                                          details:@{@"rc": @(rc),
                                                    @"exit": @(result.exited ? result.exit_code : -1),
                                                    @"output": output}];
            free(result.output);
        });
    });
}

// Creates the account the fields describe (native_root_add_user: the groups,
// sudo, the shell and the home directory). nil when it was made, or what to
// tell the user when it was not.
static NSString *ISHCreateNativeUserFromFields(NSString *typedName, NSString *password, NSString *again) {
    NSString *name = [typedName stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    if (![password isEqualToString:again])
        return NSLocalizedString(@"The two passwords were different.", @"Create Your Account error");
    __block int err = 0;
    __block BOOL valid = NO;
    BOOL ran = ISHNativeRootGuestCall(^{
        valid = native_root_user_name_valid(name.UTF8String);
        if (valid)
            err = native_root_add_user(name.UTF8String, password.UTF8String);
    });
    if (!ran)
        return [NSString stringWithFormat:NSLocalizedString(@"The account could not be created (%@).", @"Create Your Account error; %@ is an error description"),
                [AppDelegate descriptionForISHErrno:_EAGAIN]];
    if (!valid)
        return [NSString stringWithFormat:
            NSLocalizedString(@"\"%@\" can't be used. A name starts with a lower-case letter or _, "
            @"has at most 32 of a-z, 0-9, _ and -, and is not already taken.", @"Create Your Account error; %@ is the rejected name"), name];
    if (err < 0)
        return [NSString stringWithFormat:NSLocalizedString(@"The account could not be created (%@).", @"Create Your Account error; %@ is an error description"),
                [AppDelegate descriptionForISHErrno:err]];
    [ISHDiagnosticsStore recordBreadcrumb:@"native.user.created"
                                  details:@{@"password": @(password.length != 0)}];
    ISHRestoreStashedSsh(name);
    return nil;
}

void ISHPresentNativeUserPrompt(int attempt) {
    if (ISHGuestHalted() || !ISHNativeRootNeedsUserPrompt())
        return;
    UIViewController *host = ISHActivePresentationViewController();
    if (host == nil || host.presentedViewController != nil) {
        // No scene yet, or something is up already (the resume picker, a boot
        // alert). Wait for it rather than stack on top -- for a minute, and
        // after that the next launch asks.
        if (attempt < 120) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                ISHPresentNativeUserPrompt(attempt + 1);
            });
        }
        return;
    }
    NSString *message =
        NSLocalizedString(@"This filesystem has no Linux distribution, only the programs built into AOK-Workstation. "
        @"It starts with a root account, which the Session Shell always uses.\n\n"
        @"Choose a name for your everyday account. Workspace terminals open as this user "
        @"when \"Open Everything as Default User\" is on. The password is optional; "
        @"without one, sudo works only after you set one with passwd.", @"Create Your Account alert message");
    // Skip is the left-hand button, and nothing else answers for the user: the
    // form cannot be swiped away. This answer is remembered, and when it was an
    // alert a Skip nobody chose (Escape on a hardware keyboard fired the
    // Cancel-style action) meant the question never came back.
    ISHNativeUserForm *form = [[ISHNativeUserForm alloc]
        initWithTitle:NSLocalizedString(@"Create Your Account", @"Alert title for creating the default user account")
              message:message
          cancelTitle:NSLocalizedString(@"Skip (Root Only)", @"Create Your Account button")
          submitTitle:NSLocalizedString(@"Create", @"Create Your Account button")
               submit:^NSString *(NSString *name, NSString *password, NSString *again) {
            return ISHCreateNativeUserFromFields(name, password, again);
        }
             finished:^(BOOL created) {
            if (created)
                return;
            ISHNativeRootGuestCall(^{
                native_root_skip_default_user();
            });
            [ISHDiagnosticsStore recordBreadcrumb:@"native.user.skipped"];
        }];
    ISHConfigureNativeUserFields(form.textFields);
    [form presentFromViewController:host];
}

// Settings -> Default User -> Add User: the same account the first-start
// prompt makes -- groups, sudo, native zsh, a home directory -- at any time
// after it, whether that prompt was answered with an account or with Skip. The
// first account a root gets is uid 1000, the everyday one; later ones the next
// free uid (native_root_add_user).
static void ISHPresentNativeAddUserSheet(UIViewController *host,
                                         void (^completion)(BOOL added)) {
    __block BOOL hasDefault = NO;
    ISHNativeRootGuestCall(^{
        hasDefault = native_root_has_default_user();
    });
    NSString *message = NSLocalizedString(@"Adds an account to this filesystem, with a home directory, "
        @"the native zsh as its shell, and sudo (it joins the sudo group). The password is optional; "
        @"without one, sudo works only after you set one with passwd.", @"Add a User alert message");
    if (!hasDefault)
        message = [NSString stringWithFormat:@"%@\n\n%@", message,
                   NSLocalizedString(@"This filesystem has no everyday account yet, so this one becomes it: "
                   @"Workspace terminals open as it when \"Open Everything as Default User\" is on.", @"Add a User alert message, when the account will be the default user")];
    ISHNativeUserForm *form = [[ISHNativeUserForm alloc]
        initWithTitle:NSLocalizedString(@"Add a User", @"Alert title for adding an account to a native filesystem")
              message:message
          cancelTitle:NSLocalizedString(@"Cancel", @"Alert button")
          submitTitle:NSLocalizedString(@"Add", @"Add a User button")
               submit:^NSString *(NSString *name, NSString *password, NSString *again) {
            return ISHCreateNativeUserFromFields(name, password, again);
        }
             finished:^(BOOL added) {
            if (completion)
                completion(added);
        }];
    ISHConfigureNativeUserFields(form.textFields);
    [form presentFromViewController:host];
}

@implementation AppDelegate (GuestAccounts)

+ (BOOL)bootedRootIsNative {
    NSString *booted = Roots.instance.bootedRoot;
    return booted != nil && [Roots.instance isNativeRootNamed:booted];
}

+ (void)presentAddNativeUserFromViewController:(UIViewController *)host
                                    completion:(void (^)(BOOL added))completion {
    if (![self bootedRootIsNative] || ISHGuestHalted()) {
        if (completion)
            completion(NO);
        return;
    }
    ISHPresentNativeAddUserSheet(host, completion);
}

+ (BOOL)guestSshdEnabled {
    if (![self bootedRootIsNative])
        return NO;
    __block BOOL enabled = NO;
    ISHNativeRootGuestCall(^{
        enabled = guest_sshd_enabled();
    });
    return enabled;
}

+ (BOOL)setGuestSshdEnabled:(BOOL)enabled {
    if (![self bootedRootIsNative])
        return NO;
    unsigned port = (unsigned) UserPreferences.shared.guestSshdPort;
    // A background assertion for the reason the DNS refresh takes one: this
    // writes a file in the fakefs, and iOS kills an app suspended while
    // holding a SQLite lock (RUNNINGBOARD 0xdead10cc).
    __block int err = _EIO;
    ISHRunHoldingBackgroundAssertion(@"guest-sshd-settings", ^{
        if (!ISHNativeRootGuestCall(^{
            err = guest_sshd_set_enabled(enabled, port);
        }))
            err = _EAGAIN;
    });
    [ISHDiagnosticsStore recordBreadcrumb:@"sshd.setting.applied"
                                  details:@{@"enabled": @(enabled),
                                            @"port": @(port),
                                            @"error": @(err)}];
    if (err == 0)
        [self applyGuestSshdNow:enabled];
    return err == 0;
}

+ (BOOL)guestSshdPasswordLogin {
    if (![self bootedRootIsNative])
        return NO;
    __block BOOL on = NO;
    ISHNativeRootGuestCall(^{
        on = guest_sshd_password_login();
    });
    return on;
}

// Settings -> sshd -> Password Login: the drop-in in the booted root, then a
// restart of a running sshd so the change is live at once.
+ (BOOL)setGuestSshdPasswordLogin:(BOOL)enabled {
    if (![self bootedRootIsNative])
        return NO;
    __block int err = _EIO;
    __block BOOL running = NO;
    ISHRunHoldingBackgroundAssertion(@"guest-sshd-password", ^{
        if (!ISHNativeRootGuestCall(^{
            err = guest_sshd_set_password_login(enabled);
            running = guest_sshd_enabled();
        }))
            err = _EAGAIN;
    });
    [ISHDiagnosticsStore recordBreadcrumb:@"sshd.password.applied"
                                  details:@{@"enabled": @(enabled), @"error": @(err)}];
    if (err == 0 && running)
        [self applyGuestSshdNow:YES];
    return err == 0;
}

// Off does nothing here: this root and each of the others gets its own key back
// when it next boots (BootApplySharedHostKey).
+ (void)setSharedSSHHostKey:(BOOL)enabled completion:(void (^)(int error))completion {
    if (!enabled) {
        UserPreferences.shared.sharedSSHHostKey = NO;
        completion(0);
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        __block int err = _EIO;
        NSURL *store = ISHSharedHostKeyDirectoryURL();
        ISHRunHoldingBackgroundAssertion(@"shared-ssh-host-key", ^{
            if (store == nil)
                return;
            void (^share)(void) = ^{
                err = guest_host_keys_share(store.fileSystemRepresentation);
            };
            if (!ISHNativeRootGuestCall(share)) {
                err = _EAGAIN;
            } else if (err == _ENOENT) {
                // No sshd has run here yet, so nothing has made one.
                static const char keygen[] =
                    "mkdir -p /etc/ssh && /AOK/native/smallclue ssh-keygen -q -t ed25519 -N '' "
                    "-f /etc/ssh/ssh_host_ed25519_key </dev/null >/dev/null 2>&1\n";
                struct guest_command_result result = {0};
                run_guest_command_capture(keygen, NULL, 30000, 256, &result);
                free(result.output);
                if (!ISHNativeRootGuestCall(share))
                    err = _EAGAIN;
            }
        });
        [ISHDiagnosticsStore recordBreadcrumb:@"sshd.shared_host_key.applied"
                                      details:@{@"error": @(err)}];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (err == 0)
                UserPreferences.shared.sharedSSHHostKey = YES;
            completion(err);
        });
    });
}

// The switch takes effect in the running session too, not only at the next
// boot: on, unpack the binaries if this build has not yet and (re)start sshd,
// so a new port applies at once; off, stop the listener. Connections already
// open stay, as they do when Linux's sshd is stopped. Stopping goes by the pid
// file rather than `S50sshd stop`, because that script does nothing once the
// flag file is gone -- which is the order the switch has to go in.
+ (void)applyGuestSshdNow:(BOOL)enabled {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        ISHRunHoldingBackgroundAssertion(@"guest-sshd-apply", ^{
            __block int install_err = 0;
            if (enabled && !ISHNativeRootGuestCall(^{
                    install_err = guest_sshd_install(false);
                }))
                install_err = _EAGAIN;
            static const char stop[] =
                "p=$(cat /run/sshd.pid 2>/dev/null)\n"
                "if [ -n \"$p\" ] && kill \"$p\" 2>/dev/null; then\n"
                "    i=0\n"
                "    while kill -0 \"$p\" 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done\n"
                "fi\n";
            static const char start[] =
                "[ -x /etc/rc.d/S50sshd ] && /etc/rc.d/S50sshd start </dev/null 2>&1\n";
            char command[sizeof(stop) + sizeof(start)];
            snprintf(command, sizeof(command), "%s%s", stop, enabled && install_err == 0 ? start : "");
            struct guest_command_result result = {0};
            int rc = run_guest_command_capture(command, NULL, 60000, 4096, &result);
            NSString *output = result.output != NULL
                ? [[NSString alloc] initWithBytes:result.output length:result.output_len
                                         encoding:NSUTF8StringEncoding] ?: @""
                : @"";
            [ISHDiagnosticsStore recordBreadcrumb:@"sshd.setting.live"
                                          details:@{@"enabled": @(enabled),
                                                    @"install": @(install_err),
                                                    @"rc": @(rc),
                                                    @"exit": @(result.exited ? result.exit_code : -1),
                                                    @"output": output}];
            free(result.output);
        });
    });
}

// The whole /etc/passwd line for the ISHDefaultUserAccountUID account, split
// on colons, or nil. One reader for both the name and the uid/gid pair below.
+ (NSArray<NSString *> *)defaultUserPasswdFields {
    struct task *previousCurrent = NULL;
    if (!PushInitTaskAsCurrent(&previousCurrent)) {
        PopCurrentTask(previousCurrent);
        return nil;
    }
    struct fd *fd = generic_open("/etc/passwd", O_RDONLY_, 0);
    if (IS_ERR(fd)) {
        PopCurrentTask(previousCurrent);
        return nil;
    }
    char buf[16384];
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = generic_read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n <= 0)
            break;
        total += (size_t) n;
    }
    fd_close(fd);
    PopCurrentTask(previousCurrent);
    buf[total] = '\0';

    NSString *contents = [NSString stringWithUTF8String:buf];
    for (NSString *line in [contents componentsSeparatedByString:@"\n"]) {
        NSArray<NSString *> *fields = [line componentsSeparatedByString:@":"];
        if (fields.count >= 3 && fields[2].integerValue == ISHDefaultUserAccountUID)
            return fields;
    }
    return nil;
}

+ (NSString *)defaultUserAccountName {
    return [self defaultUserPasswdFields].firstObject;
}

+ (NSString *)headlessCommandAccountName {
    if (!UserPreferences.shared.shouldLoginAsDefaultUser)
        return nil;
    NSString *accountName = [self defaultUserAccountName];
    return accountName.length > 0 ? accountName : nil;
}

+ (BOOL)headlessCommandAccountOwner:(NSInteger *)uid gid:(NSInteger *)gid {
    if (!UserPreferences.shared.shouldLoginAsDefaultUser)
        return NO;
    NSArray<NSString *> *fields = [self defaultUserPasswdFields];
    if (fields.count < 4 || fields[0].length == 0)
        return NO;
    if (uid) *uid = ISHDefaultUserAccountUID;
    if (gid) *gid = fields[3].integerValue;
    return YES;
}

@end
