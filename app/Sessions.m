//
//  Sessions.m
//  AOK-Workstation
//
//  Saved sessions: the slots in the app group container, each root's own
//  sessions, the resume question and the pickers, the GPU question before a
//  save, and the final screen after Suspend and Exit.
//

#import "AppDelegateInternal.h"
#import "AppGroup.h"
#import "Roots.h"
#import "UIViewController+Extras.h"
#import "UserPreferences.h"
#import "WorkspaceViewController.h"
#include "kernel/checkpoint.h"

// Where a suspended session lives: one file in the app group container, beside
// the roots rather than inside one, so that an exported or copied root does not
// carry a session with it.
//
// But every session BELONGS to one root (GH #607). It is its processes' view of
// that filesystem: descriptors reopen by path, mappings name its files. The
// image records the root it was saved on (checkpoint_root_identity: the root's
// data directory, which survives a rename and is never shared by a copy); the
// picker offers only the sessions of the root about to boot; the kernel
// refuses a resume on any other root before changing anything; and deleting a
// root deletes its sessions. None of that existed before: one list served every
// root, and a Devuan session resumed after switching to Alpine read and wrote
// Alpine's files.
// ---- session slots ------------------------------------------------------
//
// More than one saved session, because one is a strange number for something
// this cheap: the images are a few megabytes and the alternative to keeping the
// old one is throwing it away every time you save.
//
// A DIRECTORY of images rather than a naming convention on one file, so that
// listing them is a directory read and deleting one cannot disturb another.
// Each slot describes ITSELF -- checkpoint_peek reads the header -- rather than
// carrying a sidecar, because an image can be written by the app or by the
// guest (/AOK/tools/suspend.sh) and only one of those would keep a sidecar up
// to date.
static NSString *ISHSessionsDirectory(void) {
    NSURL *container = ContainerURL();
    if (container == nil)
        return nil;
    NSString *dir = [container URLByAppendingPathComponent:@"sessions"].path;
    [NSFileManager.defaultManager createDirectoryAtPath:dir
                            withIntermediateDirectories:YES
                                             attributes:nil
                                                  error:nil];
    return dir;
}

// The single suspend.img earlier builds wrote, folded into the new layout the
// first time this runs. Moved rather than copied: two files that both claim to
// be "the" session is exactly the ambiguity the directory removes.
static void ISHSessionMigrateLegacyImage(void) {
    NSURL *container = ContainerURL();
    NSString *dir = ISHSessionsDirectory();
    if (container == nil || dir == nil)
        return;
    NSString *legacy = [container URLByAppendingPathComponent:@"suspend.img"].path;
    if (![NSFileManager.defaultManager fileExistsAtPath:legacy])
        return;
    NSString *dest = [dir stringByAppendingPathComponent:@"session-1.img"];
    if ([NSFileManager.defaultManager fileExistsAtPath:dest]) {
        [NSFileManager.defaultManager removeItemAtPath:legacy error:nil];
        return;
    }
    NSError *err = nil;
    if (![NSFileManager.defaultManager moveItemAtPath:legacy toPath:dest error:&err])
        os_log_error(ISHSuspendLog(), "could not migrate the old session image: %{public}@", err);
}

// The identity a session saved on this root records. 0 if it has none.
uint64_t ISHSessionRootIdentityNamed(NSString *_Nullable name) {
    if (name.length == 0)
        return 0;
    NSURL *data = [[Roots.instance rootUrl:name] URLByAppendingPathComponent:@"data" isDirectory:YES];
    return checkpoint_root_identity(data.fileSystemRepresentation);
}

// The root whose sessions these are: the one running, or before the boot, the
// one about to.
static uint64_t ISHSessionCurrentRoot(void) {
    return ISHSessionRootIdentityNamed(Roots.instance.bootedRoot ?: Roots.instance.rootToBoot);
}

// This launch's sessions. Newest first, because the one you want is almost
// always the last one you made.
//
// The current root's, and never another root's: those are still good for that
// root, and are listed when it is the one selected. Also listed is whatever no
// root can resume -- an image from another build, or one whose root has since
// gone -- so that it can be deleted, and so that it takes up a slot and is
// recycled like any other.
NSArray<NSDictionary *> *ISHSessionSlots(void) {
    ISHSessionMigrateLegacyImage();
    NSString *dir = ISHSessionsDirectory();
    if (dir == nil)
        return @[];
    NSArray<NSString *> *names =
        [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:nil];
    uint64_t current = ISHSessionCurrentRoot();
    NSMutableSet<NSNumber *> *installed = nil;   // only when an image needs it
    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    for (NSString *name in names) {
        if (![name.pathExtension isEqualToString:@"img"])
            continue;
        NSString *path = [dir stringByAppendingPathComponent:name];
        NSDictionary *attrs = [NSFileManager.defaultManager attributesOfItemAtPath:path error:nil];
        struct checkpoint_image_info info;
        if (checkpoint_peek(path.fileSystemRepresentation, &info) < 0)
            continue;   // not an image, or truncated -- not a slot
        BOOL orphan = NO;
        if (info.loadable && info.root != 0 && current != 0 && info.root != current) {
            if (installed == nil) {
                installed = [NSMutableSet set];
                for (NSString *root in [Roots.instance.roots.array copy])
                    [installed addObject:@(ISHSessionRootIdentityNamed(root))];
            }
            if ([installed containsObject:@(info.root)])
                continue;   // another root's
            orphan = YES;
        }
        [out addObject:@{
            @"path": path,
            @"name": name.stringByDeletingPathExtension,
            @"date": attrs[NSFileModificationDate] ?: NSDate.distantPast,
            @"bytes": attrs[NSFileSize] ?: @0,
            @"tasks": @(info.tasks),
            @"hostname": @(info.hostname),
            @"loadable": @(info.loadable != false),
            @"root": @(info.root),
            @"rootName": @(info.root_name),
            @"orphan": @(orphan),
        }];
    }
    [out sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [b[@"date"] compare:a[@"date"]];
    }];
    return out;
}

// Whether a slot can be resumed at all. The others are offered only to delete.
BOOL ISHSessionSlotResumable(NSDictionary *slot) {
    return [slot[@"loadable"] boolValue] && ![slot[@"orphan"] boolValue];
}

// The sessions saved on one root, whichever root is current.
static NSArray<NSString *> *ISHSessionPathsForRoot(uint64_t root) {
    NSString *dir = ISHSessionsDirectory();
    if (dir == nil || root == 0)
        return @[];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSString *name in [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:nil]) {
        if (![name.pathExtension isEqualToString:@"img"])
            continue;
        NSString *path = [dir stringByAppendingPathComponent:name];
        struct checkpoint_image_info info;
        if (checkpoint_peek(path.fileSystemRepresentation, &info) == 0 && info.loadable &&
                info.root == root)
            [out addObject:path];
    }
    return out;
}

NSUInteger ISHSessionCountForRoot(uint64_t root) {
    return ISHSessionPathsForRoot(root).count;
}

// A root's sessions go with it. Nothing else could ever resume them: a root
// imported again later is a different root, whatever it is called.
void ISHSessionsDeleteForRoot(uint64_t root) {
    for (NSString *path in ISHSessionPathsForRoot(root)) {
        BOOL removed = [NSFileManager.defaultManager removeItemAtPath:path error:nil];
        ISHWorkspaceForgetLayoutForSessionImage(path);
        [ISHDiagnosticsStore recordBreadcrumb:@"session.deletedWithRoot"
                                      details:@{@"image": path.lastPathComponent,
                                                @"removed": @(removed)}];
    }
}

// How many slots are worth keeping, given what is left on the disk.
//
// "If there is enough space" is the rule, so it is asked rather than assumed:
// an image is roughly the size of the guest's resident memory, and filling a
// device with sessions is a worse failure than keeping fewer of them.
#define ISH_SESSION_SLOT_CEILING 5
NSUInteger ISHSessionSlotLimit(void) {
    NSString *dir = ISHSessionsDirectory();
    if (dir == nil)
        return 1;
    NSDictionary *fs = [NSFileManager.defaultManager attributesOfFileSystemForPath:dir error:nil];
    unsigned long long free = [fs[NSFileSystemFreeSize] unsignedLongLongValue];
    if (free == 0)
        return ISH_SESSION_SLOT_CEILING;   // could not tell; do not punish the user for that
    // Room for the ceiling at 64 MB each, plus 512 MB left for everything else.
    unsigned long long budget = free > (512ULL << 20) ? free - (512ULL << 20) : 0;
    NSUInteger affordable = (NSUInteger) (budget / (64ULL << 20));
    if (affordable < 1)
        affordable = 1;    // always at least the one you are about to write
    return affordable < ISH_SESSION_SLOT_CEILING ? affordable : ISH_SESSION_SLOT_CEILING;
}

// Which slot the NEXT save writes to. The one this launch resumed from, so a
// session keeps its own slot across suspends rather than wandering; otherwise
// the first free number, and when they are all taken, the oldest.
static NSString *ishSessionCurrentSlot = nil;

// The image this launch was rebuilt from, for whoever needs its arrangement.
NSString *ishSessionRestoredImage = nil;
NSString *ISHSessionRestoredImagePath(void) { return ishSessionRestoredImage; }

NSString *ISHSuspendSessionImagePath(void) {
    NSString *dir = ISHSessionsDirectory();
    if (dir == nil)
        return nil;
    if (ishSessionCurrentSlot != nil)
        return ishSessionCurrentSlot;
    NSArray<NSDictionary *> *slots = ISHSessionSlots();
    NSUInteger limit = ISHSessionSlotLimit();
    if (slots.count < limit) {
        for (NSUInteger n = 1; ; n++) {
            NSString *candidate = [dir stringByAppendingPathComponent:
                                   [NSString stringWithFormat:@"session-%lu.img", (unsigned long) n]];
            if (![NSFileManager.defaultManager fileExistsAtPath:candidate]) {
                ishSessionCurrentSlot = candidate;
                return candidate;
            }
        }
    }
    // Full: the oldest is the one with the least to lose.
    ishSessionCurrentSlot = slots.lastObject[@"path"];
    return ishSessionCurrentSlot;
}

void ISHSessionSetCurrentSlot(NSString *path) {
    ishSessionCurrentSlot = path;
}

// The name an AUTOMATIC save writes to: the one taken when iOS backgrounds and
// then kills the app, as opposed to a Save or a Suspend somebody asked for.
//
// Without this they pile up. ISHSuspendSessionImagePath() hands out the first
// FREE number when nothing is pinned, which is right for a save the user meant
// -- each one is a thing they chose to keep -- and wrong for one the system
// took on its own. Boot, get killed, boot, get killed, and the picker fills
// with sessions nobody asked for, pushing out the ones they did: slots are
// finite, and the oldest is recycled once they are all taken.
//
// A session RESUMED from a slot still writes back to that slot, because
// replacing where it came from does not accumulate either. Only the unpinned
// case needs a home, and it is a fixed name, so each automatic save replaces
// the last one rather than adding to them.
//
// It deliberately does not pin: a Save the user asks for LATER in the same
// launch should take a numbered slot of its own and not land on top of this.
//
// One per root: with a single name, an automatic save on one root replaced the
// one another root had.
NSString *ISHSuspendAutomaticSessionImagePath(void) {
    if (ishSessionCurrentSlot != nil)
        return ishSessionCurrentSlot;
    NSString *dir = ISHSessionsDirectory();
    if (dir == nil)
        return nil;
    uint64_t root = ISHSessionCurrentRoot();
    NSString *name = root != 0
        ? [NSString stringWithFormat:@"session-auto-%llu.img", (unsigned long long) root]
        : @"session-auto.img";
    return [dir stringByAppendingPathComponent:name];
}

// The choice, made once per launch and BEFORE the guest boots.
//
// Not a preference: it is about this launch only. `decided` is separate from
// `path` because "start fresh" is a real answer and nil is not the absence of
// one -- without it, choosing New Session and then reaching the boot would look
// exactly like never having been asked.
NSString *ishSessionResumeChoice = nil;
BOOL ishSessionResumeDecided = NO;

void ISHSessionSetResumeChoice(NSString *path) {
    ishSessionResumeChoice = path;
    ishSessionResumeDecided = YES;
    // A resumed session keeps writing to the slot it came from.
    ISHSessionSetCurrentSlot(path);
}

NSString *ISHSessionResumeChoicePath(void) {
    return ishSessionResumeChoice;
}

BOOL ISHSessionResumeChoicePending(void) {
    if (ishSessionResumeDecided)
        return NO;
    if (!UserPreferences.shared.shouldSuspendToDisk)
        return NO;
    return ISHSessionSlots().count > 0;
}

// ---- the resume question -------------------------------------------------
//
// Asked from wherever the app happened to start, which is why it lives beside
// the slot bookkeeping rather than inside a view controller.
//
// It used to belong to TerminalViewController -- the one root that needs it
// least. Workspace-at-start and the standalone Wayland display open no terminal
// at launch, so nobody asked, and whatever reached the guest first booted a
// fresh one underneath them. Reported as the dialog "not showing up on restart.
// In workspace at start mode anyway", and the thread dump settled it: init-1,
// login-3, bash-14, and no "resumed a suspended session" line. A fresh boot --
// so the answer given afterwards had nothing left to decide.

// Nothing may boot while the question is open.
//
// Armed rather than implied, because "a choice is pending" is not the same as
// "somebody is going to be asked": a Shortcut or other background entry point
// boots with nobody looking at a dialog, and must still resume the newest slot
// the way a single suspend.img always did. Whoever puts the question on screen
// arms this; ISHSessionSetResumeChoice lifts it by answering.
BOOL ishSessionBootHeldForChoice = NO;

void ISHSessionHoldBootUntilResumeChoice(void) {
    if (ISHSessionResumeChoicePending())
        ishSessionBootHeldForChoice = YES;
}

void ISHSessionConsumeResumedImage(NSString *path) {
    if (path.length == 0)
        return;
    NSError *removeError = nil;
    BOOL removed = [NSFileManager.defaultManager removeItemAtPath:path error:&removeError];
    ISHWorkspaceForgetLayoutForSessionImage(path);
    [ISHDiagnosticsStore recordBreadcrumb:@"session.resumed.imageConsumed"
                                  details:@{@"removed": @(removed),
                                            @"error": removeError.localizedDescription ?: @""}];
}

// Keep the saved copy, or consume it?
//
// A resumed image is not automatically finished with: AOK-Workstation goes on writing
// to the slot it came from, so the copy on disk stays resumable. That is the
// safe default and it is what people want after a crash -- but it also means
// the same session can be resumed twice, which gives two live copies of one
// machine, and an image nobody intends to use again just sits there.
//
// So the choice is offered rather than assumed, and "delete" means AFTER the
// restore has worked: consuming it first would destroy the only copy if the
// restore then failed.
static void ISHSessionPresentResumeDisposition(UIViewController *host,
                                               NSDictionary *slot,
                                               void (^completion)(NSString *_Nullable)) {
    NSString *path = slot[@"path"];
    UIAlertController *sheet = [UIAlertController
        alertControllerWithTitle:NSLocalizedString(@"Resume this session", @"Resume disposition alert title")
                         message:NSLocalizedString(@"Keep the saved copy so it can be resumed again, "
                                 @"or remove it once this session is running?", @"Resume disposition alert message")
                  preferredStyle:UIAlertControllerStyleAlert];

    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Resume and Save", @"Resume disposition button: keep the saved copy")
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *a) {
        ISHSessionSetResumeChoice(path);
        // Un-pin the slot, or "Save" lasts about a minute.
        //
        // ISHSessionSetResumeChoice pins the current slot to the image that was
        // resumed, on the reasoning that a resumed session keeps writing where
        // it came from. That is right for a session being suspended over and
        // over, and exactly wrong here: the next Suspend and Exit would write
        // straight over the copy the user just asked to keep. Reported as
        // "I said save and the previous suspend was gone".
        //
        // Unpinned, the next save takes a fresh slot and the kept copy stays
        // resumable. Slots are finite (ISHSessionSlotLimit), so repeating this
        // eventually recycles the oldest -- which is the honest meaning of
        // "keep" on a device with a disk.
        ISHSessionSetCurrentSlot(nil);
        completion(nil);
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Resume and Delete", @"Resume disposition button: delete the saved copy")
                                              style:UIAlertActionStyleDestructive
                                            handler:^(__unused UIAlertAction *a) {
        ISHSessionSetResumeChoice(path);
        // The slot STAYS pinned here: the image is about to be deleted, so
        // letting this session write back over that name reuses the freed slot
        // instead of consuming another one.
        // Handed back, not done: the file is removed once there is a running
        // session to show for it.
        completion(path);
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Back", @"Button that returns to the resume picker")
                                              style:UIAlertActionStyleCancel
                                            handler:^(__unused UIAlertAction *a) {
        // Nothing has been decided yet, so the picker can simply come back.
        dispatch_async(dispatch_get_main_queue(), ^{
            ISHSessionPresentResumePicker(host, completion);
        });
    }]];

    [host presentViewController:sheet animated:YES completion:nil];
}

// Resume which session, or none.
//
// Presented BEFORE the guest boots, because the answer decides whether it boots
// at all or is rebuilt from an image -- there is no undoing that once
// ensureBooted has run.
// One row's worth of description, shared by the resume picker and the delete
// sheet so the same session reads the same way in both.
static NSString *ISHSessionSlotTitle(NSDictionary *slot, NSDateFormatter *when) {
    NSString *stamp = [when stringFromDate:slot[@"date"]];
    if (![slot[@"loadable"] boolValue])
        return [NSString stringWithFormat:NSLocalizedString(@"%@ (saved by a different build; can't be restored)", @"Saved session row; %@ is the date"), stamp];
    if ([slot[@"orphan"] boolValue])
        return [NSString stringWithFormat:NSLocalizedString(@"%@ (saved on %@, which is gone; can't be restored)", @"Saved session row; date, then filesystem name"), stamp,
                [slot[@"rootName"] length] != 0 ? slot[@"rootName"] : NSLocalizedString(@"a filesystem", @"Saved session row, when the filesystem name is unknown")];
    // An automatic save is named, because "which of these did I choose to keep"
    // is the question somebody deleting them is trying to answer.
    NSString *automatic = [slot[@"name"] hasPrefix:@"session-auto"] ? NSLocalizedString(@", auto-saved", @"Appended to a saved session row") : @"";
    NSString *format = [slot[@"tasks"] unsignedLongValue] == 1
        ? NSLocalizedString(@"%@ — %@ process, %@%@", @"Saved session row; hostname, process count (1), date, then an optional auto-saved note")
        : NSLocalizedString(@"%@ — %@ processes, %@%@", @"Saved session row; hostname, process count, date, then an optional auto-saved note");
    return [NSString stringWithFormat:format,
            slot[@"hostname"], slot[@"tasks"], stamp, automatic];
}

// Remove one saved session: the image, its Workspace layout, and the pin that
// would have aimed the next save at it.
static void ISHSessionDeleteSlot(NSDictionary *slot) {
    NSString *path = slot[@"path"];
    NSError *removeError = nil;
    BOOL removed = [NSFileManager.defaultManager removeItemAtPath:path error:&removeError];
    ISHWorkspaceForgetLayoutForSessionImage(path);
    // If the next save was aimed here, it no longer is: the name is free, and
    // leaving it pinned would silently re-create the image the user just asked
    // to be rid of.
    if ([ISHSuspendSessionImagePath() isEqualToString:path])
        ISHSessionSetCurrentSlot(nil);
    [ISHDiagnosticsStore recordBreadcrumb:@"session.deleted"
                                  details:@{@"removed": @(removed),
                                            @"error": removeError.localizedDescription ?: @""}];
}

// The only saved session: confirm, delete it, and launch as if there had been
// none. With one session a picker of one, then an empty one, was two screens
// to get rid of something the user had already said they did not want.
static void ISHSessionConfirmDeleteOnly(UIViewController *host, NSDictionary *slot,
                                        void (^completion)(NSString *_Nullable)) {
    NSDateFormatter *when = [[NSDateFormatter alloc] init];
    when.dateStyle = NSDateFormatterShortStyle;
    when.timeStyle = NSDateFormatterShortStyle;
    ISHActionSheet *sheet = [ISHActionSheet
        alertWithTitle:NSLocalizedString(@"Delete this saved session?", @"Alert title")
               message:[NSString stringWithFormat:NSLocalizedString(@"%@\n\nIt cannot be resumed afterwards. "
                                                  @"AOK-Workstation then starts a new session.", @"Delete saved session message; %@ describes the session"),
                                                  ISHSessionSlotTitle(slot, when)]];
    [sheet addActionWithTitle:NSLocalizedString(@"Delete and Start New", @"Delete saved session button")
                        style:UIAlertActionStyleDestructive
                      handler:^(__unused UIAlertAction *a) {
        ISHSessionDeleteSlot(slot);
        ISHSessionSetResumeChoice(nil);
        completion(nil);
    }];
    [sheet addActionWithTitle:NSLocalizedString(@"Cancel", @"Alert button")
                        style:UIAlertActionStyleCancel
                      handler:^(__unused UIAlertAction *a) {
        dispatch_async(dispatch_get_main_queue(), ^{
            ISHSessionPresentResumePicker(host, completion);
        });
    }];
    [sheet presentFromViewController:host source:nil];
}

// Remove saved sessions without resuming anything.
//
// The picker could only ever get rid of an image by resuming it first
// ("Resume and Delete") or by picking one this build cannot load. There was no
// way to say "that one is finished with" from the screen that lists them, so
// the only way to free a slot was to start a session you did not want.
static void ISHSessionPresentDeletePicker(UIViewController *host,
                                          void (^completion)(NSString *_Nullable)) {
    NSArray<NSDictionary *> *slots = ISHSessionSlots();
    if (slots.count == 0) {   // deleted the last one; nothing left to choose from
        ISHSessionSetResumeChoice(nil);
        completion(nil);
        return;
    }
    ISHActionSheet *sheet = [ISHActionSheet
        alertWithTitle:NSLocalizedString(@"Delete a saved session", @"Delete saved session picker title")
               message:NSLocalizedString(@"This removes the saved copy from this device. The session it "
                       @"holds cannot be resumed afterwards.", @"Delete saved session picker message")];
    NSDateFormatter *when = [[NSDateFormatter alloc] init];
    when.dateStyle = NSDateFormatterShortStyle;
    when.timeStyle = NSDateFormatterShortStyle;

    for (NSDictionary *slot in slots) {
        [sheet addActionWithTitle:ISHSessionSlotTitle(slot, when)
                            style:UIAlertActionStyleDestructive
                          handler:^(__unused UIAlertAction *a) {
            ISHSessionDeleteSlot(slot);
            // Back to the list, so several can go in one visit.
            dispatch_async(dispatch_get_main_queue(), ^{
                ISHSessionPresentDeletePicker(host, completion);
            });
        }];
    }
    [sheet addActionWithTitle:NSLocalizedString(@"Back", @"Button that returns to the resume picker")
                        style:UIAlertActionStyleCancel
                      handler:^(__unused UIAlertAction *a) {
        dispatch_async(dispatch_get_main_queue(), ^{
            ISHSessionPresentResumePicker(host, completion);
        });
    }];
    [sheet presentFromViewController:host source:nil];
}

void ISHSessionPresentResumePicker(UIViewController *host,
                                   void (^completion)(NSString *_Nullable)) {
    NSArray<NSDictionary *> *slots = ISHSessionSlots();
    // Asked for by something that has nothing to offer: answer it rather than
    // showing an empty sheet, so the caller's completion still runs and the
    // boot hold still lifts.
    if (slots.count == 0) {
        ISHSessionSetResumeChoice(nil);
        completion(nil);
        return;
    }
    // ISH_SESSION_RESUME=newest|fresh -- answer this without a tap, for
    // driving a device from a Mac (`devicectl device process launch
    // --environment-variables`). The sheet has no timeout, by design: it holds
    // the boot until someone decides. With nobody at the screen that looked
    // exactly like a launch that hung for anywhere from one minute to twenty.
    // "newest" takes the newest image this build can load the way "Resume and
    // Delete" does -- the ordinary suspend-and-resume cycle -- and "fresh"
    // the way "Start a New Session" does. Unset, nothing changes.
    const char *autoChoice = getenv("ISH_SESSION_RESUME");
    if (autoChoice != NULL && autoChoice[0] != '\0') {
        if (strcmp(autoChoice, "newest") == 0) {
            for (NSDictionary *slot in slots) {   // newest first
                if (!ISHSessionSlotResumable(slot))
                    continue;
                os_log(ISHSuspendLog(), "session resume: ISH_SESSION_RESUME chose %{public}@",
                       [slot[@"path"] lastPathComponent]);
                ISHSessionSetResumeChoice(slot[@"path"]);
                completion(slot[@"path"]);
                return;
            }
        }
        os_log(ISHSuspendLog(), "session resume: ISH_SESSION_RESUME=%{public}s, booting fresh",
               autoChoice);
        ISHSessionSetResumeChoice(nil);
        completion(nil);
        return;
    }
    [ISHDiagnosticsStore recordBreadcrumb:@"session.resumePicker.presented"
                                  details:@{@"slots": @(slots.count),
                                            @"host": NSStringFromClass(host.class)}];
    // An ISHActionSheet alert, because this one holds the boot. A Mac draws an
    // action sheet as one row of buttons, and an alert may be drawn the same
    // way (not checked on a Mac). Several saved sessions, each titled with a
    // hostname, a process count and a date, would not fit in that row. So on
    // a Mac this becomes a list that has to be answered.
    ISHActionSheet *sheet = [ISHActionSheet
        alertWithTitle:NSLocalizedString(@"Resume a session?", @"Resume picker title")
               message:slots.count == 1
                       ? NSLocalizedString(@"AOK-Workstation saved this session. Pick it up, or start fresh.", @"Resume picker message, one saved session")
                       : NSLocalizedString(@"AOK-Workstation has saved sessions. Pick one up, or start fresh.", @"Resume picker message, several saved sessions")];

    NSDateFormatter *when = [[NSDateFormatter alloc] init];
    when.dateStyle = NSDateFormatterShortStyle;
    when.timeStyle = NSDateFormatterShortStyle;

    for (NSDictionary *slot in slots) {
        // An image this build cannot load, or whose root is gone, is offered
        // as nothing but a deletion: choosing it would boot instead, which
        // looks like the resume silently failing.
        BOOL loadable = ISHSessionSlotResumable(slot);
        [sheet addActionWithTitle:ISHSessionSlotTitle(slot, when)
                            style:UIAlertActionStyleDefault
                          handler:^(__unused UIAlertAction *a) {
            if (!loadable) {
                ISHSessionSetResumeChoice(nil);
                [NSFileManager.defaultManager removeItemAtPath:slot[@"path"] error:nil];
                completion(nil);
                return;
            }
            // Next runloop turn: this sheet is still dismissing, and presenting
            // the second one from inside its own handler races that.
            dispatch_async(dispatch_get_main_queue(), ^{
                ISHSessionPresentResumeDisposition(host, slot, completion);
            });
        }];
    }

    // One session: straight to "are you sure", then a regular launch. Several:
    // the picker, to choose which.
    NSDictionary *onlySlot = slots.count == 1 ? slots.firstObject : nil;
    [sheet addActionWithTitle:onlySlot != nil ? NSLocalizedString(@"Delete Saved Session\u2026", @"Resume picker action, one saved session")
                                              : NSLocalizedString(@"Delete a Saved Session\u2026", @"Resume picker action, several saved sessions")
                        style:UIAlertActionStyleDestructive
                      handler:^(__unused UIAlertAction *a) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (onlySlot != nil)
                ISHSessionConfirmDeleteOnly(host, onlySlot, completion);
            else
                ISHSessionPresentDeletePicker(host, completion);
        });
    }];

    [sheet addActionWithTitle:NSLocalizedString(@"Start a New Session", @"Resume picker action")
                        style:UIAlertActionStyleDefault
                      handler:^(__unused UIAlertAction *a) {
        // The images are KEPT. "New session" is about this launch, not about
        // throwing away what is on disk -- deleting somebody's saved work
        // because they wanted a fresh prompt is not a thing to do quietly.
        ISHSessionSetResumeChoice(nil);
        completion(nil);
    }];

    [sheet presentFromViewController:host source:nil];
}

void ISHSaveSessionThen(UIViewController *host, void (^started)(void),
                        void (^finished)(int err, const struct checkpoint_status *ck)) {
    ISHSuspendSessionConfirmGPUThen(host, @"Save", ^(BOOL leaveOutGPU) {
        if (started != nil)
            started();
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int err = ISHSuspendSessionSaveNow(leaveOutGPU);
            struct checkpoint_status ck;
            checkpoint_get_status(&ck);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (finished != nil)
                    finished(err, &ck);
            });
        });
    });
}

void ISHSuspendAndExitAfterAsking(UIViewController *host, void (^started)(void),
                                  void (^finished)(void (^proceed)(void))) {
    UIAlertController *confirm = [UIAlertController
        alertControllerWithTitle:NSLocalizedString(@"Suspend and exit?", @"Suspend and exit confirmation title")
                         message:NSLocalizedString(@"AOK-Workstation writes this session to disk and stops. You close it, "
                                 @"and the next launch picks it up where you left it.", @"Suspend and exit confirmation message")
                  preferredStyle:UIAlertControllerStyleAlert];
    [confirm addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Suspend and Exit", @"Suspend and exit confirmation button")
                                                style:UIAlertActionStyleDefault
                                              handler:^(__unused UIAlertAction *go) {
        // The Wayland desktop and GPU programs cannot be saved: ask first.
        ISHSuspendSessionConfirmGPUThen(host, @"Suspend", ^(BOOL leaveOutGPU) {
            if (started != nil)
                started();
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                // Returns on success too, with the final screen up (566 and
                // earlier exited here instead).
                int err = ISHSuspendSessionSuspendAndStop(leaveOutGPU);
                struct checkpoint_status ck;
                checkpoint_get_status(&ck);
                NSString *refusal = ck.last_refusal[0] != '\0' ? @(ck.last_refusal) : nil;
                dispatch_async(dispatch_get_main_queue(), ^{
                    void (^proceed)(void) = ^{
                        if (err >= 0 || host.presentedViewController != nil)
                            return;
                        UIAlertController *alert = [UIAlertController
                            alertControllerWithTitle:NSLocalizedString(@"Session not suspended", @"Alert title")
                                             message:refusal ?: NSLocalizedString(@"AOK-Workstation could not write the session.", @"Session save failure message")
                                      preferredStyle:UIAlertControllerStyleAlert];
                        [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button")
                                                                  style:UIAlertActionStyleCancel
                                                                handler:nil]];
                        [host presentViewController:alert animated:YES completion:nil];
                    };
                    if (finished != nil)
                        finished(proceed);
                    else
                        proceed();
                });
            });
        });
    }]];
    [confirm addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Alert button")
                                                style:UIAlertActionStyleCancel
                                              handler:nil]];
    if (host.presentedViewController == nil)
        [host presentViewController:confirm animated:YES completion:nil];
}

void ISHPresentSessionNotSavedAlert(UIViewController *host, const struct checkpoint_status *ck) {
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:NSLocalizedString(@"Session not saved", @"alert title")
                         message:ck->last_refusal[0] != '\0'
                                 ? @(ck->last_refusal)
                                 : NSLocalizedString(@"AOK-Workstation could not write the session.", @"alert message when saving the session failed")
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"OK", @"alert button")
                                              style:UIAlertActionStyleDefault
                                            handler:nil]];
    [host presentViewController:alert animated:YES completion:nil];
}

void ISHSuspendSessionConfirmGPUThen(UIViewController *host, NSString *verb,
                                     void (^proceed)(BOOL leaveOutGPU)) {
    char names[192];
    unsigned holders = checkpoint_gpu_holders(names, sizeof(names));
    // A process in a namespace of its own (a sandbox, or a systemd service's
    // private mounts) cannot be saved either, and a plain save refuses it; on
    // a systemd root there is always one. The same choice, in its own words.
    char sandboxed[192];
    unsigned sandboxes = holders == 0 ? checkpoint_sandboxed(sandboxed, sizeof(sandboxed)) : 0;
    if ((holders == 0 && sandboxes == 0) || host == nil) {
        proceed(NO);
        return;
    }
    // verb is a token, "Suspend" or "Save" (the only two callers), not display
    // text: each combination is a whole sentence so it can be translated.
    BOOL suspending = [verb isEqualToString:@"Suspend"];
    NSString *format;
    NSString *title = NSLocalizedString(@"The Wayland desktop can't be saved", @"GPU warning alert title");
    if (holders == 0) {
        title = NSLocalizedString(@"Some programs can't be saved", @"Sandbox warning alert title, before a save or suspend");
        format = suspending
            ? NSLocalizedString(@"In a sandbox (namespaces of its own), which a saved session cannot carry: %s. "
                                @"Suspend anyway and everything else is saved, but what is sandboxed will be gone when the session resumes.",
                                @"Sandbox warning before suspending; %s names one or more programs")
            : NSLocalizedString(@"In a sandbox (namespaces of its own), which a saved session cannot carry: %s. "
                                @"Save anyway and everything else is saved, but what is sandboxed keeps running now, and will be missing from a resume of this save.",
                                @"Sandbox warning before saving; %s names one or more programs");
        memcpy(names, sandboxed, sizeof(names));
    } else if (suspending) {
        format = holders == 1
            ? NSLocalizedString(@"%s is using the GPU, and what it holds there lives in the app, outside the session. "
                                @"Suspend anyway and everything else is saved, but the Wayland desktop and "
                                @"every program in it will be gone when the session resumes — any unsaved work in them is lost.",
                                @"GPU warning before suspending; %s names one program")
            : NSLocalizedString(@"%s are using the GPU, and what they hold there lives in the app, outside the session. "
                                @"Suspend anyway and everything else is saved, but the Wayland desktop and "
                                @"every program in it will be gone when the session resumes — any unsaved work in them is lost.",
                                @"GPU warning before suspending; %s names several programs");
    } else {
        format = holders == 1
            ? NSLocalizedString(@"%s is using the GPU, and what it holds there lives in the app, outside the session. "
                                @"Save anyway and everything else is saved, but the Wayland desktop and "
                                @"every program in it keep running now, and will be missing from a resume of this save — any unsaved work in them is lost.",
                                @"GPU warning before saving; %s names one program")
            : NSLocalizedString(@"%s are using the GPU, and what they hold there lives in the app, outside the session. "
                                @"Save anyway and everything else is saved, but the Wayland desktop and "
                                @"every program in it keep running now, and will be missing from a resume of this save — any unsaved work in them is lost.",
                                @"GPU warning before saving; %s names several programs");
    }
    NSString *message = [NSString stringWithFormat:format, names];
    UIAlertController *alert =
        [UIAlertController alertControllerWithTitle:title
                                            message:message
                                     preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:suspending ? NSLocalizedString(@"Suspend Anyway", @"GPU warning button")
                                                               : NSLocalizedString(@"Save Anyway", @"GPU warning button")
                                              style:UIAlertActionStyleDestructive
                                            handler:^(__unused UIAlertAction *a) {
        proceed(YES);
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"Cancel", @"Alert button")
                                              style:UIAlertActionStyleCancel
                                            handler:nil]];
    // Next turn: callers are inside another alert's handler, and presenting
    // while that one is still going away is dropped as "already presenting".
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *top = host;
        while (top.presentedViewController != nil && !top.presentedViewController.isBeingDismissed)
            top = top.presentedViewController;
        [top presentViewController:alert animated:YES completion:nil];
    });
}

// Write the session and GO, which is a different thing from saving one.
//
// A save is a copy: the image is written and the guest carries straight on, so
// two saves in a row are two photographs of a machine that never stopped. A
// suspend is a departure -- the point is to put the machine down and have the
// next launch be the one that continues it. Without this the only way to do
// that was /AOK/tools/suspend.sh from inside the guest, which arrives at
// ios_handle_guest_suspend below and ends the same way.
//
// Stopping the machine matters as much as writing the image: the image
// describes the guest as it was when the freeze stopped it, while the root
// keeps changing for as long as anything is running. Every millisecond the
// guest runs on past the save is a millisecond the filesystem drifts from the
// image that will be resumed onto it. Up to 566 exit(0) on the next line did
// the stopping; it does not exit any more, so the stop is CKPT_SAVE_AND_HALT
// and the guest stays frozen.
// A window above everything, with no way out of it, kept alive by the static.
//
// Shown when the app has nothing left to do and the person should close it.
// Up to 566 these paths called exit(0) instead. They no longer do: Apple's
// HIG asks apps not to terminate themselves, and a reviewer reads an app that
// vanishes as one that crashed -- which is the entire objection, since the
// feature is otherwise deliberate and confirmed. Closing the app is the same
// two seconds of the person's time and none of the ambiguity.
//
// Its own UIWindow rather than a presented controller: whatever brought the
// app here, nothing on screen is live any more. After a Suspend every guest
// task is frozen and the terminals behind this are showing a machine that has
// stopped; after a filesystem change the root being shown is not the one the
// next launch will use. A window above UIWindowLevelAlert covers the lot
// without having to find and dismiss each terminal, applet and alert.
static UIWindow *ishFinalScreenWindow;

void ISHPresentFinalScreen(NSString *_Nonnull title, NSString *_Nonnull message) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (ishFinalScreenWindow != nil)
            return;
        UIWindowScene *scene = nil;
        for (UIScene *candidate in UIApplication.sharedApplication.connectedScenes) {
            if (![candidate isKindOfClass:UIWindowScene.class])
                continue;
            if (candidate.activationState == UISceneActivationStateForegroundActive) {
                scene = (UIWindowScene *) candidate;
                break;
            }
            if (scene == nil)
                scene = (UIWindowScene *) candidate;
        }
        if (scene == nil)
            return;

        UILabel *titleLabel = [UILabel new];
        titleLabel.text = title;
        titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleTitle2];
        titleLabel.adjustsFontForContentSizeCategory = YES;
        titleLabel.textAlignment = NSTextAlignmentCenter;
        titleLabel.numberOfLines = 0;

        UILabel *messageLabel = [UILabel new];
        messageLabel.text = message;
        messageLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
        messageLabel.adjustsFontForContentSizeCategory = YES;
        messageLabel.textAlignment = NSTextAlignmentCenter;
        messageLabel.textColor = UIColor.secondaryLabelColor;
        messageLabel.numberOfLines = 0;

        UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[titleLabel, messageLabel]];
        stack.axis = UILayoutConstraintAxisVertical;
        stack.spacing = 12;
        stack.translatesAutoresizingMaskIntoConstraints = NO;

        UIViewController *controller = [UIViewController new];
        controller.view.backgroundColor = UIColor.systemBackgroundColor;
        [controller.view addSubview:stack];
        [NSLayoutConstraint activateConstraints:@[
            [stack.centerYAnchor constraintEqualToAnchor:controller.view.centerYAnchor],
            [stack.leadingAnchor constraintEqualToAnchor:controller.view.layoutMarginsGuide.leadingAnchor constant:16],
            [stack.trailingAnchor constraintEqualToAnchor:controller.view.layoutMarginsGuide.trailingAnchor constant:-16],
        ]];

        UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
        window.windowLevel = UIWindowLevelAlert + 1;
        window.rootViewController = controller;
        [window makeKeyAndVisible];
        ishFinalScreenWindow = window;
    });
}
