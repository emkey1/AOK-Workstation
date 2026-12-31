//
//  AppDelegate+Boot.m
//  AOK-Workstation
//
//  Booting the guest: +ensureBooted and -boot, which mount the root and its
//  companions, provision it, register the app's devices, choose swap, resume
//  a saved session or start init, and record each stage; with the helpers
//  only they use.
//

#import "AppDelegateInternal.h"
#include <resolv.h>
#include <arpa/nameser.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <ctype.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <stdatomic.h>
#if __has_include(<Network/Network.h>)
#import <Network/Network.h>
#endif
#import <MetricKit/MetricKit.h>
#import "AboutViewController.h"
#import "AppDelegate.h"
#import "AppGroup.h"
#import "CurrentRoot.h"
#import "Diagnostics.h"
#import "DiagnosticsBridge.h"
#import "GameControllers.h"
#import "GuestFileBridge.h"
#import "iOSFS.h"
#import "SceneDelegate.h"
#import "AudioDevice.h"
#import "AudioALSA.h"
#import "PasteboardDevice.h"
#import "URLDevice.h"
#import "NotificationDevice.h"
#import "LocationDevice.h"
#import "MicDevice.h"
#import "AudioPlayerEngine.h"
#import "SwapFilePicker.h"
#import "NSObject+SaneKVO.h"
#import "Roots.h"
#import "Terminal.h"
#import "TerminalViewController.h"
#import "TipJarViewController.h"
#import "NativeUserForm.h"
#include "kernel/checkpoint.h"
#include "kernel/BatteryStatus.h"
#import "UserPreferences.h"
#import "UIApplication+OpenURL.h"
#import "UIViewController+Extras.h"
#import "WorkspaceViewController.h"
#import "WorkspaceTestHooks.h"
#include "kernel/init.h"
#include "kernel/native_root.h"
#include "kernel/guest_sshd.h"
#include "kernel/foreign_exec.h"
#include "kernel/calls.h"
#include "kernel/task.h"
#include "fs/dyndev.h"
#include "fs/devices.h"
#include "fs/virtgpu.h"
#include "fs/input.h"
#include "tools/fakefs.h"
#include "fs/path.h"
#include "fs/real.h"
#include "fs/tty.h"
#include "app/RTCDevice.h"
#include "util/sync.h"
#include "app/LocationDevice.h"
#include "fs/fake-db.h"
#include "kernel/swap.h"
#include "kernel/zswap.h"
#include "fs/sockrestart.h"
#include "fs/sock.h"
#import <os/log.h>
#import <os/lock.h>
#include "platform/platform.h"

// The directory holding the swap file on external storage, while this process
// is using it. Security-scoped access is started once, when the file is opened,
// and stopped only if the pager did not take the file: the pager holds the file
// until the process ends, and access that iOS grants to a running process is
// not taken back while it is in the background.
static NSURL *_Nullable swapExternalURL;

static void ISHReleaseExternalSwapAccess(void) {
    [swapExternalURL stopAccessingSecurityScopedResource];
    swapExternalURL = nil;
}

// Opens `.aok-swap` in the directory the user chose for swap (Settings, then the
// picker ISHSuspendGuardEnterForeground shows), or returns -1 and says why. A
// stale bookmark is renewed while access is held, as Apple asks, so a drive
// that was renamed or reformatted is followed rather than lost.
static int ISHOpenExternalSwapFile(void) {
    UserPreferences *prefs = UserPreferences.shared;
    NSData *bookmark = prefs.swapExternalBookmark;
    if (bookmark == nil) {
        NSLog(@"swap: external storage is on but no directory has been chosen; swap stays off");
        return -1;
    }
    BOOL stale = NO;
    NSError *error = nil;
    NSURL *url = [NSURL URLByResolvingBookmarkData:bookmark
                                           options:0
                                     relativeToURL:nil
                               bookmarkDataIsStale:&stale
                                             error:&error];
    if (url == nil) {
        NSLog(@"swap: the swap directory cannot be found (is the drive attached?): %@; swap stays off", error);
        return -1;
    }
    // NO here is not a refusal by itself: a directory that needs no grant (one
    // inside the app's own storage) answers NO and is still usable. Whether the
    // open below succeeds is the real answer; `accessing` only says whether
    // there is a grant to give back.
    BOOL accessing = [url startAccessingSecurityScopedResource];
    if (stale) {
        NSData *renewed = [url bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
        if (renewed != nil)
            prefs.swapExternalBookmark = renewed;
    }
    NSString *path = [url.path stringByAppendingPathComponent:@".aok-swap"];
    int fd = open(path.fileSystemRepresentation, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        NSLog(@"swap: cannot open %@: %s; swap stays off", path, strerror(errno));
        if (accessing)
            [url stopAccessingSecurityScopedResource];
        return -1;
    }
    if (accessing)
        swapExternalURL = url;
    NSLog(@"swap: using %@", path);
    return fd;
}

// Dispatches boot work to a background queue while holding an assertion, so the
// mount cannot be interrupted by suspension. Replaces a bare dispatch_async;
// the block body is unchanged.
static void ISHDispatchBootWork(NSString *name, void (^work)(void)) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        ISHRunHoldingBackgroundAssertion(name, work);
    });
}

static NSString *BootMountRecovery(intptr_t err) {
    if (err == _EINVAL) {
        return NSLocalizedString(@"The filesystem metadata database may be incompatible or corrupt. Choose another filesystem or reimport this one.", @"Boot failure recovery advice");
    }
    if (err == _EACCES || err == _EPERM) {
        return NSLocalizedString(@"iOS denied access to the filesystem files. Restart the app; if it still fails, choose another filesystem or reimport this one.", @"Boot failure recovery advice");
    }
    if (err == _ENOSPC) {
        return NSLocalizedString(@"Free storage space on the device, then restart AOK-Workstation.", @"Boot failure recovery advice");
    }
    return NSLocalizedString(@"Choose another filesystem or reimport this one.", @"Boot failure recovery advice");
}

// "It wasn't there" is the ordinary first-launch outcome for a directory we are
// about to create, not a failure worth logging.
static BOOL ISHIsFileNotFoundError(NSError *error) {
    if (error == nil)
        return YES;
    return [error.domain isEqualToString:NSCocoaErrorDomain] &&
           (error.code == NSFileNoSuchFileError || error.code == NSFileReadNoSuchFileError);
}

// One tiny launcher per Workspace applet, written into /AOK/persist/bin so a
// shell can open a GUI window: `ws-filemanager /etc`, `ws-markdown README.md`.
// They talk to /proc/ish/workspace (see fs/proc/ish.c).
//
// Shell scripts rather than compiled binaries, even though /AOK/persist/bin is
// documented as the place for aarch64 binaries. Three reasons: they are four
// lines; a script runs under an i386 or riscv64 root without caring which ELF
// we shipped; and a user can read one to see exactly what it does to their
// system, which for something that talks to the app is worth more than speed.
//
// The `ws-` prefix is not decoration. /AOK/persist/bin is FIRST on PATH, and
// several tool identifiers collide with real commands -- `info` is GNU info,
// `status`, `clock` and `browser` are plausible names for anything. Shipping a
// bare `info` that opened a GUI panel would be exactly the class of shadowing
// that got SmallCLUE's `less` excluded. The prefix also makes the whole set
// discoverable: `ws-` then TAB.
static void ISHWriteWorkspaceLaunchers(NSURL *binURL) {
    if (binURL == nil)
        return;
    // Rewritten on every launch so they track the app, but ONLY over files
    // carrying this marker: /AOK/persist survives reinstalls and belongs to
    // the user, so anything of theirs that happens to share a name is left
    // alone rather than silently replaced.
    // It keeps the app's old name, iSH-AOK: launchers written before the
    // rename carry it, and a new marker would leave them stale forever.
    static NSString *const marker = @"# iSH-AOK Workspace launcher -- generated, edits are overwritten";
    // Launcher name -> the tool name /proc/ish/workspace takes. Mostly the
    // same word. Three applets were renamed on screen after their tool names
    // were fixed, and a user looks for the name they see: the Wayland applet
    // is the tool "display", Desktops is "workspaces" and Quick Actions is
    // "shortcuts". Each is on the bridge's list (ISHWorkspaceOpenableToolIdentifiers
    // in WorkspaceViewController.m); a launcher for a tool that is not would
    // only ever print EINVAL.
    NSDictionary<NSString *, NSString *> *launchers = @{
        @"motepad": @"motepad", @"filemanager": @"filemanager", @"markdown": @"markdown",
        @"imageviewer": @"imageviewer", @"videoplayer": @"videoplayer", @"audio": @"audio",
        @"transcode": @"transcode",
        @"music": @"audio", @"equalizer": @"equalizer", @"eq": @"equalizer",
        @"sound": @"sound", @"notifications": @"notifications",
        @"browser": @"browser", @"llm": @"llm", @"filesystems": @"filesystems",
        @"storage": @"storage", @"monitor": @"monitor", @"networks": @"networks",
        @"status": @"status", @"settings": @"settings", @"themes": @"themes",
        @"launcher": @"launcher", @"clock": @"clock", @"info": @"info",
        @"diagnostics": @"diagnostics", @"sessions": @"sessions",
        @"wayland": @"display", @"desktops": @"workspaces", @"quickactions": @"shortcuts",
    };
    for (NSString *name in [launchers.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        NSString *tool = launchers[name];
        NSURL *url = [binURL URLByAppendingPathComponent:
            [NSString stringWithFormat:@"ws-%@", name]];
        NSString *existing = [NSString stringWithContentsOfURL:url
                                                      encoding:NSUTF8StringEncoding error:NULL];
        if (existing != nil && ![existing containsString:marker])
            continue;   // somebody else's file of the same name; do not touch it
        NSString *script = [NSString stringWithFormat:
            @"#!/bin/sh\n"
            @"%@\n"
            @"# Opens the %@ applet in Workspace. Without a Workspace-hosted\n"
            @"# session there is nothing to open into, so this says so and stops\n"
            @"# rather than writing a request nobody will answer.\n"
            @"case \"$(head -1 /proc/ish/workspace 2>/dev/null)\" in\n"
            @"    hosted=1) ;;\n"
            @"    *) echo \"${0##*/}: no Workspace is running\" >&2; exit 1 ;;\n"
            @"esac\n"
            @"if [ $# -gt 0 ]; then\n"
            @"    # The bridge takes absolute paths only: by the time the request\n"
            @"    # reaches the app, this shell's cwd means nothing to it. A web\n"
            @"    # address goes as it is (the video player plays streams).\n"
            @"    case \"$1\" in /*|http://*|https://*) p=$1 ;; *) p=\"$PWD/$1\" ;; esac\n"
            @"    printf 'open %@ %%s\\n' \"$p\" > /proc/ish/workspace\n"
            @"else\n"
            @"    printf 'open %@\\n' > /proc/ish/workspace\n"
            @"fi\n", marker, name, tool, tool];
        NSError *writeError = nil;
        if (![script writeToURL:url atomically:YES
                       encoding:NSUTF8StringEncoding error:&writeError]) {
            NSLog(@"Could not write Workspace launcher ws-%@: %@", name, writeError);
            continue;
        }
        chmod(url.fileSystemRepresentation, 0755);
    }
}

// The sibling of ISHPersistHostURL -- a real, writable, host-backed
// directory mounted at /AOK/roots the same way /AOK/persist is mounted, purely
// so other installed roots can be exposed as real (mkdir'd) subdirectories
// under it -- is ISHRootsExposureDirectoryURL() in AppGroup.m, because Roots.m
// needs it too (renaming a root moves its mount point). Distinct from
// AOK/persist/roots, which is the cached-archive-download directory (Roots.h).

// Sibling of ISHPersistHostURL (AppGroup.m), but a fakefs (data/ dir + meta.db SQLite
// metadata, same on-disk layout as an installed root) instead of a realfs
// directory. Mounted at /AOK/fakefs on every boot, shared across all
// installed roots. Complements /AOK/persist: persist is host-backed and
// reachable from outside AOK-Workstation, but flattens Linux ownership and can't
// hold device nodes; fakefs preserves full Linux metadata (uid/gid, modes,
// device nodes, hardlinks), so cross-root trees that need real filesystem
// semantics -- e.g. a debootstrap'd rootfs -- can durably live here.
static NSURL *AOKSharedFakefsDirectoryURL(void) {
    NSURL *containerURL = ContainerURL();
    if (containerURL == nil)
        return nil;
    return [[containerURL URLByAppendingPathComponent:@"AOK" isDirectory:YES]
            URLByAppendingPathComponent:@"fakefs" isDirectory:YES];
}

// The root to boot exists: one is selected, and a name ISH_BOOT_ROOT gives is
// an installed root. 0, or the failure recorded.
static intptr_t BootCheckRootToBoot(NSString *bootRoot) {
    if (bootRoot == nil) {
        return RecordBootFailure(_ENOENT,
                                 @"boot.root.none",
                                 NSLocalizedString(@"No boot filesystem is selected", @"Boot failure alert title"),
                                 NSLocalizedString(@"AOK-Workstation cannot boot because no active filesystem is configured.", @"Boot failure reason"),
                                 NSLocalizedString(@"Open Filesystems and choose or import a root filesystem.", @"Boot failure recovery advice"),
                                 @{@"rootCount": @(Roots.instance.roots.count)});
    }
    // ISH_BOOT_ROOT names the root outright, so a name with no root behind it
    // stops here, by name, rather than booting some other root in its place.
    if (Roots.instance.bootRootOverride != nil) {
        NSArray<NSString *> *installed = Roots.instance.roots.array ?: @[];
        if (![installed containsObject:bootRoot]) {
            return RecordBootFailure(_ENOENT,
                                     @"boot.root.override.missing",
                                     NSLocalizedString(@"The requested boot filesystem does not exist", @"Boot failure alert title"),
                                     [NSString stringWithFormat:NSLocalizedString(@"ISH_BOOT_ROOT asks for \"%@\", which is not an installed filesystem.", @"Boot failure reason"), bootRoot],
                                     [NSString stringWithFormat:NSLocalizedString(@"Launch without ISH_BOOT_ROOT, or name one of: %@.", @"Boot failure recovery advice"),
                                      [installed componentsJoinedByString:@", "]],
                                     @{@"root": bootRoot,
                                       @"installed": installed});
        }
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.override"
                                       details:@{@"root": bootRoot,
                                                 @"defaultRoot": Roots.instance.defaultRoot ?: @""}];
    }
    return 0;
}

// The root's directory, data and meta.db are there; mount it as / and make the
// first process. 0, or the failure recorded.
static intptr_t BootMountRoot(NSString *bootRoot, NSString *guestABI) {
    NSURL *root = [Roots.instance rootUrl:bootRoot];
    NSURL *rootData = [root URLByAppendingPathComponent:@"data" isDirectory:YES];
    NSURL *rootMetadata = [root URLByAppendingPathComponent:@"meta.db" isDirectory:NO];
    BOOL isDirectory = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:root.path isDirectory:&isDirectory] || !isDirectory) {
        return RecordBootFailure(_ENOENT,
                                 @"boot.root.directory.missing",
                                 NSLocalizedString(@"Selected filesystem is missing", @"Boot failure alert title"),
                                 NSLocalizedString(@"The active filesystem points to a root directory that is not present on disk.", @"Boot failure reason"),
                                 NSLocalizedString(@"Choose another filesystem or reimport this one.", @"Boot failure recovery advice"),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @"",
                                   @"path": root.path ?: @""});
    }
    isDirectory = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:rootData.path isDirectory:&isDirectory] || !isDirectory) {
        return RecordBootFailure(_ENOENT,
                                 @"boot.root.data.missing",
                                 NSLocalizedString(@"Selected filesystem is incomplete", @"Boot failure alert title"),
                                 NSLocalizedString(@"The active filesystem directory exists, but its data directory is missing.", @"Boot failure reason"),
                                 NSLocalizedString(@"Choose another filesystem or reimport this one.", @"Boot failure recovery advice"),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @"",
                                   @"path": rootData.path ?: @""});
    }
    isDirectory = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:rootMetadata.path isDirectory:&isDirectory] || isDirectory) {
        return RecordBootFailure(_ENOENT,
                                 @"boot.root.metadata.missing",
                                 NSLocalizedString(@"Selected filesystem metadata is missing", @"Boot failure alert title"),
                                 NSLocalizedString(@"The active filesystem data exists, but its fakefs metadata database is missing.", @"Boot failure reason"),
                                 NSLocalizedString(@"Choose another filesystem or reimport this one.", @"Boot failure recovery advice"),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @"",
                                   @"path": rootMetadata.path ?: @""});
    }

    // / reports /dev/sda as its source in /proc/mounts, matching what
    // /proc/diskstats and /sys/block call the guest's one block device; see
    // mount_root in kernel/init.c. Not the app group container path this is
    // stored at, and no longer the root's name either.
    intptr_t err = mount_root(&fakefs, rootData.fileSystemRepresentation);
    if (err < 0) {
        return RecordBootFailure(err,
                                 @"boot.root.mount.failed",
                                 NSLocalizedString(@"Boot failed while mounting the filesystem", @"Boot failure alert title"),
                                 NSLocalizedString(@"AOK-Workstation found the selected filesystem, but fakefs could not mount it.", @"Boot failure reason"),
                                 BootMountRecovery(err),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @"",
                                   @"path": rootData.path ?: @""});
    }
    [ISHDiagnosticsStore recordLaunchStage:@"boot.root.mounted"
                                   details:@{@"root": bootRoot}];

    fs_register(&iosfs);
    fs_register(&iosfs_unsafe);

    // need to do this first so that we can have a valid current for the generic_mknod calls
    err = become_first_process();
    if (err < 0) {
        return RecordBootFailure(err,
                                 @"boot.first_process.failed",
                                 NSLocalizedString(@"Boot failed while creating init", @"Boot failure alert title"),
                                 NSLocalizedString(@"The filesystem was mounted, but the emulator could not create the first guest process.", @"Boot failure reason"),
                                 err == _ENOMEM
                                     ? NSLocalizedString(@"Close other apps and restart AOK-Workstation.", @"Boot failure recovery advice")
                                     : NSLocalizedString(@"Restart AOK-Workstation. If this repeats, open Diagnostics from recovery mode.", @"Boot failure recovery advice"),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @""});
    }
    [ISHDiagnosticsStore recordLaunchStage:@"boot.first_process.ready"];
    return 0;
}

// The device nodes and directories the app owns, repaired on every boot.
static void BootRepairCoreNodes(void) {
    // Repair or recreate the core device nodes the app owns. This keeps older
    // roots working when a device major/minor changes in a later app build.
    //
    // /dev/tty0 (the Linux "current VT" alias) exists only so systemd's
    // getty@tty1.service passes its ConditionPathExists=/dev/tty0 check and
    // puts a login on the console -- the condition only stat()s it; agetty
    // opens /dev/tty1. vconsole-setup stays skipped regardless (verified on
    // the CLI harness); a stray open of tty0 yields an unattached tty.
    // The swap area as a block device, so /proc/swaps has a real path to name.
    // The app builds /dev by hand and never reads dev_standard_nodes, so adding
    // the row in fs/dev.c reaches the CLI and fresh devtmpfs mounts but NOT the
    // main root the app ships -- this line is what puts it on a real device.
    EnsureCharacterDevice("/dev/aokswap0", S_IFBLK|0660, dev_make(AOKSWAP_MAJOR, DEV_AOKSWAP_MINOR));
    EnsureCharacterDevice("/dev/tty0", S_IFCHR|0666, dev_make(TTY_CONSOLE_MAJOR, 0));
    EnsureCharacterDevice("/dev/tty1", S_IFCHR|0666, dev_make(TTY_CONSOLE_MAJOR, 1));
    EnsureCharacterDevice("/dev/tty2", S_IFCHR|0666, dev_make(TTY_CONSOLE_MAJOR, 2));
    EnsureCharacterDevice("/dev/tty3", S_IFCHR|0666, dev_make(TTY_CONSOLE_MAJOR, 3));
    EnsureCharacterDevice("/dev/tty4", S_IFCHR|0666, dev_make(TTY_CONSOLE_MAJOR, 4));
    EnsureCharacterDevice("/dev/tty5", S_IFCHR|0666, dev_make(TTY_CONSOLE_MAJOR, 5));
    EnsureCharacterDevice("/dev/tty6", S_IFCHR|0666, dev_make(TTY_CONSOLE_MAJOR, 6));
    EnsureCharacterDevice("/dev/tty7", S_IFCHR|0666, dev_make(TTY_CONSOLE_MAJOR, 7));

    EnsureCharacterDevice("/dev/tty", S_IFCHR|0666, dev_make(TTY_ALTERNATE_MAJOR, DEV_TTY_MINOR));
    EnsureCharacterDevice("/dev/console", S_IFCHR|0666, dev_make(TTY_ALTERNATE_MAJOR, DEV_CONSOLE_MINOR));
    EnsureCharacterDevice("/dev/ptmx", S_IFCHR|0666, dev_make(TTY_ALTERNATE_MAJOR, DEV_PTMX_MINOR));

    EnsureCharacterDevice("/dev/null", S_IFCHR|0777, dev_make(MEM_MAJOR, DEV_NULL_MINOR));
    EnsureCharacterDevice("/dev/zero", S_IFCHR|0777, dev_make(MEM_MAJOR, DEV_ZERO_MINOR));
    EnsureCharacterDevice("/dev/full", S_IFCHR|0666, dev_make(MEM_MAJOR, DEV_FULL_MINOR));
    EnsureCharacterDevice("/dev/random", S_IFCHR|0666, dev_make(MEM_MAJOR, DEV_RANDOM_MINOR));
    EnsureCharacterDevice("/dev/urandom", S_IFCHR|0666, dev_make(MEM_MAJOR, DEV_URANDOM_MINOR));
    EnsureCharacterDevice("/dev/fuse", S_IFCHR|0666, dev_make(MISC_MAJOR, DEV_FUSE_MINOR));
    // Windows' waits and events for Wine (kernel/ntsync.c). Wine looks for the
    // node each time it starts, and goes the slow way without it.
    EnsureCharacterDevice("/dev/ntsync", S_IFCHR|0666, dev_make(MISC_MAJOR, DEV_NTSYNC_MINOR));
    // Network interfaces whose far end is a program (fs/tun.c).
    generic_mkdirat(AT_PWD, "/dev/net", 0755);
    EnsureCharacterDevice("/dev/net/tun", S_IFCHR|0666, dev_make(MISC_MAJOR, DEV_TUN_MINOR));
    // The virtual gamepad (fs/input.c), which the Display's on-screen pad and
    // the first controller connected to the device feed. Registered here, before anything in the guest can look, so it is
    // there from boot as a plugged-in controller is: nothing in the guest
    // watches for one arriving later (no udev daemon sends the uevent).
    // Further controllers get pads of their own as they connect
    // (app/GameControllers.m), after this has cleared the last run's nodes.
    if (input_gamepad_register(0) == 0) {
        generic_mkdirat(AT_PWD, "/dev/input", 0755);
        for (int pad = 0; pad < INPUT_MAX_DEVICES; pad++)
            ISHGameControllerSyncNode(pad);
    }
    // The GPU render node (fs/virtgpu.c, #484), when the renderer is linked in.
    if (virtgpu_available()) {
        generic_mkdirat(AT_PWD, "/dev/dri", 0755);
        EnsureCharacterDevice("/dev/dri/renderD128", S_IFCHR|0666, dev_make(DRM_MAJOR, DEV_VIRTGPU_RENDER_MINOR));
    }
    // The kernel log. The driver has always been here (fs/mem.c) but the node
    // never was, so every syslog daemon that starts with "open the kernel log"
    // failed on it -- busybox's klogd and rsyslog's imklog both read
    // /dev/kmsg. Mode matches Linux's 1:11 node: world-readable, and writes
    // are refused for everyone.
    EnsureCharacterDevice("/dev/kmsg", S_IFCHR|0644, dev_make(MEM_MAJOR, DEV_KMSG_MINOR));

    // Same idea one level up: the root is a device now (/proc/diskstats,
    // /sys/block, and / reporting /dev/sda), and a rootfs image has never
    // declared it in /etc/fstab. btop takes its whole disk list from fstab by
    // default, which is why its disk and io panels were empty on device even
    // after the two procfs files were made to agree. Adds a line only when
    // nothing declares "/" already; see kernel/init.c.
    ensure_root_fstab_entry();
    // /dev/fd and the three std* links -- see kernel/init.c. Called from both
    // here and the CLI so the two repair sets cannot drift apart again.
    ensure_dev_fd_links();

    generic_mkdirat(AT_PWD, "/dev/pts", 0755);

    // Linux ships /dev/shm as a (normally tmpfs-mounted) directory, mode 1777
    // like /tmp; some bundled roots' base tarballs don't include it and iSH
    // has no boot-time tmpfs auto-mount for it, so anything that needs POSIX
    // shm (wl_shm clients, sem_open, etc.) found no /dev/shm to open under.
    generic_mkdirat(AT_PWD, "/dev/shm", 01777);
    // mkdirat is an EEXIST no-op when the directory already exists, so a root
    // whose tarball (or an earlier boot) left /dev/shm with the wrong mode
    // kept it forever -- observed on-device as drwxr-xr-x root:root, which
    // makes every non-root shm_open() fail with EACCES until the guest's own
    // init mounts a tmpfs over it much later in boot. A Wayland session
    // started early ran labwc with a NULL keymap (wlroots couldn't allocate
    // the keymap shm file) and labwc exit()s the moment the first keyboard
    // attaches -- the Display applet's intermittent "Wayland session ended".
    // Enforce the mode on the existing directory too, like the "/" fix below.
    generic_setattrat(AT_PWD, "/dev/shm", (struct attr) {.type = attr_mode, .mode = S_IFDIR|01777}, false);

    // Same treatment for /tmp: Linux guarantees it 1777, but a rootfs tarball
    // (or an earlier bad boot) can leave it stricter, and then every non-root
    // session quietly loses the ability to create anything there. Observed
    // on-device: the Wayland Display session running as the default user
    // (su path) got EACCES on all its /tmp files -- rm, the debug log, the
    // ready-file handshake -- so the compositor died before its socket and
    // the applet could only say "Wayland session ended".
    generic_setattrat(AT_PWD, "/tmp", (struct attr) {.type = attr_mode, .mode = S_IFDIR|01777}, false);

    // Permissions and type metadata on / have been broken for a while, let's fix them.
    generic_setattrat(AT_PWD, "/", (struct attr) {.type = attr_mode, .mode = S_IFDIR|0755}, false);
    
    // The battery is published by sysfs itself now (/sys/class/power_supply,
    // fs/proc/root.c). What used to be here built BAT0 as directories and
    // symlinks inside the root's own /sys, which the sysfs mount below hid on
    // every boot.
    generic_mkdirat(AT_PWD, "/AOK", 0555);
}

// An empty /run, as every boot starts with: mv the last one to
// /tmp/old-run/[timestamp], create new /run and link to /var/run. And an empty
// /dev/shm, which goes with it.
static void BootEmptyRun(void) {
    generic_mkdirat(AT_PWD, "/tmp/old-run", 0755);
    const char *rename = getRenameRunDirString();
    generic_renameat(AT_PWD, "/run", AT_PWD, rename, 0);
    generic_mkdirat(AT_PWD, "/run", 0755);
    generic_unlinkat(AT_PWD, "/var/run");
    generic_symlinkat("/run", AT_PWD, "/var/run");
    // login records nobody in a file that is not there, and the terminal's
    // login can come before the boot script that makes it.
    struct fd *utmp = generic_open("/run/utmp", O_WRONLY_ | O_CREAT_, 0644);
    if (!IS_ERR(utmp))
        fd_close(utmp);
    empty_dev_shm();
}

// The app's own devices: 0, or the failure recorded for the first that will
// not register.
static intptr_t BootRegisterAppDevices(NSString *bootRoot, NSString *guestABI) {
    intptr_t err;
    // The app's own devices: each is registered, then given its node. If one
    // cannot be registered the boot stops with an alert naming it.
    //
    // Some titles and reasons are plain literals: a new NSLocalizedString key
    // needs nine translations in app/Localizable.xcstrings or
    // tools/check-string-catalogue.py, which gates a release tag, fails, and
    // these alerts appear only if a registration fails outright (a double
    // registration), which no user should ever see. Localising them means
    // adding the keys and their translations, then wrapping the strings.
    NSString *deviceRecovery = NSLocalizedString(@"Restart AOK-Workstation. If this repeats, open Diagnostics from recovery mode.", @"Boot failure recovery advice");
    const struct {
        struct dev_ops *ops;
        int major, minor;
        mode_t_ mode;
        const char *path;
        NSString *stage, *title, *reason;
    } devices[] = {
        {&clipboard_dev, DYN_DEV_MAJOR, DEV_CLIPBOARD_MINOR, S_IFCHR|0666, "/dev/clipboard",
         @"boot.device.clipboard.failed",
         NSLocalizedString(@"Boot failed while registering clipboard device", @"Boot failure alert title"),
         NSLocalizedString(@"The filesystem was mounted, but AOK-Workstation could not register /dev/clipboard.", @"Boot failure reason")},
        {(struct dev_ops *) &location_dev, DYN_DEV_MAJOR, DEV_LOCATION_MINOR, S_IFCHR|0666, "/dev/location",
         @"boot.device.location.failed",
         NSLocalizedString(@"Boot failed while registering location device", @"Boot failure alert title"),
         NSLocalizedString(@"The filesystem was mounted, but AOK-Workstation could not register /dev/location.", @"Boot failure reason")},
        // /dev/url: write a URL, iOS opens it. A device rather than a command,
        // so it composes with redirection and needs no binary in the guest
        // filesystem.
        {&url_dev, DYN_DEV_MAJOR, DEV_URL_MINOR, S_IFCHR|0666, "/dev/url",
         @"boot.device.url.failed",
         NSLocalizedString(@"Boot failed while registering URL device", @"Boot failure alert title"),
         NSLocalizedString(@"The filesystem was mounted, but AOK-Workstation could not register /dev/url.", @"Boot failure reason")},
        // /dev/notification: write a JSON object, iOS posts a local
        // notification. A device for the same reason as /dev/url.
        {&notification_dev, DYN_DEV_MAJOR, DEV_NOTIFICATION_MINOR, S_IFCHR|0666, "/dev/notification",
         @"boot.device.notification.failed",
         @"Boot failed while registering notification device",
         @"The filesystem was mounted, but AOK-Workstation could not register /dev/notification."},
        {(struct dev_ops *) &audio_dev, DYN_DEV_MAJOR, DEV_DSP_MINOR, S_IFCHR|0666, "/dev/dsp",
         @"boot.device.audio.failed",
         NSLocalizedString(@"Boot failed while registering audio device", @"Boot failure alert title"),
         NSLocalizedString(@"The filesystem was mounted, but AOK-Workstation could not register /dev/dsp.", @"Boot failure reason")},
        // /dev/mic: raw capture. Read-only, and the node says so (0444).
        {(struct dev_ops *) &mic_dev, DYN_DEV_MAJOR, DEV_MIC_MINOR, S_IFCHR|0444, "/dev/mic",
         @"boot.device.mic.failed",
         @"Boot failed while registering microphone device",
         @"The filesystem was mounted, but AOK-Workstation could not register /dev/mic."},
        // /dev/snd: the ALSA surface. alsa-lib's `hw` PCM plugin opens a
        // control node before it opens the PCM one, so all three are here.
        // Playback and capture share the same AudioOutput/AudioCapture cores
        // as /dev/dsp and /dev/mic.
        {(struct dev_ops *) &alsa_control_dev, DYN_DEV_MAJOR, DEV_SND_CONTROL_MINOR, S_IFCHR|0666, "/dev/snd/controlC0",
         @"boot.device.snd_control.failed",
         @"Boot failed while registering ALSA control device",
         @"The filesystem was mounted, but AOK-Workstation could not register /dev/snd/controlC0."},
        {(struct dev_ops *) &alsa_pcm_playback_dev, DYN_DEV_MAJOR, DEV_SND_PCM_PLAYBACK_MINOR, S_IFCHR|0666, "/dev/snd/pcmC0D0p",
         @"boot.device.snd_playback.failed",
         @"Boot failed while registering ALSA playback device",
         @"The filesystem was mounted, but AOK-Workstation could not register /dev/snd/pcmC0D0p."},
        {(struct dev_ops *) &alsa_pcm_capture_dev, DYN_DEV_MAJOR, DEV_SND_PCM_CAPTURE_MINOR, S_IFCHR|0666, "/dev/snd/pcmC0D0c",
         @"boot.device.snd_capture.failed",
         @"Boot failed while registering ALSA capture device",
         @"The filesystem was mounted, but AOK-Workstation could not register /dev/snd/pcmC0D0c."},
        // A real-time clock, read-only.
        {&rtc_dev, DEV_RTC_MAJOR, DEV_RTC_MINOR, S_IFCHR|0666, "/dev/rtc0",
         @"boot.device.rtc.failed",
         NSLocalizedString(@"Boot failed while registering clock device", @"Boot failure alert title"),
         NSLocalizedString(@"The filesystem was mounted, but AOK-Workstation could not register /dev/rtc0.", @"Boot failure reason")},
    };
    EnsureDirectory("/dev/snd", 0755);
    for (size_t i = 0; i < sizeof(devices) / sizeof(devices[0]); i++) {
        err = dyn_dev_register(devices[i].ops, DEV_CHAR, devices[i].major, devices[i].minor);
        if (err != 0) {
            return RecordBootFailure(err, devices[i].stage, devices[i].title, devices[i].reason, deviceRecovery,
                                     @{@"root": bootRoot,
                                       @"guestABI": guestABI ?: @"",
                                       @"path": @(devices[i].path)});
        }
        EnsureCharacterDevice(devices[i].path, devices[i].mode, dev_make(devices[i].major, devices[i].minor));
    }
    EnsureSymlink("/dev/rtc", "/dev/rtc0");
    return 0;
}

// This root's ssh host key, before anything starts sshd: the one all of them
// share, or its own back where that was put aside (Settings -> sshd).
static void BootApplySharedHostKey(NSString *bootRoot) {
    BOOL shared = UserPreferences.shared.sharedSSHHostKey;
    NSURL *store = ISHSharedHostKeyDirectoryURL();
    int err = 0;
    if (shared) {
        err = store != nil ? guest_host_keys_apply(store.fileSystemRepresentation) : _EIO;
    } else {
        err = guest_host_keys_restore();
        if (store != nil)
            guest_host_keys_forget(store.fileSystemRepresentation);
    }
    if (shared || err != 0)
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.shared_host_key"
                                       details:@{@"root": bootRoot, @"shared": @(shared), @"error": @(err)}];
}

// /AOK, with a native root's provisioning and the login-shell repair that
// need it.
static void BootMountAOK(NSString *bootRoot, BOOL nativeRoot) {
    do_mount(&aokfs, NSBundle.mainBundle.resourcePath.UTF8String, "/AOK", "", MS_READONLY_);
    // A native root is provisioned at every boot, now that /AOK/native is
    // there to link to: the build's programs on PATH, the /etc files a root
    // needs (only where missing), the rc scripts (kernel/native_root.c). And
    // the host's time zone database at /usr/share/zoneinfo, before the zone
    // is written to /etc/localtime (ProvisionGuestHostFiles, below).
    if (nativeRoot) {
        int nativeErr = native_root_provision();
        int zoneErr = native_root_mount_zoneinfo();
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.native.provisioned"
                                       details:@{@"root": bootRoot,
                                                 @"error": @(nativeErr),
                                                 @"zoneinfoError": @(zoneErr)}];
    }
    // Any root: an account whose login shell is a native program this build
    // does not ship (/AOK/native/bash, dropped in September) gets one that
    // exists, or sshd, login and su all turn it away (kernel/native_root.c).
    int shellsRepaired = native_root_repair_login_shells();
    if (shellsRepaired != 0)
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.login_shells_repaired"
                                       details:@{@"root": bootRoot, @"result": @(shellsRepaired)}];
    BootApplySharedHostKey(bootRoot);
    // Every /AOK mount's source is a host container path: long, mostly a UUID,
    // and useless to the guest, so each names itself instead -- the same thing
    // Linux's own virtual filesystems do, where proc reports "proc" and a tmpfs
    // reports "tmpfs". Display only; mount->source still opens the real path.
    mount_set_display_source("/AOK", "aokfs");
}

// /AOK/persist, its bin/lib/etc and the Workspace launchers.
static void BootMountPersist(void) {
    NSURL *aokPersistURL = ISHPersistHostURL();
    if (aokPersistURL != nil) {
        NSError *persistError = nil;
        if ([NSFileManager.defaultManager createDirectoryAtURL:aokPersistURL
                                   withIntermediateDirectories:YES
                                                    attributes:nil
                                                         error:&persistError]) {
            // /AOK/persist is shared by every guest uid but owned at the host
            // by the app's own uid, so realfs reports each file there as owned
            // by whoever asks -- see MOUNT_ISH_SHARED_ (kernel/fs.h). It used
            // to be widened to world-writable on every launch instead, which
            // undid any chmod made there: an ssh key could never stay 0600.
            //
            // bin/lib/etc, created empty on every launch so they are simply
            // THERE to drop things into -- from the guest or from the Files
            // app -- rather than something a user has to know to mkdir.
            //
            // /AOK/persist/bin is first on the default PATH (see the PATH in
            // this file, main.c, DisplayViewController.m and kernel/init.c).
            // Putting a user directory first is safe here in a way it is not
            // for the SmallCLUE links: this one is EMPTY unless its owner puts
            // something in it, so it shadows nothing by default.
            //
            // What makes it worth having: AOK selects the guest ABI from each
            // ELF's own header, so an aarch64 binary runs under an i386 or
            // riscv64 root just as happily -- verified. Combined with persist
            // surviving root switches, a static binary dropped in here follows
            // you across every rootfs you ever install.
            for (NSString *sub in @[@"bin", @"lib", @"etc"]) {
                NSURL *subURL = [aokPersistURL URLByAppendingPathComponent:sub isDirectory:YES];
                NSError *subError = nil;
                if (![NSFileManager.defaultManager createDirectoryAtURL:subURL
                                           withIntermediateDirectories:YES
                                                            attributes:nil
                                                                 error:&subError] &&
                        ![NSFileManager.defaultManager fileExistsAtPath:subURL.path])
                    NSLog(@"Could not create /AOK/persist/%@: %@", sub, subError);
            }
            ISHWriteWorkspaceLaunchers([aokPersistURL
                URLByAppendingPathComponent:@"bin" isDirectory:YES]);
            int persistMountErr = do_mount(&realfs, aokPersistURL.fileSystemRepresentation, "/AOK/persist", "", MOUNT_ISH_SHARED_);
            if (persistMountErr >= 0)
                mount_set_display_source("/AOK/persist", "persist");
            if (persistMountErr < 0)
                NSLog(@"Could not mount /AOK/persist: %d", persistMountErr);
        } else {
            NSLog(@"Could not create /AOK/persist backing directory: %@", persistError);
        }
    }
}

// /AOK/roots, and every other installed root under it in the background.
static void BootMountOtherRoots(void) {
    // Expose every other installed root read-write under /AOK/roots/<name>,
    // so the booted guest can `mount -t fake /AOK/roots/<name>/data <point>`
    // and chroot into it -- e.g. running an i686 root's toolchain from an
    // aarch64 boot. /AOK/roots is a real, writable, host-backed directory
    // (mounted the same way /AOK/persist is, just above) rather than a
    // synthesized path under the read-only aokfs /AOK -- both because iSH's
    // path resolver requires every non-final path component to exist as a
    // real directory (fs/path.c), and because a real mkdir'd directory is
    // what makes the mountpoint show up in `ls` at all, matching ordinary
    // Linux mount semantics (mkdir the mountpoint, then mount onto it).
    //
    // The /AOK/roots mount itself is cheap (just opens a directory) and
    // stays synchronous. Mounting each SECONDARY root is not cheap: fakefs's
    // do_mount opens a SQLite connection and can run a migration/rebuild
    // pass over the whole tree (fs/fake-migrate.c, fs/fake-rebuild.c) --
    // with several installed roots this was slow enough, running inline on
    // the main thread during willFinishLaunching, to blow past iOS's launch
    // watchdog and get the app killed almost immediately after opening it.
    // Neither do_mount nor the migrate/rebuild path touches the calling
    // thread's `current` task pointer, so it's safe to defer to a background
    // queue -- these mounts just appear at /AOK/roots a moment after launch
    // instead of being guaranteed present before boot() returns.
    //
    // The per-root work is -[Roots exposeRootNamed:], not open code here, so a
    // root that appears at /AOK/roots later in the session -- which is what
    // renaming one now does -- is mounted by the same code, with the same
    // validity checks, locking and display source, as one present at launch.
    NSURL *aokRootsURL = ISHRootsExposureDirectoryURL();
    if (aokRootsURL != nil) {
        // Recreate fresh each boot so a root renamed/deleted since the last
        // boot doesn't leave a stale, unmountable directory behind.
        //
        // This used to be one removeItemAtURL of the whole directory with its
        // error discarded, and it was not working: on a device, /AOK/roots
        // held 15 entries where only 7 roots existed, the other 8 dating from
        // July while the directory around them was recreated that morning.
        // Empty leftovers are not harmless -- they are indistinguishable from
        // real roots in `ls /AOK/roots`, and chroot setups write mount-point
        // scaffolding (dev, proc, run, sys) into them, so they accrete content
        // and start to look genuine. They cannot be deleted from the app
        // either, because the app is right that they are not roots.
        //
        // Two changes. Remove entry by entry rather than all-or-nothing, so
        // one undeletable child cannot strand every other; and keep the error,
        // because an operation whose entire purpose is preventing stale state
        // must not fail silently.
        NSError *pruneError = nil;
        NSArray<NSURL *> *staleEntries =
            [NSFileManager.defaultManager contentsOfDirectoryAtURL:aokRootsURL
                                       includingPropertiesForKeys:nil
                                                          options:0
                                                            error:&pruneError];
        if (staleEntries == nil && pruneError != nil && !ISHIsFileNotFoundError(pruneError))
            NSLog(@"Could not list %@ to prune it: %@", aokRootsURL.path, pruneError);
        for (NSURL *stale in staleEntries) {
            NSError *entryError = nil;
            if (![NSFileManager.defaultManager removeItemAtURL:stale error:&entryError])
                NSLog(@"Could not prune stale root mount point %@: %@",
                        stale.lastPathComponent, entryError);
        }
        // Then the directory itself, so a fresh one gets the permissions below.
        NSError *removeError = nil;
        if (![NSFileManager.defaultManager removeItemAtURL:aokRootsURL error:&removeError] &&
                !ISHIsFileNotFoundError(removeError))
            NSLog(@"Could not remove %@ before recreating it: %@", aokRootsURL.path, removeError);
        NSError *rootsError = nil;
        if ([NSFileManager.defaultManager createDirectoryAtURL:aokRootsURL
                                   withIntermediateDirectories:YES
                                                    attributes:nil
                                                         error:&rootsError]) {
            // Shared by every guest uid, as /AOK/persist is: see the comment
            // at that mount above.
            int rootsMountErr = do_mount(&realfs, aokRootsURL.fileSystemRepresentation, "/AOK/roots", "", MOUNT_ISH_SHARED_);
            if (rootsMountErr >= 0)
                mount_set_display_source("/AOK/roots", "roots");
            if (rootsMountErr < 0) {
                NSLog(@"Could not mount /AOK/roots: %d", rootsMountErr);
            } else {
                NSOrderedSet<NSString *> *otherRootNames = Roots.instance.roots;
                // The guest starts before they are all there; what looks for one
                // meanwhile waits for it (mount_expect, kernel/fs.h).
                mount_expect("/AOK/roots");
                ISHDispatchBootWork(@"boot.secondary-mounts", ^{
                    // exposeRootNamed: skips the booted root itself.
                    for (NSString *otherRootName in otherRootNames)
                        [Roots.instance exposeRootNamed:otherRootName];
                    mount_expect_done("/AOK/roots");
                });
            }
        } else {
            NSLog(@"Could not create /AOK/roots backing directory: %@", rootsError);
        }
    }
}

// What BootMountSharedFakefs does in the background.
static void BootAttachSharedFakefs(NSURL *sharedFakefsURL) {
    int fakefsLockFd = ISHAppGroupTryAcquireNamedLock(@"fakefs", @"shared", YES, nil);
    if (fakefsLockFd < 0) {
        [ISHDiagnosticsStore recordLaunchStage:@"boot.fakefs.busy"];
        return;
    }
    NSString *metaPath = [sharedFakefsURL URLByAppendingPathComponent:@"meta.db" isDirectory:NO].path;
    if (![NSFileManager.defaultManager fileExistsAtPath:metaPath]) {
        // A directory without its metadata db is a half-created
        // remnant (crash between mkdir and the meta.db commit) and
        // is useless; clear it so init starts from a clean slate.
        [NSFileManager.defaultManager removeItemAtURL:sharedFakefsURL error:nil];
        struct fakefsify_error initErr;
        if (!fakefs_init_empty(sharedFakefsURL.fileSystemRepresentation, &initErr)) {
            NSLog(@"Could not create /AOK/fakefs backing filesystem: %s", initErr.message ?: "");
            [ISHDiagnosticsStore recordLaunchStage:@"boot.fakefs.initFailed"
                                           details:@{@"error": initErr.message ? @(initErr.message) : @""}];
            free(initErr.message);
            ISHAppGroupReleaseLock(fakefsLockFd);
            return;
        }
    }
    NSURL *fakefsDataURL = [sharedFakefsURL URLByAppendingPathComponent:@"data" isDirectory:YES];
    // mount_attach, not do_mount: this runs on a background queue while
    // the guest is already up, and do_mount's caller is the one that
    // has to hold mounts_lock (kernel/fs.h).
    int fakefsMountErr = mount_attach(&fakefs, fakefsDataURL.fileSystemRepresentation, "/AOK/fakefs", "", 0);
    ISHAppGroupReleaseLock(fakefsLockFd);
    if (fakefsMountErr >= 0)
        mount_set_display_source("/AOK/fakefs", "fakefs");
    if (fakefsMountErr < 0) {
        NSLog(@"Could not mount /AOK/fakefs: %d", fakefsMountErr);
        [ISHDiagnosticsStore recordLaunchStage:@"boot.fakefs.mountFailed"
                                       details:@{@"err": @(fakefsMountErr)}];
    } else {
        [ISHDiagnosticsStore recordLaunchStage:@"boot.fakefs.mounted"];
    }
}

// /AOK/fakefs, in the background.
static void BootMountSharedFakefs(void) {
    // /AOK/fakefs: a shared fakefs mounted on every boot regardless of which
    // root is booted (see AOKSharedFakefsDirectoryURL above for what it's
    // for). Created empty on first use via fakefs_init_empty. Unlike
    // /AOK/roots this backing store is never recreated at launch -- its whole
    // point is surviving boots and root switches.
    //
    // Deferred to a background queue for the same launch-watchdog reason as
    // the secondary root mounts above: fakefs's do_mount can run a
    // migration/rebuild pass over the whole tree, and this filesystem can
    // grow large. The named lock mirrors the per-root locks: it only guards
    // mount setup against another process (e.g. the FileProvider extension)
    // touching the same SQLite db mid-setup.
    NSURL *sharedFakefsURL = AOKSharedFakefsDirectoryURL();
    if (sharedFakefsURL != nil) {
        mount_expect("/AOK/fakefs");
        ISHDispatchBootWork(@"boot.shared-fakefs-mount", ^{
            BootAttachSharedFakefs(sharedFakefsURL);
            mount_expect_done("/AOK/fakefs");
        });
    }
}

// /proc, /sys, /dev/pts and the user's iOS mounts.
static void BootMountKernelFilesystems(BOOL nativeRoot) {
    do_mount(&procfs, "proc", "/proc", "", 0);
    // Mount sysfs on /sys like the CLI does (main.c). Without it, tools that
    // read /sys/devices/system/cpu -- e.g. htop 3.4+ for its CPU count -- see
    // nothing and fall back to reporting a single CPU, even though /proc/cpuinfo
    // and /proc/stat are correct. The guest's own init does not reliably mount
    // it (e.g. Alpine's OpenRC sysfs service does not run under the AOK boot).
    do_mount(&sysfs, "sysfs", "/sys", "", 0);
    if (nativeRoot)
        native_root_mount_cgroups(); // what a distribution's init would mount
    do_mount(&devptsfs, "devpts", "/dev/pts", "", 0);

    iosfs_init(); // let it mount any filesystems from user defaults
}

// The kernel's hooks into the app, the socket directory and the console's
// tty driver.
static void BootInstallHostHooks(void) {
    exit_hook = ios_handle_exit;
    halt_hook = ios_handle_halt;
    checkpoint_suspended_hook = ios_handle_guest_suspend;
    die_handler = ios_handle_die;
#if !TARGET_OS_SIMULATOR
    NSString *sockTmp = [NSTemporaryDirectory() stringByAppendingString:@"ishsock"];
    sock_tmp_prefix = strdup(sockTmp.UTF8String);
#endif
    
    tty_drivers[TTY_CONSOLE_MAJOR] = &ios_console_driver;
    set_console_device(TTY_CONSOLE_MAJOR, 1);
}

// What BootResumeSuspendedSession returns when this launch boots fresh.
static const intptr_t BootNotResumed = 1;

// The saved session this launch is to resume, or nil to boot fresh.
static NSString *BootSessionToResume(void) {
    if (ishSessionResumeDecided)
        return ishSessionResumeChoice;
    for (NSDictionary *slot in ISHSessionSlots())   // newest first
        if (ISHSessionSlotResumable(slot))
            return slot[@"path"];
    return nil;
}

// Resume the suspended session this launch settled on, if there is one: 0
// when it is resumed and the boot is done, the failure recorded, or
// BootNotResumed to boot fresh.
static intptr_t BootResumeSuspendedSession(NSString *bootRoot) {
    // ---- suspend to disk: resume, if there is a session to resume -----------
    //
    // AFTER the tty driver is registered (BootInstallHostHooks, called just
    // before), and that ordering is not cosmetic: a restored process can have
    // a terminal open, and re-opening one goes through tty_device_open, which
    // ASSERTS on a major with no driver. Placed earlier, every resume killed the app with SIGABRT on
    // that assert -- the crash report names tty_device_open directly.
    //
    // Still before the boot command, because a restored
    // guest brings its own descriptors and its own first program: everything
    // below this point is what a FRESH boot needs, and a resume needs none of
    // it. The image is consumed by being restored -- leaving it would resume
    // the same moment again on the launch after this one, hiding a session the
    // user had since suspended over the top of it.
    //
    // A failure here is not a boot failure. The image may be from another
    // build (kernel/checkpoint.c refuses one by fingerprint rather than
    // reinterpreting it), or describe something this build cannot rebuild. The
    // right answer to all of that is the behaviour the user gets with this
    // switch off: boot normally.
    // How a restored session gets a terminal a person can see. Installed
    // before the restore, because the restore is what calls it: a session that
    // was on a pseudo-terminal comes back on a NEW one, and the terminal view
    // controller adopts that instead of starting a shell of its own. Without
    // it, every restored session collapsed onto /dev/console -- alive and
    // correct, on a terminal nobody was looking at, while the window the user
    // could see held a shell that had just been started.
    checkpoint_open_session_tty = ISHOpenTerminalForRestoredSession;
    // The slot the picker settled on, not "the" image: a launch that was asked
    // and answered "New Session" must not resume anything, and one that was
    // never asked (a Shortcut, a background entry point -- nobody is looking at
    // a dialog there) falls back to the newest slot this root can resume, which
    // is what a single suspend.img used to mean.
    NSString *resumeImage = BootSessionToResume();
    if (!ishSessionResumeDecided && resumeImage != nil)
        ISHSessionSetCurrentSlot(resumeImage);
    // Where this launch's saves go, the guest's own `suspend` included: the slot
    // the choice pinned -- the resumed image after "Resume and Delete" or a
    // launch nobody asked -- or a fresh one. After "Resume and Save" nothing is
    // pinned, so the copy that was kept is not the one written over. It used to
    // be: the save path was the resumed image whatever the answer.
    //
    // And never a thing to resume. With every slot taken the fresh one is the
    // OLDEST saved session, and whatever was at the save path used to be
    // restored -- so "Start a New Session" resumed the oldest session instead,
    // every time on a device full enough to allow only one slot.
    NSString *sessionImage = ISHSuspendSessionImagePath();
    // The same switch gates the guest's own control of this. Published rather
    // than read from the kernel, because UserPreferences is Objective-C and
    // fs/proc/ish.c is not; re-published on every activation below, so
    // flipping it in Settings takes effect without a relaunch.
    checkpoint_set_guest_control(UserPreferences.shared.shouldSuspendToDisk);
    // Say what this launch decided about resuming, ALWAYS, before acting on it.
    //
    // Every way of not resuming was silent: the preference being off, no image
    // path at all, and -- the one that matters -- the file not being where the
    // restore looks for it. A launch that skipped for any of those reasons was
    // byte-for-byte indistinguishable from one that tried and failed, and from
    // one where nothing had been suspended in the first place. Reported three
    // times as "no session on restore" with nothing in the log either way,
    // because the only diagnostic covered the branch that was never reached.
    BOOL sessionExists = resumeImage != nil &&
            [NSFileManager.defaultManager fileExistsAtPath:resumeImage];
    os_log(ISHSuspendLog(),
           "session resume: pref=%{public}d decided=%{public}d image=%{public}@ exists=%{public}d "
           "saves=%{public}@",
           UserPreferences.shared.shouldSuspendToDisk ? 1 : 0,
           ishSessionResumeDecided ? 1 : 0,
           resumeImage != nil ? resumeImage.lastPathComponent : @"(none)",
           sessionExists ? 1 : 0,
           sessionImage != nil ? sessionImage.lastPathComponent : @"(none)");
    [ISHDiagnosticsStore recordBreadcrumb:@"session.resume.decision"
                                  details:@{@"pref": @(UserPreferences.shared.shouldSuspendToDisk),
                                            @"decided": @(ishSessionResumeDecided),
                                            @"image": resumeImage != nil
                                                    ? resumeImage.lastPathComponent : @"none",
                                            @"exists": @(sessionExists)}];
    // What is actually on disk, when the thing we were told to resume is not.
    // A slot mismatch -- written as one name, looked for under another -- looks
    // exactly like "nothing was suspended" unless the directory is listed.
    if (resumeImage != nil && !sessionExists) {
        NSString *dir = resumeImage.stringByDeletingLastPathComponent;
        NSArray<NSString *> *found =
                [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:nil];
        os_log_error(ISHSuspendLog(),
                     "session resume: %{public}@ is not there; %{public}@ holds %{public}@",
                     resumeImage.lastPathComponent, dir.lastPathComponent,
                     found.count != 0 ? [found componentsJoinedByString:@", "] : @"nothing");
    }
    if (UserPreferences.shared.shouldSuspendToDisk && sessionImage != nil) {
        checkpoint_set_session(sessionImage.fileSystemRepresentation);
        if (sessionExists) {
            int rerr = checkpoint_restore(resumeImage.fileSystemRepresentation);
            if (rerr >= 0) {
                ishSessionRestoredImage = resumeImage;
                // Anything that came back degraded -- a listener that could
                // not be rebound -- recorded where a Diagnostics export can
                // show it. The guest's own /proc/ish/checkpoint says the same.
                char restoreNote[256];
                checkpoint_get_restore_note(restoreNote, sizeof(restoreNote));
                if (restoreNote[0] != '\0')
                    [ISHDiagnosticsStore recordBreadcrumb:@"session.restore.degraded"
                                                  details:@{@"note": @(restoreNote)}];
            }
            // Consumed here only when nobody chose to keep it.
            //
            // Restoring used to delete the image unconditionally, on the
            // reasoning that an image resumed twice gives two live copies of one
            // machine. That predates the picker, and it quietly defeated it:
            // "Resume and Save" kept nothing, because the boot had already
            // removed the file by the time the answer was acted on. Reported as
            // "tried resume and save ... and upon restart the previous suspend
            // was gone".
            //
            // So: a launch nobody was asked (a Shortcut, a background entry
            // point) still consumes it, and a restore that FAILED still drops
            // the image rather than re-offering something that cannot be loaded.
            // Otherwise the disposition owns it -- "Resume and Delete" removes it
            // through ISHSessionConsumeResumedImage once there is a running
            // session to show for it.
            // A restore that FAILED used to say nothing at all: no log, no
            // breadcrumb, no alert -- and then the image was deleted, so
            // there was nothing left to look at either. From the outside that
            // is indistinguishable from "the suspend never happened", which
            // is exactly how it was reported: the session simply was not
            // there, twice, with no clue as to why.
            if (rerr < 0) {
                struct checkpoint_status st;
                checkpoint_get_status(&st);
                os_log_error(ISHSuspendLog(),
                             "session NOT restored from %{public}@: %{public}d %{public}s",
                             resumeImage.lastPathComponent, rerr,
                             st.last_refusal[0] != '\0' ? st.last_refusal : "(no reason recorded)");
                [ISHDiagnosticsStore recordBreadcrumb:@"session.restore.failed"
                                              details:@{@"errno": @(rerr),
                                                        @"reason": st.last_refusal[0] != '\0'
                                                                ? @(st.last_refusal) : @"none"}];
            }
            if (rerr == _EXDEV) {
                // Another root's session. The kernel refused it before changing
                // anything, and it is still good for that root, so it stays
                // where it is -- and stops being this launch's slot, or the
                // next save would write over it.
                if ([sessionImage isEqualToString:resumeImage]) {
                    ISHSessionSetCurrentSlot(nil);
                    sessionImage = ISHSuspendSessionImagePath();
                    if (sessionImage != nil)
                        checkpoint_set_session(sessionImage.fileSystemRepresentation);
                }
            } else if (!ishSessionResumeDecided || rerr < 0) {
                // Kept, not destroyed, when it failed. It must not be OFFERED
                // again -- that is what the removal was for -- but deleting
                // the one artifact that could explain the failure makes the
                // next report as unactionable as the last. One generation is
                // enough; the previous casualty is replaced.
                if (rerr < 0) {
                    NSString *aside = [resumeImage stringByAppendingPathExtension:@"failed"];
                    [NSFileManager.defaultManager removeItemAtPath:aside error:nil];
                    NSError *moveErr = nil;
                    if ([NSFileManager.defaultManager moveItemAtPath:resumeImage
                                                              toPath:aside
                                                               error:&moveErr]) {
                        os_log(ISHSuspendLog(), "kept the unrestorable image at %{public}@",
                               aside.lastPathComponent);
                    } else {
                        [NSFileManager.defaultManager removeItemAtPath:resumeImage error:nil];
                    }
                } else {
                    [NSFileManager.defaultManager removeItemAtPath:resumeImage error:nil];
                }
            }
            if (rerr >= 0) {
                // The machine services a resume needs as much as a boot does.
                // Neither is part of the boot COMMAND -- they are the pager and
                // the jetsam early-warning, and a resumed guest runs on the same
                // device under the same pressure as a booted one. Only the swap
                // AREA is fresh: the image carries every guest page, because
                // walking the page tables faults them all back in first.
                host_mem_pressure_start();
                swap_startup();
                // And init itself. checkpoint_restore starts every task in the
                // image EXCEPT the first, because the first IS `current` and
                // the entry point decides how to run it -- the CLI runs it on
                // the thread it is already on (main.c's task_run_current), and
                // the app gives it a thread, exactly as the boot path below
                // does after do_execve. Without this, pid 1 came back with no
                // thread at all: it reaped nothing, respawned nothing, and
                // could not be frozen, so the FIRST save after a resume refused
                // with "pid 1 (init) did not reach a syscall boundary".
                if (task_start(current) < 0) {
                    os_log_error(ISHSuspendLog(),
                                 "resumed, but could not give init a thread");
                    [ISHDiagnosticsStore recordLaunchStage:@"boot.suspend.resume.initThreadFailed"];
                    return RecordBootFailure(_EAGAIN,
                                             @"boot.suspend.resume.initThreadFailed",
                                             NSLocalizedString(@"Resume failed while starting init", @"Boot failure alert title"),
                                             NSLocalizedString(@"The suspended session was restored, but AOK-Workstation could not create a thread to run it.", @"Boot failure reason"),
                                             NSLocalizedString(@"Close other apps to free memory, then restart AOK-Workstation.", @"Boot failure recovery advice"),
                                             @{@"root": bootRoot});
                }
                // `current` is left pointing at init, exactly as the boot path
                // below leaves it after its own task_start -- the two paths
                // have to agree, because app code on this thread reads it. See
                // the note in TerminalViewController's startSession.
                os_log(ISHSuspendLog(), "resumed a suspended session");
                [ISHDiagnosticsStore recordLaunchStage:@"boot.suspend.resumed"
                                               details:@{@"root": bootRoot}];
                return 0;
            }
            os_log_error(ISHSuspendLog(),
                         "could not resume the suspended session (%{public}d); booting",
                         rerr);
            [ISHDiagnosticsStore recordLaunchStage:@"boot.suspend.resume_failed"
                                           details:@{@"err": @(rerr)}];
        }
    }
    return BootNotResumed;
}

// The pager and the jetsam early warning, started once the boot is committed.
static void BootStartSwap(BOOL swapEnabled, NSInteger swapSizeMB) {
    // Start the pager, if the user asked for one. This is the last point common
    // to both init paths and the first at which the boot is committed -- every
    // remaining failure is init's own -- which is what it wants: swap_startup()
    // reserves the whole swap area up front, and a boot that gives up before
    // this (no root, an unmountable filesystem, an empty boot command)
    // should not leave a preallocated file behind it.
    //
    // Does nothing at all unless swap_set_preference() said enabled with a size
    // (ISHPublishSwapConfiguration, at the start of -boot); off is the shipping
    // default, and in it the guest sees byte-for-byte what it saw before any of
    // this existed. Record what actually
    // happened rather than what was asked for: swap_enabled() is read back
    // AFTER the call, so an enable that failed to reserve its area shows up
    // here as off instead of being reported as on because the preference said
    // so (kernel/swap.c prints the errno as well).
    // Start listening to the SYSTEM's memory pressure before the pager. This is
    // the signal that actually predicts a jetsam kill on a small device -- the
    // SE died with 382 MB of its own headroom unused while the machine had
    // 40 MB free -- and it is also the only thing that leaves a breadcrumb in
    // the log before the kill.
    host_mem_pressure_start();
    // Swap on external storage: open the file on the drive the user chose and
    // hand it to the pager before it starts. If the drive is not there, swap
    // stays OFF for this launch rather than quietly moving into the container
    // -- the user picked the drive to keep that flash out of it.
    BOOL externalSwapWanted = swapEnabled && UserPreferences.shared.shouldEnableSwapOnExternal;
    BOOL externalSwapReady = NO;
    if (externalSwapWanted) {
        int fd = ISHOpenExternalSwapFile();
        if (fd >= 0) {
            swap_set_external_fd(fd);
            externalSwapReady = YES;
        } else {
            swap_set_preference(false, (unsigned) swapSizeMB);
        }
    }
    swap_startup();
    // A file the startup did not take is still ours: close it, and let go of
    // the drive so it can be ejected.
    int unusedSwapFd = swap_take_unused_external_fd();
    if (unusedSwapFd >= 0) {
        close(unusedSwapFd);
        ISHReleaseExternalSwapAccess();
        externalSwapReady = NO;
    }
    [ISHDiagnosticsStore recordLaunchStage:@"boot.swap.started"
                                   details:@{@"requested": @(swapEnabled),
                                             @"requestedSizeMB": @(swapSizeMB),
                                             @"externalRequested": @(externalSwapWanted),
                                             @"externalReady": @(externalSwapReady),
                                             @"running": @(swap_enabled())}];
}

// A distribution's boot scripts empty /run/utmp, and the login of a terminal
// that was opened beside init goes with it: login-records puts it back.
static void BootKeepLoginRecords(void) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        static const char *const args[] = {"/AOK/native/login-records"};
        int err = guest_program_start(args, 1);
        if (err < 0)
            printk("WARNING: could not start login-records: %d\n", err);
    });
}

// init on the console: the configured boot command, or the fallback console.
// 0, or the failure recorded.
static intptr_t BootStartInit(NSString *bootRoot, NSString *guestABI, BOOL swapEnabled, NSInteger swapSizeMB) {
    intptr_t err;
    // Mimic the Linux kernel's console handoff to init: stdio on
    // /dev/console (5:1 alias), which NEVER becomes the controlling
    // terminal (see fs/tty.c). Passing TTY_CONSOLE_MAJOR here made
    // create_stdio's device check miss the 5:1 node and fall back to
    // opening tty1 directly, auto-attaching it to PID 1's session -- which
    // permanently blocked getty@tty1's TIOCSCTTY, leaving every systemd
    // boot without a console login prompt (agetty parked pre-exec in
    // acquire_terminal, "[(agetty)]" in ps).
    err = create_stdio("/dev/console", TTY_ALTERNATE_MAJOR, DEV_CONSOLE_MINOR);
    if (err < 0) {
        return RecordBootFailure(err,
                                 @"boot.stdio.failed",
                                 NSLocalizedString(@"Boot failed while opening console", @"Boot failure alert title"),
                                 NSLocalizedString(@"The filesystem was mounted, but AOK-Workstation could not attach init to /dev/console.", @"Boot failure reason"),
                                 NSLocalizedString(@"The root's /dev entries may be damaged. Choose another filesystem or reimport this one.", @"Boot failure recovery advice"),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @"",
                                   @"path": @"/dev/console"});
    }
    
    NSArray<NSString *> *command;
    command = UserPreferences.shared.bootCommand;
    if (command.count == 0 || command[0].length == 0) {
        return RecordBootFailure(_EINVAL,
                                 @"boot.command.empty",
                                 NSLocalizedString(@"Boot command is empty", @"Boot failure alert title"),
                                 NSLocalizedString(@"AOK-Workstation cannot start init because the configured boot command is empty.", @"Boot failure reason"),
                                 NSLocalizedString(@"Set a boot command in Settings. The default is /sbin/init.", @"Boot failure recovery advice"),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @""});
    }
    command = BootCommandWithInitFallback(command,
                                          @{@"root": bootRoot,
                                            @"guestABI": guestABI ?: @""});
    NSString *commandString = [command componentsJoinedByString:@" "];
    NSArray<NSString *> *argvCommand = bootUsesNativeFakeInit ? FakeInitLoginShellArgvForCommand(command) : command;
    char argv[4096];
    [Terminal convertCommand:argvCommand toArgs:argv limitSize:sizeof(argv)];
    NSData *envpData = BootEnvironmentForCommand(command.firstObject);
    // Provision /etc/hostname and /etc/hosts before launching init on EVERY boot path
    // (real /sbin/init and the fake-init fallback). Docker-exported images ship both as
    // empty 0-byte files, which otherwise leaves the system with an empty hostname.
    ProvisionGuestHostFiles();
    BootStartSwap(swapEnabled, swapSizeMB);
    if (bootUsesNativeFakeInit) {
        FakeInitPrepareGuestRoot();
        err = StartFallbackConsoleSupervisor(command, argvCommand, argv, sizeof(argv), envpData);
        if (err < 0) {
            return RecordBootFailure(err,
                                     @"boot.init.supervisor.failed",
                                     NSLocalizedString(@"Boot failed while starting fallback console", @"Boot failure alert title"),
                                     NSLocalizedString(@"The filesystem was mounted, but AOK-Workstation could not start its fallback console supervisor.", @"Boot failure reason"),
                                     NSLocalizedString(@"Restart AOK-Workstation. If this repeats, choose another filesystem or reimport this one.", @"Boot failure recovery advice"),
                                     @{@"root": bootRoot,
                                       @"guestABI": guestABI ?: @"",
                                       @"command": commandString ?: @""});
        }
        [ISHDiagnosticsStore recordLaunchStage:@"boot.init.fake.started"
                                       details:@{@"root": bootRoot,
                                                 @"guestABI": guestABI ?: @"",
                                                 @"command": commandString ?: @"",
                                                 @"argv": [argvCommand componentsJoinedByString:@" "] ?: @""}];
        return 0;
    }
    err = do_execve(command[0].UTF8String, command.count, argv, envpData.bytes);
    if (err < 0) {
        return RecordBootFailure(err,
                                 @"boot.init.exec.failed",
                                 NSLocalizedString(@"Boot failed while starting init", @"Boot failure alert title"),
                                 NSLocalizedString(@"The filesystem was mounted, but the configured boot command could not be executed.", @"Boot failure reason"),
                                 BootExecRecovery(err, guestABI),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @"",
                                   @"command": commandString ?: @""});
    }
    [ISHDiagnosticsStore recordLaunchStage:@"boot.init.exec"];
    if (task_start(current) < 0) {
        return RecordBootFailure(_EAGAIN,
                                 @"boot.init.start.failed",
                                 NSLocalizedString(@"Boot failed while starting init", @"Boot failure alert title"),
                                 NSLocalizedString(@"The boot command was loaded, but AOK-Workstation could not create a thread to run it.", @"Boot failure reason"),
                                 NSLocalizedString(@"Close other apps to free memory, then restart AOK-Workstation.", @"Boot failure recovery advice"),
                                 @{@"root": bootRoot,
                                   @"guestABI": guestABI ?: @"",
                                   @"command": commandString ?: @""});
    }
    [ISHDiagnosticsStore recordLaunchStage:@"boot.init.started"];
    return 0;
}

@implementation AppDelegate (Boot)

+ (intptr_t)ensureBooted {
    // Held, if somebody is about to ask which session to resume.
    //
    // Everything below happens exactly once, so the first caller through here
    // settles whether this launch boots fresh or is rebuilt from an image. In
    // Workspace mode that first caller was never the picker: an applet reaching
    // the guest, or the Wayland display connecting, got here while the question
    // was still on screen -- and the restore could no longer run.
    if (ishSessionBootHeldForChoice) {
        if (ISHSessionResumeChoicePending()) {
            [ISHDiagnosticsStore recordBreadcrumb:@"boot.held.sessionChoice"];
            return _EAGAIN;
        }
        ishSessionBootHeldForChoice = NO;
    }
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        [ISHDiagnosticsStore recordLaunchStage:@"boot.ensure.begin"];
	        bootFailureTitle = nil;
	        bootFailureMessage = nil;
	        bootFailureOverlayText = nil;
	        bootFailureDetails = nil;
	        bootUsesConsoleSessionFallback = NO;
	        bootUsesNativeFakeInit = NO;
        AppDelegate *delegate = (AppDelegate *) UIApplication.sharedApplication.delegate;
        if ([delegate isKindOfClass:AppDelegate.class]) {
            // Under an assertion, as the secondary mounts already are
            // (ISHDispatchBootWork): boot mounts the root, which opens its
            // meta.db in the shared App Group container, and an app suspended
            // while SQLite holds that file's lock is killed with 0xdead10cc.
            // A 561 report (iPad14,5, 2026-10-17) was exactly that: the main
            // thread in fake_db_init under willFinishLaunching, 1.2 s after
            // launch, before any scene existed to arm the suspend guard.
            ISHRunHoldingBackgroundAssertion(@"boot", ^{
                bootError = [delegate boot];
                ISHSuspendGuardBooted();
            });
        } else {
            bootError = RecordBootFailure(_ESRCH,
                                          @"boot.delegate.missing",
                                          NSLocalizedString(@"Boot failed before app setup", @"Boot failure alert title"),
                                          NSLocalizedString(@"The application delegate was not available when boot was requested.", @"Boot failure reason"),
                                          NSLocalizedString(@"Restart AOK-Workstation. If this repeats, open Diagnostics from recovery mode.", @"Boot failure recovery advice"),
                                          nil);
        }
        if (bootError < 0) {
            [ISHDiagnosticsStore recordLaunchStage:@"boot.ensure.failed"
                                           details:bootFailureDetails ?: @{@"error": @(bootError),
                                                                           @"errorDescription": ISHDescriptionForErrno(bootError)}];
        } else {
            [ISHDiagnosticsStore recordLaunchStage:@"boot.ensure.end"];
            if ([Roots.instance isNativeRootNamed:Roots.instance.bootedRoot]) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    ISHPresentNativeUserPrompt(0);
                });
            }
        }
    });
    return bootError;
}

- (intptr_t)boot {
    [ISHDiagnosticsStore recordLaunchStage:@"boot.begin"];
    // Record what the user asked of the pager before anything can start it.
    // swap_startup() reads this, further down, once the boot is committed.
    NSInteger swapSizeMB = 0;
    BOOL swapEnabled = ISHPublishSwapConfiguration(&swapSizeMB);
    [ISHDiagnosticsStore recordLaunchStage:@"boot.swap.configured"
                                   details:@{@"enabled": @(swapEnabled),
                                             @"sizeMB": @(swapSizeMB)}];
    NSString *bootRoot = Roots.instance.rootToBoot;
    intptr_t err = BootCheckRootToBoot(bootRoot);
    if (err < 0)
        return err;
    // From here on this root is /, whatever the user later sets the default to.
    // Roots consults this before letting a rename or delete touch a root's
    // backing store; see -[Roots bootedRoot].
    Roots.instance.bootedRoot = bootRoot;
    NSError *rootLockError = nil;
    int rootLockFd = ISHAppGroupAcquireNamedLock(@"root", bootRoot, YES, &rootLockError);
    if (rootLockFd < 0) {
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.lock.failed"
                                       details:@{@"root": bootRoot,
                                                 @"error": rootLockError.localizedDescription ?: @"unknown"}];
    } else {
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.locked"
                                       details:@{@"root": bootRoot}];
    }
    @try {
    [ISHDiagnosticsStore recordLaunchStage:@"boot.root.selected"
                                   details:@{@"root": bootRoot}];
    NSString *guestABI = [Roots.instance guestABIForRootNamed:bootRoot];
    if ([guestABI isEqualToString:@"amd64"]) {
        NSLog(@"Attempting experimental amd64 guest boot for root %@", bootRoot);
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.amd64"
                                       details:@{@"root": bootRoot}];
    }

    err = BootMountRoot(bootRoot, guestABI);
    if (err < 0)
        return err;

    // Native mode (docs/native_mode_plan.md): a root with no distribution in
    // it. Its init is arm64 -- an image-less first task is i386 by default,
    // and every native program is arm64 host code -- and its directories have
    // to exist before the /dev, /run and /tmp repairs below assume them. The
    // links into /AOK/native wait for /AOK, further down.
    BOOL nativeRoot = [Roots.instance isNativeRootNamed:bootRoot];
    if (nativeRoot) {
        native_root_adopt_abi(current);
        native_root_make_dirs();
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.native"
                                       details:@{@"root": bootRoot}];
    }

    FsInitialize();

    BootRepairCoreNodes();
    // A session that is resumed has its files in /run, where that is a directory
    // of the root and not a tmpfs (a native root's always is): Podman's idea of what
    // is running, and what its containers have mounted from there. Emptied all the
    // same, it came back to a machine that had been restarted.
    NSString *toResume = UserPreferences.shared.shouldSuspendToDisk ? BootSessionToResume() : nil;
    BOOL keepRun = toResume != nil && [NSFileManager.defaultManager fileExistsAtPath:toResume];
    if (!keepRun)
        BootEmptyRun();
    err = BootRegisterAppDevices(bootRoot, guestABI);
    if (err < 0)
        return err;
    BootMountAOK(bootRoot, nativeRoot);
    BootMountPersist();
    BootMountOtherRoots();
    BootMountSharedFakefs();
    BootMountKernelFilesystems(nativeRoot);
    [self scheduleDnsRefresh:@"boot"];
    BootInstallHostHooks();
    err = BootResumeSuspendedSession(bootRoot);
    if (err != BootNotResumed)
        return err;
    if (keepRun) {
        // It could not be resumed, so this is a boot like any other.
        BootEmptyRun();
        if (nativeRoot) {
            native_root_make_runtime_dirs();
            native_root_mount_cgroups();
        }
        [self scheduleDnsRefresh:@"boot"];   // /etc/resolv.conf may be a link into /run
    }
    err = BootStartInit(bootRoot, guestABI, swapEnabled, swapSizeMB);
    if (err < 0)
        return err;
    if (!nativeRoot && !bootUsesNativeFakeInit)
        BootKeepLoginRecords();
    } @finally {
        ISHAppGroupReleaseLock(rootLockFd);
    }

    
    return 0;
}

@end
