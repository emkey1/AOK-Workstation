//
//  Roots.m
//  iSH
//
//  Created by Theodore Dubois on 6/7/20.
//

#import <FileProvider/FileProvider.h>
#import "Diagnostics.h"
#import "FileProvider/ISHFileProviderDomainCleanup.h"
#import "Roots.h"
#import "AppGroup.h"
#import "AppDelegate.h"
#import "GuestFileBridge.h"
#include "fs/proc/ish.h"
#include "kernel/errno.h"
#import "NSObject+SaneKVO.h"
#include <os/lock.h>
#include <archive.h>
#include <archive_entry.h>
#include "tools/fakefs.h"
#include "kernel/calls.h"
#ifdef __APPLE__
#include <errno.h>
#include <sys/resource.h>
#define IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY 1
#define IOPOL_VFS_HFS_CASE_SENSITIVITY_FORCE_CASE_SENSITIVE 1
#endif
#import "RootsInternal.h"

static NSURL *RootsDir(void) {
    static NSURL *rootsDir;
    static dispatch_once_t token;
    dispatch_once(&token, ^{
        NSURL *container = ContainerURL();
        if (container == nil) {
            NSLog(@"RootsDir: no app group container available (missing or misconfigured App Group entitlement?)");
            return;
        }
        rootsDir = [container URLByAppendingPathComponent:@"roots"];
        NSFileManager *manager = [NSFileManager defaultManager];
        NSError *error = nil;
        if (![manager createDirectoryAtURL:rootsDir
                withIntermediateDirectories:YES
                                 attributes:@{}
                                      error:&error]) {
            NSLog(@"RootsDir: couldn't create roots directory: %@", error);
        }
    });
    return rootsDir;
}

// /AOK/persist is a single shared real-fs mount -- the AppGroup container's
// AOK/persist directory (see ISHPersistHostURL / the do_mount in
// AppDelegate+Boot.m). It is the same regardless of which root is booted and is NOT
// inside any root's fakefs data dir (that's just an empty mount point), so
// both cachedRootArchiveURLs and the bundled-archive downloader address it
// directly as a host directory.
NSURL *PersistRootsDir(void) {
    NSURL *container = ContainerURL();
    if (container == nil)
        return nil;
    return [[[container URLByAppendingPathComponent:@"AOK" isDirectory:YES]
             URLByAppendingPathComponent:@"persist" isDirectory:YES]
            URLByAppendingPathComponent:@"roots" isDirectory:YES];
}

static NSString *kDefaultRoot = @"Default Root";
// A single file-provider domain hosts every installed root as a folder, instead
// of registering one domain per root (which spammed the Files sidebar). The
// identifier also names the domain's folder, which Browse Files builds its path
// from (RootsTableViewController.m).
static NSString *const kISHFileProviderDomainIdentifier = @"iSH-AOK";
// The identifier keeps the app's old name, so a domain registered before the
// rename is still found as ours. The display name is the domain's own: the Files
// app (iOS 26.5) labels the location with the app's Home Screen name,
// "Workstation", not with this.
static NSString *const kISHFileProviderDomainDisplayName = @"AOK-Workstation";
static NSString *const kRootsErrorDomain = @"iSH.Roots";
static NSString *const kRootMetadataFileName = @"ish-root.plist";
static NSString *const kRootMetadataGuestABIKey = @"guestABI";
// What a root IS, beside its ABI: absent for a distribution unpacked from an
// archive, "native" for a native-mode root (docs/native_mode_plan.md) -- one
// with no distribution in it, created empty and provisioned by the kernel at
// every boot (kernel/native_root.c). The catalogue entry that creates one
// carries the same key and value.
static NSString *const kRootMetadataKindKey = @"kind";
static NSString *const kBundledRootKindKey = @"kind";
static NSString *const kRootKindNative = @"native";

NSNotificationName const RootsDidFinishInitialSelectionNotification = @"RootsDidFinishInitialSelectionNotification";

// The download-backed choices (everything with a kBundledRootDownloadURLKey)
// live in the deps/rootfs-manifest submodule (github.com/emkey1/ish-AOK-rootfs)
// as manifest.json, bundled into the app as the "rootfs-manifest" resource --
// see that repo's README for the entry schema and how to contribute a new
// rootfs without touching this file. Required keys are validated here so a
// malformed community PR degrades to "entry silently dropped", never a crash.
static NSArray<NSString *> *RequiredManifestKeys(void) {
    static NSArray<NSString *> *keys;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        keys = @[kBundledRootIdentifierKey, kBundledRootDisplayNameKey, kBundledRootArchiveNameKey,
                 kBundledRootImportNameKey, kBundledRootInitialWindowKey, kBundledRootGuestABIKey,
                 kBundledRootDownloadURLKey, kBundledRootDownloadSizeKey, kBundledRootFamilyKey,
                 kBundledRootFamilyDisplayNameKey];
    });
    return keys;
}

// Parses one manifest, whatever it came from -- the copy inside the app, the
// cached copy of the last good download, or bytes straight off the network.
// One function on purpose: the downloaded manifest decides which filesystems
// the app will fetch and from where, so it has to clear exactly the same bar
// as the one shipped in the IPA, not a laxer one. `source` only labels log
// lines. Returns nil (not @[]) when the manifest as a whole is unusable, so a
// caller can tell "this source failed" from "this source lists nothing".
static NSArray<NSDictionary<NSString *, NSString *> *> *ParseRootManifest(NSData *data, NSString *source) {
    NSError *error = nil;
    id parsed = data != nil ? [NSJSONSerialization JSONObjectWithData:data options:0 error:&error] : nil;
    if (![parsed isKindOfClass:NSArray.class]) {
        NSLog(@"rootfs manifest (%@) could not be parsed: %@", source, error);
        return nil;
    }

    NSMutableArray<NSDictionary<NSString *, NSString *> *> *entries = [NSMutableArray array];
    NSMutableSet<NSString *> *seenIdentifiers = [NSMutableSet set];
    for (id rawEntry in (NSArray *) parsed) {
        if (![rawEntry isKindOfClass:NSDictionary.class]) {
            NSLog(@"rootfs manifest (%@): skipping non-object entry", source);
            continue;
        }
        NSDictionary<NSString *, NSString *> *entry = rawEntry;
        if (entry[kBundledRootGuestABIKey] == nil && [entry[kBundledRootGuestArchKey] isKindOfClass:NSString.class]) {
            NSMutableDictionary<NSString *, NSString *> *fixedUp = [entry mutableCopy];
            fixedUp[kBundledRootGuestABIKey] = entry[kBundledRootGuestArchKey];
            [fixedUp removeObjectForKey:kBundledRootGuestArchKey];
            entry = fixedUp;
        }
        BOOL valid = YES;
        for (NSString *key in RequiredManifestKeys()) {
            id value = entry[key];
            if (![value isKindOfClass:NSString.class] || [(NSString *) value length] == 0) {
                NSLog(@"rootfs manifest (%@): entry missing required key '%@', skipping", source, key);
                valid = NO;
                break;
            }
        }
        if (!valid)
            continue;
        // A root this build cannot boot is not offered: an architecture newer
        // than the build, or one a trimmed build (ISH_GUEST_ARCHS) left out.
        if (!guest_abi_built(entry[kBundledRootGuestABIKey].UTF8String)) {
            NSLog(@"rootfs manifest (%@): entry '%@' is for %@, which this build does not run, skipping",
                  source, entry[kBundledRootIdentifierKey], entry[kBundledRootGuestABIKey]);
            continue;
        }
        // The manifest can now arrive over the network, so the URL it hands the
        // downloader has to be one worth following. https only: a plain-http
        // entry would let anyone on the path choose the root filesystem a user
        // installs. Every entry ever shipped is already https, so this rejects
        // nothing that exists today -- it stops what could be added later.
        NSString *downloadURLString = entry[kBundledRootDownloadURLKey];
        NSURLComponents *components = [NSURLComponents componentsWithString:downloadURLString];
        if (![components.scheme isEqualToString:@"https"] || components.host.length == 0) {
            NSLog(@"rootfs manifest (%@): entry '%@' has a non-https downloadURL, skipping",
                  source, entry[kBundledRootIdentifierKey]);
            continue;
        }

        NSString *identifier = entry[kBundledRootIdentifierKey];
        if ([seenIdentifiers containsObject:identifier]) {
            NSLog(@"rootfs manifest (%@): duplicate identifier '%@', skipping", source, identifier);
            continue;
        }
        [seenIdentifiers addObject:identifier];

        NSString *tier = entry[kBundledRootTierKey];
        if (![tier isEqualToString:kBundledRootTierOfficial] && ![tier isEqualToString:kBundledRootTierCommunity]) {
            NSMutableDictionary<NSString *, NSString *> *fixedUp = [entry mutableCopy];
            fixedUp[kBundledRootTierKey] = kBundledRootTierCommunity;
            entry = fixedUp;
        }

        // series/version are optional, so they aren't in RequiredManifestKeys
        // and nothing above has checked their type. JSON will happily hand us
        // `"version": 3` as an NSNumber, and every reader from here on treats
        // these as strings -- so drop anything that isn't one. Losing the keys
        // makes the entry unversioned (always offered), which is the harmless
        // direction to fail in.
        for (NSString *key in @[kBundledRootSeriesKey, kBundledRootVersionKey]) {
            id value = entry[key];
            if (value != nil && ![value isKindOfClass:NSString.class]) {
                NSLog(@"rootfs manifest (%@): entry '%@' has a non-string '%@', ignoring that key", source, identifier, key);
                NSMutableDictionary<NSString *, NSString *> *fixedUp = [entry mutableCopy];
                [fixedUp removeObjectForKey:key];
                entry = fixedUp;
            }
        }
        [entries addObject:entry];
    }
    return entries;
}

// The catalogue is fetched from here at runtime, and the copy inside the app is
// only the fallback. It has to work that way: the app bundles a SNAPSHOT of
// manifest.json taken when it was built, so an installed build's idea of which
// filesystems exist is frozen at its release. Publishing a new rootfs left
// every existing install unable to see it, and withdrawing one left them asking
// for a URL that had stopped existing -- "Couldn't download the filesystem
// image", with nothing fixable from the device. Now an old build tracks the
// catalogue like a new one.
static NSString *const kRemoteManifestURLString =
    @"https://raw.githubusercontent.com/emkey1/ish-AOK-rootfs/main/manifest.json";
// A catalogue is a few kB; anything remotely near this is not one, and the cap
// keeps a wrong or hostile response from being read into memory wholesale.
static const NSUInteger kRemoteManifestMaxBytes = 1024 * 1024;
// Re-fetching on every glance at the Filesystems screen would hammer the host
// for a file that changes a few times a year.
static const NSTimeInterval kRemoteManifestMinRefreshInterval = 10 * 60;

NSNotificationName const RootsCatalogDidChangeNotification = @"RootsCatalogDidChangeNotification";

// Last good download, kept so the catalogue survives being offline: a device
// that has fetched once never falls back to the frozen in-app snapshot again.
// A .json here is ignored by cachedRootArchiveURLs, which only collects archive
// suffixes, so it cannot show up as an importable file.
static NSURL *RemoteManifestCacheURL(void) {
    NSURL *container = ContainerURL();
    if (container == nil)
        return nil;
    return [[[container URLByAppendingPathComponent:@"AOK" isDirectory:YES]
             URLByAppendingPathComponent:@"persist" isDirectory:YES]
            URLByAppendingPathComponent:@"manifest-cache.json"];
}

// Best catalogue available right now, newest source first. Each is validated by
// the same parser, and a source that fails to parse falls through to the next
// rather than emptying the picker.
static NSArray<NSDictionary<NSString *, NSString *> *> *DownloadableRootChoices(void) {
    NSURL *cacheURL = RemoteManifestCacheURL();
    if (cacheURL != nil) {
        NSData *cached = [NSData dataWithContentsOfURL:cacheURL];
        if (cached != nil) {
            NSArray *entries = ParseRootManifest(cached, @"downloaded");
            if (entries != nil)
                return entries;
            // Corrupt or truncated: drop it so the next fetch starts clean,
            // and use the in-app copy meanwhile.
            [NSFileManager.defaultManager removeItemAtURL:cacheURL error:NULL];
        }
    }
    NSURL *bundledURL = [NSBundle.mainBundle URLForResource:@"manifest" withExtension:@"json"];
    if (bundledURL == nil) {
        NSLog(@"manifest.json not found in app bundle (deps/rootfs-manifest submodule) -- no downloadable filesystem choices available");
        return @[];
    }
    return ParseRootManifest([NSData dataWithContentsOfURL:bundledURL], @"in-app") ?: @[];
}

// Rebuilt whenever a fetch lands, so it cannot be a dispatch_once. Read from
// the guest's thread (the /proc/ish/roots catalogue listing) as well as the
// UI's, so the array is swapped under a lock and never mutated in place -- an
// enumeration in progress keeps walking the array it started on.
static os_unfair_lock gRootChoicesLock = OS_UNFAIR_LOCK_INIT;
static NSArray<NSDictionary<NSString *, NSString *> *> *gRootChoices;
static NSArray<NSDictionary<NSString *, NSString *> *> *gOfferedRootChoices;

static NSArray<NSDictionary<NSString *, NSString *> *> *BuildRootChoices(void) {
    NSMutableArray<NSDictionary<NSString *, NSString *> *> *mutableChoices = [@[
            // Bundled-in-the-app choices (arm64 guests -- the only architecture
            // still shipped in the IPA); every download-backed choice comes from
            // the rootfs-manifest submodule instead (loaded below).
            // RootsTableViewController groups these by kBundledRootFamilyKey
            // (one row per distro, architecture picked as a sub-choice) and
            // splits into "Official Distributions" / "Community Distributions"
            // table sections along kBundledRootTierKey.
            @{
                // The same image, identifier and import name as the
                // manifest's download entry, which older app versions keep
                // using; BuildRootChoices drops that entry here, so the
                // bundled copy is the only one this build offers.
                kBundledRootIdentifierKey: @"alpine3242aarch64",
                kBundledRootDisplayNameKey: @"Alpine 3.24.2 (aarch64)",
                kBundledRootArchiveNameKey: @"alpine-minirootfs-3.24.2-aarch64",
                // Native AArch64 guest (same-architecture dispatch on Apple
                // silicon — see aarch64_guest_plan.md).
                kBundledRootImportNameKey: @"Alpine3.24.2-aarch64",
                kBundledRootInitialWindowKey: @"session-shell",
                kBundledRootGuestABIKey: @"arm64",
                kBundledRootFamilyKey: @"alpine3242",
                kBundledRootFamilyDisplayNameKey: @"Alpine 3.24.2",
                kBundledRootTierKey: kBundledRootTierOfficial,
            },
            @{
                // Bundled until 3.24.2 replaced it: no longer shipped, so
                // not offered, but roots imported from it still match it.
                kBundledRootIdentifierKey: @"alpine3233arm64",
                kBundledRootDisplayNameKey: @"Alpine3.23.3(arm64)",
                kBundledRootArchiveNameKey: @"alpine-minirootfs-3.23.3-aarch64",
                kBundledRootImportNameKey: @"Alpine3.23.3-arm64",
                kBundledRootInitialWindowKey: @"session-shell",
                kBundledRootGuestABIKey: @"arm64",
                kBundledRootFamilyKey: @"alpine3233",
                kBundledRootFamilyDisplayNameKey: @"Alpine 3.23.3",
                kBundledRootTierKey: kBundledRootTierOfficial,
                kBundledRootLegacyKey: @"1",
            },
            @{
                // Native mode: no distribution at all. Nothing to download or
                // unpack -- importing it creates an empty filesystem, and the
                // kernel links /bin and /usr/bin into /AOK/native at every
                // boot. Bundled in the sense that matters (no download), and
                // what a fresh install boots (provisionNativeRootIfEmpty): the
                // app opens on a shell, and Boot Images adds a distribution.
                kBundledRootIdentifierKey: @"aoknative",
                kBundledRootDisplayNameKey: @"AOK-Workstation Native (no distribution)",
                kBundledRootImportNameKey: @"AOK-Native",
                kBundledRootInitialWindowKey: @"session-shell",
                kBundledRootGuestABIKey: @"arm64",
                kBundledRootKindKey: kRootKindNative,
                kBundledRootFamilyKey: @"aoknative",
                kBundledRootFamilyDisplayNameKey: @"AOK-Workstation Native",
                kBundledRootTierKey: kBundledRootTierOfficial,
            },
            @{
                kBundledRootIdentifierKey: @"devuan6arm64",
                kBundledRootDisplayNameKey: @"Devuan 6 (excalibur, arm64)",
                kBundledRootArchiveNameKey: @"devuan-minirootfs-6.0-aarch64",
                kBundledRootImportNameKey: @"Devuan6-arm64",
                kBundledRootInitialWindowKey: @"session-shell",
                kBundledRootGuestABIKey: @"arm64",
                kBundledRootFamilyKey: @"devuan6",
                kBundledRootFamilyDisplayNameKey: @"Devuan 6 (excalibur)",
                kBundledRootTierKey: kBundledRootTierOfficial,
            },
        ] mutableCopy];
    // A bundled image wins over a manifest entry with the same identifier.
    NSMutableSet<NSString *> *bundledIdentifiers = [NSMutableSet set];
    for (NSDictionary<NSString *, NSString *> *choice in mutableChoices)
        [bundledIdentifiers addObject:choice[kBundledRootIdentifierKey]];
    for (NSDictionary<NSString *, NSString *> *choice in DownloadableRootChoices())
        if (![bundledIdentifiers containsObject:choice[kBundledRootIdentifierKey] ?: @""])
            [mutableChoices addObject:choice];
    return mutableChoices;
}

// Recomputes both cached arrays from whatever catalogue is current. Returns YES
// if what the picker offers actually changed, so a fetch that returns the same
// manifest does not churn the table.
// Defined below, beside the series/version rule it implements.
static NSArray<NSDictionary<NSString *, NSString *> *> *OfferedRootChoices(NSArray<NSDictionary<NSString *, NSString *> *> *choices);

static BOOL ReloadRootChoices(void) {
    NSArray<NSDictionary<NSString *, NSString *> *> *all = BuildRootChoices();
    NSArray<NSDictionary<NSString *, NSString *> *> *offered = OfferedRootChoices(all);
    os_unfair_lock_lock(&gRootChoicesLock);
    BOOL changed = ![offered isEqualToArray:gOfferedRootChoices ?: @[]];
    gRootChoices = all;
    gOfferedRootChoices = offered;
    os_unfair_lock_unlock(&gRootChoicesLock);
    return changed;
}

static NSArray<NSDictionary<NSString *, NSString *> *> *BundledRootChoices(void) {
    os_unfair_lock_lock(&gRootChoicesLock);
    NSArray<NSDictionary<NSString *, NSString *> *> *choices = gRootChoices;
    os_unfair_lock_unlock(&gRootChoicesLock);
    if (choices != nil)
        return choices;
    ReloadRootChoices();
    os_unfair_lock_lock(&gRootChoicesLock);
    choices = gRootChoices;
    os_unfair_lock_unlock(&gRootChoicesLock);
    return choices ?: @[];
}

// The subset of BundledRootChoices() the picker (and `ish-cli roots catalog`)
// actually lists: for every series, only the kBundledRootSeriesVersionsOffered
// most recent versions. Versions are deduped per series first, so a series
// that ships three architectures per version still counts that as one version.
// Ordering is NSNumericSearch so "2026.9.19" and "2026.09.19" compare the way
// a human reads them, and descending so the newest build is the first row.
//
// Superseded entries are hidden, not dropped: BundledRootChoices() still has
// them, so a root imported from one keeps matching its origin choice (tier,
// guest ABI) and `ish-cli roots install source=catalog id=...` still installs
// it for anyone whose script already names it.
static NSArray<NSDictionary<NSString *, NSString *> *> *OfferedRootChoices(NSArray<NSDictionary<NSString *, NSString *> *> *choices) {
    // Legacy choices are never offered (kBundledRootLegacyKey).
    NSMutableArray<NSDictionary<NSString *, NSString *> *> *current = [NSMutableArray array];
    for (NSDictionary<NSString *, NSString *> *choice in choices)
        if (choice[kBundledRootLegacyKey].length == 0)
            [current addObject:choice];
    choices = current;
    NSMutableDictionary<NSString *, NSMutableOrderedSet<NSString *> *> *versionsBySeries = [NSMutableDictionary dictionary];
    for (NSDictionary<NSString *, NSString *> *choice in choices) {
        NSString *series = choice[kBundledRootSeriesKey];
        NSString *version = choice[kBundledRootVersionKey];
        if (series.length == 0 || version.length == 0)
            continue;
        NSMutableOrderedSet<NSString *> *versions = versionsBySeries[series];
        if (versions == nil) {
            versions = [NSMutableOrderedSet orderedSet];
            versionsBySeries[series] = versions;
        }
        [versions addObject:version];
    }
    if (versionsBySeries.count == 0)
        return choices;

    NSMutableSet<NSString *> *offeredVersions = [NSMutableSet set];
    [versionsBySeries enumerateKeysAndObjectsUsingBlock:^(NSString *series, NSMutableOrderedSet<NSString *> *versions, __unused BOOL *stop) {
        [versions sortUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
            return [b compare:a options:NSNumericSearch];
        }];
        NSUInteger keep = MIN(versions.count, kBundledRootSeriesVersionsOffered);
        for (NSUInteger i = 0; i < keep; i++)
            [offeredVersions addObject:[NSString stringWithFormat:@"%@\t%@", series, versions[i]]];
    }];

    NSMutableArray<NSDictionary<NSString *, NSString *> *> *offered = [NSMutableArray array];
    for (NSDictionary<NSString *, NSString *> *choice in choices) {
        NSString *series = choice[kBundledRootSeriesKey];
        NSString *version = choice[kBundledRootVersionKey];
        if (series.length == 0 || version.length == 0 ||
                [offeredVersions containsObject:[NSString stringWithFormat:@"%@\t%@", series, version]]) {
            [offered addObject:choice];
        }
    }
    return offered;
}

// Bundled root archives may ship in any container format libarchive (and thus
// fakefs_import) can read -- gzip, xz, zstd, bzip2, ... -- so resolve the
// bundled resource by trying each supported extension instead of assuming
// .tar.gz. (Keep the extension list in sync with the cached-archive suffixes in
// cachedRootArchiveURLs and the filters in fakefs_import / tools/fakefs.c.)
static NSURL *BundledRootArchiveURL(NSString *archiveName) {
    if (archiveName.length == 0)
        return nil;
    static NSArray<NSString *> *extensions;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        extensions = @[@"tar.xz", @"tar.zst", @"tar.gz", @"tar.bz2",
                       @"tar.lz", @"tar.lzma", @"txz", @"tzst", @"tgz", @"tar"];
    });
    for (NSString *ext in extensions) {
        NSURL *url = [NSBundle.mainBundle URLForResource:archiveName withExtension:ext];
        if (url != nil)
            return url;
    }
    return nil;
}

// Where a download-backed bundled choice's archive lands once fetched --
// alongside (and indistinguishable from, once present) any archive a user
// drops into /AOK/persist/roots themselves.
static NSURL *DownloadedBundledArchiveURL(NSDictionary<NSString *, NSString *> *choice) {
    NSString *archiveName = choice[kBundledRootArchiveNameKey];
    NSURL *dir = PersistRootsDir();
    if (archiveName.length == 0 || dir == nil)
        return nil;
    return [dir URLByAppendingPathComponent:[archiveName stringByAppendingString:@".tar.xz"]];
}

// The guest path an installed root other than the booted one is exposed at.
// One spelling, because unmounting the old name and mounting the new one have
// to agree with each other and with what boot produced. (Only the iSH kernel
// has /AOK/roots; the iSH+Linux build has no mounts to name.)
static NSString *ExposedRootPoint(NSString *name) {
    return [@"/AOK/roots/" stringByAppendingString:name];
}

// "It wasn't there" is a fine outcome for something we are removing, not a
// failure worth logging. (AppDelegate.m has its own copy for the same reason;
// it is four lines and neither file is the natural home for the other's.)
static BOOL RootsIsFileNotFoundError(NSError *error) {
    if (error == nil)
        return YES;
    return [error.domain isEqualToString:NSCocoaErrorDomain] &&
           (error.code == NSFileNoSuchFileError || error.code == NSFileReadNoSuchFileError);
}

static NSURL *RootMetadataURL(NSURL *rootURL) {
    return [rootURL URLByAppendingPathComponent:kRootMetadataFileName];
}

static NSDictionary<NSString *, id> *ReadRootMetadata(NSURL *rootURL) {
    NSDictionary<NSString *, id> *metadata =
        [NSDictionary dictionaryWithContentsOfURL:RootMetadataURL(rootURL)];
    if (![metadata isKindOfClass:NSDictionary.class])
        return nil;
    return metadata;
}

static void WriteRootMetadata(NSURL *rootURL, NSDictionary<NSString *, id> *metadata) {
    if (metadata.count == 0)
        return;
    NSError *error = nil;
    if (![metadata writeToURL:RootMetadataURL(rootURL) error:&error]) {
        NSLog(@"could not write root metadata for %@: %@", rootURL.lastPathComponent, error);
    }
}

// A deleted root's directory between its rename aside and its removal; see
// destroyRootNamed:. RootNameIsValid refuses a leading '.', so no root can
// have such a name.
static NSString *const kRootsTrashPrefix = @".trash-";

// What a delete left: trash that its removal did not finish, and a directory
// holding nothing but ish-root.plist, which no root ever is (one such was left
// by the half-failed deletes this replaces). Removed in the background, so a
// big one costs the launch nothing.
static void SweepRootsTrash(NSURL *rootsDir, NSArray<NSString *> *entries) {
    NSMutableArray<NSURL *> *sweep = [NSMutableArray array];
    for (NSString *entry in entries) {
        NSURL *url = [rootsDir URLByAppendingPathComponent:entry];
        if ([entry hasPrefix:kRootsTrashPrefix]) {
            [sweep addObject:url];
            continue;
        }
        NSArray<NSString *> *contents = [NSFileManager.defaultManager contentsOfDirectoryAtPath:url.path error:nil];
        if (contents.count == 1 && [contents.firstObject isEqualToString:kRootMetadataFileName])
            [sweep addObject:url];
    }
    if (sweep.count == 0)
        return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (NSURL *url in sweep) {
            NSError *error = nil;
            if (![NSFileManager.defaultManager removeItemAtURL:url error:&error])
                NSLog(@"Could not sweep %@ from the roots directory: %@", url.lastPathComponent, error);
        }
    });
}

static BOOL RootURLLooksValid(NSURL *url) {
    if (url == nil)
        return NO;

    BOOL isDirectory = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:url.path isDirectory:&isDirectory] || !isDirectory)
        return NO;

    NSURL *dataURL = [url URLByAppendingPathComponent:@"data"];
    NSURL *metaURL = [url URLByAppendingPathComponent:@"meta.db"];
    BOOL isDataDirectory = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:dataURL.path isDirectory:&isDataDirectory] || !isDataDirectory)
        return NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:metaURL.path])
        return NO;

    return YES;
}

static NSString *FormatByteCount(long long value) {
    return [NSByteCountFormatter stringFromByteCount:value countStyle:NSByteCountFormatterCountStyleFile];
}

static NSError *RootsStorageError(NSString *description, NSString *recoverySuggestion) {
    NSMutableDictionary *userInfo = [NSMutableDictionary dictionaryWithObject:description
                                                                       forKey:NSLocalizedDescriptionKey];
    if (recoverySuggestion != nil)
        userInfo[NSLocalizedRecoverySuggestionErrorKey] = recoverySuggestion;
    return [NSError errorWithDomain:kRootsErrorDomain code:NSFileWriteOutOfSpaceError userInfo:userInfo];
}

static NSError *FakefsImportNSError(struct fakefsify_error fs_err) {
    NSString *description = nil;
    NSString *recoverySuggestion = nil;
    NSString *domain = NSPOSIXErrorDomain;
    if (fs_err.type == ERR_SQLITE)
        domain = @"SQLite";

    if (fs_err.type == ERR_POSIX && fs_err.code == ENOSPC) {
        description = NSLocalizedString(@"Not enough free space to extract the filesystem.", @"Filesystem import error");
        recoverySuggestion = NSLocalizedString(@"Free up storage space and try again.", @"Filesystem import error recovery suggestion");
    } else if (fs_err.type == ERR_ARCHIVE) {
        description = NSLocalizedString(@"The filesystem archive could not be read.", @"Filesystem import error");
    } else if (fs_err.type == ERR_SQLITE) {
        description = NSLocalizedString(@"The filesystem metadata database could not be created.", @"Filesystem import error");
    } else {
        description = [NSString stringWithUTF8String:fs_err.message];
    }

    NSMutableDictionary *userInfo = [NSMutableDictionary dictionaryWithObject:description
                                                                       forKey:NSLocalizedDescriptionKey];
    if (recoverySuggestion != nil)
        userInfo[NSLocalizedRecoverySuggestionErrorKey] = recoverySuggestion;
    if (fs_err.message != NULL && fs_err.message[0] != '\0') {
        userInfo[NSLocalizedFailureReasonErrorKey] = [NSString stringWithFormat:@"%s (line %d)",
                                                      fs_err.message, fs_err.line];
    }
    return [NSError errorWithDomain:domain code:fs_err.code userInfo:userInfo];
}

static BOOL EstimateArchiveExtractionRequirement(NSURL *archiveURL, long long *requiredBytes, NSError **error) {
    struct archive *archive = archive_read_new();
    if (archive == NULL) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"libarchive"
                                         code:ENOMEM
                                     userInfo:@{NSLocalizedDescriptionKey: NSLocalizedString(@"Could not allocate archive reader.", @"Filesystem import error")}];
        }
        return NO;
    }
    archive_read_support_filter_all(archive); // gzip, bzip2, xz, zstd, ... (match fakefs_import)
    archive_read_support_format_tar(archive);
    if (archive_read_open_filename(archive, archiveURL.fileSystemRepresentation, 65536) != ARCHIVE_OK) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"libarchive"
                                         code:archive_errno(archive)
                                     userInfo:@{NSLocalizedDescriptionKey:
                                                    NSLocalizedString(@"The filesystem archive could not be read.", @"Filesystem import error")}];
        }
        archive_read_free(archive);
        return NO;
    }

    long long payloadBytes = 0;
    long long entryCount = 0;
    struct archive_entry *entry = NULL;
    int err = ARCHIVE_OK;
    while (true) {
        err = archive_read_next_header(archive, &entry);
        if (err == ARCHIVE_EOF)
            break;
        // ARCHIVE_WARN is non-fatal (e.g. a UTF-8 link path that can't also be
        // rendered in the process locale); keep estimating. Only hard errors abort.
        if (err != ARCHIVE_OK && err != ARCHIVE_WARN) {
            if (error != NULL) {
                *error = [NSError errorWithDomain:@"libarchive"
                                             code:archive_errno(archive)
                                         userInfo:@{NSLocalizedDescriptionKey:
                                                        NSLocalizedString(@"The filesystem archive could not be read.", @"Filesystem import error")}];
            }
            archive_read_free(archive);
            return NO;
        }
        entryCount++;
        la_int64_t entrySize = archive_entry_size(entry);
        if (entrySize > 0)
            payloadBytes += entrySize;
        archive_read_data_skip(archive);
    }
    archive_read_free(archive);

    long long metadataOverhead = MAX(entryCount * 2048LL, 8LL * 1024 * 1024);
    long long safetyMargin = 64LL * 1024 * 1024;
    *requiredBytes = payloadBytes + metadataOverhead + safetyMargin;
    return YES;
}

static BOOL RootsCheckAvailableSpaceForArchive(NSURL *archiveURL, NSURL *destinationDirectory, NSError **error) {
    long long requiredBytes = 0;
    NSError *estimateError = nil;
    if (!EstimateArchiveExtractionRequirement(archiveURL, &requiredBytes, &estimateError)) {
        if (error != NULL)
            *error = estimateError;
        return NO;
    }

    NSNumber *availableBytes = nil;
    NSError *resourceError = nil;
    if (@available(iOS 11.0, *)) {
        NSDictionary<NSURLResourceKey, id> *values = [destinationDirectory resourceValuesForKeys:@[
            NSURLVolumeAvailableCapacityForImportantUsageKey,
            NSURLVolumeAvailableCapacityKey,
        ] error:&resourceError];
        availableBytes = values[NSURLVolumeAvailableCapacityForImportantUsageKey];
        if (availableBytes == nil)
            availableBytes = values[NSURLVolumeAvailableCapacityKey];
    }
    if (availableBytes == nil) {
        NSDictionary<NSFileAttributeKey, id> *attributes =
            [NSFileManager.defaultManager attributesOfFileSystemForPath:destinationDirectory.path error:&resourceError];
        availableBytes = attributes[NSFileSystemFreeSize];
    }
    if (availableBytes == nil) {
        if (error != NULL)
            *error = resourceError;
        return NO;
    }

    if (availableBytes.longLongValue < requiredBytes) {
        if (error != NULL) {
            *error = RootsStorageError([NSString stringWithFormat:
                                        NSLocalizedString(@"Not enough free space to extract the filesystem. About %@ is needed, but only %@ is available.", @"Filesystem import error; first %@ is the needed size, second the free space"),
                                        FormatByteCount(requiredBytes), FormatByteCount(availableBytes.longLongValue)],
                                       NSLocalizedString(@"Free up storage space and try again.", @"Filesystem import error recovery suggestion"));
        }
        return NO;
    }
    return YES;
}

// Drives one bundled-archive download for DownloadBundledArchive(). Progress
// and cancellation are reported through the same id<ProgressReporter> that
// fakefs_import's root_progress_callback (below) reports import progress
// through, so the caller sees one continuous "Downloading..."/"Extracting..."
// progress sheet.
@interface RootsArchiveDownload : NSObject <NSURLSessionDownloadDelegate>
@property (nonatomic, weak) id<ProgressReporter> progress;
@property (nonatomic) NSURL *destinationURL;
@property (nonatomic) NSError *error;
@property (nonatomic) BOOL cancelled;
@property (nonatomic) dispatch_semaphore_t semaphore;
@end

@implementation RootsArchiveDownload

- (void)URLSession:(NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
      didWriteData:(int64_t)bytesWritten
 totalBytesWritten:(int64_t)totalBytesWritten
totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    double fraction = totalBytesExpectedToWrite > 0
        ? (double) totalBytesWritten / (double) totalBytesExpectedToWrite : 0;
    NSString *message = totalBytesExpectedToWrite > 0
        ? [NSString stringWithFormat:NSLocalizedString(@"Downloading… %@ of %@", @"Filesystem download progress; byte counts so far and in total"),
           FormatByteCount(totalBytesWritten), FormatByteCount(totalBytesExpectedToWrite)]
        : [NSString stringWithFormat:NSLocalizedString(@"Downloading… %@", @"Filesystem download progress; byte count so far"), FormatByteCount(totalBytesWritten)];
    [self.progress updateProgress:fraction message:message];
    if ([self.progress shouldCancel]) {
        self.cancelled = YES;
        [downloadTask cancel];
    }
}

- (void)URLSession:(NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
didFinishDownloadingToURL:(NSURL *)location {
    NSHTTPURLResponse *response = (NSHTTPURLResponse *) downloadTask.response;
    if ([response isKindOfClass:NSHTTPURLResponse.class] && response.statusCode != 200) {
        self.error = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorBadServerResponse userInfo:@{
            NSLocalizedDescriptionKey: [NSString stringWithFormat:NSLocalizedString(@"Server returned status %ld", @"Filesystem download error; %ld is an HTTP status code"), (long) response.statusCode],
        }];
        return;
    }
    [NSFileManager.defaultManager removeItemAtURL:self.destinationURL error:nil];
    NSError *moveError = nil;
    if (![NSFileManager.defaultManager moveItemAtURL:location toURL:self.destinationURL error:&moveError])
        self.error = moveError;
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
didCompleteWithError:(NSError *)error {
    if (error != nil && self.error == nil && !self.cancelled)
        self.error = error;
    dispatch_semaphore_signal(self.semaphore);
}

@end

// Synchronously downloads a bundled root's archive into /AOK/persist/roots.
// Runs on a background queue already (see importBundledRootChoice: callers),
// so blocking on a semaphore here is fine -- mirrors the rest of this file's
// synchronous archive-import style rather than threading async completion
// handlers through Roots' public API.
BOOL DownloadBundledArchive(NSURL *url, NSURL *destination, id<ProgressReporter> progress, NSError **error) {
    NSError *dirError = nil;
    if (![NSFileManager.defaultManager createDirectoryAtURL:destination.URLByDeletingLastPathComponent
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:&dirError]) {
        if (error != NULL)
            *error = dirError;
        return NO;
    }

    RootsArchiveDownload *delegate = [RootsArchiveDownload new];
    delegate.progress = progress;
    delegate.destinationURL = destination;
    delegate.semaphore = dispatch_semaphore_create(0);

    NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:config delegate:delegate delegateQueue:nil];
    NSURLSessionDownloadTask *task = [session downloadTaskWithURL:url];
    [progress updateProgress:0 message:NSLocalizedString(@"Downloading…", @"Filesystem download progress")];
    [task resume];
    dispatch_semaphore_wait(delegate.semaphore, DISPATCH_TIME_FOREVER);
    [session finishTasksAndInvalidate];

    if (delegate.cancelled) {
        if (error != NULL)
            *error = nil;
        return NO;
    }
    if (delegate.error != nil) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{
                NSLocalizedDescriptionKey: NSLocalizedString(@"Couldn't download the filesystem image.", @"Filesystem download error"),
                NSLocalizedRecoverySuggestionErrorKey: NSLocalizedString(@"Check your internet connection and try again.", @"Filesystem download error recovery suggestion"),
                NSUnderlyingErrorKey: delegate.error,
            }];
        }
        return NO;
    }
    return YES;
}

static void EnableCaseSensitiveFilesystemLookupsIfPossible(void) {
#ifdef __APPLE__
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        int err = setiopolicy_np(IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
                                 IOPOL_SCOPE_PROCESS,
                                 IOPOL_VFS_HFS_CASE_SENSITIVITY_FORCE_CASE_SENSITIVE);
        if (err != 0 && errno != EPERM) {
            NSLog(@"could not enable case-sensitive filesystem lookups: %s", strerror(errno));
        }
    });
#endif
}

@interface Roots ()
@property NSMutableOrderedSet<NSString *> *roots;
@property BOOL updatingDomains;
@property BOOL domainsNeedUpdate;
@property BOOL fileProviderDomainSyncEnabled;
@property NSUInteger fileProviderDomainSyncGeneration;
@property BOOL wantsVersionFile;
@property BOOL initialBundledRootImportInProgress;
@property (nullable) NSError *initialBundledRootImportError;
@property (nullable, copy) NSString *fileProviderDomainStatus;
@end

// A root's name becomes a directory name and, once mounted, the filesystem
// "source" string that guest init scripts parse with whitespace-delimited
// tools (df, mount, ...). A space or shell/path metacharacter there breaks
// stock scripts (e.g. mountall.sh's df parsing) or allows path traversal, so
// restrict names to a conservative, path- and shell-safe character set.
BOOL RootNameIsValid(NSString *name, NSError **error) {
    NSString *reason = nil;
    if (name.length == 0) {
        reason = NSLocalizedString(@"Filesystem name can't be empty", @"Filesystem name validation error");
    } else if ([name hasPrefix:@"."]) {
        reason = NSLocalizedString(@"Filesystem name can't start with '.'", @"Filesystem name validation error");
    } else {
        static NSCharacterSet *disallowed;
        static dispatch_once_t onceToken;
        dispatch_once(&onceToken, ^{
            disallowed = [[NSCharacterSet characterSetWithCharactersInString:
                @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"] invertedSet];
        });
        if ([name rangeOfCharacterFromSet:disallowed].location != NSNotFound)
            reason = NSLocalizedString(@"Filesystem name can only contain letters, numbers, '.', '-', and '_' (no spaces)", @"Filesystem name validation error");
    }
    if (reason != nil) {
        if (error != NULL)
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{NSLocalizedDescriptionKey: reason}];
        return NO;
    }
    return YES;
}

// Finds the bundled/manifest choice a root's name was imported from, matching
// by prefix to account for the "_2", "_3", ... dedup suffix
// importBundledRootChoice: appends when a name collides. Returns nil for
// roots that didn't come from a bundled choice (e.g. a user's own import).
static NSDictionary<NSString *, NSString *> *BundledRootChoiceMatchingName(NSString *name) {
    for (NSDictionary<NSString *, NSString *> *choice in BundledRootChoices()) {
        NSString *baseName = choice[kBundledRootImportNameKey];
        if (baseName.length == 0)
            continue;
        if ([name isEqualToString:baseName] ||
                [name hasPrefix:[baseName stringByAppendingString:@"_"]]) {
            return choice;
        }
    }
    return nil;
}

// Prefers a root whose bundled-choice origin isn't the experimental
// "community" tier (or a root with no bundled-choice match at all -- e.g. a
// user's own import) over one that is, when picking a fallback default with
// no valid stored preference to honor. contentsOfDirectoryAtPath: order is
// otherwise arbitrary (see -init), so without this an experimental
// community-tier root (e.g. a downloaded Arch Linux choice) installed
// alongside the official Alpine/Devuan roots could silently become the
// default with no user prompt.
static NSString *PreferredDefaultRootName(NSOrderedSet<NSString *> *roots) {
    for (NSString *name in roots) {
        NSDictionary<NSString *, NSString *> *choice = BundledRootChoiceMatchingName(name);
        if (![choice[kBundledRootTierKey] isEqualToString:kBundledRootTierCommunity])
            return name;
    }
    return roots.firstObject;
}

@implementation Roots

- (instancetype)init {
    if (self = [super init]) {
        EnableCaseSensitiveFilesystemLookupsIfPossible();
        NSMutableOrderedSet<NSString *> *roots = [NSMutableOrderedSet orderedSet];
        NSURL *rootsDir = RootsDir();
        if (rootsDir == nil) {
            NSLog(@"Roots: roots directory unavailable, starting with no roots");
        } else {
            NSError *error = nil;
            NSArray<NSString *> *rootNames = [NSFileManager.defaultManager contentsOfDirectoryAtPath:rootsDir.path error:&error];
            if (error != nil) {
                NSLog(@"Roots: couldn't list roots: %@", error);
            }
            SweepRootsTrash(rootsDir, rootNames);
            for (NSString *rootName in rootNames) {
                if ([rootName hasPrefix:@"."])
                    continue;   // trash (see destroyRootNamed:), or the system's
                if (RootURLLooksValid([self rootUrl:rootName])) {
                    [roots addObject:rootName];
                } else {
                    NSLog(@"ignoring invalid root entry %@", rootName);
                }
            }
        }
        self.roots = roots;
        self.fileProviderDomainSyncEnabled = NO;
        [self observe:@[@"roots"] options:0 owner:self usingBlock:^(typeof(self) self) {
            if (self.defaultRoot == nil && self.roots.count)
                self.defaultRoot = PreferredDefaultRootName(self.roots);
            [self requestFileProviderDomainSync];
        }];
        [self requestFileProviderDomainSync];

        if ((!self.defaultRoot || ![self.roots containsObject:self.defaultRoot]) && self.roots.count)
            self.defaultRoot = PreferredDefaultRootName(self.roots);

        // Not only when the Filesystems screen opens: a first launch with no
        // roots goes straight to picking one, and that picker should list what
        // exists today rather than whatever this build shipped with. Async, so
        // it costs launch nothing and a device with no network is unaffected.
        [self refreshRootCatalogFromNetwork];
    }
    return self;
}

- (NSString *)defaultRoot {
    return [NSUserDefaults.standardUserDefaults stringForKey:kDefaultRoot];
}
- (void)setDefaultRoot:(NSString *)defaultRoot {
    [NSUserDefaults.standardUserDefaults setObject:defaultRoot forKey:kDefaultRoot];
}

// ISH_BOOT_ROOT=<name> boots that root for this launch only and leaves the
// saved default alone -- for driving a device from a Mac
// (`devicectl device process launch -e '{"ISH_BOOT_ROOT":"Alpine3.23.3"}'`),
// so a test leg boots each root rather than chrooting into it from the default
// one. A name that is not an installed root is still returned: the boot then
// fails on that name instead of quietly booting the default, because a leg
// that asked for one root and tested another would report the wrong root's
// results as that root's.
- (NSString *)bootRootOverride {
    const char *name = getenv("ISH_BOOT_ROOT");
    if (name == NULL || name[0] == '\0')
        return nil;
    return @(name) ?: @"";
}

- (NSString *)rootToBoot {
    return self.bootRootOverride ?: self.defaultRoot;
}

- (BOOL)needsInitialRootSelection {
    return self.roots.count == 0;
}

- (NSArray<NSDictionary<NSString *,NSString *> *> *)bundledRootChoices {
    return BundledRootChoices();
}

- (NSArray<NSDictionary<NSString *,NSString *> *> *)offeredRootChoices {
    BundledRootChoices();   // builds both arrays on first use
    os_unfair_lock_lock(&gRootChoicesLock);
    NSArray<NSDictionary<NSString *, NSString *> *> *offered = gOfferedRootChoices;
    os_unfair_lock_unlock(&gRootChoicesLock);
    return offered ?: @[];
}

// Fetches the current catalogue and, if it differs from what is on screen,
// swaps it in and says so. Everything about this is best-effort: no network, a
// GitHub outage, a truncated body or a manifest that will not parse all leave
// the previous catalogue exactly as it was. The picker is never emptied by a
// failed refresh, and nothing here blocks a caller.
- (void)refreshRootCatalogFromNetwork {
    static os_unfair_lock refreshLock = OS_UNFAIR_LOCK_INIT;
    static NSDate *lastAttempt;
    static BOOL inFlight;
    os_unfair_lock_lock(&refreshLock);
    BOOL tooSoon = lastAttempt != nil &&
        [NSDate.date timeIntervalSinceDate:lastAttempt] < kRemoteManifestMinRefreshInterval;
    if (inFlight || tooSoon) {
        os_unfair_lock_unlock(&refreshLock);
        return;
    }
    inFlight = YES;
    lastAttempt = NSDate.date;
    os_unfair_lock_unlock(&refreshLock);

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:kRemoteManifestURLString]];
    // The catalogue is the thing being checked for changes, so a stored copy is
    // exactly what must not be served here.
    request.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    request.timeoutInterval = 15;
    NSURLSessionDataTask *task = [NSURLSession.sharedSession dataTaskWithRequest:request
            completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        os_unfair_lock_lock(&refreshLock);
        inFlight = NO;
        os_unfair_lock_unlock(&refreshLock);

        NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class]
            ? ((NSHTTPURLResponse *) response).statusCode : 0;
        if (error != nil || status != 200 || data.length == 0 || data.length > kRemoteManifestMaxBytes) {
            NSLog(@"root catalogue refresh skipped (status %ld, %lu bytes): %@",
                  (long) status, (unsigned long) data.length, error.localizedDescription ?: @"no error");
            return;
        }
        // Parse BEFORE caching: a body that does not survive the same
        // validation the in-app copy gets must not replace a good cache.
        if (ParseRootManifest(data, @"downloaded") == nil)
            return;

        NSURL *cacheURL = RemoteManifestCacheURL();
        if (cacheURL != nil) {
            [NSFileManager.defaultManager createDirectoryAtURL:cacheURL.URLByDeletingLastPathComponent
                                   withIntermediateDirectories:YES attributes:nil error:NULL];
            NSError *writeError = nil;
            if (![data writeToURL:cacheURL options:NSDataWritingAtomic error:&writeError])
                NSLog(@"root catalogue downloaded but could not be cached: %@", writeError);
        }
        if (ReloadRootChoices()) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [NSNotificationCenter.defaultCenter postNotificationName:RootsCatalogDidChangeNotification
                                                                  object:self];
            });
        }
    }];
    [task resume];
}

- (BOOL)bundledRootChoiceNeedsDownload:(NSDictionary<NSString *, NSString *> *)choice {
    if (choice[kBundledRootDownloadURLKey].length == 0)
        return NO;
    if (BundledRootArchiveURL(choice[kBundledRootArchiveNameKey]) != nil)
        return NO;
    // importBundledRootChoice: always fetches fresh for a download-backed
    // choice now (see its comment), so this is "will download", full stop --
    // not "download only if not already cached".
    return YES;
}

- (NSURL *)rootUrl:(NSString *)name {
    return [RootsDir() URLByAppendingPathComponent:name];
}

// BASE, or BASE_2, BASE_3...: the first that is neither an installed root nor
// anything else already in the roots directory, which a move into it would
// collide with. ('_', not a space, so the name also passes RootNameIsValid.)
- (NSString *)unusedRootNameFrom:(NSString *)base {
    NSString *name = base;
    unsigned suffix = 2;
    while ([self.roots containsObject:name] ||
           [NSFileManager.defaultManager fileExistsAtPath:[self rootUrl:name].path])
        name = [NSString stringWithFormat:@"%@_%u", base, suffix++];
    return name;
}

// The guest ABI of a root's own programs, from the ELF header of the first of
// its usual binaries that is a real file: a root imported from a tarball (or
// renamed, or made by hand) records none, and its name says nothing reliable.
// A fakefs symlink is a small text file, so it is passed over, not followed.
// Names as guest_abi_desc gives them; nil for none found, or an ELF this
// emulator does not run (big-endian PowerPC, say).
static NSString *GuestABIOfRootBinaries(NSURL *rootURL) {
    static NSArray<NSString *> *candidates;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        candidates = @[@"bin/busybox", @"usr/bin/busybox", @"bin/bash", @"usr/bin/bash",
                       @"usr/bin/coreutils", @"bin/ls", @"usr/bin/ls", @"usr/bin/env",
                       @"bin/sh", @"usr/bin/dash", @"sbin/init", @"usr/lib/systemd/systemd"];
    });
    NSURL *data = [rootURL URLByAppendingPathComponent:@"data" isDirectory:YES];
    for (NSString *path in candidates) {
        NSFileHandle *file = [NSFileHandle fileHandleForReadingFromURL:[data URLByAppendingPathComponent:path] error:nil];
        NSData *header = [file readDataUpToLength:20 error:nil];
        [file closeAndReturnError:nil];
        if (header.length < 20)
            continue;
        const uint8_t *h = header.bytes;
        if (h[0] != 0x7f || h[1] != 'E' || h[2] != 'L' || h[3] != 'F')
            continue;
        BOOL is64 = h[4] == 2, littleEndian = h[5] == 1;
        uint16_t machine = littleEndian ? (uint16_t) (h[18] | h[19] << 8) : (uint16_t) (h[18] << 8 | h[19]);
        if (!is64 && littleEndian && machine == 3)
            return @"i386";
        if (is64 && littleEndian && machine == 62)
            return @"amd64";
        if (is64 && littleEndian && machine == 183)
            return @"arm64";
        if (is64 && littleEndian && machine == 243)
            return @"riscv64";
        if (is64 && littleEndian && machine == 21)
            return @"ppc64";
        return nil;
    }
    return nil;
}

// What GuestABIOfRootBinaries found, by root name, for this run of the app.
// Kept in memory and never written back into the root: a lookup runs whenever
// the list redraws, which is also while a delete is taking the root apart, and
// a write then put ish-root.plist back into a directory half removed -- the
// delete's last rmdir failed and left it behind (bip, 2026-10-18). Imports
// record the ABI in the root's metadata, at a moment nothing else touches it.
static os_unfair_lock gDetectedABILock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary<NSString *, NSString *> *gDetectedABIs;

static void ForgetDetectedABI(NSString *name) {
    if (name == nil)
        return;
    os_unfair_lock_lock(&gDetectedABILock);
    [gDetectedABIs removeObjectForKey:name];
    os_unfair_lock_unlock(&gDetectedABILock);
}

- (nullable NSString *)guestABIForRootNamed:(NSString *)name {
    NSURL *rootURL = [self rootUrl:name];
    NSDictionary<NSString *, id> *metadata = ReadRootMetadata(rootURL);
    NSString *guestABI = metadata[kRootMetadataGuestABIKey];
    if ([guestABI isKindOfClass:NSString.class] && guestABI.length != 0)
        return guestABI;

    // What the root's programs are, ahead of what its name matches in the
    // catalogue; looked at once a run.
    os_unfair_lock_lock(&gDetectedABILock);
    NSString *found = gDetectedABIs[name];
    os_unfair_lock_unlock(&gDetectedABILock);
    if (found == nil && RootURLLooksValid(rootURL)) {
        found = GuestABIOfRootBinaries(rootURL);
        if (found != nil) {
            os_unfair_lock_lock(&gDetectedABILock);
            if (gDetectedABIs == nil)
                gDetectedABIs = [NSMutableDictionary dictionary];
            gDetectedABIs[name] = found;
            os_unfair_lock_unlock(&gDetectedABILock);
        }
    }
    if (found != nil)
        return found;

    NSString *choiceGuestABI = BundledRootChoiceMatchingName(name)[kBundledRootGuestABIKey];
    return choiceGuestABI.length != 0 ? choiceGuestABI : nil;
}

- (NSArray<NSURL *> *)cachedRootArchiveURLs {
    NSURL *cacheDir = PersistRootsDir();
    if (cacheDir == nil)
        return @[];
    NSArray<NSURL *> *entries = [NSFileManager.defaultManager
        contentsOfDirectoryAtURL:cacheDir
      includingPropertiesForKeys:@[NSURLIsRegularFileKey, NSURLFileSizeKey]
                         options:NSDirectoryEnumerationSkipsHiddenFiles
                           error:nil];

    static NSArray<NSString *> *suffixes;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        suffixes = @[@".tar", @".tar.gz", @".tgz", @".tar.bz2", @".tbz", @".tbz2",
                     @".tar.xz", @".txz", @".tar.zst", @".tzst", @".tar.lz", @".tar.lzma"];
    });

    NSMutableArray<NSURL *> *archives = [NSMutableArray array];
    for (NSURL *entry in entries) {
        NSNumber *isRegular = nil;
        [entry getResourceValue:&isRegular forKey:NSURLIsRegularFileKey error:nil];
        if (!isRegular.boolValue)
            continue;
        NSString *lower = entry.lastPathComponent.lowercaseString;
        for (NSString *suffix in suffixes) {
            if ([lower hasSuffix:suffix]) {
                [archives addObject:entry];
                break;
            }
        }
    }
    [archives sortUsingComparator:^NSComparisonResult(NSURL *a, NSURL *b) {
        return [a.lastPathComponent localizedStandardCompare:b.lastPathComponent];
    }];
    return archives;
}

- (void)syncFileProviderDomains {
    [self requestFileProviderDomainSync];
}

- (void)resumeDeferredFileProviderDomainSync {
    @synchronized (self) {
        if (self.fileProviderDomainSyncEnabled)
            return;
        self.fileProviderDomainSyncEnabled = YES;
        self.domainsNeedUpdate = YES;
    }
    [ISHDiagnosticsStore recordBreadcrumb:@"fileprovider.domainSync.resumed"];
    [self requestFileProviderDomainSync];
}

// The File Provider extension cannot run on a Mac, and registering a domain
// there does not fail politely -- it crashes.
//
// FileProviderExtension subclasses NSFileProviderExtension, whose availability
// macro in Apple's own SDK is
//
//     API_AVAILABLE(ios(8.0)) API_UNAVAILABLE(macos, macCatalyst)
//
// and the extension point is com.apple.fileprovider-nonui, the classic API.
// macOS hosts only the replicated API (NSFileProviderReplicatedExtension) and
// treats every domain as replicated. So on an Apple Silicon Mac running this as
// a "Designed for iPad" app, the framework loads the extension, finds one it
// cannot host, and aborts it with __FILEPROVIDER_BAD_EXTENSION__ inside
// beginRequestWithDomain: -- which is why the crash reports carry no AOK frame.
//
// Two levers, because fileproviderd launches the extension without the app.
// Here, the app never registers a domain and removes any an earlier build left.
// And the extension, when macOS starts it, exits before it can take a request
// (ISHFileProviderRetireOnMac in FileProviderExtension.m). First it removes the
// domains too, unless an earlier launch already did, or this build's removal
// has failed three or more times and the last failure is less than a day old.
// Everything else about AOK works on a Mac -- it is the Files integration
// specifically that is unavailable.
static BOOL ISHFileProviderUnavailableOnThisPlatform(void) {
    return ISHFileProviderRunningOnMac();
}

// Drop a domain a previous run (or an earlier build) left registered, so a Mac
// -- or a re-signed build that has since lost its app group -- does not keep a
// stale one that Finder or Files would try to open. This runs at launch and
// again on every roots change, so only a removal that found something (or
// failed) is worth a breadcrumb.
- (void)removeAllFileProviderDomains {
    ISHFileProviderRemoveRegisteredDomains(nil, ^(NSDictionary<NSString *, id> *summary) {
        if ([summary[@"domains"] unsignedIntegerValue] == 0 && summary[@"listError"] == nil)
            return;
        [ISHDiagnosticsStore recordBreadcrumb:@"fileprovider.domainSync.removedDomains" details:summary];
        if (summary[@"listError"] != nil || summary[@"errors"] != nil)
            NSLog(@"removing file provider domains: %@", summary);
    });
}

static NSString *ISHFileProviderErrorText(NSError *error) {
    return [NSString stringWithFormat:@"%@ %ld: %@", error.domain, (long) error.code,
            error.localizedDescription ?: @""];
}

- (void)noteFileProviderDomainStatus:(NSString *)status {
    NSString *when = [NSISO8601DateFormatter stringFromDate:[NSDate date]
                                                   timeZone:NSTimeZone.localTimeZone
                                              formatOptions:NSISO8601DateFormatWithInternetDateTime];
    self.fileProviderDomainStatus = [NSString stringWithFormat:@"%@ (%@)", status, when];
}

- (void)requestFileProviderDomainSync {
    if (ISHFileProviderUnavailableOnThisPlatform()) {
        [ISHDiagnosticsStore recordBreadcrumb:@"fileprovider.domainSync.unsupportedPlatform"
                                      details:@{@"reason": @"NSFileProviderExtension is unavailable on macOS"}];
        [self noteFileProviderDomainStatus:@"not offered: the Files integration is unavailable on a Mac"];
        [self removeAllFileProviderDomains];
        return;
    }

    // Without an app group the app runs out of its own private container
    // (ContainerURL()), which the extension -- a separate process with a
    // separate private container -- cannot see. A domain registered here would
    // be an empty folder in Files whose every operation failed, so don't
    // register one. Everything else about AOK works in that state.
    if (!ContainerIsSharedAppGroup()) {
        [ISHDiagnosticsStore recordBreadcrumb:@"fileprovider.domainSync.noAppGroup"
                                      details:@{@"reason": @"no shared app group container; using the private fallback"}];
        [self noteFileProviderDomainStatus:@"off: no shared App Group container"];
        [self removeAllFileProviderDomains];
        return;
    }

    NSArray<NSString *> *rootsSnapshot = nil;
    NSUInteger requestedGeneration = 0;
    @synchronized (self) {
        self.fileProviderDomainSyncGeneration++;
        requestedGeneration = self.fileProviderDomainSyncGeneration;
        if (!self.fileProviderDomainSyncEnabled) {
            self.domainsNeedUpdate = YES;
            [ISHDiagnosticsStore recordBreadcrumb:@"fileprovider.domainSync.deferred"
                                          details:@{@"roots": @(self.roots.count),
                                                    @"generation": @(requestedGeneration)}];
            if (self.fileProviderDomainStatus == nil)
                [self noteFileProviderDomainStatus:@"waiting for launch to finish"];
            return;
        }
        if (self.updatingDomains) {
            self.domainsNeedUpdate = YES;
            return;
        }
        self.updatingDomains = YES;
        self.domainsNeedUpdate = NO;
        rootsSnapshot = self.roots.array.copy;
    }

    [NSFileProviderManager getDomainsWithCompletionHandler:^(NSArray<NSFileProviderDomain *> *domains, NSError *error) {
        void (^onError)(NSError *error) = ^(NSError *error) {
            if (error != nil)
                NSLog(@"error adjusting domains: %@", error);
        };
        onError(error);
        // These used to go only to the log, so a report of "AOK-Workstation is not in
        // Files" (#676) came with breadcrumbs saying nothing had failed.
        if (error != nil) {
            [ISHDiagnosticsStore recordBreadcrumb:@"fileprovider.domainSync.listFailed"
                                          details:@{@"error": ISHFileProviderErrorText(error)}];
            [self noteFileProviderDomainStatus:[@"could not list the registered domains: "
                                                stringByAppendingString:ISHFileProviderErrorText(error)]];
        }
        NSLog(@"syncing the AOK-Workstation file provider domain for %lu root(s)", (unsigned long) rootsSnapshot.count);

        // Tell Files to re-list the roots (the domain root container) whenever the
        // set of installed roots changes.
        void (^signalRoots)(NSFileProviderDomain *) = ^(NSFileProviderDomain *domain) {
            if (domain == nil)
                return;
            NSFileProviderManager *manager = [NSFileProviderManager managerForDomain:domain];
            [manager signalEnumeratorForContainerItemIdentifier:NSFileProviderRootContainerItemIdentifier
                                              completionHandler:^(NSError *signalError) {
                if (signalError != nil)
                    NSLog(@"error signaling root enumerator: %@", signalError);
            }];
        };

        // Keep exactly one domain (identifier "iSH-AOK", named "AOK-Workstation");
        // remove everything else, including the legacy one-domain-per-root
        // entries from older builds.
        NSFileProviderDomain *ourDomain = nil;
        for (NSFileProviderDomain *domain in domains) {
            if (ourDomain == nil && [domain.identifier isEqualToString:kISHFileProviderDomainIdentifier]) {
                ourDomain = domain;
                continue;
            }
            [NSFileManager.defaultManager removeItemAtURL:
             [NSFileProviderManager.defaultManager.documentStorageURL
              URLByAppendingPathComponent:domain.pathRelativeToDocumentStorage]
                                                    error:nil];
            [NSFileProviderManager removeDomain:domain completionHandler:onError];
        }

        if (ourDomain == nil) {
            NSFileProviderDomain *domain = [[NSFileProviderDomain alloc]
                       initWithIdentifier:kISHFileProviderDomainIdentifier
                              displayName:kISHFileProviderDomainDisplayName
            pathRelativeToDocumentStorage:kISHFileProviderDomainIdentifier];
            [NSFileProviderManager addDomain:domain completionHandler:^(NSError *addError) {
                onError(addError);
                if (addError == nil) {
                    [ISHDiagnosticsStore recordBreadcrumb:@"fileprovider.domainSync.added"];
                    [self noteFileProviderDomainStatus:@"registered"];
                    signalRoots(domain);
                } else {
                    [ISHDiagnosticsStore recordBreadcrumb:@"fileprovider.domainSync.addFailed"
                                                  details:@{@"error": ISHFileProviderErrorText(addError)}];
                    [self noteFileProviderDomainStatus:[@"could not register: "
                                                        stringByAppendingString:ISHFileProviderErrorText(addError)]];
                }
            }];
        } else if (![ourDomain.displayName isEqualToString:kISHFileProviderDomainDisplayName]) {
            // Registered before the app was renamed: adding a domain whose
            // identifier is already there updates its name in place, and
            // nothing is re-indexed. (Files labels the location with the app's
            // Home Screen name, so this keeps the domain's own name current.)
            NSFileProviderDomain *renamed = [[NSFileProviderDomain alloc]
                       initWithIdentifier:kISHFileProviderDomainIdentifier
                              displayName:kISHFileProviderDomainDisplayName
            pathRelativeToDocumentStorage:ourDomain.pathRelativeToDocumentStorage];
            [NSFileProviderManager addDomain:renamed completionHandler:^(NSError *addError) {
                onError(addError);
                [ISHDiagnosticsStore recordBreadcrumb:addError == nil ?
                    @"fileprovider.domainSync.renamed" : @"fileprovider.domainSync.renameFailed"];
                [self noteFileProviderDomainStatus:@"registered (already there)"];
                signalRoots(addError == nil ? renamed : ourDomain);
            }];
        } else {
            if (error == nil)
                [self noteFileProviderDomainStatus:@"registered (already there)"];
            signalRoots(ourDomain);
        }

        BOOL shouldResync = NO;
        @synchronized (self) {
            shouldResync = self.domainsNeedUpdate ||
                self.fileProviderDomainSyncGeneration != requestedGeneration;
            self.updatingDomains = NO;
            self.domainsNeedUpdate = NO;
        }
        if (shouldResync)
            [self requestFileProviderDomainSync];
    }];
}

- (BOOL)accessInstanceVariablesDirectly {
    return YES;
}

- (BOOL)importBundledRootChoice:(NSString *)identifier error:(NSError **)error progressReporter:(id<ProgressReporter>)progress {
    NSDictionary<NSString *, NSString *> *selectedChoice = nil;
    for (NSDictionary<NSString *, NSString *> *choice in BundledRootChoices()) {
        if ([choice[kBundledRootIdentifierKey] isEqualToString:identifier]) {
            selectedChoice = choice;
            break;
        }
    }
    if (selectedChoice == nil) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{
                NSLocalizedDescriptionKey: NSLocalizedString(@"Unknown bundled root choice", @"Filesystem import error")
            }];
        }
        return NO;
    }

    if ([selectedChoice[kBundledRootKindKey] isEqualToString:kRootKindNative])
        return [self createNativeRootFromChoice:selectedChoice error:error];

    NSURL *archive = BundledRootArchiveURL(selectedChoice[kBundledRootArchiveNameKey]);
    if (archive == nil) {
        NSString *downloadURLString = selectedChoice[kBundledRootDownloadURLKey];
        NSURL *downloadDestination = DownloadedBundledArchiveURL(selectedChoice);
        if (downloadURLString.length != 0 && downloadDestination != nil) {
            // Always fetch fresh from the network here -- this is the explicit
            // "remote" choice (Official/Community Distributions), distinct from
            // the "Root Cached Filesystems" section that imports an on-disk
            // archive directly. Silently reusing a stale cached download from a
            // previous import made "remote" indistinguishable from "cached",
            // with no way to force a fresh fetch (e.g. to pick up an updated
            // archive, or replace a corrupted one) short of manually deleting
            // the file first. DownloadBundledArchive already removes any
            // existing file at the destination before moving the new one in.
            NSURL *downloadURL = [NSURL URLWithString:downloadURLString];
            if (downloadURL != nil &&
                DownloadBundledArchive(downloadURL, downloadDestination, progress, error)) {
                archive = downloadDestination;
            } else {
                return NO;
            }
        }
    }
    if (archive == nil) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{
                NSLocalizedDescriptionKey: NSLocalizedString(@"Bundled root archive is missing", @"Filesystem import error")
            }];
        }
        return NO;
    }

    NSString *importName = [self unusedRootNameFrom:selectedChoice[kBundledRootImportNameKey]];

    BOOL ok = [self importRootFromArchive:archive
                                     name:importName
                                    error:error
                         progressReporter:progress];
    if (ok) {
        NSString *guestABI = selectedChoice[kBundledRootGuestABIKey];
        if (guestABI.length != 0) {
            WriteRootMetadata([self rootUrl:importName], @{
                kRootMetadataGuestABIKey: guestABI,
            });
        }
        _wantsVersionFile = YES;
    }
    return ok;
}

// A native-mode root: an empty fakefs and a metadata file saying what it is.
// Everything in it is the kernel's to provision at boot (kernel/native_root.c),
// so there is no archive, no progress to report and nothing to cancel.
- (BOOL)createNativeRootFromChoice:(NSDictionary<NSString *, NSString *> *)choice error:(NSError **)error {
    NSString *name = [self unusedRootNameFrom:choice[kBundledRootImportNameKey]];
    if (!RootNameIsValid(name, error))
        return NO;
    NSURL *destination = [self rootUrl:name];
    if (destination == nil) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{
                NSLocalizedDescriptionKey: NSLocalizedString(@"No filesystem storage available (the app group container is missing -- check the App Group entitlement)", @"Filesystem import error")
            }];
        }
        return NO;
    }
    NSURL *tempDestination = [NSFileManager.defaultManager.temporaryDirectory
        URLByAppendingPathComponent:NSProcessInfo.processInfo.globallyUniqueString];
    struct fakefsify_error fs_err = {};
    if (!fakefs_init_empty(tempDestination.fileSystemRepresentation, &fs_err)) {
        if (error != NULL)
            *error = FakefsImportNSError(fs_err);
        [ISHDiagnosticsStore recordBreadcrumb:@"root.nativeCreateFailed"
                                      details:@{@"name": name,
                                                @"error": fs_err.message ? @(fs_err.message) : @"unknown"}];
        free(fs_err.message);
        [NSFileManager.defaultManager removeItemAtURL:tempDestination error:nil];
        return NO;
    }
    WriteRootMetadata(tempDestination, @{
        kRootMetadataGuestABIKey: choice[kBundledRootGuestABIKey] ?: @"arm64",
        kRootMetadataKindKey: kRootKindNative,
    });
    if (![NSFileManager.defaultManager moveItemAtURL:tempDestination toURL:destination error:error]) {
        [NSFileManager.defaultManager removeItemAtURL:tempDestination error:nil];
        return NO;
    }
    [self mutateRoots:^(NSMutableOrderedSet<NSString *> *roots) {
        [roots addObject:name];
    }];
    return YES;
}

- (nullable NSString *)provisionNativeRootIfEmpty {
    if (self.roots.count != 0 || RootsDir() == nil)
        return nil;
    NSDictionary<NSString *, NSString *> *native = nil;
    for (NSDictionary<NSString *, NSString *> *choice in BundledRootChoices()) {
        if ([choice[kBundledRootKindKey] isEqualToString:kRootKindNative]) {
            native = choice;
            break;
        }
    }
    if (native == nil)
        return nil;
    NSError *error = nil;
    if (![self createNativeRootFromChoice:native error:&error]) {
        [ISHDiagnosticsStore recordBreadcrumb:@"root.firstLaunchNativeFailed"
                                      details:@{@"error": error.localizedDescription ?: @"unknown"}];
        return nil;
    }
    self.defaultRoot = self.roots.lastObject;
    [ISHDiagnosticsStore recordBreadcrumb:@"root.firstLaunchNative"
                                  details:@{@"root": self.defaultRoot ?: @""}];
    return native[kBundledRootInitialWindowKey] ?: @"";
}

- (BOOL)isNativeRootNamed:(NSString *)name {
    if (name.length == 0)
        return NO;
    NSDictionary<NSString *, id> *metadata = ReadRootMetadata([self rootUrl:name]);
    id kind = metadata[kRootMetadataKindKey];
    return [kind isKindOfClass:NSString.class] && [kind isEqualToString:kRootKindNative];
}

+ (BOOL)bundledRootChoiceIsNative:(NSDictionary<NSString *, NSString *> *)choice {
    return [choice[kBundledRootKindKey] isEqualToString:kRootKindNative];
}

void root_progress_callback(void *cookie, double progress, const char *message, bool *should_cancel) {
    id <ProgressReporter> reporter = (__bridge id<ProgressReporter>) cookie;
    [reporter updateProgress:progress message:[NSString stringWithUTF8String:message]];
    if ([reporter shouldCancel])
        *should_cancel = true;
}

- (BOOL)importRootFromArchive:(NSURL *)archive name:(NSString *)name error:(NSError **)error progressReporter:(id<ProgressReporter> _Nullable)progress {
    EnableCaseSensitiveFilesystemLookupsIfPossible();
    if (!RootNameIsValid(name, error))
        return NO;
    NSAssert(![self.roots containsObject:name], @"root already exists: %@", name);
    struct fakefsify_error fs_err;
    NSURL *destination = [self rootUrl:name];
    // RootsDir() returns nil when the app group container is unavailable (a
    // missing or misconfigured App Group entitlement -- notably a build made
    // with CODE_SIGNING_ALLOWED=NO, which strips entitlements entirely). It
    // logs and returns gracefully, but a nil destination then flows into
    // -moveItemAtURL:toURL:options:error: below, which raises
    // NSInvalidArgumentException and aborts the whole app instead of surfacing
    // the "Import failed" alert this method's error return already drives.
    if (destination == nil) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{
                NSLocalizedDescriptionKey: NSLocalizedString(@"No filesystem storage available (the app group container is missing -- check the App Group entitlement)", @"Filesystem import error")
            }];
        }
        return NO;
    }
    NSURL *temporaryDirectory = NSFileManager.defaultManager.temporaryDirectory;
    NSURL *tempDestination = [temporaryDirectory URLByAppendingPathComponent:[NSProcessInfo.processInfo globallyUniqueString]];
    if (tempDestination == nil)
        return NO;
    // libarchive (used by the preflight below and by fakefs_import) needs a UTF-8
    // LC_CTYPE to read Debian/Devuan tarballs whose entries carry UTF-8 link paths.
    fakefs_ensure_utf8_locale();
    NSError *spaceError = nil;
    if (!RootsCheckAvailableSpaceForArchive(archive, temporaryDirectory, &spaceError)) {
        if (error != NULL)
            *error = spaceError;
        [ISHDiagnosticsStore recordBreadcrumb:@"root.importPreflightFailed"
                                      details:@{@"name": name ?: @"",
                                                @"error": spaceError.localizedDescription ?: @"unknown"}];
        return NO;
    }
    if (!fakefs_import(archive.fileSystemRepresentation,
                       tempDestination.fileSystemRepresentation,
                       &fs_err, (struct progress) {(__bridge void *) progress, root_progress_callback})) {
        if (error != NULL) {
            *error = FakefsImportNSError(fs_err);
            if (fs_err.type == ERR_CANCELLED)
                *error = nil;
        }
        if (fs_err.type != ERR_CANCELLED) {
            NSError *reportedError = error != NULL ? *error : FakefsImportNSError(fs_err);
            [ISHDiagnosticsStore recordBreadcrumb:@"root.importFailed"
                                          details:@{@"name": name ?: @"",
                                                    @"error": reportedError.localizedDescription ?: @"unknown"}];
        }
        free(fs_err.message);
        [NSFileManager.defaultManager removeItemAtURL:tempDestination error:nil];
        return NO;
    }
    if (![NSFileManager.defaultManager moveItemAtURL:tempDestination toURL:destination error:error]) {
        NSError *reportedError = error != NULL ? *error : nil;
        [ISHDiagnosticsStore recordBreadcrumb:@"root.importMoveFailed"
                                      details:@{@"name": name ?: @"",
                                                @"error": reportedError.localizedDescription ?: @"unknown"}];
        [NSFileManager.defaultManager removeItemAtURL:tempDestination error:nil];
        return NO;
    }
    // What its programs are, recorded before anything can see the root (a
    // catalogue install overwrites this with the catalogue's answer after).
    NSString *detectedABI = GuestABIOfRootBinaries(destination);
    if (detectedABI != nil)
        WriteRootMetadata(destination, @{kRootMetadataGuestABIKey: detectedABI});

    [self mutateRoots:^(NSMutableOrderedSet<NSString *> *roots) {
        [roots addObject:name];
    }];
    return YES;
}

// Every change to the installed set goes through here. The Filesystems screen
// and the file-provider domain sync observe "roots" through KVO and expect
// their callbacks on the main thread, but installs, renames and deletes all
// run on a background queue (and, via /proc/ish/roots, on the guest's own
// thread). Synchronous so the caller can read self.roots back immediately
// afterwards, which install does to work out what the root ended up named.
- (void)mutateRoots:(void (^)(NSMutableOrderedSet<NSString *> *roots))mutate {
    void (^apply)(void) = ^{
        mutate([self mutableOrderedSetValueForKey:@"roots"]);
    };
    if (!NSThread.isMainThread)
        dispatch_sync(dispatch_get_main_queue(), apply);
    else
        apply();
}

- (BOOL)exportRootNamed:(NSString *)name toArchive:(NSURL *)archive error:(NSError **)error progressReporter:(id<ProgressReporter> _Nullable)progress {
    NSAssert([self.roots containsObject:name], @"trying to export a root that doesn't exist: %@", name);
    struct fakefsify_error fs_err;
    if (!fakefs_export([self rootUrl:name].fileSystemRepresentation,
                       archive.fileSystemRepresentation,
                       &fs_err, (struct progress) {(__bridge void *) progress, root_progress_callback})) {
        // TODO: dedup with above method
        NSString *domain = NSPOSIXErrorDomain;
        if (fs_err.type == ERR_SQLITE)
            domain = @"SQLite";
        if (error != NULL) {
            *error = fs_err.type == ERR_CANCELLED ? nil
                : [NSError errorWithDomain:domain
                                      code:fs_err.code
                                  userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithUTF8String:fs_err.message]}];
        }
        free(fs_err.message);
        return NO;
    }
    return YES;
}

// Every root other than the booted one is auto-exposed read-write at
// /AOK/roots/<name> (see AppDelegate's boot), and opt/AOK/tools/mount-root.sh
// can additionally bind /proc, /sys, /dev, /dev/pts, /run and /AOK/tools into
// it for a working chroot. Deleting or renaming that root's backing
// directory out from under a still-mounted (or actively chrooted-into) fake
// filesystem would corrupt or orphan it, so tear those mounts down first.
//
// This body was once guarded by `#if ISH_LINUX`, which was backwards --
// /AOK/roots only ever existed in the iSH kernel, not the retired Linux one --
// so in every shipping build the method compiled down to `return YES`: no
// unmount, and no busy check at all. A rename then moved a live fakefs's data/
// and meta.db out from under it while a chroot was still running on them, and
// a delete removed them outright. The guard is gone with that kernel; the
// history is kept because the failure it caused is not obvious from the code.
//
// Returns NO with *error set only if the root is genuinely busy (something
// still has an open fd/cwd/root inside it, e.g. an active chroot session),
// and then nothing has been unmounted. Everything mounted inside the root --
// mount-root.sh's binds, whatever else the guest put there -- goes with it,
// lazily: see mount_detach_tree in fs/mount.c. That used to be a fixed list
// of binds unmounted one by one before the root was checked. A session in the
// root lost them before the root was found busy, a bind in use stayed behind
// once binds became busy while used, and AOK/tests and AOK/fakefs, which the
// list had fallen behind on, stayed behind every time. Any other outcome
// (most commonly EINVAL: the root was never exposed) is harmless and silently
// ignored, so this is safe to call unconditionally.
- (BOOL)unmountExposedRootNamed:(NSString *)name error:(NSError **)error {
    NSString *base = ExposedRootPoint(name);
    if (mount_detach_tree(base.UTF8String) == _EBUSY) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{NSLocalizedDescriptionKey:
                NSLocalizedString(@"This filesystem is currently mounted or in use (e.g. via mount-root.sh) -- exit any active session into it first", @"Filesystem delete or rename error")}];
        }
        return NO;
    }
    return YES;
}

// Mount an installed root read-write at /AOK/roots/<name>, exactly as boot
// does -- boot's per-root loop is now this method, so a root that appears
// after a rename is indistinguishable from one that was there at launch.
// Returns whether it ended up mounted; a root that can't be exposed (its
// backing store is gone, another process holds its lock, the mount itself
// fails) is a diagnosable non-event, not an error the caller must handle.
//
// Boot defers this to a background queue because fakefs's mount can run a
// migration/rebuild pass over the whole tree and iOS's launch watchdog was
// killing the app; the rename path calls it inline instead, because there the
// root was mounted moments earlier (so no migration is pending) and the guest
// must see the new name before the caller reports the rename as done.
- (BOOL)exposeRootNamed:(NSString *)name {
    // The booted root is already /, and /AOK/roots is deliberately "every
    // OTHER root": mounting it a second time would give the same fakefs two
    // live SQLite connections in one process.
    if (name.length == 0 || [name isEqualToString:self.bootedRoot])
        return NO;
    NSURL *exposureDir = ISHRootsExposureDirectoryURL();
    if (exposureDir == nil)
        return NO;

    NSURL *rootURL = [self rootUrl:name];
    NSURL *dataURL = [rootURL URLByAppendingPathComponent:@"data" isDirectory:YES];
    NSURL *metadataURL = [rootURL URLByAppendingPathComponent:@"meta.db" isDirectory:NO];
    BOOL isDirectory = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:dataURL.path isDirectory:&isDirectory] || !isDirectory)
        return NO;
    isDirectory = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:metadataURL.path isDirectory:&isDirectory] || isDirectory)
        return NO;

    NSURL *mountPointURL = [exposureDir URLByAppendingPathComponent:name isDirectory:YES];
    if (![NSFileManager.defaultManager createDirectoryAtURL:mountPointURL
                                 withIntermediateDirectories:YES
                                                  attributes:nil
                                                       error:nil])
        return NO;

    // Best-effort: a root whose lock is already held (the FileProvider
    // extension is mid-operation on it) is skipped rather than blocking, and
    // the lock is released as soon as this root's own mount is set up -- it
    // only needs to guard that, not the whole guest runtime.
    int lockFd = ISHAppGroupTryAcquireNamedLock(@"root", name, YES, nil);
    if (lockFd < 0) {
        [ISHDiagnosticsStore recordLaunchStage:@"boot.root.secondary.busy"
                                       details:@{@"root": name}];
        return NO;
    }
    NSString *mountPoint = ExposedRootPoint(name);
    int err = mount_attach(&fakefs, dataURL.fileSystemRepresentation, mountPoint.UTF8String, "", 0);
    ISHAppGroupReleaseLock(lockFd);
    if (err < 0) {
        NSLog(@"Could not mount secondary root %@ at %@: %d", name, mountPoint, err);
        return NO;
    }
    // Report the root's name rather than its backing path, for the same reason
    // 88496575 does it for / : the source here is an app group container path
    // whose only variable part is a UUID the guest can do nothing with, and it
    // is long enough to wrap every df row onto a second line. With several
    // roots installed that is most of the table. Display only -- mount->source
    // still opens the SQLite db.
    mount_set_display_source(mountPoint.UTF8String, name.UTF8String);
    [ISHDiagnosticsStore recordLaunchStage:@"boot.root.secondary.mounted"
                                   details:@{@"root": name, @"path": mountPoint}];
    return YES;
}

// The mkdir'd directory the mount above sits on. Once that mount is gone the
// directory is a stale, empty entry that `ls /AOK/roots` cannot tell apart
// from a real root -- the exact leftovers boot's prune pass exists to sweep up
// (see AppDelegate). Renaming or deleting a root is where they are created, so
// it is also where they should be removed, rather than leaving a phantom under
// the old name until the next launch.
- (void)removeExposedMountPointForRootNamed:(NSString *)name {
    NSURL *exposureDir = ISHRootsExposureDirectoryURL();
    if (exposureDir == nil || name.length == 0)
        return;
    NSURL *mountPointURL = [exposureDir URLByAppendingPathComponent:name isDirectory:YES];
    NSError *error = nil;
    if (![NSFileManager.defaultManager removeItemAtURL:mountPointURL error:&error] &&
            !RootsIsFileNotFoundError(error)) {
        NSLog(@"Could not remove stale root mount point %@: %@", name, error);
    }
}

// Renaming or deleting the root that is CURRENTLY BOOTED is not the same
// question as renaming the default root, and checking only the latter was a
// hole: defaultRoot is a plain user default that takes effect at the next
// launch, so choosing a different one and then acting on the running root
// walked straight past the guard and moved (or deleted) / out from under the
// live guest.
- (BOOL)rejectIfBootedOrDefault:(NSString *)name verb:(NSString *)verb error:(NSError **)error {
    NSString *reason = nil;
    BOOL deleting = [verb isEqualToString:@"delete"];
    if ([name isEqualToString:self.bootedRoot])
        reason = deleting
            ? NSLocalizedString(@"Cannot delete the filesystem this session is booted from", @"Filesystem delete error")
            : NSLocalizedString(@"Cannot rename the filesystem this session is booted from", @"Filesystem rename error");
    else if ([name isEqualToString:self.defaultRoot])
        reason = deleting
            ? NSLocalizedString(@"Cannot delete the default filesystem", @"Filesystem delete error")
            : NSLocalizedString(@"Cannot rename the default filesystem", @"Filesystem rename error");
    if (reason == nil)
        return NO;
    if (error != NULL)
        *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{NSLocalizedDescriptionKey: reason}];
    return YES;
}

// A name the caller believes is installed but isn't. Reachable from a stale
// Filesystems screen and from /proc/ish/roots (the guest can write a command
// naming anything), so it has to be an error rather than the NSAssert that
// used to stand here -- the app is built with assertions enabled.
static BOOL RootIsInstalled(Roots *roots, NSString *name, NSError **error) {
    if ([roots.roots containsObject:name])
        return YES;
    if (error != NULL) {
        *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{NSLocalizedDescriptionKey:
            [NSString stringWithFormat:NSLocalizedString(@"There is no filesystem named %@", @"Filesystem error; %@ is a filesystem name"), name ?: @""]}];
    }
    return NO;
}

- (BOOL)destroyRootNamed:(NSString *)name error:(NSError **)error {
    if ([self rejectIfBootedOrDefault:name verb:@"delete" error:error])
        return NO;
    if (!RootIsInstalled(self, name, error))
        return NO;
    if (![self unmountExposedRootNamed:name error:error])
        return NO;
    // Before it goes: afterwards there is no directory left to name it by.
    uint64_t sessionRoot = ISHSessionRootIdentityNamed(name);
    // Out of the way in one rename, then removed: a removal that stops part
    // way -- an entry it may not delete, or something writing into the tree
    // meanwhile -- used to leave a directory that was no longer a root (its
    // meta.db already gone) but still held the name, so the next install of
    // that name failed ("an item with the same name already exists"). A
    // rename either happens or does not, and whatever of the trash survives
    // its removal is swept at the next launch (SweepRootsTrash).
    NSURL *trash = [RootsDir() URLByAppendingPathComponent:
        [kRootsTrashPrefix stringByAppendingString:NSUUID.UUID.UUIDString]];
    if (trash == nil || ![NSFileManager.defaultManager moveItemAtURL:[self rootUrl:name] toURL:trash error:error]) {
        // The store is still there, so put the guest's view of it back rather
        // than leaving a root that is installed but no longer reachable.
        [self exposeRootNamed:name];
        return NO;
    }
    ForgetDetectedABI(name);
    ISHSessionsDeleteForRoot(sessionRoot);
    [self removeExposedMountPointForRootNamed:name];
    [self mutateRoots:^(NSMutableOrderedSet<NSString *> *roots) {
        [roots removeObject:name];
    }];
    NSError *removeError = nil;
    if (![NSFileManager.defaultManager removeItemAtURL:trash error:&removeError])
        NSLog(@"Deleted %@, but its files are not all gone (swept at the next launch): %@", name, removeError);
    return YES;
}

- (BOOL)renameRoot:(NSString *)name toName:(NSString *)newName error:(NSError **)error {
    if (name.length == 0) {
        if (error != NULL)
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{NSLocalizedDescriptionKey: NSLocalizedString(@"Filesystem name can't be empty", @"Filesystem name validation error")}];
        return NO;
    }
    if ([self rejectIfBootedOrDefault:name verb:@"rename" error:error])
        return NO;
    if (!RootNameIsValid(newName, error))
        return NO;
    // Tapping out of the name field without changing anything fires the same
    // action as a real rename. That used to unmount the root and then fail the
    // move ("file exists"), leaving a working filesystem detached from the
    // guest with an "I couldn't rename it" alert on top.
    if ([newName isEqualToString:name])
        return YES;
    if (!RootIsInstalled(self, name, error))
        return NO;
    if ([self.roots containsObject:newName]) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"iSH" code:0 userInfo:@{NSLocalizedDescriptionKey:
                [NSString stringWithFormat:NSLocalizedString(@"There is already a filesystem named %@", @"Filesystem rename error; %@ is a filesystem name"), newName]}];
        }
        return NO;
    }

    if (![self unmountExposedRootNamed:name error:error])
        return NO;
    if (![NSFileManager.defaultManager moveItemAtURL:[self rootUrl:name] toURL:[self rootUrl:newName] error:error]) {
        [self exposeRootNamed:name];
        return NO;
    }
    // Order matters: drop the old mount point before the new one goes up, so
    // `ls /AOK/roots` never shows the same filesystem under two names.
    [self removeExposedMountPointForRootNamed:name];
    [self mutateRoots:^(NSMutableOrderedSet<NSString *> *roots) {
        NSUInteger index = [roots indexOfObject:name];
        if (index != NSNotFound)
            [roots replaceObjectAtIndex:index withObject:newName];
    }];
    // Re-expose under the new name, so the rename is complete from the guest's
    // side too. Without this the root kept serving under its OLD path for the
    // rest of the session -- reading a data/ and meta.db that had been moved
    // away underneath it -- and the name the app now showed named nothing at
    // all, so there was no renamed entry to chroot into.
    ForgetDetectedABI(name);
    ForgetDetectedABI(newName);
    [self exposeRootNamed:newName];
    return YES;
}

+ (instancetype)instance {
    static Roots *instance;
    static dispatch_once_t token;
    dispatch_once(&token, ^{
        instance = [Roots new];
    });
    return instance;
}

@end
