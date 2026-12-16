//
//  RootsInternal.h
//  AOK-Workstation
//
//  What Roots.m shares with RootsControl.m: the catalogue's keys, and the
//  helpers /proc/ish/roots calls.
//

#import "Roots.h"

// The catalogue's keys. Static, so each file that uses one gets the string
// itself rather than a load of a variable.
static NSString *const kBundledRootIdentifierKey = @"identifier";
static NSString *const kBundledRootDisplayNameKey = @"displayName";
static NSString *const kBundledRootArchiveNameKey = @"archiveName";
static NSString *const kBundledRootImportNameKey = @"importName";
static NSString *const kBundledRootInitialWindowKey = @"initialWindow";
static NSString *const kBundledRootGuestABIKey = @"guestABI";
// An architecture added after build 561 is named by "guestArch" in place of
// guestABI. Builds before it require guestABI, so they skip such an entry
// instead of offering a root they cannot boot (560 labels an ABI it does not
// know "i386"); this one reads either, and folds guestArch into guestABI.
static NSString *const kBundledRootGuestArchKey = @"guestArch";
// Groups arch variants of the same distro together in the picker UI (e.g. the
// four Alpine entries below share family "alpine3233") so RootsTableViewController
// can show one row per distro and offer architecture as a sub-choice, instead of
// one flat row per distro_arch combination.
static NSString *const kBundledRootFamilyKey = @"family";
static NSString *const kBundledRootFamilyDisplayNameKey = @"familyDisplayName";
// "official" (maintained as part of AOK-Workstation's regression-tested base images) vs
// "community" (contributed/experimental, no distro-specific patching guarantees).
static NSString *const kBundledRootTierKey = @"tier";
static NSString *const kBundledRootTierOfficial = @"official";
static NSString *const kBundledRootTierCommunity = @"community";
// A "series" is a line of images published repeatedly from the same source as
// that source moves on -- same distro, same architectures, a newer build (the
// PSCAL + SmallCLUE rootfs is the first). Every version ever published stays
// in the manifest, because that file is the record of what exists and an
// older build stays installable by identifier through ish-cli, but the picker
// offers only the most recent few: a list that grows a row on every rebuild
// stops being a picker. Entries with no series are unversioned and always
// offered.
static NSString *const kBundledRootSeriesKey = @"series";
static NSString *const kBundledRootVersionKey = @"version";
static const NSUInteger kBundledRootSeriesVersionsOffered = 2;
// A choice the picker never offers but that stays in the catalogue, so roots
// imported from it still resolve (BundledRootChoiceMatchingName: the guest ABI
// of a root whose metadata predates kRootMetadataGuestABIKey). The previously
// bundled image, once a newer one replaces it in the app.
static NSString *const kBundledRootLegacyKey = @"legacy";
// Present only for choices whose archive isn't shipped in the app bundle --
// importing them downloads this URL into /AOK/persist/roots on demand
// instead (see DownloadBundledArchive / importBundledRootChoice:).
static NSString *const kBundledRootDownloadURLKey = @"downloadURL";
static NSString *const kBundledRootDownloadSizeKey = @"downloadSize";

#pragma GCC visibility push(hidden)
NSURL *PersistRootsDir(void);
BOOL DownloadBundledArchive(NSURL *url, NSURL *destination, id<ProgressReporter> progress, NSError **error);
BOOL RootNameIsValid(NSString *name, NSError **error);
#pragma GCC visibility pop
