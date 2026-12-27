//
//  AppGroup.h
//  iSH
//
//  Created by Theodore Dubois on 2/28/20.
//

#import <Foundation/Foundation.h>

NSURL *ContainerURL(void);
// NO when ContainerURL() is this app's own container rather than the shared app
// group one, which is what a build re-signed without the App Group entitlement
// gets. Anything that has to be visible from another process -- the File
// Provider extension above all -- is unavailable in that state.
BOOL ContainerIsSharedAppGroup(void);
// The host directory mounted at /AOK/roots, under which every installed root
// other than the booted one is exposed as /AOK/roots/<name>. Lives here rather
// than next to its siblings in AppDelegate.m because both the boot that
// creates those mounts and the rename/delete that tear them down (Roots.m)
// need it. Distinct from AOK/persist/roots, the cached-archive directory.
NSURL *ISHRootsExposureDirectoryURL(void);
// The ssh host key every filesystem shares when Settings says so. Not under
// AOK/persist or anything else a guest sees: it is a private key. Made when
// missing; nil when it cannot be.
NSURL *ISHSharedHostKeyDirectoryURL(void);
// The host directory mounted at /AOK/persist: the container's AOK/persist.
// nil without a container.
NSURL *ISHPersistHostURL(void);
// Where the app and the File Provider extension keep diagnostics: the
// container's Diagnostics, or this process's Application Support/Diagnostics
// without a container. nil if neither exists.
NSURL *ISHDiagnosticsDirectoryURL(void);
// Appends {timestamp, event, details} to Diagnostics/breadcrumbs.json, the
// breadcrumb log both processes write, keeping the newest 200. Synchronous:
// each caller runs it on a serial queue of its own. YES when the file was
// written.
BOOL ISHAppendDiagnosticsBreadcrumb(NSString *event, NSDictionary<NSString *, id> *details);
// The host URL of a guest path under /AOK/persist, so that host code can reach
// it with NSFileManager from any thread, with no guest VFS. nil when the path
// is not under /AOK/persist, or has a "." or ".." component, which could walk
// the URL out of it into the rest of the container: the guest's VFS resolves
// those.
NSURL *ISHPersistHostURLForGuestPath(NSString *guestPath);
int ISHAppGroupAcquireNamedLock(NSString *category, NSString *name, BOOL exclusive, NSError **error);
int ISHAppGroupTryAcquireNamedLock(NSString *category, NSString *name, BOOL exclusive, NSError **error);
void ISHAppGroupReleaseLock(int fd);
