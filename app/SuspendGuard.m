//
//  SuspendGuard.m
//  AOK-Workstation
//
//  The suspend guard: what the app does as it goes to the background and comes
//  back. A background assertion, saving the session for Suspend to Disk,
//  recording the listening sockets, and, as suspension nears, quiescing the
//  guest's filesystem and the pager so iOS never suspends the app holding a
//  file lock; then undoing all of it in the foreground.
//

#import "AppDelegateInternal.h"
#import "AudioPlayerEngine.h"
#import "LocationDevice.h"
#import "UserPreferences.h"
#import "WorkspaceViewController.h"
#include "fs/fake-db.h"
#include "fs/sockrestart.h"
#include "kernel/checkpoint.h"
#include "kernel/swap.h"

// Assertion held from backgrounding until either suspension is imminent (its
// expiration handler fires) or we come back to the foreground.
// Longest the fakefs gate may stay engaged while the process is still running.
// Comfortably covers the gap between the assertion expiring and iOS actually
// suspending us, without leaving a still-running app with a frozen guest
// filesystem. See the dispatch_after in the expiration handler.
static const NSTimeInterval kISHQuiesceMaxHoldSeconds = 5.0;
// The least background time a fresh assertion must have left for the gate to be
// lifted under it. Its expiration handler has to quiesce again before the time
// is gone, and that drains fakefs and the pager for up to two seconds each.
static const NSTimeInterval kISHQuiesceMinRunwaySeconds = 10.0;

// Held rather than compared against UIBackgroundTaskInvalid, which is a const
// variable and so cannot initialize a static.
static UIBackgroundTaskIdentifier suspendGuardTask;
// Set while the backgrounding save is still writing. The quiesce below
// must not freeze the filesystem under it.
static atomic_bool ishSessionSaveInFlight;
static bool suspendGuardHeld = false;
// The guard's assertion ran out while the backgrounding save was still writing,
// so the filesystem was not quiesced; the save's own end does it. Main thread.
static bool ishQuiesceDeferredForSave = false;

static void ISHEndSuspendGuard(void) {
    if (!suspendGuardHeld)
        return;
    UIBackgroundTaskIdentifier claimed = suspendGuardTask;
    suspendGuardHeld = false;
    [UIApplication.sharedApplication endBackgroundTask:claimed];
}

// What is keeping AOK-Workstation running in the background, if anything. Then it is not
// about to be suspended, and freezing the guest's filesystem would only stall it.
static const char *ISHBackgroundKeepAlive(void) {
    if (ISHLocationKeepsAppAlive())
        return "location updates";
    if (ISHAudioKeepsAppAlive())
        return "audio playback";
    return NULL;
}

static void ISHBeginSuspendGuardAssertion(void);
static void ISHQuiesceHoldElapsed(unsigned generation);
// The gate is engaged by ISHQuiesceForSuspension and has not been lifted
// since; which engagement, so that a look scheduled by an earlier one does
// nothing; and whether "staying quiesced" has been logged for this one. Main
// thread.
static bool ishQuiesced;
static unsigned ishQuiesceGeneration;
static bool ishQuiesceStayLogged;

// Watch for the NEXT suspension.
//
// The guard's assertion is the only warning iOS gives, and it is spent once it
// expires. An app that went on running after that -- kept alive by location
// updates or audio, or simply given more time -- was later suspended with
// nothing quiescing the filesystem first, in the middle of whatever transaction
// the guest or the DNS refresh had open: RUNNINGBOARD 0xdead10cc, eight times on
// 554 and 555 in two weeks. So for as long as we stay backgrounded, hold a fresh
// assertion. The listening sockets are recorded again because lifting the gate
// put them back.
static void ISHRearmSuspendGuardIfBackgrounded(void) {
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateBackground)
        return;
    if (suspendGuardHeld)
        return;
    suspendGuardHeld = true;
    unsigned saved = sockrestart_on_suspend();
    os_log(ISHSuspendLog(), "still backgrounded: guard re-armed, %{public}u listening sockets recorded", saved);
    ISHBeginSuspendGuardAssertion();
}

// Suspension looks imminent: park new fakefs transactions and drain the ones in
// flight, and stop pager eviction.
static void ISHQuiesceForSuspension(void) {
    ishQuiesced = true;
    ishQuiesceStayLogged = false;
    unsigned generation = ++ishQuiesceGeneration;
    unsigned stragglers = 0;
    bool drained = fakefs_suspend_quiesce_begin(2000, &stragglers);
    // The pager writes guest memory to a file, so it needs the same treatment
    // and for the same reason: being mid-write when iOS freezes us is not a
    // state to be in. It stops new EVICTION only -- a fault already in flight
    // has to finish, or the frame it is restoring stays PROT_NONE with its bytes
    // only on disk. A no-op when swap is off, which is the default.
    bool swapDrained = swap_quiesce_begin(2000);

    os_log(ISHSuspendLog(), "quiesced for suspension: drained=%{public}d straggling=%{public}u swap=%{public}d",
           drained, stragglers, swapDrained);
    [ISHDiagnosticsStore recordBreadcrumb:@"application.fakefsQuiesced"
                                  details:@{@"drained": @(drained), @"straggling": @(stragglers),
                                            @"swapDrained": @(swapDrained)}];

    // Look again in a while, in case iOS did not suspend us after all.
    //
    // If it does, this block cannot run until we resume, so the filesystem
    // stays quiesced across the suspension -- which is the whole point, and
    // nothing is executing meanwhile anyway. If it does not, see
    // ISHQuiesceHoldElapsed.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                 (int64_t) (kISHQuiesceMaxHoldSeconds * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        ISHQuiesceHoldElapsed(generation);
    });
}

// The gate has been engaged for kISHQuiesceMaxHoldSeconds and we are still
// running. Main thread.
//
// Staying quiesced for as long as the app sits in the background is not
// harmless: an incoming ssh session is accepted and then blocks before it can
// reach a shell, because fork, exec, PAM and the home directory all need a
// fakefs transaction, so the device silently stops serving while looking
// perfectly healthy. So the gate comes off again -- but ONLY with something
// holding off the suspension, and that is the rule this function exists for:
//
//     the gate is open  =>  foreground, or kept alive, or an assertion held
//
// It used to lift the gate first, from a background queue, and take the next
// assertion afterwards on the main thread. Between the two nothing held iOS
// off and the guest was writing again. iOS does not suspend the moment the
// last assertion ends; under load it took just over the five seconds the gate
// was held, and landed in that gap: RUNNINGBOARD 0xdead10cc on the 558
// candidate (iPhone 12, 2026-10-10), a guest `tar` inside fakefs_open ->
// db_commit -> sqlite3_step while the main thread was still in
// beginBackgroundTask for the re-arm.
//
// An assertion taken once the background time has run out is no assertion --
// its expiration fires at once -- so it counts only with time left on it.
// With none to be had, iOS may suspend at any moment, and the right state for
// that is the one we are in: stay quiesced, and look again.
static void ISHQuiesceHoldElapsed(unsigned generation) {
    // Lifted since (the foreground does it), or engaged again by a later
    // quiesce, which scheduled a look of its own.
    if (!ishQuiesced || generation != ishQuiesceGeneration)
        return;
    UIApplication *application = UIApplication.sharedApplication;
    if (application.applicationState != UIApplicationStateBackground) {
        // On the way to the foreground: ISHSuspendGuardEnterForeground lifts
        // the gate. Lifting it here as well costs nothing and covers a
        // transition that has not reported yet.
        ishQuiesced = false;
        fakefs_suspend_quiesce_end();
        swap_quiesce_end();
        return;
    }
    const char *keepAlive = ISHBackgroundKeepAlive();
    if (keepAlive == NULL) {
        bool began = !suspendGuardHeld;
        if (began) {
            suspendGuardHeld = true;
            ISHBeginSuspendGuardAssertion();
        }
        NSTimeInterval left = application.backgroundTimeRemaining;
        if (suspendGuardTask == UIBackgroundTaskInvalid || left < kISHQuiesceMinRunwaySeconds) {
            if (began)
                ISHEndSuspendGuard();
            if (!ishQuiesceStayLogged)
                os_log(ISHSuspendLog(), "still running after %{public}.0fs quiesced, with %{public}.1fs of background time: staying quiesced",
                       kISHQuiesceMaxHoldSeconds, left);
            ishQuiesceStayLogged = true;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                         (int64_t) (kISHQuiesceMaxHoldSeconds * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                ISHQuiesceHoldElapsed(generation);
            });
            return;
        }
    }
    ishQuiesced = false;
    fakefs_suspend_quiesce_end();
    swap_quiesce_end();
    // Rebuild the listeners here too. Not because they were damaged -- if this
    // runs, iOS never froze us -- but so the saved list does not stay populated
    // across into the next backgrounding, where it would suppress a fresh save.
    os_log(ISHSuspendLog(), "listening sockets rebuilt (never suspended): %{public}u",
           sockrestart_on_resume());
    if (keepAlive != NULL) {
        os_log(ISHSuspendLog(), "still running after %{public}.0fs backgrounded, kept alive by %{public}s; gate lifted",
               kISHQuiesceMaxHoldSeconds, keepAlive);
        ISHRearmSuspendGuardIfBackgrounded();
        return;
    }
    // The assertion taken above is the guard for the next suspension, and the
    // listening sockets are recorded again because lifting the gate put them
    // back.
    unsigned saved = sockrestart_on_suspend();
    os_log(ISHSuspendLog(), "still running after %{public}.0fs backgrounded; gate lifted under a new assertion, %{public}u listening sockets recorded",
           kISHQuiesceMaxHoldSeconds, saved);
}

// The save that the guard's expiration deferred to has finished, or run out of
// time. Its assertion is the last one, so suspension follows once it ends.
static void ISHQuiesceIfDeferredForSave(void) {
    if (!ishQuiesceDeferredForSave)
        return;
    ishQuiesceDeferredForSave = false;
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateBackground)
        return;
    os_log(ISHSuspendLog(), "session save done after the guard expired; quiescing now");
    ISHQuiesceForSuspension();
}

// The assertion itself. suspendGuardHeld is already set by the caller.
static void ISHBeginSuspendGuardAssertion(void) {
    suspendGuardTask = [UIApplication.sharedApplication beginBackgroundTaskWithName:@"fakefs-quiesce"
                                                                  expirationHandler:^{
        const char *keepAlive = ISHBackgroundKeepAlive();
        if (atomic_load(&ishSessionSaveInFlight)) {
            // Quiescing the filesystem under a save would stall the very work
            // the other assertion is holding time open for. But not quiescing at
            // all left nothing to do it later: the save finished, thawed the
            // guest, and the app was suspended with transactions open. The save
            // quiesces when it ends instead.
            ishQuiesceDeferredForSave = true;
            os_log(ISHSuspendLog(), "assertion expired while the session save is still writing; quiescing when it finishes");
        } else if (keepAlive != NULL) {
            // Still running, so not quiescing. Watch for the suspension that
            // comes when this stops.
            os_log(ISHSuspendLog(), "assertion expired, still kept alive by %{public}s; not quiescing", keepAlive);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                         (int64_t) (kISHQuiesceMaxHoldSeconds * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                ISHRearmSuspendGuardIfBackgrounded();
            });
        } else {
            ISHQuiesceForSuspension();
        }
        ISHEndSuspendGuard();
    }];
}

// Driven from the SCENE delegate; see the note in AppDelegate.h for why it
// cannot live in applicationDidEnterBackground:.
void ISHSuspendGuardEnterBackground(void) {
    UIApplication *application = UIApplication.sharedApplication;
    // A fakefs transaction holds a SQLite file lock for its whole duration, and
    // iOS kills a process suspended while holding one (RUNNINGBOARD
    // 0xdead10cc). Backgrounding does not tell us when suspension will land, so
    // take an assertion: its expiration handler is iOS telling us the extra
    // time is up, which is the closest thing to an "about to be suspended"
    // signal, and that is where we get the filesystem to a lock-free state.
    // Arm once. Every scene reports its own transition, so with more than one
    // window they all observe "everything is backgrounded" and all call in
    // here; without this each would take an assertion and only the last would
    // be tracked, leaking the earlier ones (observed on device as the whole
    // background/quiesce sequence logged twice).
    if (suspendGuardHeld)
        return;
    suspendGuardHeld = true;
    os_log(ISHSuspendLog(), "backgrounded, holding assertion until suspension is imminent");

    // Record every listening socket NOW, not when suspension looks imminent.
    //
    // A listening socket does not survive suspension: iOS tears the host socket
    // down while we are frozen and nothing in the guest is told, so the fd stays
    // open and bound, the process stays alive, and /proc/net/tcp shows the
    // listener in TCP_CLOSE (07) instead of LISTEN (0A). Every connection is
    // then refused by a server that looks, from inside, perfectly healthy --
    // observed on a device with sshd left running overnight.
    //
    // The first version of this saved from the background-task EXPIRATION
    // handler, alongside the fakefs quiesce, on the reasoning that that is the
    // closest thing to an "about to be suspended" signal. It failed on device:
    // iOS can destroy the sockets before that handler runs, so the listener was
    // already dead by the time we tried to record it and resume had nothing to
    // rebuild. Saving only READS each socket's name, type, protocol and backlog
    // -- it destroys nothing and costs nothing -- so there is no reason to wait
    // for a signal that may arrive too late, or not at all.
    unsigned savedListeners = sockrestart_on_suspend();
    os_log(ISHSuspendLog(), "listening sockets recorded for restore: %{public}u", savedListeners);

    // ---- suspend to disk ---------------------------------------------------
    //
    // HERE, beside the listener save, and for the same reason it is here: this
    // runs the moment the app is backgrounded, while everything still works.
    // The background-task expiration handler below is the closest thing iOS
    // gives to "about to be suspended", and sockrestart learned the hard way
    // that it can be too late -- iOS may already have taken things away.
    //
    // Synchronous, and that is the point: checkpoint_save_external freezes
    // every guest task, writes the image and thaws, all before this method
    // returns, so the file is on disk before iOS is free to freeze us. The
    // guest is unharmed either way -- a checkpoint is a copy -- and if it
    // refuses (a native program that cannot describe itself, a descriptor with
    // no restore rule) it says so and the next launch simply boots.
    if (UserPreferences.shared.shouldSuspendToDisk && !ISHGuestHalted() &&
            !ISHGuestSuspended()) {
        // The automatic name: this is the system taking the session, not the
        // user saving it. See ISHSuspendAutomaticSessionImagePath.
        NSString *image = ISHSuspendAutomaticSessionImagePath();
        if (image != nil && atomic_exchange(&ishSessionSaveInFlight, true)) {
            // Back and gone again within a long save. The guest has been stopped
            // for that save, so another would describe the moment it already has.
            os_log(ISHSuspendLog(), "session save already in progress; not starting another");
        } else if (image != nil) {
            // OFF this thread, under an assertion of its own.
            //
            // It used to run right here, synchronously, on the reasoning that
            // the image should be on disk before iOS can freeze us. The
            // reasoning was right; the thread was wrong. This is a scene
            // delegate callback, and iOS kills an app that does not return from
            // one promptly. The freeze alone may take CKPT_FREEZE_TIMEOUT_MS,
            // and a real session writes tens of megabytes after that, so a big
            // enough guest could not be saved without risking the watchdog.
            //
            // A background task assertion is the supported way to keep running
            // after backgrounding -- but it does not extend the watchdog, so
            // buying the time and leaving this thread are two separate things
            // and both are needed.
            __block UIBackgroundTaskIdentifier saveTask = UIBackgroundTaskInvalid;
            saveTask = [application beginBackgroundTaskWithName:@"session-save"
                                             expirationHandler:^{
                // Out of time. Nothing to unwind: the image is written to a
                // temporary and renamed into place only once it is whole, so
                // being killed here leaves the previous session intact.
                os_log_error(ISHSuspendLog(), "session save ran out of background time");
                atomic_store(&ishSessionSaveInFlight, false);
                ISHQuiesceIfDeferredForSave();
                if (saveTask != UIBackgroundTaskInvalid) {
                    [UIApplication.sharedApplication endBackgroundTask:saveTask];
                    saveTask = UIBackgroundTaskInvalid;
                }
            }];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                // Captured from the BACKGROUND queue, not before it.
                //
                // It reads UIKit and so hops to main internally -- but it also
                // collects what each terminal has printed, and that answer
                // comes back from a web view ON MAIN. Called from the main
                // thread it could not wait for its own completions, so the
                // history would be silently skipped; from here it can.
                // `image`, not another call: the layout has to be filed under the
                // path the image is actually written to. The second call used to
                // agree only because the first one PINNED the slot as a side
                // effect, so a path that does not pin would have filed the
                // arrangement against a different name and lost it on resume.
                ISHWorkspaceCaptureLayoutForSuspend(image);
                // Nobody to ask: the app is going to the background, and may
                // not come back. Save what can be saved; the Wayland desktop
                // and GPU programs are left out and keep running.
                int cerr = checkpoint_save_external_flags(image.fileSystemRepresentation,
                                                          CKPT_SAVE_LEAVE_OUT);
                struct checkpoint_status ck;
                checkpoint_get_status(&ck);
                if (cerr == 0) {
                    os_log(ISHSuspendLog(),
                           "session written: %{public}lu tasks, %{public}lu pages",
                           ck.tasks, ck.pages);
                    [ISHDiagnosticsStore recordBreadcrumb:@"application.sessionSuspended"
                                                  details:@{@"tasks": @(ck.tasks),
                                                            @"pages": @(ck.pages)}];
                } else {
                    os_log_error(ISHSuspendLog(),
                                 "session not written (%{public}d): %{public}s",
                                 cerr, ck.last_refusal);
                    [ISHDiagnosticsStore recordBreadcrumb:@"application.sessionSuspendRefused"
                                                  details:@{@"err": @(cerr),
                                                            @"why": @(ck.last_refusal)}];
                }
                atomic_store(&ishSessionSaveInFlight, false);
                dispatch_async(dispatch_get_main_queue(), ^{
                    // Before the assertion goes: once it does, nothing is
                    // holding off the suspension.
                    ISHQuiesceIfDeferredForSave();
                    if (saveTask != UIBackgroundTaskInvalid) {
                        [application endBackgroundTask:saveTask];
                        saveTask = UIBackgroundTaskInvalid;
                    }
                });
            });
        }
    }
    [ISHDiagnosticsStore recordBreadcrumb:@"application.sockrestartSaved"
                                  details:@{@"listeners": @(savedListeners)}];
    // Only quiesce if nothing is keeping us alive, and not under a save; see
    // the expiration handler.
    ISHBeginSuspendGuardAssertion();
}

void ISHSuspendGuardEnterForeground(void) {
    // Back before the save it was waiting for finished: there is no suspension
    // to quiesce for.
    ishQuiesceDeferredForSave = false;
    // Lift the gate before anything else: guest tasks may be parked on it.
    ishQuiesced = false;
    fakefs_suspend_quiesce_end();
    swap_quiesce_end();
    // Put the listening sockets back. A no-op unless backgrounding recorded
    // some, which is why this is safe on every foreground transition.
    unsigned rebuilt = sockrestart_on_resume();
    // Every foreground transition lands here, launch included, and almost none
    // has anything to rebuild. Log the ones that did; the breadcrumb below
    // keeps the count either way.
    if (rebuilt != 0)
        os_log(ISHSuspendLog(), "listening sockets rebuilt on foreground: %{public}u", rebuilt);
    [ISHDiagnosticsStore recordBreadcrumb:@"application.sockrestartRestored"
                                  details:@{@"listeners": @(rebuilt)}];
    ISHEndSuspendGuard();
}
