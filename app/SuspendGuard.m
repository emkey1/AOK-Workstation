//
//  SuspendGuard.m
//  AOK-Workstation
//
//  The suspend guard: what the app does as it goes to the background and comes
//  back. A background assertion, saving the session for Suspend to Disk,
//  recording the listening sockets, and, as suspension nears, quiescing the
//  guest's filesystem and the pager so iOS never suspends the app holding a
//  file lock; then undoing all of it in the foreground. In between, the memory
//  the guest is not using is compressed, so that iOS stops a smaller app.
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
#include "fs/virtgpu.h"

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
static void ISHQuiesceForSuspension(void);
static void ISHBackgroundTimeIsUp(void);
static void ISHQuiesceHoldElapsed(unsigned generation);
// The gate is engaged by ISHQuiesceForSuspension and has not been lifted
// since; which engagement, so that a look scheduled by an earlier one does
// nothing; and whether "staying quiesced" has been logged for this one. Main
// thread.
static bool ishQuiesced;
static unsigned ishQuiesceGeneration;
static bool ishQuiesceStayLogged;
// The app has been in front since launch, and has reported leaving since it was
// last there. Main thread.
static bool ishWasInFront;
static bool ishBackgroundEntered;

static bool ISHInBackground(void) {
    return UIApplication.sharedApplication.applicationState == UIApplicationStateBackground;
}

// Whether the guard's assertion is worth anything. One taken once the
// background time has run out is no assertion: its expiration fires at once.
static bool ISHSuspendGuardHasRunway(void) {
    return suspendGuardTask != UIBackgroundTaskInvalid &&
           UIApplication.sharedApplication.backgroundTimeRemaining >= kISHQuiesceMinRunwaySeconds;
}

// Off the screen, and not about to read all of the guest's memory: a session
// save does, and would bring back what was compressed before it. Main thread.
static void ISHShrinkInBackground(void) {
    if (ISHInBackground() && !atomic_load(&ishSessionSaveInFlight))
        swap_background_begin();
}

// Get ready for a suspension that nothing has announced. Main thread; does
// nothing in the foreground, or while the guard is already armed or the
// filesystem already quiesced.
//
// Everything below rests on one rule:
//
//     the gate is open  =>  in front, or an assertion held with time left on it
//
// The guard used to be armed only by a window reporting that it had gone to the
// background, and there are ways to be in the background that no window
// reports. iOS launches the app there (a background launch: the boot's own
// assertion ends with the boot, and the guest was running unguarded when iOS
// suspended it two seconds later); the last window in front is closed rather
// than left; music stops, or iOS pauses location updates, after the assertion
// was spent. Each was RUNNINGBOARD 0xdead10cc waiting for a guest task to be
// writing at that moment. A 578 was killed 3.5 s into a launch (iPad14,3,
// 2026-12-25), and a 577 after 111 minutes with the gate open too, by which of
// these its report does not say (iPhone17,2, 2026-12-26).
static void ISHArmSuspendGuard(const char *why) {
    if (!ISHInBackground() || suspendGuardHeld || ishQuiesced)
        return;
    ISHShrinkInBackground();
    suspendGuardHeld = true;
    ISHBeginSuspendGuardAssertion();
    NSTimeInterval left = UIApplication.sharedApplication.backgroundTimeRemaining;
    os_log(ISHSuspendLog(), "guard armed in the background (%{public}s), %{public}.1fs left", why, MIN(left, 9999));
    if (ISHSuspendGuardHasRunway())
        return;
    ISHBackgroundTimeIsUp();
    ISHEndSuspendGuard();
}

// Let the guest write again, in the background. The caller holds something that
// keeps iOS from suspending us. Main thread.
static void ISHLiftQuiesceUnderGuard(void) {
    ishQuiesced = false;
    fakefs_suspend_quiesce_end();
    swap_quiesce_end();
    // Rebuild the listeners too. Not because they were damaged -- if this runs,
    // iOS never froze us, or has let us run again -- but so the saved list does
    // not stay populated across into the next backgrounding, where it would
    // suppress a fresh save. Then record them again for the next suspension,
    // because rebuilding put them back.
    unsigned rebuilt = sockrestart_on_resume();
    unsigned saved = sockrestart_on_suspend();
    os_log(ISHSuspendLog(), "gate lifted in the background: %{public}u listening sockets rebuilt, %{public}u recorded",
           rebuilt, saved);
}

// Suspension looks imminent: park new fakefs transactions and drain the ones in
// flight, and stop pager eviction.
static void ISHQuiesceForSuspension(void) {
    ishQuiesced = true;
    ishQuiesceStayLogged = false;
    unsigned generation = ++ishQuiesceGeneration;
    // Normally done as the app went to the background, and then this does
    // nothing. A launch in the background had no such moment, and its servers
    // were not listening yet when the guard was armed.
    sockrestart_on_suspend();
    unsigned stragglers = 0;
    bool drained = fakefs_suspend_quiesce_begin(2000, &stragglers);
    // The pager writes guest memory to a file, so it needs the same treatment
    // and for the same reason: being mid-write when iOS freezes us is not a
    // state to be in. It stops new EVICTION only -- a fault already in flight
    // has to finish, or the frame it is restoring stays PROT_NONE with its bytes
    // only on disk. A no-op when swap is off, which is the default.
    bool swapDrained = swap_quiesce_begin(2000);

    struct swap_stats swap;
    swap_get_stats(&swap);
    os_log(ISHSuspendLog(), "quiesced for suspension: drained=%{public}d straggling=%{public}u swap=%{public}d, footprint %{public}llu MB to %{public}llu MB since leaving the screen",
           drained, stragglers, swapDrained, swap.background_from_bytes >> 20, swap.background_to_bytes >> 20);
    [ISHDiagnosticsStore recordBreadcrumb:@"application.fakefsQuiesced"
                                  details:@{@"drained": @(drained), @"straggling": @(stragglers),
                                            @"swapDrained": @(swapDrained),
                                            @"footprintFromMB": @(swap.background_from_bytes >> 20),
                                            @"footprintToMB": @(swap.background_to_bytes >> 20)}];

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

// The gate has been engaged for kISHQuiesceMaxHoldSeconds, or something says it
// is keeping the app alive, and we are still running. Main thread.
//
// Staying quiesced for as long as the app sits in the background is not
// harmless: an incoming ssh session is accepted and then blocks before it can
// reach a shell, because fork, exec, PAM and the home directory all need a
// fakefs transaction, so the device silently stops serving while looking
// perfectly healthy. So the gate comes off again -- but only with something
// holding off the suspension; see the rule at ISHArmSuspendGuard.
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
// With no time to be had, iOS may suspend at any moment, and the right state
// for that is the one we are in: stay quiesced, and look again.
static void ISHQuiesceHoldElapsed(unsigned generation) {
    // Lifted since (the foreground does it), or engaged again by a later
    // quiesce, which scheduled a look of its own.
    if (!ishQuiesced || generation != ishQuiesceGeneration)
        return;
    if (!ISHInBackground()) {
        // On the way to the foreground: ISHSuspendGuardEnterForeground lifts
        // the gate. Lifting it here as well costs nothing and covers a
        // transition that has not reported yet.
        ishQuiesced = false;
        fakefs_suspend_quiesce_end();
        swap_quiesce_end();
        return;
    }
    bool began = !suspendGuardHeld;
    if (began) {
        suspendGuardHeld = true;
        ISHBeginSuspendGuardAssertion();
    }
    if (!ISHSuspendGuardHasRunway()) {
        if (began)
            ISHEndSuspendGuard();
        if (!ishQuiesceStayLogged)
            os_log(ISHSuspendLog(), "still running after quiescing, with %{public}.1fs of background time: staying quiesced",
                   UIApplication.sharedApplication.backgroundTimeRemaining);
        ishQuiesceStayLogged = true;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                     (int64_t) (kISHQuiesceMaxHoldSeconds * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            ISHQuiesceHoldElapsed(generation);
        });
        return;
    }
    ISHLiftQuiesceUnderGuard();
    os_log(ISHSuspendLog(), "still running after quiescing; gate lifted under a new assertion");
}

// The save that the guard's expiration deferred to has finished, or run out of
// time. Its assertion is the last one, so suspension follows once it ends.
static void ISHQuiesceIfDeferredForSave(void) {
    if (!ishQuiesceDeferredForSave)
        return;
    ishQuiesceDeferredForSave = false;
    if (!ISHInBackground())
        return;
    os_log(ISHSuspendLog(), "session save done after the guard expired; quiescing now");
    ISHQuiesceForSuspension();
}

// Background time is up: iOS wants the caller's assertion back, and may suspend
// the app as soon as it has it. The caller ends it when this returns. Main
// thread.
//
// Nothing here may ask iOS for another assertion. That is a call to another
// process, and it waits for the answer: on a loaded machine it took over five
// seconds, with the gate still open, and iOS killed the app for not giving back
// the expired one (0x2182bad2, in the simulator, 2026-12-26). Once the gate is
// closed and the assertion is back there is no hurry.
static void ISHBackgroundTimeIsUp(void) {
    if (atomic_load(&ishSessionSaveInFlight)) {
        // Quiescing the filesystem under a save would stall the very work
        // the other assertion is holding time open for. But not quiescing at
        // all left nothing to do it later: the save finished, thawed the
        // guest, and the app was suspended with transactions open. The save
        // quiesces when it ends instead.
        ishQuiesceDeferredForSave = true;
        os_log(ISHSuspendLog(), "the session save is still writing; quiescing when it finishes");
        return;
    }
    if (ishQuiesced)
        return;
    ISHQuiesceForSuspension();
    // Something may be keeping the app running all the same: music, or location
    // updates. Then it is not about to be suspended, and a filesystem frozen
    // for kISHQuiesceMaxHoldSeconds would only stall the guest, so look again
    // at once. What the player and the location device say is only a reason to
    // look: they know what they asked for, not whether iOS is honouring it, and
    // the location device went on saying yes after iOS had paused its updates.
    if (ISHBackgroundKeepAlive() != NULL) {
        unsigned generation = ishQuiesceGeneration;
        dispatch_async(dispatch_get_main_queue(), ^{
            ISHQuiesceHoldElapsed(generation);
        });
    }
}

// The assertion itself. suspendGuardHeld is already set by the caller.
static void ISHBeginSuspendGuardAssertion(void) {
    suspendGuardTask = [UIApplication.sharedApplication beginBackgroundTaskWithName:@"fakefs-quiesce"
                                                                  expirationHandler:^{
        const char *keepAlive = ISHBackgroundKeepAlive() ?: "nothing we know of";
        NSTimeInterval left = UIApplication.sharedApplication.backgroundTimeRemaining;
        os_log(ISHSuspendLog(), "assertion expired, %{public}.1fs left, kept alive by %{public}s", MIN(left, 9999), keepAlive);
        ISHBackgroundTimeIsUp();
        ISHEndSuspendGuard();
    }];
}

// Driven by the scenes; see the note in AppDelegate.h for why it cannot live in
// applicationDidEnterBackground:.
void ISHSuspendGuardEnterBackground(void) {
    UIApplication *application = UIApplication.sharedApplication;
    // A fakefs transaction holds a SQLite file lock for its whole duration, and
    // iOS kills a process suspended while holding one (RUNNINGBOARD
    // 0xdead10cc). Backgrounding does not tell us when suspension will land, so
    // take an assertion: its expiration handler is iOS telling us the extra
    // time is up, which is the closest thing to an "about to be suspended"
    // signal, and that is where we get the filesystem to a lock-free state.
    // Once for each time the app leaves the front. Every scene reports its own
    // transition, so with more than one window they all observe "everything is
    // backgrounded" and all call in here; without this each would take an
    // assertion and only the last would be tracked, leaking the earlier ones
    // (observed on device as the whole background/quiesce sequence logged
    // twice).
    if (ishBackgroundEntered) {
        ISHArmSuspendGuard("another window left");
        return;
    }
    ishBackgroundEntered = true;
    os_log(ISHSuspendLog(), "backgrounded, holding assertion until suspension is imminent");
    // A shell command from Shortcuts lands here too, and may find it armed.
    if (!suspendGuardHeld) {
        suspendGuardHeld = true;
        ISHBeginSuspendGuardAssertion();
    }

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
                    ISHShrinkInBackground();
                    ISHQuiesceIfDeferredForSave();
                    if (saveTask != UIBackgroundTaskInvalid) {
                        [application endBackgroundTask:saveTask];
                        saveTask = UIBackgroundTaskInvalid;
                    }
                });
            });
        }
    }
    // After the save has had its chance to start. When one did, its end does this.
    if (!atomic_load(&ishSessionSaveInFlight))
        swap_background_begin();
    [ISHDiagnosticsStore recordBreadcrumb:@"application.sockrestartSaved"
                                  details:@{@"listeners": @(savedListeners)}];
}

// The app may have stopped being in front without saying so: a window closed,
// or the external display's went. Main thread.
static void ISHSceneLeft(UIScene *leaving) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        // Only a window in front is a reason to wait. One that is neither in
        // front nor in the background is not attached to anything, and may
        // never report either.
        if (scene != leaving && (scene.activationState == UISceneActivationStateForegroundActive ||
                                 scene.activationState == UISceneActivationStateForegroundInactive))
            return;
    }
    // iOS refuses GPU work from here on, and MoltenVK took a refusal for a
    // lost GPU: hold the guest's GPU work until a window comes back.
    virtgpu_set_background(true);
    if (ishWasInFront && !ishBackgroundEntered)
        ISHSuspendGuardEnterBackground();
    else
        ISHArmSuspendGuard("a window left");
}

void ISHSuspendGuardStart(void) {
    // Notifications, not the scene delegates' methods: there is more than one
    // kind of scene, and the external display's never called here. It is still
    // in front when the phone's own window reports leaving, so that one waited
    // for it, and nothing armed the guard at all. All of these are posted on the
    // main thread.
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    [center addObserverForName:UISceneDidEnterBackgroundNotification object:nil queue:nil
                    usingBlock:^(NSNotification *note) { ISHSceneLeft(note.object); }];
    [center addObserverForName:UISceneDidDisconnectNotification object:nil queue:nil
                    usingBlock:^(NSNotification *note) { ISHSceneLeft(note.object); }];
    [center addObserverForName:UISceneWillEnterForegroundNotification object:nil queue:nil
                    usingBlock:^(__unused NSNotification *note) {
        virtgpu_set_background(false);
        ISHSuspendGuardEnterForeground();
    }];
    // Music stopping is a suspension coming, with no other word of it.
    [center addObserverForName:ISHAudioPlayerStateDidChangeNotification object:nil queue:nil
                    usingBlock:^(__unused NSNotification *note) { ISHSuspendGuardKeepAliveChanged(); }];
}

void ISHSuspendGuardKeepAliveChanged(void) {
    if (ISHBackgroundKeepAlive() == NULL)
        ISHArmSuspendGuard("nothing keeps the app alive now");
}

void ISHSuspendGuardBooted(void) {
    if (NSThread.isMainThread) {
        ISHArmSuspendGuard("booted in the background");
        return;
    }
    // The boot's own assertion ends when we return, so carry one across.
    UIApplication *application = UIApplication.sharedApplication;
    UIBackgroundTaskIdentifier across = [application beginBackgroundTaskWithName:@"boot-guard" expirationHandler:nil];
    dispatch_async(dispatch_get_main_queue(), ^{
        ISHArmSuspendGuard("booted in the background");
        [application endBackgroundTask:across];
    });
}

bool ISHSuspendGuardWorkBegan(void) {
    if (!ISHInBackground())
        return true;
    // iOS is running the app for this work, which needs the filesystem. The
    // caller's assertion holds off a suspension for as long as it lasts, which
    // is no time at all when background time ran out a moment ago. Then the
    // work waits at the gate: ISHQuiesceHoldElapsed keeps asking, and iOS
    // starts a new allowance about five seconds after the last one.
    NSTimeInterval left = UIApplication.sharedApplication.backgroundTimeRemaining;
    bool runway = left >= kISHQuiesceMinRunwaySeconds;
    os_log(ISHSuspendLog(), "work in the background, %{public}.1fs left, quiesced=%{public}d", MIN(left, 9999), ishQuiesced);
    if (ishQuiesced && runway)
        ISHLiftQuiesceUnderGuard();
    return runway;
}

void ISHSuspendGuardWorkExpired(void) {
    // The guard's own assertion, when it holds one, expires with this one and
    // says the same.
    if (ISHInBackground() && !suspendGuardHeld)
        ISHBackgroundTimeIsUp();
}

void ISHSuspendGuardWorkEnded(void) {
    if (!ISHInBackground())
        return;
    // The guest has moved on since the session was saved, if it was.
    ishBackgroundEntered = false;
    ISHSuspendGuardEnterBackground();
}

void ISHSuspendGuardEnterForeground(void) {
    // Back before the save it was waiting for finished: there is no suspension
    // to quiesce for.
    ishQuiesceDeferredForSave = false;
    ishWasInFront = true;
    ishBackgroundEntered = false;
    // Before the gate goes: what it still holds is the size the app was stopped at.
    swap_background_end();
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
