//
//  BootInit.m
//  AOK-Workstation
//
//  Starting the guest's init and reporting a boot that fails: what an errno
//  means, the failure's title, message and recovery advice, and the fallbacks
//  when the configured init cannot run -- another init, a console shell, or
//  the fake init that native mode boots with.
//

#import "AppDelegateInternal.h"
#include "fs/devices.h"
#include "fs/path.h"
#include "fs/tty.h"
#include "kernel/calls.h"
#include "kernel/fs.h"
#include "kernel/init.h"

NSString *bootFailureTitle;
NSString *bootFailureMessage;
NSString *bootFailureOverlayText;
NSDictionary<NSString *, id> *bootFailureDetails;
BOOL bootUsesConsoleSessionFallback;
BOOL bootUsesNativeFakeInit;

typedef struct {
    intptr_t code;
    const char *name;
    const char *description;
} ISHErrnoInfo;

static const ISHErrnoInfo kISHErrnoInfos[] = {
    {_EPERM, "EPERM", "Operation not permitted"},
    {_ENOENT, "ENOENT", "No such file or directory"},
    {_ESRCH, "ESRCH", "No such process"},
    {_EINTR, "EINTR", "Interrupted system call"},
    {_EIO, "EIO", "I/O error"},
    {_ENXIO, "ENXIO", "No such device or address"},
    {_E2BIG, "E2BIG", "Argument list too long"},
    {_ENOEXEC, "ENOEXEC", "Exec format error"},
    {_EBADF, "EBADF", "Bad file descriptor"},
    {_ECHILD, "ECHILD", "No child processes"},
    {_EAGAIN, "EAGAIN", "Resource temporarily unavailable"},
    {_ENOMEM, "ENOMEM", "Out of memory"},
    {_EACCES, "EACCES", "Permission denied"},
    {_EFAULT, "EFAULT", "Bad address"},
    {_ENOTBLK, "ENOTBLK", "Block device required"},
    {_EBUSY, "EBUSY", "Device or resource busy"},
    {_EEXIST, "EEXIST", "File exists"},
    {_EXDEV, "EXDEV", "Cross-device link"},
    {_ENODEV, "ENODEV", "No such device"},
    {_ENOTDIR, "ENOTDIR", "Not a directory"},
    {_EISDIR, "EISDIR", "Is a directory"},
    {_EINVAL, "EINVAL", "Invalid argument"},
    {_ENFILE, "ENFILE", "File table overflow"},
    {_EMFILE, "EMFILE", "Too many open files"},
    {_ENOTTY, "ENOTTY", "Inappropriate ioctl for device"},
    {_ETXTBSY, "ETXTBSY", "Text file busy"},
    {_EFBIG, "EFBIG", "File too large"},
    {_ENOSPC, "ENOSPC", "No space left on device"},
    {_ESPIPE, "ESPIPE", "Illegal seek"},
    {_EROFS, "EROFS", "Read-only file system"},
    {_EMLINK, "EMLINK", "Too many links"},
    {_EPIPE, "EPIPE", "Broken pipe"},
    {_EDOM, "EDOM", "Numerical argument out of domain"},
    {_ERANGE, "ERANGE", "Numerical result out of range"},
    {_EDEADLK, "EDEADLK", "Resource deadlock would occur"},
    {_ENAMETOOLONG, "ENAMETOOLONG", "File name too long"},
    {_ENOLCK, "ENOLCK", "No record locks available"},
    {_ENOSYS, "ENOSYS", "Function not implemented"},
    {_ENOTEMPTY, "ENOTEMPTY", "Directory not empty"},
    {_ELOOP, "ELOOP", "Too many levels of symbolic links"},
    {_EBFONT, "EBFONT", "Bad font file format"},
    {_ENOSTR, "ENOSTR", "Device is not a stream"},
    {_ENODATA, "ENODATA", "No data available"},
    {_ETIME, "ETIME", "Timer expired"},
    {_ENOSR, "ENOSR", "Out of stream resources"},
    {_ENONET, "ENONET", "Machine is not on the network"},
    {_ENOPKG, "ENOPKG", "Package not installed"},
    {_EREMOTE, "EREMOTE", "Object is remote"},
    {_ENOLINK, "ENOLINK", "Link has been severed"},
    {_EADV, "EADV", "Advertise error"},
    {_ESRMNT, "ESRMNT", "Srmount error"},
    {_ECOMM, "ECOMM", "Communication error on send"},
    {_EPROTO, "EPROTO", "Protocol error"},
    {_EMULTIHOP, "EMULTIHOP", "Multihop attempted"},
    {_EDOTDOT, "EDOTDOT", "RFS-specific error"},
    {_EBADMSG, "EBADMSG", "Bad message"},
    {_EOVERFLOW, "EOVERFLOW", "Value too large for defined data type"},
    {_ENOTUNIQ, "ENOTUNIQ", "Name not unique on network"},
    {_EBADFD, "EBADFD", "File descriptor in bad state"},
    {_EREMCHG, "EREMCHG", "Remote address changed"},
    {_ELIBACC, "ELIBACC", "Cannot access a needed shared library"},
    {_ELIBBAD, "ELIBBAD", "Accessing a corrupted shared library"},
    {_ELIBSCN, "ELIBSCN", "Library section is corrupted"},
    {_ELIBMAX, "ELIBMAX", "Too many shared libraries"},
    {_ELIBEXEC, "ELIBEXEC", "Cannot execute a shared library directly"},
    {_EILSEQ, "EILSEQ", "Illegal byte sequence"},
    {_ERESTART, "ERESTART", "Interrupted system call should be restarted"},
    {_ESTRPIPE, "ESTRPIPE", "Streams pipe error"},
    {_EUSERS, "EUSERS", "Too many users"},
    {_ENOTSOCK, "ENOTSOCK", "Socket operation on non-socket"},
    {_EDESTADDRREQ, "EDESTADDRREQ", "Destination address required"},
    {_EMSGSIZE, "EMSGSIZE", "Message too long"},
    {_EPROTOTYPE, "EPROTOTYPE", "Protocol wrong type for socket"},
    {_ENOPROTOOPT, "ENOPROTOOPT", "Protocol not available"},
    {_EPROTONOSUPPORT, "EPROTONOSUPPORT", "Protocol not supported"},
    {_ESOCKTNOSUPPORT, "ESOCKTNOSUPPORT", "Socket type not supported"},
    {_EOPNOTSUPP, "EOPNOTSUPP", "Operation not supported"},
    {_EPFNOSUPPORT, "EPFNOSUPPORT", "Protocol family not supported"},
    {_EAFNOSUPPORT, "EAFNOSUPPORT", "Address family not supported by protocol"},
    {_EADDRINUSE, "EADDRINUSE", "Address already in use"},
    {_EADDRNOTAVAIL, "EADDRNOTAVAIL", "Cannot assign requested address"},
    {_ENETDOWN, "ENETDOWN", "Network is down"},
    {_ENETUNREACH, "ENETUNREACH", "Network is unreachable"},
    {_ENETRESET, "ENETRESET", "Network dropped connection on reset"},
    {_ECONNABORTED, "ECONNABORTED", "Software caused connection abort"},
    {_ECONNRESET, "ECONNRESET", "Connection reset by peer"},
    {_ENOBUFS, "ENOBUFS", "No buffer space available"},
    {_EISCONN, "EISCONN", "Transport endpoint is already connected"},
    {_ENOTCONN, "ENOTCONN", "Transport endpoint is not connected"},
    {_ESHUTDOWN, "ESHUTDOWN", "Cannot send after transport endpoint shutdown"},
    {_ETOOMANYREFS, "ETOOMANYREFS", "Too many references"},
    {_ETIMEDOUT, "ETIMEDOUT", "Connection timed out"},
    {_ECONNREFUSED, "ECONNREFUSED", "Connection refused"},
    {_EHOSTDOWN, "EHOSTDOWN", "Host is down"},
    {_EHOSTUNREACH, "EHOSTUNREACH", "No route to host"},
    {_EALREADY, "EALREADY", "Operation already in progress"},
    {_EINPROGRESS, "EINPROGRESS", "Operation now in progress"},
    {_ESTALE, "ESTALE", "Stale file handle"},
    {_EUCLEAN, "EUCLEAN", "Structure needs cleaning"},
    {_ENOTNAM, "ENOTNAM", "Not a named type file"},
    {_ENAVAIL, "ENAVAIL", "No semaphores available"},
    {_EISNAM, "EISNAM", "Is a named type file"},
    {_EREMOTEIO, "EREMOTEIO", "Remote I/O error"},
    {_EDQUOT, "EDQUOT", "Quota exceeded"},
    {_ECANCELED, "ECANCELED", "Operation canceled"},
};

static const ISHErrnoInfo *ISHInfoForErrno(intptr_t err) {
    for (size_t i = 0; i < sizeof(kISHErrnoInfos) / sizeof(kISHErrnoInfos[0]); i++) {
        if (kISHErrnoInfos[i].code == err)
            return &kISHErrnoInfos[i];
    }
    return NULL;
}

NSString *ISHDescriptionForErrno(intptr_t err) {
    const ISHErrnoInfo *info = ISHInfoForErrno(err);
    if (info != NULL) {
        return [NSString stringWithFormat:@"%s (%ld): %s",
                info->name, (long) err, info->description];
    }

    NSInteger posixCode = err < 0 ? (NSInteger) -err : (NSInteger) err;
    NSError *posixError = [NSError errorWithDomain:NSPOSIXErrorDomain code:posixCode userInfo:nil];
    return [NSString stringWithFormat:@"errno %ld: %@",
            (long) err, posixError.localizedDescription ?: @"unknown error"];
}

static NSString *BootFailureSentence(NSString *text) {
    if (text.length == 0)
        return NSLocalizedString(@"Boot failed.", @"Terminal overlay when boot fails without a specific reason");
    unichar last = [text characterAtIndex:text.length - 1];
    if (last == '.' || last == '!' || last == '?')
        return text;
    return [text stringByAppendingString:@"."];
}

static NSString *BootFailureMessage(NSString *reason, intptr_t err, NSDictionary<NSString *, id> *details, NSString *recovery) {
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    if (reason.length != 0) {
        [lines addObject:reason];
        [lines addObject:@""];
    }

    NSString *root = details[@"root"];
    NSString *guestABI = details[@"guestABI"];
    NSString *path = details[@"path"];
    NSString *command = details[@"command"];
    if (root.length != 0)
        [lines addObject:[NSString stringWithFormat:NSLocalizedString(@"Root: %@", @"Boot failure details line; %@ is a filesystem name"), root]];
    if (guestABI.length != 0)
        [lines addObject:[NSString stringWithFormat:NSLocalizedString(@"Guest ABI: %@", @"Boot failure details line; %@ is an architecture"), guestABI]];
    if (path.length != 0)
        [lines addObject:[NSString stringWithFormat:NSLocalizedString(@"Path: %@", @"Boot failure details line; %@ is a path"), path]];
    if (command.length != 0)
        [lines addObject:[NSString stringWithFormat:NSLocalizedString(@"Command: %@", @"Boot failure details line; %@ is a command"), command]];
    [lines addObject:[NSString stringWithFormat:NSLocalizedString(@"Error: %@", @"Boot failure details line; %@ is an error description"), ISHDescriptionForErrno(err)]];

    if (recovery.length != 0) {
        [lines addObject:@""];
        [lines addObject:recovery];
    }
    return [lines componentsJoinedByString:@"\n"];
}

static NSMutableDictionary<NSString *, id> *BootFailureDetails(NSString *stage,
                                                               intptr_t err,
                                                               NSString *title,
                                                               NSString *reason,
                                                               NSString *recovery,
                                                               NSDictionary<NSString *, id> *details) {
    NSMutableDictionary<NSString *, id> *result = [NSMutableDictionary dictionaryWithDictionary:details ?: @{}];
    if (stage.length != 0)
        result[@"stage"] = stage;
    result[@"error"] = @(err);
    result[@"errorDescription"] = ISHDescriptionForErrno(err);
    if (title.length != 0)
        result[@"title"] = title;
    if (reason.length != 0)
        result[@"reason"] = reason;
    if (recovery.length != 0)
        result[@"recovery"] = recovery;
    return result;
}

intptr_t RecordBootFailure(intptr_t err,
                                  NSString *stage,
                                  NSString *title,
                                  NSString *reason,
                                  NSString *recovery,
                                  NSDictionary<NSString *, id> *details) {
    if (err > 0)
        err = -err;
    NSString *safeStage = stage.length != 0 ? stage : @"boot.failed";
    NSString *safeTitle = title.length != 0 ? title : NSLocalizedString(@"Boot failed", @"Boot failure alert title");
    NSDictionary<NSString *, id> *safeDetails = BootFailureDetails(safeStage, err, safeTitle, reason, recovery, details);
    bootFailureTitle = safeTitle;
    bootFailureMessage = BootFailureMessage(reason, err, safeDetails, recovery);
    bootFailureOverlayText = BootFailureSentence(safeTitle);
    bootFailureDetails = safeDetails;
    [ISHDiagnosticsStore recordLaunchStage:safeStage details:safeDetails];
    NSLog(@"boot failed at %@: %@", safeStage, bootFailureMessage);
    return err;
}

NSString *BootExecRecovery(intptr_t err, NSString *guestABI) {
    if (err == _ENOENT) {
        return NSLocalizedString(@"The configured boot command is missing inside the root. Check Settings -> Boot Command or reimport the filesystem.", @"Boot failure recovery advice");
    }
    if (err == _EACCES || err == _EPERM) {
        return NSLocalizedString(@"The configured boot command exists but is not executable. Fix its permissions or choose a different boot command.", @"Boot failure recovery advice");
    }
    if (err == _ENOEXEC) {
        if ([guestABI isEqualToString:@"amd64"]) {
            return NSLocalizedString(@"This root is marked x86_64/amd64, but the boot command is not a supported x86_64 executable or script. Check Settings -> Boot Command or reimport the filesystem.", @"Boot failure recovery advice");
        }
        if ([guestABI isEqualToString:@"riscv64"]) {
            return NSLocalizedString(@"This root is marked riscv64, but the boot command is not a supported riscv64 executable or script. Check Settings -> Boot Command or reimport the filesystem.", @"Boot failure recovery advice");
        }
        if ([guestABI isEqualToString:@"ppc64"]) {
            return NSLocalizedString(@"This root is marked ppc64le, but the boot command is not a supported ppc64le executable or script. Check Settings -> Boot Command or reimport the filesystem.", @"Boot failure recovery advice");
        }
        return NSLocalizedString(@"The configured boot command is not a supported Linux executable or script. Check Settings -> Boot Command.", @"Boot failure recovery advice");
    }
    if (err == _ENOMEM) {
        return NSLocalizedString(@"The device did not have enough memory to start init. Close other apps and restart AOK-Workstation.", @"Boot failure recovery advice");
    }
    return NSLocalizedString(@"Check Settings -> Boot Command, or choose/reimport the filesystem.", @"Boot failure recovery advice");
}

static BOOL BootCommandIsDefaultInit(NSArray<NSString *> *command) {
    return command.count > 0 && [command[0] isEqualToString:@"/sbin/init"];
}

static BOOL BootCommandIsInteractiveConsoleShellFallback(NSArray<NSString *> *command) {
    if (command.count == 0)
        return NO;

    NSString *name = command.firstObject.lastPathComponent;
    NSSet<NSString *> *shells = [NSSet setWithObjects:@"ash", @"bash", @"dash", @"ksh", @"sh", @"zsh", nil];
    if ([shells containsObject:name])
        return YES;

    if ([name isEqualToString:@"busybox"] && command.count > 1) {
        NSString *applet = command[1].lastPathComponent;
        return [shells containsObject:applet];
    }

    return NO;
}

BOOL ISHGuestExecutableExists(NSString *path, intptr_t *errOut) {
    struct task *previousCurrent = NULL;
    BOOL borrowedInit = [AppDelegate pushUsableInitTaskAsCurrent:&previousCurrent];
    if (!borrowedInit) {
        [AppDelegate popCurrentTask:previousCurrent];
        if (errOut != NULL)
            *errOut = _ENOENT;
        return NO;
    }
    struct statbuf stat;
    int err = generic_statat(AT_PWD, path.UTF8String, &stat, 0);
    [AppDelegate popCurrentTask:previousCurrent];
    if (err < 0) {
        if (errOut != NULL)
            *errOut = err;
        return NO;
    }
    if (!S_ISREG(stat.mode)) {
        if (errOut != NULL)
            *errOut = _EACCES;
        return NO;
    }
    if (!(stat.mode & 0111)) {
        if (errOut != NULL)
            *errOut = _EACCES;
        return NO;
    }
    if (errOut != NULL)
        *errOut = 0;
    return YES;
}

static NSArray<NSString *> *BootCommandFallbackCandidatesDescription(NSArray<NSArray<NSString *> *> *candidates) {
    NSMutableArray<NSString *> *descriptions = [NSMutableArray arrayWithCapacity:candidates.count];
    for (NSArray<NSString *> *candidate in candidates) {
        [descriptions addObject:[candidate componentsJoinedByString:@" "]];
    }
    return descriptions;
}

NSData *BootEnvironmentForCommand(NSString *commandPath) {
    NSString *shell = commandPath.length != 0 ? commandPath : @"/bin/sh";
    NSArray<NSString *> *entries = @[
        @"TERM=linux",
        @"HOME=/root",
        @"USER=root",
        @"LOGNAME=root",
        [NSString stringWithFormat:@"SHELL=%@", shell],
        @"PATH=/AOK/persist/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        // A UTF-8 locale for everything started from here -- init, its
        // services, and a Wayland session the app starts, whose programs never
        // pass through login and so never see /etc/environment (btop, #620,
        // refused to start there). C.UTF-8 is built into glibc and needs no data
        // under musl. LANG only: LC_ALL would outrank anything set later.
        @"LANG=C.UTF-8",
        @"PS1=# ",
        @"COLUMNS=80",
        @"LINES=24",
    ];

    NSMutableData *env = [NSMutableData data];
    for (NSString *entry in entries) {
        NSData *bytes = [entry dataUsingEncoding:NSUTF8StringEncoding];
        if (bytes.length != 0)
            [env appendData:bytes];
        uint8_t nul = 0;
        [env appendBytes:&nul length:1];
    }
    uint8_t terminator = 0;
    [env appendBytes:&terminator length:1];
    return env;
}

NSArray<NSString *> *FakeInitLoginShellArgvForCommand(NSArray<NSString *> *command) {
    if (command.count == 0)
        return @[];

    NSString *name = command.firstObject.lastPathComponent;
    if ([name isEqualToString:@"busybox"]) {
        NSString *applet = command.count > 1 ? command[1].lastPathComponent : @"sh";
        return @[applet.length != 0 ? applet : @"sh", @"-l", @"-i"];
    }

    if ([name isEqualToString:@"sh"] || [name isEqualToString:@"ash"] || [name isEqualToString:@"bash"] ||
        [name isEqualToString:@"dash"] || [name isEqualToString:@"ksh"] || [name isEqualToString:@"zsh"]) {
        return @[[@"-" stringByAppendingString:name], @"-i"];
    }

    return command;
}

void FakeInitPrepareGuestRoot(void) {
    EnsureDirectory("/dev", 0755);
    EnsureDirectory("/dev/pts", 0755);
    EnsureDirectory("/etc", 0755);
    EnsureDirectory("/proc", 0555);
    EnsureDirectory("/sys", 0555);
    EnsureDirectory("/root", 0700);
    EnsureDirectory("/tmp", 01777);
    EnsureDirectory("/run", 0755);
    EnsureDirectory("/run/lock", 0755);
    EnsureDirectory("/var", 0755);

    EnsureSymlink("/dev/fd", "/proc/self/fd");
    EnsureSymlink("/dev/stdin", "/proc/self/fd/0");
    EnsureSymlink("/dev/stdout", "/proc/self/fd/1");
    EnsureSymlink("/dev/stderr", "/proc/self/fd/2");
    EnsureSymlink("/etc/mtab", "/proc/mounts");

    // /etc/hostname and /etc/hosts are provisioned by ProvisionGuestHostFiles(), which
    // runs on every boot path (not just the fake-init fallback) -- see ensureBooted.
}

typedef struct {
    struct task *init;
    char *file;
    size_t argc;
    char *argv;
    char *envp;
} ISHFallbackInitConfig;

static ISHFallbackInitConfig *CreateFallbackInitConfig(struct task *init,
                                                       NSString *filePath,
                                                       NSArray<NSString *> *argvCommand,
                                                       const char *argv,
                                                       size_t argvSize,
                                                       NSData *envpData) {
    ISHFallbackInitConfig *config = calloc(1, sizeof(*config));
    if (config == NULL)
        return NULL;

    config->init = init;
    config->argc = argvCommand.count;
    config->file = strdup(filePath.UTF8String);
    config->argv = malloc(argvSize);
    config->envp = malloc(envpData.length);
    if (config->file == NULL || config->argv == NULL || config->envp == NULL) {
        free(config->file);
        free(config->argv);
        free(config->envp);
        free(config);
        return NULL;
    }

    memcpy(config->argv, argv, argvSize);
    memcpy(config->envp, envpData.bytes, envpData.length);
    return config;
}

static void *FallbackConsoleInitThread(void *context) {
    ISHFallbackInitConfig *config = context;
    current = config->init;

    while (true) {
        intptr_t err = become_new_init_child();
        if (err < 0 && ISHGuestHalted())
            return NULL;
        if (err < 0) {
            printk("ERROR: fallback init could not create console shell child: %ld\n", (long) err);
            sleep(1);
            current = config->init;
            continue;
        }

        struct task *child = current;
        pid_t childPid = child->pid;
        bool needsSession = true;
        // Read child->group once, so the unlock provably releases the lock
        // taken (the analyzer, re-reading it, took the lock as still held).
        struct tgroup *group = child->group;
        if (group != NULL) {
            lock(&group->lock, 0);
            needsSession = group->sid != childPid || group->pgid != childPid;
            unlock(&group->lock);
        }
        if (needsSession) {
            intptr_t session = (intptr_t) (int32_t) sys_setsid();
            if (session < 0)
                printk("fake init could not start a new session for pid %d: %ld\n", childPid, (long) session);
        }
        // Open via the /dev/console alias (5:1): it never auto-attaches as
        // controlling terminal (Linux rule; see fs/tty.c), so the explicit
        // TIOCSCTTY below is what acquires the tty -- deliberate here, since
        // this fake-init console shell wants job control.
        err = create_stdio("/dev/console", TTY_ALTERNATE_MAJOR, DEV_CONSOLE_MINOR);
        if (err == 0) {
            intptr_t cttyErr = (intptr_t) (int32_t) sys_ioctl(0, TIOCSCTTY_, 1);
            if (cttyErr < 0)
                printk("fake init could not set controlling tty for pid %d: %ld\n", childPid, (long) cttyErr);
        }
        if (err == 0)
            err = do_execve(config->file, config->argc, config->argv, config->envp);

        if (err < 0) {
            printk("ERROR: fake init could not exec %s as console shell: %ld\n", config->file, (long) err);
            current = config->init;
            return NULL;
        }

        printk("fake init started console shell pid=%d command=%s\n", childPid, config->file);
        if (task_start(child) < 0) {
            printk("ERROR: fake init could not start host thread for console shell pid=%d, retrying\n", childPid);
            task_never_ran_destroy(child);
            current = config->init;
            sleep(1);
            continue;
        }
        current = config->init;

        while (true) {
            dword_t waited = sys_wait4_guest(-1, 0, 0, 0);
            printk("fake init reaped child wait_result=%#x console_shell_pid=%d\n", waited, childPid);
            if (waited == (dword_t) childPid)
                break;
            if ((int32_t) waited == _ECHILD)
                break;
        }
        sleep(1);
    }
}

intptr_t StartFallbackConsoleSupervisor(NSArray<NSString *> *command,
                                               NSArray<NSString *> *argvCommand,
                                               const char *argv,
                                               size_t argvSize,
                                               NSData *envpData) {
    ISHFallbackInitConfig *config = CreateFallbackInitConfig(current, command.firstObject, argvCommand, argv, argvSize, envpData);
    if (config == NULL)
        return _ENOMEM;

    pthread_t thread;
    if (pthread_create(&thread, NULL, FallbackConsoleInitThread, config) != 0) {
        free(config->file);
        free(config->argv);
        free(config->envp);
        free(config);
        return _EAGAIN;
    }
    pthread_detach(thread);
    return 0;
}

NSArray<NSString *> *BootCommandWithInitFallback(NSArray<NSString *> *command,
                                                        NSDictionary<NSString *, id> *details) {
    if (!BootCommandIsDefaultInit(command))
        return command;

    intptr_t configuredErr = 0;
    if (ISHGuestExecutableExists(command[0], &configuredErr)) {
        bootUsesConsoleSessionFallback = NO;
        bootUsesNativeFakeInit = NO;
        return command;
    }

    NSArray<NSArray<NSString *> *> *candidates = @[
        @[@"/init"],
        @[@"/etc/init"],
        @[@"/bin/init"],
        @[@"/bin/busybox", @"init"],
        @[@"/usr/bin/busybox", @"init"],
        @[@"/usr/bin/bash", @"-i"],
        @[@"/bin/bash", @"-i"],
        @[@"/usr/bin/sh", @"-i"],
        @[@"/bin/sh", @"-i"],
        @[@"/usr/bin/ash", @"-i"],
        @[@"/bin/ash", @"-i"],
        @[@"/bin/busybox", @"sh", @"-i"],
        @[@"/usr/bin/busybox", @"sh", @"-i"],
        @[@"/usr/bin/login", @"-f", @"root"],
        @[@"/bin/login", @"-f", @"root"],
    ];
    NSMutableArray<NSDictionary<NSString *, id> *> *attempts = [NSMutableArray arrayWithCapacity:candidates.count + 1];
    [attempts addObject:@{@"command": [command componentsJoinedByString:@" "],
                          @"path": command[0],
                          @"error": @(configuredErr),
                          @"errorDescription": ISHDescriptionForErrno(configuredErr)}];

    for (NSArray<NSString *> *candidate in candidates) {
        NSString *path = candidate.firstObject;
        intptr_t err = 0;
        if (ISHGuestExecutableExists(path, &err)) {
            NSMutableDictionary<NSString *, id> *fallbackDetails = [NSMutableDictionary dictionaryWithDictionary:details ?: @{}];
            fallbackDetails[@"configuredCommand"] = [command componentsJoinedByString:@" "];
            fallbackDetails[@"fallbackCommand"] = [candidate componentsJoinedByString:@" "];
            fallbackDetails[@"fallbackPath"] = path ?: @"";
            BOOL nativeFakeInit = BootCommandIsInteractiveConsoleShellFallback(candidate);
            fallbackDetails[@"mode"] = nativeFakeInit ? @"native-fake-init" : @"console-session";
            fallbackDetails[@"missingInitError"] = @(configuredErr);
            fallbackDetails[@"missingInitErrorDescription"] = ISHDescriptionForErrno(configuredErr);
            fallbackDetails[@"candidates"] = BootCommandFallbackCandidatesDescription(candidates);
            fallbackDetails[@"attempts"] = attempts;
            bootUsesConsoleSessionFallback = YES;
            bootUsesNativeFakeInit = nativeFakeInit;
            [ISHDiagnosticsStore recordLaunchStage:nativeFakeInit ? @"boot.init.fake.selected" : @"boot.init.fallback.selected"
                                           details:fallbackDetails];
            if (nativeFakeInit) {
                NSLog(@"boot native fake init selected: %@ missing; supervisor will launch console command %@",
                      [command componentsJoinedByString:@" "],
                      [candidate componentsJoinedByString:@" "]);
            } else {
                NSLog(@"boot init fallback selected: %@ -> %@",
                      [command componentsJoinedByString:@" "],
                      [candidate componentsJoinedByString:@" "]);
            }
            return candidate;
        }
        [attempts addObject:@{@"command": [candidate componentsJoinedByString:@" "],
                              @"path": path ?: @"",
                              @"error": @(err),
                              @"errorDescription": ISHDescriptionForErrno(err)}];
    }

    NSMutableDictionary<NSString *, id> *fallbackDetails = [NSMutableDictionary dictionaryWithDictionary:details ?: @{}];
    fallbackDetails[@"configuredCommand"] = [command componentsJoinedByString:@" "];
    fallbackDetails[@"missingInitError"] = @(configuredErr);
    fallbackDetails[@"missingInitErrorDescription"] = ISHDescriptionForErrno(configuredErr);
    fallbackDetails[@"candidates"] = BootCommandFallbackCandidatesDescription(candidates);
    fallbackDetails[@"attempts"] = attempts;
    bootUsesConsoleSessionFallback = NO;
    bootUsesNativeFakeInit = NO;
    [ISHDiagnosticsStore recordLaunchStage:@"boot.init.fallback.none"
                                   details:fallbackDetails];
    return command;
}
