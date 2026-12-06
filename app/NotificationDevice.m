//
//  NotificationDevice.m
//  AOK-Workstation
//
//  /dev/notification: write a JSON object, iOS posts a local notification.
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <UserNotifications/UserNotifications.h>
#include <ctype.h>
#include <math.h>
#include <string.h>
#include "fs/dev.h"
#include "fs/fd.h"
#include "fs/poll.h"
#include "kernel/errno.h"
#include "kernel/task.h"
#import "NotificationDevice.h"

// The longest JSON object we will look at. The old 8 KB cap was enough for
// text; "imageBase64" allows a 10 MB image, whose base64 encoding is about
// 13.4 MB, so the cap is raised. A guest still cannot make the kernel allocate
// more than this on a write, and the decoded image has its own 10 MB limit.
#define NOTIFICATION_MAX_LEN (16 * 1024 * 1024)
#define NOTIFICATION_MAX_IMAGE_BYTES (10 * 1024 * 1024)

// How long a write waits for iOS to answer whether the notification posted.
// addNotificationRequest is asynchronous and answers on the main thread; the
// wait is what lets the write report the truth instead of a byte count it has
// not earned. Bounded because a guest write must never become an unkillable
// wait on the UI thread -- and because the authorization prompt, when pending,
// must not block the write past this timeout.
#define NOTIFICATION_POST_TIMEOUT_SEC 5

// The default foreground presentation options when a write carries no "present"
// field: a banner, a Notification Center entry, and a sound -- the modern
// equivalent of the old UNNotificationPresentationOptionAlert | Sound default
// (Alert was deprecated into List | Banner). Including List as well as Banner
// makes the notification show on screen AND land in Notification Center, so a
// foreground notification is never silently dropped.
#define NOTIFICATION_DEFAULT_PRESENT (UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList | UNNotificationPresentationOptionSound)

// The most recent "present" array a write supplied, and whether one has ever
// been set. Writes come from guest task threads; the UNUserNotificationCenter
// delegate runs on the main thread, so this is guarded by a lock.
static NSLock *g_present_lock = nil;
static UNNotificationPresentationOptions g_present_options = NOTIFICATION_DEFAULT_PRESENT;
static BOOL g_present_set = NO;

static ssize_t notification_read(struct fd *UNUSED(fd), void *UNUSED(buf), size_t UNUSED(bufsize)) {
    // There is nothing to read back. End of file, not an error, like /dev/url.
    return 0;
}

// Categories for notification buttons. The system stores categories itself,
// so a category registered for a pending notification survives an app restart;
// registration below merges with what the system already has rather than
// replacing it. The action-URL table is how a tapped button finds the URL it
// was created with (UNNotificationAction has no userInfo of its own).
static NSLock *g_registry_lock = nil;
static NSMutableDictionary<NSString *, UNNotificationCategory *> *g_categories = nil;
static NSMutableDictionary<NSString *, NSDictionary<NSString *, NSString *> *> *g_action_urls = nil;
static NSMutableSet<NSString *> *g_registered_categories = nil;

// Custom buttons are delivered after the app may have been killed, so their
// URLs are kept in NSUserDefaults as well as in memory. The system keeps the
// category itself; this is only the action-id-to-URL table that goes with it.
static NSString *const kNotificationActionURLsDefaultsKey = @"AOKNotificationActionURLs";

static void notification_registry_init(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_registry_lock = [NSLock new];
        g_categories = [NSMutableDictionary dictionary];
        g_action_urls = [NSMutableDictionary dictionary];
        g_registered_categories = [NSMutableSet set];
    });
}

// The UNUserNotificationCenter delegate. The app does not set a delegate
// anywhere today (verified by grep over the whole app tree), so this is the
// sole delegate. willPresentNotification answers with the most recent "present"
// options so a banner can show while iSH is on screen; the response method
// opens the "url" of a tapped notification or action.
@interface AOKNotificationDelegate : NSObject <UNUserNotificationCenterDelegate>
@end

@implementation AOKNotificationDelegate
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
        willPresentNotification:(UNNotification *)notification
          withCompletionHandler:(void (^)(UNNotificationPresentationOptions options))completionHandler {
    UNNotificationPresentationOptions options = NOTIFICATION_DEFAULT_PRESENT;
    [g_present_lock lock];
    if (g_present_set)
        options = g_present_options;
    [g_present_lock unlock];
    completionHandler(options);
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
 didReceiveNotificationResponse:(UNNotificationResponse *)response
          withCompletionHandler:(void (^)(void))completionHandler {
    notification_registry_init();

    NSString *category = response.notification.request.content.categoryIdentifier;
    NSString *action = response.actionIdentifier;
    NSString *urlString = nil;

    if ([action isEqualToString:UNNotificationDefaultActionIdentifier]) {
        // A plain tap: the notification's own "url", stored in userInfo.
        id value = response.notification.request.content.userInfo[@"url"];
        if ([value isKindOfClass:[NSString class]])
            urlString = value;
    } else if (![action isEqualToString:UNNotificationDismissActionIdentifier]) {
        // A custom button: the URL is in the category's action table.
        [g_registry_lock lock];
        urlString = g_action_urls[category][action];
        [g_registry_lock unlock];
        if (urlString == nil) {
            // The notification may have been delivered after an app restart;
            // fall back to the copy kept in NSUserDefaults.
            NSDictionary *stored = [NSUserDefaults.standardUserDefaults
                dictionaryForKey:kNotificationActionURLsDefaultsKey];
            id value = stored[category][action];
            if ([value isKindOfClass:[NSString class]])
                urlString = value;
        }
    }

    if (urlString.length > 0) {
        NSURL *url = [NSURL URLWithString:urlString];
        if (url != nil) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [UIApplication.sharedApplication openURL:url options:@{} completionHandler:nil];
            });
        }
    }
    completionHandler();
}
@end

// Everything a write describes, parsed but not yet posted. content is nil for
// a present-only write, which sets the foreground options and posts nothing.
@interface AOKNotificationSpec : NSObject
@property (nonatomic) UNMutableNotificationContent *content;
@property (nonatomic) NSTimeInterval delay;
@property (nonatomic) BOOL repeats;
@property (nonatomic) NSDate *at;
@property (nonatomic) NSString *identifier;
@property (nonatomic) NSURL *imageURL;
@property (nonatomic) NSData *imageData;
@end

@implementation AOKNotificationSpec
@end

static int notification_string_value(id value, NSString **out) {
    if (value == nil) {
        *out = nil;
        return 0;
    }
    if (![value isKindOfClass:[NSString class]])
        return _EINVAL;
    *out = value;
    return 0;
}

static int notification_bool_value(id value, BOOL *out) {
    if (![value isKindOfClass:[NSNumber class]])
        return _EINVAL;
    *out = [value boolValue];
    return 0;
}

static int notification_uint_value(id value, unsigned long long *out) {
    if (![value isKindOfClass:[NSNumber class]])
        return _EINVAL;
    double number = [value doubleValue];
    if (number < 0 || number != floor(number))
        return _EINVAL;
    *out = (unsigned long long) number;
    return 0;
}

static void notification_hash_string(uint64_t *hash, NSString *string) {
    const char *byte = string.UTF8String;
    while (byte != NULL && *byte != '\0') {
        *hash ^= (uint64_t) (unsigned char) *byte++;
        *hash *= 1099511628211ULL;
    }
    *hash ^= 0x1f;
    *hash *= 1099511628211ULL;
}

// A category identifier that is stable for the same set of buttons, so a later
// write with the same actions reuses the category instead of piling up new
// ones. The system stores categories across launches; the identifier must not
// depend on anything process-local.
static NSString *notification_category_identifier(NSArray *actions) {
    uint64_t hash = 1469598103934665603ULL;
    for (NSDictionary *action in actions) {
        for (NSString *key in @[@"id", @"title", @"url"]) {
            id value = action[key];
            if ([value isKindOfClass:[NSString class]])
                notification_hash_string(&hash, value);
            else
                notification_hash_string(&hash, @"");
        }
        for (NSString *key in @[@"destructive", @"foreground", @"auth"])
            notification_hash_string(&hash, [action[key] boolValue] ? @"1" : @"0");
    }
    return [NSString stringWithFormat:@"aok.actions.%016llx", (unsigned long long) hash];
}

static int notification_parse_actions(id raw, AOKNotificationSpec *spec) {
    if (![raw isKindOfClass:[NSArray class]])
        return _EINVAL;
    NSArray *array = raw;
    if (array.count > 10)
        return _EINVAL;
    if (array.count == 0)
        return 0;

    NSMutableArray<UNNotificationAction *> *actions =
        [NSMutableArray arrayWithCapacity:array.count];
    NSMutableDictionary<NSString *, NSString *> *urls = [NSMutableDictionary dictionary];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];

    for (id entry in array) {
        if (![entry isKindOfClass:[NSDictionary class]])
            return _EINVAL;
        NSDictionary *button = entry;

        NSString *identifier = nil;
        NSString *title = nil;
        NSString *urlString = nil;
        int err = notification_string_value(button[@"id"], &identifier);
        if (err != 0)
            return err;
        err = notification_string_value(button[@"title"], &title);
        if (err != 0)
            return err;
        err = notification_string_value(button[@"url"], &urlString);
        if (err != 0)
            return err;
        if (identifier.length == 0 || title.length == 0)
            return _EINVAL;
        if ([seen containsObject:identifier])
            return _EINVAL;
        [seen addObject:identifier];

        BOOL destructive = NO;
        BOOL foreground = NO;
        BOOL auth = NO;
        if (button[@"destructive"] != nil) {
            err = notification_bool_value(button[@"destructive"], &destructive);
            if (err != 0)
                return err;
        }
        if (button[@"foreground"] != nil) {
            err = notification_bool_value(button[@"foreground"], &foreground);
            if (err != 0)
                return err;
        }
        if (button[@"auth"] != nil) {
            err = notification_bool_value(button[@"auth"], &auth);
            if (err != 0)
                return err;
        }

        UNNotificationActionOptions options = 0;
        if (destructive)
            options |= UNNotificationActionOptionDestructive;
        if (foreground)
            options |= UNNotificationActionOptionForeground;
        if (auth)
            options |= UNNotificationActionOptionAuthenticationRequired;
        if (urlString != nil) {
            if (urlString.length == 0)
                return _EINVAL;
            NSURL *url = [NSURL URLWithString:urlString];
            if (url.scheme.length == 0)
                return _EINVAL;
            urls[identifier] = urlString;
            // A button with a URL has to bring the app forward to open it.
            options |= UNNotificationActionOptionForeground;
        }

        [actions addObject:[UNNotificationAction actionWithIdentifier:identifier
                                                                title:title
                                                              options:options]];
    }

    NSString *categoryIdentifier = notification_category_identifier(array);
    UNNotificationCategory *category =
        [UNNotificationCategory categoryWithIdentifier:categoryIdentifier
                                               actions:actions
                                     intentIdentifiers:@[]
                                               options:UNNotificationCategoryOptionNone];
    notification_registry_init();
    [g_registry_lock lock];
    g_categories[categoryIdentifier] = category;
    g_action_urls[categoryIdentifier] = urls;
    [g_registry_lock unlock];

    if (urls.count > 0) {
        NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
        NSDictionary *stored = [defaults dictionaryForKey:kNotificationActionURLsDefaultsKey];
        NSMutableDictionary *all = stored != nil ? [stored mutableCopy] : [NSMutableDictionary dictionary];
        all[categoryIdentifier] = urls;
        if (all.count > 64) {
            // Drop some category other than the one just stored; a category no
            // pending notification refers to any more is harmless to lose.
            for (NSString *key in all.allKeys) {
                if (![key isEqualToString:categoryIdentifier]) {
                    [all removeObjectForKey:key];
                    break;
                }
            }
        }
        [defaults setObject:all forKey:kNotificationActionURLsDefaultsKey];
    }

    spec.content.categoryIdentifier = categoryIdentifier;
    return 0;
}

// Accept both a bare base64 string and a data: URI. 10 MB decoded, matching
// the documented imageBase64 limit.
static NSData *notification_base64_image(NSString *string) {
    if ([string hasPrefix:@"data:"]) {
        NSRange comma = [string rangeOfString:@","];
        if (comma.location == NSNotFound)
            return nil;
        string = [string substringFromIndex:comma.location + 1];
    }
    NSData *data = [[NSData alloc] initWithBase64EncodedString:string
                                                       options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (data.length == 0 || data.length > NOTIFICATION_MAX_IMAGE_BYTES)
        return nil;
    return data;
}

static NSDate *notification_parse_date(NSString *string) {
    NSISO8601DateFormatter *formatter = [[NSISO8601DateFormatter alloc] init];
    formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime |
                              NSISO8601DateFormatWithFractionalSeconds;
    NSDate *date = [formatter dateFromString:string];
    if (date == nil) {
        formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime;
        date = [formatter dateFromString:string];
    }
    return date;
}

// Parse a single top-level JSON object into an AOKNotificationSpec. Returns 0
// and fills *out_spec, or a negated errno on failure.
//
// Recognized fields (title/body are required unless this is a present-only
// write):
//   title, subtitle, body        -- text; "message" and "text" alias "body"
//   sound                        -- true/false, or a string naming a sound file
//   badge                        -- integer; 0 clears
//   level                        -- passive/active/timeSensitive
//   relevance                    -- 0 to 1
//   thread                       -- group identifier
//   summary, summaryCount        -- grouped-summary text and count
//   target                       -- target content identifier
//   id                           -- replaces an earlier notification with the same id
//   delay                        -- seconds; repeat requires at least 60
//   repeat                       -- repeat every delay seconds
//   at                           -- ISO 8601 or unix seconds; not with delay
//   url                          -- opened when the notification is tapped
//   image                        -- https URL of a PNG/JPEG/GIF
//   imageBase64                  -- the same image as data (max 10 MB)
//   actions                      -- up to 10 {id,title,url,destructive,foreground,auth}
//   data                         -- a JSON object stored in the notification's userInfo
//   present                      -- banner/sound/badge/list; a write with ONLY this
//                                   sets the foreground presentation and posts nothing
static int notification_parse(NSDictionary *obj,
        AOKNotificationSpec **out_spec,
        UNNotificationPresentationOptions *out_present,
        BOOL *out_present_is_set) {
    *out_spec = nil;
    *out_present = NOTIFICATION_DEFAULT_PRESENT;
    *out_present_is_set = NO;

    id present = obj[@"present"];
    if (present != nil) {
        if (![present isKindOfClass:[NSArray class]])
            return _EINVAL;
        UNNotificationPresentationOptions options = 0;
        for (id entry in present) {
            if (![entry isKindOfClass:[NSString class]])
                return _EINVAL;
            NSString *s = entry;
            if ([s isEqualToString:@"banner"])
                options |= UNNotificationPresentationOptionBanner;
            else if ([s isEqualToString:@"sound"])
                options |= UNNotificationPresentationOptionSound;
            else if ([s isEqualToString:@"badge"])
                options |= UNNotificationPresentationOptionBadge;
            else if ([s isEqualToString:@"list"])
                options |= UNNotificationPresentationOptionList;
            else
                return _EINVAL;  // unknown presentation option
        }
        *out_present = options;
        *out_present_is_set = YES;
    }

    NSString *title = nil;
    NSString *subtitle = nil;
    NSString *body = nil;
    NSString *message = nil;
    NSString *text = nil;
    int err;
    if ((err = notification_string_value(obj[@"title"], &title)) != 0)
        return err;
    if ((err = notification_string_value(obj[@"subtitle"], &subtitle)) != 0)
        return err;
    if ((err = notification_string_value(obj[@"body"], &body)) != 0)
        return err;
    if ((err = notification_string_value(obj[@"message"], &message)) != 0)
        return err;
    if ((err = notification_string_value(obj[@"text"], &text)) != 0)
        return err;
    if (body == nil)
        body = message;
    if (body == nil)
        body = text;

    // A present-only write sets the foreground presentation and posts nothing.
    // Anything else needs at least one of title/body, per the documented schema.
    if (title == nil && body == nil) {
        if (!*out_present_is_set)
            return _EINVAL;
        *out_spec = [AOKNotificationSpec new];
        return 0;
    }
    if (title.length == 0 && body.length == 0)
        return _EINVAL;

    AOKNotificationSpec *spec = [AOKNotificationSpec new];
    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
    spec.content = content;
    content.title = title ?: @"";
    content.subtitle = subtitle ?: @"";
    content.body = body ?: @"";

    id sound = obj[@"sound"];
    if (sound != nil) {
        if ([sound isKindOfClass:[NSNumber class]]) {
            // true => default sound; false => leave the content's sound unset
            // (the system default), i.e. a valid "no explicit sound override".
            if ([sound boolValue])
                content.sound = [UNNotificationSound defaultSound];
        } else if ([sound isKindOfClass:[NSString class]]) {
            NSString *soundName = sound;
            if (soundName.length == 0)
                return _EINVAL;
            content.sound = [UNNotificationSound soundNamed:soundName];
        } else {
            return _EINVAL;
        }
    }

    id badge = obj[@"badge"];
    if (badge != nil) {
        unsigned long long value;
        if ((err = notification_uint_value(badge, &value)) != 0)
            return err;
        content.badge = @(value);
    }

    id level = obj[@"level"];
    if (level != nil) {
        if (![level isKindOfClass:[NSString class]])
            return _EINVAL;
        if ([level isEqualToString:@"passive"])
            content.interruptionLevel = UNNotificationInterruptionLevelPassive;
        else if ([level isEqualToString:@"active"])
            content.interruptionLevel = UNNotificationInterruptionLevelActive;
        else if ([level isEqualToString:@"timeSensitive"])
            content.interruptionLevel = UNNotificationInterruptionLevelTimeSensitive;
        else
            return _EINVAL;
    }

    id relevance = obj[@"relevance"];
    if (relevance != nil) {
        if (![relevance isKindOfClass:[NSNumber class]])
            return _EINVAL;
        double value = [relevance doubleValue];
        if (value < 0 || value > 1)
            return _EINVAL;
        content.relevanceScore = value;
    }

    NSString *thread = nil;
    if ((err = notification_string_value(obj[@"thread"], &thread)) != 0)
        return err;
    if (thread != nil) {
        if (thread.length == 0)
            return _EINVAL;
        content.threadIdentifier = thread;
    }

    NSString *summary = nil;
    if ((err = notification_string_value(obj[@"summary"], &summary)) != 0)
        return err;
    if (summary != nil) {
        if (summary.length == 0)
            return _EINVAL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        content.summaryArgument = summary;
#pragma clang diagnostic pop
    }
    id summaryCount = obj[@"summaryCount"];
    if (summaryCount != nil) {
        unsigned long long count;
        if ((err = notification_uint_value(summaryCount, &count)) != 0)
            return err;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        content.summaryArgumentCount = (NSUInteger) count;
#pragma clang diagnostic pop
    }

    NSString *target = nil;
    if ((err = notification_string_value(obj[@"target"], &target)) != 0)
        return err;
    if (target != nil) {
        if (target.length == 0)
            return _EINVAL;
        content.targetContentIdentifier = target;
    }

    NSMutableDictionary *userInfo = nil;
    id data = obj[@"data"];
    if (data != nil) {
        if (![data isKindOfClass:[NSDictionary class]])
            return _EINVAL;
        userInfo = [data mutableCopy];
    }
    NSString *urlString = nil;
    if ((err = notification_string_value(obj[@"url"], &urlString)) != 0)
        return err;
    if (urlString != nil) {
        if (urlString.length == 0)
            return _EINVAL;
        NSURL *url = [NSURL URLWithString:urlString];
        if (url.scheme.length == 0)
            return _EINVAL;
        if (userInfo == nil)
            userInfo = [NSMutableDictionary dictionary];
        userInfo[@"url"] = urlString;  // the top-level url wins over data's
    }
    if (userInfo != nil)
        content.userInfo = userInfo;

    if (obj[@"actions"] != nil) {
        if ((err = notification_parse_actions(obj[@"actions"], spec)) != 0)
            return err;
    }

    id image = obj[@"image"];
    id imageBase64 = obj[@"imageBase64"];
    if (image != nil && imageBase64 != nil)
        return _EINVAL;
    if (image != nil) {
        if (![image isKindOfClass:[NSString class]] || [image length] == 0)
            return _EINVAL;
        NSURL *url = [NSURL URLWithString:image];
        if (![url.scheme.lowercaseString isEqualToString:@"https"])
            return _EINVAL;
        spec.imageURL = url;
    }
    if (imageBase64 != nil) {
        if (![imageBase64 isKindOfClass:[NSString class]] || [imageBase64 length] == 0)
            return _EINVAL;
        NSData *decoded = notification_base64_image(imageBase64);
        if (decoded == nil)
            return _EINVAL;
        spec.imageData = decoded;
    }

    id delay = obj[@"delay"];
    if (delay != nil) {
        if (![delay isKindOfClass:[NSNumber class]])
            return _EINVAL;
        NSTimeInterval value = [delay doubleValue];
        if (value < 0)
            return _EINVAL;
        spec.delay = value;
    }
    BOOL repeats = NO;
    if (obj[@"repeat"] != nil) {
        if ((err = notification_bool_value(obj[@"repeat"], &repeats)) != 0)
            return err;
    }
    if (repeats) {
        // UNTimeIntervalNotificationTrigger requires at least 60 seconds for a
        // repeating trigger, and repeat has no meaning without a delay.
        if (delay == nil || spec.delay < 60)
            return _EINVAL;
        spec.repeats = YES;
    }
    id at = obj[@"at"];
    if (at != nil) {
        if (delay != nil || repeats)
            return _EINVAL;
        NSDate *date = nil;
        if ([at isKindOfClass:[NSNumber class]])
            date = [NSDate dateWithTimeIntervalSince1970:[at doubleValue]];
        else if ([at isKindOfClass:[NSString class]])
            date = notification_parse_date(at);
        else
            return _EINVAL;
        if (date == nil || [date timeIntervalSinceNow] <= 0)
            return _EINVAL;
        spec.at = date;
    }

    NSString *identifier = nil;
    if ((err = notification_string_value(obj[@"id"], &identifier)) != 0)
        return err;
    if (identifier != nil) {
        if (identifier.length == 0)
            return _EINVAL;
        spec.identifier = identifier;
    }

    *out_spec = spec;
    return 0;
}

#pragma mark - History

NSString *const AOKNotificationHistoryDidChangeNotification = @"AOKNotificationHistoryDidChangeNotification";
static NSString *const kNotificationsMutedDefaultsKey = @"ISHGuestNotificationsMuted";
static const NSUInteger kNotificationHistoryLimit = 200;

@interface AOKNotificationRecord ()
@property (nonatomic, readwrite) NSDate *date;
@property (nonatomic, readwrite) NSString *title;
@property (nonatomic, readwrite) NSString *body;
@property (nonatomic, readwrite, nullable) NSString *command;
@property (nonatomic, readwrite) int pid;
@property (nonatomic, readwrite) NSTimeInterval delay;
@property (nonatomic, readwrite) AOKNotificationOutcome outcome;
@end

@implementation AOKNotificationRecord
@end

@implementation AOKNotificationHistory {
    NSMutableArray<AOKNotificationRecord *> *_records;
}

+ (AOKNotificationHistory *)shared {
    static AOKNotificationHistory *shared;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        shared = [AOKNotificationHistory new];
    });
    return shared;
}

- (instancetype)init {
    self = [super init];
    if (self != nil)
        _records = [NSMutableArray array];
    return self;
}

- (void)postChange {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSNotificationCenter.defaultCenter postNotificationName:AOKNotificationHistoryDidChangeNotification object:self];
    });
}

// From a guest write, `current` is the writer; from the app it is NULL.
- (AOKNotificationRecord *)addRecordWithTitle:(NSString *)title body:(NSString *)body
                                        delay:(NSTimeInterval)delay fromGuest:(BOOL)fromGuest {
    AOKNotificationRecord *record = [AOKNotificationRecord new];
    record.date = [NSDate date];
    record.title = title;
    record.body = body;
    record.delay = delay;
    record.outcome = AOKNotificationOutcomePending;
    struct task *task = fromGuest ? current : NULL;
    if (task != NULL) {
        char comm[sizeof(task->comm) + 1] = {0};
        memcpy(comm, task->comm, sizeof(task->comm));
        record.command = [NSString stringWithUTF8String:comm] ?: @"?";
        record.pid = (int) task->tgid;
    }
    @synchronized (self) {
        [_records insertObject:record atIndex:0];
        if (_records.count > kNotificationHistoryLimit)
            [_records removeLastObject];
    }
    [self postChange];
    return record;
}

- (void)setOutcome:(AOKNotificationOutcome)outcome forRecord:(AOKNotificationRecord *)record {
    @synchronized (self) {
        record.outcome = outcome;
    }
    [self postChange];
}

- (NSArray<AOKNotificationRecord *> *)records {
    @synchronized (self) {
        return [_records copy];
    }
}

- (void)clear {
    @synchronized (self) {
        [_records removeAllObjects];
    }
    [self postChange];
}

- (BOOL)muted {
    return [NSUserDefaults.standardUserDefaults boolForKey:kNotificationsMutedDefaultsKey];
}

- (void)setMuted:(BOOL)muted {
    [NSUserDefaults.standardUserDefaults setBool:muted forKey:kNotificationsMutedDefaultsKey];
    [self postChange];
}

@end

#pragma mark - Posting

// Whether authorization has been asked for in this run. Guarded by
// g_present_lock.
static BOOL g_auth_requested = NO;

// Hand a request to iOS, asking for permission first if this run has not yet.
// `completion` runs once, on whatever queue iOS answers on, with whether the
// request was accepted; the record's outcome is updated before it.
//
// Authorization is requested lazily, the first time something actually needs
// to post (never at app launch). requestAuthorization presents a prompt; its
// completion handler does not fire until the user answers, which is usually
// longer than a write's timeout. So the post is chained INTO that completion
// handler: the write itself returns _ETIMEDOUT while the prompt is pending
// (per the timeout contract), but the notification still comes through once
// the user allows it -- otherwise the one write that triggered the prompt
// would silently drop its notification.
// Register the category a request needs, merging with what the system already
// knows so categories for pending notifications from an earlier launch are not
// dropped. setNotificationCategories replaces the set, hence the merge; the
// system has no synchronous getter, so registration is a chained callback.
static void notification_register_category(NSString *categoryIdentifier, void (^completion)(void)) {
    if (categoryIdentifier.length == 0) {
        completion();
        return;
    }
    notification_registry_init();
    [g_registry_lock lock];
    UNNotificationCategory *category = g_categories[categoryIdentifier];
    BOOL registered = [g_registered_categories containsObject:categoryIdentifier];
    [g_registry_lock unlock];
    if (category == nil || registered) {
        completion();
        return;
    }
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    [center getNotificationCategoriesWithCompletionHandler:^(NSSet<UNNotificationCategory *> *categories) {
        NSMutableSet *all = [NSMutableSet set];
        for (UNNotificationCategory *existing in categories) {
            if (![existing.identifier isEqualToString:categoryIdentifier])
                [all addObject:existing];
        }
        [all addObject:category];
        [center setNotificationCategories:all];
        [g_registry_lock lock];
        [g_registered_categories addObject:categoryIdentifier];
        [g_registry_lock unlock];
        dispatch_async(dispatch_get_main_queue(), completion);
    }];
}

static void notification_deliver(UNNotificationRequest *request, AOKNotificationRecord *record,
                                 void (^completion)(BOOL posted)) {
    notification_install_delegate();
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    AOKNotificationHistory *history = AOKNotificationHistory.shared;

    [g_present_lock lock];
    BOOL needsAuth = !g_auth_requested;
    g_auth_requested = YES;
    [g_present_lock unlock];

    void (^postIfAuthorized)(BOOL) = ^(BOOL granted) {
        if (!granted) {
            [history setOutcome:AOKNotificationOutcomeNotAllowed forRecord:record];
            completion(NO);
            return;
        }
        [center addNotificationRequest:request
                 withCompletionHandler:^(NSError *requestError) {
            [history setOutcome:requestError == nil ? AOKNotificationOutcomeDelivered : AOKNotificationOutcomeFailed
                      forRecord:record];
            completion(requestError == nil);
        }];
    };

    // Both requestAuthorization and addNotificationRequest must run on the
    // main thread; a guest write arrives on whichever task thread made the
    // syscall. When the content has buttons, register its category first: the
    // system needs it before the notification can be delivered.
    dispatch_async(dispatch_get_main_queue(), ^{
        void (^start)(void) = ^{
            if (needsAuth) {
                [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert | UNAuthorizationOptionSound | UNAuthorizationOptionBadge)
                                      completionHandler:^(BOOL granted, NSError *authError) {
                    postIfAuthorized(granted);
                }];
            } else {
                // Already asked before; read the current status and post if authorized.
                [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
                    postIfAuthorized(settings.authorizationStatus == UNAuthorizationStatusAuthorized);
                }];
            }
        };
        notification_register_category(request.content.categoryIdentifier, start);
    });
}

void notification_post_from_app(NSString *title, NSString *body) {
    UNMutableNotificationContent *content = [[UNMutableNotificationContent alloc] init];
    content.title = title;
    content.body = body;
    content.sound = [UNNotificationSound defaultSound];
    UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:[[NSUUID UUID] UUIDString]
                                                                          content:content
                                                                          trigger:nil];
    AOKNotificationRecord *record = [AOKNotificationHistory.shared addRecordWithTitle:title body:body delay:0 fromGuest:NO];
    notification_deliver(request, record, ^(__unused BOOL posted) {});
}

#pragma mark - The device

// iOS picks the attachment type from the file extension, so the bytes must be
// identified before they are written. Only the three documented formats are
// accepted; anything else is EINVAL rather than a notification with a broken
// attachment.
static NSString *notification_image_extension(NSData *data) {
    const unsigned char *bytes = data.bytes;
    NSUInteger length = data.length;
    if (length >= 8 && memcmp(bytes, "\x89PNG\r\n\x1a\n", 8) == 0)
        return @"png";
    if (length >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF)
        return @"jpg";
    if (length >= 6 &&
        (memcmp(bytes, "GIF87a", 6) == 0 || memcmp(bytes, "GIF89a", 6) == 0))
        return @"gif";
    return nil;
}

// Fetch an https image with a bounded wait. The write itself already blocks
// for up to NOTIFICATION_POST_TIMEOUT_SEC waiting for iOS, so the fetch shares
// that budget: a slow image fails the write instead of blocking it longer.
static NSData *notification_fetch_image(NSURL *url, int *out_err) {
    *out_err = 0;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSData *result = nil;
    NSURLSessionDataTask *task =
        [NSURLSession.sharedSession dataTaskWithURL:url
                                 completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                ? ((NSHTTPURLResponse *) response).statusCode : 200;
            if (error == nil && data.length > 0 &&
                data.length <= NOTIFICATION_MAX_IMAGE_BYTES &&
                status >= 200 && status < 300)
                result = data;
            dispatch_semaphore_signal(done);
        }];
    [task resume];
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW,
        (int64_t) NOTIFICATION_POST_TIMEOUT_SEC * NSEC_PER_SEC);
    if (dispatch_semaphore_wait(done, deadline) != 0) {
        [task cancel];
        *out_err = _ETIMEDOUT;
        return nil;
    }
    if (result == nil) {
        *out_err = _EIO;
        return nil;
    }
    return result;
}

// The system copies an attachment when the request is added, so a temporary
// file is enough and can stay in NSTemporaryDirectory().
static NSURL *notification_attachment_url(NSData *data, int *out_err) {
    *out_err = 0;
    NSString *extension = notification_image_extension(data);
    if (extension == nil) {
        *out_err = _EINVAL;
        return nil;
    }
    NSString *name = [NSString stringWithFormat:@"aok-notification-%@.%@",
                      [[NSUUID UUID] UUIDString], extension];
    NSURL *url = [NSURL fileURLWithPath:
        [NSTemporaryDirectory() stringByAppendingPathComponent:name]];
    NSError *writeError = nil;
    if (![data writeToURL:url options:NSDataWritingAtomic error:&writeError]) {
        *out_err = _EIO;
        return nil;
    }
    return url;
}

static ssize_t notification_write(struct fd *UNUSED(fd), const void *buf, size_t size) {
    if (size == 0)
        return 0;
    if (size > NOTIFICATION_MAX_LEN)
        return _EINVAL;

    // Trim trailing whitespace so `echo '{"title":...}' > /dev/notification`
    // works without the caller remembering -n; a bare newline is a no-op.
    const char *bytes = buf;
    size_t len = size;
    while (len > 0 && isspace((unsigned char) bytes[len - 1]))
        len--;
    if (len == 0)
        return (ssize_t) size;  // a bare newline is a no-op, not an error

    NSString *string = [[NSString alloc] initWithBytes:bytes
                                               length:len
                                             encoding:NSUTF8StringEncoding];
    if (string == nil)
        return _EINVAL;

    NSError *jsonError = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:[string dataUsingEncoding:NSUTF8StringEncoding]
                                                options:0
                                                  error:&jsonError];
    if (parsed == nil)
        return _EINVAL;  // invalid JSON
    if (![parsed isKindOfClass:[NSDictionary class]])
        return _EINVAL;  // must be a single JSON object

    AOKNotificationSpec *spec = nil;
    UNNotificationPresentationOptions present = NOTIFICATION_DEFAULT_PRESENT;
    BOOL present_is_set = NO;
    int err = notification_parse(parsed, &spec, &present, &present_is_set);
    if (err != 0)
        return err;

    // Record the presentation options for the foreground delegate when this write
    // carried a "present" field; a write without one leaves the stored value (and
    // the banner+sound default) untouched. Do this on the main thread (where the
    // delegate runs) under the lock, before we possibly post, so the delegate
    // always sees the most recent value.
    if (present_is_set) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [g_present_lock lock];
            g_present_options = present;
            g_present_set = YES;
            [g_present_lock unlock];
        });
    }

    // A present-only write (no title/body) sets the default presentation and
    // posts nothing; report success.
    if (spec.content == nil)
        return (ssize_t) size;

    // An attached image has to be a local file before the request is created.
    // URL images are fetched within the same timeout budget as the post; a
    // malformed or unsupported image is EINVAL, a fetch failure EIO.
    if (spec.imageURL != nil || spec.imageData != nil) {
        NSData *image = spec.imageData;
        if (image == nil)
            image = notification_fetch_image(spec.imageURL, &err);
        if (image == nil)
            return err;
        NSURL *fileURL = notification_attachment_url(image, &err);
        if (fileURL == nil)
            return err;
        NSError *attachmentError = nil;
        UNNotificationAttachment *attachment =
            [UNNotificationAttachment attachmentWithIdentifier:@"image"
                                                            URL:fileURL
                                                        options:nil
                                                          error:&attachmentError];
        if (attachment == nil)
            return _EINVAL;
        spec.content.attachments = @[attachment];
    }

    // A request needs a non-nil identifier. When the write carried no "id", make
    // a unique one so every notification is its own request.
    NSString *requestId = spec.identifier;
    if (requestId == nil)
        requestId = [[NSUUID UUID] UUIDString];

    UNNotificationRequest *request;
    NSTimeInterval historyDelay = spec.delay;
    if (spec.at != nil) {
        // A calendar trigger keeps the promised wall-clock time if the device
        // clock changes; a delay is an interval by definition.
        NSDateComponents *components = [[NSCalendar currentCalendar]
            components:(NSCalendarUnitYear | NSCalendarUnitMonth | NSCalendarUnitDay |
                        NSCalendarUnitHour | NSCalendarUnitMinute | NSCalendarUnitSecond)
            fromDate:spec.at];
        UNCalendarNotificationTrigger *trigger =
            [UNCalendarNotificationTrigger triggerWithDateMatchingComponents:components
                                                                      repeats:NO];
        request = [UNNotificationRequest requestWithIdentifier:requestId
                                                       content:spec.content
                                                       trigger:trigger];
        historyDelay = [spec.at timeIntervalSinceNow];
    } else if (spec.delay > 0) {
        UNTimeIntervalNotificationTrigger *trigger =
            [UNTimeIntervalNotificationTrigger triggerWithTimeInterval:spec.delay
                                                               repeats:spec.repeats];
        request = [UNNotificationRequest requestWithIdentifier:requestId
                                                       content:spec.content
                                                       trigger:trigger];
    } else {
        request = [UNNotificationRequest requestWithIdentifier:requestId
                                                       content:spec.content
                                                       trigger:nil];
    }

    // Recorded for the Notifications applet whatever happens next. Muted, the
    // write succeeds and nothing is shown.
    AOKNotificationHistory *history = AOKNotificationHistory.shared;
    AOKNotificationRecord *record = [history addRecordWithTitle:spec.content.title ?: @""
                                                          body:spec.content.body ?: @""
                                                         delay:historyDelay fromGuest:YES];
    if (history.muted) {
        [history setOutcome:AOKNotificationOutcomeMuted forRecord:record];
        return (ssize_t) size;
    }

    // The result is shared with the async completion handler. It is an object,
    // not a stack BOOL, so that after a timeout (this function returns, the
    // handler still runs later) it mutates live storage rather than a dangling
    // variable.
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    notification_deliver(request, record, ^(BOOL posted) {
        result[@"posted"] = @(posted);
        dispatch_semaphore_signal(done);
    });

    dispatch_time_t deadline =
        dispatch_time(DISPATCH_TIME_NOW, (int64_t) NOTIFICATION_POST_TIMEOUT_SEC * NSEC_PER_SEC);
    if (dispatch_semaphore_wait(done, deadline) != 0)
        return _ETIMEDOUT;

    return [result[@"posted"] boolValue] ? (ssize_t) size : _EPERM;
}

static int notification_poll(struct fd *UNUSED(fd)) {
    // Write-only, like /dev/url: a write will never block.
    return POLL_WRITE;
}

// Install the foreground-presentation delegate and the lock that guards the
// stored options. Called once at app launch (AppDelegate's
// didFinishLaunchingWithOptions) so the delegate is in place before any
// notification is ever delivered; called again from open() as a safety net for
// the command-line build that does not run the app delegate. Idempotent.
//
// UNUserNotificationCenter.delegate is a WEAK property, so the delegate must be
// held by a strong static or it is deallocated the moment setup returns and
// willPresentNotification never fires -- a foreground notification with a nil
// delegate is suppressed entirely. Keeping it alive is what lets a notification
// show while iSH is on screen.
void notification_install_delegate(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_present_lock = [[NSLock alloc] init];
        // setDelegate is documented as an application/main-thread concern; a
        // guest open arrives on a task thread. Run it on the main thread now if
        // we are already there, otherwise queue it -- either way it lands before
        // any notification a guest write can produce (main queue is FIFO).
        void (^install)(void) = ^{
            // Held by a strong static: delegate is a WEAK property, so a local
            // would be freed on return and willPresentNotification would never
            // fire (a foreground notification with a nil delegate is dropped).
            static AOKNotificationDelegate *strongDelegate = nil;
            strongDelegate = [[AOKNotificationDelegate alloc] init];
            [[UNUserNotificationCenter currentNotificationCenter] setDelegate:strongDelegate];
        };
        if ([NSThread isMainThread])
            install();
        else
            dispatch_async(dispatch_get_main_queue(), install);
    });
}

static int notification_open(int UNUSED(major), int UNUSED(minor), struct fd *UNUSED(fd)) {
    // Ensure the foreground delegate is installed (already done at app launch in
    // the iOS app; this covers the command-line build).
    notification_install_delegate();
    return 0;
}

struct dev_ops notification_dev = {
    .open = notification_open,
    .fd.read = notification_read,
    .fd.write = notification_write,
    .fd.poll = notification_poll,
};
