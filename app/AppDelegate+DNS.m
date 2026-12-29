//
//  AppDelegate+DNS.m
//  AOK-Workstation
//
//  The guest's DNS relay: a local UDP server that answers .local names
//  through Bonjour and forwards the rest to the device's resolvers, and the
//  refresh that follows the device's network and DNS configuration.
//

#include <resolv.h>
#include <arpa/nameser.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#import "AppDelegateInternal.h"
#import "UserPreferences.h"
#include "fs/path.h"
#include "fs/net_vif.h"
#include "fs/sock.h"

// The DNS servers in use used to be read with dns_configuration_copy(), resolved
// through dlsym: a private API, declared in a dnsinfo.h that is not in the SDK.
// It is gone, and -scheduleDnsRefresh: takes the servers from libresolv
// (res_ninit/res_getservers) instead, which is public and was already the
// fallback for every device where the private symbol did not resolve.

static NSString *ISHDnsBreadcrumbSummary(NSString *source, NSString *reason, NSString *resolvConf) {
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    if (source.length != 0)
        [parts addObject:[NSString stringWithFormat:@"source=%@", source]];
    if (reason.length != 0)
        [parts addObject:[NSString stringWithFormat:@"reason=%@", reason]];
    NSString *trimmed = [resolvConf stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length != 0) {
        NSString *singleLine = [[trimmed componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]] componentsJoinedByString:@" | "];
        [parts addObject:[NSString stringWithFormat:@"conf=%@", singleLine]];
    }
    return [parts componentsJoinedByString:@"; "];
}

static uint16_t ISHReadBigEndianUInt16(const uint8_t *bytes) {
    return (uint16_t) ((bytes[0] << 8) | bytes[1]);
}

static void ISHWriteBigEndianUInt16(uint8_t *bytes, uint16_t value) {
    bytes[0] = (uint8_t) (value >> 8);
    bytes[1] = (uint8_t) (value & 0xff);
}

static void ISHWriteBigEndianUInt32(uint8_t *bytes, uint32_t value) {
    bytes[0] = (uint8_t) ((value >> 24) & 0xff);
    bytes[1] = (uint8_t) ((value >> 16) & 0xff);
    bytes[2] = (uint8_t) ((value >> 8) & 0xff);
    bytes[3] = (uint8_t) (value & 0xff);
}

static NSData *ISHNormalizeDnsName(NSString *name) {
    if (name.length == 0)
        return nil;
    NSMutableData *data = [NSMutableData data];
    NSArray<NSString *> *labels = [name componentsSeparatedByString:@"."];
    for (NSString *label in labels) {
        if (label.length == 0 || label.length > 63)
            return nil;
        NSData *labelData = [label dataUsingEncoding:NSUTF8StringEncoding];
        if (labelData == nil || labelData.length != label.length)
            return nil;
        uint8_t length = (uint8_t) labelData.length;
        [data appendBytes:&length length:1];
        [data appendData:labelData];
    }
    uint8_t zero = 0;
    [data appendBytes:&zero length:1];
    return data;
}

static NSString *ISHTrimTrailingDot(NSString *name) {
    if ([name hasSuffix:@"."])
        return [name substringToIndex:name.length - 1];
    return name;
}

static BOOL ISHIsBonjourLocalHostname(NSString *name) {
    NSString *trimmed = ISHTrimTrailingDot(name).lowercaseString;
    return trimmed.length > 6 && [trimmed hasSuffix:@".local"];
}

static NSArray<NSData *> *ISHAddressesForBonjourHostname(NSString *hostname, uint16_t qtype) {
    NSString *lookupName = ISHTrimTrailingDot(hostname);
    if (lookupName.length == 0)
        return @[];

    struct addrinfo hints = {0};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    if (qtype == ns_t_a) {
        hints.ai_family = AF_INET;
    } else if (qtype == ns_t_aaaa) {
        hints.ai_family = AF_INET6;
    }

    struct addrinfo *results = NULL;
    int gai = getaddrinfo(lookupName.UTF8String, NULL, &hints, &results);
    if (gai != 0 || results == NULL)
        return @[];

    NSMutableOrderedSet<NSData *> *addresses = [NSMutableOrderedSet orderedSet];
    for (struct addrinfo *cursor = results; cursor != NULL; cursor = cursor->ai_next) {
        if (cursor->ai_addr == NULL)
            continue;
        if (cursor->ai_addr->sa_family == AF_INET) {
            struct sockaddr_in *addr4 = (struct sockaddr_in *) cursor->ai_addr;
            [addresses addObject:[NSData dataWithBytes:&addr4->sin_addr length:sizeof(addr4->sin_addr)]];
            continue;
        }
        if (cursor->ai_addr->sa_family == AF_INET6) {
            struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *) cursor->ai_addr;
            if (IN6_IS_ADDR_LINKLOCAL(&addr6->sin6_addr))
                continue;
            [addresses addObject:[NSData dataWithBytes:&addr6->sin6_addr length:sizeof(addr6->sin6_addr)]];
        }
    }
    freeaddrinfo(results);
    return addresses.array;
}

static NSData *ISHBuildBonjourDnsResponse(const uint8_t *queryBytes, size_t queryLength, NSString *hostname, uint16_t qtype) {
    if (queryBytes == NULL || queryLength < NS_HFIXEDSZ)
        return nil;

    NSArray<NSData *> *addresses = ISHAddressesForBonjourHostname(hostname, qtype);
    BOOL answered = addresses.count > 0;
    BOOL supportedType = (qtype == ns_t_a || qtype == ns_t_aaaa || qtype == ns_t_any);
    NSData *questionName = ISHNormalizeDnsName(ISHTrimTrailingDot(hostname));
    if (questionName == nil)
        return nil;

    NSMutableData *response = [NSMutableData data];
    uint8_t header[12] = {0};
    memcpy(header, queryBytes, 2);
    uint16_t queryFlags = ISHReadBigEndianUInt16(queryBytes + 2);
    uint16_t responseFlags = (uint16_t) 0x8000; // QR
    if (queryFlags & 0x0100)
        responseFlags |= 0x0100; // RD
    responseFlags |= 0x0080; // RA
    if (!supportedType) {
        responseFlags |= 0x0004; // Not Implemented
    }
    ISHWriteBigEndianUInt16(header + 2, responseFlags);
    ISHWriteBigEndianUInt16(header + 4, 1);
    uint16_t answerCount = answered ? (uint16_t) addresses.count : 0;
    ISHWriteBigEndianUInt16(header + 6, answerCount);
    ISHWriteBigEndianUInt16(header + 8, 0);
    ISHWriteBigEndianUInt16(header + 10, 0);
    [response appendBytes:header length:sizeof(header)];
    [response appendData:questionName];
    uint8_t questionTail[4];
    ISHWriteBigEndianUInt16(questionTail, qtype);
    ISHWriteBigEndianUInt16(questionTail + 2, ns_c_in);
    [response appendBytes:questionTail length:sizeof(questionTail)];

    if (!answered)
        return response;

    for (NSData *address in addresses) {
        [response appendData:questionName];
        uint8_t answerHeader[10];
        uint16_t answerType = (uint16_t) (address.length == 4 ? ns_t_a : ns_t_aaaa);
        ISHWriteBigEndianUInt16(answerHeader, answerType);
        ISHWriteBigEndianUInt16(answerHeader + 2, ns_c_in);
        ISHWriteBigEndianUInt32(answerHeader + 4, 60);
        ISHWriteBigEndianUInt16(answerHeader + 8, (uint16_t) address.length);
        [response appendBytes:answerHeader length:sizeof(answerHeader)];
        [response appendData:address];
    }
    return response;
}

// The largest UDP reply the guest asked for: 512 bytes, or the size in its
// EDNS OPT record.
static size_t ISHDnsClientUdpLimit(ns_msg *message) {
    size_t limit = NS_PACKETSZ;
    int additional = ns_msg_count(*message, ns_s_ar);
    for (int i = 0; i < additional; i++) {
        ns_rr rr;
        if (ns_parserr(message, ns_s_ar, i, &rr) != 0)
            break;
        if (ns_rr_type(rr) == ns_t_opt && ns_rr_class(rr) > limit)
            limit = ns_rr_class(rr);
    }
    return limit;
}

// A reply carrying no records: the query's ID and question, with QR, RA and
// the given flags and rcode. Sent instead of silence, because a guest resolver
// that hears nothing waits its whole timeout (5 s in glibc) before trying the
// next nameserver.
static NSData *ISHBuildDnsEmptyResponse(const uint8_t *queryBytes, size_t queryLength,
                                        uint16_t flags, uint16_t rcode) {
    if (queryBytes == NULL || queryLength < NS_HFIXEDSZ)
        return nil;
    const uint8_t *eom = queryBytes + queryLength;
    int nameLength = dn_skipname(queryBytes + NS_HFIXEDSZ, eom);
    if (nameLength < 0 || NS_HFIXEDSZ + (size_t) nameLength + NS_QFIXEDSZ > queryLength)
        return nil;
    size_t questionEnd = NS_HFIXEDSZ + (size_t) nameLength + NS_QFIXEDSZ;

    NSMutableData *response = [NSMutableData dataWithBytes:queryBytes length:questionEnd];
    uint8_t *header = response.mutableBytes;
    uint16_t queryFlags = ISHReadBigEndianUInt16(queryBytes + 2);
    uint16_t responseFlags = (uint16_t) (0x8000 | 0x0080 | flags | (rcode & 0x000f)); // QR, RA
    responseFlags |= queryFlags & (0x7800 | 0x0100); // opcode, RD
    ISHWriteBigEndianUInt16(header + 2, responseFlags);
    ISHWriteBigEndianUInt16(header + 4, 1);
    ISHWriteBigEndianUInt16(header + 6, 0);
    ISHWriteBigEndianUInt16(header + 8, 0);
    ISHWriteBigEndianUInt16(header + 10, 0);
    return response;
}

// The nameservers a resolv.conf names, as sockaddrs, leaving out loopback:
// the relay must never forward to itself or to another relay on this host.
static NSArray<NSData *> *ISHDnsUpstreamServers(NSString *resolvConf) {
    NSMutableArray<NSData *> *servers = [NSMutableArray array];
    for (NSString *line in [resolvConf componentsSeparatedByString:@"\n"]) {
        NSArray<NSString *> *fields = [[line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]
            componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (fields.count < 2 || ![fields[0] isEqualToString:@"nameserver"])
            continue;
        struct addrinfo hints = {0};
        hints.ai_flags = AI_NUMERICHOST;
        hints.ai_socktype = SOCK_DGRAM;
        struct addrinfo *result = NULL;
        if (getaddrinfo(fields[1].UTF8String, "53", &hints, &result) != 0 || result == NULL)
            continue;
        BOOL loopback = NO;
        if (result->ai_family == AF_INET)
            loopback = (ntohl(((struct sockaddr_in *) result->ai_addr)->sin_addr.s_addr) >> 24) == 127;
        else if (result->ai_family == AF_INET6)
            loopback = IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *) result->ai_addr)->sin6_addr);
        if (!loopback)
            [servers addObject:[NSData dataWithBytes:result->ai_addr length:result->ai_addrlen]];
        freeaddrinfo(result);
    }
    return servers;
}

// The guest's query, exactly as it sent it, to each server in turn; the
// first reply carrying its ID is returned whatever its rcode, so the guest
// hears NXDOMAIN and empty answers too. libresolv cannot do this on an iOS
// device: with no /etc/resolv.conf its res_ninit falls back to a nameserver
// on this host, and every query failed (5th-generation iPad, 2026-10-01).
static NSData *ISHForwardDnsQuery(const uint8_t *query, size_t length, NSArray<NSData *> *servers) {
    const int timeoutMs = 2000;
    NSMutableData *reply = [NSMutableData dataWithLength:65536];
    for (NSData *server in servers) {
        const struct sockaddr *address = server.bytes;
        int fd = socket(address->sa_family, SOCK_DGRAM, 0);
        if (fd < 0)
            continue;
        if (connect(fd, address, (socklen_t) server.length) != 0 ||
                send(fd, query, length, 0) != (ssize_t) length) {
            close(fd);
            continue;
        }
        struct timespec start;
        clock_gettime(CLOCK_MONOTONIC, &start);
        for (;;) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            long elapsed = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
            if (elapsed >= timeoutMs)
                break;
            struct pollfd pfd = {.fd = fd, .events = POLLIN};
            int ready = poll(&pfd, 1, (int) (timeoutMs - elapsed));
            if (ready < 0 && errno == EINTR)
                continue;
            if (ready <= 0)
                break;
            ssize_t got = recv(fd, reply.mutableBytes, reply.length, 0);
            if (got < 0 && errno == EINTR)
                continue;
            if (got < 0)
                break;
            const uint8_t *bytes = reply.bytes;
            if (got >= NS_HFIXEDSZ && bytes[0] == query[0] && bytes[1] == query[1]) {
                close(fd);
                return [NSData dataWithBytes:bytes length:(NSUInteger) got];
            }
        }
        close(fd);
    }
    return nil;
}

@implementation AppDelegate (DNS)

- (NSData *)forwardDnsQuery:(const uint8_t *)queryBytes
                     length:(size_t)queryLength
                      qname:(NSString *)qname
                      qtype:(uint16_t)qtype {
    if (queryBytes == NULL || queryLength < NS_HFIXEDSZ)
        return nil;

    if (ISHIsBonjourLocalHostname(qname))
        return ISHBuildBonjourDnsResponse(queryBytes, queryLength, qname, qtype);

    return ISHForwardDnsQuery(queryBytes, queryLength, self.dnsUpstreamServers);
}

- (void)handleLocalDnsPacket {
    if (self.localDnsServerFD < 0)
        return;

    uint8_t buffer[2048];
    struct sockaddr_storage peer = {0};
    socklen_t peerLength = sizeof(peer);
    ssize_t received = recvfrom(self.localDnsServerFD, buffer, sizeof(buffer), 0, (struct sockaddr *) &peer, &peerLength);
    if (received <= 0)
        return;
    if (received < NS_HFIXEDSZ)
        return;

    ns_msg message;
    if (ns_initparse(buffer, (int) received, &message) != 0)
        return;
    if (ns_msg_count(message, ns_s_qd) < 1)
        return;

    ns_rr question;
    if (ns_parserr(&message, ns_s_qd, 0, &question) != 0)
        return;

    NSString *qname = [NSString stringWithUTF8String:ns_rr_name(question)];
    if (qname.length == 0)
        return;
    uint16_t qtype = ns_rr_type(question);
    size_t udpLimit = ISHDnsClientUdpLimit(&message);
    NSData *query = [NSData dataWithBytes:buffer length:(NSUInteger) received];
    NSData *peerAddress = [NSData dataWithBytes:&peer length:peerLength];
    int fd = self.localDnsServerFD;

    // Answered off the relay's serial queue: a slow or silent upstream costs
    // that one query its timeout, not every query queued behind it.
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        typeof(self) self = weakSelf;
        if (self == nil)
            return;
        const uint8_t *bytes = query.bytes;
        NSData *response = [self forwardDnsQuery:bytes length:query.length qname:qname qtype:qtype];
        if (response.length == 0) {
            // No upstream answer at all: say so, so the guest moves on now.
            response = ISHBuildDnsEmptyResponse(bytes, query.length, 0, ns_r_servfail);
        } else if (response.length > udpLimit) {
            // Too big for the guest's buffer: TC tells it to retry over TCP,
            // which this relay does not serve, so it moves on to the next
            // nameserver.
            response = ISHBuildDnsEmptyResponse(bytes, query.length, 0x0200, ns_r_noerror);
        }
        // The relay may have been stopped meanwhile, and its descriptor number
        // reused: answer only on the socket the query came in on.
        if (response.length == 0 || self.localDnsServerFD != fd)
            return;
        sendto(fd, response.bytes, response.length, 0, (const struct sockaddr *) peerAddress.bytes,
               (socklen_t) peerAddress.length);
    });
}

// Where guests find the relay: systemd-resolved's stub address, mapped by the
// loopback NAT (fs/sock/nat.c) onto the relay's real 127.0.0.1:<ephemeral>.
// Not 127.0.0.1:53: a guest's own resolver wants that port, and a relay the
// app had lost track of (localDnsServerFD reset under it, below) held it so
// that every later bind failed EADDRINUSE.
#define ISH_DNS_RELAY_GUEST_ADDR "127.0.0.53"

// ensureLocalDnsServer and stopLocalDnsServer run on the main thread
// (configureDns) and on the DNS refresh queue at once: the boot refresh
// started the relay while launch went on. Both hold @synchronized(self),
// which scheduleDnsRefresh already uses, so neither sees the other halfway.
- (void)stopLocalDnsServer {
    @synchronized (self) {
        int fd = self.localDnsServerFD;
        self.localDnsServerFD = -1;
        if (self.localDnsServerRunning)
            inet_nat_unregister_host(htonl(0x7f000035), htons(53), SOCK_DGRAM_);
        if (self.localDnsServerReadSource != nil) {
            dispatch_source_cancel(self.localDnsServerReadSource);
            self.localDnsServerReadSource = nil;
        } else if (fd >= 0) {
            close(fd);
        }
        self.localDnsServerRunning = NO;
    }
}

- (BOOL)ensureLocalDnsServer {
    @synchronized (self) {
        return [self ensureLocalDnsServerLocked];
    }
}

- (BOOL)ensureLocalDnsServerLocked {
    if (self.localDnsServerRunning && self.localDnsServerFD >= 0)
        return YES;

    if (self.localDnsServerQueue == nil)
        self.localDnsServerQueue = dispatch_queue_create("app.ish.iSH-AOK.local-dns", DISPATCH_QUEUE_SERIAL);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return NO;

    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addrLength = sizeof(addr);
    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) != 0 ||
            getsockname(fd, (struct sockaddr *) &addr, &addrLength) != 0) {
        int err = errno;
        NSLog(@"dns: local relay cannot bind 127.0.0.1: %s", strerror(err));
        close(fd);
        [ISHDiagnosticsStore recordBreadcrumb:@"dns.localServer.failed"
                                      details:@{@"stage": @"bind",
                                                @"errno": @(err)}];
        return NO;
    }
    int natErr = inet_nat_register_host(htonl(0x7f000035), htons(53), addr.sin_port, SOCK_DGRAM_);
    if (natErr < 0) {
        // A guest resolver already answers there; leave it be.
        NSLog(@"dns: " ISH_DNS_RELAY_GUEST_ADDR ":53 is taken in the guest (%d)", natErr);
        close(fd);
        [ISHDiagnosticsStore recordBreadcrumb:@"dns.localServer.failed"
                                      details:@{@"stage": @"nat",
                                                @"errno": @(-natErr)}];
        return NO;
    }

    dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t) fd, 0, self.localDnsServerQueue);
    if (source == nil) {
        close(fd);
        return NO;
    }

    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(source, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (self == nil)
            return;
        [self handleLocalDnsPacket];
    });
    dispatch_source_set_cancel_handler(source, ^{
        close(fd);
    });
    self.localDnsServerFD = fd;
    self.localDnsServerReadSource = source;
    self.localDnsServerRunning = YES;
    dispatch_resume(source);
    [ISHDiagnosticsStore recordBreadcrumb:@"dns.localServer.started"
                                  details:@{@"address": @ISH_DNS_RELAY_GUEST_ADDR ":53",
                                            @"hostPort": @(ntohs(addr.sin_port))}];
    return YES;
}

- (void)configureDns {
    [ISHDiagnosticsStore recordBreadcrumb:@"dns.configure.begin"];
    // Not even at boot: the responder holds 127.0.0.53:53 in the guest's
    // loopback NAT, which a guest resolver asking for it gets EADDRINUSE from.
    if (!UserPreferences.shared.shouldDisableResolvConfRewrite)
        [self ensureLocalDnsServer];
    [self scheduleDnsRefresh:@"manual"];
#if __has_include(<Network/Network.h>)
    if (@available(iOS 12.0, *)) {
        if (self.pathMonitor == nil) {
            self.pathMonitor = nw_path_monitor_create();
            if (self.pathMonitorQueue == nil)
                self.pathMonitorQueue = dispatch_queue_create("app.ish.iSH-AOK.dns-monitor", DISPATCH_QUEUE_SERIAL);
            __weak typeof(self) weakSelf = self;
            nw_path_monitor_set_update_handler(self.pathMonitor, ^(nw_path_t path) {
                __strong typeof(weakSelf) self = weakSelf;
                if (self == nil)
                    return;
                const char *status;
                switch (nw_path_get_status(path)) {
                    case nw_path_status_satisfied:
                        status = "satisfied";
                        break;
                    case nw_path_status_unsatisfied:
                        status = "unsatisfied";
                        break;
                    case nw_path_status_satisfiable:
                        status = "satisfiable";
                        break;
                    case nw_path_status_invalid:
                        status = "invalid";
                        break;
                    default:
                        status = "unknown";
                        break;
                }
                [ISHDiagnosticsStore recordBreadcrumb:@"dns.pathUpdate"
                                              details:@{@"status": @(status)}];
                [self scheduleDnsRefresh:@"nwpath"];
            });
            nw_path_monitor_set_queue(self.pathMonitor, self.pathMonitorQueue);
            nw_path_monitor_start(self.pathMonitor);
        }
    }
#endif
}

- (void)scheduleDnsRefresh:(NSString *)reason {
    @synchronized (self) {
        if (self.dnsRefreshRunning) {
            self.dnsRefreshQueued = YES;
            return;
        }
        self.dnsRefreshRunning = YES;
        self.dnsRefreshQueued = NO;
    }

    NSString *reasonCopy = [reason copy] ?: @"unknown";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        [self performDnsRefresh:reasonCopy];
    });
}

// Where the nameservers go. Tailscale, once it runs in the guest, has
// /etc/resolv.conf name its own resolver, and keeps what was there in a file
// beside it, which it asks for everything that is not the tailnet's. While it
// does, that one is what follows the network: writing resolv.conf took the
// tailnet's names away at each change of it. "While" needs the tun as well as the
// file, for the file outlives a tailscaled that did not get to put it back, and
// there is nobody at that address then. With an init task current.
static const char *ISHResolvConfPath(void) {
    if (!net_vif_main())
        return "/etc/resolv.conf";
    struct fd *fd = generic_open("/etc/resolv.conf", O_RDONLY_, 0);
    if (IS_ERR(fd))
        return "/etc/resolv.conf";
    char head[256];
    ssize_t n = generic_read(fd, head, sizeof(head) - 1);
    fd_close(fd);
    head[n > 0 ? n : 0] = '\0';
    return head[0] == '#' && strstr(head, "generated by tailscale") != NULL ?
        "/etc/resolv.pre-tailscale-backup.conf" : "/etc/resolv.conf";
}

- (void)performDnsRefresh:(NSString *)reason {
    // The guest owns its own resolv.conf when the user says so. Checked before
    // the custom list below, so a list left behind in preferences cannot bring
    // the rewrite back, and paired with releasing 127.0.0.53:53: a root running
    // its own resolver wants the file AND the port, and holding one without the
    // other is the half-configured state that breaks it.
    if (UserPreferences.shared.shouldDisableResolvConfRewrite) {
        [self stopLocalDnsServer];
        [ISHDiagnosticsStore recordBreadcrumb:@"dns.refresh.skipped"
                                      details:@{@"reason": reason ?: @"unknown",
                                                @"source": @"disabled"}];
        [self finishDnsRefreshAndRescheduleIfNeeded:reason];
        return;
    }

    NSString *dnsSource = @"dnsinfo";
    NSMutableString *resolvConf = nil;
    BOOL customOverrideActive = NO;

    // A user-pinned override always wins and is never mixed with the host's
    // detected servers -- this is the persistent escape hatch for devices
    // whose network/VPN-provided DNS can't resolve (e.g. apt update failing),
    // so it must survive every refresh trigger below, not just this launch.
    NSString *customDnsServers = [UserPreferences.shared.customDnsServers stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (customDnsServers.length > 0) {
        resolvConf = [NSMutableString new];
        NSCharacterSet *separators = [NSCharacterSet characterSetWithCharactersInString:@" ,\t\n"];
        for (NSString *server in [customDnsServers componentsSeparatedByCharactersInSet:separators]) {
            if (server.length > 0)
                [resolvConf appendFormat:@"nameserver %@\n", server];
        }
        if (resolvConf.length > 0) {
            dnsSource = @"custom-override";
            customOverrideActive = YES;
        } else {
            resolvConf = nil;
        }
    }

    BOOL localDnsServerStarted = [self ensureLocalDnsServer];
    BOOL includeLocalDnsServer = customOverrideActive ? NO : localDnsServerStarted;
    if (!customOverrideActive && resolvConf == nil) {
        dnsSource = @"libresolv";
        struct __res_state res;
        if (EXIT_SUCCESS != res_ninit(&res)) {
            [ISHDiagnosticsStore recordBreadcrumb:@"dns.refresh.failed"
                                          details:@{@"reason": reason ?: @"unknown",
                                                    @"source": dnsSource,
                                                    @"stage": @"res_ninit"}];
            [self finishDnsRefresh:reason failed:YES];
            return;
        }

        resolvConf = [NSMutableString new];
        if (res.dnsrch[0] != NULL) {
            [resolvConf appendString:@"search"];
            for (int i = 0; res.dnsrch[i] != NULL; i++) {
                [resolvConf appendFormat:@" %s", res.dnsrch[i]];
            }
            [resolvConf appendString:@"\n"];
        }
        union res_sockaddr_union servers[NI_MAXSERV];
        int serversFound = res_getservers(&res, servers, NI_MAXSERV);
        char address[NI_MAXHOST];
        int usableServers = 0;
        for (int i = 0; i < serversFound; i ++) {
            union res_sockaddr_union s = servers[i];
            sa_family_t family = s.sin.sin_family;
            socklen_t sockaddrLen = s.sin.sin_len;
            // The HOST's constants, because these are the host's sockaddrs.
            // This compared against AF_INET_ and AF_INET6_, the guest's
            // (fs/sock.h), and Linux's AF_INET6 is 10 where Darwin's is 30:
            // every IPv6 nameserver fell through to the `continue` below. IPv4
            // only ever worked because both systems call it 2. On a network
            // whose resolvers are all IPv6 -- a NAT64 one, or an IPv6-only
            // carrier -- that left no usable server, and resolv.conf was not
            // written at all.
            if (family == AF_INET) {
                if (sockaddrLen == 0)
                    sockaddrLen = sizeof(s.sin);
            } else if (family == AF_INET6) {
                if (IN6_IS_ADDR_LINKLOCAL(&s.sin6.sin6_addr)) {
                    continue;
                }
                if (sockaddrLen == 0)
                    sockaddrLen = sizeof(s.sin6);
            } else {
                continue;
            }
            int err = getnameinfo((struct sockaddr *) &s.sin, sockaddrLen,
                                  address, sizeof(address),
                                  NULL, 0, NI_NUMERICHOST);
            if (err != 0) {
                continue;
            }
            [resolvConf appendFormat:@"nameserver %s\n", address];
            usableServers++;
        }

        res_nclose(&res);
        if (usableServers == 0) {
            [ISHDiagnosticsStore recordBreadcrumb:@"dns.refresh.failed"
                                          details:@{@"reason": reason ?: @"unknown",
                                                    @"source": dnsSource,
                                                    @"stage": @"no-servers"}];
            [self finishDnsRefresh:reason failed:YES];
            return;
        }
    }

    self.dnsUpstreamServers = ISHDnsUpstreamServers(resolvConf ?: @"");

    if (includeLocalDnsServer) {
        if (resolvConf == nil)
            resolvConf = [NSMutableString new];
        [resolvConf insertString:@"nameserver " ISH_DNS_RELAY_GUEST_ADDR "\n" atIndex:0];
    }

    [ISHDiagnosticsStore recordBreadcrumb:@"dns.refresh.generated"
                                  details:@{@"reason": reason ?: @"unknown",
                                            @"source": dnsSource,
                                            @"summary": ISHDnsBreadcrumbSummary(dnsSource, reason, resolvConf) ?: @""}];

    // Under an assertion, so that iOS does not suspend us partway through.
    // Every step from here on is a fakefs transaction, which holds a SQLite lock
    // in the shared container, and iOS kills an app suspended while holding one
    // (RUNNINGBOARD 0xdead10cc). This refresh runs on network changes, which
    // cluster around backgrounding and locking the device: three of the five
    // 554/555 kill reports caught it here, in fakefs_open or closing the file.
    __block BOOL pushed = NO;
    __block BOOL wrote = NO;
    ISHRunHoldingBackgroundAssertion(@"dns-refresh", ^{
        struct task *previousCurrent;
        if (!PushInitTaskAsCurrent(&previousCurrent))
            return;
        pushed = YES;
        const char *path = ISHResolvConfPath();
        struct fd *fd = generic_open(path, O_WRONLY_ | O_CREAT_ | O_TRUNC_, 0666);
        if (IS_ERR(fd) && PTR_ERR(fd) == _ENOENT) {
            // Newer roots often ship /etc/resolv.conf as a symlink into /run.
            // If that target tree does not exist in the guest, replace the
            // symlink with a plain file so libc can still resolve names.
            generic_unlinkat(AT_PWD, path);
            fd = generic_open(path, O_WRONLY_ | O_CREAT_ | O_TRUNC_, 0666);
        }
        // This arm decides the verdict: everything above it can fail, and the
        // file is only actually on disk once this write has happened.
        if (!IS_ERR(fd)) {
            generic_write(fd, resolvConf.UTF8String, [resolvConf lengthOfBytesUsingEncoding:NSUTF8StringEncoding]);
            fd_close(fd);
            wrote = YES;
            [ISHDiagnosticsStore recordBreadcrumb:@"dns.refresh.wrote"
                                          details:@{@"reason": reason ?: @"unknown",
                                                    @"source": dnsSource,
                                                    @"summary": ISHDnsBreadcrumbSummary(dnsSource, reason, resolvConf) ?: @""}];
        } else {
            [ISHDiagnosticsStore recordBreadcrumb:@"dns.refresh.failed"
                                          details:@{@"reason": reason ?: @"unknown",
                                                    @"source": dnsSource,
                                                    @"stage": @"open-resolv-conf",
                                                    @"errno": @(PTR_ERR(fd))}];
        }
        PopCurrentTask(previousCurrent);
    });
    if (!pushed) {
        [ISHDiagnosticsStore recordBreadcrumb:@"dns.refresh.failed"
                                      details:@{@"reason": reason ?: @"unknown",
                                                @"source": dnsSource,
                                                @"stage": @"push-init"}];
        [self finishDnsRefresh:reason failed:YES];
        return;
    }
    [self finishDnsRefresh:reason failed:!wrote];
}

// A refresh that FAILED used to be the end of it: this only ever re-ran when
// another refresh had been queued while one was in flight, so the four failure
// exits in performDnsRefresh above simply stopped.
//
// The common failure is a race, not a verdict. The boot refresh runs from
// configureDns while the guest is still coming up, and writing the file needs
// an init task to be current -- lose that race and PushInitTaskAsCurrent fails,
// nothing is written, and nothing tries again until the device happens to
// change network. A freshly imported root therefore has NO /etc/resolv.conf at
// all, which is what two users hit: apk reporting "DNS: transient error" on
// Alpine i386, and the same on Devuan.
//
// So a failure is retried, with a backoff, a bounded number of times. The
// delays are short at first because the race resolves in about the time the
// guest takes to mount its root, and the cap stops a genuinely DNS-less device
// from retrying for ever.
static const NSUInteger ISHDnsRefreshRetryLimit = 8;

- (void)finishDnsRefresh:(NSString *)reason failed:(BOOL)failed {
    BOOL shouldReschedule = NO;
    NSUInteger attempt = 0;
    @synchronized (self) {
        shouldReschedule = self.dnsRefreshQueued;
        self.dnsRefreshQueued = NO;
        self.dnsRefreshRunning = NO;
        if (failed)
            self.dnsRefreshFailures += 1;
        else
            self.dnsRefreshFailures = 0;   // a success clears the budget
        attempt = self.dnsRefreshFailures;
    }
    if (shouldReschedule) {
        NSString *nextReason = [NSString stringWithFormat:@"%@-coalesced", reason ?: @"dns"];
        [self scheduleDnsRefresh:nextReason];
        return;
    }
    if (!failed || attempt > ISHDnsRefreshRetryLimit)
        return;
    // 1, 2, 4, 8, 16, then 30s -- capped so this cannot become a busy loop.
    NSTimeInterval delay = (NSTimeInterval) (1u << MIN(attempt - 1, (NSUInteger) 5));
    if (delay > 30.0)
        delay = 30.0;
    [ISHDiagnosticsStore recordBreadcrumb:@"dns.refresh.retryScheduled"
                                  details:@{@"reason": reason ?: @"unknown",
                                            @"attempt": @(attempt),
                                            @"delay": @(delay)}];
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t) (delay * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [weakSelf scheduleDnsRefresh:[NSString stringWithFormat:@"%@-retry", reason ?: @"dns"]];
    });
}

// The old spelling, kept so nothing else has to change: a caller that does not
// say otherwise succeeded.
- (void)finishDnsRefreshAndRescheduleIfNeeded:(NSString *)reason {
    [self finishDnsRefresh:reason failed:NO];
}

@end
