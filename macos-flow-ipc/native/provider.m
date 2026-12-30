// Authenticated per-flow routing and bounded opaque TLS carriers.
#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#include "provider-drain.h"
#import <Network/Network.h>
#import <dispatch/dispatch.h>
#include <stdatomic.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <string.h>

static uint32_t (*prepare_query)(void);
static uint32_t (*query_scope)(void);
static void (*request_stop)(void);
static uint32_t (*route_count)(void);
static size_t (*route_at)(uint32_t,uint8_t *,uint8_t *,size_t);
static uint64_t (*prepare_flow)(void);
static uint32_t (*decide_flow)(uint64_t,const uint8_t *,size_t,uint32_t);
static uint32_t (*flow_alive)(uint64_t);
static void (*cancel_flow)(uint64_t);
static ssize_t (*read_flow)(uint64_t,uint8_t *,size_t);
static uint32_t (*write_flow)(uint64_t,const uint8_t *,size_t);
static uint32_t (*finish_input)(uint64_t);
static uint32_t (*upstream_next)(uint64_t,uint8_t *,size_t,size_t *);
static uint32_t (*upstream_complete)(uint64_t,const uint8_t *,size_t);
static uint32_t (*upstream_alive)(uint64_t,uint32_t);
static void (*release_flow)(uint64_t);
static atomic_bool attempted;
static atomic_bool entered;

static NSError *unavailable(uint32_t status) {
    // Never expose arbitrary status values, error text or routing metadata.
    NSString *message = @"Network provider unavailable";
    if (status == 1) message = @"Application qualification required";
    else if (status >= 10 && status <= 23) {
        message = [NSString stringWithFormat:@"Network provider unavailable (MP%u)", (unsigned)status];
    }
    if (status != 1 && status != 3) status = 2;
    return [NSError errorWithDomain:@"ai.milvago.network-provider" code:status
                          userInfo:@{NSLocalizedDescriptionKey:message}];
}
#ifdef MILVAGO_NATIVE_TESTS
int mlv_test_provider_error(uint32_t value, int expected, const char *description) {
    @autoreleasepool {
        NSError *error = unavailable(value);
        return error.code == expected && [error.domain isEqualToString:@"ai.milvago.network-provider"]
            && strcmp(error.localizedDescription.UTF8String, description) == 0;
    }
}
#endif
static NSError *flow_error(uint32_t status) {
    return [NSError errorWithDomain:NSPOSIXErrorDomain code:status == 1 ? EACCES : status == 3 ? ECANCELED : ECONNREFUSED userInfo:nil];
}
static void close_flow(NEAppProxyFlow *flow, NSError *error) {
    @try { [flow closeReadWithError:error]; }
    @finally { [flow closeWriteWithError:error]; }
}
static NSString *canonical_host(NSString *input) {
    if (!input || input.length < 1 || input.length > 254) return nil;
    uint8_t bytes[255] = {0};
    if (![input getCString:(char *)bytes maxLength:sizeof(bytes) encoding:NSASCIIStringEncoding]) return nil;
    size_t size = input.length;
    if (memchr(bytes, 0, size) != NULL || bytes[size] != 0) return nil;
    if (size > 0 && bytes[size-1] == '.') bytes[--size] = 0;
    if (size < 1 || size > 253) return nil;
    struct in_addr v4; struct in6_addr v6;
    if (inet_pton(AF_INET, (char *)bytes, &v4) == 1 || inet_pton(AF_INET6, (char *)bytes, &v6) == 1) return nil;
    for (size_t i = 0; i < size; i++) {
        if (bytes[i] >= 'A' && bytes[i] <= 'Z') bytes[i] += 'a' - 'A';
        if (!((bytes[i] >= 'a' && bytes[i] <= 'z') || (bytes[i] >= '0' && bytes[i] <= '9') || bytes[i] == '-' || bytes[i] == '.')) return nil;
    }
    return [[NSString alloc] initWithBytes:bytes length:size encoding:NSASCIIStringEncoding];
}
static NSData *flow_metadata(NEAppProxyFlow *flow, nw_endpoint_t endpoint) {
    NSData *audit = [flow.metaData.sourceAppAuditToken copy];
    NSData *hash = [flow.metaData.sourceAppUniqueIdentifier copy];
    if (audit.length != 32 || hash.length != 20 || !endpoint || nw_endpoint_get_port(endpoint) != 443) return nil;
    uint8_t bytes[325] = {0};
    memcpy(bytes, audit.bytes, 32); memcpy(bytes+32, hash.bytes, 20);
    NSString *hostname = canonical_host([flow.remoteHostname copy]);
    nw_endpoint_type_t type = nw_endpoint_get_type(endpoint);
    if (type == nw_endpoint_type_address) {
        const struct sockaddr *address = nw_endpoint_get_address(endpoint);
        if (!address) return nil;
        if (address->sa_family == AF_INET) {
            bytes[52] = 4; memcpy(bytes+53, &((const struct sockaddr_in *)address)->sin_addr, 4);
        } else if (address->sa_family == AF_INET6) {
            bytes[52] = 6; memcpy(bytes+53, &((const struct sockaddr_in6 *)address)->sin6_addr, 16);
        } else return nil;
    } else if (type == nw_endpoint_type_host) {
        const char *name = nw_endpoint_get_hostname(endpoint);
        if (!name || strnlen(name, 255) > 253) return nil;
        NSString *endpointName = canonical_host([NSString stringWithUTF8String:name]);
        if (!endpointName || (hostname && ![hostname isEqualToString:endpointName])) return nil;
        hostname = endpointName;
    } else return nil;
    bytes[69] = 1; bytes[70] = 187;
    if (hostname) {
        NSData *name = [hostname dataUsingEncoding:NSASCIIStringEncoding];
        if (!name || name.length > 253) return nil;
        bytes[71] = (uint8_t)name.length; memcpy(bytes+72, name.bytes, name.length);
    }
    return [NSData dataWithBytes:bytes length:72+bytes[71]];
}

// Every scheduled task and framework callback retains an operation until it
// actually returns. A possibly engaged callback is never refunded on exception.
@interface MLVFlowOperation : NSObject
@property(nonatomic,strong) dispatch_group_t group;
@property(nonatomic) BOOL claimed;
- (instancetype)initWithGroup:(dispatch_group_t)group;
- (BOOL)claim;
- (void)leave;
@end
@implementation MLVFlowOperation
- (instancetype)initWithGroup:(dispatch_group_t)group { self = [super init]; if (self) { self.group = group; dispatch_group_enter(group); } return self; }
- (BOOL)claim { @synchronized (self) { if (self.claimed) return NO; self.claimed = YES; return YES; } }
- (void)leave { dispatch_group_leave(self.group); }
@end

@interface MLVBlockedFlow : NSObject {
    // Captured before Agent admission and retained until all native IO ends.
    // Re-reading a later flow path must never change an admitted connection.
    nw_interface_t _originalInterface;
    BOOL _originalBound;
}
@property(nonatomic,strong) NEAppProxyFlow *flow;
@property(nonatomic) BOOL closed;
@property(nonatomic) uint64_t ticket;
@property(nonatomic) BOOL relaying;
@property(nonatomic) BOOL closing;
@property(nonatomic) BOOL uncertain;
@property(nonatomic) BOOL starterReleased;
@property(nonatomic,strong) dispatch_group_t ioGroup;
@property(nonatomic,strong) dispatch_queue_t ioQueue;
@property(nonatomic,strong) dispatch_source_t watchdog;
@property(nonatomic,strong) nw_connection_t upstream;
@property(nonatomic) BOOL upstreamEOF;
@property(nonatomic,copy) void (^cleanup)(void);
- (instancetype)initWithFlow:(NEAppProxyFlow *)flow ticket:(uint64_t)ticket;
- (uint32_t)transport:(uint32_t)kind;
- (void)close:(NSError *)error;
- (BOOL)releaseClosedFlow;
- (BOOL)startRelay:(void (^)(void))cleanup;
- (BOOL)finishRelayStarter;
- (void)readApp;
- (void)readWire;
- (void)nextUpstream;
- (void)performUpstream:(uint32_t)kind data:(NSData *)data size:(size_t)size;
@end
@implementation MLVBlockedFlow
- (instancetype)initWithFlow:(NEAppProxyFlow *)flow ticket:(uint64_t)ticket {
    self = [super init];
    if (self) {
        self.flow = flow; self.ticket = ticket;
        _originalBound = flow.isBound; _originalInterface = flow.networkInterface;
    }
    return self;
}
- (uint32_t)transport:(uint32_t)kind {
    if ((kind != 1 && kind != 2) || (_originalInterface && nw_interface_get_index(_originalInterface) == 0)) return 0;
    return kind | (_originalBound ? 0x100 : 0) | (_originalInterface ? 0x200 : 0);
}
- (void)close:(NSError *)error {
    NEAppProxyFlow *flow = nil; dispatch_group_t group = nil; nw_connection_t upstream = nil;
    @synchronized (self) {
        if (!self.relaying) {
            if (self.closed) return;
            close_flow(self.flow, error); self.closed = YES; return;
        }
        if (self.closing) return;
        self.closing = YES; flow = self.flow; group = self.ioGroup; upstream = self.upstream;
        // Keep the lifetime sentinel while synchronous closes are in progress.
        if (self.watchdog) { dispatch_source_cancel(self.watchdog); self.watchdog = nil; }
    }
    cancel_flow(self.ticket);
    if (upstream) nw_connection_cancel(upstream);
    @try { close_flow(flow, error); @synchronized (self) { self.closed = YES; } }
    @catch (NSException *exception) { (void)exception; @synchronized (self) { self.uncertain = YES; } request_stop(); }
    @finally {
        flow = nil; upstream = nil; // Explicit owners leave before cleanup can refund.
        dispatch_group_notify(group, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            void (^cleanup)(void) = nil;
            @synchronized (self) { cleanup = self.cleanup; self.cleanup = nil; }
            if (cleanup) cleanup();
        });
        dispatch_group_leave(group); // Lifetime sentinel; all real operations remain.
    }
}
- (BOOL)releaseClosedFlow {
    @synchronized (self) {
        if (!self.closed || self.uncertain) return NO;
        self.flow = nil; _originalInterface = nil;
        return self.flow == nil && _originalInterface == nil;
    }
}
- (BOOL)finishRelayStarter {
    dispatch_group_t group = nil;
    @synchronized (self) { if (!self.relaying) return NO; if (!self.starterReleased) { self.starterReleased = YES; group = self.ioGroup; } }
    if (group) dispatch_group_leave(group);
    return YES;
}
- (void)uncertainClose {
    @synchronized (self) { self.uncertain = YES; }
    request_stop(); [self close:flow_error(2)];
}
- (BOOL)live {
    @synchronized (self) { if (!self.relaying || self.closing || self.closed) return NO; }
    return flow_alive(self.ticket) == 1;
}
- (MLVFlowOperation *)operation {
    @synchronized (self) {
        if (self.closing || self.closed || !self.relaying) return nil;
        return [[MLVFlowOperation alloc] initWithGroup:self.ioGroup];
    }
}
- (void)enqueue:(void (^)(void))work {
    MLVFlowOperation *operation = [self operation]; if (!operation) return;
    @try {
        dispatch_async(self.ioQueue, ^{
            if (![operation claim]) return;
            @try { if ([self live]) work(); else [self close:flow_error(3)]; }
            @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
            @finally { [operation leave]; }
        });
    } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
}
- (void)worker:(void (^)(void))work {
    MLVFlowOperation *operation = [self operation]; if (!operation) return;
    @try {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            if (![operation claim]) return;
            @try { if ([self live]) work(); else [self close:flow_error(3)]; }
            @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
            @finally { [operation leave]; }
        });
    } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
}
- (void)openRelay {
    MLVFlowOperation *operation = [self operation]; if (!operation) return;
    @try {
        [self.flow openWithLocalFlowEndpoint:nil completionHandler:^(NSError *error) {
            if (![operation claim]) return;
            @try {
                if (error || ![self live]) [self close:error ?: flow_error(3)];
                else { [self enqueue:^{ [self readApp]; }]; [self enqueue:^{ [self readWire]; }]; }
            } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
            @finally { [operation leave]; }
        }];
    } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
}
- (void)readApp {
    MLVFlowOperation *operation = [self operation]; if (!operation) return;
    @try {
        [(NEAppProxyTCPFlow *)self.flow readDataWithCompletionHandler:^(NSData *data, NSError *error) {
            if (![operation claim]) return;
            @try {
                if (error || ![self live] || !data || data.length > 64*1024) { [self close:error ?: flow_error(2)]; }
                else if (!data.length) {
                    [self worker:^{ if (finish_input(self.ticket) != 0) [self close:flow_error(2)]; }];
                } else {
                    // Retain the OS buffer until its one bounded IPC write has
                    // finished. Never retry the same block after an error.
                    NSData *held = [data copy];
                    if (!held || held.length != data.length) { [self close:flow_error(2)]; return; }
                    [self worker:^{
                        if (write_flow(self.ticket, held.bytes, held.length) != 0) [self close:flow_error(2)];
                        else [self enqueue:^{ [self readApp]; }];
                    }];
                }
            } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
            @finally { [operation leave]; }
        }];
    } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
}
- (void)readWire {
    [self worker:^{
        uint8_t bytes[16*1024]; ssize_t count = read_flow(self.ticket, bytes, sizeof(bytes));
        if (count < 0 || count > (ssize_t)sizeof(bytes) || ![self live]) { [self close:flow_error(2)]; return; }
        if (!count) { [self close:nil]; return; }
        NSData *data = [NSData dataWithBytes:bytes length:(size_t)count];
        if (!data) { [self close:flow_error(2)]; return; }
        [self enqueue:^{ [self writeApp:data]; }];
    }];
}
- (void)writeApp:(NSData *)data {
    MLVFlowOperation *operation = [self operation]; if (!operation) return;
    @try {
        [(NEAppProxyTCPFlow *)self.flow writeData:data withCompletionHandler:^(NSError *error) {
            if (![operation claim]) return;
            @try {
                if (error || ![self live]) [self close:error ?: flow_error(3)];
                else [self enqueue:^{ [self readWire]; }]; // Backpressure after actual write completion.
                (void)data; // The pending write retains this exact immutable buffer.
            } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
            @finally { [operation leave]; }
        }];
    } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
}
- (void)ackUpstream:(NSData *)data kind:(uint32_t)kind {
    if (!data || data.length > 16*1024) { [self close:flow_error(2)]; return; }
    [self worker:^{
        static const uint8_t empty = 0;
        if (upstream_alive(self.ticket, kind) != 1 || upstream_complete(self.ticket, data.length ? data.bytes : &empty, data.length) != 0) {
            [self close:flow_error(2)]; return;
        }
        [self nextUpstream];
    }];
}
- (void)nextUpstream {
    [self worker:^{
        uint8_t bytes[16*1024] = {0}; size_t size = 0;
        uint32_t kind = upstream_next(self.ticket, bytes, sizeof(bytes), &size);
        if (kind == 0) {
            // Agent finished its upstream stream. Downstream EOF is separate:
            // its last NE write must complete before normal flow cleanup.
            nw_connection_t connection = nil;
            @synchronized (self) { connection = self.upstream; }
            if (connection) nw_connection_cancel(connection);
            return;
        }
        if (kind < 1 || kind > 4 || size > sizeof(bytes) || (kind == 1 && size != 17) ||
            (kind == 2 && size == 0) || (kind == 3 && size == 0) || (kind == 4 && size != 0)) {
            [self close:flow_error(2)]; return;
        }
        size_t copied = (kind == 1 || kind == 2) ? size : 0;
        NSData *data = [NSData dataWithBytes:bytes length:copied];
        if (!data || data.length != copied) { [self close:flow_error(2)]; return; }
        [self enqueue:^{ [self performUpstream:kind data:data size:size]; }];
    }];
}
- (void)performUpstream:(uint32_t)kind data:(NSData *)data size:(size_t)size {
    if (![self live] || upstream_alive(self.ticket, kind) != 1) { [self close:flow_error(3)]; return; }
    if (!data || ((kind == 1 || kind == 2) && (data.length != size || size == 0))) { [self close:flow_error(2)]; return; }
    if (kind == 1) {
        nw_connection_t existing = nil; NEAppProxyFlow *flow = nil;
        @synchronized (self) { existing = self.upstream; flow = self.flow; }
        if (existing || !flow || data.length != 17) { [self close:flow_error(2)]; return; }
        const uint8_t *bytes = data.bytes; struct sockaddr_storage storage = {0};
        if (bytes[0] == 4) {
            struct sockaddr_in *v4 = (struct sockaddr_in *)&storage; v4->sin_len = sizeof(*v4); v4->sin_family = AF_INET; v4->sin_port = htons(443); memcpy(&v4->sin_addr, bytes+1, 4);
        } else if (bytes[0] == 6) {
            struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&storage; v6->sin6_len = sizeof(*v6); v6->sin6_family = AF_INET6; v6->sin6_port = htons(443); memcpy(&v6->sin6_addr, bytes+1, 16);
        } else { [self close:flow_error(2)]; return; }
        nw_parameters_t parameters = nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION);
        if (!parameters) { [self close:flow_error(2)]; return; }
        [flow setMetadata:parameters];
        nw_interface_t interface = _originalInterface;
        if ((_originalBound && !interface) || (interface && nw_interface_get_index(interface) == 0)) { [self close:flow_error(2)]; return; }
        if (interface) nw_parameters_require_interface(parameters, interface);
        nw_parameters_set_fast_open_enabled(parameters, false);
        nw_endpoint_t endpoint = nw_endpoint_create_address((const struct sockaddr *)&storage);
        nw_connection_t connection = endpoint ? nw_connection_create(endpoint, parameters) : nil;
        if (!connection) { [self close:flow_error(2)]; return; }
        MLVFlowOperation *operation = [self operation]; if (!operation) { nw_connection_cancel(connection); return; }
        __block BOOL ready = NO;
        __block nw_connection_t retainedConnection = connection;
        nw_connection_set_queue(connection, self.ioQueue);
        nw_connection_set_state_changed_handler(connection, ^(nw_connection_state_t state, nw_error_t error) {
            (void)error;
            @try {
                if (state == nw_connection_state_cancelled) {
                    nw_connection_t cancelled = retainedConnection;
                    nw_connection_set_state_changed_handler(cancelled, nil);
                    @synchronized (self) { if (self.upstream == cancelled) self.upstream = nil; }
                    retainedConnection = nil; cancelled = nil;
                    if ([operation claim]) [operation leave];
                } else if (state == nw_connection_state_failed || state == nw_connection_state_waiting) {
                    [self close:flow_error(2)];
                } else if (state == nw_connection_state_ready && !ready) {
                    ready = YES;
                    if (![self live] || upstream_alive(self.ticket, 1) != 1) [self close:flow_error(3)];
                    else [self ackUpstream:[NSData data] kind:1];
                }
            } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
        });
        BOOL start = NO;
        @synchronized (self) { self.upstream = connection; start = !self.closing; }
        // Start even when cancellation won: the cancellation callback owns the
        // operation ticket until Network.framework actually returns it.
        nw_connection_start(connection);
        if (!start || ![self live] || upstream_alive(self.ticket, 1) != 1) nw_connection_cancel(connection);
        return;
    }
    nw_connection_t connection = nil; BOOL eof = NO;
    @synchronized (self) { connection = self.upstream; eof = self.upstreamEOF; }
    if (!connection) { [self close:flow_error(2)]; return; }
    if (kind == 4) {
        // The serialized protocol admits no new command until every preceding
        // send's content-processed callback has been acknowledged. This is a
        // network-completion barrier, not UnixStream.flush or delivery proof.
        [self ackUpstream:[NSData data] kind:4]; return;
    }
    if (kind == 3 && eof) { [self ackUpstream:[NSData data] kind:3]; return; }
    MLVFlowOperation *operation = [self operation]; if (!operation) return;
    if (kind == 2) {
        dispatch_data_t content = dispatch_data_create(data.bytes, data.length, self.ioQueue, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
        nw_connection_send(connection, content, NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, false, ^(nw_error_t error) {
            if (![operation claim]) return;
            @try {
                if (error || ![self live] || upstream_alive(self.ticket, 2) != 1) [self close:flow_error(2)];
                else [self ackUpstream:[NSData data] kind:2];
                (void)data;
            } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
            @finally { [operation leave]; }
        });
    } else if (kind == 3) {
        nw_connection_receive(connection, 1, (uint32_t)size, ^(dispatch_data_t content, nw_content_context_t context, bool complete, nw_error_t error) {
            if (![operation claim]) return;
            @try {
                size_t count = content ? dispatch_data_get_size(content) : 0;
                BOOL final = complete && context && nw_content_context_get_is_final(context);
                if (error || ![self live] || upstream_alive(self.ticket, 3) != 1 || count > size || (!count && !final)) { [self close:flow_error(2)]; }
                else {
                    const void *mapped = NULL; size_t length = 0;
                    dispatch_data_t owner = content ? dispatch_data_create_map(content, &mapped, &length) : nil;
                    if (length != count || (count && (!owner || !mapped))) { [self close:flow_error(2)]; }
                    else {
                        NSData *result = [NSData dataWithBytes:mapped length:count];
                        if (!result || result.length != count) { [self close:flow_error(2)]; }
                        else {
                            if (final) @synchronized (self) { self.upstreamEOF = YES; }
                            [self ackUpstream:result kind:3];
                        }
                    }
                }
            } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
            @finally { [operation leave]; }
        });
    } else { if ([operation claim]) [operation leave]; [self close:flow_error(2)]; }
}
- (BOOL)startRelay:(void (^)(void))cleanup {
    @synchronized (self) {
        if (self.closed || self.closing || self.relaying || flow_alive(self.ticket) != 1) return NO;
        self.ioGroup = dispatch_group_create(); self.ioQueue = dispatch_queue_create("ai.milvago.cipher-carrier", DISPATCH_QUEUE_SERIAL);
        self.cleanup = cleanup; dispatch_group_enter(self.ioGroup); dispatch_group_enter(self.ioGroup); self.relaying = YES;
    }
    @try {
        MLVFlowOperation *timerOperation = [self operation];
        if (!timerOperation) return YES;
        __weak MLVBlockedFlow *weakSelf = self;
        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, self.ioQueue);
        dispatch_source_set_event_handler(timer, ^{ MLVBlockedFlow *flow = weakSelf; if (flow && ![flow live]) [flow close:flow_error(3)]; });
        dispatch_source_set_cancel_handler(timer, ^{ if ([timerOperation claim]) [timerOperation leave]; });
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 100*NSEC_PER_MSEC), 100*NSEC_PER_MSEC, 10*NSEC_PER_MSEC);
        @synchronized (self) { if (!self.closing) { self.watchdog = timer; dispatch_resume(timer); } else { dispatch_source_cancel(timer); dispatch_resume(timer); } }
        [self enqueue:^{ [self openRelay]; }];
        [self nextUpstream];
    } @catch (NSException *exception) { (void)exception; [self uncertainClose]; }
    return YES;
}

@end

@interface MLVTransparentProxyProvider : NETransparentProxyProvider {
    MLVProviderDrain _admissions;
}
@property(nonatomic,copy) void (^afterAdmissions)(void);
@property(nonatomic) BOOL stopped;
@property(nonatomic,strong) dispatch_group_t queryGroup;
@property(nonatomic,strong) dispatch_group_t flowGroup;
@property(nonatomic,copy) NSArray<NSDictionary *> *routing;
@property(nonatomic,strong) NSMutableDictionary<NSNumber *,MLVBlockedFlow *> *flows;
@property(nonatomic,strong) dispatch_source_t refreshTimer;
@property(nonatomic) BOOL loading;
@property(nonatomic) uint64_t loadGeneration;
@end

@implementation MLVTransparentProxyProvider
- (BOOL)beginAdmission {
    BOOL admitted, fault;
    @synchronized (self) {
        admitted = mlv_provider_callback_enter(&_admissions); fault = _admissions.fault;
    }
    if (fault) request_stop();
    return admitted;
}
- (BOOL)rejectFailedAdmission:(NEAppProxyFlow *)flow {
    BOOL fault; @synchronized (self) { fault = _admissions.fault; }
    if (!fault) return NO;
    // A saturated or inconsistent gate must not turn a routed flow into direct
    // traffic. No positive drain completion is possible after this fault.
    @try { close_flow(flow, flow_error(2)); }
    @catch (NSException *exception) { (void)exception; request_stop(); }
    return YES;
}
- (void)finishAdmission {
    void (^after)(void) = nil; BOOL fault;
    @synchronized (self) {
        mlv_provider_callback_leave(&_admissions); fault = _admissions.fault;
        if (self.afterAdmissions && mlv_provider_callback_claim(&_admissions)) {
            after = self.afterAdmissions; self.afterAdmissions = nil;
        }
    }
    if (fault) request_stop();
    if (after) after();
}
- (void)finishLoad:(NSError *)error completion:(void (^)(NSError *))completion group:(dispatch_group_t)group generation:(uint64_t)generation {
    @synchronized (self) {
        if (!self.loading || self.loadGeneration != generation) return;
        self.loading = NO;
    }
    @try { if (completion) completion(error); } @finally { dispatch_group_leave(group); }
}
- (void)startRefresh {
    @synchronized (self) {
        if (self.stopped || self.refreshTimer) return;
        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
        if (!timer || !self.queryGroup) { request_stop(); return; }
        dispatch_group_t group = self.queryGroup;
        // Cancellation is asynchronous: the final event must leave before the
        // query drain can advance to flow cleanup and network-settings removal.
        dispatch_source_set_cancel_handler(timer, ^{ dispatch_group_leave(group); });
        dispatch_group_enter(group);
        __weak MLVTransparentProxyProvider *weakSelf = self;
        dispatch_source_set_event_handler(timer, ^{
            MLVTransparentProxyProvider *provider = weakSelf;
            if (provider) [provider loadRouting:NO completion:nil];
        });
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 5*NSEC_PER_SEC), 5*NSEC_PER_SEC, NSEC_PER_SEC/4);
        self.refreshTimer = timer; dispatch_resume(timer);
    }
}
- (void)loadRouting:(BOOL)initial completion:(void (^)(NSError *))completion {
    dispatch_group_t group = nil; uint64_t generation = 0;
    @synchronized (self) {
        if (!self.stopped && !self.loading && self.loadGeneration != UINT64_MAX) {
            group = self.queryGroup; self.loading = YES; generation = ++self.loadGeneration; dispatch_group_enter(group);
        }
    }
    if (!group) { if (completion) completion(unavailable(3)); return; }
    uint32_t prepared = prepare_query(); // Capture a new query's clocks before queueing.
    if (prepared != 0) {
        if (initial) request_stop(); [self finishLoad:unavailable(prepared == 3 ? 3 : 19) completion:completion group:group generation:generation]; return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @autoreleasepool {
            uint32_t status = 2;
            NSMutableArray<NSDictionary *> *rows = nil;
            NSMutableArray<NENetworkRule *> *rules = nil;
            @try {
                status = query_scope();
                if (status != 1 && status != 3 && status != 4 && (status < 10 || status > 18)) status = 2;
                rows = [NSMutableArray array]; rules = [NSMutableArray array];
                uint32_t count = status == 4 ? route_count() : 0;
                if (count > 32) status = 20;
                else if (status == 4) for (uint32_t i = 0; i < count; i++) {
                    uint8_t hash[20] = {0}, host[254] = {0}; size_t size = route_at(i, hash, host, sizeof(host));
                    if (size < 1 || size > 253 || host[size] != 0) { status = 20; break; }
                    NSString *name = [[NSString alloc] initWithBytes:host length:size encoding:NSASCIIStringEncoding];
                    if (!name) { status = 20; break; }
                    nw_endpoint_t endpoint = nw_endpoint_create_host((char *)host, "443");
                    NENetworkRule *rule = [[NENetworkRule alloc] initWithDestinationHostEndpoint:endpoint protocol:NENetworkRuleProtocolAny];
                    if (!rule) { status = 20; break; }
                    [rows addObject:@{@"hash":[NSData dataWithBytes:hash length:20], @"host":name}]; [rules addObject:rule];
                }
            } @catch (NSException *exception) { (void)exception; status = 20; }
            @synchronized (self) { if (self.stopped) status = 3; }
            if (status != 4) {
                if (initial) request_stop(); [self finishLoad:unavailable(status) completion:completion group:group generation:generation]; return;
            }
            @try {
                NETransparentProxyNetworkSettings *settings = nil;
                if (rules.count) {
                    settings = [[NETransparentProxyNetworkSettings alloc] initWithTunnelRemoteAddress:@"127.0.0.1"];
                    settings.includedNetworkRules = rules; settings.excludedNetworkRules = @[];
                }
                NSArray<NSDictionary *> *old;
                @synchronized (self) { old = self.routing; if (!self.stopped) self.routing = rows; }
                [self setTunnelNetworkSettings:settings completionHandler:^(NSError *error) {
                    // The settings API may invoke this after the outer @try has
                    // returned. This callback owns its own finalization guard.
                    @try {
                        BOOL stopped; @synchronized (self) { stopped = self.stopped; if (error && !stopped) self.routing = old; }
                        if (stopped || (error && initial)) {
                            if (initial) request_stop();
                            [self setTunnelNetworkSettings:nil completionHandler:^(NSError *clearError) {
                                @try {
                                    (void)clearError; @synchronized (self) { self.routing = nil; }
                                } @catch (NSException *exception) { (void)exception; request_stop(); }
                                @finally {
                                    [self finishLoad:unavailable(stopped ? 3 : 21) completion:completion group:group generation:generation];
                                }
                            }];
                        } else {
                            if (!error && initial) [self startRefresh];
                            [self finishLoad:error ? unavailable(21) : nil completion:completion group:group generation:generation];
                        }
                    } @catch (NSException *exception) {
                        (void)exception; request_stop();
                        [self finishLoad:unavailable(22) completion:completion group:group generation:generation];
                    }
                }];
            } @catch (NSException *exception) {
                (void)exception; if (initial) request_stop();
                [self finishLoad:unavailable(22) completion:completion group:group generation:generation];
            }
        }
    });
}
- (void)startProxyWithOptions:(NSDictionary<NSString *,id> *)options completionHandler:(void (^)(NSError *))completionHandler {
    (void)options;
    if (![self beginAdmission]) { completionHandler(unavailable(3)); return; }
    @try {
    if (atomic_exchange_explicit(&attempted, true, memory_order_acq_rel)) { completionHandler(unavailable(23)); return; }
    NSObject *completionGate = [NSObject new]; __block BOOL completed = NO;
    void (^complete)(NSError *) = ^(NSError *error) {
        @synchronized (completionGate) { if (completed) return; completed = YES; }
        completionHandler(error);
    };
    @try {
        @synchronized (self) {
            if (!self.stopped) {
                self.flowGroup = dispatch_group_create(); self.flows = [NSMutableDictionary dictionary]; self.queryGroup = dispatch_group_create();
            }
        }
        [self loadRouting:YES completion:complete];
    } @catch (NSException *exception) { (void)exception; request_stop(); complete(unavailable(2)); }
    } @finally { [self finishAdmission]; }
}
- (void)cleanupFlow:(MLVBlockedFlow *)record key:(NSNumber *)key group:(dispatch_group_t)group {
                    BOOL removed = NO, released = NO;
                    @try { [record close:flow_error(2)]; } @catch (NSException *exception) { (void)exception; }
                    @try {
                        @synchronized (self) {
                            if (self.flows[key] == record) [self.flows removeObjectForKey:key];
                            removed = self.flows[key] != record;
                        }
                    } @catch (NSException *exception) { (void)exception; }
                    @try { released = [record releaseClosedFlow]; } @catch (NSException *exception) { (void)exception; }
                    // No slot refund before native ownership is actually gone.
                    // An uncertain cleanup burns capacity and closes admission.
                    if (removed && released) release_flow(record.ticket); else request_stop();
                    dispatch_group_leave(group);
}
- (BOOL)admitFlow:(NEAppProxyFlow *)flow endpoint:(nw_endpoint_t)endpoint ticket:(uint64_t)ticket transport:(uint32_t)transport ownership:(uint8_t *)ownership {
    BOOL enteredGroup = NO, inserted = NO, dispatched = NO, covered = NO, hashMatched = NO, directClosed = NO;
    dispatch_group_t group = nil;
    MLVBlockedFlow *record = nil;
    NSNumber *key = nil;
    @try {
        NSArray<NSDictionary *> *routing;
        @synchronized (self) { routing = self.stopped ? nil : self.routing; }
        if (!routing.count) return NO;
        NSData *payload = nil;
        @try {
            NSData *hash = [flow.metaData.sourceAppUniqueIdentifier copy];
            if (hash.length == 20) for (NSDictionary *row in routing) if ([row[@"hash"] isEqualToData:hash]) { hashMatched = YES; break; }
            if (hashMatched) {
                payload = flow_metadata(flow, endpoint);
                if (payload) {
                    const uint8_t *bytes = payload.bytes;
                    NSString *name = bytes[71] ? [[NSString alloc] initWithBytes:bytes+72 length:bytes[71] encoding:NSASCIIStringEncoding] : nil;
                    if (name) {
                        for (NSDictionary *row in routing) if ([row[@"hash"] isEqualToData:hash] && [row[@"host"] isEqualToString:name]) { covered = YES; break; }
                    } else covered = YES;
                } else covered = YES;
            }
        } @catch (NSException *exception) { (void)exception; covered = hashMatched; payload = nil; }
        if (!covered) return NO;
        record = [[MLVBlockedFlow alloc] initWithFlow:flow ticket:ticket];
        if (!record) { close_flow(flow, flow_error(2)); directClosed = YES; return YES; }
        transport = [record transport:transport];
        if (!payload || !ticket) { [record close:flow_error(2)]; return YES; }
        key = @(ticket);
        @synchronized (self) {
            if (!self.stopped) {
                group = self.flowGroup; dispatch_group_enter(group); enteredGroup = YES;
                inserted = YES; self.flows[key] = record;
            }
        }
        if (!enteredGroup) { [record close:flow_error(3)]; return YES; }
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool {
                uint32_t status = 2;
                @try {
                    status = decide_flow(record.ticket, payload.bytes, payload.length, transport);
                    @synchronized (self) { if (self.stopped) status = 3; }
                    if (status == 4 && (transport & 0xff) == 1) {
                        if ([record startRelay:^{ [self cleanupFlow:record key:key group:group]; }]) return;
                    }
                    [record close:flow_error(status == 1 || status == 3 ? status : 2)];
                } @catch (NSException *exception) { (void)exception; @try { [record close:flow_error(2)]; } @catch (NSException *inner) { (void)inner; request_stop(); } }
                @finally {
                    if (![record finishRelayStarter]) [self cleanupFlow:record key:key group:group];
                }
            }
        });
        dispatched = YES; *ownership = 1; // The block owns ticket/group/record now.
        return YES;
    } @catch (NSException *exception) {
        (void)exception;
        if (covered || hashMatched) {
            @try {
                if (record) [record close:flow_error(2)];
                else { close_flow(flow, flow_error(2)); directClosed = YES; }
            } @catch (NSException *inner) { (void)inner; }
            return YES;
        }
        return NO;
    } @finally {
        if (!dispatched) {
            BOOL cleaned = YES;
            @try {
                if (inserted) @synchronized (self) {
                    if (self.flows[key] == record) [self.flows removeObjectForKey:key];
                    if (self.flows[key] == record) cleaned = NO;
                }
            } @catch (NSException *exception) { (void)exception; cleaned = NO; }
            @try {
                if (record ? ![record releaseClosedFlow] : ((covered || hashMatched) && !directClosed)) cleaned = NO;
            } @catch (NSException *exception) { (void)exception; cleaned = NO; }
            if (!cleaned) { *ownership = 2; request_stop(); } // Preserve uncertain custody.
            if (enteredGroup) dispatch_group_leave(group);
        }
    }
}
- (BOOL)rejectKnownFlow:(NEAppProxyFlow *)flow ownership:(uint8_t *)ownership {
    @try {
        NSArray<NSDictionary *> *routing;
        @synchronized (self) { routing = self.stopped ? nil : self.routing; }
        NSData *hash = [flow.metaData.sourceAppUniqueIdentifier copy];
        if (hash.length == 20) for (NSDictionary *row in routing) if ([row[@"hash"] isEqualToData:hash]) {
            @try { close_flow(flow, flow_error(2)); }
            @catch (NSException *exception) { (void)exception; *ownership = 2; request_stop(); }
            return YES;
        }
    } @catch (NSException *exception) { (void)exception; }
    return NO;
}
- (BOOL)handleNewFlow:(NEAppProxyFlow *)flow {
    if (![self beginAdmission]) return [self rejectFailedAdmission:flow];
    uint64_t ticket = 0; uint8_t ownership = 0;
    @try {
        ticket = prepare_flow(); // Before any endpoint, audit or metadata read.
        if (![flow isKindOfClass:[NEAppProxyTCPFlow class]]) return NO;
        return [self admitFlow:flow endpoint:((NEAppProxyTCPFlow *)flow).remoteFlowEndpoint ticket:ticket transport:1 ownership:&ownership];
    } @catch (NSException *exception) { (void)exception; return [self rejectKnownFlow:flow ownership:&ownership]; }
    @finally { @try { if (ownership == 0) release_flow(ticket); } @finally { [self finishAdmission]; } }
}
- (BOOL)handleNewUDPFlow:(NEAppProxyUDPFlow *)flow initialRemoteFlowEndpoint:(nw_endpoint_t)endpoint {
    if (![self beginAdmission]) return [self rejectFailedAdmission:flow];
    uint64_t ticket = 0; uint8_t ownership = 0;
    @try { ticket = prepare_flow(); return [self admitFlow:flow endpoint:endpoint ticket:ticket transport:2 ownership:&ownership]; }
    @catch (NSException *exception) { (void)exception; return [self rejectKnownFlow:flow ownership:&ownership]; }
    @finally { @try { if (ownership == 0) release_flow(ticket); } @finally { [self finishAdmission]; } }
}
- (void)stopProxyWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completionHandler {
    (void)reason;
    dispatch_group_t query, flows; NSArray<MLVBlockedFlow *> *records;
    @synchronized (self) {
        // A duplicate stop cannot replace the original callback's drain waiter.
        if (!mlv_provider_callback_close(&_admissions)) { request_stop(); return; }
        self.stopped = YES; self.routing = nil; query = self.queryGroup; flows = self.flowGroup; records = self.flows.allValues;
        if (self.refreshTimer) { dispatch_source_cancel(self.refreshTimer); self.refreshTimer = nil; }
    }
    request_stop();
    for (MLVBlockedFlow *record in records) @try { [record close:flow_error(3)]; } @catch (NSException *exception) { (void)exception; }
    NSObject *completionGate = [NSObject new]; __block BOOL completed = NO;
    void (^complete)(void) = ^{
        @synchronized (completionGate) { if (completed) return; completed = YES; }
        completionHandler();
    };
    void (^clear)(void) = ^{
        @try {
            [self setTunnelNetworkSettings:nil completionHandler:^(NSError *error) { (void)error; complete(); }];
        } @catch (NSException *exception) { (void)exception; request_stop(); complete(); }
    };
    void (^drainFlows)(void) = ^{ if (flows) dispatch_group_notify(flows, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), clear); else clear(); };
    void (^drainQueries)(void) = ^{ if (query) dispatch_group_notify(query, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), drainFlows); else drainFlows(); };
    void (^after)(void) = nil;
    @synchronized (self) {
        self.afterAdmissions = drainQueries;
        if (mlv_provider_callback_claim(&_admissions)) { after = self.afterAdmissions; self.afterAdmissions = nil; }
    }
    if (after) after();
}
@end

int mlv_network_provider_run_v4(uint32_t (*prepare)(void), uint32_t (*query)(void), void (*stop)(void),
    uint32_t (*count)(void), size_t (*route)(uint32_t,uint8_t *,uint8_t *,size_t), uint64_t (*begin)(void),
    uint32_t (*decide)(uint64_t,const uint8_t *,size_t,uint32_t), void (*release)(uint64_t),
    uint32_t (*alive)(uint64_t), void (*cancel)(uint64_t), ssize_t (*read)(uint64_t,uint8_t *,size_t),
    uint32_t (*write)(uint64_t,const uint8_t *,size_t), uint32_t (*finish)(uint64_t),
    uint32_t (*next)(uint64_t,uint8_t *,size_t,size_t *), uint32_t (*complete)(uint64_t,const uint8_t *,size_t), uint32_t (*up_alive)(uint64_t,uint32_t)) {
    if (getuid() != 0 || geteuid() != 0 || !prepare || !query || !stop || !count || !route || !begin || !decide || !release || !alive || !cancel || !read || !write || !finish || !next || !complete || !up_alive ||
        atomic_exchange_explicit(&entered, true, memory_order_acq_rel)) return -1;
    prepare_query = prepare; query_scope = query; request_stop = stop; route_count = count; route_at = route;
    prepare_flow = begin; decide_flow = decide; release_flow = release;
    flow_alive = alive; cancel_flow = cancel; read_flow = read; write_flow = write; finish_input = finish;
    upstream_next = next; upstream_complete = complete; upstream_alive = up_alive;
    @autoreleasepool {
        @try { [NEProvider startSystemExtensionMode]; dispatch_main(); }
        @catch (NSException *exception) { (void)exception; stop(); }
    }
    return -1;
}
