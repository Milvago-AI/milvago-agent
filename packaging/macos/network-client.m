#import "network-client.h"
#import <Security/Security.h>
#include "identity.h"
#include <bsm/libbsm.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <servers/bootstrap.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>

#ifndef MILVAGO_ACTIVATION_TEAM
#define MILVAGO_ACTIVATION_TEAM ""
#define MILVAGO_ACTIVATION_RELEASE ""
#define MILVAGO_ACTIVATION_EDITION ""
#endif

static atomic_bool faulted = false, busy = false;
static atomic_uint sequence = 0;
static MLVNetworkClock sample(void) {
    mach_timebase_info_data_t base; struct timespec wall;
    if (mach_timebase_info(&base) != KERN_SUCCESS || !base.denom || clock_gettime(CLOCK_REALTIME, &wall)
        || wall.tv_sec <= 0 || wall.tv_nsec < 0 || wall.tv_nsec >= 1000000000) return (MLVNetworkClock){0};
    __uint128_t continuous = (__uint128_t)mach_continuous_time() * base.numer / base.denom;
    __uint128_t mono = (__uint128_t)mach_absolute_time() * base.numer / base.denom;
    __uint128_t utc = (__uint128_t)wall.tv_sec * 1000 + wall.tv_nsec / 1000000;
    if (continuous > UINT64_MAX || mono > UINT64_MAX || utc > INT64_MAX) return (MLVNetworkClock){0};
    return (MLVNetworkClock){(uint64_t)continuous, (uint64_t)mono, (uint64_t)utc};
}
@interface MLVNetworkExchange : NSObject {
@public atomic_bool canceled, attempted;
    BOOL delivered; // Main queue only.
    MLVNetworkClock before;
}
@end
@implementation MLVNetworkExchange
- (instancetype)init {
    if ((self = [super init])) { atomic_init(&canceled, false); atomic_init(&attempted, false); before = sample(); }
    return self;
}
@end
static BOOL fresh(MLVNetworkExchange *context) {
    return !atomic_load(&faulted) && !atomic_load(&context->canceled)
        && mlv_network_exchange_live(context->before, sample());
}
static uint32_t wait_ms(MLVNetworkExchange *context) {
    MLVNetworkClock now = sample();
    if (atomic_load(&faulted) || atomic_load(&context->canceled) || !mlv_network_exchange_live(context->before, now)) return 0;
    uint64_t left = 5000000000ULL - (now.continuous_ns - context->before.continuous_ns);
    uint64_t other = 5000000000ULL - (now.monotonic_ns - context->before.monotonic_ns);
    if (other < left) left = other;
    other = (5000 - (now.utc_ms - context->before.utc_ms)) * 1000000;
    if (other < left) left = other;
    return (uint32_t)(left / 1000000 ? left / 1000000 : 1);
}
@interface MLVNetworkReceipt ()
- (instancetype)initVerified:(MLVNetworkReply)reply before:(MLVNetworkClock)before;
@end
@implementation MLVNetworkReceipt { MLVNetworkReply _reply; MLVNetworkClock _before; atomic_bool _retired; }
- (instancetype)initVerified:(MLVNetworkReply)reply before:(MLVNetworkClock)before {
    if ((self = [super init])) { _reply = reply; _before = before; atomic_init(&_retired, false); }
    return self;
}
- (NSUUID *)ticket { return [[NSUUID alloc] initWithUUIDBytes:_reply.ticket]; }
- (NSUUID *)boot { return [[NSUUID alloc] initWithUUIDBytes:_reply.boot]; }
- (MLVNetworkOperation)operation { return _reply.operation; }
- (MLVNetworkOutcome)outcome { return _reply.outcome; }
- (BOOL)permits:(MLVNetworkOperation)operation {
    if (atomic_load(&_retired)) return NO;
    BOOL allowed = !atomic_load(&faulted) && operation == _reply.operation
        && mlv_network_permission_live(&_reply, _before, sample());
    if (!allowed) atomic_store(&_retired, true);
    return allowed;
}
@end

// The selected expectation is part of THIS running, sealed executable. The
// external artifact inspector still compares candidates to independent inputs.
static NSData *own_pins(void) {
    unsigned long size = 0;
    const uint8_t *raw = getsectiondata(&_mh_execute_header, "__TEXT", "__mlv_rpins", &size);
    if (!raw || size != 128) return nil;
    uint8_t frame[128], canonical[128]; memcpy(frame, raw, 128);
    mlv_identity_expected expected = {0}; expected.profile = 6; expected.count = 1;
#if defined(__arm64__)
    expected.cpus[0] = 0x100000c;
#elif defined(__x86_64__)
    expected.cpus[0] = 0x1000007;
#else
    return nil;
#endif
    NSString *edition = @MILVAGO_ACTIVATION_EDITION;
    if (![edition isEqual:@"community"] && ![edition isEqual:@"commercial"]) return nil;
    expected.edition = [edition isEqual:@"commercial"] ? 1 : 0;
    if (strlen(MILVAGO_ACTIVATION_TEAM) != 10 || strlen(MILVAGO_ACTIVATION_RELEASE) >= sizeof(expected.release)) return nil;
    memcpy(expected.team, MILVAGO_ACTIVATION_TEAM, 10);
    memcpy(expected.release, MILVAGO_ACTIVATION_RELEASE, strlen(MILVAGO_ACTIVATION_RELEASE));
    memcpy(expected.binary, "milvago-safari-app", 18);
    const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32; i++) { expected.source[2*i] = hex[frame[60+i] >> 4]; expected.source[2*i+1] = hex[frame[60+i] & 15]; }
    if (!mlv_application_agent_pin_bytes(&expected, frame + 92, canonical) || memcmp(frame, canonical, 128)) return nil;
    return [NSData dataWithBytes:frame length:128];
}
static BOOL root_code(const uint32_t words[8], NSData *pins, MLVNetworkExchange *context) {
    audit_token_t audit; memcpy(&audit, words, sizeof(audit));
    if (!fresh(context) || audit_token_to_euid(audit) != 0 || audit_token_to_pid(audit) <= 0 || pins.length != 128) return NO;
    const uint8_t *frame = pins.bytes;
    NSString *team = [[NSString alloc] initWithBytes:frame + 24 length:10 encoding:NSASCIIStringEncoding];
    NSString *identifier = [@"ai.milvago." stringByAppendingFormat:@"%@.agent", @MILVAGO_ACTIVATION_EDITION];
    NSString *text = [NSString stringWithFormat:@"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"%@\" and identifier \"%@\"", team, identifier];
    SecRequirementRef requirement = NULL; SecCodeRef code = NULL; CFDictionaryRef info = NULL; BOOL ok = NO;
    @try {
        if (SecRequirementCreateWithString((__bridge CFStringRef)text, 0, &requirement) != errSecSuccess || !requirement) return NO;
        NSDictionary *attributes = @{(__bridge NSString *)kSecGuestAttributeAudit: [NSData dataWithBytes:&audit length:sizeof(audit)]};
        if (!fresh(context) || SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes, 0, &code) != errSecSuccess || !code
            || !fresh(context) || SecCodeCheckValidity(code, 0, requirement) != errSecSuccess
            || !fresh(context) || SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) != errSecSuccess || !info
            || CFGetTypeID(info) != CFDictionaryGetTypeID()) return NO;
        CFTypeRef flags = CFDictionaryGetValue(info, kSecCodeInfoFlags), hash = CFDictionaryGetValue(info, kSecCodeInfoUnique);
        int64_t bits = 0;
        if (!flags || CFGetTypeID(flags) != CFNumberGetTypeID() || !CFNumberGetValue(flags, kCFNumberSInt64Type, &bits)
            || bits < 0 || bits > UINT32_MAX || (bits & 0x12000) != 0x12000 || (bits & 2)
            || !hash || CFGetTypeID(hash) != CFDataGetTypeID() || CFDataGetLength(hash) != 20
            || !CFDataGetBytePtr(hash) || memcmp(CFDataGetBytePtr(hash), frame + 92, 20)) return NO;
        CFTypeRef entitlements = CFDictionaryGetValue(info, kSecCodeInfoEntitlementsDict);
        if (!entitlements) { if (CFDictionaryContainsKey(info, kSecCodeInfoEntitlements)) return NO; }
        else {
            if (CFGetTypeID(entitlements) != CFDictionaryGetTypeID()) return NO;
            for (NSString *key in @[@"get-task-allow", @"com.apple.security.get-task-allow", @"com.apple.security.cs.disable-library-validation",
                @"com.apple.security.cs.allow-dyld-environment-variables", @"com.apple.security.cs.allow-jit",
                @"com.apple.security.cs.allow-unsigned-executable-memory", @"com.apple.security.cs.disable-executable-page-protection"]) {
                CFTypeRef value = CFDictionaryGetValue(entitlements, (__bridge CFStringRef)key);
                if (value && (CFGetTypeID(value) != CFBooleanGetTypeID() || value != kCFBooleanFalse)) return NO;
            }
        }
        ok = fresh(context) && SecCodeCheckValidity(code, 0, requirement) == errSecSuccess && fresh(context);
    } @finally { if (info) CFRelease(info); if (code) CFRelease(code); if (requirement) CFRelease(requirement); }
    return ok;
}
static void drop_send(mach_port_t *owner) {
    mach_port_t name = *owner; *owner = MACH_PORT_NULL;
    if (name && mach_port_deallocate(mach_task_self(), name) != KERN_SUCCESS) atomic_store(&faulted, true);
}
static void drop_receive(mach_port_t *owner) {
    mach_port_t name = *owner; *owner = MACH_PORT_NULL;
    if (name && mach_port_mod_refs(mach_task_self(), name, MACH_PORT_RIGHT_RECEIVE, -1) != KERN_SUCCESS) atomic_store(&faulted, true);
}
static BOOL reply_port(mach_port_t *receive, mach_port_t *once) {
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, receive) != KERN_SUCCESS) return NO;
    mach_port_limits_t limits = {1}; mach_msg_type_name_t kind = 0;
    if (mach_port_set_attributes(mach_task_self(), *receive, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&limits, MACH_PORT_LIMITS_INFO_COUNT) != KERN_SUCCESS) return NO;
    if (mach_port_extract_right(mach_task_self(), *receive, MACH_MSG_TYPE_MAKE_SEND_ONCE, once, &kind) != KERN_SUCCESS) return NO;
    if (kind != MACH_MSG_TYPE_PORT_SEND_ONCE || !MACH_PORT_VALID(*once)) { *once = 0; atomic_store(&faulted, true); return NO; }
    return YES;
}
static BOOL send_owned(mach_port_t *destination, mach_port_t *once, uint32_t id, MLVNetworkExchange *context) {
    uint32_t timeout = wait_ms(context); if (!timeout) return NO;
    mach_msg_header_t header = {0}; header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND, *once ? MACH_MSG_TYPE_MOVE_SEND_ONCE : 0);
    header.msgh_size = sizeof(header); header.msgh_remote_port = *destination; header.msgh_local_port = *once; header.msgh_id = (mach_msg_id_t)id;
    mach_msg_return_t result = mach_msg(&header, MACH_SEND_MSG | MACH_SEND_TIMEOUT | MACH_SEND_INTERRUPT, sizeof(header), 0, 0, timeout, 0);
    if (result == MACH_MSG_SUCCESS) { *destination = 0; *once = 0; }
    else if (result == MACH_SEND_INVALID_DEST || result == MACH_SEND_TIMED_OUT || result == MACH_SEND_INTERRUPTED) {
        *destination = header.msgh_remote_port; *once = header.msgh_local_port;
    } else {
        // The kernel may have consumed these names. Never deallocate/retry a
        // name that another thread could already have reused.
        *destination = 0; *once = 0; atomic_store(&faulted, true);
    }
    return result == MACH_MSG_SUCCESS && fresh(context);
}
static BOOL receive_words(mach_port_t port, uint32_t *words, size_t count, MLVNetworkExchange *context) {
    uint32_t timeout = wait_ms(context); if (!timeout) return NO;
    memset(words, 0, count * 4);
    mach_msg_return_t result = mach_msg((mach_msg_header_t *)words, MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_INTERRUPT
        | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0, (mach_msg_size_t)(count * 4), port, timeout, 0);
    return result == MACH_MSG_SUCCESS;
}
static MLVNetworkReceipt *native_exchange(MLVNetworkAction action, NSUUID *ticket, MLVNetworkExchange *context) {
    uint8_t uuid[16] = {0}; if (ticket) [ticket getUUIDBytes:uuid];
    uint32_t request[8]; if (!mlv_network_request(action, uuid, request) || !fresh(context)) return nil;
    NSData *pins = own_pins(); if (!pins) return nil;
    unsigned previous = atomic_fetch_add(&sequence, 1);
    if (previous >= INT32_MAX) { atomic_store(&faulted, true); return nil; }
    uint32_t id = previous + 1;
    mach_port_t bootstrap = 0, destination = 0, inbox = 0, once = 0, private = 0;
    uint32_t grant[19], response[35], audit[8], final_audit[8];
    BOOL received_grant = NO, received_response = NO;
    MLVNetworkReceipt *receipt = nil;
    @try {
        NSString *name = [NSString stringWithFormat:@"%s.ai.milvago.%s.network-lifecycle", MILVAGO_ACTIVATION_TEAM, MILVAGO_ACTIVATION_EDITION];
        if (task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bootstrap) != KERN_SUCCESS || !MACH_PORT_VALID(bootstrap)
            || !fresh(context) || bootstrap_look_up(bootstrap, name.UTF8String, &destination) != KERN_SUCCESS
            || !MACH_PORT_VALID(destination) || !fresh(context) || !reply_port(&inbox, &once)
            || !send_owned(&destination, &once, id, context)) return nil;
        received_grant = receive_words(inbox, grant, 19, context);
        if (!received_grant || !fresh(context) || !mlv_network_grant_envelope(grant, 19, inbox, id, audit)
            || !root_code(audit, pins, context)) return nil;
        private = grant[2]; grant[2] = 0; grant[0] &= ~0x1fU;
        drop_receive(&inbox);
        for (unsigned i = 0; i < 8; i++) {
            mach_msg_type_name_t kind = 0;
            if (!fresh(context) || mach_port_extract_right(mach_task_self(), private, MACH_MSG_TYPE_COPY_SEND, &destination, &kind) != KERN_SUCCESS) return nil;
            if (kind != MACH_MSG_TYPE_PORT_SEND || !MACH_PORT_VALID(destination)) { destination = 0; atomic_store(&faulted, true); return nil; }
            if (!send_owned(&destination, &once, request[i], context)) return nil;
        }
        if (!fresh(context) || !reply_port(&inbox, &once)) return nil;
        // Even a lost commit reply can leave a durable Root Pending record.
        atomic_store(&context->attempted, true);
        if (!send_owned(&private, &once, id, context)) return nil;
        received_response = receive_words(inbox, response, 35, context);
        MLVNetworkReply parsed;
        if (!received_response || !fresh(context) || !mlv_network_response_envelope(response, 35, inbox, id, final_audit)
            || memcmp(audit, final_audit, 32) || !root_code(final_audit, pins, context)
            || !mlv_network_reply(action, uuid, response + 6, &parsed) || !fresh(context)) return nil;
        receipt = [[MLVNetworkReceipt alloc] initVerified:parsed before:context->before];
        if ((action == MLVNetworkActivate || action == MLVNetworkRetire || action == MLVNetworkValidate)
            && ![receipt permits:parsed.operation]) return nil;
    } @finally {
        if (received_grant) mach_msg_destroy((mach_msg_header_t *)grant);
        if (received_response) mach_msg_destroy((mach_msg_header_t *)response);
        drop_send(&bootstrap); drop_send(&destination); drop_send(&once); drop_send(&private); drop_receive(&inbox);
    }
    return atomic_load(&faulted) ? nil : receipt;
}
@implementation MLVNetworkClient { dispatch_queue_t _queue; }
- (instancetype)init {
    if ((self = [super init])) _queue = dispatch_queue_create("ai.milvago.network-lifecycle.client", DISPATCH_QUEUE_SERIAL);
    return self;
}
- (void)exchange:(MLVNetworkAction)action ticket:(NSUUID *)ticket completion:(void (^)(MLVNetworkReceipt *, BOOL))completion {
    if (!NSThread.isMainThread) { dispatch_async(dispatch_get_main_queue(), ^{ completion(nil, YES); }); return; }
    if (atomic_load(&faulted) || atomic_exchange(&busy, true)) { completion(nil, YES); return; }
    MLVNetworkExchange *context = [MLVNetworkExchange new];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5LL * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (context->delivered) return;
        context->delivered = YES; atomic_store(&context->canceled, true); atomic_store(&faulted, true);
        completion(nil, YES);
    });
    dispatch_async(_queue, ^{
        @autoreleasepool {
            MLVNetworkReceipt *receipt = nil;
            @try { receipt = native_exchange(action, ticket, context); }
            @catch (NSException *exception) { (void)exception; atomic_store(&faulted, true); }
            dispatch_async(dispatch_get_main_queue(), ^{
                atomic_store(&busy, false);
                if (context->delivered) return;
                context->delivered = YES;
                MLVNetworkReceipt *delivered = receipt;
                if (!fresh(context)) { atomic_store(&faulted, true); delivered = nil; }
                completion(delivered, atomic_load(&faulted) || (!delivered && atomic_load(&context->attempted)));
            });
        }
    });
}
@end
