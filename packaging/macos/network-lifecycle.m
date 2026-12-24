#import "network-lifecycle.h"
#import "network-client.h"
#import <NetworkExtension/NetworkExtension.h>
@implementation MLVNetworkLifecycle {
    MLVNetworkLifecycleState _state;
    MLVNetworkClient *_client;
    MLVNetworkReceipt *_receipt;
    NSUUID *_rootTicket, *_rootBoot;
    BOOL _rpcPending;
}
- (instancetype)init {
    if ((self = [super init])) _client = [MLVNetworkClient new];
    return self;
}
- (BOOL)available { return NSThread.isMainThread && mlv_network_available(&_state); }
- (uint64_t)acquire:(MLVNetworkOperation)operation {
    return NSThread.isMainThread ? mlv_network_acquire(&_state, operation) : 0;
}
- (BOOL)owns:(MLVNetworkOperation)operation ticket:(uint64_t)ticket {
    return NSThread.isMainThread && mlv_network_owns(&_state, operation, ticket);
}
- (BOOL)release:(MLVNetworkOperation)operation ticket:(uint64_t)ticket {
    // Only a local reservation that has never reached Root can use this path.
    return NSThread.isMainThread && !_rpcPending && !_rootTicket && !_receipt
        && mlv_network_release(&_state, operation, ticket);
}
- (BOOL)permits:(MLVNetworkOperation)operation ticket:(uint64_t)ticket {
    return [self owns:operation ticket:ticket] && !_rpcPending && _rootTicket && _rootBoot
        && [_receipt.ticket isEqual:_rootTicket] && [_receipt.boot isEqual:_rootBoot] && [_receipt permits:operation];
}
- (void)authorize:(MLVNetworkOperation)operation ticket:(uint64_t)ticket completion:(void (^)(BOOL))completion {
    if (![self owns:operation ticket:ticket] || _rpcPending || _rootTicket || _receipt) { completion(NO); return; }
    _rpcPending = YES;
    MLVNetworkAction action = operation == MLVNetworkActivation ? MLVNetworkActivate : MLVNetworkRetire;
    [_client exchange:action ticket:nil completion:^(MLVNetworkReceipt *receipt, BOOL uncertain) {
        self->_rpcPending = NO;
        if (![self owns:operation ticket:ticket]) { completion(NO); return; }
        if (receipt && receipt.operation == operation && receipt.outcome == MLVNetworkGranted) {
            self->_rootTicket = receipt.ticket; self->_rootBoot = receipt.boot; self->_receipt = receipt;
            if (![self permits:operation ticket:ticket]) [self quarantine:operation ticket:ticket];
        } else if (uncertain || receipt) [self quarantine:operation ticket:ticket];
        completion([self permits:operation ticket:ticket]);
    }];
}
- (void)validate:(MLVNetworkOperation)operation ticket:(uint64_t)ticket completion:(void (^)(BOOL))completion {
    if (![self owns:operation ticket:ticket] || _rpcPending || !_rootTicket || !_rootBoot) { completion(NO); return; }
    _receipt = nil; _rpcPending = YES;
    NSUUID *root = _rootTicket, *boot = _rootBoot;
    [_client exchange:MLVNetworkValidate ticket:root completion:^(MLVNetworkReceipt *receipt, BOOL uncertain) {
        (void)uncertain; self->_rpcPending = NO;
        if (![self owns:operation ticket:ticket]) { completion(NO); return; }
        if (!receipt || receipt.operation != operation || receipt.outcome != MLVNetworkValidated
            || ![receipt.ticket isEqual:root] || ![receipt.boot isEqual:boot]) {
            [self quarantine:operation ticket:ticket]; completion(NO); return;
        }
        self->_receipt = receipt;
        if (![self permits:operation ticket:ticket]) [self quarantine:operation ticket:ticket];
        completion([self permits:operation ticket:ticket]);
    }];
}
- (void)settleObservedRetirement:(uint64_t)ticket completion:(void (^)(BOOL))completion {
    [self settle:MLVNetworkRetirement ticket:ticket observed:YES completion:completion];
}
- (void)settle:(MLVNetworkOperation)operation ticket:(uint64_t)ticket completion:(void (^)(BOOL))completion {
    [self settle:operation ticket:ticket observed:NO completion:completion];
}
- (void)settle:(MLVNetworkOperation)operation ticket:(uint64_t)ticket observed:(BOOL)observed completion:(void (^)(BOOL))completion {
    if (![self owns:operation ticket:ticket] || _rpcPending) { completion(NO); return; }
    if (observed && operation != MLVNetworkRetirement) { completion(NO); return; }
    if (!_rootTicket) { completion(!observed && [self release:operation ticket:ticket]); return; }
    _receipt = nil; _rpcPending = YES;
    NSUUID *root = _rootTicket, *boot = _rootBoot;
    [_client exchange:observed ? MLVNetworkObserveRetirement : MLVNetworkSettle ticket:root completion:^(MLVNetworkReceipt *receipt, BOOL uncertain) {
        (void)uncertain; self->_rpcPending = NO;
        if (![self owns:operation ticket:ticket]) { completion(NO); return; }
        if (!receipt || receipt.operation != operation || receipt.outcome != MLVNetworkSettled
            || ![receipt.ticket isEqual:root] || ![receipt.boot isEqual:boot]) {
            [self quarantine:operation ticket:ticket]; completion(NO); return;
        }
        self->_rootTicket = nil; self->_rootBoot = nil;
        completion(mlv_network_release(&self->_state, operation, ticket));
    }];
}
- (void)quarantine:(MLVNetworkOperation)operation ticket:(uint64_t)ticket {
    if (NSThread.isMainThread && mlv_network_quarantine(&_state, operation, ticket)) _receipt = nil;
}
@end

BOOL mlv_network_configuration_recognized(NETransparentProxyManager *manager, NSString *identifier) {
    if (!identifier || ![manager isKindOfClass:NETransparentProxyManager.class]
        || ![manager.protocolConfiguration isKindOfClass:NETunnelProviderProtocol.class]) return NO;
    NETunnelProviderProtocol *protocol = (NETunnelProviderProtocol *)manager.protocolConfiguration;
    // loadAll only exposes configurations associated with this signed app. The
    // marker narrows our schema and never serves as an identity credential.
    return [protocol.providerBundleIdentifier isEqual:identifier]
        && [protocol.providerConfiguration isEqual:@{@"MilvagoOwner":identifier}]
        && [protocol.serverAddress isEqual:@"Milvago"] && [manager.localizedDescription isEqual:@"Milvago"]
        && !manager.isOnDemandEnabled && !manager.onDemandRules.count && !protocol.username
        && !protocol.passwordReference && !protocol.identityReference && !protocol.identityData
        && !protocol.identityDataPassword && !protocol.proxySettings && !protocol.includeAllNetworks && !protocol.enforceRoutes;
}
