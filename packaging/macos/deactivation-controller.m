#import "deactivation-controller.h"
#import "deactivation-state.h"
#import "activation-identity.h"
#import "network-lifecycle.h"
#import <NetworkExtension/NetworkExtension.h>
#import <SystemExtensions/SystemExtensions.h>

@interface MLVDeactivationController () <OSSystemExtensionRequestDelegate>
@end
@implementation MLVDeactivationController {
    MLVDeactivationState _state;
    MLVNetworkLifecycle *_lifecycle;
    uint64_t _lease;
    MLVActivationIdentity *_identity;
    OSSystemExtensionRequest *_request;
    NETransparentProxyManager *_manager;
    NEVPNConnection *_connection;
    id _observer;
    BOOL _checking, _preferences, _submissionUncertain, _authorizing, _settling;
    unsigned _query;
}
- (instancetype)initWithLifecycle:(MLVNetworkLifecycle *)lifecycle {
    if (!lifecycle) return nil;
    if ((self = [super init])) _lifecycle = lifecycle;
    return self;
}
- (void)dealloc {
    if (_observer) [NSNotificationCenter.defaultCenter removeObserver:_observer];
    if (_lease) [_lifecycle quarantine:MLVNetworkRetirement ticket:_lease];
}
- (NSString *)statusKey {
    static NSString * const keys[] = {@"networkRetireIdle", @"networkRetireChecking", @"networkRetireChecking",
        @"networkRetireChecking", @"networkRetireStopping", @"networkRetireRemoving", @"networkRetireChecking",
        @"networkRetireRemoving", @"networkRetireApproval", @"networkRetireChecking",
        @"networkRetireChecking", @"networkRetireRemoved",
        @"networkRetireReboot", @"networkRetireInvalid", @"networkRetireReconcile"};
    _Static_assert(sizeof(keys) / sizeof(keys[0]) == MLVDeactivationStageCount, "retirement status keys");
    // A local observation cannot confirm the authenticated Root acknowledgement.
    if (_state.stage == MLVDeactivationRemoved && _lease)
        return _settling ? @"networkRetireChecking" : @"networkRetireReconcile";
    return _state.stage >= 0 && _state.stage < MLVDeactivationStageCount ? keys[_state.stage] : @"networkRetireReconcile";
}
- (BOOL)hasBegun { return _state.generation != 0; }
- (BOOL)mayBegin {
    return _lifecycle.available && !_checking && !_preferences && !_request && !_submissionUncertain
        && _state.generation != UINT64_MAX && (_state.stage == MLVDeactivationIdle || _state.stage == MLVDeactivationFailed);
}
- (void)notify {
    if (_lease) {
        if (_submissionUncertain || _state.stage == MLVDeactivationReconcile || _state.stage == MLVDeactivationReboot) {
            [_lifecycle quarantine:MLVNetworkRetirement ticket:_lease];
        } else if (!_checking && !_preferences && !_request && !_authorizing && !_settling
            && [_lifecycle owns:MLVNetworkRetirement ticket:_lease]
            && (_state.stage == MLVDeactivationRemoved || _state.stage == MLVDeactivationFailed)) {
            BOOL observed = mlv_deactivation_observed(&_state);
            if (observed && ![_identity recheckRetirement]) {
                [_lifecycle quarantine:MLVNetworkRetirement ticket:_lease];
                if (self.changed) self.changed();
                return;
            }
            _settling = YES; uint64_t lease = _lease;
            __weak MLVDeactivationController *weak = self;
            void (^completed)(BOOL) = ^(BOOL released) {
                MLVDeactivationController *owner = weak;
                if (!owner || owner->_lease != lease) return;
                owner->_settling = NO;
                if (released) owner->_lease = 0;
                else [owner->_lifecycle quarantine:MLVNetworkRetirement ticket:lease];
                [owner notify];
            };
            if (observed) [_lifecycle settleObservedRetirement:lease completion:completed];
            else [_lifecycle settle:MLVNetworkRetirement ticket:lease completion:completed];
        }
    }
    if (self.changed) self.changed();
}
- (BOOL)apply:(MLVDeactivationEvent)event generation:(uint64_t)generation {
    if (!NSThread.isMainThread || !mlv_deactivation_apply(&_state, generation, event)) return NO;
    [self notify]; return YES;
}
- (void)fail:(uint64_t)generation { [self apply:MLVDeactivationError generation:generation]; }
- (BOOL)check:(uint64_t)generation stage:(MLVDeactivationStage)stage {
    if (!NSThread.isMainThread || generation != _state.generation || _state.stage != stage
        || ![_lifecycle owns:MLVNetworkRetirement ticket:_lease]) return NO;
    if (![_identity recheckRetirement]) { [self fail:generation]; return NO; }
    return YES;
}
- (BOOL)recognized { return mlv_network_configuration_recognized(_manager, _identity.providerIdentifier); }
- (void)authorize:(uint64_t)generation stage:(MLVDeactivationStage)stage initial:(BOOL)initial next:(void (^)(void))next {
    if (_authorizing || _settling || ![self check:generation stage:stage]) return;
    _authorizing = YES; uint64_t lease = _lease;
    __weak MLVDeactivationController *weak = self;
    void (^completed)(BOOL) = ^(BOOL allowed) {
        MLVDeactivationController *owner = weak;
        if (!owner || owner->_lease != lease) return;
        owner->_authorizing = NO;
        if (!allowed || ![owner check:generation stage:stage]
            || ![owner->_lifecycle permits:MLVNetworkRetirement ticket:lease]) {
            [owner fail:generation]; [owner notify]; return;
        }
        next();
    };
    if (initial) [_lifecycle authorize:MLVNetworkRetirement ticket:lease completion:completed];
    else [_lifecycle validate:MLVNetworkRetirement ticket:lease completion:completed];
}
- (BOOL)stopped {
    return _manager && _connection && _manager.connection == _connection
        && (_connection.status == NEVPNStatusDisconnected || _connection.status == NEVPNStatusInvalid);
}
- (void)begin {
    if (!NSThread.isMainThread || !self.mayBegin) return;
    _lease = [_lifecycle acquire:MLVNetworkRetirement]; if (!_lease) return;
    uint64_t generation = mlv_deactivation_begin(&_state);
    if (!generation) { (void)[_lifecycle release:MLVNetworkRetirement ticket:_lease]; _lease = 0; return; }
    _checking = YES; _identity = nil; [self notify];
    __weak MLVDeactivationController *weak = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        MLVActivationIdentity *identity = [MLVActivationIdentity openForRetirement];
        dispatch_async(dispatch_get_main_queue(), ^{
            MLVDeactivationController *owner = weak;
            if (!owner || owner->_state.generation != generation) return;
            owner->_checking = NO; owner->_identity = identity;
            if (!identity || ![identity recheckRetirement]) { [owner fail:generation]; return; }
            [owner authorize:generation stage:MLVDeactivationValidating initial:YES next:^{
                if ([owner apply:MLVDeactivationValidated generation:generation]) [owner submit:generation];
            }];
        });
    });
}
- (void)submit:(uint64_t)generation {
    MLVDeactivationStage stage = _state.stage;
    if (_request || (stage != MLVDeactivationQueryingBefore && stage != MLVDeactivationQueryingAfter
        && stage != MLVDeactivationDeactivating) || ![self check:generation stage:stage]) return;
    [self authorize:generation stage:stage initial:NO next:^{ [self submitAuthorized:generation stage:stage]; }];
}
- (void)submitAuthorized:(uint64_t)generation stage:(MLVDeactivationStage)stage {
    if (_request || ![self check:generation stage:stage]) return;
    @try {
        _query = stage == MLVDeactivationQueryingBefore ? 1 : stage == MLVDeactivationQueryingAfter ? 2 : 0;
        _request = _query ? [OSSystemExtensionRequest propertiesRequestForExtension:_identity.providerIdentifier queue:dispatch_get_main_queue()]
            : [OSSystemExtensionRequest deactivationRequestForExtension:_identity.providerIdentifier queue:dispatch_get_main_queue()];
        if (!_request) { [self fail:generation]; return; }
        _request.delegate = self;
        if (![self check:generation stage:stage] || ![_lifecycle permits:MLVNetworkRetirement ticket:_lease]) {
            _request = nil; [self fail:generation]; [self notify]; return;
        }
        [OSSystemExtensionManager.sharedManager submitRequest:_request];
    } @catch (NSException *exception) {
        (void)exception; _request = nil; _submissionUncertain = YES; [self fail:generation];
    }
}
- (BOOL)ownsRequest:(OSSystemExtensionRequest *)request {
    return NSThread.isMainThread && [_lifecycle owns:MLVNetworkRetirement ticket:_lease]
        && request && request == _request && [request.identifier isEqual:_identity.providerIdentifier];
}
- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
    if (![self ownsRequest:request] || _query) return;
    if (![_identity recheckRetirement]) { [self fail:_state.generation]; return; }
    [self apply:MLVDeactivationNeedsApproval generation:_state.generation];
}
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request actionForReplacingExtension:(OSSystemExtensionProperties *)existing withExtension:(OSSystemExtensionProperties *)incoming {
    (void)existing; (void)incoming;
    if ([self ownsRequest:request]) [self fail:_state.generation];
    return OSSystemExtensionReplacementActionCancel;
}
- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    (void)error;
    if (![self ownsRequest:request]) return;
    _request = nil; [self fail:_state.generation]; [self notify];
}
- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
    if (![self ownsRequest:request] || _query) return;
    _request = nil; uint64_t generation = _state.generation;
    if (![_identity recheckRetirement]) { [self fail:generation]; return; }
    if (result == OSSystemExtensionRequestWillCompleteAfterReboot) {
        [self apply:MLVDeactivationNeedsReboot generation:generation];
    } else if (result == OSSystemExtensionRequestCompleted
        && [self apply:MLVDeactivationExtensionDeactivated generation:generation]) {
        [self submit:generation];
    } else [self fail:generation];
    [self notify];
}
- (void)request:(OSSystemExtensionRequest *)request foundProperties:(NSArray<OSSystemExtensionProperties *> *)properties {
    if (![self ownsRequest:request] || !_query) return;
    unsigned query = _query; _request = nil; uint64_t generation = _state.generation;
    @try {
        MLVDeactivationStage stage = query == 1 ? MLVDeactivationQueryingBefore : MLVDeactivationQueryingAfter;
        if (![self check:generation stage:stage] || ![properties isKindOfClass:NSArray.class] || properties.count > 1) { [self fail:generation]; return; }
        if (query == 2) {
            if (properties.count || ![self check:generation stage:stage]) { [self fail:generation]; return; }
            // A configuration can reappear while waiting for deactivation or approval.
            if ([self apply:MLVDeactivationVerifiedAbsent generation:generation]) [self load:generation];
            return;
        }
        if (properties.count && ![_identity retiringProvider:properties.firstObject]) { [self fail:generation]; return; }
        if (![self check:generation stage:stage]) return;
        if ([self apply:properties.count ? MLVDeactivationProviderPresent : MLVDeactivationProviderAbsent generation:generation]) [self load:generation];
    } @catch (NSException *exception) { (void)exception; [self fail:generation]; }
}
- (void)continueRemoval:(uint64_t)generation {
    if (_state.stage == MLVDeactivationDeactivating || _state.stage == MLVDeactivationQueryingAfter) [self submit:generation];
}
- (void)load:(uint64_t)generation {
    MLVDeactivationStage stage = _state.stage;
    if (_preferences || (stage != MLVDeactivationLoading && stage != MLVDeactivationCheckingRemoval
        && stage != MLVDeactivationCheckingFinalPreferences)
        || ![self check:generation stage:stage]) return;
    _preferences = YES; __weak MLVDeactivationController *weak = self;
    @try {
        [NETransparentProxyManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETransparentProxyManager *> *managers, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                MLVDeactivationController *owner = weak;
                if (!owner || owner->_state.generation != generation || owner->_state.stage != stage
                    || !owner->_preferences) return;
                owner->_preferences = NO;
                @try {
                    if (![owner check:generation stage:stage]) { [owner notify]; return; }
                    if (error || ![managers isKindOfClass:NSArray.class] || managers.count > 1) { [owner fail:generation]; return; }
                    if (stage == MLVDeactivationCheckingFinalPreferences) {
                        // This last read must never stop or remove a newly discovered manager.
                        if (managers.count || owner->_manager || owner->_connection || owner->_observer) {
                            [owner fail:generation]; return;
                        }
                        [owner apply:MLVDeactivationFinalPreferencesAbsent generation:generation];
                    } else if (stage == MLVDeactivationCheckingRemoval) {
                        if (managers.count || ![owner stopped]) { [owner fail:generation]; return; }
                        if (owner->_observer) [NSNotificationCenter.defaultCenter removeObserver:owner->_observer];
                        owner->_observer = nil; owner->_connection = nil; owner->_manager = nil;
                        if ([owner apply:MLVDeactivationPreferencesAbsent generation:generation]) [owner continueRemoval:generation];
                    } else if (!managers.count) {
                        if ([owner apply:MLVDeactivationNoManager generation:generation]) [owner continueRemoval:generation];
                    } else {
                        owner->_manager = managers.firstObject; owner->_connection = owner->_manager.connection;
                        if (![owner recognized] || !owner->_connection) { [owner fail:generation]; return; }
                        if ([owner apply:MLVDeactivationHasManager generation:generation]) [owner stop:generation];
                    }
                } @catch (NSException *exception) { (void)exception; [owner fail:generation]; }
            });
        }];
    } @catch (NSException *exception) { (void)exception; _preferences = NO; _submissionUncertain = YES; [self fail:generation]; }
}
- (void)connectionChanged:(uint64_t)generation {
    if (!NSThread.isMainThread || generation != _state.generation || ![_lifecycle owns:MLVNetworkRetirement ticket:_lease]) return;
    if (![_identity recheckRetirement] || ![self recognized] || _manager.connection != _connection) { [self fail:generation]; return; }
    if (_state.stage != MLVDeactivationStopping) {
        if (![self stopped]) [self fail:generation];
        return;
    }
    if ([self stopped]) {
        if ([self apply:MLVDeactivationStopped generation:generation]) [self remove:generation];
    } else if (_connection.status != NEVPNStatusConnecting && _connection.status != NEVPNStatusConnected
        && _connection.status != NEVPNStatusReasserting && _connection.status != NEVPNStatusDisconnecting) [self fail:generation];
}
- (void)stop:(uint64_t)generation {
    [self authorize:generation stage:MLVDeactivationStopping initial:NO next:^{ [self stopAuthorized:generation]; }];
}
- (void)stopAuthorized:(uint64_t)generation {
    if (![self check:generation stage:MLVDeactivationStopping] || ![self recognized] || _manager.connection != _connection) { [self fail:generation]; return; }
    __weak MLVDeactivationController *weak = self;
    _observer = [NSNotificationCenter.defaultCenter addObserverForName:NEVPNStatusDidChangeNotification object:_connection queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *notification) {
        MLVDeactivationController *owner = weak;
        if (owner && notification.object == owner->_connection) [owner connectionChanged:generation];
    }];
    @try {
        [self connectionChanged:generation];
        if (_state.stage != MLVDeactivationStopping) return;
        if (![self check:generation stage:MLVDeactivationStopping]
            || ![_lifecycle permits:MLVNetworkRetirement ticket:_lease]) { [self fail:generation]; return; }
        if (_connection.status != NEVPNStatusDisconnecting) [_connection stopVPNTunnel];
        [self connectionChanged:generation];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 30LL * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            MLVDeactivationController *owner = weak;
            if (owner && owner->_state.generation == generation && owner->_state.stage == MLVDeactivationStopping) [owner fail:generation];
        });
    } @catch (NSException *exception) { (void)exception; _submissionUncertain = YES; [self fail:generation]; }
}
- (void)remove:(uint64_t)generation {
    if (_preferences || ![self check:generation stage:MLVDeactivationRemoving] || ![self recognized] || ![self stopped]) { [self fail:generation]; return; }
    [self authorize:generation stage:MLVDeactivationRemoving initial:NO next:^{ [self removeAuthorized:generation]; }];
}
- (void)removeAuthorized:(uint64_t)generation {
    if (_preferences || ![self check:generation stage:MLVDeactivationRemoving] || ![self recognized] || ![self stopped]) { [self fail:generation]; return; }
    _preferences = YES; NETransparentProxyManager *manager = _manager; __weak MLVDeactivationController *weak = self;
    @try {
        if (![self check:generation stage:MLVDeactivationRemoving]
            || ![_lifecycle permits:MLVNetworkRetirement ticket:_lease]) { _preferences = NO; [self fail:generation]; [self notify]; return; }
        [manager removeFromPreferencesWithCompletionHandler:^(NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                MLVDeactivationController *owner = weak;
                if (!owner || owner->_state.generation != generation) return;
                owner->_preferences = NO;
                if (![owner check:generation stage:MLVDeactivationRemoving]) { [owner notify]; return; }
                if (error || manager != owner->_manager || ![owner recognized] || ![owner stopped]) { [owner fail:generation]; return; }
                if ([owner apply:MLVDeactivationPreferencesRemoved generation:generation]) [owner load:generation];
            });
        }];
    } @catch (NSException *exception) { (void)exception; _preferences = NO; _submissionUncertain = YES; [self fail:generation]; }
}
@end
