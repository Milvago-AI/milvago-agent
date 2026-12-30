#import "activation-controller.h"
#import "activation-identity.h"
#import "activation-state.h"
#import "network-lifecycle.h"
#import <NetworkExtension/NetworkExtension.h>
#import <SystemExtensions/SystemExtensions.h>

@interface MLVActivationController () <OSSystemExtensionRequestDelegate>
@end
@implementation MLVActivationController {
    MLVActivationState _state;
    MLVActivationCheck _check;
    MLVNetworkLifecycle *_lifecycle;
    uint64_t _lease;
    MLVActivationIdentity *_identity;
    OSSystemExtensionRequest *_request;
    NETransparentProxyManager *_manager;
    NEVPNConnection *_connection;
    id _observer;
    BOOL _checking, _preferences, _submissionUncertain, _query, _authorizing, _settling;
}
- (instancetype)initWithLifecycle:(MLVNetworkLifecycle *)lifecycle {
    if (!lifecycle) return nil;
    if ((self = [super init])) _lifecycle = lifecycle;
    return self;
}
- (void)dealloc {
    if (_observer) [NSNotificationCenter.defaultCenter removeObserver:_observer];
    if (_lease) [_lifecycle quarantine:MLVNetworkActivation ticket:_lease];
}
- (NSString *)statusKey {
    static NSString * const keys[] = {@"networkIdle", @"networkChecking", @"networkActivating", @"networkApproval",
        @"networkChecking", @"networkChecking", @"networkSaving", @"networkChecking", @"networkStarting",
        @"networkConnecting", @"networkConnected", @"networkDisconnecting", @"networkDisconnected",
        @"networkReboot", @"networkInvalid", @"networkReconcile"};
    _Static_assert(sizeof(keys) / sizeof(keys[0]) == MLVActivationStageCount, "activation status keys");
    // A status notification cannot settle a pending or refused Root operation.
    if (_lease && _state.stage != MLVActivationReboot) {
        if (![_lifecycle owns:MLVNetworkActivation ticket:_lease]) return @"networkReconcile";
        if (_settling || _state.stage == MLVActivationConnected || _state.stage == MLVActivationDisconnected)
            return @"networkChecking";
    }
    return _state.stage >= 0 && _state.stage < MLVActivationStageCount ? keys[_state.stage] : @"networkInvalid";
}
- (NSString *)statusText {
    NSString *key = [self statusKey];
    NSString *text = NSLocalizedString(key, nil);
    unsigned code = mlv_activation_diagnostic(&_state, _check);
    if (!code || ![key isEqualToString:@"networkInvalid"]) return text;
    return [text stringByAppendingFormat:@" (MA-%02u)", code];
}
- (BOOL)mayBegin {
    return _lifecycle.available && !_checking && !_preferences && !_request && !_submissionUncertain && _state.generation != UINT64_MAX
        && (_state.stage == MLVActivationIdle || _state.stage == MLVActivationFailed
            || _state.stage == MLVActivationDisconnected);
}
- (void)notify {
    if (_lease) {
        if (_submissionUncertain || _state.stage == MLVActivationReconcile || _state.stage == MLVActivationReboot) {
            [_lifecycle quarantine:MLVNetworkActivation ticket:_lease];
        } else if (!_checking && !_preferences && !_request && !_authorizing && !_settling
            && [_lifecycle owns:MLVNetworkActivation ticket:_lease] && (_state.stage == MLVActivationFailed
            || _state.stage == MLVActivationConnected || _state.stage == MLVActivationDisconnected)) {
            _settling = YES; uint64_t lease = _lease;
            __weak MLVActivationController *weak = self;
            [_lifecycle settle:MLVNetworkActivation ticket:lease completion:^(BOOL released) {
                MLVActivationController *owner = weak;
                if (!owner || owner->_lease != lease) return;
                owner->_settling = NO;
                if (released) {
                    owner->_lease = 0;
                    // The connection may have changed without a notification while settling.
                    if (owner->_state.stage == MLVActivationConnected || owner->_state.stage == MLVActivationConnecting) {
                        [owner connectionChanged:owner->_state.generation];
                        return;
                    }
                } else [owner->_lifecycle quarantine:MLVNetworkActivation ticket:lease];
                [owner notify];
            }];
        }
    }
    if (self.changed) self.changed();
}
- (BOOL)apply:(MLVActivationEvent)event generation:(uint64_t)generation {
    if (!NSThread.isMainThread || !mlv_activation_apply(&_state, generation, event)) return NO;
    [self notify]; return YES;
}
- (void)fail:(uint64_t)generation { [self apply:MLVActivationError generation:generation]; }
- (BOOL)check:(uint64_t)generation stage:(MLVActivationStage)stage {
    if (!NSThread.isMainThread || generation != _state.generation || _state.stage != stage
        || ![_lifecycle owns:MLVNetworkActivation ticket:_lease]) return NO;
    if (![_identity recheck]) { _check = MLVCheckRecheck; [self fail:generation]; return NO; }
    return YES;
}
- (void)authorize:(uint64_t)generation stage:(MLVActivationStage)stage initial:(BOOL)initial next:(void (^)(void))next {
    if (_authorizing || _settling || ![self check:generation stage:stage]) return;
    _authorizing = YES; uint64_t lease = _lease;
    __weak MLVActivationController *weak = self;
    void (^completed)(BOOL) = ^(BOOL allowed) {
        MLVActivationController *owner = weak;
        if (!owner || owner->_lease != lease) return;
        owner->_authorizing = NO;
        if (!allowed || ![owner check:generation stage:stage]
            || ![owner->_lifecycle permits:MLVNetworkActivation ticket:lease]) {
            [owner fail:generation]; [owner notify]; return;
        }
        next();
    };
    if (initial) [_lifecycle authorize:MLVNetworkActivation ticket:lease completion:completed];
    else [_lifecycle validate:MLVNetworkActivation ticket:lease completion:completed];
}
- (void)begin {
    if (!NSThread.isMainThread || !self.mayBegin) return;
    _lease = [_lifecycle acquire:MLVNetworkActivation];
    if (!_lease) return;
    if (_observer) { [NSNotificationCenter.defaultCenter removeObserver:_observer]; _observer = nil; }
    _connection = nil; _manager = nil; _identity = nil;
    uint64_t generation = mlv_activation_begin(&_state);
    if (!generation) { (void)[_lifecycle release:MLVNetworkActivation ticket:_lease]; _lease = 0; return; }
    _check = MLVCheckNone;
    _checking = YES; [self notify];
    __weak MLVActivationController *weak = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        MLVActivationCheck check = MLVCheckNone;
        MLVActivationIdentity *identity = [MLVActivationIdentity openWithCheck:&check];
        dispatch_async(dispatch_get_main_queue(), ^{
            MLVActivationController *owner = weak;
            if (!owner || owner->_state.generation != generation) return;
            owner->_checking = NO;
            if (owner->_state.stage != MLVActivationValidating) { [owner notify]; return; }
            owner->_identity = identity;
            if (!identity || ![identity recheck]) {
                owner->_check = identity ? MLVCheckRecheck : check;
                [owner fail:generation]; return;
            }
            owner->_check = MLVCheckAuthorization;
            [owner authorize:generation stage:MLVActivationValidating initial:YES next:^{
                if ([owner apply:MLVActivationValidated generation:generation]) [owner submit:generation properties:NO];
            }];
        });
    });
}
- (void)submit:(uint64_t)generation properties:(BOOL)properties {
    MLVActivationStage expected = properties ? MLVActivationQuerying : MLVActivationActivating;
    if (_request || ![self check:generation stage:expected]) return;
    [self authorize:generation stage:expected initial:NO next:^{ [self submitAuthorized:generation properties:properties]; }];
}
- (void)submitAuthorized:(uint64_t)generation properties:(BOOL)properties {
    MLVActivationStage expected = properties ? MLVActivationQuerying : MLVActivationActivating;
    if (_request || ![self check:generation stage:expected]) return;
    @try {
        _query = properties;
        _request = properties ? [OSSystemExtensionRequest propertiesRequestForExtension:_identity.providerIdentifier queue:dispatch_get_main_queue()]
            : [OSSystemExtensionRequest activationRequestForExtension:_identity.providerIdentifier queue:dispatch_get_main_queue()];
        _request.delegate = self;
        // Recheck retained expectations immediately before handing the request
        // to the OS, after request construction and delegate setup as well.
        if (!_request || ![self check:generation stage:expected]
            || ![_lifecycle permits:MLVNetworkActivation ticket:_lease]) { _request = nil; [self fail:generation]; return; }
        [OSSystemExtensionManager.sharedManager submitRequest:_request];
    } @catch (NSException *exception) {
        (void)exception;
        // Submission may have reached the OS. Do not automatically retry it.
        _request = nil; _submissionUncertain = YES; [self fail:generation];
    }
}
- (BOOL)ownsRequest:(OSSystemExtensionRequest *)request {
    return NSThread.isMainThread && [_lifecycle owns:MLVNetworkActivation ticket:_lease]
        && request && request == _request && [request.identifier isEqual:_identity.providerIdentifier];
}
- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
    if (![self ownsRequest:request]) return;
    if (![_identity recheck]) { [self fail:_state.generation]; return; }
    [self apply:MLVActivationNeedsApproval generation:_state.generation];
}
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request actionForReplacingExtension:(OSSystemExtensionProperties *)existing withExtension:(OSSystemExtensionProperties *)incoming {
    if (![self ownsRequest:request] || (_state.stage != MLVActivationActivating && _state.stage != MLVActivationApproval)) return OSSystemExtensionReplacementActionCancel;
    @try {
        if ([_identity mayReplace:existing with:incoming]
            && [_lifecycle permits:MLVNetworkActivation ticket:_lease]) return OSSystemExtensionReplacementActionReplace;
    } @catch (NSException *exception) { (void)exception; }
    [self fail:_state.generation]; return OSSystemExtensionReplacementActionCancel;
}
- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
    if (![self ownsRequest:request] || _query) return;
    _request = nil; uint64_t generation = _state.generation;
    if (![_identity recheck]) { [self fail:generation]; [self notify]; return; }
    if (result == OSSystemExtensionRequestWillCompleteAfterReboot) {
        [self apply:MLVActivationNeedsReboot generation:generation];
    } else if (result == OSSystemExtensionRequestCompleted
        && [self apply:MLVActivationInstalled generation:generation]) {
        [self submit:generation properties:YES];
    } else { [self fail:generation]; }
    [self notify];
}
- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    (void)error;
    if (![self ownsRequest:request]) return;
    (void)[_identity recheck];
    _request = nil; [self fail:_state.generation]; [self notify];
}
- (void)request:(OSSystemExtensionRequest *)request foundProperties:(NSArray<OSSystemExtensionProperties *> *)properties {
    if (![self ownsRequest:request] || !_query) return;
    _request = nil; uint64_t generation = _state.generation;
    @try {
        if (![self check:generation stage:MLVActivationQuerying] || ![properties isKindOfClass:NSArray.class] || properties.count != 1
            || ![_identity currentProvider:properties.firstObject]) { [self fail:generation]; [self notify]; return; }
        if ([self apply:MLVActivationVerified generation:generation]) [self load:generation];
    } @catch (NSException *exception) { (void)exception; [self fail:generation]; [self notify]; }
}
- (NSDictionary *)configuration { return @{@"MilvagoOwner":_identity.providerIdentifier}; }
- (BOOL)recognized:(NETransparentProxyManager *)manager {
    return mlv_network_configuration_recognized(manager, _identity.providerIdentifier);
}
// A validation round trip can outlive the preferences snapshot. Read the
// complete list again before each write or start and use the fresh manager.
- (void)readManagers:(uint64_t)generation stage:(MLVActivationStage)stage
                next:(void (^)(NETransparentProxyManager *))next {
    if (_preferences || ![self check:generation stage:stage]) return;
    _preferences = YES;
    __weak MLVActivationController *weak = self;
    @try {
        [NETransparentProxyManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETransparentProxyManager *> *managers, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                MLVActivationController *owner = weak;
                if (!owner || owner->_state.generation != generation || owner->_state.stage != stage || !owner->_preferences) return;
                owner->_preferences = NO;
                @try {
                    if (![owner check:generation stage:stage]) { [owner notify]; return; }
                    if (error || ![managers isKindOfClass:NSArray.class] || managers.count > 1
                        || (managers.count && ![owner recognized:managers.firstObject])) {
                        [owner fail:generation]; return;
                    }
                    next(managers.firstObject);
                } @catch (NSException *exception) {
                    (void)exception; [owner fail:generation];
                }
            });
        }];
    } @catch (NSException *exception) {
        (void)exception; _preferences = NO; [self fail:generation];
    }
}
- (BOOL)stopped:(NETransparentProxyManager *)manager {
    NEVPNConnection *connection = manager.connection;
    NEVPNStatus status = connection.status;
    return connection && (status == NEVPNStatusDisconnected || status == NEVPNStatusInvalid);
}
- (void)load:(uint64_t)generation {
    [self readManagers:generation stage:MLVActivationLoading next:^(NETransparentProxyManager *manager) {
        if (manager.isEnabled) {
            NEVPNStatus status = manager.connection.status;
            BOOL running = status == NEVPNStatusConnected || status == NEVPNStatusConnecting || status == NEVPNStatusReasserting;
            if (!running && ![self stopped:manager]) { [self fail:generation]; return; }
            if ([self apply:MLVActivationReady generation:generation]) [self start:generation observeOnly:running];
            return;
        }
        if (manager && ![self stopped:manager]) { [self fail:generation]; return; }
        if (![self apply:MLVActivationSave generation:generation]) return;
        BOOL existing = manager != nil;
        [self authorize:generation stage:MLVActivationSaving initial:NO next:^{
            [self readManagers:generation stage:MLVActivationSaving next:^(NETransparentProxyManager *current) {
                if (existing != (current != nil) || current.isEnabled || (current && ![self stopped:current])) {
                    [self fail:generation]; return;
                }
                self->_manager = current ?: [NETransparentProxyManager new];
                if (!current) {
                    NETunnelProviderProtocol *protocol = [NETunnelProviderProtocol new];
                    protocol.providerBundleIdentifier = self->_identity.providerIdentifier;
                    protocol.providerConfiguration = [self configuration]; protocol.serverAddress = @"Milvago";
                    self->_manager.protocolConfiguration = protocol; self->_manager.localizedDescription = @"Milvago";
                }
                self->_manager.enabled = YES;
                [self saveAuthorized:generation];
            }];
        }];
    }];
}
- (void)saveAuthorized:(uint64_t)generation {
    if (_preferences || ![self check:generation stage:MLVActivationSaving] || !_manager.isEnabled || ![self recognized:_manager]
        || ![_lifecycle permits:MLVNetworkActivation ticket:_lease]) { [self fail:generation]; return; }
    _preferences = YES; NETransparentProxyManager *manager = _manager;
    __weak MLVActivationController *weak = self;
    [manager saveToPreferencesWithCompletionHandler:^(NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            MLVActivationController *owner = weak;
            if (!owner || owner->_state.generation != generation || !owner->_preferences
                || owner->_state.stage != MLVActivationSaving) return;
            owner->_preferences = NO;
            if (![owner check:generation stage:MLVActivationSaving]) { [owner notify]; return; }
            if (error || manager != owner->_manager) { [owner fail:generation]; return; }
            if ([owner apply:MLVActivationSaved generation:generation]) {
                @try { [owner reload:generation]; }
                @catch (NSException *exception) { (void)exception; [owner fail:generation]; }
            }
        });
    }];
}
- (void)reload:(uint64_t)generation {
    if (_preferences || ![self check:generation stage:MLVActivationReloading]) return;
    _preferences = YES; NETransparentProxyManager *manager = _manager;
    __weak MLVActivationController *weak = self;
    [manager loadFromPreferencesWithCompletionHandler:^(NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            MLVActivationController *owner = weak;
            if (!owner || owner->_state.generation != generation || !owner->_preferences
                || owner->_state.stage != MLVActivationReloading) return;
            owner->_preferences = NO;
            if (![owner check:generation stage:MLVActivationReloading]) { [owner notify]; return; }
            if (error || manager != owner->_manager || !manager.isEnabled || ![owner recognized:manager]) { [owner fail:generation]; return; }
            if ([owner apply:MLVActivationReady generation:generation]) [owner start:generation observeOnly:NO];
        });
    }];
}
- (void)observe:(uint64_t)generation {
    if (_observer) [NSNotificationCenter.defaultCenter removeObserver:_observer];
    __weak MLVActivationController *weak = self;
    _observer = [NSNotificationCenter.defaultCenter addObserverForName:NEVPNStatusDidChangeNotification object:_connection queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *notification) {
        MLVActivationController *owner = weak;
        if (owner && notification.object == owner->_connection && generation == owner->_state.generation) [owner connectionChanged:generation];
    }];
}
- (void)start:(uint64_t)generation observeOnly:(BOOL)observeOnly {
    [self authorize:generation stage:MLVActivationStarting initial:NO next:^{
        [self readManagers:generation stage:MLVActivationStarting next:^(NETransparentProxyManager *manager) {
            if (!manager.isEnabled || !manager.connection
                || ![self->_lifecycle permits:MLVNetworkActivation ticket:self->_lease]) {
                [self fail:generation]; return;
            }
            self->_manager = manager;
            [self startAuthorized:generation observeOnly:observeOnly];
        }];
    }];
}
- (void)startAuthorized:(uint64_t)generation observeOnly:(BOOL)observeOnly {
    if (![self check:generation stage:MLVActivationStarting] || ![self recognized:_manager] || !_manager.isEnabled) { [self fail:generation]; return; }
    _connection = _manager.connection;
    if (!_connection) { [self fail:generation]; return; }
    [self observe:generation];
    NEVPNStatus status = _connection.status;
    if (status == NEVPNStatusConnected || status == NEVPNStatusConnecting || status == NEVPNStatusReasserting) { [self connectionChanged:generation]; return; }
    // A connection observed on entry must never turn into a restart.
    if (observeOnly || (status != NEVPNStatusDisconnected && status != NEVPNStatusInvalid)) { [self fail:generation]; return; }
    NSError *error = nil;
    if (![self check:generation stage:MLVActivationStarting] || _connection != _manager.connection
        || ![_lifecycle permits:MLVNetworkActivation ticket:_lease]) { [self fail:generation]; return; }
    if (![_connection startVPNTunnelAndReturnError:&error]) { [self fail:generation]; return; }
    if ([self apply:MLVActivationStarted generation:generation]) {
        NEVPNStatus current = _connection.status;
        if (current == NEVPNStatusConnected || current == NEVPNStatusConnecting || current == NEVPNStatusReasserting) [self connectionChanged:generation];
    }
}
- (void)connectionChanged:(uint64_t)generation {
    if (!NSThread.isMainThread || generation != _state.generation
        || (_lease && ![_lifecycle owns:MLVNetworkActivation ticket:_lease])) return;
    if (![_identity recheck] || ![self recognized:_manager] || !_connection || _connection != _manager.connection) {
        [self fail:generation]; return;
    }
    NEVPNStatus status = _connection.status;
    if (!_manager.isEnabled && status != NEVPNStatusDisconnecting && status != NEVPNStatusDisconnected) {
        [self fail:generation]; return;
    }
    switch (status) {
        case NEVPNStatusConnected: [self apply:MLVActivationDidConnect generation:generation]; break;
        case NEVPNStatusConnecting: case NEVPNStatusReasserting:
            [self apply:MLVActivationReasserting generation:generation];
            break;
        case NEVPNStatusDisconnecting: [self apply:MLVActivationWillDisconnect generation:generation]; break;
        case NEVPNStatusDisconnected:
            [self apply:MLVActivationDidDisconnect generation:generation];
            break;
        default: [self fail:generation]; break;
    }
}
@end
