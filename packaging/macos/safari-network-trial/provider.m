// Trial only. Hands Safari's flows for one host to the local relay and reports how
// macOS attributes them. Every other application keeps its direct connection.
#import <Foundation/Foundation.h>
#import <Network/Network.h>
#import <NetworkExtension/NetworkExtension.h>
#import <os/log.h>

static NSString *const TrialHost = @"claude.ai";
static const char *const RelayPort = "47443";
static os_log_t trial_log(void) {
    static os_log_t log; static dispatch_once_t once;
    dispatch_once(&once, ^{ log = os_log_create("ai.milvago.safari-network-trial", "flow"); });
    return log;
}
static BOOL from_safari(NSString *identifier) {
    return [@[@"com.apple.Safari", @"com.apple.SafariTechnologyPreview", @"com.apple.WebKit.Networking"] containsObject:identifier ?: @""];
}
static NSError *refused(void) {
    return [NSError errorWithDomain:NEAppProxyErrorDomain code:NEAppProxyFlowErrorRefused userInfo:nil];
}

@interface MLVSafariTrialProvider : NETransparentProxyProvider
@end
@implementation MLVSafariTrialProvider
- (void)startProxyWithOptions:(NSDictionary<NSString *, id> *)options completionHandler:(void (^)(NSError *))completionHandler {
    (void)options;
    nw_endpoint_t host = nw_endpoint_create_host(TrialHost.UTF8String, "443");
    NETransparentProxyNetworkSettings *settings = [[NETransparentProxyNetworkSettings alloc] initWithTunnelRemoteAddress:@"127.0.0.1"];
    settings.includedNetworkRules = @[[[NENetworkRule alloc] initWithDestinationHostEndpoint:host protocol:NENetworkRuleProtocolAny]];
    [self setTunnelNetworkSettings:settings completionHandler:completionHandler];
}
- (void)stopProxyWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completionHandler {
    (void)reason; completionHandler();
}
- (void)report:(NEAppProxyFlow *)flow protocol:(const char *)protocol {
    NEFlowMetaData *source = flow.metaData;
    os_log(trial_log(), "%{public}s flow app=%{public}@ hash=%{public}lu token=%{public}d host=%{public}@", protocol,
        source.sourceAppSigningIdentifier, (unsigned long)source.sourceAppUniqueIdentifier.length, source.sourceAppAuditToken != nil, flow.remoteHostname ?: @"none");
}
// The relay's own connection to the same host comes back here: only Safari is taken.
- (BOOL)handleNewFlow:(NEAppProxyFlow *)flow {
    [self report:flow protocol:"tcp"];
    if (![flow isKindOfClass:NEAppProxyTCPFlow.class] || !from_safari(flow.metaData.sourceAppSigningIdentifier)) return NO;
    NEAppProxyTCPFlow *client = (NEAppProxyTCPFlow *)flow;
    nw_parameters_t parameters = nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION);
    nw_connection_t relay = nw_connection_create(nw_endpoint_create_host("127.0.0.1", RelayPort), parameters);
    nw_connection_set_queue(relay, dispatch_queue_create("ai.milvago.safari-network-trial.flow", DISPATCH_QUEUE_SERIAL));
    __block BOOL opened = NO;
    nw_connection_set_state_changed_handler(relay, ^(nw_connection_state_t state, nw_error_t error) {
        (void)error;
        if (state == nw_connection_state_ready && !opened) {
            opened = YES;
            [client openWithLocalFlowEndpoint:nil completionHandler:^(NSError *failure) {
                if (failure) { nw_connection_cancel(relay); return; }
                [self upload:client relay:relay];
                [self download:client relay:relay];
            }];
        } else if (state == nw_connection_state_waiting || state == nw_connection_state_failed) {
            // No relay means no connection, never a silent direct one.
            [client closeReadWithError:refused()]; [client closeWriteWithError:refused()];
            nw_connection_cancel(relay);
        }
    });
    nw_connection_start(relay);
    return YES;
}
- (void)upload:(NEAppProxyTCPFlow *)client relay:(nw_connection_t)relay {
    [client readDataWithCompletionHandler:^(NSData *data, NSError *error) {
        BOOL end = error != nil || data.length == 0;
        dispatch_data_t bytes = end ? NULL : dispatch_data_create(data.bytes, data.length, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
        nw_connection_send(relay, bytes, end ? NW_CONNECTION_FINAL_MESSAGE_CONTEXT : NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, end, ^(nw_error_t failure) {
            if (failure) { [client closeReadWithError:refused()]; nw_connection_cancel(relay); }
            else if (!end) [self upload:client relay:relay];
        });
    }];
}
- (void)download:(NEAppProxyTCPFlow *)client relay:(nw_connection_t)relay {
    nw_connection_receive(relay, 1, 65536, ^(dispatch_data_t content, nw_content_context_t context, bool complete, nw_error_t error) {
        (void)context;
        BOOL end = complete || error != nil;
        if (!content) {
            if (end) { [client closeReadWithError:nil]; [client closeWriteWithError:nil]; nw_connection_cancel(relay); }
            return;
        }
        [client writeData:(NSData *)content withCompletionHandler:^(NSError *failure) {
            if (failure || end) { [client closeReadWithError:nil]; [client closeWriteWithError:nil]; nw_connection_cancel(relay); }
            else [self download:client relay:relay];
        }];
    });
}
// Refusing QUIC sends Safari back to TCP, where the relay can read it.
- (BOOL)handleNewUDPFlow:(NEAppProxyUDPFlow *)flow initialRemoteFlowEndpoint:(nw_endpoint_t)endpoint {
    (void)endpoint;
    [self report:flow protocol:"udp"];
    if (!from_safari(flow.metaData.sourceAppSigningIdentifier)) return NO;
    [flow closeReadWithError:refused()]; [flow closeWriteWithError:refused()];
    return YES;
}
@end

int main(void) {
    @autoreleasepool { [NEProvider startSystemExtensionMode]; }
    dispatch_main();
}
