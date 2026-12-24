// Trial only: `start` installs and starts the provider, `stop` stops it, `remove` uninstalls it.
#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <SystemExtensions/SystemExtensions.h>

static NSString *provider_id(void) { return [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".provider"]; }
static void finish(NSString *step, NSError *error) {
    fprintf(error ? stderr : stdout, "%s: %s\n", step.UTF8String, error ? error.localizedDescription.UTF8String : "ok");
    exit(error ? 1 : 0);
}
static void with_manager(void (^work)(NETransparentProxyManager *)) {
    [NETransparentProxyManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETransparentProxyManager *> *managers, NSError *error) {
        if (error) finish(@"load", error);
        work(managers.firstObject);
    }];
}
static void start_proxy(void) {
    with_manager(^(NETransparentProxyManager *known) {
        NETransparentProxyManager *manager = known ?: [NETransparentProxyManager new];
        NETunnelProviderProtocol *protocol = [NETunnelProviderProtocol new];
        protocol.providerBundleIdentifier = provider_id(); protocol.serverAddress = @"127.0.0.1";
        manager.protocolConfiguration = protocol; manager.localizedDescription = @"Milvago Safari network trial"; manager.enabled = YES;
        [manager saveToPreferencesWithCompletionHandler:^(NSError *saved) {
            if (saved) finish(@"save", saved);
            [manager loadFromPreferencesWithCompletionHandler:^(NSError *loaded) {
                if (loaded) finish(@"reload", loaded);
                NSError *failure = nil; [manager.connection startVPNTunnelAndReturnError:&failure]; finish(@"start", failure);
            }];
        }];
    });
}
@interface MLVTrialInstaller : NSObject <OSSystemExtensionRequestDelegate>
@property BOOL removing;
@end
@implementation MLVTrialInstaller
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request actionForReplacingExtension:(OSSystemExtensionProperties *)existing withExtension:(OSSystemExtensionProperties *)extension {
    (void)request; (void)existing; (void)extension; return OSSystemExtensionReplacementActionReplace;
}
- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request { (void)request; puts("approve the extension in System Settings"); }
- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
    (void)request; (void)result;
    if (self.removing) finish(@"remove", nil); else start_proxy();
}
- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error { (void)request; finish(@"extension", error); }
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *action = argc == 2 ? @(argv[1]) : @"";
        static MLVTrialInstaller *installer; installer = [MLVTrialInstaller new];
        if ([action isEqualToString:@"stop"]) {
            with_manager(^(NETransparentProxyManager *manager) { [manager.connection stopVPNTunnel]; finish(@"stop", nil); });
        } else if ([action isEqualToString:@"start"] || [action isEqualToString:@"remove"]) {
            installer.removing = [action isEqualToString:@"remove"];
            dispatch_queue_t queue = dispatch_get_main_queue();
            OSSystemExtensionRequest *request = installer.removing
                ? [OSSystemExtensionRequest deactivationRequestForExtension:provider_id() queue:queue]
                : [OSSystemExtensionRequest activationRequestForExtension:provider_id() queue:queue];
            request.delegate = installer; [OSSystemExtensionManager.sharedManager submitRequest:request];
        } else { fputs("usage: start | stop | remove\n", stderr); return 2; }
    }
    dispatch_main();
}
