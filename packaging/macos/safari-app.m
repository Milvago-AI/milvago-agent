#import <AppKit/AppKit.h>
#import <SafariServices/SafariServices.h>
#import "activation-controller.h"
#import "deactivation-controller.h"
#import "network-lifecycle.h"

@interface MLVSafariApp : NSObject <NSApplicationDelegate>
@property(strong) NSWindow *window;
@property(strong) MLVActivationController *activation;
@property(strong) MLVDeactivationController *deactivation;
@property(strong) NSTextField *retireStatus;
@property(strong) NSButton *retire;
@property(strong) NSTextField *status;
@property(strong) NSButton *activate;
@end
@implementation MLVSafariApp
- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    MLVNetworkLifecycle *lifecycle = [MLVNetworkLifecycle new];
    self.activation = [[MLVActivationController alloc] initWithLifecycle:lifecycle];
    self.deactivation = [[MLVDeactivationController alloc] initWithLifecycle:lifecycle];
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,580,550) styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"Milvago"; self.window.releasedWhenClosed = NO;
    NSTextField *body = [NSTextField wrappingLabelWithString:NSLocalizedString(@"safariBody", nil)];
    body.frame = NSMakeRect(40,440,500,70); body.alignment = NSTextAlignmentCenter;
    [self.window.contentView addSubview:body];
    NSButton *safari = [NSButton buttonWithTitle:NSLocalizedString(@"safariOpen",nil) target:self action:@selector(openSettings:)];
    safari.frame = NSMakeRect(90,395,400,34); [self.window.contentView addSubview:safari];
    NSTextField *network = [NSTextField wrappingLabelWithString:NSLocalizedString(@"networkBody",nil)];
    network.frame = NSMakeRect(40,315,500,65); network.alignment = NSTextAlignmentCenter;
    [self.window.contentView addSubview:network];
    self.status = [NSTextField wrappingLabelWithString:@""]; self.status.frame = NSMakeRect(40,205,500,100);
    self.status.alignment = NSTextAlignmentCenter; [self.window.contentView addSubview:self.status];
    self.activate = [NSButton buttonWithTitle:NSLocalizedString(@"networkActivate",nil) target:self action:@selector(activateNetwork:)];
    self.activate.frame = NSMakeRect(90,155,400,34); [self.window.contentView addSubview:self.activate];
    self.retireStatus = [NSTextField wrappingLabelWithString:@""];
    self.retireStatus.frame = NSMakeRect(40,70,500,70); self.retireStatus.alignment = NSTextAlignmentCenter;
    [self.window.contentView addSubview:self.retireStatus];
    self.retire = [NSButton buttonWithTitle:NSLocalizedString(@"networkRetire",nil) target:self action:@selector(retireNetwork:)];
    self.retire.frame = NSMakeRect(90,25,400,34); [self.window.contentView addSubview:self.retire];
    __weak MLVSafariApp *weak = self;
    self.activation.changed = ^{ [weak refresh]; };
    self.deactivation.changed = ^{ [weak refresh]; }; [self refresh];
    NSMenu *menu = [NSMenu new]; NSMenuItem *item = [NSMenuItem new]; [menu addItem:item];
    NSMenu *applicationMenu = [NSMenu new]; item.submenu = applicationMenu;
    [applicationMenu addItemWithTitle:NSLocalizedString(@"quit",nil) action:@selector(terminate:) keyEquivalent:@"q"];
    NSApp.mainMenu = menu;
    [self.window center]; [self.window makeKeyAndOrderFront:nil]; [NSApp activateIgnoringOtherApps:YES];
}
- (void)refresh {
    self.status.stringValue = NSLocalizedString(self.activation.statusKey,nil);
    self.activate.enabled = !self.deactivation.hasBegun && self.activation.mayBegin;
    self.retireStatus.stringValue = NSLocalizedString(self.deactivation.statusKey,nil);
    self.retire.enabled = self.deactivation.mayBegin;
}
- (void)retireNetwork:(id)sender { (void)sender; [self.deactivation begin]; }
- (void)activateNetwork:(id)sender { (void)sender; [self.activation begin]; }
- (void)openSettings:(id)sender {
    (void)sender;
    NSString *identifier = NSBundle.mainBundle.bundleIdentifier;
    if (![identifier isEqualToString:@"ai.milvago.community"] && ![identifier isEqualToString:@"ai.milvago.commercial"]) return;
    [SFSafariApplication showPreferencesForExtensionWithIdentifier:[identifier stringByAppendingString:@".safari-extension"] completionHandler:^(NSError *error) {
        if (!error) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            NSAlert *alert = [NSAlert new]; alert.messageText = NSLocalizedString(@"safariSettingsUnavailable",nil);
            alert.informativeText = NSLocalizedString(@"safariSettingsHint",nil);
            [alert addButtonWithTitle:NSLocalizedString(@"close",nil)]; [alert runModal];
        });
    }];
}
// System Extension approval remains pending only while this process lives.
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender { (void)sender; return NO; }
- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)visible {
    (void)sender; if (!visible) [self.window makeKeyAndOrderFront:nil]; return YES;
}
@end
int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        __attribute__((objc_precise_lifetime)) MLVSafariApp *delegate = [MLVSafariApp new];
        app.delegate = delegate; [app setActivationPolicy:NSApplicationActivationPolicyRegular]; [app run];
    }
    return 0;
}
