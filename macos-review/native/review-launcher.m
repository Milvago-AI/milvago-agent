#import <AppKit/AppKit.h>
#import <dispatch/dispatch.h>
#include <notify.h>
#include "review-ui.h"

typedef int32_t (*MLVLaunchStep)(void *,int32_t);
@interface MLVReviewLauncher : NSObject
@property void *context;
@property MLVLaunchStep step;
@property (strong) NSURL *bundle;
@property (strong) NSRunningApplication *running;
@property (strong) NSTimer *timer;
@property BOOL active;
@end
@implementation MLVReviewLauncher
- (void)stop {
    self.active=NO;
    [NSApp stop:nil];
    NSEvent *event=[NSEvent otherEventWithType:NSEventTypeApplicationDefined location:NSZeroPoint
        modifierFlags:0 timestamp:0 windowNumber:0 context:nil subtype:0 data1:0 data2:0];
    if(event)[NSApp postEvent:event atStart:NO];
}
- (void)tick {
    if(!self.active)return;
    if(self.running&&self.running.terminated){self.running=nil;self.step(self.context,4);}
    int32_t action=self.step(self.context,0);
    if(action<0){[self stop];return;}
    if(action!=1)return;
    NSWorkspaceOpenConfiguration *configuration=[NSWorkspaceOpenConfiguration configuration];
    configuration.createsNewApplicationInstance=YES;
    configuration.allowsRunningApplicationSubstitution=NO;
    configuration.activates=YES;
    configuration.addsToRecentItems=NO;
    configuration.arguments=@[];
    @try {
        [[NSWorkspace sharedWorkspace] openApplicationAtURL:self.bundle configuration:configuration
            completionHandler:^(NSRunningApplication *application,NSError *error){
                dispatch_async(dispatch_get_main_queue(),^{
                    if(!self.active)return;
                    // Only the OS result of our exact launch is retained. No
                    // external PID, distributed notification or URL is trusted.
                    int32_t result;
                    if(application&&!error){self.running=application;result=self.step(self.context,2);}
                    else{result=self.step(self.context,3);}
                    if(result<0)[self stop];
                });
            }];
    } @catch(NSException *exception) {
        // The launch outcome may be unknown. Never retry an ambiguous launch.
        (void)exception;self.step(self.context,5);[self stop];
    }
}
@end

int32_t mlv_review_launcher_run(MLVSlice bundle,MLVSlice notification,void *context,MLVLaunchStep step){
    if(!context||!step||!bundle.bytes||bundle.length==0||bundle.length>4096||!notification.bytes||notification.length==0||notification.length>128)return 1;
    @try {
    @autoreleasepool {
        NSString *path=[[NSString alloc] initWithBytes:bundle.bytes length:bundle.length encoding:NSUTF8StringEncoding];
        NSString *name=[[NSString alloc] initWithBytes:notification.bytes length:notification.length encoding:NSUTF8StringEncoding];
        if(!path||!name||!path.isAbsolutePath)return 1;
        NSApplication *app=[NSApplication sharedApplication];[app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        MLVReviewLauncher *launcher=[MLVReviewLauncher new];launcher.context=context;launcher.step=step;
        launcher.bundle=[NSURL fileURLWithPath:path isDirectory:YES];launcher.active=YES;
        int token=-1;int32_t result=1;
        @try {
            if(notify_register_dispatch(name.UTF8String,&token,dispatch_get_main_queue(),^(int ignored){
                (void)ignored;if(launcher.active)launcher.step(launcher.context,1);
            })!=NOTIFY_STATUS_OK)return 1;
            // Cover a request posted before registration without carrying any
            // request ID or decision in launch arguments or notifications.
            launcher.step(launcher.context,1);
            launcher.timer=[NSTimer scheduledTimerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *timer){(void)timer;[launcher tick];}];
            [app run];result=0;
        } @catch(NSException *exception) {(void)exception;result=1;}
        @finally {
            launcher.active=NO;launcher.context=NULL;launcher.step=NULL;
            [launcher.timer invalidate];launcher.timer=nil;
            if(token>=0)notify_cancel(token);
            // Late OS completion blocks retain only the inactive native box;
            // none can call the Rust stack context after this function returns.
        }
        return result;
    }
    } @catch(NSException *exception) {(void)exception;return 1;}
}
