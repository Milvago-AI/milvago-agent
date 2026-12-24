#import <Foundation/Foundation.h>
#import <SystemExtensions/SystemExtensions.h>
#include <dispatch/dispatch.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include "registry-state.h"

// A timed-out request has no cancellation API. Never issue more work from this
// process after abandoning one; the Root operation supervisor owns its lifetime.
static MLVRegistryGate registry_gate={0};
@interface MLVRegistryObservation : NSObject <OSSystemExtensionRequestDelegate>
@property(strong) dispatch_semaphore_t semaphore;
@property(strong) OSSystemExtensionRequest *request;
@property MLVRegistryState state;
- (void)complete:(BOOL)absent terminal:(BOOL)terminal;
@end
@implementation MLVRegistryObservation
- (void)complete:(BOOL)absent terminal:(BOOL)terminal {
    BOOL signal=NO;
    @synchronized(self){MLVRegistryState state=self.state;signal=mlv_registry_complete(&state,absent?1:0,terminal?1:0);self.state=state;}
    if(signal)dispatch_semaphore_signal(self.semaphore);
}
- (void)request:(OSSystemExtensionRequest *)request foundProperties:(NSArray<OSSystemExtensionProperties *> *)properties {
    @try{BOOL exact=request&&request==self.request;[self complete:exact&&[properties isKindOfClass:NSArray.class]&&properties.count==0 terminal:exact];}
    @catch(NSException *exception){(void)exception;[self complete:NO terminal:NO];}
}
- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    (void)error;[self complete:NO terminal:request&&request==self.request];
}
- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
    (void)result;[self complete:NO terminal:request&&request==self.request];
}
- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request{(void)request;[self complete:NO terminal:NO];}
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request actionForReplacingExtension:(OSSystemExtensionProperties *)existing withExtension:(OSSystemExtensionProperties *)incoming {
    (void)request;(void)existing;(void)incoming;[self complete:NO terminal:NO];return OSSystemExtensionReplacementActionCancel;
}
@end

int32_t mlv_flow_registry_absent(const char *identifier,const void *context,uint64_t (*fresh)(const void *)){
    if(getuid()!=0||geteuid()!=0||!identifier||!context||!fresh)return 1;
    if(strnlen(identifier,128)>=128||(strcmp(identifier,"ai.milvago.community.network-proxy")&&strcmp(identifier,"ai.milvago.commercial.network-proxy")))return 1;
    if(!mlv_registry_reserve(&registry_gate))return 1;
    @autoreleasepool{
        MLVRegistryObservation *owner=nil;BOOL submitted=NO,abandoned=NO;
        @try{
            uint64_t left=fresh(context);if(!left)return 2;if(left>30000000000ULL)return 1;
            owner=[MLVRegistryObservation new];if(!owner)return 1;
            owner.semaphore=dispatch_semaphore_create(0);if(!owner.semaphore)return 1;
            dispatch_queue_t queue=dispatch_queue_create("ai.milvago.registry-observation",DISPATCH_QUEUE_SERIAL);if(!queue)return 1;
            NSString *name=[[NSString alloc]initWithUTF8String:identifier];if(!name)return 1;
            OSSystemExtensionRequest *request=[OSSystemExtensionRequest propertiesRequestForExtension:name queue:queue];if(!request)return 1;
            owner.request=request;MLVRegistryState state={0};if(!mlv_registry_begin(&state))return 1;owner.state=state;request.delegate=owner;
            left=fresh(context);if(!left)return 2;if(left>30000000000ULL)return 1;
            submitted=YES;[OSSystemExtensionManager.sharedManager submitRequest:request];
            for(;;){
                // Only this synchronous stack borrows Rust's original lease.
                // Delegates own native state and never capture Rust pointers.
                left=fresh(context);if(!left){abandoned=YES;return 2;}if(left>30000000000ULL){abandoned=YES;return 1;}
                if(dispatch_semaphore_wait(owner.semaphore,dispatch_time(DISPATCH_TIME_NOW,(int64_t)MIN(left,50000000ULL)))==0){
                    left=fresh(context);if(!left){abandoned=YES;return 2;}if(left>30000000000ULL){abandoned=YES;return 1;}
                    @synchronized(owner){MLVRegistryState state=owner.state;return mlv_registry_absent(&state)?0:1;}
                }
            }
        }@catch(NSException *exception){(void)exception;abandoned=submitted;return 1;}
        @finally{
            MLVRegistryState final={0};BOOL captured=NO;
            @try{
                if(owner){@synchronized(owner){
                    final=owner.state;captured=YES;MLVRegistryState state=final;
                    mlv_registry_cancel(&state);owner.state=state;
                    owner.request.delegate=nil;owner.request=nil;
                }}
            }@catch(NSException *exception){(void)exception;submitted=YES;abandoned=YES;captured=NO;}
            // Release once, after teardown: an exception must never release a
            // second caller's newly acquired slot.
            mlv_registry_release(&registry_gate,captured?&final:NULL,submitted,abandoned);
        }
    }
    return 1;
}
