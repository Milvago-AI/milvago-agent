#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#include <bsm/libbsm.h>
#include <mach/mach.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include "auth.h"

_Static_assert(sizeof(audit_token_t)==32,"unexpected audit token layout");
static _Atomic bool server_attempted=false;
#ifdef MILVAGO_NATIVE_TESTS
static _Atomic bool throw_before_adoption=false;
#endif
static _Atomic unsigned live_endpoints=0;
static BOOL reserve_endpoint(void) {
    unsigned count=atomic_load_explicit(&live_endpoints,memory_order_acquire);
    while(count<16){
        if(atomic_compare_exchange_weak_explicit(&live_endpoints,&count,count+1,memory_order_acq_rel,memory_order_acquire))return YES;
    }return NO;
}
@interface MLVFlowListener : NSObject <NSXPCListenerDelegate>
@property (strong) NSXPCListener *listener;
@property (strong) NSString *rule;
@property (strong) NSMutableSet<NSXPCConnection *> *connections;
@property void *context;
@property MLVAuthorize authorize;
@property MLVRelease releaseContext;
@property uid_t uid;
@property BOOL stopped;
- (BOOL)isStopped;
- (void)stop;
@end
@interface MLVFlowEndpoint : NSObject <MLVFlowAuthentication>
@property (strong) MLVFlowListener *owner;
@property (strong) dispatch_source_t idleTimer;
@property BOOL used;
@property BOOL reserved;
@property BOOL timerActive;
@end

@implementation MLVFlowEndpoint
- (void)authenticate:(NSData *)nonce reply:(void (^)(NSData *))reply {
    // Explicit lifetime even if stop removes the connection's exported object
    // while this invocation is inside a bounded Rust verifier callback.
    __attribute__((objc_precise_lifetime)) MLVFlowEndpoint *retained=self;
    MLVFlowListener *owner=retained.owner;
    __block BOOL replied=NO;
    void (^respond)(NSData *)=^(NSData *data){if(replied)return;replied=YES;reply(data);};
    @try{
        @synchronized(retained){
            if(retained.used){respond([NSData data]);return;}
            retained.used=YES;
        }
        NSXPCConnection *caller=NSXPCConnection.currentConnection;
        if([owner isStopped]||!caller||caller.effectiveUserIdentifier!=0||caller.processIdentifier<=0
            ||![nonce isKindOfClass:NSData.class]||nonce.length!=32){respond([NSData data]);return;}
        uint8_t owned_nonce[32];memcpy(owned_nonce,nonce.bytes,32);
        // The runtime applies the connection's configured code requirement
        // before dispatch. Handler additionally consumes its exact pending
        // kernel HELLO nonce and revalidates the captured sender/deadline.
        int32_t allowed=owner.authorize(owner.context,owned_nonce,caller.effectiveUserIdentifier,
            caller.processIdentifier,caller.auditSessionIdentifier);
        if(allowed!=1||[owner isStopped]){respond([NSData data]);return;}
        @synchronized(owner){
            if(owner.stopped){respond([NSData data]);return;}
            audit_token_t token;mach_msg_type_number_t count=TASK_AUDIT_TOKEN_COUNT;
            if(task_info(mach_task_self(),TASK_AUDIT_TOKEN,(task_info_t)&token,&count)!=KERN_SUCCESS
                ||count!=TASK_AUDIT_TOKEN_COUNT||audit_token_to_euid(token)!=owner.uid
                ||audit_token_to_pid(token)!=getpid()||getuid()!=owner.uid||geteuid()!=owner.uid||[owner isStopped]){
                respond([NSData data]);return;
            }
            uint8_t response[64];memcpy(response,owned_nonce,32);memcpy(response+32,&token,32);
            respond([NSData dataWithBytes:response length:sizeof(response)]);
        }
        // Client invalidates after consuming its reply. Keep this endpoint until
        // then (or its idle cap), avoiding a close racing the informational reply.
    }@catch(NSException *exception){
        @try{respond([NSData data]);}@catch(NSException *nested){}
    }
}
- (void)dealloc {
    if(self.idleTimer){
        if(!self.timerActive)dispatch_activate(self.idleTimer);
        dispatch_source_cancel(self.idleTimer);
    }
    if(self.reserved)atomic_fetch_sub_explicit(&live_endpoints,1,memory_order_acq_rel);
}
@end

@implementation MLVFlowListener
- (BOOL)isStopped {@synchronized(self){return self.stopped;}}
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection {
    @try{
        if([self isStopped]||connection.effectiveUserIdentifier!=0||connection.processIdentifier<=0)return NO;
        MLVFlowEndpoint *endpoint=[MLVFlowEndpoint new];if(!endpoint)return NO;
        if(!reserve_endpoint())return NO;endpoint.reserved=YES;endpoint.owner=self;
        // Set once on each accepted connection before activation. This checks
        // every received message; an initial kernel UID is not signature proof.
        [connection setCodeSigningRequirement:self.rule];
        connection.exportedInterface=[NSXPCInterface interfaceWithProtocol:@protocol(MLVFlowAuthentication)];
        connection.exportedObject=endpoint;
        __weak MLVFlowListener *weakOwner=self;
        __weak NSXPCConnection *weakConnection=connection;
        connection.invalidationHandler=^{
            MLVFlowListener *owner=weakOwner;NSXPCConnection *peer=weakConnection;
            if(owner&&peer){@synchronized(owner){[owner.connections removeObject:peer];}}
        };
        connection.interruptionHandler=^{[weakConnection invalidate];};
        endpoint.idleTimer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_global_queue(QOS_CLASS_UTILITY,0));
        if(!endpoint.idleTimer)return NO;
        // Elapsed-time cleanup must not be extended by a backwards UTC change.
        // Authentication still uses the handler's original two-clock deadline.
        dispatch_source_set_timer(endpoint.idleTimer,dispatch_time(DISPATCH_TIME_NOW,30*NSEC_PER_SEC),DISPATCH_TIME_FOREVER,NSEC_PER_MSEC);
        dispatch_source_set_event_handler(endpoint.idleTimer,^{
            MLVFlowListener *owner=weakOwner;NSXPCConnection *peer=weakConnection;
            if(owner&&peer){@synchronized(owner){
                if([owner.connections containsObject:peer])[peer invalidate];
            }}
        });
        @synchronized(self){
            if(self.stopped)return NO;
            [self.connections addObject:connection];
            [connection activate];dispatch_activate(endpoint.idleTimer);endpoint.timerActive=YES;
        }
        return YES;
    }@catch(NSException *exception){
        @try{[connection invalidate];}@catch(NSException *nested){}
        @synchronized(self){[self.connections removeObject:connection];}
        return NO;
    }
}
- (void)stop {
    NSArray<NSXPCConnection *> *connections;
    @synchronized(self){
        if(self.stopped)return;
        self.stopped=YES;connections=self.connections.allObjects;[self.connections removeAllObjects];
    }
    @try{[self.listener invalidate];}@catch(NSException *exception){}
    for(NSXPCConnection *connection in connections){@try{[connection invalidate];}@catch(NSException *exception){}}
}
- (void)dealloc {
    // Endpoints retain this owner throughout callbacks, so the transferred Rust
    // Arc cannot disappear while a callback still borrows its context.
    if(self.context&&self.releaseContext)self.releaseContext(self.context);
}
@end

void *mlv_flow_listener_start(const char *service,const char *rule,void *context,MLVAuthorize authorize,MLVRelease release) {
    if(!context||!authorize||!release){if(context&&release)release(context);return NULL;}
    if(!service||!rule||getuid()==0||getuid()!=geteuid()||geteuid()==UINT32_MAX){release(context);return NULL;}
    @autoreleasepool{
        MLVFlowListener *owner=nil;
        BOOL adopted=NO;
        @try{
#ifdef MILVAGO_NATIVE_TESTS
            if(atomic_exchange_explicit(&throw_before_adoption,false,memory_order_acq_rel))
                @throw [NSException exceptionWithName:@"MLVSyntheticAllocation" reason:@"synthetic pre-adoption failure" userInfo:nil];
#endif
            owner=[MLVFlowListener new];
            if(!owner)return NULL;
            owner.releaseContext=release;owner.context=context;adopted=YES;
            owner.authorize=authorize;owner.uid=geteuid();
            owner.rule=[[NSString alloc] initWithUTF8String:rule];
            NSString *name=[[NSString alloc] initWithUTF8String:service];
            owner.connections=[NSMutableSet new];
            if(!name||!owner.rule||!owner.connections)return NULL;
            bool expected=false;
            if(!atomic_compare_exchange_strong_explicit(&server_attempted,&expected,true,memory_order_acq_rel,memory_order_acquire))return NULL;
            owner.listener=[[NSXPCListener alloc] initWithMachServiceName:name];
            if(!owner.listener)return NULL;
            owner.listener.delegate=owner;[owner.listener activate];
            return (__bridge_retained void *)owner;
        }@catch(NSException *exception){@try{[owner stop];}@catch(NSException *nested){}return NULL;}
        @finally{if(!adopted)release(context);}
    }
}

#ifdef MILVAGO_NATIVE_TESTS
static void synthetic_release(void *context){atomic_fetch_add_explicit((_Atomic unsigned *)context,1,memory_order_acq_rel);}
static int32_t synthetic_authorize(const void *context,const uint8_t *nonce,uint32_t uid,int32_t pid,uint32_t session){return 0;}
// No listener, namespace, signing check or connection is activated by this test.
// Precise locals make missing ARC exception cleanup observable under optimization.
int32_t mlv_flow_native_exception_cleanup(void){
    if(getuid()==0||getuid()!=geteuid())return 2;
    unsigned before=atomic_load_explicit(&live_endpoints,memory_order_acquire);
    _Atomic unsigned released=0;BOOL threw=NO;
    @autoreleasepool{
        @try{
            __attribute__((objc_precise_lifetime)) MLVFlowListener *owner=[MLVFlowListener new];
            if(!owner)return 3;owner.context=&released;owner.releaseContext=synthetic_release;
            __attribute__((objc_precise_lifetime)) MLVFlowEndpoint *endpoint=[MLVFlowEndpoint new];
            if(!endpoint||!reserve_endpoint())return 3;
            endpoint.reserved=YES;endpoint.owner=owner;
            @throw [NSException exceptionWithName:@"MLVSyntheticCleanup" reason:@"synthetic retained endpoint" userInfo:nil];
        }@catch(NSException *exception){threw=YES;}
    }
    if(!threw||atomic_load_explicit(&live_endpoints,memory_order_acquire)!=before||atomic_load_explicit(&released,memory_order_acquire)!=1)return 1;
    atomic_store_explicit(&throw_before_adoption,true,memory_order_release);
    void *handle=mlv_flow_listener_start("test.synthetic.never-activated","true",&released,synthetic_authorize,synthetic_release);
    if(handle){mlv_flow_listener_stop(handle);return 4;}
    return !atomic_load_explicit(&throw_before_adoption,memory_order_acquire)
        &&atomic_load_explicit(&released,memory_order_acquire)==2?0:5;
}
#endif
void mlv_flow_listener_stop(void *handle) {
    if(!handle)return;
    @autoreleasepool{
        MLVFlowListener *owner=(__bridge_transfer MLVFlowListener *)handle;
        @try{[owner stop];}@catch(NSException *exception){}
    }
}
