#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#include <bsm/libbsm.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>
#include "auth.h"

static _Atomic unsigned live_clients=0;
uint64_t mlv_flow_continuous_ns(void){
    struct timespec value;
    if(clock_gettime(CLOCK_MONOTONIC_RAW,&value)!=0||value.tv_sec<0||value.tv_nsec<0||value.tv_nsec>=1000000000)return 0;
    uint64_t seconds=(uint64_t)value.tv_sec;
    if(seconds>(UINT64_MAX-(uint64_t)value.tv_nsec)/1000000000)return 0;
    return seconds*1000000000+(uint64_t)value.tv_nsec;
}
@interface MLVAuthState : NSObject
@property (strong) dispatch_semaphore_t semaphore;
@property (strong) NSData *nonce;
@property MLVIdentity identity;
@property BOOL completed;
@property BOOL accepted;
@property BOOL reserved;
- (void)complete:(const MLVIdentity *)identity;
@end
@implementation MLVAuthState
- (void)complete:(const MLVIdentity *)identity {
    @synchronized(self){
        if(self.completed)return;
        self.completed=YES;self.accepted=identity!=NULL;
        if(identity)self.identity=*identity;
    }
    dispatch_semaphore_signal(self.semaphore);
}
- (void)dealloc {
    if(self.reserved)atomic_fetch_sub_explicit(&live_clients,1,memory_order_acq_rel);
}
@end

static BOOL reserve(void) {
    unsigned count=atomic_load_explicit(&live_clients,memory_order_acquire);
    while(count<16){
        if(atomic_compare_exchange_weak_explicit(&live_clients,&count,count+1,memory_order_acq_rel,memory_order_acquire))return YES;
    }return NO;
}
_Static_assert(sizeof(MLVIdentity)==40,"unexpected identity layout");
_Static_assert(sizeof(audit_token_t)==32,"unexpected audit token layout");
int32_t mlv_flow_query(const char *service,const char *requirement,const uint8_t nonce[32],
    MLVIdentity *identity,const void *context,MLVFresh fresh) {
    if(!service||!requirement||!nonce||!identity||!context||!fresh)return 1;
    uint64_t initial=fresh(context);
    if(!initial)return 2;if(initial>30000000000ULL)return 1;
    @autoreleasepool{
        MLVAuthState *state=[MLVAuthState new];
        if(!state)return 1;
        NSXPCConnection *connection=nil;
        @try{
            if(!reserve())return 1;state.reserved=YES;
            state.semaphore=dispatch_semaphore_create(0);
            state.nonce=[NSData dataWithBytes:nonce length:32];
            if(!state.semaphore||!state.nonce)return 1;
            NSString *name=[[NSString alloc] initWithUTF8String:service];
            NSString *rule=[[NSString alloc] initWithUTF8String:requirement];
            if(!name||!rule)return 1;
            // Fixed privileged routing prevents an unprivileged namespace shadow.
            // Signature checking protects received replies, not this empty call.
            connection=[[NSXPCConnection alloc] initWithMachServiceName:name options:NSXPCConnectionPrivileged];
            connection.remoteObjectInterface=[NSXPCInterface interfaceWithProtocol:@protocol(MLVFlowAuthentication)];
            [connection setCodeSigningRequirement:rule];
            __weak MLVAuthState *weakState=state;
            __weak NSXPCConnection *weakConnection=connection;
            connection.interruptionHandler=^{[weakState complete:NULL];};
            connection.invalidationHandler=^{[weakState complete:NULL];};
            [connection resume];
            id<MLVFlowAuthentication> proxy=[connection remoteObjectProxyWithErrorHandler:^(NSError *error){[state complete:NULL];}];
            [proxy authenticate:state.nonce reply:^(NSData *response){
                // This handler is delivered only after the XPC runtime checks
                // the pinned peer requirement. Never derive identity from PID alone.
                NSXPCConnection *peer=weakConnection;
                BOOL valid=peer&&peer.effectiveUserIdentifier!=0&&peer.effectiveUserIdentifier!=UINT32_MAX
                    &&peer.processIdentifier>0&&[response isKindOfClass:NSData.class]&&response.length==64;
                MLVIdentity owned={0};
                if(valid){
                    const uint8_t *bytes=response.bytes;
                    valid=bytes&&memcmp(bytes,state.nonce.bytes,32)==0;
                    if(valid){
                        audit_token_t token;memcpy(&token,bytes+32,sizeof(token));
                        valid=audit_token_to_euid(token)==peer.effectiveUserIdentifier&&audit_token_to_pid(token)==peer.processIdentifier;
                        if(valid){memcpy(owned.audit,&token,sizeof(token));owned.uid=peer.effectiveUserIdentifier;owned.pid=peer.processIdentifier;}
                    }
                }
                [state complete:valid?&owned:NULL];
            }];
            while(YES){
                // This pointer is borrowed only by this synchronous stack.
                // Async handlers above capture native-owned state exclusively.
                uint64_t left=fresh(context);
                if(!left)return 2;if(left>30000000000ULL)return 1;
                // Short waits check original UTC after suspension/clock changes.
                int64_t slice=(int64_t)MIN(left,50000000ULL);
                if(dispatch_semaphore_wait(state.semaphore,dispatch_time(DISPATCH_TIME_NOW,slice))==0){
                    if(!fresh(context))return 2;
                    @synchronized(state){
                        if(!state.completed||!state.accepted)return 1;
                        *identity=state.identity;return 0;
                    }
                }
            }
        }@catch(NSException *exception){return 1;}
        @finally{@try{[connection invalidate];}@catch(NSException *exception){}}
    }
}
