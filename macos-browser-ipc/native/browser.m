#import <Foundation/Foundation.h>
#import <mach/mach_time.h>
#include <stdlib.h>
#include <string.h>
#include "browser.h"

static const size_t MLVFrame = 128*1024;
static const uint64_t MLVWindow = 8000000000ull;
uint64_t mlv_browser_continuous_ns(void) {
    mach_timebase_info_data_t info;
    if (mach_timebase_info(&info)!=KERN_SUCCESS || !info.numer || !info.denom) return 0;
    __uint128_t ns=(__uint128_t)mach_continuous_time()*info.numer/info.denom;
    return ns && ns<=UINT64_MAX ? (uint64_t)ns : 0;
}
static void clearBytes(void *pointer,size_t len) { volatile uint8_t *bytes=pointer;while(len--)*bytes++=0; }
static BOOL alive(uint64_t end) { uint64_t now=mlv_browser_continuous_ns();return now && now<end; }

@interface MLVBrowserWait : NSObject
@property(strong) NSLock *lock;
@property(strong) NSData *answer;
@property BOOL done;
@property(strong) dispatch_semaphore_t signal;
@end
@implementation MLVBrowserWait
- (instancetype)init { if((self=[super init])){_lock=[NSLock new];_signal=dispatch_semaphore_create(0);if(!_lock || !_signal)return nil;}return self; }
- (void)finish:(NSData *)data {
    @try {
        [_lock lock];
        @try {
            if(!_done){
                _done=YES;
                @try {if([data isKindOfClass:NSData.class] && data.length>0 && data.length<=MLVFrame)_answer=[data copy];}
                @catch(NSException *exception){(void)exception;_answer=nil;}
                dispatch_semaphore_signal(_signal);
            }
        } @finally {[_lock unlock];}
    } @catch(NSException *exception){(void)exception;dispatch_semaphore_signal(_signal);}
}

@end

int32_t mlv_browser_query(const char *service,const char *rule,const uint8_t *data,size_t len,uint8_t *out,size_t cap,size_t *written,const void *context,MLVBrowserFresh fresh) {
    if(!service || !rule || !data || !len || len>MLVFrame || !out || cap!=MLVFrame || !written || !context || !fresh)return 1;
    *written=0;
    @autoreleasepool {
        NSXPCConnection *connection=nil;
        MLVBrowserWait *wait=nil;
        @try {
            wait=[MLVBrowserWait new];if(!wait)return 1;
            if(!fresh(context))return 2;
            NSString *name=[[NSString alloc]initWithUTF8String:service],*requirement=[[NSString alloc]initWithUTF8String:rule];
            if(!name || !requirement)return 1;
            connection=[[NSXPCConnection alloc]initWithMachServiceName:name options:NSXPCConnectionPrivileged];
            [connection setCodeSigningRequirement:requirement];
            connection.remoteObjectInterface=[NSXPCInterface interfaceWithProtocol:@protocol(MLVBrowserRequest)];
            [connection.remoteObjectInterface setClasses:[NSSet setWithObject:NSData.class] forSelector:@selector(request:reply:) argumentIndex:0 ofReply:YES];
            connection.invalidationHandler=^{[wait finish:nil];};
            connection.interruptionHandler=^{[wait finish:nil];};
            [connection resume];
            id<MLVBrowserRequest> proxy=[connection remoteObjectProxyWithErrorHandler:^(NSError *error){(void)error;[wait finish:nil];}];
            NSData *owned=[NSData dataWithBytes:data length:len];
            [proxy request:owned reply:^(NSData *answer){[wait finish:answer];}];
            while(YES){
                uint64_t left=fresh(context);
                if(!left)return 2;
                int64_t slice=(int64_t)MIN(left,100000000ull);
                if(dispatch_semaphore_wait(wait.signal,dispatch_time(DISPATCH_TIME_NOW,slice))==0)break;
            }
            if(!fresh(context))return 2;
            [wait.lock lock];NSData *answer=wait.answer;[wait.lock unlock];
            if(!answer || answer.length>cap)return 1;
            memcpy(out,answer.bytes,answer.length);
            if(!fresh(context)){clearBytes(out,answer.length);return 2;}
            *written=answer.length;return 0;
        } @catch(NSException *exception){(void)exception;return 1;}
        @finally {@try{[connection invalidate];}@catch(NSException *cleanup){(void)cleanup;}}
    }
}

@class MLVBrowserOwner;
@interface MLVBrowserEndpoint : NSObject <MLVBrowserRequest>
@property(strong) MLVBrowserOwner *owner;
@property(weak) NSXPCConnection *connection;
@property(strong) NSLock *lock;
@property uint32_t uid;
@property uint32_t session;
@property int32_t pid;
@property uint64_t end;
@property BOOL used;
@property BOOL running;
@property BOOL closed;
@property BOOL leased;
@property BOOL timerDrained;
@property BOOL constructing;
@property(strong) dispatch_source_t timer;
- (void)close;
@end
@interface MLVBrowserOwner : NSObject <NSXPCListenerDelegate>
@property(strong) NSXPCListener *listener;
@property(copy) NSString *rule;
@property(strong) NSLock *lock;
@property(strong) NSMutableSet<NSXPCConnection *> *connections;
@property BOOL closed;
@property void *context;
@property MLVBrowserGate gate;
@property MLVBrowserCall call;
@property MLVBrowserRelease releaseContext;
- (void)stop;
- (void)forget:(NSXPCConnection *)connection;
@end
@implementation MLVBrowserEndpoint
- (instancetype)init {if((self=[super init])){_lock=[NSLock new];_timerDrained=YES;_constructing=YES;if(!_lock)return nil;}return self;}
- (void)releaseLeaseIfDrained {
    if(_leased && !_running && !_constructing && _timerDrained){_leased=NO;_owner.gate(_owner.context,_uid,2);}
}
- (void)close {
    [_lock lock];BOOL first=!_closed;_closed=YES;
    [self releaseLeaseIfDrained];dispatch_source_t timer=first?_timer:nil;[_lock unlock];
    if(timer)dispatch_source_cancel(timer);
    if(first){@try{[_connection invalidate];}@catch(NSException *exception){(void)exception;}}
}
- (void)constructionDidFinish {
    [_lock lock];_constructing=NO;[self releaseLeaseIfDrained];[_lock unlock];
}
- (void)cancelTimerIfClosed {
    [_lock lock];dispatch_source_t timer=_closed?_timer:nil;[_lock unlock];
    if(timer)dispatch_source_cancel(timer);
}
- (void)timerDidDrain {
    [_lock lock];_timer=nil;_timerDrained=YES;[self releaseLeaseIfDrained];[_lock unlock];
}
- (void)dealloc {if(_leased)_owner.gate(_owner.context,_uid,2);}
- (void)request:(NSData *)data reply:(void (^)(NSData *))reply {
    __attribute__((objc_precise_lifetime)) MLVBrowserEndpoint *lifetime=self;(void)lifetime;
    [_lock lock];
    BOOL allowed=!_used && !_closed && alive(_end);
    if(allowed){_used=YES;_running=YES;}
    [_lock unlock];
    if(!allowed){@try{reply(nil);}@catch(NSException *exception){(void)exception;}@finally{[self close];}return;}
    uint8_t *out=NULL;size_t written=0;NSData *answer=nil;
    @try {
        NSXPCConnection *caller=NSXPCConnection.currentConnection;
        if(caller!=_connection || caller.effectiveUserIdentifier!=_uid || caller.processIdentifier!=_pid || (uint32_t)caller.auditSessionIdentifier!=_session) return;
        if(![data isKindOfClass:NSData.class] || !data.length || data.length>MLVFrame || !_owner.gate(_owner.context,_uid,1))return;
        NSData *owned=[data copy];out=malloc(MLVFrame);if(!out)return;
        if(_owner.call(_owner.context,_uid,_pid,_session,_end,owned.bytes,owned.length,out,MLVFrame,&written)==0 && written && written<=MLVFrame && alive(_end))
            answer=[NSData dataWithBytes:out length:written];
    } @catch(NSException *exception){(void)exception;}
    @finally {
        if(out){clearBytes(out,MLVFrame);free(out);}
        [_lock lock];if(_closed || !alive(_end))answer=nil;[_lock unlock];
        @try {reply(answer);}@catch(NSException *exception){(void)exception;}
        @finally {
            answer=nil;
            [_lock lock];_running=NO;[self releaseLeaseIfDrained];[_lock unlock];
            [self close];
        }
    }
}
@end

@implementation MLVBrowserOwner
- (instancetype)init {if((self=[super init])){_lock=[NSLock new];_connections=[NSMutableSet new];if(!_lock || !_connections)return nil;}return self;}
- (void)dealloc {if(_context && _releaseContext)_releaseContext(_context);}
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection {
    uint64_t now=mlv_browser_continuous_ns();
    if(!now || now>UINT64_MAX-MLVWindow)return NO;
    __attribute__((objc_precise_lifetime)) MLVBrowserOwner *lifetime=self;(void)lifetime;
    (void)listener;
    uint32_t uid=connection.effectiveUserIdentifier;int32_t pid=connection.processIdentifier;
    if(!uid || uid==UINT32_MAX || pid<=0)return NO;
    MLVBrowserEndpoint *endpoint=nil;
    @try {
        endpoint=[MLVBrowserEndpoint new];if(!endpoint)return NO;
        endpoint.owner=self;endpoint.connection=connection;
        endpoint.uid=uid;endpoint.pid=pid;endpoint.session=connection.auditSessionIdentifier;endpoint.end=now+MLVWindow;
        [connection setCodeSigningRequirement:_rule];
        connection.exportedInterface=[NSXPCInterface interfaceWithProtocol:@protocol(MLVBrowserRequest)];
        [connection.exportedInterface setClasses:[NSSet setWithObject:NSData.class] forSelector:@selector(request:reply:) argumentIndex:0 ofReply:NO];
        [_lock lock];
        @try {
            if(_closed || !_gate(_context,uid,0))return NO;
            endpoint.leased=YES;[_connections addObject:connection];
        } @finally {[_lock unlock];}
        connection.exportedObject=endpoint;
        __weak MLVBrowserEndpoint *weakEndpoint=endpoint;
        __weak MLVBrowserOwner *weakOwner=self;
        __weak NSXPCConnection *weakConnection=connection;
        connection.invalidationHandler=^{
            @try {
                [weakEndpoint close];MLVBrowserOwner *owner=weakOwner;NSXPCConnection *c=weakConnection;
                if(owner && c)[owner forget:c];
            } @catch(NSException *exception){(void)exception;}
        };
        connection.interruptionHandler=^{@try{[weakEndpoint close];}@catch(NSException *exception){(void)exception;}};
        dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_global_queue(QOS_CLASS_UTILITY,0));
        if(!timer){[endpoint close];[self forget:connection];return NO;}
        [endpoint.lock lock];endpoint.timer=timer;endpoint.timerDrained=NO;[endpoint.lock unlock];
        dispatch_source_set_event_handler(timer,^{@try{[endpoint close];}@catch(NSException *exception){(void)exception;}});
        // Keep the quota until the cancelled source's retained endpoint is drained.
        dispatch_source_set_cancel_handler(timer,^{@try{[endpoint timerDidDrain];}@catch(NSException *exception){(void)exception;}});
        uint64_t current=mlv_browser_continuous_ns();
        uint64_t left=current && current<endpoint.end ? endpoint.end-current : 1;
        dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,(int64_t)left),DISPATCH_TIME_FOREVER,0);
        dispatch_activate(timer);[endpoint cancelTimerIfClosed];
        [connection resume];return YES;
    } @catch(NSException *exception){(void)exception;[endpoint close];[self forget:connection];return NO;}
    @finally {[endpoint constructionDidFinish];}
}
- (void)forget:(NSXPCConnection *)connection {
    [_lock lock];@try {[_connections removeObject:connection];}@finally {[_lock unlock];}
}
- (void)stop {
    NSArray *connections=nil;
    [_lock lock];@try {_closed=YES;connections=[_connections allObjects];[_connections removeAllObjects];}@finally {[_lock unlock];}
    [_listener invalidate];for(NSXPCConnection *connection in connections)[connection invalidate];
}
@end

void *mlv_browser_listener_start(const char *service,const char *rule,void *context,MLVBrowserGate gate,MLVBrowserCall call,MLVBrowserRelease releaseContext) {
    @autoreleasepool {
        MLVBrowserOwner *owner=nil;BOOL adopted=NO;
        @try {
            owner=[MLVBrowserOwner new];if(!owner)return NULL;
            owner.context=context;owner.gate=gate;owner.call=call;owner.releaseContext=releaseContext;adopted=YES;
            if(!service || !rule || !context || !gate || !call || !releaseContext)return NULL;
            NSString *name=[[NSString alloc]initWithUTF8String:service];owner.rule=[[NSString alloc]initWithUTF8String:rule];
            if(!name || !owner.rule)return NULL;
            owner.listener=[[NSXPCListener alloc]initWithMachServiceName:name];if(!owner.listener)return NULL;
            [owner.listener setConnectionCodeSigningRequirement:owner.rule];owner.listener.delegate=owner;[owner.listener activate];
            return (__bridge_retained void *)owner;
        } @catch(NSException *exception){(void)exception;@try{[owner stop];}@catch(NSException *cleanup){(void)cleanup;}return NULL;}
        @finally {if(!adopted && context && releaseContext)releaseContext(context);}
    }
}
void mlv_browser_listener_stop(void *handle) {
    if(handle){MLVBrowserOwner *owner=(__bridge_transfer MLVBrowserOwner *)handle;
        @try{[owner stop];}@catch(NSException *exception){(void)exception;}}
}
