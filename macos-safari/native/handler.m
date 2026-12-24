#import <Foundation/Foundation.h>
#import <SafariServices/SafariServices.h>
#include <math.h>
#include "safari.h"

static const NSUInteger FrameLimit=128*1024;
static NSDictionary *refused(void){return @{@"ok":@NO,@"error":@"operation_refused"};}
static void replyContext(NSExtensionContext *context,NSDictionary *answer) {
    NSArray *items=nil;
    @try {
        NSExtensionItem *item=[NSExtensionItem new];item.userInfo=@{SFExtensionMessageKey:answer?:refused()};
        items=@[item];
    } @catch(NSException *exception){(void)exception;}
    // An exception after this invocation is an unknown outcome, never a retry.
    @try{[context completeRequestReturningItems:items completionHandler:nil];}@catch(NSException *exception){(void)exception;}
}
// Walk a bounded Foundation JSON graph before serialization allocates another
// copy. Inputs are still untrusted when Safari has decoded their IPC envelope.
static BOOL boundedJSON(id value,unsigned depth,NSUInteger *nodes,NSUInteger *bytes,NSHashTable *stack) {
    if(depth>32 || ++*nodes>4096 || *bytes>FrameLimit)return NO;
    if([value isKindOfClass:NSString.class]){
        NSString *text=value;if(text.length>FrameLimit)return NO;
        NSUInteger length=[text lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if(length>FrameLimit-*bytes)return NO;*bytes+=length;return YES;
    }
    if(value==NSNull.null){if(*bytes>FrameLimit-4)return NO;*bytes+=4;return YES;}
    if([value isKindOfClass:NSNumber.class]){
        if(!isfinite([value doubleValue]) || *bytes>FrameLimit-64)return NO;*bytes+=64;return YES;
    }
    BOOL array=[value isKindOfClass:NSArray.class],object=[value isKindOfClass:NSDictionary.class];
    if(!array && !object)return NO;
    if([stack containsObject:value])return NO;
    NSUInteger count=[value count];
    if(count>(array?2048:256) || count>FrameLimit/4 || count*4>FrameLimit-*bytes)return NO;
    *bytes+=count*4;[stack addObject:value];BOOL ok=YES;
    if(array){
        for(id child in value){if(!boundedJSON(child,depth+1,nodes,bytes,stack)){ok=NO;break;}}
    }else{
        for(id key in value){
            if(![key isKindOfClass:NSString.class] || !boundedJSON(key,depth+1,nodes,bytes,stack)
                || !boundedJSON([value objectForKey:key],depth+1,nodes,bytes,stack)){ok=NO;break;}
        }
    }
    [stack removeObject:value];return ok;
}
static void clearBytes(void *pointer,NSUInteger length){
    volatile unsigned char *p=pointer;while(length--)*p++=0;
}
@interface MLVSafariOwner:NSObject {
    NSLock *_lock;
    BOOL _completed;
    void *_handle;
    NSExtensionContext *_context;
    dispatch_source_t _timer;
}
- (instancetype)initWithContext:(NSExtensionContext *)context handle:(void *)handle;
- (BOOL)live;
- (void)startTimer;
- (void)finish:(NSDictionary *)answer;
- (void)perform:(NSData *)request;
@end
@implementation MLVSafariOwner
- (instancetype)initWithContext:(NSExtensionContext *)context handle:(void *)handle {
    if((self=[super init])){
        _lock=[NSLock new];if(!_lock)return nil;
        _context=context;_handle=handle;
    }
    return self;
}
- (void)dealloc {
    if(_timer)dispatch_source_cancel(_timer);
    if(_handle)mlv_safari_end(_handle);
}
- (BOOL)live {
    [_lock lock];BOOL live=NO;
    @try{live=!_completed && mlv_safari_remaining(_handle)>0;}@finally{[_lock unlock];}
    return live;
}
- (void)startTimer {
    uint64_t left=mlv_safari_remaining(_handle);
    if(!left){[self finish:nil];return;}
    dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0));
    if(!timer){[self finish:nil];return;}
    __weak MLVSafariOwner *weak=self;
    dispatch_source_set_event_handler(timer,^{MLVSafariOwner *owner=weak;if(owner)[owner finish:nil];});
    dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,(int64_t)left),DISPATCH_TIME_FOREVER,0);
    _timer=timer;dispatch_activate(timer);
}
- (void)finish:(NSDictionary *)answer {
    NSExtensionContext *context=nil;dispatch_source_t timer=nil;
    [_lock lock];
    @try {
        if(_completed)return;
        _completed=YES;context=_context;_context=nil;timer=_timer;_timer=nil;
        if(!mlv_safari_remaining(_handle))answer=nil;
    } @finally {[_lock unlock];}
    if(timer)dispatch_source_cancel(timer);
    replyContext(context,answer?:refused());
}
- (void)perform:(NSData *)request {
    @autoreleasepool {
        NSMutableData *answer=nil;
        @try {
            if(![self live]){[self finish:nil];return;}
            answer=[NSMutableData dataWithLength:FrameLimit];size_t length=0;
            int32_t result=mlv_safari_call(_handle,request.bytes,request.length,answer.mutableBytes,answer.length,&length);
            if(result!=0 || length==0 || length>FrameLimit || ![self live]){[self finish:nil];return;}
            answer.length=length;
            id value=[NSJSONSerialization JSONObjectWithData:answer options:0 error:NULL];
            [self finish:[value isKindOfClass:NSDictionary.class]?value:nil];
        } @catch(NSException *exception){(void)exception;[self finish:nil];}
        @finally {if(answer.length)clearBytes(answer.mutableBytes,answer.length);}
    }
}
@end

@interface MLVSafariRequestHandler:NSObject<NSExtensionRequestHandling>
@end
@implementation MLVSafariRequestHandler
- (void)beginRequestWithExtensionContext:(NSExtensionContext *)context {
    // The handle captures the original clock before input decoding or queueing.
    void *handle=mlv_safari_begin();MLVSafariOwner *owner=nil;
    @try {
        if(!handle){replyContext(context,refused());return;}
        owner=[[MLVSafariOwner alloc]initWithContext:context handle:handle];
        if(!owner){mlv_safari_end(handle);handle=NULL;replyContext(context,refused());return;}
        handle=NULL;[owner startTimer];
        NSArray *items=context.inputItems;
        if(items.count!=1){[owner finish:nil];return;}
        id item=items.firstObject;
        if(![item isKindOfClass:NSExtensionItem.class]){[owner finish:nil];return;}
        id message=[item userInfo][SFExtensionMessageKey];
        if(![message isKindOfClass:NSDictionary.class]){[owner finish:nil];return;}
        NSUInteger nodes=0,bytes=0;
        NSHashTable *stack=[NSHashTable hashTableWithOptions:NSPointerFunctionsStrongMemory|NSPointerFunctionsObjectPointerPersonality];
        if(!boundedJSON(message,0,&nodes,&bytes,stack) || ![owner live]){[owner finish:nil];return;}
        NSData *request=[NSJSONSerialization dataWithJSONObject:message options:0 error:NULL];
        if(!request.length || request.length>FrameLimit || ![owner live]){[owner finish:nil];return;}
        // The worker retains the handle's quota even if its timer replies first.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{[owner perform:request];});
    } @catch(NSException *exception){
        (void)exception;if(owner)[owner finish:nil];else{if(handle)mlv_safari_end(handle);replyContext(context,refused());}
    }
}
@end
