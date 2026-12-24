#ifndef MILVAGO_BROWSER_IPC_H
#define MILVAGO_BROWSER_IPC_H
#include <stdint.h>
#include <stddef.h>
#ifdef __OBJC__
@class NSData;
@protocol MLVBrowserRequest
- (void)request:(NSData *)data reply:(void (^)(NSData *answer))reply;
@end
#endif
typedef uint64_t (*MLVBrowserFresh)(const void *);
typedef int32_t (*MLVBrowserGate)(const void *,uint32_t,int32_t);
typedef int32_t (*MLVBrowserCall)(const void *,uint32_t,int32_t,uint32_t,uint64_t,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
typedef void (*MLVBrowserRelease)(void *);
uint64_t mlv_browser_continuous_ns(void);
int32_t mlv_browser_query(const char *,const char *,const uint8_t *,size_t,uint8_t *,size_t,size_t *,const void *,MLVBrowserFresh);
// Takes the callback context on every path. Stop consumes the owner once;
// exported objects retain that owner until native callbacks are quiescent.
void *mlv_browser_listener_start(const char *,const char *,void *,MLVBrowserGate,MLVBrowserCall,MLVBrowserRelease);
void mlv_browser_listener_stop(void *);
#endif
