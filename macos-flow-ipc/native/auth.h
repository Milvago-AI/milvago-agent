#ifndef MILVAGO_FLOW_AUTH_H
#define MILVAGO_FLOW_AUTH_H
#include <stdint.h>
#ifdef __OBJC__
@class NSData;
// No data plane, file descriptor or Mach right is accepted by this interface.
@protocol MLVFlowAuthentication
- (void)authenticate:(NSData *)nonce reply:(void (^)(NSData *response))reply;
@end
#endif
// Synchronous borrowed inputs. Asynchronous blocks retain native-owned copies.
typedef uint64_t (*MLVFresh)(const void *context);
uint64_t mlv_flow_continuous_ns(void);
typedef struct { uint32_t audit[8]; uint32_t uid; int32_t pid; } MLVIdentity;
// Output is written only by the synchronous call after its final deadline check.
int32_t mlv_flow_query(const char *service,const char *requirement,
    const uint8_t nonce[32],MLVIdentity *identity,const void *context,MLVFresh fresh);
typedef int32_t (*MLVAuthorize)(const void *,const uint8_t *,uint32_t,int32_t,uint32_t);
typedef void (*MLVRelease)(void *);
// Callbacks must be non-null. Takes context on every valid ABI path.
// Stop consumes the returned owner exactly once.
void *mlv_flow_listener_start(const char *service,const char *rule,void *context,MLVAuthorize authorize,MLVRelease release);
void mlv_flow_listener_stop(void *handle);

#endif
