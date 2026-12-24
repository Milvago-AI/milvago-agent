#ifndef MILVAGO_NETWORK_LIFECYCLE_H
#define MILVAGO_NETWORK_LIFECYCLE_H
#include <stdint.h>
typedef enum { MLVNetworkNone, MLVNetworkActivation, MLVNetworkRetirement } MLVNetworkOperation;
typedef struct { uint64_t generation; uint32_t owner, quarantined; } MLVNetworkLifecycleState;
// A missing state returns zero and never grants or releases a reservation.
#ifdef __OBJC__
#define MLV_C_NULLABLE _Nullable
#else
#define MLV_C_NULLABLE
#endif
int mlv_network_available(const MLVNetworkLifecycleState *MLV_C_NULLABLE state);
uint64_t mlv_network_acquire(MLVNetworkLifecycleState *MLV_C_NULLABLE state, MLVNetworkOperation operation);
int mlv_network_owns(const MLVNetworkLifecycleState *MLV_C_NULLABLE state, MLVNetworkOperation operation, uint64_t ticket);
int mlv_network_release(MLVNetworkLifecycleState *MLV_C_NULLABLE state, MLVNetworkOperation operation, uint64_t ticket);
int mlv_network_quarantine(MLVNetworkLifecycleState *MLV_C_NULLABLE state, MLVNetworkOperation operation, uint64_t ticket);
#undef MLV_C_NULLABLE
#ifdef __OBJC__
#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
@class NETransparentProxyManager;
BOOL mlv_network_configuration_recognized(NETransparentProxyManager *manager, NSString *identifier);
// One instance shared by both controllers; all methods belong to the main queue.
@interface MLVNetworkLifecycle : NSObject
@property(readonly) BOOL available;
- (uint64_t)acquire:(MLVNetworkOperation)operation;
- (BOOL)owns:(MLVNetworkOperation)operation ticket:(uint64_t)ticket;
- (BOOL)release:(MLVNetworkOperation)operation ticket:(uint64_t)ticket;
- (void)authorize:(MLVNetworkOperation)operation ticket:(uint64_t)ticket completion:(void (^)(BOOL allowed))completion;
- (void)validate:(MLVNetworkOperation)operation ticket:(uint64_t)ticket completion:(void (^)(BOOL allowed))completion;
- (BOOL)permits:(MLVNetworkOperation)operation ticket:(uint64_t)ticket;
- (void)settle:(MLVNetworkOperation)operation ticket:(uint64_t)ticket completion:(void (^)(BOOL released))completion;
- (void)settleObservedRetirement:(uint64_t)ticket completion:(void (^)(BOOL released))completion;
- (void)quarantine:(MLVNetworkOperation)operation ticket:(uint64_t)ticket;
@end
NS_ASSUME_NONNULL_END
#endif
#endif
