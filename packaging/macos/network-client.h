#ifndef MILVAGO_NETWORK_CLIENT_H
#define MILVAGO_NETWORK_CLIENT_H
#include "network-lifecycle.h"
#include <stddef.h>
typedef enum { MLVNetworkActivate = 1, MLVNetworkRetire, MLVNetworkStatus,
    MLVNetworkSettle, MLVNetworkValidate, MLVNetworkObserveRetirement } MLVNetworkAction;
typedef enum { MLVNetworkGranted = 1, MLVNetworkPending, MLVNetworkSettled,
    MLVNetworkIdle, MLVNetworkBusy, MLVNetworkValidated } MLVNetworkOutcome;
typedef struct { uint64_t continuous_ns, monotonic_ns, utc_ms; } MLVNetworkClock;
typedef struct {
    MLVNetworkOutcome outcome;
    MLVNetworkOperation operation;
    uint8_t ticket[16], boot[16];
    uint32_t retiring, ttl_ms;
    uint64_t expires_ms;
} MLVNetworkReply;
// These byte/clock predicates neither authenticate a sender nor mint authority.
// Ticketless actions accept a null ticket. Missing required buffers return failure.
#ifdef __OBJC__
#define MLV_C_NULLABLE _Nullable
#else
#define MLV_C_NULLABLE
#endif
int mlv_network_request(MLVNetworkAction action, const uint8_t ticket[MLV_C_NULLABLE 16], uint32_t words[MLV_C_NULLABLE 8]);
int mlv_network_reply(MLVNetworkAction action, const uint8_t ticket[MLV_C_NULLABLE 16], const uint32_t words[MLV_C_NULLABLE 16], MLVNetworkReply *MLV_C_NULLABLE reply);
int mlv_network_grant_envelope(const uint32_t *MLV_C_NULLABLE words, size_t count, uint32_t inbox, uint32_t id, uint32_t audit[MLV_C_NULLABLE 8]);
int mlv_network_response_envelope(const uint32_t *MLV_C_NULLABLE words, size_t count, uint32_t inbox, uint32_t id, uint32_t audit[MLV_C_NULLABLE 8]);
int mlv_network_exchange_live(MLVNetworkClock before, MLVNetworkClock now);
int mlv_network_permission_live(const MLVNetworkReply *MLV_C_NULLABLE reply, MLVNetworkClock before, MLVNetworkClock now);
#undef MLV_C_NULLABLE
#ifdef __OBJC__
NS_ASSUME_NONNULL_BEGIN
// Only the native authenticated exchange has a receipt constructor.
@interface MLVNetworkReceipt : NSObject
- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;
@property(readonly) NSUUID *ticket;
@property(readonly) NSUUID *boot;
@property(readonly) MLVNetworkOperation operation;
@property(readonly) MLVNetworkOutcome outcome;
- (BOOL)permits:(MLVNetworkOperation)operation;
@end
@interface MLVNetworkClient : NSObject
// Called on main; completion is delivered on main exactly once. Uncertainty
// retires the process client rather than retrying an operation that may persist.
- (void)exchange:(MLVNetworkAction)action ticket:(nullable NSUUID *)ticket
    completion:(void (^)(MLVNetworkReceipt * _Nullable receipt, BOOL uncertain))completion;
@end
NS_ASSUME_NONNULL_END
#endif
#endif
