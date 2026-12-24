#include "network-lifecycle.h"
static int valid(const MLVNetworkLifecycleState *s) {
    return s && s->owner <= MLVNetworkRetirement && s->quarantined <= 1
        && (!s->owner || s->generation);
}
int mlv_network_available(const MLVNetworkLifecycleState *s) {
    return valid(s) && !s->owner && !s->quarantined && s->generation != UINT64_MAX;
}
uint64_t mlv_network_acquire(MLVNetworkLifecycleState *s, MLVNetworkOperation operation) {
    if (!mlv_network_available(s) || (operation != MLVNetworkActivation && operation != MLVNetworkRetirement)) return 0;
    s->owner = (uint32_t)operation; return ++s->generation;
}
int mlv_network_owns(const MLVNetworkLifecycleState *s, MLVNetworkOperation operation, uint64_t ticket) {
    return valid(s) && !s->quarantined && ticket && ticket == s->generation
        && (operation == MLVNetworkActivation || operation == MLVNetworkRetirement) && s->owner == (uint32_t)operation;
}
int mlv_network_release(MLVNetworkLifecycleState *s, MLVNetworkOperation operation, uint64_t ticket) {
    if (!mlv_network_owns(s, operation, ticket)) return 0;
    s->owner = MLVNetworkNone; return 1;
}
int mlv_network_quarantine(MLVNetworkLifecycleState *s, MLVNetworkOperation operation, uint64_t ticket) {
    if (!mlv_network_owns(s, operation, ticket)) return 0;
    s->quarantined = 1; return 1;
}
