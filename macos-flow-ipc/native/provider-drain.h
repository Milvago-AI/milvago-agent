#ifndef MLV_PROVIDER_DRAIN_H
#define MLV_PROVIDER_DRAIN_H
#include <stdbool.h>
#include <stdint.h>

// All accesses belong to the Provider's same synchronization domain. A zeroed
// value admits callbacks; it never represents OS, flow or process authority.
typedef struct {
    uint32_t callbacks;
    bool closed, claimed, fault;
} MLVProviderDrain;
#define MLV_PROVIDER_CALLBACK_LIMIT 4096u

static inline bool mlv_provider_callback_enter(MLVProviderDrain *value) {
    if (value->closed || value->fault) return false;
    if (value->callbacks >= MLV_PROVIDER_CALLBACK_LIMIT) {
        value->fault = true; return false;
    }
    value->callbacks++; return true;
}
static inline void mlv_provider_callback_leave(MLVProviderDrain *value) {
    if (!value->callbacks) { value->fault = true; return; }
    value->callbacks--;
}
static inline bool mlv_provider_callback_close(MLVProviderDrain *value) {
    if (value->closed) return false;
    value->closed = true; return true;
}
static inline bool mlv_provider_callback_claim(MLVProviderDrain *value) {
    if (!value->closed || value->callbacks || value->fault || value->claimed) return false;
    value->claimed = true; return true;
}
#endif
