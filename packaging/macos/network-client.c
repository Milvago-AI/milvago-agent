#include "network-client.h"
#include <string.h>
#include <limits.h>
#define MAGIC 0x4d4c564eU
static int filled(const uint8_t *bytes, size_t count, uint8_t value) {
    for (size_t i = 0; i < count; i++) if (bytes[i] != value) return 0;
    return 1;
}
static int uuid_valid(const uint8_t *bytes) { return bytes && !filled(bytes, 16, 0) && !filled(bytes, 16, 255); }
static uint32_t word(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void bytes(uint32_t v, uint8_t *p) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
int mlv_network_request(MLVNetworkAction action, const uint8_t ticket[16], uint32_t out[8]) {
    if (!out) return 0;
    memset(out, 0, 32);
    if (action < MLVNetworkActivate || action > MLVNetworkObserveRetirement) return 0;
    int needs = action == MLVNetworkSettle || action == MLVNetworkValidate || action == MLVNetworkObserveRetirement;
    if (needs ? !uuid_valid(ticket) : ticket && !filled(ticket, 16, 0)) return 0;
    out[0] = MAGIC; out[1] = 1; out[2] = action;
    if (needs) for (unsigned i = 0; i < 4; i++) out[3 + i] = word(ticket + 4 * i);
    return 1;
}
int mlv_network_reply(MLVNetworkAction action, const uint8_t ticket[16], const uint32_t w[16], MLVNetworkReply *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    uint32_t request[8];
    if (!w || !mlv_network_request(action, ticket, request) || w[0] != MAGIC || w[1] != 1
        || w[2] < 1 || w[2] > 6 || w[12] > 1) return 0;
    MLVNetworkReply r = {0}; r.outcome = w[2]; r.operation = w[3]; r.retiring = w[12];
    for (unsigned i = 0; i < 4; i++) { bytes(w[4 + i], r.ticket + i * 4); bytes(w[8 + i], r.boot + i * 4); }
    r.expires_ms = ((uint64_t)w[13] << 32) | w[14]; r.ttl_ms = w[15];
    int empty = r.outcome == MLVNetworkIdle || r.outcome == MLVNetworkBusy;
    if (empty) {
        if (r.operation != MLVNetworkNone || !filled(r.ticket, 16, 0) || !filled(r.boot, 16, 0)) return 0;
    } else if ((r.operation != MLVNetworkActivation && r.operation != MLVNetworkRetirement)
        || !uuid_valid(r.ticket) || !uuid_valid(r.boot) || (r.operation == MLVNetworkRetirement && !r.retiring)) return 0;
    int permit = r.outcome == MLVNetworkGranted || r.outcome == MLVNetworkValidated;
    if (permit && r.operation == MLVNetworkActivation) {
        if (r.retiring || !r.expires_ms || r.expires_ms > INT64_MAX || !r.ttl_ms || r.ttl_ms > 30000) return 0;
    } else if (r.expires_ms || r.ttl_ms) return 0;
    switch (action) {
        case MLVNetworkActivate: if (r.outcome != MLVNetworkGranted || r.operation != MLVNetworkActivation) return 0; break;
        case MLVNetworkRetire: if (r.outcome != MLVNetworkGranted || r.operation != MLVNetworkRetirement) return 0; break;
        case MLVNetworkStatus: if (permit) return 0; break;
        case MLVNetworkSettle: if (r.outcome != MLVNetworkSettled || memcmp(ticket, r.ticket, 16)) return 0; break;
        case MLVNetworkValidate: if (r.outcome != MLVNetworkValidated || memcmp(ticket, r.ticket, 16)) return 0; break;
        case MLVNetworkObserveRetirement: if (r.outcome != MLVNetworkSettled || r.operation != MLVNetworkRetirement || memcmp(ticket, r.ticket, 16)) return 0; break;
        default: return 0;
    }
    *out = r; return 1;
}
static int envelope(const uint32_t *w, size_t count, uint32_t inbox, uint32_t id, int grant, uint32_t audit[8]) {
    size_t trailer = grant ? 6 : 22;
    if (!w || !audit || count != trailer + 13 || !inbox || inbox == UINT32_MAX || !id || id > INT32_MAX
        || w[0] != (grant ? 17U | (18U << 8) : 18U << 8) || w[1] != trailer * 4
        || w[3] != inbox || w[4] || w[5] != id || w[trailer] || w[trailer + 1] != 52
        || (grant ? !w[2] || w[2] == UINT32_MAX : w[2] != 0)) return 0;
    uint32_t any = 0, all = UINT32_MAX;
    for (unsigned i = 0; i < 8; i++) { any |= w[trailer + 5 + i]; all &= w[trailer + 5 + i]; }
    if (!any || all == UINT32_MAX) return 0;
    memcpy(audit, w + trailer + 5, 32); return 1;
}
int mlv_network_grant_envelope(const uint32_t *w, size_t n, uint32_t p, uint32_t id, uint32_t a[8]) { return envelope(w, n, p, id, 1, a); }
int mlv_network_response_envelope(const uint32_t *w, size_t n, uint32_t p, uint32_t id, uint32_t a[8]) { return envelope(w, n, p, id, 0, a); }
static int clocks(MLVNetworkClock a, MLVNetworkClock b, uint64_t ns) {
    return a.continuous_ns && a.monotonic_ns && a.utc_ms && a.utc_ms <= INT64_MAX
        && b.continuous_ns >= a.continuous_ns && b.monotonic_ns >= a.monotonic_ns
        && b.utc_ms >= a.utc_ms && b.utc_ms <= INT64_MAX
        && b.continuous_ns - a.continuous_ns < ns && b.monotonic_ns - a.monotonic_ns < ns
        && b.utc_ms - a.utc_ms < ns / 1000000;
}
int mlv_network_exchange_live(MLVNetworkClock a, MLVNetworkClock b) { return clocks(a, b, 5000000000ULL); }
int mlv_network_permission_live(const MLVNetworkReply *r, MLVNetworkClock a, MLVNetworkClock b) {
    if (!r || (r->outcome != MLVNetworkGranted && r->outcome != MLVNetworkValidated)) return 0;
    if (r->operation == MLVNetworkRetirement) return r->retiring == 1 && !r->expires_ms && !r->ttl_ms && clocks(a, b, 5000000000ULL);
    return r->operation == MLVNetworkActivation && !r->retiring && r->expires_ms && r->expires_ms <= INT64_MAX
        && r->ttl_ms && r->ttl_ms <= 30000 && b.utc_ms < r->expires_ms
        && clocks(a, b, (uint64_t)r->ttl_ms * 1000000);
}
