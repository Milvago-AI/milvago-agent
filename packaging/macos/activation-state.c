#include "activation-state.h"
#include <stddef.h>

unsigned mlv_activation_diagnostic(const MLVActivationState *state, MLVActivationCheck check) {
    if (!state || state->stage != MLVActivationFailed || !state->generation
        || check < MLVCheckProcess || check > MLVCheckAuthorization) return 0;
    return (unsigned)check;
}

int mlv_activation_pending(const MLVActivationState *state) {
    return state && state->stage >= MLVActivationValidating && state->stage <= MLVActivationStarting;
}
uint64_t mlv_activation_begin(MLVActivationState *state) {
    if (!state || state->generation == UINT64_MAX || (state->stage != MLVActivationIdle
        && state->stage != MLVActivationFailed && state->stage != MLVActivationDisconnected)) return 0;
    state->stage = MLVActivationValidating;
    state->connection_observed = 0;
    return ++state->generation;
}
int mlv_activation_apply(MLVActivationState *state, uint64_t generation, MLVActivationEvent event) {
    if (!state || !generation || state->generation != generation || state->stage >= MLVActivationStageCount
        || state->connection_observed > 1 || event >= MLVActivationEventCount || event < 0) return 0;
    MLVActivationStage before = state->stage, next = before;
    switch (event) {
        case MLVActivationValidated: if (before == MLVActivationValidating) next = MLVActivationActivating; break;
        case MLVActivationNeedsApproval:
            if (before == MLVActivationActivating || before == MLVActivationApproval) next = MLVActivationApproval;
            break;
        case MLVActivationInstalled:
            if (before == MLVActivationActivating || before == MLVActivationApproval) next = MLVActivationQuerying;
            break;
        case MLVActivationNeedsReboot:
            if (before == MLVActivationActivating || before == MLVActivationApproval) next = MLVActivationReboot;
            break;
        case MLVActivationVerified: if (before == MLVActivationQuerying) next = MLVActivationLoading; break;
        case MLVActivationSave: if (before == MLVActivationLoading) next = MLVActivationSaving; break;
        case MLVActivationSaved: if (before == MLVActivationSaving) next = MLVActivationReloading; break;
        case MLVActivationReady:
            if (before == MLVActivationLoading || before == MLVActivationReloading) next = MLVActivationStarting;
            break;
        case MLVActivationStarted: if (before == MLVActivationStarting) next = MLVActivationConnecting; break;
        case MLVActivationDidConnect:
            if (before == MLVActivationLoading || before == MLVActivationStarting || before == MLVActivationConnecting
                || before == MLVActivationConnected) next = MLVActivationConnected;
            break;
        case MLVActivationReasserting:
            if (before == MLVActivationConnected || before == MLVActivationConnecting || before == MLVActivationStarting) next = MLVActivationConnecting;
            break;
        case MLVActivationWillDisconnect:
            if (before == MLVActivationConnected || before == MLVActivationConnecting || before == MLVActivationStarting
                || before == MLVActivationDisconnecting) next = MLVActivationDisconnecting;
            break;
        case MLVActivationDidDisconnect:
            if (before == MLVActivationConnected || before == MLVActivationConnecting || before == MLVActivationStarting
                || before == MLVActivationDisconnecting) next = state->connection_observed ? MLVActivationDisconnected : MLVActivationReconcile;
            break;
        case MLVActivationError:
            if (before == MLVActivationValidating) next = MLVActivationFailed;
            else if (before >= MLVActivationActivating && before <= MLVActivationDisconnecting) next = MLVActivationReconcile;
            break;
        default: break;
    }
    if (next == before && !(event == MLVActivationNeedsApproval && before == MLVActivationApproval)
        && !(event == MLVActivationDidConnect && before == MLVActivationConnected)
        && !(event == MLVActivationReasserting && before == MLVActivationConnecting)
        && !(event == MLVActivationWillDisconnect && before == MLVActivationDisconnecting)) return 0;
    if (event == MLVActivationDidConnect || event == MLVActivationReasserting) state->connection_observed = 1;
    state->stage = next;
    return 1;
}
static int version(const char *text, uint32_t parts[3]) {
    if (!text) return 0;
    size_t offset = 0;
    for (unsigned i = 0; i < 3; i++) {
        uint32_t value = 0;
        size_t start = offset;
        while (text[offset] >= '0' && text[offset] <= '9') {
            if (offset - start >= 9) return 0;
            value = value * 10 + (uint32_t)(text[offset++] - '0');
        }
        if (offset == start || (offset - start > 1 && text[start] == '0')) return 0;
        parts[i] = value;
        if (i == 2) return text[offset] == 0;
        if (text[offset++] != '.') return 0;
    }
    return 0;
}
int mlv_activation_compare_versions(const char *left, const char *right) {
    uint32_t a[3], b[3];
    if (!version(left, a) || !version(right, b)) return 2;
    for (unsigned i = 0; i < 3; i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
