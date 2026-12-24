#include "deactivation-state.h"
#include <stddef.h>
static int valid(const MLVDeactivationState *s) {
    return s && s->stage >= MLVDeactivationIdle && s->stage < MLVDeactivationStageCount && s->provider_present <= 1;
}
int mlv_deactivation_observed(const MLVDeactivationState *s) {
    return valid(s) && s->generation && s->stage == MLVDeactivationRemoved;
}
uint64_t mlv_deactivation_begin(MLVDeactivationState *s) {
    if (!valid(s) || s->generation == UINT64_MAX || (s->stage != MLVDeactivationIdle && s->stage != MLVDeactivationFailed)) return 0;
    s->stage = MLVDeactivationValidating; s->provider_present = 0; return ++s->generation;
}
int mlv_deactivation_apply(MLVDeactivationState *s, uint64_t generation, MLVDeactivationEvent event) {
    if (!valid(s) || !generation || generation != s->generation || event < 0 || event >= MLVDeactivationEventCount) return 0;
    MLVDeactivationStage before = s->stage, next = before;
    switch (event) {
        case MLVDeactivationValidated: if (before == MLVDeactivationValidating) next = MLVDeactivationQueryingBefore; break;
        case MLVDeactivationProviderPresent: case MLVDeactivationProviderAbsent:
            if (before == MLVDeactivationQueryingBefore) next = MLVDeactivationLoading;
            break;
        case MLVDeactivationHasManager: if (before == MLVDeactivationLoading) next = MLVDeactivationStopping; break;
        case MLVDeactivationNoManager:
            if (before == MLVDeactivationLoading) next = s->provider_present ? MLVDeactivationDeactivating : MLVDeactivationQueryingAfter;
            break;
        case MLVDeactivationStopped: if (before == MLVDeactivationStopping) next = MLVDeactivationRemoving; break;
        case MLVDeactivationPreferencesRemoved: if (before == MLVDeactivationRemoving) next = MLVDeactivationCheckingRemoval; break;
        case MLVDeactivationPreferencesAbsent:
            if (before == MLVDeactivationCheckingRemoval) next = s->provider_present ? MLVDeactivationDeactivating : MLVDeactivationQueryingAfter;
            break;
        case MLVDeactivationNeedsApproval:
            if (before == MLVDeactivationDeactivating || before == MLVDeactivationApproval) next = MLVDeactivationApproval;
            break;
        case MLVDeactivationExtensionDeactivated:
            if (before == MLVDeactivationDeactivating || before == MLVDeactivationApproval) next = MLVDeactivationQueryingAfter;
            break;
        case MLVDeactivationNeedsReboot:
            if (before == MLVDeactivationDeactivating || before == MLVDeactivationApproval) next = MLVDeactivationReboot;
            break;
        case MLVDeactivationVerifiedAbsent:
            if (before == MLVDeactivationQueryingAfter) next = MLVDeactivationCheckingFinalPreferences;
            break;
        case MLVDeactivationFinalPreferencesAbsent:
            if (before == MLVDeactivationCheckingFinalPreferences) next = MLVDeactivationRemoved;
            break;
        case MLVDeactivationError:
            if (before == MLVDeactivationValidating) next = MLVDeactivationFailed;
            else if (before >= MLVDeactivationQueryingBefore && before <= MLVDeactivationCheckingFinalPreferences) next = MLVDeactivationReconcile;
            break;
        default: break;
    }
    if (next == before && !(event == MLVDeactivationNeedsApproval && before == MLVDeactivationApproval)) return 0;
    if (event == MLVDeactivationProviderPresent) s->provider_present = 1;
    if (event == MLVDeactivationProviderAbsent) s->provider_present = 0;
    s->stage = next; return 1;
}
