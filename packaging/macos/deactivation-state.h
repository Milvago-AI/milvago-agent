#ifndef MILVAGO_DEACTIVATION_STATE_H
#define MILVAGO_DEACTIVATION_STATE_H
#include <stdint.h>
// These observations never authorize Root cleanup or prove process quiescence.
typedef enum {
    MLVDeactivationIdle, MLVDeactivationValidating, MLVDeactivationQueryingBefore,
    MLVDeactivationLoading, MLVDeactivationStopping, MLVDeactivationRemoving,
    MLVDeactivationCheckingRemoval, MLVDeactivationDeactivating, MLVDeactivationApproval,
    MLVDeactivationQueryingAfter, MLVDeactivationCheckingFinalPreferences,
    MLVDeactivationRemoved, MLVDeactivationReboot,
    MLVDeactivationFailed, MLVDeactivationReconcile, MLVDeactivationStageCount
} MLVDeactivationStage;
typedef enum {
    MLVDeactivationValidated, MLVDeactivationProviderPresent, MLVDeactivationProviderAbsent,
    MLVDeactivationNoManager, MLVDeactivationHasManager, MLVDeactivationStopped,
    MLVDeactivationPreferencesRemoved, MLVDeactivationPreferencesAbsent,
    MLVDeactivationNeedsApproval, MLVDeactivationExtensionDeactivated,
    MLVDeactivationNeedsReboot, MLVDeactivationVerifiedAbsent,
    MLVDeactivationFinalPreferencesAbsent, MLVDeactivationError,
    MLVDeactivationEventCount
} MLVDeactivationEvent;
typedef struct { uint64_t generation; MLVDeactivationStage stage; uint32_t provider_present; } MLVDeactivationState;
uint64_t mlv_deactivation_begin(MLVDeactivationState *state);
int mlv_deactivation_apply(MLVDeactivationState *state, uint64_t generation, MLVDeactivationEvent event);
int mlv_deactivation_observed(const MLVDeactivationState *state);
#endif
