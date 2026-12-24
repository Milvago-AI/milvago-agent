#ifndef MILVAGO_ACTIVATION_STATE_H
#define MILVAGO_ACTIVATION_STATE_H
#include <stdint.h>

/* Owned by the application's main queue. These are OS lifecycle states, not
 * evidence that an agent has inspected or protected an application request. */
typedef enum {
    MLVActivationIdle, MLVActivationValidating, MLVActivationActivating,
    MLVActivationApproval, MLVActivationQuerying, MLVActivationLoading,
    MLVActivationSaving, MLVActivationReloading, MLVActivationStarting,
    MLVActivationConnecting, MLVActivationConnected, MLVActivationDisconnecting,
    MLVActivationDisconnected, MLVActivationReboot, MLVActivationFailed,
    MLVActivationReconcile, MLVActivationStageCount
} MLVActivationStage;
typedef enum {
    MLVActivationValidated, MLVActivationNeedsApproval, MLVActivationInstalled,
    MLVActivationNeedsReboot, MLVActivationVerified, MLVActivationSave,
    MLVActivationSaved, MLVActivationReady, MLVActivationStarted,
    MLVActivationDidConnect, MLVActivationReasserting, MLVActivationWillDisconnect,
    MLVActivationDidDisconnect, MLVActivationError, MLVActivationEventCount
} MLVActivationEvent;
typedef struct {
    uint64_t generation;
    MLVActivationStage stage;
    uint32_t connection_observed;
} MLVActivationState;
uint64_t mlv_activation_begin(MLVActivationState *state);
int mlv_activation_apply(MLVActivationState *state, uint64_t generation, MLVActivationEvent event);
int mlv_activation_pending(const MLVActivationState *state);
/* Returns -1, 0, 1 for canonical three-part versions; 2 for invalid input. */
int mlv_activation_compare_versions(const char *left, const char *right);
#endif
