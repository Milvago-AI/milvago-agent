#include <stddef.h>
#include <stdint.h>
typedef struct { const uint8_t *bytes; size_t length; } MLVSlice;
typedef int32_t (*MLVRespond)(void *, int32_t);
typedef uint64_t (*MLVRemaining)(void *);
// All counted strings and context remain alive until this blocking call returns.
// The function returns only after the one response callback has completed.
int32_t mlv_review_run(MLVSlice host, MLVSlice reason, const MLVSlice *texts,
    size_t text_count, int32_t transformed, const MLVSlice *labels,
    size_t label_count, void *context, MLVRespond respond, MLVRemaining remaining);
