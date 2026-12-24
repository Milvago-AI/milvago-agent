#include <os/log.h>

/* The caller supplies only static stage and category labels, never error text. */
void milvago_log_maintenance_error(const char *stage, const char *kind, int code) {
    os_log_error(OS_LOG_DEFAULT,
        "Milvago maintenance stage=%{public}s reason=%{public}s code=%{public}d",
        stage, kind, code);
}
