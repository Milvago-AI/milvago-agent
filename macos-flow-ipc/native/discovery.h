#ifndef MLV_HOST_DISCOVERY_H
#define MLV_HOST_DISCOVERY_H
#include <stdint.h>
#define MLV_HOST_PID_LIMIT 16384
#define MLV_HOST_FD_LIMIT 4097
#define MLV_HOST_PATH_LIMIT 4096
struct mlv_host_process {
    uint64_t seconds, microseconds;
    uint32_t identity[8]; /* PID, effective/real/saved UID, effective/real/saved GID, reserved. */
    uint8_t path[MLV_HOST_PATH_LIMIT];
};
struct mlv_host_socket {
    uint64_t generation;
    uint32_t family, port, scope;
    uint8_t address[16];
    uint32_t ambiguous;
};
/* 1 = exact result, 2 = saturated, 3 = not a TCP listener, 0 = unavailable. */
int mlv_host_pids(int32_t *, uint32_t, uint32_t *);
int mlv_host_process(int32_t, struct mlv_host_process *);
int mlv_host_update_unsuspended(int32_t pid, uint32_t task_name);
int mlv_host_fds(int32_t, int32_t *, uint32_t, uint32_t *);
int mlv_host_socket(int32_t, int32_t, struct mlv_host_socket *);
#endif
