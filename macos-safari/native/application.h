#ifndef MILVAGO_APPLICATION_LOCATION_H
#define MILVAGO_APPLICATION_LOCATION_H
#include <stdint.h>
typedef struct mlv_application_anchor mlv_application_anchor;
const char *mlv_application_path(uint32_t edition);
int32_t mlv_application_safari_edition(const char *executable);
/* This pure metadata predicate does not create an anchor or prove identity. */
int32_t mlv_application_metadata_allowed(uint32_t kind,uint32_t owner,uint32_t mode,uint32_t flags,uint32_t ownership_enabled);
mlv_application_anchor *mlv_application_open(uint32_t edition);
int32_t mlv_application_fd(const mlv_application_anchor *anchor);
int32_t mlv_application_recheck(const mlv_application_anchor *anchor);
int32_t mlv_application_close(mlv_application_anchor *anchor);
void mlv_application_invalidate(void);
#endif
