#ifndef MILVAGO_SAFARI_H
#define MILVAGO_SAFARI_H
#include <stdint.h>
#include <stddef.h>
void *mlv_safari_begin(void);
uint64_t mlv_safari_remaining(const void *);
int32_t mlv_safari_call(const void *,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
void mlv_safari_end(void *);
int32_t mlv_safari_check_identity(const char *,const char *,const char *);
int32_t mlv_safari_acl_deny_only(int);
int32_t mlv_safari_tree(int,uint32_t);
#endif
