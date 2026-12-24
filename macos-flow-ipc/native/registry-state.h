#ifndef MLV_REGISTRY_STATE_H
#define MLV_REGISTRY_STATE_H
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
typedef struct { uint8_t phase,settled; } MLVRegistryState;
typedef struct { atomic_bool busy,uncertain; } MLVRegistryGate;
enum { MLVRegistryIdle=0,MLVRegistryWaiting=1,MLVRegistryAbsent=2,MLVRegistryRefused=3 };
static inline int mlv_registry_begin(MLVRegistryState *s){
    if(!s||s->phase!=MLVRegistryIdle)return 0;
    s->phase=MLVRegistryWaiting;return 1;
}
static inline int mlv_registry_complete(MLVRegistryState *s,int absent,int terminal){
    if(!s||s->phase==MLVRegistryIdle)return 0;
    if(terminal==1)s->settled=1;
    if(s->phase!=MLVRegistryWaiting)return 0;
    s->phase=absent==1&&terminal==1?MLVRegistryAbsent:MLVRegistryRefused;return 1;
}
static inline void mlv_registry_cancel(MLVRegistryState *s){if(s)s->phase=MLVRegistryRefused;}
static inline int mlv_registry_absent(const MLVRegistryState *s){return s&&s->phase==MLVRegistryAbsent;}
static inline int mlv_registry_pending(const MLVRegistryState *s){return !s||!s->settled;}
static inline int mlv_registry_reserve(MLVRegistryGate *g){
    if(!g)return 0;
    bool expected=false;
    if(!atomic_compare_exchange_strong_explicit(&g->busy,&expected,true,memory_order_acq_rel,memory_order_acquire))return 0;
    // Claim first: an earlier owner's timeout may race a preliminary read.
    if(atomic_load_explicit(&g->uncertain,memory_order_acquire)){
        atomic_store_explicit(&g->busy,false,memory_order_release);return 0;
    }
    return 1;
}
static inline void mlv_registry_release(MLVRegistryGate *g,const MLVRegistryState *s,int submitted,int abandoned){
    if(!g)return;
    if(submitted&&(abandoned||mlv_registry_pending(s)))atomic_store_explicit(&g->uncertain,true,memory_order_release);
    atomic_store_explicit(&g->busy,false,memory_order_release);
}
#endif
