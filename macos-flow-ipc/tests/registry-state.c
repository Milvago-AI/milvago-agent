#include "../native/registry-state.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    unsigned cases=0;
    {MLVRegistryState s={0};assert(!mlv_registry_absent(&s));assert(!mlv_registry_complete(&s,1,1));assert(!s.settled);cases++;}
    {MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(!mlv_registry_begin(&s));assert(mlv_registry_complete(&s,1,1));assert(mlv_registry_absent(&s)&&!mlv_registry_pending(&s));cases++;}
    {MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(mlv_registry_complete(&s,0,1));assert(!mlv_registry_absent(&s)&&!mlv_registry_pending(&s));cases++;}
    {MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(mlv_registry_complete(&s,1,0));assert(!mlv_registry_absent(&s)&&mlv_registry_pending(&s));cases++;}
    {MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(mlv_registry_complete(&s,0,0));assert(mlv_registry_pending(&s));cases++;}
    {MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(mlv_registry_complete(&s,0,0));assert(!mlv_registry_complete(&s,1,1));assert(!mlv_registry_absent(&s)&&!mlv_registry_pending(&s));cases++;}
    {MLVRegistryState s={0};assert(mlv_registry_begin(&s));mlv_registry_cancel(&s);assert(!mlv_registry_complete(&s,1,1));assert(!mlv_registry_absent(&s));assert(!mlv_registry_begin(&s));cases++;}
    {MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(mlv_registry_complete(&s,2,2));assert(!mlv_registry_absent(&s)&&mlv_registry_pending(&s));assert(!mlv_registry_begin(NULL));assert(!mlv_registry_complete(NULL,1,1));mlv_registry_cancel(NULL);assert(!mlv_registry_absent(NULL)&&mlv_registry_pending(NULL));cases++;}
    {MLVRegistryGate g={0};assert(mlv_registry_reserve(&g));assert(!mlv_registry_reserve(&g));mlv_registry_release(&g,NULL,0,0);assert(mlv_registry_reserve(&g));mlv_registry_release(&g,NULL,0,0);cases++;}
    {MLVRegistryGate g={0};MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(mlv_registry_reserve(&g));mlv_registry_release(&g,&s,1,0);assert(!mlv_registry_reserve(&g));mlv_registry_release(&g,&s,0,0);assert(!mlv_registry_reserve(&g));cases++;}
    /* A terminal callback racing after local abandonment cannot reopen the gate. */
    {MLVRegistryGate g={0};MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(mlv_registry_reserve(&g));assert(mlv_registry_complete(&s,1,1));mlv_registry_release(&g,&s,1,1);assert(!mlv_registry_reserve(&g));cases++;}
    {MLVRegistryGate g={0};MLVRegistryState s={0};assert(mlv_registry_begin(&s));assert(mlv_registry_reserve(&g));assert(mlv_registry_complete(&s,1,1));mlv_registry_release(&g,&s,1,0);assert(mlv_registry_reserve(&g));mlv_registry_release(&g,NULL,0,0);cases++;}
    assert(cases==12);puts("REGISTRY_STATE_OK:12");return 0;
}
