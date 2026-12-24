#include <assert.h>
#include <stdio.h>
#define MLV_PROCESS_SNAPSHOT_TEST_HEADER "../tests/process-snapshot-shim.h"
#include "../native/process_snapshot.c"
int main(void){
    int32_t out[8];uint32_t count=99;
    assert(mlv_flow_process_snapshot(out,8,&count)==1&&count==4);for(unsigned i=0;i<4;i++)assert(out[i]==(int)i+1);
    for(mode=1;mode<=7;mode++){
        for(unsigned i=0;i<8;i++){out[i]=99;}
        count=99;
        assert(!mlv_flow_process_snapshot(out,8,&count)&&count==0);
        for(unsigned i=0;i<8;i++)assert(out[i]==0);
    }
    unsigned before=query_calls;fake_uid=501;assert(!mlv_flow_process_snapshot(out,8,&count)&&count==0&&query_calls==before);fake_uid=0;
    assert(!mlv_flow_process_snapshot(NULL,8,&count)&&count==0);
    assert(!mlv_flow_process_snapshot(out,3,&count)&&count==0);
    assert(!mlv_flow_process_snapshot(out,16385,&count)&&count==0&&query_calls==before);
    puts("PROCESS_SNAPSHOT_PARTIAL_REFUSAL_OK:12");return 0;
}
