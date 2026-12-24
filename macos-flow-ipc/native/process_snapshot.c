/* Kernel inventory input only. A successful snapshot is neither an atomic
 * absence observation nor permission to retire a process or remove data. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#ifdef MLV_PROCESS_SNAPSHOT_TEST_HEADER
#include MLV_PROCESS_SNAPSHOT_TEST_HEADER
#else
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <unistd.h>
#endif

int mlv_flow_process_snapshot(int32_t *output,uint32_t capacity,uint32_t *count){
    if(count)*count=0;
    if(!output||!count||capacity<4||capacity>16384||getuid()!=0||geteuid()!=0)return 0;
    memset(output,0,(size_t)capacity*sizeof(*output));
    if(sizeof(struct kinfo_proc)>SIZE_MAX/(size_t)capacity)return 0;
    size_t bytes=sizeof(struct kinfo_proc)*(size_t)capacity;
    if(bytes>16U*1024U*1024U)return 0;
    struct kinfo_proc *records=calloc(1,bytes);
    if(!records)return 0;
    int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0};
    size_t observed=bytes;int ok=0;
    /* KERN_PROC_ALL reports buffer saturation with an error. Its ENOMEM path
     * can leave a zero length despite partial copyout: discard ALL such data.
     * proc_listpids(ALL) instead has a silent internal nprocs+20 ceiling. */
    if(sysctl(mib,4,records,&observed,NULL,0)!=0)goto done;
    if(observed==0||observed>=bytes||observed%sizeof(*records))goto done;
    size_t used=observed/sizeof(*records);
    for(size_t i=0;i<used;i++){
        if(records[i].kp_proc.p_pid<0||records[i].kp_proc.p_pid>INT32_MAX)goto done;
        output[i]=(int32_t)records[i].kp_proc.p_pid;
    }
    *count=(uint32_t)used;ok=1;
done:
    memset(records,0,bytes);free(records);
    if(!ok){memset(output,0,(size_t)capacity*sizeof(*output));*count=0;}
    return ok;
}
