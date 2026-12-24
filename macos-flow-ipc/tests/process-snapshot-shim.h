#include <stddef.h>
/* Deliberately unlike the SDK layout. The production shim must use fields,
 * never a copied kinfo_proc size or offset. */
struct kinfo_proc{unsigned char prefix[37];struct{unsigned char prefix[19];int p_pid;}kp_proc;unsigned char suffix[11];};
#define CTL_KERN 1
#define KERN_PROC 14
#define KERN_PROC_ALL 0
static unsigned fake_uid;
static int mode;
static unsigned query_calls;
static unsigned snapshot_getuid(void){return fake_uid;}
#define getuid snapshot_getuid
#define geteuid snapshot_getuid
static int snapshot_sysctl(int *mib,unsigned length,void *output,size_t *bytes,void *input,size_t input_bytes){
    assert(length==4&&mib[0]==1&&mib[1]==14&&mib[2]==0&&mib[3]==0&&!input&&!input_bytes);
    query_calls++;size_t capacity=*bytes/sizeof(struct kinfo_proc);assert(capacity>=4);
    struct kinfo_proc *records=output;for(size_t i=0;i<4;i++)records[i].kp_proc.p_pid=(int)i+1;
    if(mode==1){*bytes=0;return -1;} /* ENOMEM may zero length after partial data. */
    if(mode==2){*bytes=4*sizeof(*records);return -1;}
    if(mode==3){*bytes=0;return 0;}
    if(mode==4){*bytes=4*sizeof(*records)-1;return 0;}
    if(mode==5){*bytes=capacity*sizeof(*records);return 0;}
    if(mode==6){*bytes=(capacity+1)*sizeof(*records);return 0;}
    if(mode==7)records[1].kp_proc.p_pid=-1;
    *bytes=4*sizeof(*records);return 0;
}
#define sysctl snapshot_sysctl
