/* Read-only observations. These samples never issue process or flow authority. */
#include "discovery.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#ifdef MLV_HOST_TEST_HEADER
#include MLV_HOST_TEST_HEADER
#else
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <libproc.h>
#include <mach/mach.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#endif

_Static_assert(sizeof(struct mlv_host_process)==4144,"host process ABI");
_Static_assert(sizeof(struct mlv_host_socket)==40,"host socket ABI");

int mlv_host_pids(int32_t *output,uint32_t capacity,uint32_t *count){
    if(count)*count=0;
    if(!output||!count||capacity<4||capacity>MLV_HOST_PID_LIMIT)return 0;
    memset(output,0,(size_t)capacity*sizeof(*output));
    size_t bytes=(size_t)capacity*sizeof(struct kinfo_proc);
    if(bytes>16U*1024U*1024U)return 0;
    struct kinfo_proc *records=calloc(1,bytes);if(!records)return 0;
    int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0};size_t observed=bytes;int result=0;
    if(sysctl(mib,4,records,&observed,NULL,0)!=0){result=errno==ENOMEM?2:0;goto done;}
    if(observed>=bytes){result=2;goto done;}
    if(observed==0||observed%sizeof(*records))goto done;
    size_t used=observed/sizeof(*records);
    for(size_t i=0;i<used;i++){
        if(records[i].kp_proc.p_pid<0)goto done;
        output[i]=records[i].kp_proc.p_pid;
    }
    *count=(uint32_t)used;result=1;
done:
    memset(records,0,bytes);free(records);
    if(result!=1){memset(output,0,(size_t)capacity*sizeof(*output));*count=0;}
    return result;
}
static int bsd(int32_t pid,struct proc_bsdinfo *value){
    memset(value,0,sizeof(*value));
    return pid>0&&proc_pidinfo(pid,PROC_PIDTBSDINFO,0,value,sizeof(*value))==(int)sizeof(*value)
        &&value->pbi_pid==(uint32_t)pid&&value->pbi_start_tvsec>0&&value->pbi_start_tvusec<1000000
        &&value->pbi_status!=SZOMB&&!(value->pbi_flags&PROC_FLAG_INEXIT)
        &&value->pbi_uid!=UINT32_MAX&&value->pbi_ruid!=UINT32_MAX&&value->pbi_svuid!=UINT32_MAX
        &&value->pbi_gid!=UINT32_MAX&&value->pbi_rgid!=UINT32_MAX&&value->pbi_svgid!=UINT32_MAX;
}
static int same(const struct proc_bsdinfo *a,const struct proc_bsdinfo *b){
    return a->pbi_pid==b->pbi_pid&&a->pbi_start_tvsec==b->pbi_start_tvsec&&a->pbi_start_tvusec==b->pbi_start_tvusec
        &&a->pbi_uid==b->pbi_uid&&a->pbi_ruid==b->pbi_ruid&&a->pbi_svuid==b->pbi_svuid
        &&a->pbi_gid==b->pbi_gid&&a->pbi_rgid==b->pbi_rgid&&a->pbi_svgid==b->pbi_svgid;
}
/* An idle GUI may be sleeping normally. A stopped GUI cannot take part in
 * retirement. Keep this veto separate from general inventory observations. */
static int update_state(const struct proc_bsdinfo *p){
    return (p->pbi_status==SRUN||p->pbi_status==SSLEEP)&&!(p->pbi_flags&PROC_FLAG_PA_SUSP);
}
int mlv_host_update_unsuspended(int32_t pid,uint32_t task_name){
    struct proc_bsdinfo first,last;
    if(!task_name||task_name==UINT32_MAX||!bsd(pid,&first)||!update_state(&first))return 0;
    mach_task_basic_info_data_t info={0};
    mach_msg_type_number_t count=MACH_TASK_BASIC_INFO_COUNT;
    if(task_info(task_name,MACH_TASK_BASIC_INFO,(task_info_t)&info,&count)!=KERN_SUCCESS
        ||count!=MACH_TASK_BASIC_INFO_COUNT||info.suspend_count!=0)return 0;
    return bsd(pid,&last)&&same(&first,&last)&&update_state(&last);
}
int mlv_host_process(int32_t pid,struct mlv_host_process *output){
    if(!output)return 0;
    memset(output,0,sizeof(*output));
    struct proc_bsdinfo first,last;if(!bsd(pid,&first))return 0;
    char path[MLV_HOST_PATH_LIMIT]={0};
    int size=proc_pidpath(pid,path,sizeof(path));
    if(size<=0||size>=MLV_HOST_PATH_LIMIT||path[size]!=0||path[0]!='/'||memchr(path,0,(size_t)size))return 0;
    if(!bsd(pid,&last)||!same(&first,&last))return 0;
    output->seconds=first.pbi_start_tvsec;output->microseconds=first.pbi_start_tvusec;
    uint32_t fields[]={first.pbi_pid,first.pbi_uid,first.pbi_ruid,first.pbi_svuid,first.pbi_gid,first.pbi_rgid,first.pbi_svgid,0};
    memcpy(output->identity,fields,sizeof(fields));memcpy(output->path,path,(size_t)size);return 1;
}
int mlv_host_fds(int32_t pid,int32_t *output,uint32_t capacity,uint32_t *count){
    if(count)*count=0;
    if(!output||!count||pid<=0||capacity<2||capacity>MLV_HOST_FD_LIMIT)return 0;
    memset(output,0,(size_t)capacity*sizeof(*output));
    size_t bytes=(size_t)capacity*sizeof(struct proc_fdinfo);
    struct proc_fdinfo *records=calloc(1,bytes);if(!records)return 0;
    errno=0;int observed=proc_pidinfo(pid,PROC_PIDLISTFDS,0,records,(int)bytes);int result=0;
    if(observed>=(int)bytes){result=2;goto done;}
    if(observed<0||observed%(int)sizeof(*records))goto done;
    /* A zero-byte failure must not become an empty complete descriptor table. */
    if(observed==0&&errno!=0)goto done;
    for(size_t i=0;i<(size_t)observed/sizeof(*records);i++){
        if(records[i].proc_fd<0)goto done;
        if(records[i].proc_fdtype==PROX_FDTYPE_SOCKET)output[(*count)++]=records[i].proc_fd;
    }
    result=1;
done:
    memset(records,0,bytes);free(records);
    if(result!=1){memset(output,0,(size_t)capacity*sizeof(*output));*count=0;}
    return result;
}
static int local_scope(uint8_t address[16],uint32_t *scope){
    *scope=0;
    if(address[0]!=0xfe||(address[1]&0xc0)!=0x80)return 1;
    uint32_t embedded=((uint32_t)address[2]<<8)|address[3];address[2]=address[3]=0;
    struct ifaddrs *first=NULL;if(getifaddrs(&first)!=0)return 0;
    int ok=1;size_t count=0;
    for(struct ifaddrs *at=first;at;at=at->ifa_next){
        if(++count>512){ok=0;break;}
        if(!at->ifa_addr||!at->ifa_name||at->ifa_addr->sa_family!=AF_INET6)continue;
#ifndef MLV_HOST_TEST_HEADER
        if(at->ifa_addr->sa_len<sizeof(struct sockaddr_in6)){ok=0;break;}
#endif
        struct sockaddr_in6 *value=(struct sockaddr_in6 *)at->ifa_addr;uint8_t local[16];memcpy(local,&value->sin6_addr,16);
        if(local[0]!=0xfe||(local[1]&0xc0)!=0x80)continue;
        uint32_t inner=((uint32_t)local[2]<<8)|local[3];local[2]=local[3]=0;
        uint32_t index=if_nametoindex(at->ifa_name);
        if(!index||(value->sin6_scope_id&&value->sin6_scope_id!=index)||(inner&&inner!=index))continue;
        if((embedded&&embedded!=index)||memcmp(local,address,16))continue;
        if(*scope&&*scope!=index){ok=0;break;}*scope=index;
    }
    freeifaddrs(first);return ok&&*scope!=0;
}
int mlv_host_socket(int32_t pid,int32_t fd,struct mlv_host_socket *output){
    if(!output)return 0;
    memset(output,0,sizeof(*output));if(pid<=0||fd<0)return 0;
    struct socket_fdinfo value;memset(&value,0,sizeof(value));
    if(proc_pidfdinfo(pid,fd,PROC_PIDFDSOCKETINFO,&value,sizeof(value))!=(int)sizeof(value))return 0;
    const struct socket_info *socket=&value.psi;
    if(socket->soi_kind!=SOCKINFO_TCP||socket->soi_type!=SOCK_STREAM||socket->soi_protocol!=IPPROTO_TCP
        ||socket->soi_proto.pri_tcp.tcpsi_state!=TSI_S_LISTEN)return 3;
    const struct in_sockinfo *ip=&socket->soi_proto.pri_tcp.tcpsi_ini;
    if(!ip->insi_gencnt||ip->insi_lport<=0||ip->insi_lport>UINT16_MAX||ip->insi_fport!=0)return 0;
    output->generation=ip->insi_gencnt;output->port=ntohs((uint16_t)ip->insi_lport);
    output->ambiguous=((socket->soi_options&SO_REUSEPORT)||(value.pfi.fi_status&PROC_FP_SHARED))?1:0;
    if(socket->soi_family==AF_INET&&ip->insi_vflag==INI_IPV4){
        output->family=4;memcpy(output->address,&ip->insi_laddr.ina_46.i46a_addr4,4);
    }else if(socket->soi_family==AF_INET6&&(ip->insi_vflag&INI_IPV6)&&!(ip->insi_vflag&~(INI_IPV4|INI_IPV6))){
        output->family=6;memcpy(output->address,&ip->insi_laddr.ina_6,16);if(!local_scope(output->address,&output->scope)){memset(output,0,sizeof(*output));return 0;}
    }else{memset(output,0,sizeof(*output));return 0;}
    return 1;
}
