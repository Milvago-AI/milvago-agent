#define MLV_HOST_TEST_HEADER "discovery-test-kernel.h"
#include "discovery.c"
#include <assert.h>
#include <stdio.h>
static int mode,bsd_calls,free_calls;
static struct socket_fdinfo socket_value;
static struct ifaddrs interface;
static struct sockaddr_in6 interface_address;
static int fake_sysctl(int *mib,unsigned count,void *output,size_t *bytes,void *input,size_t size){
    (void)input;(void)size;assert(count==4&&mib[2]==KERN_PROC_ALL);
    if(mode==1){*bytes=0;errno=ENOMEM;return -1;}
    if(mode==2)return 0;
    if(mode==3){*bytes=1;return 0;}
    struct kinfo_proc *rows=output;rows[0].kp_proc.p_pid=0;rows[1].kp_proc.p_pid=42;*bytes=2*sizeof(*rows);return 0;
}
static int fake_task_info(uint32_t name,int flavor,task_info_t out,mach_msg_type_number_t *count){
    assert(name==77&&flavor==MACH_TASK_BASIC_INFO&&*count==MACH_TASK_BASIC_INFO_COUNT);
    if(mode==37)return 1;
    if(mode==38)(*count)--;
    if(mode==39)out->suspend_count=1;
    if(mode==40)out->suspend_count=-1;
    return KERN_SUCCESS;
}
static int fake_pidinfo(int pid,int flavor,uint64_t argument,void *output,int size){
    (void)argument;assert(pid==42);
    if(flavor==PROC_PIDTBSDINFO){
        struct proc_bsdinfo *p=output;assert(size==(int)sizeof(*p));bsd_calls++;p->pbi_pid=42;p->pbi_start_tvsec=100;p->pbi_start_tvusec=7;p->pbi_uid=p->pbi_ruid=p->pbi_svuid=501;
        p->pbi_status=SRUN;
        if(mode==30||(mode==31&&bsd_calls==2))p->pbi_status=SSLEEP;
        if(mode==32||(mode==33&&bsd_calls==2))p->pbi_status=SSTOP;
        if(mode==34)p->pbi_status=SIDL;
        if(mode==35)p->pbi_status=99;
        if(mode==36&&bsd_calls==2)p->pbi_flags=PROC_FLAG_PA_SUSP;
        if(mode==4&&bsd_calls==2)p->pbi_start_tvusec++;
        if(mode==5&&bsd_calls==2)p->pbi_uid++;
        if(mode==6)return size-1;
        if(mode==7)p->pbi_flags=PROC_FLAG_INEXIT;
        if(mode==8)p->pbi_status=SZOMB;
        return size;
    }
    assert(flavor==PROC_PIDLISTFDS);
    if(mode==10){errno=EPERM;return 0;}
    if(mode==11)return size;
    if(mode==12)return 1;
    if(mode==13)return 0;
    struct proc_fdinfo *row=output;row[0].proc_fd=8;row[0].proc_fdtype=PROX_FDTYPE_SOCKET;row[1].proc_fd=9;row[1].proc_fdtype=1;return 2*sizeof(*row);
}
static int fake_pidpath(int pid,void *output,uint32_t size){
    assert(pid==42&&size==MLV_HOST_PATH_LIMIT);
    if(mode==9){memset(output,'x',size);return (int)size;}
    const char *path="/Applications/Fixture.app/Contents/MacOS/ollama";strcpy(output,path);return (int)strlen(path);
}
static int fake_socket(int pid,int fd,int flavor,void *output,int size){
    assert(pid==42&&fd==8&&flavor==PROC_PIDFDSOCKETINFO&&size==(int)sizeof(socket_value));memcpy(output,&socket_value,sizeof(socket_value));return mode==14?size-1:size;
}
static int fake_interfaces(struct ifaddrs **value){*value=&interface;return 0;}
static void fake_free_interfaces(struct ifaddrs *value){assert(value==&interface);free_calls++;}
static unsigned fake_index(const char *name){return strcmp(name,"fixture")==0?7:strcmp(name,"fixture2")==0?8:0;}
static void reset(void){mode=bsd_calls=free_calls=0;memset(&socket_value,0,sizeof(socket_value));}
static void tcp4(void){
    struct socket_info *s=&socket_value.psi;s->soi_kind=SOCKINFO_TCP;s->soi_family=AF_INET;s->soi_type=SOCK_STREAM;s->soi_protocol=IPPROTO_TCP;s->soi_proto.pri_tcp.tcpsi_state=TSI_S_LISTEN;
    struct in_sockinfo *ip=&s->soi_proto.pri_tcp.tcpsi_ini;ip->insi_gencnt=91;ip->insi_vflag=INI_IPV4;ip->insi_lport=htons(34567);ip->insi_laddr.ina_46.i46a_addr4.s_addr=htonl(0x7f000001);
}
int main(void){
    int32_t values[8];uint32_t count=99;struct mlv_host_process process;struct mlv_host_socket socket;
    reset();assert(mlv_host_pids(values,8,&count)==1&&count==2&&values[1]==42);
    for(int m=1;m<=3;m++){mode=m;count=99;assert(mlv_host_pids(values,8,&count)!=(int)1&&count==0&&values[0]==0);}
    reset();assert(mlv_host_process(42,&process)==1&&process.identity[1]==501&&process.seconds==100);
    for(int m=4;m<=9;m++){reset();mode=m;memset(&process,1,sizeof(process));assert(mlv_host_process(42,&process)==0&&process.seconds==0);}
    reset();assert(mlv_host_update_unsuspended(42,77)==1&&bsd_calls==2);
    assert(!mlv_host_update_unsuspended(0,77)&&!mlv_host_update_unsuspended(42,0)&&!mlv_host_update_unsuspended(42,UINT32_MAX));
    for(int m=4;m<=8;m++){reset();mode=m;assert(!mlv_host_update_unsuspended(42,77));}
    for(int m=30;m<=40;m++){reset();mode=m;assert(mlv_host_update_unsuspended(42,77)==(m<=31));}
    reset();mode=32;assert(mlv_host_process(42,&process)==1&&!mlv_host_update_unsuspended(42,77));
    reset();assert(mlv_host_fds(42,values,8,&count)==1&&count==1&&values[0]==8);
    for(int m=10;m<=12;m++){mode=m;assert(mlv_host_fds(42,values,8,&count)!=1&&count==0);}
    mode=13;errno=EPERM;assert(mlv_host_fds(42,values,8,&count)==1&&count==0);
    reset();tcp4();assert(mlv_host_socket(42,8,&socket)==1&&socket.port==34567&&socket.family==4&&socket.address[0]==127&&socket.address[3]==1);
    socket_value.psi.soi_options=SO_REUSEPORT;assert(mlv_host_socket(42,8,&socket)==1&&socket.ambiguous==1);socket_value.psi.soi_options=0;
    socket_value.pfi.fi_status=PROC_FP_SHARED;assert(mlv_host_socket(42,8,&socket)==1&&socket.ambiguous==1);socket_value.pfi.fi_status=0;
    mode=14;assert(mlv_host_socket(42,8,&socket)==0&&socket.generation==0);mode=0;
    socket_value.psi.soi_proto.pri_tcp.tcpsi_state=4;assert(mlv_host_socket(42,8,&socket)==3);tcp4();
    socket_value.psi.soi_proto.pri_tcp.tcpsi_ini.insi_gencnt=0;assert(mlv_host_socket(42,8,&socket)==0);tcp4();
    socket_value.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport=65536;assert(mlv_host_socket(42,8,&socket)==0);tcp4();
    struct in_sockinfo *ip=&socket_value.psi.soi_proto.pri_tcp.tcpsi_ini;socket_value.psi.soi_family=AF_INET6;ip->insi_vflag=INI_IPV6;
    memset(&ip->insi_laddr,0,sizeof(ip->insi_laddr));ip->insi_laddr.ina_6.s6_addr[15]=1;ip->insi_v6.in6_ifindex=99;
    assert(mlv_host_socket(42,8,&socket)==1&&socket.family==6&&socket.scope==0&&socket.address[15]==1);
    memset(&interface,0,sizeof(interface));memset(&interface_address,0,sizeof(interface_address));interface.ifa_name="fixture";interface.ifa_addr=(struct sockaddr *)&interface_address;interface_address.sin6_family=AF_INET6;interface_address.sin6_scope_id=7;
    interface_address.sin6_addr.s6_addr[0]=0xfe;interface_address.sin6_addr.s6_addr[1]=0x80;interface_address.sin6_addr.s6_addr[15]=1;
    ip->insi_laddr.ina_6=interface_address.sin6_addr;ip->insi_laddr.ina_6.s6_addr[3]=7;
    assert(mlv_host_socket(42,8,&socket)==1&&socket.scope==7&&socket.address[3]==0&&free_calls==1);
    ip->insi_laddr.ina_6.s6_addr[3]=8;assert(mlv_host_socket(42,8,&socket)==0&&free_calls==2);
    struct ifaddrs other=interface;struct sockaddr_in6 other_address=interface_address;other_address.sin6_scope_id=8;other.ifa_addr=(struct sockaddr *)&other_address;other.ifa_name="fixture2";interface.ifa_next=&other;
    ip->insi_laddr.ina_6.s6_addr[3]=0;assert(mlv_host_socket(42,8,&socket)==0&&free_calls==3);
    interface.ifa_next=&interface;assert(mlv_host_socket(42,8,&socket)==0&&free_calls==4);interface.ifa_next=NULL;
    puts("MACOS_HOST_NATIVE_FIXTURE_OK");return 0;
}
