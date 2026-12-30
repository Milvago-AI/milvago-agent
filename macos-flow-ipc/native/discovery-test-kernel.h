/* Linux fixture types model API results, never the Darwin binary ABI. */
#include <stddef.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#define CTL_KERN 1
#define KERN_PROC 14
#define KERN_PROC_ALL 0
#define SIDL 1
#define SRUN 2
#define SSLEEP 3
#define SSTOP 4
#define SZOMB 5
#define PROC_FLAG_PA_SUSP 0x1000
#define MACH_TASK_BASIC_INFO 20
#define MACH_TASK_BASIC_INFO_COUNT 1
#define KERN_SUCCESS 0
typedef struct { int32_t suspend_count; } mach_task_basic_info_data_t;
typedef uint32_t mach_msg_type_number_t;
typedef mach_task_basic_info_data_t *task_info_t;
static int fake_task_info(uint32_t,int,task_info_t,mach_msg_type_number_t *);
#define task_info fake_task_info
#define PROC_FLAG_INEXIT 4
#define PROC_PIDTBSDINFO 3
#define PROC_PIDLISTFDS 1
#define PROC_PIDFDSOCKETINFO 3
#define PROX_FDTYPE_SOCKET 2
#define SOCKINFO_TCP 2
#define TSI_S_LISTEN 1
#define PROC_FP_SHARED 1
#define INI_IPV4 1
#define INI_IPV6 2
struct kinfo_proc{struct{int32_t p_pid;}kp_proc;};
struct proc_bsdinfo{uint64_t pbi_start_tvsec,pbi_start_tvusec;uint32_t pbi_pid,pbi_uid,pbi_ruid,pbi_svuid,pbi_gid,pbi_rgid,pbi_svgid,pbi_flags,pbi_status;};
struct proc_fdinfo{int32_t proc_fd;uint32_t proc_fdtype;};
union fixture_address{struct{uint32_t pad[3];struct in_addr i46a_addr4;}ina_46;struct in6_addr ina_6;};
struct in_sockinfo{uint64_t insi_gencnt;int insi_lport,insi_fport;uint8_t insi_vflag;union fixture_address insi_laddr;struct{uint16_t in6_ifindex;}insi_v6;};
struct socket_info{int soi_kind,soi_type,soi_protocol,soi_family,soi_options;union{struct{struct in_sockinfo tcpsi_ini;int tcpsi_state;}pri_tcp;}soi_proto;};
struct socket_fdinfo{struct{uint32_t fi_status;}pfi;struct socket_info psi;};
static int fake_sysctl(int *,unsigned,void *,size_t *,void *,size_t);
static int fake_pidinfo(int,int,uint64_t,void *,int);
static int fake_pidpath(int,void *,uint32_t);
static int fake_socket(int,int,int,void *,int);
static int fake_interfaces(struct ifaddrs **);
static void fake_free_interfaces(struct ifaddrs *);
static unsigned fake_index(const char *);
#define sysctl fake_sysctl
#define proc_pidinfo fake_pidinfo
#define proc_pidpath fake_pidpath
#define proc_pidfdinfo fake_socket
#define getifaddrs fake_interfaces
#define freeifaddrs fake_free_interfaces
#define if_nametoindex fake_index
