#define _POSIX_C_SOURCE 200809L
#include "identity.h"
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#define MAX_BYTES (128ULL*1024*1024)
#define ARM_CPU 0x0100000cU
#define INTEL_CPU 0x01000007U
static int exact_read(int fd,void *buffer,size_t size,uint64_t offset){
    size_t done=0;while(done<size){ssize_t got=pread(fd,(char *)buffer+done,size-done,(off_t)(offset+done));if(got<0&&errno==EINTR)continue;if(got<=0)return 0;done+=(size_t)got;}return 1;
}
static uint32_t big32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static uint32_t little32(const uint8_t *p){return ((uint32_t)p[3]<<24)|((uint32_t)p[2]<<16)|((uint32_t)p[1]<<8)|p[0];}
static uint64_t big64(const uint8_t *p){return ((uint64_t)big32(p)<<32)|big32(p+4);}
static int subtype_allowed(uint32_t cpu,uint32_t value){return cpu==ARM_CPU?value==0:value==3||value==0x80000003U;}
static int thin(int fd,uint64_t offset,uint32_t cpu,uint32_t wanted){uint8_t header[32];return exact_read(fd,header,sizeof(header),offset)&&little32(header)==0xfeedfacfU&&little32(header+4)==cpu&&subtype_allowed(cpu,little32(header+8))&&(wanted==UINT32_MAX||little32(header+8)==wanted)&&little32(header+12)==2;}
int mlv_identity_architectures(int fd,const mlv_identity_expected *expected){
    struct stat info;
    if(!expected||expected->count<1||expected->count>2||expected->bytes<33||expected->bytes>MAX_BYTES||fstat(fd,&info)!=0||!S_ISREG(info.st_mode)||(uint64_t)info.st_size!=expected->bytes)return 0;
    for(uint32_t i=0;i<expected->count;i++)if((expected->cpus[i]!=ARM_CPU&&expected->cpus[i]!=INTEL_CPU)||(i&&expected->cpus[0]==expected->cpus[i]))return 0;
    uint8_t header[72];if(!exact_read(fd,header,32,0))return 0;
    if(little32(header)==0xfeedfacfU)return expected->count==1&&thin(fd,0,expected->cpus[0],UINT32_MAX);
    uint32_t magic=big32(header),count=big32(header+4);int wide=magic==0xcafebabfU;
    if((magic!=0xcafebabeU&&!wide)||count!=expected->count||count<1||count>2)return 0;
    size_t step=wide?32:20,bytes=8+step*count;if(!exact_read(fd,header,bytes,0))return 0;
    uint64_t starts[2]={0},ends[2]={0};unsigned seen=0;
    for(uint32_t i=0;i<count;i++){
        const uint8_t *p=header+8+i*step;uint32_t cpu=big32(p),sub=big32(p+4),alignment=big32(p+(wide?24:16));
        uint64_t offset=wide?big64(p+8):big32(p+8),size=wide?big64(p+16):big32(p+12);
        int index=-1;for(uint32_t j=0;j<count;j++)if(cpu==expected->cpus[j])index=(int)j;
        if(index<0||seen&(1U<<index)||!subtype_allowed(cpu,sub)||alignment>30||(wide&&big32(p+28)!=0)
            ||offset<bytes||size<32||offset>expected->bytes||size>expected->bytes-offset||offset&((1ULL<<alignment)-1)||!thin(fd,offset,cpu,sub))return 0;
        for(uint32_t j=0;j<i;j++)if(offset<ends[j]&&starts[j]<offset+size)return 0;
        starts[i]=offset;ends[i]=offset+size;seen|=1U<<index;
    }
    return seen==((1U<<count)-1);
}
