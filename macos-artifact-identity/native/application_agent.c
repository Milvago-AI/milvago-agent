#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "identity.h"
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Independent expected bytes must be supplied by the verified release/input.
 * Reading a matching section is not code-signature or source-custody authority. */
static uint32_t le32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t le64(const uint8_t *p){return (uint64_t)le32(p)|(uint64_t)le32(p+4)<<32;}
static void put32(uint8_t *p,uint32_t v){p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static int nonzero(const uint8_t *p,size_t n){unsigned found=0;for(size_t i=0;i<n;i++)found|=p[i];return found!=0;}
static int digit(char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;}
static int label(const uint8_t *p,const char *text){char value[16]={0};size_t n=strlen(text);if(n>=16)return 0;memcpy(value,text,n);return !memcmp(p,value,16);}
static int release(const char p[24]){
    size_t n=0;while(n<24&&p[n])n++;if(!n||n==24)return 0;
    for(size_t i=n;i<24;i++)if(p[i])return 0;
    unsigned parts=0,value=0,length=0,zero=0;
    for(size_t i=0;i<=n;i++){
        char c=p[i];if(c=='.'||!c){if(!length||++parts>3)return 0;value=length=zero=0;continue;}
        if(c<'0'||c>'9'||(zero&&length)||length>=5)return 0;
        if(!length)zero=c=='0';value=value*10+(unsigned)(c-'0');if(value>65535)return 0;length++;
    }return parts==3;
}
int mlv_application_agent_pin_bytes(const mlv_identity_expected *e,const uint8_t agent[20],uint8_t out[128]){
    if(!out)return 0;memset(out,0,128);
    if(!e||!agent||!nonzero(agent,20)||e->profile!=6||e->edition>1||e->count!=1||e->cpus[1]
        ||(e->cpus[0]!=0x100000cU&&e->cpus[0]!=0x1000007U)||e->team[10]||!release(e->release)||e->source[64])return 0;
    char binary[65]={0};memcpy(binary,"milvago-safari-app",18);if(memcmp(e->binary,binary,65))return 0;
    for(unsigned i=0;i<10;i++)if(!((e->team[i]>='A'&&e->team[i]<='Z')||(e->team[i]>='0'&&e->team[i]<='9')))return 0;
    uint8_t source[32];for(unsigned i=0;i<32;i++){int a=digit(e->source[i*2]),b=digit(e->source[i*2+1]);if(a<0||b<0)return 0;source[i]=(uint8_t)((a<<4)|b);}
    if(!nonzero(source,32))return 0;
    memcpy(out,"MLVRPIN1",8);put32(out+8,1);put32(out+12,e->edition);put32(out+16,e->cpus[0]);
    memcpy(out+24,e->team,10);memcpy(out+36,e->release,24);memcpy(out+60,source,32);memcpy(out+92,agent,20);return 1;
}
static int read_exact(int fd,void *buffer,size_t size,uint64_t offset){
    size_t done=0;while(done<size){ssize_t n=pread(fd,(uint8_t *)buffer+done,size-done,(off_t)(offset+done));if(n<0&&errno==EINTR)continue;if(n<=0)return 0;done+=(size_t)n;}return 1;
}
static int same(const struct stat *a,const struct stat *b){
    if(a->st_dev!=b->st_dev||a->st_ino!=b->st_ino||a->st_size!=b->st_size||a->st_mode!=b->st_mode||a->st_nlink!=b->st_nlink
        ||a->st_uid!=b->st_uid||a->st_gid!=b->st_gid)return 0;
#if defined(__APPLE__)
    return a->st_flags==b->st_flags&&a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec&&a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec
        &&a->st_ctimespec.tv_sec==b->st_ctimespec.tv_sec&&a->st_ctimespec.tv_nsec==b->st_ctimespec.tv_nsec;
#else
    return a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
#endif
}
typedef struct{uint64_t address,size;} vm_region;
int mlv_application_agent_pins_match(int fd,const mlv_identity_expected *e,const uint8_t expected[128]){
    uint8_t canonical[128];if(!expected||!mlv_application_agent_pin_bytes(e,expected+92,canonical)||memcmp(expected,canonical,128))return 0;
    struct stat before,after;if(fstat(fd,&before)!=0||!S_ISREG(before.st_mode)||before.st_nlink!=1||before.st_size<33||before.st_size>67108864||(uint64_t)before.st_size!=e->bytes)return 0;
    uint8_t header[32];if(!read_exact(fd,header,32,0)||le32(header)!=0xfeedfacfU||le32(header+4)!=e->cpus[0]||le32(header+12)!=2||le32(header+28))return 0;
    uint32_t subtype=le32(header+8);if(e->cpus[0]==0x100000cU?subtype!=0:(subtype!=3&&subtype!=0x80000003U))return 0;
    uint32_t count=le32(header+16),bytes=le32(header+20);if(!count||count>256||bytes<count*8U||bytes>65536||bytes>(uint64_t)before.st_size-32)return 0;
    uint64_t cursor=32,end=32+(uint64_t)bytes;unsigned found=0,texts=0,regions=0;vm_region vm[256];
    for(uint32_t i=0;i<count;i++){
        uint8_t command[72];if(cursor>end||end-cursor<8||!read_exact(fd,command,8,cursor))return 0;
        uint32_t kind=le32(command),size=le32(command+4);if(size<8||size%8||size>end-cursor)return 0;
        if(kind==0x19){
            if(size<72||!read_exact(fd,command,72,cursor))return 0;
            uint64_t address=le64(command+24),vmsize=le64(command+32),offset=le64(command+40),filesize=le64(command+48);
            uint32_t maximum=le32(command+56),initial=le32(command+60),sections=le32(command+64),flags=le32(command+68);
            if(sections>256||size!=72+sections*80U||filesize>vmsize||address>UINT64_MAX-vmsize||offset>(uint64_t)before.st_size||filesize>(uint64_t)before.st_size-offset)return 0;
            if(vmsize){if(regions==256)return 0;for(unsigned j=0;j<regions;j++)if(address<vm[j].address+vm[j].size&&vm[j].address<address+vmsize)return 0;vm[regions++]=(vm_region){address,vmsize};}
            int text=label(command+8,"__TEXT");if(text&&++texts!=1)return 0;
            for(uint32_t j=0;j<sections;j++){
                uint8_t section[80];if(!read_exact(fd,section,80,cursor+72+(uint64_t)j*80))return 0;
                if(!label(section,"__mlv_rpins"))continue;
                uint64_t va=le64(section+32),amount=le64(section+40);uint32_t off=le32(section+48);
                if(++found!=1||!text||!label(section+16,"__TEXT")||maximum!=5||initial!=5||flags||le32(section+56)||le32(section+60)||le32(section+64)||le32(section+68)||le32(section+72)||le32(section+76)
                    ||amount!=128||off<end||va<address||va-address>vmsize||amount>vmsize-(va-address)||off<offset||off-offset>filesize||amount>filesize-(off-offset)||va-address!=off-offset)return 0;
                uint8_t observed[128];if(!read_exact(fd,observed,128,off)||memcmp(observed,expected,128))return 0;
            }
        }cursor+=size;
    }
    return cursor==end&&found==1&&texts==1&&fstat(fd,&after)==0&&same(&before,&after);
}
