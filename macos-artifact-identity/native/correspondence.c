#define _POSIX_C_SOURCE 200809L
#include "identity.h"
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>

#define LIMIT (128ULL*1024*1024)
static uint32_t u32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t u64(const uint8_t *p){return u32(p)|(uint64_t)u32(p+4)<<32;}
static int read_at(int fd,void *out,size_t size,uint64_t offset){
    size_t done=0;
    while(done<size){ssize_t n=pread(fd,(uint8_t *)out+done,size-done,(off_t)(offset+done));if(n<0&&errno==EINTR)continue;if(n<=0)return 0;done+=(size_t)n;}
    return 1;
}
static int zero_at(int fd,uint64_t offset,uint64_t size){
    uint8_t bytes[4096];
    while(size){size_t amount=size>sizeof(bytes)?sizeof(bytes):(size_t)size;if(!read_at(fd,bytes,amount,offset))return 0;for(size_t i=0;i<amount;i++)if(bytes[i])return 0;offset+=amount;size-=amount;}
    return 1;
}
static int size_is(int fd,uint64_t size){struct stat info;return fstat(fd,&info)==0&&S_ISREG(info.st_mode)&&info.st_size>=0&&(uint64_t)info.st_size==size;}
static int named(const uint8_t *bytes,const char *name){uint8_t expected[16]={0};size_t n=strlen(name);if(n>16)return 0;memcpy(expected,name,n);return memcmp(bytes,expected,16)==0;}

/* This is a deliberately closed thin-executable profile. It establishes byte
 * correspondence only, never cryptographic validity, signing-job observation or
 * source provenance. The caller must separately authenticate both captures. */
int mlv_identity_signing_delta(int input,int output,uint32_t cpu,uint64_t before,uint64_t after){
    if((cpu!=0x0100000cU&&cpu!=0x01000007U)||before<64||before>LIMIT||after<=before||after>LIMIT
        ||!size_is(input,before)||!size_is(output,after))return 0;
    uint8_t a[65536+32],b[65536+32];
    if(!read_at(input,a,32,0)||!read_at(output,b,32,0))return 0;
    uint32_t count=u32(a+16),commands=u32(a+20),sub=u32(a+8);
    if(u32(a)!=0xfeedfacf||u32(a+4)!=cpu||u32(a+12)!=2||u32(a+28)!=0
        ||(cpu==0x0100000cU?sub!=0:sub!=3&&sub!=0x80000003U)
        ||count<1||count>255||commands<count*8||commands>65520||32ULL+commands+16>before
        ||u32(b+16)!=count+1||u32(b+20)!=commands+16)return 0;
    if(!read_at(input,a+32,commands+16,32)||!read_at(output,b+32,commands+16,32))return 0;
    uint64_t link=0,old_size=0,link_offset=0;unsigned texts=0;
    uint32_t cursor=32;
    for(uint32_t i=0;i<count;i++){
        if(cursor+8>32+commands)return 0;
        uint32_t command=u32(a+cursor),size=u32(a+cursor+4);
        if(size<8||size%8||size>32+commands-cursor||command==0x1d)return 0;
        if(command==0x19){
            if(size<72)return 0;
            uint32_t sections=u32(a+cursor+64);if(sections>128||size!=72+sections*80)return 0;
            uint64_t offset=u64(a+cursor+40),bytes=u64(a+cursor+48),vm=u64(a+cursor+32);
            if(offset>before||bytes>before-offset||vm<bytes)return 0;
            if(bytes&&offset&&offset<32ULL+commands+16)return 0;
            if(bytes&&!offset){if(!named(a+cursor+8,"__TEXT"))return 0;texts++;}
            if(named(a+cursor+8,"__LINKEDIT")){
                if(link||sections||offset<32ULL+commands+16||!bytes||offset+bytes!=before
                    ||u32(a+cursor+56)!=1||u32(a+cursor+60)!=1||u32(a+cursor+68)!=0)return 0;
                link=cursor;old_size=bytes;link_offset=offset;
            }
            for(uint32_t n=0;n<sections;n++){
                const uint8_t *section=a+cursor+72+n*80;uint32_t kind=u32(section+64)&255;uint64_t amount=u64(section+40),start=u32(section+48);
                if(amount&&kind!=1&&kind!=12&&kind!=18&&(start<32ULL+commands+16||start<offset||start>offset+bytes||amount>offset+bytes-start))return 0;
            }
        }
        cursor+=size;
    }
    if(cursor!=32+commands||!link||texts!=1||!zero_at(input,32+commands,16))return 0;
    uint32_t signature=32+commands;
    if(u32(b+signature)!=0x1d||u32(b+signature+4)!=16)return 0;
    uint64_t sig_offset=u32(b+signature+8),sig_size=u32(b+signature+12),aligned=(before+15)&~15ULL;
    if(sig_offset!=aligned||!sig_size||sig_size%16||sig_size>8*1024*1024||sig_offset+sig_size!=after
        ||!zero_at(output,before,aligned-before))return 0;
    uint64_t new_size=after-link_offset,new_vm=u64(b+link+32);
    uint64_t expected_vm=(new_size+16383)&~16383ULL;
    /* Security code_sign_allocate uses an exact 16 KiB extent for both CPUs,
     * independently of their VM page size or the previous segment extent. */
    if(new_vm!=expected_vm||u64(b+link+48)!=new_size||new_size<=old_size)return 0;
    /* Compare every original byte. Only these checked signing-allocation fields
     * and the previously zero load-command padding may differ. */
    uint64_t offset=0;
    while(offset<before){
        size_t amount=before-offset>sizeof(a)?sizeof(a):(size_t)(before-offset);
        if(!read_at(input,a,amount,offset)||!read_at(output,b,amount,offset))return 0;
        for(size_t n=0;n<amount;n++){
            uint64_t at=offset+n;
            if((at>=16&&at<24)||(at>=link+32&&at<link+40)||(at>=link+48&&at<link+56)||(at>=signature&&at<signature+16))continue;
            if(a[n]!=b[n])return 0;
        }
        offset+=amount;
    }
    return size_is(input,before)&&size_is(output,after);
}
