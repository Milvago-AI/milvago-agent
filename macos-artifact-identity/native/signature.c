#define _POSIX_C_SOURCE 200809L
#include "identity.h"
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
static uint32_t be32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static uint32_t le32(const uint8_t *p){return ((uint32_t)p[3]<<24)|((uint32_t)p[2]<<16)|((uint32_t)p[1]<<8)|p[0];}
static uint64_t be64(const uint8_t *p){return ((uint64_t)be32(p)<<32)|be32(p+4);}
static int read_exact(int fd,void *buffer,size_t size,uint64_t offset){size_t done=0;while(done<size){ssize_t got=pread(fd,(char *)buffer+done,size-done,(off_t)(offset+done));if(got<0&&errno==EINTR)continue;if(got<=0)return 0;done+=(size_t)got;}return 1;}
int mlv_identity_signature(int fd,const mlv_identity_expected *expected,uint32_t cpu,mlv_identity_signature_info *output){
    if(!output)return 0;memset(output,0,sizeof(*output));
    if(!mlv_identity_architectures(fd,expected))return 0;
    uint8_t header[72];if(!read_exact(fd,header,32,0))return 0;
    uint64_t base=0,bytes=expected->bytes;
    if(le32(header)==0xfeedfacfU){if(le32(header+4)!=cpu)return 0;}
    else{
        uint32_t magic=be32(header);int wide=magic==0xcafebabfU;uint32_t count=be32(header+4);size_t step=wide?32:20;
        if((magic!=0xcafebabeU&&!wide)||count<1||count>2||count!=expected->count)return 0;
        if(!read_exact(fd,header,8+count*step,0))return 0;
        int found=0;for(uint32_t i=0;i<count;i++){const uint8_t *p=header+8+i*step;if(be32(p)==cpu){base=wide?be64(p+8):be32(p+8);bytes=wide?be64(p+16):be32(p+12);found=1;}}
        if(!found||!read_exact(fd,header,32,base))return 0;
    }
    uint32_t commands=le32(header+16),command_bytes=le32(header+20);
    if(commands<1||commands>256||command_bytes<commands*8||command_bytes>65536||32ULL+command_bytes>bytes)return 0;
    uint8_t *table=malloc(command_bytes),*signature=NULL;int ok=0;mlv_identity_signature_info result;memset(&result,0,sizeof(result));
    if(!table||!read_exact(fd,table,command_bytes,base+32))goto done;
    uint32_t position=0,sig_offset=0,sig_bytes=0,signatures=0;
    for(uint32_t i=0;i<commands;i++){
        if(position>command_bytes||command_bytes-position<8)goto done;
        uint32_t command=le32(table+position),length=le32(table+position+4);
        if(length<8||length%8||length>command_bytes-position)goto done;
        if(command==0x1dU){if(length!=16||++signatures!=1)goto done;sig_offset=le32(table+position+8);sig_bytes=le32(table+position+12);}
        position+=length;
    }
    if(position!=command_bytes||signatures!=1||sig_offset<32ULL+command_bytes||sig_bytes<12||sig_bytes>8*1024*1024
        ||sig_offset>bytes||sig_bytes>bytes-sig_offset)goto done;
    signature=malloc(sig_bytes);if(!signature||!read_exact(fd,signature,sig_bytes,base+sig_offset)||be32(signature)!=0xfade0cc0U)goto done;
    uint32_t length=be32(signature+4),count=be32(signature+8);
    if(length<12||length>sig_bytes||count<1||count>32||count>(length-12)/8)goto done;
    for(uint32_t i=length;i<sig_bytes;i++)if(signature[i])goto done;
    uint32_t slots[32],starts[32],ends[32];unsigned algorithms=0;int primary=0,cms=0;
    for(uint32_t i=0;i<count;i++){
        uint32_t slot=be32(signature+12+i*8),offset=be32(signature+16+i*8);
        if(offset<12+count*8||offset>length||length-offset<8)goto done;
        uint32_t magic=be32(signature+offset),size=be32(signature+offset+4);
        if(size<8||size>length-offset)goto done;
        for(uint32_t j=0;j<i;j++)if(slot==slots[j]||(offset<ends[j]&&starts[j]<offset+size))goto done;
        slots[i]=slot;starts[i]=offset;ends[i]=offset+size;
        if(slot==0||(slot>=0x1000U&&slot<0x1005U)){
            if(magic!=0xfade0c02U||size<44||result.count>=4)goto done;
            uint32_t algorithm=signature[offset+37],hash_size=signature[offset+36];
            if(algorithm<1||algorithm>4||algorithms&(1U<<algorithm)||hash_size!=(algorithm==1||algorithm==3?20U:algorithm==2?32U:48U))goto done;
            algorithms|=1U<<algorithm;primary|=slot==0;
            mlv_identity_directory *directory=&result.directories[result.count++];directory->offset=base+sig_offset+offset;directory->bytes=size;
            directory->algorithm=algorithm;directory->flags=be32(signature+offset+12);directory->hash_size=hash_size;
        }else if(slot==0x10000U){
            if(magic!=0xfade0b01U||size<=8||size-8>1024*1024||cms)goto done;cms=1;
            result.cms_offset=base+sig_offset+offset+8;result.cms_bytes=size-8;
        }else{
            uint32_t required_magic=slot==2?0xfade0c01U:slot==5?0xfade7171U:slot==7?0xfade7172U:slot>=8&&slot<=11?0xfade8181U:0;
            if(!required_magic||magic!=required_magic||(slot==2?size<12:size<=8))goto done;
        }
    }
    if(!primary||!cms||!result.count)goto done;
    *output=result;ok=1;
done:
    free(signature);free(table);return ok;
}
