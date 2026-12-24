#include "identity.h"
#include <string.h>

static uint32_t be32(const uint8_t *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static uint64_t be64(const uint8_t *p){return (uint64_t)be32(p)<<32|be32(p+4);}
static int nonzero(const uint8_t *p,size_t count){uint8_t bits=0;for(size_t i=0;i<count;i++)bits|=p[i];return bits!=0;}
size_t mlv_application_runtime_expected_size(void){return sizeof(mlv_application_runtime_expected);}
int mlv_application_expected_decode(const uint8_t *bytes,size_t length,mlv_application_runtime_expected *output){
    static const uint8_t magic[16]={'M','L','V','A','P','P','E','X','P','E','C','T','V','2',0,0};
    if(!output)return 0;memset(output,0,sizeof(*output));
    if(!bytes||length!=MLV_APPLICATION_EXPECTED_BYTES||memcmp(bytes,magic,sizeof(magic))||be32(bytes+16)!=2)return 0;
    mlv_application_runtime_expected value;memset(&value,0,sizeof(value));
    value.service_uid=be32(bytes+28);value.service_gid=be32(bytes+32);
    if(!value.service_uid||value.service_uid>INT32_MAX||!value.service_gid||value.service_gid>INT32_MAX
        ||!nonzero(bytes+70,32)||!nonzero(bytes+102,32)||!nonzero(bytes+134,32)||!nonzero(bytes+166,32))return 0;
    memcpy(value.runtime_sha256,bytes+102,32);memcpy(value.release_commitment,bytes+134,32);memcpy(value.installation_source,bytes+166,32);
    memcpy(value.application.agent_pins,bytes+198,40);
    const char *binaries[]={"milvago-safari-app","milvago-safari-extension","milvago-network-proxy"};const uint32_t profiles[]={6,5,4};
    static const char hex[]="0123456789abcdef";
    for(unsigned i=0;i<3;i++){
        mlv_identity_expected *r=&value.application.roles[i];size_t at=238+60*i;
        memcpy(r->team,bytes+36,10);memcpy(r->release,bytes+46,24);
        for(unsigned j=0;j<32;j++){r->source[j*2]=hex[bytes[70+j]>>4];r->source[j*2+1]=hex[bytes[70+j]&15];}
        memcpy(r->binary,binaries[i],strlen(binaries[i])+1);r->edition=be32(bytes+20);r->count=1;r->cpus[0]=be32(bytes+24);r->profile=profiles[i];
        r->bytes=be64(bytes+at);memcpy(r->sha256,bytes+at+8,32);memcpy(value.application.cdhashes[i],bytes+at+40,20);
    }
    memcpy(value.application.selected_agent,bytes+418,20);
    if(!mlv_installed_application_expected_valid(&value.application))return 0;
    *output=value;return 1;
}
