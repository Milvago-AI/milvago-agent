#include "identity.h"
#include <stdio.h>
#include <string.h>

/* Location, not authority: the Root coordinator supplies the UUID from its
 * retained Admission. No filename or directory is supplied by an artifact. */
int mlv_release_location_valid(const mlv_release_location *location){
    if(!location||(location->stage!=1&&location->stage!=2&&location->stage!=3)||location->operation[36])return 0;
    unsigned nonzero=0,nonmax=0;
    for(unsigned i=0;i<36;i++){
        unsigned char c=(unsigned char)location->operation[i];
        if(i==8||i==13||i==18||i==23){if(c!='-')return 0;continue;}
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return 0;
        nonzero|=c!='0';nonmax|=c!='f';
    }
    return nonzero&&nonmax;
}
int mlv_release_location_path(const mlv_release_location *location,uint32_t edition,uint32_t role,char *output,size_t capacity){
    if(output&&capacity)output[0]=0;
    if(!output||!capacity||edition>1||role>4||!mlv_release_location_valid(location)
        ||(location->stage==3&&role!=0&&role!=4))return 0;
    const char *suffix=role==0?(edition?"milvago-commercial-bridge":"milvago-browser-agent"):
        role==1?"milvago-code-verifier":role==2?"Milvago Review.app":
        role==3?(edition?"Milvago Enterprise.app":"Milvago Community.app"):"";
    int n=snprintf(output,capacity,"/Library/Application Support/Milvago/%s/installation/%s/%s%s%s",
        edition?"commercial":"community",location->stage==1?"release-source":location->stage==2?"release-staging":"release-executable",
        location->operation,role==4?"":"/",suffix);
    if(n<1||(size_t)n>=capacity){output[0]=0;return 0;}return 1;
}
size_t mlv_release_location_size(void){return sizeof(mlv_release_location);}
