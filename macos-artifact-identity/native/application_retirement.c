#include "identity.h"
#include <string.h>

/* Only the exact Root producer's canonical wire is accepted. This decoder
 * supplies input data; filesystem/signature/boot admission remains separate. */
typedef struct {const uint8_t *bytes;size_t length,at;} retirement_cursor;
static int retirement_literal(retirement_cursor *c,const char *text){
    size_t n=strlen(text);if(c->at>c->length||n>c->length-c->at||memcmp(c->bytes+c->at,text,n))return 0;c->at+=n;return 1;
}
static int retirement_hex(uint8_t c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;}
static int retirement_uuid(retirement_cursor *c,uint8_t out[16]){
    if(c->at>c->length||36>c->length-c->at)return 0;
    size_t at=0;unsigned nonzero=0,notmax=0;
    for(size_t i=0;i<36;){
        if(i==8||i==13||i==18||i==23){if(c->bytes[c->at+i++]!='-')return 0;continue;}
        int a=retirement_hex(c->bytes[c->at+i]),b=retirement_hex(c->bytes[c->at+i+1]);
        if(a<0||b<0||at>=16)return 0;out[at]=(uint8_t)((a<<4)|b);nonzero|=out[at];notmax|=out[at]^255;at++;i+=2;
    }
    if(at!=16||!nonzero||!notmax)return 0;c->at+=36;return 1;
}
static int retirement_digest(retirement_cursor *c,uint8_t out[32]){
    if(!retirement_literal(c,"["))return 0;unsigned nonzero=0;
    for(size_t i=0;i<32;i++){
        if(i&&!retirement_literal(c,","))return 0;
        if(c->at>=c->length||c->bytes[c->at]<'0'||c->bytes[c->at]>'9')return 0;
        unsigned value=0,digits=0;int zero=c->bytes[c->at]=='0';
        do{if(++digits>3)return 0;value=value*10+(unsigned)(c->bytes[c->at++]-'0');}
        while(c->at<c->length&&c->bytes[c->at]>='0'&&c->bytes[c->at]<='9');
        if(value>255||(zero&&digits!=1))return 0;out[i]=(uint8_t)value;nonzero|=value;
    }
    return nonzero&&retirement_literal(c,"]");
}
size_t mlv_application_retirement_request_size(void){return sizeof(mlv_application_retirement_request);}
int mlv_application_retirement_decode(const uint8_t *bytes,size_t length,mlv_application_retirement_request *output){
    if(output)memset(output,0,sizeof(*output));
    if(!output||!bytes||length<1||length>4096)return 0;
    mlv_application_retirement_request value={0};retirement_cursor c={bytes,length,0};
    if(!retirement_literal(&c,"{\"schema\":1,\"kind\":\"macos-service-retirement\",\"operation\":\"")
        ||!retirement_uuid(&c,value.operation)||!retirement_literal(&c,"\",\"boot\":\"")||!retirement_uuid(&c,value.boot)
        ||!retirement_literal(&c,"\",\"edition\":\""))return 0;
    if(retirement_literal(&c,"community\""))value.edition=0;
    else if(retirement_literal(&c,"commercial\""))value.edition=1;
    else return 0;
    if(!retirement_literal(&c,",\"source\":")||!retirement_digest(&c,value.source)
        ||!retirement_literal(&c,",\"release\":")||!retirement_digest(&c,value.release_commitment)
        ||!retirement_literal(&c,",\"publication\":[")||!retirement_digest(&c,value.publication[0])
        ||!retirement_literal(&c,",")||!retirement_digest(&c,value.publication[1])
        ||!retirement_literal(&c,"]}")||c.at!=c.length)return 0;
    *output=value;return 1;
}
