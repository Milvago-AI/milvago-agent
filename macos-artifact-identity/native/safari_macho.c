#define _POSIX_C_SOURCE 200809L
#include "identity.h"
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* A byte predicate for the frozen Foundation entry recipe, not a signature or
 * compiler observation. The native bundle observer verifies those separately. */
typedef struct {const uint8_t *data;uint64_t size;} bytes_view;
typedef struct {uint64_t va,vs,off,size;uint32_t mode,index;char name[16];} segment;
typedef struct {uint64_t va,size;uint32_t off,flags,r1,r2,segment;char name[16];} section;
typedef struct {uint32_t command;uint64_t name,end;} dependency;
static uint32_t u32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t u64(const uint8_t *p){return (uint64_t)u32(p)|(uint64_t)u32(p+4)<<32;}
static uint32_t be32(const uint8_t *p){return (uint32_t)p[3]|(uint32_t)p[2]<<8|(uint32_t)p[1]<<16|(uint32_t)p[0]<<24;}
static uint64_t be64(const uint8_t *p){return (uint64_t)be32(p+4)|(uint64_t)be32(p)<<32;}
static int region(bytes_view v,uint64_t off,uint64_t size,uint64_t low,uint64_t high){return high<=v.size&&off>=low&&off<=high&&size<=high-off;}
static int label(const uint8_t *p,const char *name){char expected[16]={0};size_t n=strlen(name);if(n>=16)return 0;memcpy(expected,name,n);return !memcmp(p,expected,16);}
static int cstring(bytes_view v,uint64_t off,uint64_t high,const char *wanted){
    if(!region(v,off,1,0,high))return 0;uint64_t size=high-off;if(size>1025)size=1025;
    const uint8_t *end=memchr(v.data+off,0,(size_t)size);if(!end)return 0;
    return !wanted||((uint64_t)(end-(v.data+off))==strlen(wanted)&&!memcmp(v.data+off,wanted,strlen(wanted)));
}
static int system_import(bytes_view v,uint64_t off,uint64_t high){
    if(!cstring(v,off,high,NULL))return 0;const char *p=(const char *)v.data+off;
    if(strncmp(p,"/System/Library/Frameworks/",27)&&strncmp(p,"/usr/lib/",9))return 0;
    const char *part=p+1;
    for(const char *at=part;;at++){
        if((*at&&(unsigned char)*at<32)||(unsigned char)*at>126)return 0;
        if(!*at||*at=='/'){size_t n=(size_t)(at-part);if(!n||(n==1&&part[0]=='.')||(n==2&&!memcmp(part,"..",2)))return 0;if(!*at)break;part=at+1;}
    }return 1;
}
static int supported(uint32_t command){
    switch(command){case 0x19:case 2:case 0xb:case 0xe:case 0x1b:case 0x32:case 0x2a:case 0x80000028U:case 0x26:case 0x29:
        case 0x80000033U:case 0x80000034U:case 0xc:case 0x80000018U:case 0x8000001fU:case 0x80000023U:case 0x2e:case 0x1d:return 1;default:return 0;}
}
static int overlap(uint64_t a,uint64_t size,uint64_t b,uint64_t amount){return size&&amount&&a<b+amount&&b<a+size;}
static int ordinal(uint32_t value,unsigned bits,uint32_t available){
    uint32_t top=bits==8?255:65535;
    return value&&value<=top-15&&value<=available&&value<=240;
}
#if !defined(__APPLE__)
int mlv_safari_test_library_ordinal(uint32_t value,unsigned bits,uint32_t available){
    return (bits==8||bits==16)&&ordinal(value,bits,available);
}
#endif
static int link_region(bytes_view v,const segment *link,uint64_t off,uint64_t size){return region(v,off,size,link->off,link->off+link->size);}
static int indirect(bytes_view v,uint64_t table,uint32_t amount,uint32_t first,uint32_t count,uint32_t symbols,uint64_t index,uint32_t *out){
    if(index>=amount||first>symbols||count>symbols-first||!region(v,table+index*4,4,0,v.size))return 0;
    uint32_t value=u32(v.data+table+index*4);if(value>=symbols||value<first||value-first>=count)return 0;*out=value;return 1;
}
static int slice(bytes_view v,uint32_t cpu,const uint8_t *pins,size_t pin_size){
    if(v.size<33||v.size>134217728||!pins||!pin_size||pin_size>16384)return 0;
    const uint8_t *h=v.data;int arm=cpu==0x100000cU;
    if(u32(h)!=0xfeedfacfU||u32(h+4)!=cpu||u32(h+8)!=(arm?0:0x80000003U)||u32(h+12)!=2||u32(h+28))return 0;
    uint32_t count=u32(h+16),size=u32(h+20),flags=u32(h+24);uint64_t command_end=32ULL+size;
    if(!count||count>256||size<count*8ULL||size>65536||command_end>v.size||(flags&0x200085U)!=0x200085U||(flags&(0x100U|0x20000U)))return 0;
    segment segs[32];section sections[4096];dependency deps[256];
    unsigned ns=0,nsect=0,ndeps=0,info_seen=0,loader_seen=0,platform_seen=0,signature_seen=0;uint64_t sym=0,dy=0,fix=0,entry=0,pos=32,signature_off=0,signature_size=0;int entry_seen=0;
    for(uint32_t i=0;i<count;i++){
        if(!region(v,pos,8,32,command_end))return 0;const uint8_t *c=v.data+pos;uint32_t kind=u32(c),length=u32(c+4);
        if(length<8||length%8||!region(v,pos,length,32,command_end)||!supported(kind))return 0;
        if(kind==0x19){
            if(length<72||ns>=32)return 0;uint32_t n=u32(c+64),max=u32(c+56),mode=u32(c+60),sf=u32(c+68);
            if(n>128||length!=72ULL+n*80ULL||nsect+n>4096)return 0;
            segment *s=&segs[ns];memcpy(s->name,c+8,16);s->va=u64(c+24);s->vs=u64(c+32);s->off=u64(c+40);s->size=u64(c+48);s->mode=mode;s->index=ns;
            int valid=label(c+8,"__PAGEZERO")?max==0&&mode==0&&sf==0:label(c+8,"__TEXT")?max==5&&mode==5&&sf==0:
                label(c+8,"__DATA_CONST")?max==3&&mode==3&&sf==0x10:label(c+8,"__DATA")?max==3&&mode==3&&sf==0:
                label(c+8,"__LINKEDIT")?max==1&&mode==1&&sf==0:0;
            if(!valid||s->size>s->vs||s->vs>UINT64_MAX-s->va||!region(v,s->off,s->size,0,v.size))return 0;
            for(unsigned j=0;j<ns;j++)if(overlap(s->va,s->vs,segs[j].va,segs[j].vs)||overlap(s->off,s->size,segs[j].off,segs[j].size))return 0;
            for(uint32_t j=0;j<n;j++){
                const uint8_t *raw=c+72+j*80;section *q=&sections[nsect++];memcpy(q->name,raw,16);q->va=u64(raw+32);q->size=u64(raw+40);q->off=u32(raw+48);q->flags=u32(raw+64);q->r1=u32(raw+68);q->r2=u32(raw+72);q->segment=ns;
                if(memcmp(raw+16,c+8,16)||q->va<s->va||q->va-s->va>s->vs||q->size>s->vs-(q->va-s->va)||u32(raw+56)||u32(raw+60))return 0;
                unsigned type=q->flags&255;
                if(q->size&&type!=1&&type!=0xc&&type!=0x12){
                    if(q->off<command_end||!region(v,q->off,q->size,s->off,s->off+s->size))return 0;
                    for(unsigned k=0;k+1<nsect;k++){section *previous=&sections[k];unsigned pt=previous->flags&255;
                        if(pt!=1&&pt!=0xc&&pt!=0x12&&overlap(q->off,q->size,previous->off,previous->size))return 0;}
                }
                if(label(raw,"__info_plist")&&(++info_seen!=1||!label(c+8,"__TEXT")||q->flags||!q->size||q->size>16384||!region(v,q->off,q->size,s->off,s->off+s->size)))return 0;
            }ns++;
        }else if(kind==2||kind==0xb||kind==0x80000034U){
            uint64_t *slot=kind==2?&sym:kind==0xb?&dy:&fix;uint32_t wanted=kind==2?24:kind==0xb?80:16;if(*slot||length!=wanted)return 0;*slot=pos+8;
        }else if(kind==0x22||kind==0x80000022U)return 0;
        else if(kind==0x80000028U){if(entry_seen++||length!=24)return 0;entry=u64(c+8);if(u64(c+16))return 0;}
        else if(kind==0xe){if(length<16)return 0;uint32_t off=u32(c+8);if(++loader_seen!=1||off<12||off>=length||!cstring(v,pos+off,pos+length,"/usr/lib/dyld"))return 0;}
        else if(kind==0x32){if(length<24||++platform_seen!=1||u32(c+8)!=1||u32(c+12)!=0xf0000||u32(c+16)!=0x1a0500||length!=24ULL+u32(c+20)*8ULL)return 0;}
        else if(kind==0x1d){if(length!=16||++signature_seen!=1)return 0;signature_off=u32(c+8);signature_size=u32(c+12);if(signature_off%16||!signature_size||signature_size>8388608||!region(v,signature_off,signature_size,command_end,v.size))return 0;}
        else if(kind==0xc||kind==0x80000018U||kind==0x8000001fU||kind==0x80000023U){
            if(length<24||ndeps>=256)return 0;uint32_t off=u32(c+8);if(off<24||off>=length||!system_import(v,pos+off,pos+length))return 0;
            deps[ndeps++]=(dependency){kind,pos+off,pos+length};
        }pos+=length;
    }
    if(pos!=command_end||!sym||!dy||!fix||entry_seen!=1||info_seen!=1||loader_seen!=1||platform_seen!=1||!ndeps||entry<command_end||entry>=v.size)return 0;
    segment *text=NULL,*link=NULL;section *stub=NULL,*got=NULL,*pin=NULL;
    for(unsigned i=0;i<ns;i++){if(label((uint8_t *)segs[i].name,"__TEXT")){if(text)return 0;text=&segs[i];}if(label((uint8_t *)segs[i].name,"__LINKEDIT")){if(link)return 0;link=&segs[i];}}
    if(!text||!link||text->off||text->mode!=5||link->mode!=1)return 0;
    if(signature_seen&&!link_region(v,link,signature_off,signature_size))return 0;
    uint64_t symoff=u32(v.data+sym),stroff=u32(v.data+sym+8),strsize=u32(v.data+sym+12),indoff=u32(v.data+dy+12*4);
    uint32_t nsyms=u32(v.data+sym+4),first=u32(v.data+dy+4*4),nundef=u32(v.data+dy+5*4),nind=u32(v.data+dy+13*4);
    uint64_t fixoff=u32(v.data+fix),fixsize=u32(v.data+fix+4);
    if(!nsyms||nsyms>1048576||!strsize||strsize>16777216||!nind||nind>1048576||fixsize<28||fixsize>4194304||first>nsyms||nundef>nsyms-first)return 0;
    for(unsigned i=14;i<18;i++)if(u32(v.data+dy+i*4))return 0;
    const uint64_t offsets[]={symoff,stroff,indoff,fixoff},amounts[]={nsyms*16ULL,strsize,nind*4ULL,fixsize};
    for(unsigned i=0;i<4;i++){if(!link_region(v,link,offsets[i],amounts[i]))return 0;for(unsigned j=0;j<i;j++)if(overlap(offsets[i],amounts[i],offsets[j],amounts[j]))return 0;}
    for(unsigned i=0;i<nsect;i++){
        section *q=&sections[i];segment *s=&segs[q->segment];
        if(label((uint8_t *)q->name,"__stubs")&&s==text){if(stub)return 0;stub=q;}
        if(label((uint8_t *)q->name,"__mlv_spins")){
            if(pin||s!=text||q->flags||q->r1||q->r2||q->size!=pin_size||q->off<command_end||q->off<s->off
                ||q->va-s->va!=q->off-s->off||!region(v,q->off,q->size,s->off,s->off+s->size)||memcmp(v.data+q->off,pins,pin_size))return 0;pin=q;
        }
    }
    unsigned stride=arm?12:6;
    if(!pin||!stub||stub->flags!=0x80000408U||stub->r2!=stride||stub->size%stride||stub->off<command_end||stub->va-text->va!=stub->off-text->off
        ||!region(v,stub->off,stub->size,text->off,text->off+text->size)||entry<stub->off||entry-stub->off>stub->size||stride>stub->size-(entry-stub->off)||(entry-stub->off)%stride)return 0;
    uint64_t address=stub->va+entry-stub->off,pointer=0;const uint8_t *code=v.data+entry;
    if(arm){
        uint32_t adrp=u32(code),ldr=u32(code+4);if((adrp&0x9f00001fU)!=0x90000010U||(ldr&0xffc003ffU)!=0xf9400210U||u32(code+8)!=0xd61f0200U)return 0;
        int64_t immediate=(int64_t)(((adrp>>5)&0x7ffffU)<<2|((adrp>>29)&3));if(immediate&0x100000)immediate-=0x200000;
        uint64_t page=address&~4095ULL;int64_t delta=immediate*4096+(int64_t)((ldr>>10)&0xfffU)*8;
        if(delta<0){if(page<(uint64_t)-delta)return 0;pointer=page-(uint64_t)-delta;}else{if((uint64_t)delta>UINT64_MAX-page)return 0;pointer=page+(uint64_t)delta;}
    }else{
        if(code[0]!=0xff||code[1]!=0x25)return 0;int64_t delta=(int32_t)u32(code+2);if(address>UINT64_MAX-6)return 0;uint64_t after=address+6;
        if(delta<0){if(after<(uint64_t)-delta)return 0;pointer=after-(uint64_t)-delta;}else{if((uint64_t)delta>UINT64_MAX-after)return 0;pointer=after+(uint64_t)delta;}
    }
    for(unsigned i=0;i<nsect;i++){section *q=&sections[i];if(label((uint8_t *)q->name,"__got")&&q->flags==6&&q->size%8==0&&pointer>=q->va&&pointer-q->va<=q->size&&8<=q->size-(pointer-q->va)){if(got)return 0;got=q;}}
    if(!got||pointer%8)return 0;segment *data=&segs[got->segment];uint64_t slot=got->off+pointer-got->va;
    if(data->mode!=3||(!label((uint8_t *)data->name,"__DATA_CONST")&&!label((uint8_t *)data->name,"__DATA"))||got->off<data->off||got->off-data->off!=got->va-data->va||!region(v,got->off,got->size,data->off,data->off+data->size))return 0;
    uint32_t symbol,other;
    if(!indirect(v,indoff,nind,first,nundef,nsyms,(uint64_t)stub->r1+(entry-stub->off)/stride,&symbol)
        ||!indirect(v,indoff,nind,first,nundef,nsyms,(uint64_t)got->r1+(pointer-got->va)/8,&other)||symbol!=other)return 0;
    const uint8_t *nl=v.data+symoff+symbol*16ULL;uint32_t name=u32(nl),ord=(uint32_t)(nl[6]|nl[7]<<8);
    if(nl[4]!=1||nl[5]||u64(nl+8)||(ord&255)||name>=strsize||!cstring(v,stroff+name,stroff+strsize,"_NSExtensionMain")||!ordinal(ord>>8,8,ndeps))return 0;
    ord>>=8;dependency *dep=&deps[ord-1];if(dep->command!=0xc||!cstring(v,dep->name,dep->end,"/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"))return 0;
    const uint8_t *fh=v.data+fixoff;uint32_t starts=u32(fh+4),impoff=u32(fh+8),names=u32(fh+12),nimports=u32(fh+16),fmt=u32(fh+20);
    if(u32(fh)||starts<28||starts>=impoff||impoff>=names||names>=fixsize||!nimports||nimports>65536||fmt<1||fmt>3||u32(fh+24))return 0;
    uint32_t import_stride=fmt==1?4:fmt==2?8:16;
    if(nimports*(uint64_t)import_stride>names-impoff||starts+4ULL>impoff||u32(fh+starts)!=ns||starts+4ULL+ns*4ULL>impoff)return 0;
    uint64_t blocks[32][2];unsigned nb=0,nodes=0;uint32_t found=UINT32_MAX;unsigned page_size=arm?16384:4096;
    for(unsigned si=0;si<ns;si++){
        uint32_t offset=u32(fh+starts+4+si*4);if(!offset)continue;uint64_t at=starts+(uint64_t)offset;
        if(at<starts+4ULL+ns*4ULL||at>impoff||22>impoff-at)return 0;
        const uint8_t *block=fh+at;uint32_t total=u32(block);unsigned page=block[4]|block[5]<<8,pfmt=block[6]|block[7]<<8,npages=block[20]|block[21]<<8;
        segment *s=&segs[si];
        if(total<22ULL+npages*2ULL||total>impoff-at||page!=page_size||pfmt!=2||u32(block+16)||!npages||s->va<text->va
            ||u64(block+8)!=s->va-text->va||s->mode!=3||(!label((uint8_t *)s->name,"__DATA_CONST")&&!label((uint8_t *)s->name,"__DATA"))||(npages-1ULL)*page>=s->size)return 0;
        for(unsigned j=0;j<nb;j++)if(overlap(at,total,blocks[j][0],blocks[j][1]))return 0;blocks[nb][0]=at;blocks[nb++][1]=total;
        for(unsigned pi=0;pi<npages;pi++){
            unsigned first_node=block[22+pi*2]|block[23+pi*2]<<8;if(first_node==65535)continue;if(first_node>=page||first_node%8)return 0;
            uint64_t low=s->off+pi*(uint64_t)page,end=s->off+s->size;if((pi+1ULL)*page<s->size)end=s->off+(pi+1ULL)*page;uint64_t node=low+first_node;
            for(;;){
                if(!region(v,node,8,low,end)||node%8||++nodes>262144)return 0;uint64_t word=u64(v.data+node);uint32_t index=(uint32_t)(word&0xffffffU);
                if(word>>63){if((word&0x0007ffff00000000ULL)||index>=nimports)return 0;}else if(word&0x0007f00000000000ULL)return 0;
                if(node==slot){if(found!=UINT32_MAX||s!=data||!(word>>63)||((word>>24)&255))return 0;found=index;}
                unsigned step=(unsigned)((word>>51)&0xfffU);if(!step)break;if(step<2||step%2)return 0;node+=step*4ULL;
            }
        }
    }
    if(found==UINT32_MAX)return 0;const uint8_t *imp=fh+impoff+found*(uint64_t)import_stride;uint64_t item=fmt==3?u64(imp):u32(imp);uint32_t lib,weak;uint64_t import_name;
    if(fmt==3){lib=(uint32_t)(item&65535);weak=(uint32_t)((item>>16)&1);import_name=item>>32;if((item&0xfffe0000ULL)||u64(imp+8))return 0;}
    else{lib=(uint32_t)(item&255);weak=(uint32_t)((item>>8)&1);import_name=item>>9;if(fmt==2&&u32(imp+4))return 0;}
    return ordinal(lib,fmt==3?16:8,ndeps)&&lib==ord&&!weak&&import_name<fixsize-names&&cstring(v,fixoff+names+import_name,fixoff+fixsize,"_NSExtensionMain");
}
int mlv_safari_entry_matches(int fd,const mlv_identity_expected *expected,const uint8_t *pins,size_t pins_size){
    if(!expected||expected->profile!=5||!mlv_identity_architectures(fd,expected)||expected->bytes>134217728)return 0;
    uint8_t *raw=malloc((size_t)expected->bytes);if(!raw)return 0;size_t done=0;int ok=0;
    while(done<expected->bytes){ssize_t n=pread(fd,raw+done,(size_t)expected->bytes-done,(off_t)done);if(n<0&&errno==EINTR)continue;if(n<=0)goto end;done+=(size_t)n;}
    bytes_view v={raw,expected->bytes};
    if(u32(raw)==0xfeedfacfU)ok=slice(v,expected->cpus[0],pins,pins_size);
    else{
        int wide=be32(raw)==0xcafebabfU;unsigned step=wide?32:20;ok=1;
        for(uint32_t i=0;i<expected->count;i++){const uint8_t *row=raw+8+i*step;uint64_t offset=wide?be64(row+8):be32(row+8),size=wide?be64(row+16):be32(row+12);bytes_view sub={raw+offset,size};if(!slice(sub,be32(row),pins,pins_size)){ok=0;break;}}
    }
end:free(raw);return ok;
}
