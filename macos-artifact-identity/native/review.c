#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "identity.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <string.h>
#include <errno.h>

/* Fixed indices, never paths supplied by an artifact or a resource envelope. */
static const char *names[]={"Contents","MacOS","_CodeSignature","Info.plist","milvago-macos-review","milvago-code-verifier","CodeResources","CodeResources"};
static const int parents[]={-1,0,0,0,1,1,2,0};
static int identity(const struct stat *a,const struct stat *b){
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode
        &&a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size;
}
static int inventory(int fd,int parent,unsigned mask){
    int copy=fcntl(fd,F_DUPFD_CLOEXEC,0);if(copy<0)return 0;
    DIR *dir=fdopendir(copy);if(!dir){close(copy);return 0;}
    rewinddir(dir);unsigned seen=0;int ok=1;struct dirent *entry;
    for(;;){
        errno=0;entry=readdir(dir);if(!entry){if(errno)ok=0;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        int found=-1;for(int i=0;i<8;i++)if((mask&(1U<<i))&&parents[i]==parent&&!strcmp(names[i],entry->d_name)){found=i;break;}
        if(found<0||seen&(1U<<found)){ok=0;break;}seen|=1U<<found;
    }
    unsigned wanted=0;for(int i=0;i<8;i++)if((mask&(1U<<i))&&parents[i]==parent)wanted|=1U<<i;
    if(closedir(dir))ok=0;return ok&&seen==wanted;
}
static int tree_valid(int root,const int fds[7],unsigned mask){
    if(!fds||root<0||!inventory(root,-1,mask))return 0;
    struct stat held,named;
    for(int i=0;i<7;i++){
        if(!(mask&(1U<<i))){if(fds[i]>=0)return 0;continue;}
        int parent=parents[i]<0?root:fds[parents[i]];
        if(fds[i]<0||parent<0||fstat(fds[i],&held)||fstatat(parent,names[i],&named,AT_SYMLINK_NOFOLLOW)
            ||!identity(&held,&named)||held.st_uid!=geteuid()||(held.st_mode&07777)!=(i<3?0700:0600)
            ||(i<3?!S_ISDIR(held.st_mode):(!S_ISREG(held.st_mode)||held.st_nlink!=1||held.st_size<1))
            ||(i<3&&!inventory(fds[i],i,mask)))return 0;
    }
    return 1;
}
static int tree_open(int root,int fds[7],unsigned mask){
    if(!fds)return 0;for(int i=0;i<7;i++)fds[i]=-1;
    for(int i=0;i<7;i++){
        if(!(mask&(1U<<i)))continue;
        int parent=parents[i]<0?root:fds[parents[i]];if(parent<0)return 0;
        fds[i]=openat(parent,names[i],O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(i<3?O_DIRECTORY:0));
        if(fds[i]<0)return 0;
    }
    return tree_valid(root,fds,mask);
}
int mlv_review_tree_valid(int root,const int fds[7]){return tree_valid(root,fds,0x7f);}
int mlv_review_tree_open(int root,int fds[7]){return tree_open(root,fds,0x7f);}
int mlv_review_unsigned_tree_valid(int root,const int fds[7]){return tree_valid(root,fds,0x3b);}
int mlv_review_unsigned_tree_open(int root,int fds[7]){return tree_open(root,fds,0x3b);}
int mlv_review_tree_close(int fds[7]){
    int ok=1;if(!fds)return 0;for(int i=6;i>=0;i--){if(fds[i]>=0&&close(fds[i]))ok=0;fds[i]=-1;}return ok;
}

static uint32_t le32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t le64(const uint8_t *p){return le32(p)|(uint64_t)le32(p+4)<<32;}
static uint32_t be32(const uint8_t *p){return (uint32_t)p[3]|(uint32_t)p[2]<<8|(uint32_t)p[1]<<16|(uint32_t)p[0]<<24;}
static uint64_t be64(const uint8_t *p){return be32(p+4)|(uint64_t)be32(p)<<32;}
static int read_at(int fd,void *buffer,size_t size,uint64_t offset){
    size_t done=0;while(done<size){ssize_t got=pread(fd,(char *)buffer+done,size-done,(off_t)(offset+done));if(got<0&&errno==EINTR)continue;if(got<=0)return 0;done+=(size_t)got;}return 1;
}
static int name_is(const uint8_t *bytes,const char *name){char value[16]={0};size_t size=strlen(name);if(size>=16)return 0;memcpy(value,name,size);return !memcmp(bytes,value,16);}
static int info_slice(int fd,uint64_t base,uint64_t bytes,const uint8_t *info,size_t size){
    uint8_t header[32];if(bytes<32||!read_at(fd,header,32,base)||le32(header)!=0xfeedfacfU)return 0;
    uint32_t commands=le32(header+16),command_bytes=le32(header+20);uint64_t end=32ULL+command_bytes,pos=32;
    if(!commands||commands>8192||command_bytes>4*1024*1024||end>bytes)return 0;
    unsigned found=0;
    for(uint32_t i=0;i<commands;i++){
        uint8_t command[72];if(pos>end||end-pos<8||!read_at(fd,command,8,base+pos))return 0;
        uint32_t kind=le32(command),length=le32(command+4);if(length<8||length%8||length>end-pos)return 0;
        if(kind==0x19){
            if(length<72||!read_at(fd,command,72,base+pos))return 0;
            uint32_t sections=le32(command+64);uint64_t offset=le64(command+40),file_size=le64(command+48),address=le64(command+24),vm_size=le64(command+32);
            if(sections>128||length!=72ULL+80ULL*sections||offset>bytes||file_size>bytes-offset||vm_size>UINT64_MAX-address)return 0;
            for(uint32_t j=0;j<sections;j++){
                uint8_t section[80];if(!read_at(fd,section,80,base+pos+72+80ULL*j))return 0;
                if(!name_is(section,"__info_plist"))continue;
                uint64_t section_address=le64(section+32),section_size=le64(section+40),section_offset=le32(section+48);
                if(++found!=1||!name_is(command+8,"__TEXT")||!name_is(section+16,"__TEXT")
                    ||section_size!=size||section_offset<end||section_offset<offset||section_offset-offset>file_size
                    ||size>file_size-(section_offset-offset)||section_address<address||section_address-address>vm_size
                    ||size>vm_size-(section_address-address)||section_address-address!=section_offset-offset
                    ||le32(command+56)!=5||le32(command+60)!=5||le32(command+68)!=0
                    ||le32(section+56)||le32(section+60)||le32(section+64)||le32(section+68)||le32(section+72)||le32(section+76))return 0;
                uint8_t buffer[65536];if(size>sizeof(buffer)||!read_at(fd,buffer,size,base+section_offset)||memcmp(buffer,info,size))return 0;
            }
        }
        pos+=length;
    }
    return pos==end&&found==1;
}
int mlv_review_info_matches(int fd,const mlv_identity_expected *expected,const uint8_t *info,size_t size){
    if(!info||!size||size>65536||!mlv_identity_architectures(fd,expected))return 0;
    uint8_t header[72];if(!read_at(fd,header,32,0))return 0;
    if(le32(header)==0xfeedfacfU)return info_slice(fd,0,expected->bytes,info,size);
    int wide=be32(header)==0xcafebabfU;size_t step=wide?32:20;
    if(!read_at(fd,header,8+step*expected->count,0))return 0;
    for(uint32_t i=0;i<expected->count;i++){
        const uint8_t *slice=header+8+step*i;uint64_t offset=wide?be64(slice+8):be32(slice+8),bytes=wide?be64(slice+16):be32(slice+12);
        if(!info_slice(fd,offset,bytes,info,size))return 0;
    }
    return 1;
}
size_t mlv_review_expected_size(void){return sizeof(mlv_review_expected);}
size_t mlv_review_unsigned_size(void){return sizeof(mlv_review_unsigned);}
size_t mlv_installed_review_expected_size(void){return sizeof(mlv_installed_review_expected);}

/* A separate Root-installed topology. Factory modes and predicates above do
 * not change. This checks neither signatures nor execution authority. */
int mlv_review_installed_tree_valid(int root,const int fds[8]){
    struct stat held,named;
    if(!fds||root<0||fstat(root,&held)||!S_ISDIR(held.st_mode)||held.st_uid!=0||held.st_gid!=0
        ||(held.st_mode&07777)!=0755||!inventory(root,-1,0xff))return 0;
    for(int i=0;i<8;i++){
        int parent=parents[i]<0?root:fds[parents[i]];
        mode_t mode=i<3||i==4||i==5?0755:0644;
        uint64_t limit=i==3?65536:i>=6?2*1024*1024:128ULL*1024*1024;
        if(fds[i]<0||parent<0||fstat(fds[i],&held)||fstatat(parent,names[i],&named,AT_SYMLINK_NOFOLLOW)
            ||!identity(&held,&named)||held.st_uid!=0||held.st_gid!=0||(held.st_mode&07777)!=mode
            ||(i<3?!S_ISDIR(held.st_mode):(!S_ISREG(held.st_mode)||held.st_nlink!=1||held.st_size<(i==4||i==5?33:1)||(uint64_t)held.st_size>limit))
            ||(i<3&&!inventory(fds[i],i,0xff)))return 0;
    }return 1;
}
int mlv_review_installed_tree_open(int root,int fds[8]){
    if(!fds)return 0;for(int i=0;i<8;i++)fds[i]=-1;
    for(int i=0;i<8;i++){
        int parent=parents[i]<0?root:fds[parents[i]];if(parent<0)return 0;
        fds[i]=openat(parent,names[i],O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(i<3?O_DIRECTORY:0));if(fds[i]<0)return 0;
    }return mlv_review_installed_tree_valid(root,fds);
}

/* Distinct private intake and unpublished output topologies. Neither changes
 * installed/factory admission or validates a signature by itself. */
static int review_private_tree_valid(int root,const int fds[8],int source){
    struct stat held,named;
    if(!fds||root<0||fstat(root,&held)||!S_ISDIR(held.st_mode)||held.st_uid!=0||held.st_gid!=0
        ||(held.st_mode&07777)!=0700||!inventory(root,-1,0xff))return 0;
    for(int i=0;i<8;i++){
        int parent=parents[i]<0?root:fds[parents[i]];
        mode_t mode=source?(i<3?0700:0600):(i<3||i==4||i==5?0755:0644);
        uint64_t limit=i==3?65536:i>=6?2*1024*1024:128ULL*1024*1024;
        if(fds[i]<0||parent<0||fstat(fds[i],&held)||fstatat(parent,names[i],&named,AT_SYMLINK_NOFOLLOW)
            ||!identity(&held,&named)||held.st_uid!=0||held.st_gid!=0||(held.st_mode&07777)!=mode
            ||(i<3?!S_ISDIR(held.st_mode):(!S_ISREG(held.st_mode)||held.st_nlink!=1||held.st_size<(i==4||i==5?33:1)||(uint64_t)held.st_size>limit))
            ||(i<3&&!inventory(fds[i],i,0xff)))return 0;
    }return 1;
}
int mlv_review_source_tree_valid(int root,const int fds[8]){return review_private_tree_valid(root,fds,1);}
size_t mlv_review_source_part_size(void){return sizeof(mlv_identity_build_input);}
int mlv_review_staged_tree_valid(int root,const int fds[8]){return review_private_tree_valid(root,fds,0);}
int mlv_review_source_tree_open(int root,int fds[8]){
    if(!fds)return 0;for(int i=0;i<8;i++)fds[i]=-1;
    for(int i=0;i<8;i++){
        int parent=parents[i]<0?root:fds[parents[i]];if(parent<0)return 0;
        fds[i]=openat(parent,names[i],O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(i<3?O_DIRECTORY:0));if(fds[i]<0)return 0;
    }return mlv_review_source_tree_valid(root,fds);
}
int mlv_review_delivery_tree_close(int fds[8]){
    int ok=1;if(!fds)return 0;for(int i=7;i>=0;i--){if(fds[i]>=0&&close(fds[i]))ok=0;fds[i]=-1;}return ok;
}

/* A format/byte predicate only. The native caller separately authenticates
 * immutable capture hashes and both signatures before returning observations. */
int mlv_review_bundle_delta(const int input[3],const int output[3],const mlv_review_unsigned *before,const mlv_review_expected *after){
    if(!input||!output||!before||!after||after->review.count!=1||after->verifier.count!=1
        ||after->review.cpus[0]!=after->verifier.cpus[0]||before->info.bytes<1||before->info.bytes>65536
        ||before->info.bytes!=after->info.bytes||memcmp(before->info.sha256,after->info.sha256,32)
        ||before->review.bytes<64||before->verifier.bytes<64)return 0;
    const uint64_t sizes[]={before->info.bytes,before->review.bytes,before->verifier.bytes,after->info.bytes,after->review.bytes,after->verifier.bytes};
    int fds[]={input[0],input[1],input[2],output[0],output[1],output[2]};struct stat identities[6];
    for(unsigned i=0;i<6;i++){
        if(fds[i]<0||sizes[i]>128ULL*1024*1024||fstat(fds[i],&identities[i])||!S_ISREG(identities[i].st_mode)
            ||(uint64_t)identities[i].st_size!=sizes[i])return 0;
        for(unsigned j=0;j<i;j++)if(identities[i].st_dev==identities[j].st_dev&&identities[i].st_ino==identities[j].st_ino)return 0;
    }
    uint8_t left[65536],right[65536];size_t bytes=(size_t)before->info.bytes;
    return read_at(input[0],left,bytes,0)&&read_at(output[0],right,bytes,0)&&!memcmp(left,right,bytes)
        &&mlv_identity_signing_delta(input[1],output[1],after->review.cpus[0],before->review.bytes,after->review.bytes)
        &&mlv_identity_signing_delta(input[2],output[2],after->verifier.cpus[0],before->verifier.bytes,after->verifier.bytes);
}
