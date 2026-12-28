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

/* Bundle indices and names are fixed independently of artifact contents. */
static const char *names[]={"Contents","MacOS","Resources","_CodeSignature","en.lproj","fr.lproj","es.lproj","pt-BR.lproj", "Info.plist","milvago-network-proxy","milvago-agent-pins.json","InfoPlist.strings","InfoPlist.strings","InfoPlist.strings","InfoPlist.strings","embedded.provisionprofile","CodeResources"};
static const int parents[]={-1,0,0,0,2,2,2,2,0,1,2,4,5,6,7,0,3};
static const uint64_t limits[]={0,0,0,0,0,0,0,0,65536,134217728,8192,4096,4096,4096,4096,1048576,2097152};
static int identity(const struct stat *a,const struct stat *b){
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size;
}
static int present(int i,int signed_tree){return signed_tree||(i!=3&&i!=16);}
static int inventory(int fd,int parent,int signed_tree){
    int copy=fcntl(fd,F_DUPFD_CLOEXEC,0);if(copy<0)return 0;DIR *dir=fdopendir(copy);if(!dir){close(copy);return 0;}
    rewinddir(dir);unsigned seen=0;int ok=1;struct dirent *entry;
    for(;;){
        errno=0;entry=readdir(dir);if(!entry){if(errno)ok=0;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        int found=-1;for(int i=0;i<17;i++)if(present(i,signed_tree)&&parents[i]==parent&&!strcmp(names[i],entry->d_name)){found=i;break;}
        if(found<0||seen&(1U<<found)){ok=0;break;}seen|=1U<<found;
    }
    unsigned wanted=0;for(int i=0;i<17;i++)if(present(i,signed_tree)&&parents[i]==parent)wanted|=1U<<i;
    if(closedir(dir))ok=0;return ok&&seen==wanted;
}
static int tree_valid(int root,const int fds[17],int signed_tree){
    struct stat top,held,named;if(root<0||!fds||fstat(root,&top)||!S_ISDIR(top.st_mode)||top.st_uid!=geteuid()||(top.st_mode&07777)!=0700||!inventory(root,-1,signed_tree))return 0;
    for(int i=0;i<17;i++){
        if(!present(i,signed_tree)){if(fds[i]!=-1)return 0;continue;}
        int parent=parents[i]<0?root:fds[parents[i]];
        if(fds[i]<0||parent<0||fstat(fds[i],&held)||fstatat(parent,names[i],&named,AT_SYMLINK_NOFOLLOW)||!identity(&held,&named)
            ||held.st_dev!=top.st_dev||held.st_uid!=geteuid()||(held.st_mode&07777)!=(i<8?0700:0600)
            ||(i<8?!S_ISDIR(held.st_mode):(!S_ISREG(held.st_mode)||held.st_nlink!=1||held.st_size<1||(uint64_t)held.st_size>limits[i]))
            ||(i<8&&!inventory(fds[i],i,signed_tree)))return 0;
        for(int j=0;j<i;j++){if(!present(j,signed_tree))continue;struct stat other;if(fstat(fds[j],&other)||(other.st_dev==held.st_dev&&other.st_ino==held.st_ino))return 0;}
    }
    return 1;
}
static int tree_open(int root,int fds[17],int signed_tree){
    if(!fds)return 0;for(int i=0;i<17;i++)fds[i]=-1;
    for(int i=0;i<17;i++){
        if(!present(i,signed_tree))continue;
        int parent=parents[i]<0?root:fds[parents[i]];if(parent<0)return 0;
        fds[i]=openat(parent,names[i],O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(i<8?O_DIRECTORY:0));if(fds[i]<0)return 0;
    }
    return tree_valid(root,fds,signed_tree);
}
int mlv_provider_tree_open(int root,int fds[17]){return tree_open(root,fds,1);}
int mlv_provider_tree_valid(int root,const int fds[17]){return tree_valid(root,fds,1);}
int mlv_provider_unsigned_tree_open(int root,int fds[17]){return tree_open(root,fds,0);}
int mlv_provider_unsigned_tree_valid(int root,const int fds[17]){return tree_valid(root,fds,0);}
static int native_close(int fd,void *context){(void)context;return close(fd);}
static int tree_close(int fds[17],int(*closer)(int,void *),void *context){
    int ok=1;if(!fds)return 0;
    for(int i=16;i>=0;i--){int fd=fds[i];fds[i]=-1;if(fd>=0&&closer(fd,context))ok=0;}return ok;
}
int mlv_provider_tree_close(int fds[17]){return tree_close(fds,native_close,NULL);}
#if !defined(__APPLE__)
/* Portable test adapter: a real close takes effect, then one call reports an
 * error. There is no mutable global hook in the native verification backend. */
typedef struct {int original[17];unsigned *counts;} close_fixture;
static int close_after_effect(int fd,void *context){
    close_fixture *fixture=context;int index=-1;for(int i=0;i<17;i++)if(fixture->original[i]==fd){index=i;fixture->counts[i]++;break;}
    int result=close(fd);return index==16&&result==0?-1:result;
}
int mlv_provider_tree_close_after_effect(int fds[17],unsigned counts[17]){
    if(!fds||!counts)return 0;close_fixture fixture;memcpy(fixture.original,fds,sizeof(fixture.original));fixture.counts=counts;memset(counts,0,17*sizeof(*counts));
    return tree_close(fds,close_after_effect,&fixture);
}
#endif
size_t mlv_provider_expected_size(void){return sizeof(mlv_provider_expected);}
int mlv_provider_layout_node(uint32_t index,int32_t *p,const char **name,uint64_t *limit){
    if(index>=17||!p||!name||!limit)return 0;
    *p=parents[index];*name=names[index];*limit=index==9?67108864:limits[index];return 1;
}
size_t mlv_provider_locales_offset(void){return offsetof(mlv_provider_expected,locales);}
size_t mlv_provider_pins_offset(void){return offsetof(mlv_provider_expected,pins_bytes);}
size_t mlv_provider_unsigned_size(void){return sizeof(mlv_provider_unsigned);}
size_t mlv_provider_unsigned_locales_offset(void){return offsetof(mlv_provider_unsigned,locales);}

static int read_part(int fd,uint8_t *out,size_t size,uint64_t offset){
    while(size){ssize_t n=pread(fd,out,size,(off_t)offset);if(n<0&&errno==EINTR)continue;if(n<=0)return 0;out+=n;size-=(size_t)n;offset+=(uint64_t)n;}return 1;
}
/* A byte predicate only; the native caller separately hashes retained captures
 * and observes the complete Developer ID signature and resource seal. */
int mlv_provider_bundle_delta(const int input[8],const int output[8],const mlv_provider_unsigned *before,const mlv_provider_expected *after){
    if(!input||!output||!before||!after||after->provider.profile!=4||after->provider.count!=1
        ||before->executable.bytes<64||before->executable.bytes>=after->provider.bytes)return 0;
    const mlv_identity_build_input *left[]={&before->info,&before->executable,&before->pins,&before->locales[0],&before->locales[1],&before->locales[2],&before->locales[3],&before->profile};
    const mlv_identity_build_input *right[]={&after->info,NULL,&after->pins,&after->locales[0],&after->locales[1],&after->locales[2],&after->locales[3],&after->profile};
    const uint64_t bounds[]={65536,134217728,8192,4096,4096,4096,4096,1048576};struct stat identities[16];uint64_t totals[2]={0,0};
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<8;i++){
        uint64_t size=tree?(i==1?after->provider.bytes:right[i]->bytes):left[i]->bytes;
        if(!size||size>bounds[i])return 0;totals[tree]+=size;
        if(i!=1&&(left[i]->bytes!=right[i]->bytes||memcmp(left[i]->sha256,right[i]->sha256,32)))return 0;
        unsigned index=tree*8+i;int fd=tree?output[i]:input[i];
        if(fd<0||fstat(fd,&identities[index])||!S_ISREG(identities[index].st_mode)||(uint64_t)identities[index].st_size!=size)return 0;
        for(unsigned j=0;j<index;j++)if(identities[index].st_dev==identities[j].st_dev&&identities[index].st_ino==identities[j].st_ino)return 0;
    }
    if(totals[0]>134217728||totals[1]>134217728)return 0;
    uint8_t a[16384],b[16384];
    for(unsigned i=0;i<8;i++)if(i!=1)for(uint64_t at=0;at<left[i]->bytes;){
        size_t n=(size_t)(left[i]->bytes-at);if(n>sizeof(a))n=sizeof(a);
        if(!read_part(input[i],a,n,at)||!read_part(output[i],b,n,at)||memcmp(a,b,n))return 0;at+=n;
    }
    return mlv_identity_signing_delta(input[1],output[1],after->provider.cpus[0],before->executable.bytes,after->provider.bytes);
}
