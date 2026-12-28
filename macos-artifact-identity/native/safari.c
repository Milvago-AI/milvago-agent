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

static const char *names[]={"Contents","MacOS","Resources","_CodeSignature","Info.plist","milvago-safari-extension",
    "manifest.json","safari-entry.js","safari-background.js","safari-transport.js","safari-policy.js","safari-documents.js","safari-capture.js",
    "restored-values.js","restored-view.js","capture.js","safari-control.js","safari-control-background.js","safari-page-guard.js",
    "detection-runtime.js","detection.js","detection-factory.js","broker.js","policy.js","model-access.js","model-rules.js","adapters.js",
    "safari-popup.html","safari-popup.js","safari-popup-status.js","popup.css","brand.css","appearance.js","blocked.html","blocked.js",
    "milvago-symbol-256.png","milvago-logo-horizontal-inverse.svg","milvago-logo-horizontal-mono-black.svg","Inter-latin.woff2","Inter-OFL.txt","CodeResources"};
_Static_assert(sizeof(names)/sizeof(*names)==MLV_SAFARI_NODES,"closed Safari tree");
static int parent(int index){return index==0?-1:index<5?0:index==5?1:index==MLV_SAFARI_SEAL_NODE?3:2;}
static int present(unsigned index,int signed_tree){return signed_tree||(index!=3&&index!=MLV_SAFARI_SEAL_NODE);}
static int same_node(const struct stat *a,const struct stat *b){return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size;}
static int inventory(int fd,int index,int signed_tree){
    int copy=fcntl(fd,F_DUPFD_CLOEXEC,0);if(copy<0)return 0;DIR *dir=fdopendir(copy);if(!dir){close(copy);return 0;}
    rewinddir(dir);uint64_t seen=0,wanted=0;int ok=1;
    for(unsigned i=0;i<MLV_SAFARI_NODES;i++)if(present(i,signed_tree)&&parent((int)i)==index)wanted|=UINT64_C(1)<<i;
    for(;;){errno=0;struct dirent *entry=readdir(dir);if(!entry){if(errno)ok=0;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        int found=-1;for(unsigned i=0;i<MLV_SAFARI_NODES;i++)if(present(i,signed_tree)&&parent((int)i)==index&&!strcmp(entry->d_name,names[i])){found=(int)i;break;}
        if(found<0||(seen&(UINT64_C(1)<<found))){ok=0;break;}seen|=UINT64_C(1)<<found;
    }if(closedir(dir))ok=0;return ok&&seen==wanted;
}
static int tree_valid(int root,const int fds[MLV_SAFARI_NODES],int signed_tree){
    struct stat top,held,named;
    if(root<0||!fds||fstat(root,&top)||!S_ISDIR(top.st_mode)||top.st_uid!=geteuid()||(top.st_mode&07777)!=0700||!inventory(root,-1,signed_tree))return 0;
    for(unsigned i=0;i<MLV_SAFARI_NODES;i++){
        if(!present(i,signed_tree)){if(fds[i]!=-1)return 0;continue;}
        int p=parent((int)i),directory=p<0?root:fds[p];uint64_t limit=i==4?16384:i==5?134217728:2097152;
        if(fds[i]<0||directory<0||fstat(fds[i],&held)||fstatat(directory,names[i],&named,AT_SYMLINK_NOFOLLOW)||!same_node(&held,&named)
            ||held.st_dev!=top.st_dev||held.st_uid!=geteuid()||(held.st_mode&07777)!=(i<4?0700:0600)
            ||(i<4?!S_ISDIR(held.st_mode):(!S_ISREG(held.st_mode)||held.st_nlink!=1||held.st_size<1||(uint64_t)held.st_size>limit))
            ||(i<4&&!inventory(fds[i],(int)i,signed_tree)))return 0;
        if(held.st_dev==top.st_dev&&held.st_ino==top.st_ino)return 0;
        for(unsigned j=0;j<i;j++){if(!present(j,signed_tree))continue;struct stat other;if(fstat(fds[j],&other)||(other.st_dev==held.st_dev&&other.st_ino==held.st_ino))return 0;}
    }return 1;
}
static int tree_open(int root,int fds[MLV_SAFARI_NODES],int signed_tree){
    if(!fds)return 0;for(unsigned i=0;i<MLV_SAFARI_NODES;i++)fds[i]=-1;
    for(unsigned i=0;i<MLV_SAFARI_NODES;i++){if(!present(i,signed_tree))continue;int p=parent((int)i),fd=p<0?root:fds[p];if(fd<0)return 0;
        fds[i]=openat(fd,names[i],O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|(i<4?O_DIRECTORY:0));if(fds[i]<0)return 0;
    }return tree_valid(root,fds,signed_tree);
}
int mlv_safari_tree_open(int root,int fds[MLV_SAFARI_NODES]){return tree_open(root,fds,1);}
int mlv_safari_tree_valid(int root,const int fds[MLV_SAFARI_NODES]){return tree_valid(root,fds,1);}
int mlv_safari_unsigned_tree_open(int root,int fds[MLV_SAFARI_NODES]){return tree_open(root,fds,0);}
int mlv_safari_unsigned_tree_valid(int root,const int fds[MLV_SAFARI_NODES]){return tree_valid(root,fds,0);}
static int native_close(int fd,void *context){(void)context;return close(fd);}
static int consume(int fds[MLV_SAFARI_NODES],int(*closer)(int,void *),void *context){
    if(!fds)return 0;int ok=1;for(int i=MLV_SAFARI_SEAL_NODE;i>=0;i--){int fd=fds[i];fds[i]=-1;if(fd>=0&&closer(fd,context))ok=0;}return ok;
}
int mlv_safari_tree_close(int fds[MLV_SAFARI_NODES]){return consume(fds,native_close,NULL);}
#if !defined(__APPLE__)
typedef struct {int original[MLV_SAFARI_NODES];unsigned *counts;} close_fixture;
static int close_after_effect(int fd,void *context){
    close_fixture *f=context;int index=-1;for(unsigned i=0;i<MLV_SAFARI_NODES;i++)if(f->original[i]==fd){index=(int)i;f->counts[i]++;break;}
    int result=close(fd);return index==MLV_SAFARI_SEAL_NODE&&result==0?-1:result;
}
int mlv_safari_tree_close_after_effect(int fds[MLV_SAFARI_NODES],unsigned counts[MLV_SAFARI_NODES]){
    if(!fds||!counts)return 0;close_fixture f;memcpy(f.original,fds,sizeof(f.original));f.counts=counts;memset(counts,0,MLV_SAFARI_NODES*sizeof(*counts));return consume(fds,close_after_effect,&f);
}
#endif
size_t mlv_safari_expected_size(void){return sizeof(mlv_safari_expected);}
size_t mlv_safari_resources_offset(void){return offsetof(mlv_safari_expected,resources);}
size_t mlv_safari_pins_offset(void){return offsetof(mlv_safari_expected,pins_bytes);}
size_t mlv_safari_unsigned_size(void){return sizeof(mlv_safari_unsigned);}
size_t mlv_safari_unsigned_resources_offset(void){return offsetof(mlv_safari_unsigned,resources);}
int mlv_safari_layout_node(uint32_t index,int32_t *p,const char **name,uint64_t *limit){
    if(index>=MLV_SAFARI_NODES||!p||!name||!limit)return 0;
    *p=parent((int)index);*name=names[index];
    *limit=index<4?0:index==4?16384:index==5?67108864:2097152;return 1;
}

static int read_part(int fd,uint8_t *out,size_t size,uint64_t offset){
    while(size){ssize_t n=pread(fd,out,size,(off_t)offset);if(n<0&&errno==EINTR)continue;if(n<=0)return 0;out+=n;size-=(size_t)n;offset+=(uint64_t)n;}return 1;
}
/* This byte predicate never verifies hashes or grants signing authority. The
 * native caller separately hashes both held trees and observes the signature. */
int mlv_safari_bundle_delta(const int input[MLV_SAFARI_PAYLOADS],const int output[MLV_SAFARI_PAYLOADS],const mlv_safari_unsigned *before,const mlv_safari_expected *after){
    if(!input||!output||!before||!after||after->safari.profile!=5||after->safari.count!=1||before->executable.bytes<64||before->executable.bytes>=after->safari.bytes)return 0;
    const mlv_identity_build_input *left[MLV_SAFARI_PAYLOADS],*right[MLV_SAFARI_PAYLOADS];left[0]=&before->info;left[1]=&before->executable;right[0]=&after->info;right[1]=NULL;
    for(unsigned i=0;i<MLV_SAFARI_RESOURCES;i++){left[i+2]=&before->resources[i];right[i+2]=&after->resources[i];}
    struct stat identities[2*MLV_SAFARI_PAYLOADS];uint64_t totals[2]={0,0},resource_totals[2]={0,0};
    for(unsigned tree=0;tree<2;tree++)for(unsigned i=0;i<MLV_SAFARI_PAYLOADS;i++){
        uint64_t size=tree?(i==1?after->safari.bytes:right[i]->bytes):left[i]->bytes;uint64_t limit=i==0?16384:i==1?134217728:2097152;
        if(!size||size>limit)return 0;totals[tree]+=size;if(i>=2)resource_totals[tree]+=size;
        if(i!=1&&(left[i]->bytes!=right[i]->bytes||memcmp(left[i]->sha256,right[i]->sha256,32)))return 0;
        unsigned index=tree*MLV_SAFARI_PAYLOADS+i;int fd=tree?output[i]:input[i];
        if(fd<0||fstat(fd,&identities[index])||!S_ISREG(identities[index].st_mode)||(uint64_t)identities[index].st_size!=size)return 0;
        for(unsigned j=0;j<index;j++)if(identities[index].st_dev==identities[j].st_dev&&identities[index].st_ino==identities[j].st_ino)return 0;
    }
    if(totals[0]>134217728||totals[1]>134217728||resource_totals[0]>16777216||resource_totals[1]>16777216)return 0;
    uint8_t a[16384],b[16384];
    for(unsigned i=0;i<MLV_SAFARI_PAYLOADS;i++)if(i!=1)for(uint64_t at=0;at<left[i]->bytes;){
        size_t n=(size_t)(left[i]->bytes-at);if(n>sizeof(a))n=sizeof(a);
        if(!read_part(input[i],a,n,at)||!read_part(output[i],b,n,at)||memcmp(a,b,n))return 0;at+=n;
    }
    return mlv_identity_signing_delta(input[1],output[1],after->safari.cpus[0],before->executable.bytes,after->safari.bytes);
}
