#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "application.h"
#include "safari.h"
#include <sys/stat.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/mount.h>
#endif

static const char *paths[]={"/Applications/Milvago Community.app","/Applications/Milvago Enterprise.app"};
static const char *suffix="/Contents/PlugIns/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension";
const char *mlv_application_path(uint32_t edition){return edition<2?paths[edition]:NULL;}
int32_t mlv_application_safari_edition(const char *executable){
    if(!executable||strnlen(executable,1024)>=1024)return -1;
    for(unsigned i=0;i<2;i++){
        char expected[256];int count=snprintf(expected,sizeof(expected),"%s%s",paths[i],suffix);
        if(count>0&&(size_t)count<sizeof(expected)&&!strcmp(executable,expected))return (int32_t)i;
    }
    return -1;
}

/* kind 1 is the unique OS Applications parent, never a general exception.
 * Its immutable immediate child is checked before any native anchor escapes. */
int32_t mlv_application_metadata_allowed(uint32_t kind,uint32_t owner,uint32_t mode,uint32_t flags,uint32_t ownership_enabled){
    if(kind>2||owner!=0||ownership_enabled!=1||!S_ISDIR(mode)||(mode&06002))return 0;
    if(kind!=1&&(mode&0020))return 0;
    if(kind==2&&(!(flags&0x00000002U)||(flags&0x0006000cU)))return 0;
    return 1;
}

#ifdef __APPLE__
_Static_assert(UF_IMMUTABLE==0x00000002U,"immutable flag contract");
_Static_assert((UF_APPEND|UF_OPAQUE|SF_IMMUTABLE|SF_APPEND)==0x0006000cU,"unsupported app flag contract");
static atomic_bool broken;
void mlv_application_invalidate(void){atomic_store(&broken,1);}
struct mlv_application_anchor {int fds[3];struct stat identities[3];uint32_t edition;};
static int same(const struct stat *a,const struct stat *b){
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid
        &&a->st_mode==b->st_mode&&a->st_flags==b->st_flags&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size
        &&a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec&&a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec
        &&a->st_ctimespec.tv_sec==b->st_ctimespec.tv_sec&&a->st_ctimespec.tv_nsec==b->st_ctimespec.tv_nsec;
}
static int metadata(int fd,unsigned kind,struct stat *value){
    struct stat after;struct statfs fs;
    if(fstat(fd,value)||fstatfs(fd,&fs)||memcmp(fs.f_fstypename,"apfs",5)
        ||!mlv_application_metadata_allowed(kind,value->st_uid,value->st_mode,value->st_flags,(fs.f_flags&MNT_IGNORE_OWNERSHIP)?0:1)
        ||!mlv_safari_acl_deny_only(fd)||fstat(fd,&after)||!same(value,&after))return 0;
    return 1;
}
int32_t mlv_application_close(mlv_application_anchor *anchor){
    if(!anchor)return 1;
    int ok=1;
    for(int i=2;i>=0;i--){int fd=anchor->fds[i];anchor->fds[i]=-1;if(fd>=0&&close(fd))ok=0;}
    if(!ok)mlv_application_invalidate();
    free(anchor);return ok;
}
int32_t mlv_application_fd(const mlv_application_anchor *anchor){return anchor?anchor->fds[2]:-1;}
int32_t mlv_application_recheck(const mlv_application_anchor *anchor){
    if(!anchor||anchor->edition>1||atomic_load(&broken))return 0;
    struct stat now,named;
    for(unsigned i=0;i<3;i++)if(!metadata(anchor->fds[i],i,&now)||!same(&now,&anchor->identities[i]))return 0;
    if(fstatat(anchor->fds[0],"Applications",&named,AT_SYMLINK_NOFOLLOW)||!same(&named,&anchor->identities[1]))return 0;
    const char *leaf=paths[anchor->edition]+strlen("/Applications/");
    if(fstatat(anchor->fds[1],leaf,&named,AT_SYMLINK_NOFOLLOW)||!same(&named,&anchor->identities[2]))return 0;
    return anchor->identities[1].st_dev==anchor->identities[2].st_dev&&mlv_safari_tree(anchor->fds[2],0);
}
mlv_application_anchor *mlv_application_open(uint32_t edition){
    if(edition>1||atomic_load(&broken))return NULL;
    mlv_application_anchor *anchor=calloc(1,sizeof(*anchor));if(!anchor)return NULL;
    for(unsigned i=0;i<3;i++)anchor->fds[i]=-1;anchor->edition=edition;
    const int flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
    anchor->fds[0]=open("/",flags);
    if(anchor->fds[0]<0||!metadata(anchor->fds[0],0,&anchor->identities[0]))goto refused;
    anchor->fds[1]=openat(anchor->fds[0],"Applications",flags);
    if(anchor->fds[1]<0||!metadata(anchor->fds[1],1,&anchor->identities[1]))goto refused;
    const char *leaf=paths[edition]+strlen("/Applications/");
    anchor->fds[2]=openat(anchor->fds[1],leaf,flags);
    if(anchor->fds[2]<0||!metadata(anchor->fds[2],2,&anchor->identities[2])||!mlv_application_recheck(anchor))goto refused;
    return anchor;
refused:
    mlv_application_close(anchor);return NULL;
}
#else
void mlv_application_invalidate(void){}
mlv_application_anchor *mlv_application_open(uint32_t edition){(void)edition;return NULL;}
int32_t mlv_application_fd(const mlv_application_anchor *anchor){(void)anchor;return -1;}
int32_t mlv_application_recheck(const mlv_application_anchor *anchor){(void)anchor;return 0;}
int32_t mlv_application_close(mlv_application_anchor *anchor){return anchor==NULL;}
#endif
